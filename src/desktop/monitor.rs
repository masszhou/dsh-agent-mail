//! Read-only support output. Status reveals identifiers and integrity information,
//! never objectives, credentials, command text, or complete worker output.
use super::*;

const STATES: [&str; 11] = [
    "accepted",
    "dispatching",
    "running",
    "completed",
    "unknown",
    "blocked",
    "failed",
    "needs_decision",
    "expired",
    "cancelled",
    "rejected",
];

pub(super) fn held(root: &Path) -> Result<bool> {
    let p = root.join("private/lock");
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(p)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        _ => bail!("LOCK_INVALID"),
    };
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.uid() == uid(),
        "LOCK_INVALID"
    );
    // SAFETY: fd stays open for this entire call. Dropping it releases our read lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        return Ok(false);
    }
    ensure!(
        io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock,
        "LOCK_INVALID"
    );
    Ok(true)
}

fn pending_names(root: &Path) -> Result<Vec<String>> {
    let mut ids = vec![];
    for file in fs::read_dir(root.join("out"))? {
        if let Some(id) = file?
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .filter(|id| is_id(id))
        {
            ids.push(id.to_owned());
        }
    }
    ids.sort();
    Ok(ids)
}

// A Cell's reply or handover is durable work even when no Host job is
// running. Do not retry the control or publish anything from a diagnostic.
// Only a matching Host acknowledgment settles the on-disk exchange.
fn outstanding_controls(root: &Path, db: Option<&Connection>) -> Result<usize> {
    let journal = match db {
        Some(conn) if table(conn, "work_control")? => Some(conn),
        _ => None,
    };
    let mut pending = 0;
    for file in fs::read_dir(root.join("out"))? {
        let file = file?;
        let name = file.file_name();
        let Some(id) = name
            .to_str()
            .and_then(|s| s.strip_prefix("control-"))
            .and_then(|s| s.strip_suffix(".json"))
            .filter(|id| is_id(id))
        else {
            continue;
        };
        let verified = (|| -> Result<bool> {
            let request = crate::read_json(&file.path(), 4096)?;
            ensure!(request["id"] == id);
            let receipt = crate::read_json(&root.join("in").join(&name), 8192)?;
            ensure!(receipt["id"] == id && receipt["ok"].is_boolean());
            let db = journal.context("CONTROL history unavailable")?;
            let Some(saved) = crate::db::one(
                db,
                "SELECT digest,response FROM work_control WHERE id=?",
                [id],
            )?
            else {
                // A malformed control can be rejected before journaling.
                // A recorded success can never be replaced with this packet.
                return Ok(receipt == json!({"id":id,"ok":false}));
            };
            Ok(saved["digest"] == crate::digest(&request)
                && crate::decode(crate::string(&saved, "response")?.as_bytes())? == receipt)
        })()
        .unwrap_or(false);
        if !verified {
            pending += 1;
        }
    }
    Ok(pending)
}

fn identifiers(db: &Connection, sql: &str) -> Result<BTreeSet<String>> {
    Ok(query(db, sql, [], |row| row.get(0))?.into_iter().collect())
}

pub(super) fn report(root: &Path) -> Result<Value> {
    inspect(root).map_err(|_| anyhow!("FOLDERS_INVALID"))?;
    let route = crate::route(root).map_err(|_| anyhow!("ROUTE_INVALID"))?;
    let (grants, enabled, issues) = crate::grants::snapshot_records(root, &route)?;
    let now = crate::now();
    let plans = crate::plans::active(root, &route, &now)?;
    let binary = Path::new(route["binary"].as_str().context("ROUTE_INVALID")?);
    let executable = binary
        .metadata()
        .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0);
    let lock = held(root)?;
    let mut jobs = json!({});
    for state in STATES {
        jobs[state] = json!(0);
    }
    let mut history_state = "new";
    let mut waiting = 0;
    let mut active_windows = 0;
    let mut cleanup_windows = 0;
    let mut deliveries = BTreeSet::new();
    let mut denied = BTreeSet::new();
    let mut pending_assistance = 0;
    let mut n_plans = plans.as_object().context("PLANS_INVALID")?.len();
    let history_view = history(root)?;
    let pending_work_controls = outstanding_controls(root, history_view.as_ref())?;
    if let Some(db) = history_view {
        ensure!(
            db.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))? == "ok",
            "HISTORY_UNAVAILABLE"
        );
        history_state = if root.join("private/store.json").try_exists()? {
            "checked"
        } else {
            "legacy"
        };
        if table(&db, "plan_runs")? {
            n_plans = crate::plans::offers(&db, &plans)?.len();
        }
        for (key, n) in query(
            &db,
            "SELECT state, COUNT(*) FROM jobs GROUP BY state",
            [],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, u64>(1)?)),
        )? {
            ensure!(STATES.contains(&key.as_str()), "HISTORY_STATE");
            jobs[key] = json!(n);
        }
        waiting = db.query_row::<u64, _, _>(
            "SELECT COUNT(*) FROM jobs WHERE code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED')",
            [],
            |row| row.get(0),
        )?;
        deliveries = identifiers(&db, "SELECT id FROM deliveries")?;
        if table(&db, "rejected")? {
            denied = identifiers(&db, "SELECT id FROM rejected")?;
        }
        if table(&db, "test_windows")? {
            (active_windows, cleanup_windows) = db.query_row(
                "SELECT COUNT(*),COUNT(CASE WHEN cleanup_due OR expires_at<=?
                OR state IN ('closing','failed','unknown') THEN 1 END)
                FROM test_windows WHERE state NOT IN ('closed','released_unverified')",
                [&now],
                |r| Ok((r.get::<_, u64>(0)?, r.get::<_, u64>(1)?)),
            )?;
        }
        if table(&db, "host_messages")? {
            pending_assistance = db.query_row::<u64, _, _>(
                "SELECT COUNT(*) FROM host_messages WHERE settled IS NULL",
                [],
                |r| r.get(0),
            )?;
        }
    }
    let out = pending_names(root)?;
    let missing = deliveries
        .iter()
        .map(|id| format!("{id}.json"))
        .chain(denied.iter().map(|id| format!("{id}.reject")))
        .filter(|file| {
            !root
                .join("in")
                .join(file)
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.nlink() == 1)
        })
        .count();
    let pending = out
        .iter()
        .filter(|id| !deliveries.contains(*id) && !denied.contains(*id))
        .count();
    let mut attention = jobs["unknown"].as_u64().unwrap_or(0)
        + jobs["needs_decision"].as_u64().unwrap_or(0)
        + jobs["failed"].as_u64().unwrap_or(0);
    if !lock {
        attention +=
            jobs["running"].as_u64().unwrap_or(0) + jobs["dispatching"].as_u64().unwrap_or(0);
    }
    let n_grants = grants.as_object().context("GRANTS_INVALID")?.len();
    let n_enabled = enabled.as_object().context("GRANTS_INVALID")?.len();
    let targets =
        route["targets"].as_object().context("ROUTE_INVALID")?.len() + n_enabled + n_plans;
    Ok(json!({
        "state":if lock{"locked"}else{"stopped"},"worker_lock":if lock{"held"}else{"free"},
        "history":history_state,"jobs":jobs,"attention":attention+issues.len() as u64+pending_work_controls as u64,"grant_issues":issues,"denials":denied.len(),
        "awaiting_cell":waiting,"pending_assistance":pending_assistance,"pending_work_controls":pending_work_controls,"outstanding_windows":active_windows,
        "cleanup_windows":cleanup_windows,"missing_receipts":missing,"pending_files":pending,
        "target_count":targets,"active_plans":n_plans,"standing_grants":n_grants,"binary_executable":executable,
        "version":VERSION,"inactive_grants":n_grants.saturating_sub(n_enabled)
    }))
}

pub(super) fn doctor(root: &Path) -> Result<()> {
    match report(root) {
        Ok(v) => {
            println!("{v}");
            Ok(())
        }
        Err(err) => {
            let reason = err.to_string();
            let safe = match reason.as_str() {
                "FOLDERS_INVALID"
                | "ROUTE_INVALID"
                | "LOCK_INVALID"
                | "HISTORY_STATE"
                | "HISTORY_MARKER"
                | "HISTORY_MISSING"
                | "HISTORY_UNAVAILABLE"
                | "HISTORY_FILE"
                | "HISTORY_MISMATCH"
                | "HISTORY_ROLLBACK"
                | "HISTORY_ORPHANS"
                | "GRANTS_INVALID"
                | "PLANS_INVALID" => reason.as_str(),
                _ => "HISTORY_UNAVAILABLE",
            };
            println!("{}", json!({"state":"error","code":safe}));
            std::process::exit(1)
        }
    }
}

fn job_data(
    db: &Connection,
    item: &mut Value,
    full: bool,
    request: &Value,
    result: &str,
) -> Result<()> {
    let id = item["job"].as_str().context("INVALID")?.to_owned();
    let info = serde_json::from_str::<Value>(result).unwrap_or_default();
    if table(db, "execution")? {
        if let Some((mode, exit)) = db
            .query_row(
                "SELECT mode,check_exit FROM execution WHERE job=?",
                [&id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<i64>>(1)?)),
            )
            .optional()?
        {
            item["mode"] = json!(mode);
            if let Some(n) = exit {
                item["check_exit"] = json!(n)
            }
        }
    }
    if table(db, "agent_runs")? {
        let mut stmt=db.prepare("SELECT grant_id,intent,parent,snapshot,calls,trace,artifact FROM agent_runs WHERE job=?")?;
        let mut rows = stmt.query([&id])?;
        if let Some(row) = rows.next()? {
            for key in [
                "grant_id", "intent", "parent", "snapshot", "trace", "artifact",
            ] {
                if let Some(s) = row.get::<_, Option<String>>(key)? {
                    item[key] = json!(s)
                }
            }
            item["calls"] = json!(row.get::<_, i64>("calls")?);
            for k in [
                "project",
                "runtime",
                "revision",
                "tree",
                "report",
                "continuation",
            ] {
                if let Some(s) = info[k].as_str() {
                    item[k] = json!(s)
                }
            }
            if full && table(db, "agent_checks")? {
                let checks=query(db,"SELECT seq,action,exit,verified,program_digest,output_digest FROM agent_checks WHERE job=? ORDER BY seq",[&id],
                  |r|Ok(json!({"seq":r.get::<_,i64>(0)?,"action":r.get::<_,String>(1)?,"exit":r.get::<_,i64>(2)?,
                    "verified":r.get::<_,i64>(3)?,"program_digest":r.get::<_,String>(4)?,"output_digest":r.get::<_,String>(5)?})))?;
                item["checks"] = json!(checks);
            }
        }
    }
    let task = request["task"].as_str().unwrap_or("");
    let parts: Vec<&str> = task.split(':').collect();
    if let ["run", plan] = parts.as_slice() {
        item["plan"] = json!(plan)
    }
    if let ["report", parent, plan, _] = parts.as_slice() {
        item["plan"] = json!(plan);
        item["parent"] = json!(parent);
    }
    if item["plan"].is_string() {
        if item["code"] == "CELL_REPORTED" {
            item["continuation"] = info["continuation"].clone()
        }
        if full && item["state"] == "completed" {
            item["artifact"] = info["artifact"].clone()
        }
    }
    if full {
        let events = query(
            db,
            "SELECT seq,state,code,stamp FROM events WHERE job=? ORDER BY seq",
            [&id],
            |r| {
                Ok(
                    json!({"seq":r.get::<_,i64>(0)?,"state":r.get::<_,String>(1)?,"code":r.get::<_,String>(2)?,"stamp":r.get::<_,String>(3)?}),
                )
            },
        )?;
        item["events"] = json!(events);
    }
    if let Some(mut work) = bridge::work_item(db, &id)? {
        if let Some(obj) = work.as_object_mut() {
            obj.remove("goal");
        }
        item["work"] = work;
    }
    Ok(())
}

pub(super) fn rows(root: &Path, filter: Option<&str>) -> Result<Vec<Value>> {
    inspect(root)?;
    let mut listing = vec![];
    let mut known = BTreeSet::new();
    if let Some(db) = history(root)? {
        if table(&db, "host_messages")? && table(&db, "work_items")? {
            for mut entry in crate::db::rows(
                &db,
                "SELECT h.id,h.recipient AS target,w.status AS state,w.updated,w.epoch,
                 CASE WHEN w.owner='cell' THEN 0 ELSE 1 END AS claimed,
                 CASE WHEN h.settled IS NULL THEN 'HOST_DELEGATED' ELSE 'CELL_REPLIED' END AS code
                 FROM host_messages h JOIN work_items w ON w.id=h.work_id
                 WHERE (?1 IS NULL OR h.id=?1) AND h.id=h.job ORDER BY w.updated DESC",
                [filter],
            )? {
                known.insert(crate::string(&entry, "id")?.to_owned());
                entry["claimed"] = json!(entry["claimed"] == 1);
                listing.push(entry);
            }
        }
        if table(&db, "rejected")? {
            for item in query(
                &db,
                "SELECT id,code FROM rejected WHERE ?1 IS NULL OR id=?1 ORDER BY rowid DESC",
                [filter],
                |r| {
                    Ok(
                        json!({"id":r.get::<_,String>(0)?,"code":r.get::<_,String>(1)?,"state":"rejected","stage":"intake"}),
                    )
                },
            )? {
                known.insert(item["id"].as_str().context("INVALID")?.to_owned());
                listing.push(item);
            }
        }
        let mut stmt=db.prepare("SELECT d.id,j.id,j.state,j.code,j.seq,j.previous,j.updated,j.request,j.result FROM deliveries d JOIN jobs j ON d.job=j.id
            WHERE ?1 IS NULL OR d.id=?1 ORDER BY d.rowid DESC")?;
        let mut rows = stmt.query([filter])?;
        while let Some(row) = rows.next()? {
            let id: String = row.get(0)?;
            known.insert(id.clone());
            let request = crate::decode(row.get_ref(7)?.as_str()?.as_bytes())?;
            let result = row.get::<_, Option<String>>(8)?.unwrap_or_default();
            let mut item = json!({"id":id,"job":row.get::<_,String>(1)?,"state":row.get::<_,String>(2)?,
                "code":row.get::<_,String>(3)?,"seq":row.get::<_,i64>(4)?,"previous":row.get::<_,Option<String>>(5)?,
                "updated":row.get::<_,Option<String>>(6)?.unwrap_or_default(),"target":request["target"]});
            job_data(&db, &mut item, filter.is_some(), &request, &result)?;
            listing.push(item);
        }
    }
    for id in pending_names(root)? {
        if filter.is_some_and(|s| s != id) || known.contains(&id) {
            continue;
        }
        let now = crate::now();
        let message = read(&root.join(format!("out/{id}.json")), 4096)
            .and_then(|raw| crate::mail::parse(&raw, &id, &now));
        let state = match message {
            Ok(v) => {
                if v["expires_at"].as_str().unwrap_or("") <= now.as_str() {
                    "unconfirmed"
                } else {
                    "no_acceptance"
                }
            }
            _ => "unreadable",
        };
        listing.push(json!({"id":id,"state":state}));
    }
    Ok(listing)
}

pub(super) fn status(root: &Path, args: &[String]) -> Result<()> {
    let mut watch = false;
    let mut machine = false;
    let mut id = None;
    for arg in args {
        match arg.as_str() {
            "--watch" if !watch => watch = true,
            "--json" if !machine => machine = true,
            s if is_id(s) && id.is_none() => id = Some(s),
            _ => bail!("Usage: status [DELIVERY_ID] [--watch] [--json]"),
        }
    }
    let mut prev = BTreeMap::new();
    loop {
        let mut new = BTreeMap::new();
        if service::system_root(root) {
            let status = service::status(root)?;
            if prev.get("service") != Some(&status) {
                if machine {
                    println!("{}", json!({"version":VERSION,"service":status}))
                } else {
                    println!("Agent Mail Host {VERSION} | {status}")
                }
            }
            new.insert("service".to_owned(), status);
        }
        let list = rows(root, id)?;
        ensure!(
            !list.is_empty() || watch || id.is_none(),
            "No matching delivery"
        );
        for item in list {
            let key = format!("{}:{}", item["id"], item["stage"]);
            let text = item.to_string();
            if prev.get(&key) != Some(&text) {
                if machine || id.is_some() {
                    println!("{text}");
                } else {
                    println!(
                        "{:<36}  {:<18}  {:<16}  {}",
                        item["id"].as_str().unwrap_or(""),
                        item["target"].as_str().unwrap_or("-"),
                        item["state"].as_str().unwrap_or(""),
                        item["code"].as_str().unwrap_or("")
                    );
                }
            }
            new.insert(key, text);
        }
        io::stdout().flush()?;
        if !watch {
            return Ok(());
        }
        prev = new;
        std::thread::sleep(Duration::from_secs(1));
    }
}
