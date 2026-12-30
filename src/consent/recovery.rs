//! Historical recovery entries retain failure evidence even if the owner elects
//! to release a reservation. They never authorize a new deployment.
use super::*;

pub(super) fn recovery_offer(
    root: &Path,
    cfg: &Value,
    token: &str,
    id: &str,
) -> Result<Option<Value>> {
    let dir = root.join("private/recovery-tools");
    if !exists(&dir)? {
        return Ok(None);
    }
    private_dir(&dir, false)?;
    let t = s(&cfg["target"])?;
    require(target(t))?;
    let path = dir.join(format!("{t}.json"));
    if !exists(&path)? {
        return Ok(None);
    }
    let row = read(&path)?;
    fresh(exact(&row, &["grant", "window", "note", "bindings"]))?;
    if row["grant"] != token || row["window"] != id {
        return Ok(None);
    }
    let note = s(&row["note"])?;
    fresh(!note.trim().is_empty() && note.len() <= 2048 && !sensitive(note))?;
    let mut settings = cfg["desktop"].clone();
    settings["bindings"] = row["bindings"].clone();
    check_options(&settings)?;
    let bs = arr(&row["bindings"])?;
    fresh(!bs.is_empty())?;
    for b in bs {
        let original = entries(&cfg["desktop"]["bindings"])
            .iter()
            .find(|old| old["alias"] == b["alias"])
            .ok_or_else(|| anyhow!("STALE"))?;
        fresh(
            required_tools(cfg).contains(&b["alias"])
                && b["source"] == "login"
                && original["source"] == "login"
                && b["variable"] == ""
                && b["reference"] == "",
        )?;
        check_binding(b)?;
    }
    Ok(Some(row))
}
pub(super) fn recovery_review(offer: &Value) -> Value {
    let readers = entries(&offer["bindings"])
        .iter()
        .filter_map(|b| Some((b["alias"].as_str()?.to_owned(), b["executable"].clone())))
        .collect::<BTreeMap<_, _>>();
    json!({"digest":digest(offer),"note":offer["note"],"readers":readers})
}
fn release_rows(db: &Connection, w: &Value) -> Result<Vec<Value>> {
    let mut q = db.prepare(
        "SELECT t.job,t.action,t.old_state,t.evidence,t.proposed,j.state,j.code,j.seq,j.updated,j.result,a.grant_id,s.revision
            FROM window_turns t LEFT JOIN jobs j ON j.id=t.job LEFT JOIN agent_runs a ON a.job=t.job
            LEFT JOIN source_pins s ON s.job=t.job WHERE t.root=? ORDER BY t.rowid",
    )?;
    let rows = q.query_map([s(&w["id"])?], |row| {
        Ok(Value::Array(
            (0..12)
                .map(|i| sql_json(row.get_ref(i)?))
                .collect::<rusqlite::Result<Vec<_>>>()?,
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn active_window_job(
    root: &Path,
    db: &Connection,
    w: &Value,
    turn_ids: &BTreeSet<String>,
) -> Result<bool> {
    let target = s(&w["target"])?;
    let id = s(&w["id"])?;
    let latest = s(&w["latest"])?;
    let suffix_id = format!(":{id}");
    let suffix_latest = format!(":{latest}");
    let mut q = db.prepare(
        "SELECT id,request FROM jobs
         WHERE state IN ('accepted','dispatching','running','needs_decision')
            OR code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED')",
    )?;
    for row in q.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (job_id, raw_req) = row?;
        if turn_ids.contains(&job_id) {
            return Ok(true);
        }
        if let Ok(req) = crate::decode(raw_req.as_bytes()) {
            if req["target"] == target
                && req["task"].as_str().is_some_and(|task| {
                    task.ends_with(&suffix_latest) || task.ends_with(&suffix_id)
                })
            {
                return Ok(true);
            }
        }
    }
    let dir = root.join("private/desktop");
    if exists(&dir)? {
        for item in pending(root)? {
            if item["window"]["id"] == id
                || item["job"]
                    .as_str()
                    .is_some_and(|j| turn_ids.contains(j))
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
fn optional_file_digest(path: &Path, limit: u64, owner: bool) -> Result<Value> {
    if !exists(path)? {
        return Ok(Value::Null);
    }
    Ok(json!(crate::sha(&raw(path, limit, owner)?)))
}
fn review_state(root: &Path, db: &Connection, w: &Value) -> std::result::Result<String, &'static str> {
    let valid_ids = w["id"].as_str().is_some_and(job)
        && w["latest"].as_str().is_some_and(job)
        && w["target"].as_str().is_some_and(target)
        && w["grant"].as_str().is_some_and(key)
        && w["revision"].as_str().is_some_and(|v| hexid(v, 40));
    if !valid_ids || !has_table(db, "window_releases").unwrap_or(false) {
        return Err("UNAVAILABLE");
    }
    if !matches!(w["state"].as_str(), Some("failed" | "unknown")) {
        return Err("WINDOW_NOT_STOPPED");
    }
    if w["cleanup_due"] != 0 {
        return Err("CLEANUP_SCHEDULED");
    }
    let rows = release_rows(db, w).map_err(|_| "UNAVAILABLE")?;
    if rows.first().is_none_or(|row| row[0] != w["id"] || row[1] != "open")
        || rows.last().is_none_or(|row| row[0] != w["latest"])
    {
        return Err("UNAVAILABLE");
    }
    let mut turn_ids = BTreeSet::new();
    let mut evidence = Vec::with_capacity(rows.len());
    let desktop_dir = root.join("private/desktop");
    let has_desktop = exists(&desktop_dir).map_err(|_| "UNAVAILABLE")?;
    for row in &rows {
        let Some(id) = row[0].as_str().filter(|v| job(v)) else {
            return Err("UNAVAILABLE");
        };
        let Some(state) = row[5].as_str() else {
            return Err("UNAVAILABLE");
        };
        let code = row[6].as_str().unwrap_or("");
        if matches!(state, "accepted" | "dispatching" | "running" | "needs_decision")
            || matches!(code, "CELL_INPUT_REQUIRED" | "CELL_CHECK_REQUIRED")
        {
            return Err("JOB_ACTIVE");
        }
        turn_ids.insert(id.to_owned());
        let log_digest = if has_desktop {
            optional_file_digest(&desktop_dir.join(format!("log-{id}.jsonl")), 4 * 1024 * 1024, true)
                .map_err(|_| "UNAVAILABLE")?
        } else {
            Value::Null
        };
        let report_digest =
            optional_file_digest(&root.join(format!("in/report-{id}.json")), 8 * 1024 * 1024, false)
                .map_err(|_| "UNAVAILABLE")?;
        let delivery_digest = optional_file_digest(
            &root.join(format!("in/delivery-{id}.json")),
            4 * 1024 * 1024,
            false,
        )
        .map_err(|_| "UNAVAILABLE")?;
        evidence.push(json!([id, log_digest, report_digest, delivery_digest]));
    }
    if active_window_job(root, db, w, &turn_ids).map_err(|_| "UNAVAILABLE")? {
        return Err("JOB_ACTIVE");
    }
    let scope = elevated(db, w).map_err(|_| "UNAVAILABLE")?;
    Ok(digest(&json!(["release_v2", w, scope, rows, evidence])))
}
pub fn release_status(
    root: &Path,
    db: &Connection,
    w: &Value,
) -> std::result::Result<String, &'static str> {
    let Some(latest) = w["latest"].as_str() else {
        return Err("UNAVAILABLE");
    };
    let Some(actual) = lookup(db, latest).map_err(|_| "UNAVAILABLE")? else {
        return Err("UNAVAILABLE");
    };
    if ["id", "latest", "target", "revision", "grant"]
        .iter()
        .any(|&k| actual[k] != w[k])
    {
        return Err("UNAVAILABLE");
    }
    review_state(root, db, &actual)
}
pub fn release_review(root: &Path, db: &Connection, w: &Value, _record: &Value) -> Option<String> {
    release_status(root, db, w).ok()
}
fn clear_window_permits(root: &Path, w: &Value) -> Result<()> {
    let folder = root.join("private/desktop");
    if !exists(&folder)? {
        return Ok(());
    }
    private_dir(&folder, false)?;
    let key = window_key(s(&w["grant"])?, w);
    let prefix = format!("permit-{key}-");
    for entry in fs::read_dir(&folder)? {
        let name = entry?.file_name();
        if let Some(resource) = name
            .to_str()
            .and_then(|v| v.strip_prefix(&prefix))
            .and_then(|v| v.strip_suffix(".json"))
        {
            remember(root, &key, resource, Some(false))?;
        }
    }
    Ok(())
}
pub(super) fn release_unverified(root: &Path, r: &Value, _route: &Value) -> Result<()> {
    fresh(
        exact(
            r,
            &[
                "action", "id", "latest", "target", "revision", "grant", "review", "confirm",
            ],
        ) && r["confirm"] == true
            && r["action"] == "release_unverified"
            && job(s(&r["id"])?)
            && job(s(&r["latest"])?)
            && target(s(&r["target"])?)
            && hexid(s(&r["revision"])?, 40)
            && key(s(&r["grant"])?)
            && key(s(&r["review"])?),
    )?;
    let _lock = locked(root)?;
    let mut db = db_at(root, true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let w = lookup(&tx, s(&r["latest"])?)?.ok_or_else(|| anyhow!("STALE"))?;
    fresh(
        ["id", "latest", "target", "revision", "grant"]
            .iter()
            .all(|&k| r[k] == w[k]),
    )?;
    let review = match review_state(root, &tx, &w) {
        Ok(digest) => digest,
        Err("JOB_ACTIVE") => bail!("BUSY"),
        Err(_) => bail!("STALE"),
    };
    fresh(review == r["review"])?;
    tx.execute(
        "INSERT INTO window_releases VALUES(?,?,?,?,?,?,?)",
        params![
            s(&w["id"])?,
            s(&w["latest"])?,
            s(&w["grant"])?,
            s(&w["revision"])?,
            s(&w["target"])?,
            s(&r["review"])?,
            stamp()
        ],
    )?;
    fresh(
        tx.execute(
            "UPDATE test_windows SET state='released_unverified' WHERE id=? AND latest=? AND state IN ('failed','unknown') AND cleanup_due=0",
            params![s(&w["id"])?, s(&w["latest"])?],
        )? == 1,
    )?;
    tx.commit()?;
    let _ = clear_window_permits(root, &w);
    Ok(())
}
