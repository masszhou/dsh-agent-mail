//! Private App JSON interface. Nothing in this module is a Cell action.
use super::*;
use crate::{consent, grants, runtime, windows};
use runtime::settings;

const FRAME: usize = 131072;
const SNAPSHOT_LIMIT: usize = 300;

fn plain(text: &Value, n: usize) -> String {
    text.as_str()
        .unwrap_or("")
        .chars()
        .take(n)
        .map(|c| {
            if c != '\n'
                && (c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn merge(dest: &mut Value, fields: Value) -> Result<()> {
    dest.as_object_mut()
        .context("BAD_RESPONSE")?
        .extend(fields.as_object().context("BAD_RESPONSE")?.clone());
    Ok(())
}

fn grant(root: &Path, target: &str, record: &Value) -> Result<Value> {
    let c = &record["config"];
    let mut item = grants::public(record);
    let list = |key: &str| c[key].as_array().cloned().unwrap_or_default();
    merge(
        &mut item,
        json!({
            "brief":plain(&c["brief"],4096),"managed":!c["preview_driver"].is_null(),
            "window_brief":c["window_brief"],"window_only":list("window_only"),"window_tools":c["window_tools"],
            "window_checks":list("window_checks"),"window_witnesses":list("window_witnesses"),
            "repository":plain(&c["repository"],4096),"tracking":plain(&c["tracking"],4096),
            "domain":plain(&c["preview_domain"],4096),"window":c["window"],
            "review":"legacy","remember":false,"bindings":[]
        }),
    )?;
    if c.get("desktop").is_some() {
        let token = item["id"].as_str().context("INVALID")?;
        let mut approval = consent::public(root, target, token)?;
        match consent::replacement::pending(root, token, c) {
            Ok(Some(packet)) => approval["candidate"] = packet,
            Ok(None) => {}
            Err(_) => approval["candidate_issue"] = json!(true),
        }
        merge(&mut item, approval)?;
    }
    Ok(item)
}

pub(super) fn work_item(db: &Connection, id: &str) -> Result<Option<Value>> {
    if !table(db, "work_items")? || !table(db, "work_jobs")? {
        return Ok(None);
    }
    let Some(w) = crate::workflow::item(db, id)? else {
        return Ok(None);
    };
    let turns: i64 = db.query_row(
        "SELECT COUNT(*) FROM work_jobs WHERE work_id=?",
        [w["id"].as_str().context("BAD_WORK")?],
        |r| r.get(0),
    )?;
    let now = chrono::Utc::now().timestamp();
    let elapsed = w["started"]
        .as_i64()
        .map(|n| now.saturating_sub(n).max(0))
        .unwrap_or_default();
    let spent = w["spent"]
        .as_i64()
        .context("BAD_WORK")?
        .saturating_add(elapsed);
    let budget = w["budget"].as_i64().context("BAD_WORK")?;
    Ok(Some(
        json!({"id":w["id"],"latest":w["latest"],"target":w["target"],
        "epoch":w["epoch"],"claimed":w["owner"]!="cell","status":w["status"],"goal":plain(&w["goal"],4096),
        "spent":spent,"budget":budget,"turns":turns,
        "updated":w["updated"],"recovery":w["recovery"]}),
    ))
}

fn job_records(
    db: &Connection,
    grants: &[Value],
    mut pinned: BTreeSet<String>,
) -> Result<Vec<Value>> {
    let pin = if table(db, "source_pins")? {
        "(SELECT revision FROM source_pins WHERE job=j.id)"
    } else {
        "NULL"
    };
    let (total, errors) = if table(db, "agent_checks")? {
        (
            "(SELECT COUNT(*) FROM agent_checks WHERE job=j.id)",
            "(SELECT COUNT(*) FROM agent_checks WHERE job=j.id AND exit<>0)",
        )
    } else {
        ("0", "0")
    };
    let live_meta = if table(db, "live_commands")? {
        "(SELECT COUNT(*) || ':' || COALESCE(SUM(CASE WHEN status='running' THEN 1 ELSE 0 END),0) || ':' || COALESCE(MAX(seq),0) FROM live_commands WHERE job=j.id)"
    } else {
        "''"
    };
    let live_total = if table(db, "live_commands")? {
        "(SELECT COUNT(*) FROM live_commands WHERE job=j.id)"
    } else {
        "0"
    };
    let sql=format!("SELECT j.id,j.request,j.result,j.state,j.code,j.updated,j.seq,{pin},
        (SELECT stamp FROM events WHERE job=j.id ORDER BY seq LIMIT 1),MAX({total},{live_total}),{errors},{live_meta}
        FROM jobs AS j ORDER BY CASE WHEN j.state IN ('running','dispatching','accepted','needs_decision') THEN 0
        WHEN j.code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED') THEN 1 ELSE 2 END,
        j.updated DESC,j.rowid DESC");
    let mut stmt = db.prepare(&sql)?;
    let mut rows = stmt.query([])?;
    let mut jobs = vec![];
    while let Some(row) = rows.next()? {
        let id: String = row.get(0)?;
        let state: String = row.get(3)?;
        let code: String = row.get(4)?;
        if jobs.len() >= SNAPSHOT_LIMIT
            && !matches!(code.as_str(), "CELL_INPUT_REQUIRED" | "CELL_CHECK_REQUIRED")
            && !matches!(
                state.as_str(),
                "dispatching" | "accepted" | "running" | "needs_decision"
            )
        {
            if pinned.is_empty() {
                break;
            }
            if !pinned.contains(&id) {
                continue;
            }
        }
        pinned.remove(&id);
        let req = crate::decode(row.get_ref(1)?.as_str()?.as_bytes())?;
        let result: String = row.get::<_, Option<String>>(2)?.unwrap_or_default();
        let data = serde_json::from_str::<Value>(&result).unwrap_or_default();
        let task = req["task"].as_str().unwrap_or("");
        let delegated = task.starts_with("delegate:") || task.starts_with("respond:");
        let grant_id = task.split(':').nth(1).unwrap_or("");
        let goal = if delegated {
            &req["context"][0]
        } else {
            &req["task"]
        };
        let project = data["project"]
            .as_str()
            .or_else(|| {
                grants
                    .iter()
                    .find(|g| g["id"] == grant_id && g["target"] == req["target"])
                    .and_then(|g| g["project"].as_str())
            })
            .unwrap_or("");
        let summary = if data.is_object() {
            plain(&data["summary"], 1500)
        } else {
            plain(&Value::String(result), 1500)
        };
        // The v2 ledger permits missing stamps until the first event.
        // Do not make an otherwise valid approval disappear or invent a date.
        let updated = row.get::<_, Option<String>>(5)?.unwrap_or_default();
        let started: String = row
            .get::<_, Option<String>>(8)?
            .unwrap_or_else(|| updated.clone());
        jobs.push(json!({
            "id":id,"target":req["target"],"project":project,"goal":plain(goal,4096),
            "state":state,"code":code,"seq":row.get::<_,i64>(6)?,"updated":updated,
            "started":started,"summary":summary,"revision":row.get::<_,Option<String>>(7)?.unwrap_or_default(),
            "steps":row.get::<_,i64>(9)?,"errors":row.get::<_,i64>(10)?,"live_seq":row.get::<_,Option<String>>(11)?.unwrap_or_default(),
            "trace":plain(&data["trace"],4096),
            "report":data["report"].is_string(),"delivery":data["returned"].is_string(),
            "work":work_item(db,&id)?
        }));
    }
    if table(db, "host_messages")? && table(db, "work_items")? && table(db, "work_jobs")? {
        let assignments = crate::db::rows(
            db,
            "SELECT h.id,h.recipient,h.issued,h.question,h.settled,h.reply,w.updated,w.status
             FROM host_messages h JOIN work_items w ON w.id=h.work_id
             WHERE h.id=h.job AND NOT EXISTS(SELECT 1 FROM jobs WHERE id=h.job)
             AND (h.settled IS NULL OR h.id IN (SELECT id FROM host_messages
                 WHERE job=id AND settled IS NOT NULL ORDER BY settled DESC, rowid DESC LIMIT ?))
             ORDER BY h.settled IS NOT NULL,w.updated DESC",
            [SNAPSHOT_LIMIT],
        )?;
        for item in assignments {
            let id = crate::string(&item, "id")?;
            let settled = item["settled"].is_string();
            jobs.push(json!({"id":id,"target":item["recipient"],"project":"",
                "goal":plain(&item["question"],2048),"started":item["issued"],"updated":item["updated"],
                "state":item["status"],"code":if settled{"CELL_REPLIED"}else{"HOST_DELEGATED"},
                "seq":if settled{2}else{1},"summary":plain(&item["reply"],1500),"revision":"",
                "steps":0,"errors":0,"trace":"","report":false,"delivery":false,
                "work":work_item(db,id)?,"host_request":true}));
        }
        // Keep actionable work at the top. Host-origin requests do not create
        // executable Host jobs and never get an approval or cancel button.
        jobs.sort_by_key(|j| {
            let priority = match j["state"].as_str() {
                Some("running" | "accepted" | "dispatching" | "needs_decision") => 0,
                Some("assigned") => 1,
                _ if matches!(
                    j["code"].as_str(),
                    Some("CELL_INPUT_REQUIRED" | "CELL_CHECK_REQUIRED")
                ) =>
                {
                    1
                }
                _ => 2,
            };
            (
                priority,
                std::cmp::Reverse(j["updated"].as_str().unwrap_or("").to_owned()),
            )
        });
    }
    Ok(jobs)
}

fn windows_info(
    root: &Path,
    db: &Connection,
    items: &mut [Value],
    pinned: &mut BTreeSet<String>,
) -> Result<Vec<Value>> {
    let mut active = vec![];
    if !table(db, "test_windows")? {
        return Ok(active);
    }
    for w in windows::outstanding(db)? {
        let uid = w["latest"].as_str().context("INVALID")?;
        let target = w["target"].as_str().context("INVALID")?;
        let id = w["grant"].as_str().context("INVALID")?;
        let mut view = json!({});
        for key in [
            "id",
            "target",
            "state",
            "latest",
            "expires_at",
            "hard_end",
            "grant",
            "revision",
        ] {
            view[key] = w[key].clone();
        }
        view["elevated"] = json!(windows::scope_choice(
            db,
            &w,
            if w["state"] == "closing" { uid } else { "" }
        )?);
        let was_ready = !w["proof"].is_null()
            || !w["expires_at"].is_null()
            || !w["hard_end"].is_null()
            || crate::db::exists(
                db,
                "SELECT 1 FROM window_turns WHERE root=? AND action IN ('open','continue','extend') AND evidence IS NOT NULL",
                [w["id"].as_str().context("INVALID")?],
            )?;
        view["was_ready"] = json!(was_ready);
        if matches!(w["state"].as_str(), Some("failed" | "unknown")) {
            pinned.insert(uid.to_owned());
            match consent::release_status(root, db, &w) {
                Ok(review) => view["releasable"] = json!(review),
                Err(blocker) => view["release_blocker"] = json!(blocker),
            }
        }
        if let Some(item) = items
            .iter_mut()
            .find(|item| item["id"] == id && item["target"] == target && !item["window"].is_null())
        {
            let key = consent::window_key(id, &w);
            item["window_task"] = json!(consent::remember(root, &key, "task", None)?);
            for binding in item["bindings"].as_array_mut().context("INVALID")? {
                let resource = format!("cli-{}", binding["alias"].as_str().context("INVALID")?);
                binding["window_tool"] = json!(consent::remember(root, &key, &resource, None)?);
            }
        }
        active.push(view);
    }
    Ok(active)
}

fn integrated(root: &Path) -> bool {
    root != default_root()
        || (root
            .join("bin/agent-mail")
            .symlink_metadata()
            .is_ok_and(|m| m.is_file() && m.uid() == uid() && m.mode() & 0o022 == 0)
            && installed_version(root) == VERSION)
}

fn installed_version(root: &Path) -> String {
    read(&root.join("bin/.version"), 64)
        .ok()
        .and_then(|v| String::from_utf8(v).ok())
        .map(|v| v.trim().to_owned())
        .unwrap_or_else(|| "local".to_owned())
}

fn snapshot(root: &Path, route: &Value) -> Result<Value> {
    let (records, enabled, issues) = grants::snapshot_records(root, route)?;
    let mut items = vec![];
    for (target, r) in records.as_object().context("INVALID")? {
        let mut item = grant(root, target, r)?;
        if enabled.get(target).is_none() {
            item["inactive_reason"] = json!("TOOL_MIGRATION");
        }
        items.push(item);
    }
    let desktop = root.join("private/desktop");
    let mut waiting = vec![];
    let mut cleanup = 0;
    if desktop.try_exists()? {
        private_dir(&desktop)?;
        waiting = consent::pending(root)?;
        cleanup = fs::read_dir(&desktop)?
            .filter_map(Result::ok)
            .map(|d| d.file_name().to_string_lossy().into_owned())
            .filter(|s| s.starts_with("delete-") && s.ends_with(".json"))
            .count();
    }
    let (jobs, active) = if let Some(db) = history(root)? {
        let mut pinned = waiting
            .iter()
            .filter_map(|w| w["job"].as_str().map(str::to_owned))
            .collect();
        let active = windows_info(root, &db, &mut items, &mut pinned)?;
        (job_records(&db, &items, pinned)?, active)
    } else {
        (vec![], vec![])
    };
    let mut cfg = settings::load(root)?;
    cfg["local"] = if root == default_root() {
        settings::local()
    } else {
        json!({})
    };
    cfg["defaults"] = settings::defaults();
    cfg["defaults"]["hourly"] = route["hourly_limit"].clone();
    let host_policy = runtime::policy_summary(root, route, &records, &items)?;
    Ok(json!({
        "codex":cfg,"online":monitor::held(root)?,"jobs":jobs,"grants":items,
        "pending":waiting,"windows":active,"cleanup":cleanup,"grant_issues":issues,
        "host_policy":host_policy,
        "version":installed_version(root),"integrated":integrated(root)
    }))
}

fn attachment(root: &Path, id: &str, checksum: &str, partial: bool) -> Value {
    let mut result = json!({"partial":partial,"verified":false,"files":[],"digest":checksum});
    let verify = || -> Result<Vec<Value>> {
        let raw = read(
            &root.join(format!("in/delivery-{id}.json")),
            4 * 1024 * 1024,
        )?;
        ensure!(sha(&raw) == checksum, "BAD_DIGEST");
        let body = crate::decode(&raw)?;
        let files = body.as_object().context("INVALID")?;
        ensure!((1..=32).contains(&files.len()), "INVALID");
        files.iter().map(|(name,data)| {
            let text=data.as_str().context("INVALID")?;
            Ok(json!({"name":plain(&json!(name),240),"size":text.len(),"preview":plain(data,4000)}))
        }).collect()
    };
    if let Ok(files) = verify() {
        result["verified"] = json!(true);
        result["files"] = json!(files);
    }
    result
}

fn apply_report(root: &Path, id: &str, info: &Value, result: &mut Value) -> Result<()> {
    let Some(checksum) = info["report"].as_str() else {
        return Ok(());
    };
    let raw = read(&root.join(format!("in/report-{id}.json")), 8 * 1024 * 1024)?;
    ensure!(sha(&raw) == checksum, "BAD_DIGEST");
    let report = crate::decode(&raw)?;
    ensure!(report["job"] == id, "BAD_DIGEST");
    let mut steps = vec![];
    if let Some(list) = report["steps"].as_array() {
        for step in list {
            steps.push(json!({
                "action":plain(&step["action"],4096),
                "program":plain(&step["program"],12000),
                "output":plain(&step["output"],12000),
                "exit":step["exit"].as_i64().context("INVALID")?,
                "digest":step["program_sha256"].as_str().context("INVALID")?
            }));
        }
    }
    result["steps"] = json!(steps);
    let partial = report["partial"] == true;
    if let Some(digest) = if partial {
        &report["partial_returned"]
    } else {
        &info["returned"]
    }
    .as_str()
    {
        result["attachment"] = attachment(root, id, digest, partial);
    }
    let mut deployment = vec![];
    let dep = &report["deployment"];
    for field in [
        "remote",
        "status",
        "tls_verified",
        "removed",
        "withdrawn_status",
        "post_delete_statuses",
        "ports_closed",
    ] {
        if let Some(v) = dep.get(field) {
            deployment.push(format!("{field} = {v}"));
        }
    }
    if dep["window"].is_object() {
        for field in ["id", "action", "expires_at"] {
            deployment.push(format!("window.{field} = {}", dep["window"][field]));
        }
    }
    result["deployment"] = json!(deployment);
    Ok(())
}

fn detail(root: &Path, id: &str) -> Result<Value> {
    ensure!(is_id(id), "INVALID");
    let db = history(root)?.context("NO_HISTORY")?;
    let request: Option<(String, Option<String>)> = db
        .query_row("SELECT request,result FROM jobs WHERE id=?", [id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    let Some((raw, result)) = request else {
        ensure!(
            table(&db, "host_messages")?
                && crate::db::exists(
                    &db,
                    "SELECT 1 FROM host_messages WHERE id=? AND job=id",
                    [id]
                )?,
            "NO_HISTORY"
        );
        let mut events = vec![];
        add_work_events(&db, id, &mut events)?;
        return Ok(json!({"id":id,"events":events,"steps":[],"deployment":[],"context":[]}));
    };
    let req = crate::decode(raw.as_bytes())?;
    let info = serde_json::from_str::<Value>(&result.unwrap_or_default()).unwrap_or_default();
    let task = req["task"].as_str().unwrap_or("");
    let skip = usize::from(task.starts_with("delegate:") || task.starts_with("respond:"));
    let context = req["context"]
        .as_array()
        .into_iter()
        .flatten()
        .skip(skip)
        .map(|s| plain(s, 4096))
        .collect::<Vec<_>>();
    let mut events = query(
        &db,
        "SELECT stamp,code FROM events WHERE job=? ORDER BY seq",
        [id],
        |r| Ok(json!({"stamp":r.get::<_,String>(0)?,"code":r.get::<_,String>(1)?})),
    )?;
    if root.join("private/desktop").is_dir() {
        for entry in consent::history(root, id)? {
            let position = entry["code"]
                .as_str()
                .filter(|s| s.starts_with("TASK_"))
                .and_then(|_| {
                    events.iter().position(|e| {
                        e["stamp"] == entry["stamp"]
                            && (e["code"] == "DISPATCHING" || e["code"] == "APPROVAL_DENIED")
                    })
                })
                .unwrap_or(events.len());
            events.insert(position, entry);
        }
    }
    add_work_events(&db, id, &mut events)?;
    events.sort_by(|a, b| a["stamp"].as_str().cmp(&b["stamp"].as_str()));
    let mut result = json!({"id":id,"events":events,"steps":[],"deployment":[],"context":context,"released_unverified":false});
    if table(&db, "agent_runs")? {
        let token: Option<String> = db
            .query_row("SELECT grant_id FROM agent_runs WHERE job=?", [id], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(t) = token.filter(|t| {
            t.len() == 64
                && t.bytes()
                    .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        }) {
            result["grant_id"] = json!(t);
        }
    }
    if table(&db, "codex_usage")? {
        let facts: Option<String> = db
            .query_row("SELECT facts FROM codex_usage WHERE job=?", [id], |r| {
                r.get(0)
            })
            .optional()?;
        if let Some(s) = facts {
            result["codex"] = crate::decode(s.as_bytes())?
        }
    }
    if table(&db, "test_windows")? {
        if let Some(w) = windows::lookup(&db, id)? {
            let released = w["state"] == "released_unverified";
            result["released_unverified"] = json!(released);
            if released && table(&db, "window_releases")? {
                if let Some(stamp) = crate::db::text(
                    &db,
                    "SELECT stamp FROM window_releases WHERE root=?",
                    [w["id"].as_str().context("INVALID")?],
                )? {
                    if let Some(list) = result["events"].as_array_mut() {
                        list.push(json!({"stamp":stamp,"code":"WINDOW_RELEASED_UNVERIFIED"}));
                        list.sort_by(|a, b| a["stamp"].as_str().cmp(&b["stamp"].as_str()));
                    }
                }
            }
            if w["grant"] == result["grant_id"] {
                result["window_elevated"] = json!(windows::scope_choice(&db, &w, id)?);
            }
        }
    }
    apply_report(root, id, &info, &mut result)?;
    if result["steps"].as_array().is_some_and(|s| s.is_empty()) && table(&db, "live_commands")? {
        let live_steps = query(
            &db,
            "SELECT action,status,program,output,exit,digest,started_at,elapsed_ms FROM live_commands WHERE job=? ORDER BY seq ASC",
            [id],
            |r| {
                let exit: Option<i64> = r.get(4)?;
                let elapsed: Option<i64> = r.get(7)?;
                Ok(json!({
                    "action": plain(&json!(r.get::<_, String>(0)?), 64),
                    "status": plain(&json!(r.get::<_, String>(1)?), 32),
                    "program": plain(&json!(r.get::<_, String>(2)?), 12000),
                    "output": plain(&json!(r.get::<_, String>(3)?), 12000),
                    "exit": exit.unwrap_or(-1),
                    "digest": r.get::<_, String>(5)?,
                    "started_at": r.get::<_, String>(6)?,
                    "elapsed_ms": elapsed
                }))
            },
        )?;
        if !live_steps.is_empty() {
            result["steps"] = json!(live_steps);
            result["live"] = json!(true);
        }
    }
    Ok(result)
}

fn add_work_events(db: &Connection, id: &str, events: &mut Vec<Value>) -> Result<()> {
    if table(db, "runtime_attempts")? {
        let attempt = runtime::attempt(db, id)?;
        // Never expose thread IDs, prompts, arbitrary process errors or local
        // checkpoint paths. Existing pre-upgrade records have no generation.
        if let (Some(n), Some(stamp)) = (attempt["generation"].as_i64(), attempt["stamp"].as_str())
        {
            let code = match attempt["phase"].as_str() {
                Some("armed") => "RUNTIME_ARMED",
                Some("settled") if attempt["reconciliation_required"] == false => {
                    "RUNTIME_TRACE_VERIFIED"
                }
                _ => "RUNTIME_UNCERTAIN",
            };
            events.push(json!({"stamp":stamp,"code":code,"generation":n}));
        }
    }
    if table(db, "work_log")? {
        for row in crate::db::rows(db,
            "SELECT kind, stamp, detail FROM work_log WHERE job=? AND kind IN
             ('accepted_result','changes_requested','OWNER_TRANSFERRED','HOST_DELEGATED','CELL_REPLIED')
             ORDER BY seq",[id])? {
            let code=crate::string(&row,"kind")?;
            let mut item=json!({"stamp":row["stamp"],"code":code});
            if matches!(code,"accepted_result"|"changes_requested") {
                let note=plain(&row["detail"],1500);
                if crate::valid_text(&note)&&!crate::sensitive(&note){
                    item["note"]=json!(note);
                }
            }
            events.push(item);
        }
    }
    if table(db, "phase_faults")? {
        for row in crate::db::rows(
            db,
            "SELECT phase,reason,stamp FROM phase_faults WHERE job=? ORDER BY seq",
            [id],
        )? {
            let mut item = json!({"stamp":row["stamp"],"code":"HOST_PHASE_FAULT"});
            if let (Some(phase), Some(reason)) = (row["phase"].as_str(), row["reason"].as_str()) {
                if [phase, reason].iter().all(|s| {
                    s.len() <= 96
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                }) {
                    item["note"] = json!(format!("{phase} · {reason}"));
                }
            }
            events.push(item);
        }
    }
    Ok(())
}

fn preferences(root: &Path, req: &Value, route: &Value) -> Result<Value> {
    let _guard = grants::locked(root)?;
    let mut cfg = settings::load(root)?;
    let values = req["values"].as_object().context("INVALID")?;
    if req["target"].is_null() {
        cfg["global"] = json!(values);
    } else {
        let name = req["target"].as_str().context("INVALID")?;
        let records = grants::records(root, route)?;
        let grant = records.get(name).context("STALE")?;
        ensure!(
            req["grant"].is_string() && grants::public(grant)["id"] == req["grant"],
            "STALE"
        );
        if values.is_empty() {
            cfg["projects"]
                .as_object_mut()
                .context("INVALID")?
                .remove(name);
        } else {
            cfg["projects"][name] = json!(values);
        }
    }
    ensure!(serde_json::to_vec(&cfg)?.len() <= 16384, "INVALID");
    settings::save(root, &cfg)?;
    Ok(json!({}))
}

fn action(root: &Path, req: &Value) -> Result<Value> {
    let command = req["action"].as_str().context("INVALID")?;
    inspect(root)?;
    if command == "detail" {
        return detail(root, req["id"].as_str().context("INVALID")?);
    }
    let route = crate::route(root)?;
    if command == "snapshot" {
        return snapshot(root, &route);
    }
    ensure!(integrated(root), "VERSION_MISMATCH");
    ensure!(!root.join("private/host-switch.json").try_exists()?, "BUSY");
    match command {
        "explain_request" => explain::request(root, req, &route),
        "models" => {
            Ok(json!({"models":runtime::models(route["binary"].as_str().context("INVALID")?)?}))
        }
        "preferences" => preferences(root, req, &route),
        "start" | "stop" => {
            service::launch(root, command)?;
            Ok(json!({}))
        }
        "resolve" | "cancel" => {
            let id = req["id"].as_str().filter(|s| is_id(s)).context("INVALID")?;
            let seq = req["seq"].as_i64().context("INVALID")?;
            let db = crate::db::connect(root)?;
            if command == "cancel" {
                ensure!(req["confirm"] == true, "INVALID");
                ensure!(db.execute("INSERT OR IGNORE INTO cancel SELECT id FROM jobs
                    WHERE id=? AND seq=? AND (state IN ('accepted','dispatching','running')
                    OR code IN ('CELL_CHECK_REQUIRED','CELL_INPUT_REQUIRED')
                    OR (state='needs_decision' AND code IN ('HOST_AUTH_REQUIRED','ROADMAP_REQUIRED','BUDGET_REQUIRED')))",
                    rusqlite::params![id,seq])?==1,"STALE");
            } else {
                let code: String = db
                    .query_row(
                        "SELECT code FROM jobs WHERE id=? AND seq=? AND state='needs_decision'",
                        rusqlite::params![id, seq],
                        |r| r.get(0),
                    )
                    .optional()?
                    .context("STALE")?;
                let choice = req["choice"].as_str().filter(|s| !s.trim().is_empty());
                if code == "BUDGET_REQUIRED" {
                    ensure!(
                        req["confirm"] == true
                            && matches!(choice, Some("1800" | "3600" | "7200" | "14400")),
                        "INVALID"
                    );
                }
                if code == "ROADMAP_REQUIRED" && table(&db, "agent_runs")? {
                    let managed: bool = db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM agent_runs WHERE job=?)",
                        [id],
                        |r| r.get(0),
                    )?;
                    ensure!(!managed || choice.is_some(), "INVALID");
                }
                crate::workflow::resolve(&db, id, seq, choice)?;
            }
            Ok(json!({}))
        }
        _ => consent::command(root, req, &route),
    }
}

pub(super) fn wire(root: &Path, input: impl Read) -> Result<Value> {
    let mut raw = zeroize::Zeroizing::new(Vec::new());
    input.take(FRAME as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() <= FRAME, "INVALID");
    let req = crate::decode(&raw)?;
    ensure!(req.is_object(), "INVALID");
    action(root, &req)
}

pub(super) fn stdio(root: &Path) -> Result<()> {
    match wire(root, io::stdin().lock()) {
        Ok(result) => {
            println!("{result}");
            Ok(())
        }
        Err(error) => {
            // The input can contain credentials. Never include a parser, path,
            // process, command, or database error in the public error string.
            let code = match error.to_string().as_str() {
                "INVALID" => "INVALID",
                "STALE" => "STALE",
                "BUSY" => "BUSY",
                "VERSION_MISMATCH" => "VERSION_MISMATCH",
                "BAD_DIGEST" => "BAD_DIGEST",
                "PENDING_WORK" => "PENDING_WORK",
                "WORK_CONTROL_UNCONFIRMED" => "WORK_CONTROL_UNCONFIRMED",
                "UNEXPECTED_SERVICE" => "UNEXPECTED_SERVICE",
                "EXPLAIN_FAILED" => "EXPLAIN_FAILED",
                "EXPLAIN_TIMEOUT" => "EXPLAIN_TIMEOUT",
                _ => consent::safe_code(&error),
            };
            println!("{}", json!({"failure":code}));
            std::process::exit(1)
        }
    }
}
