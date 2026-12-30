//! Host-owned delegation: reconnect attempts to their work, never to a caller-selected thread.
use crate::*;
use mail::Host;
use rusqlite::{params, Connection};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[derive(Debug)]
struct Request<'a> {
    token: &'a str,
    intent: &'a str,
    pin: Option<&'a str>,
    action: Option<&'a str>,
    prior: Option<&'a str>,
    respond: bool,
}
fn parse(s: &str) -> Result<Request<'_>> {
    let parts = s.split(':').collect::<Vec<_>>();
    ensure!(
        parts.len() >= 3 && hex_id(parts[1], 64),
        "INVALID_DELEGATION"
    );
    let mut q = Request {
        token: parts[1],
        intent: parts[2],
        pin: parts.get(3).copied(),
        action: parts.get(4).copied(),
        prior: parts.get(5).copied(),
        respond: parts[0] == "respond",
    };
    if q.respond {
        ensure!(parts.len() == 3 && uid(q.intent), "INVALID_DELEGATION");
        q.prior = Some(q.intent);
        q.intent = "";
    } else {
        ensure!(
            parts[0] == "delegate" && parts.len() <= 6 && matches!(q.intent, "deliver" | "inspect"),
            "INVALID_DELEGATION"
        );
        if let Some(pin) = q.pin {
            ensure!(hex_id(pin, 40) || hex_id(pin, 64), "INVALID_DELEGATION")
        }
        if let Some(action) = q.action {
            ensure!(
                q.pin.is_some_and(|p| hex_id(p, 40))
                    && match action {
                        "open" => q.prior.is_none(),
                        "close" | "continue" | "extend" => q.prior.is_some_and(uid),
                        _ => false,
                    },
                "INVALID_DELEGATION"
            );
        }
    }
    Ok(q)
}
/// A response that has not been dispatched must only settle its own pending question.
/// An expired letter from a stale session cannot cancel a different owner's work.
pub(crate) fn end_response(host: &Host, r: &Value, state: &str) -> Result<Option<String>> {
    if !matches!(state, "cancelled" | "expired")
        || r.get("previous").is_some()
        || r["context"].as_array().is_none_or(|a| a.len() != 1)
    {
        return Ok(None);
    }
    let Ok(q) = parse(string(r, "task")?) else {
        return Ok(None);
    };
    if !q.respond {
        return Ok(None);
    }
    let parent = q.prior.context("NO_PARENT")?;
    let db = &host.db;
    if !db::exists(db,"SELECT 1 FROM jobs j JOIN agent_runs a ON j.id=a.job WHERE j.id=? AND j.code='CELL_INPUT_REQUIRED'
   AND a.grant_id=? AND json_extract(j.request,'$.target')=?",params![parent,q.token,string(r,"target")?])?{return Ok(None)}
    if let Some(w) = workflow::item(db, parent)? {
        if w["latest"] != parent
            || w["owner"] != "cell"
                && (w["owner"] != r["owner"]
                    || w["epoch"] != r["epoch"]
                    || w["id"] != r["work"]
                    || r["parent"] != parent)
        {
            return Ok(None);
        }
    }
    host.transition(
        parent,
        state,
        if state == "cancelled" {
            "RESPONSE_CANCELLED"
        } else {
            "RESPONSE_EXPIRED"
        },
        "dsh",
        None,
    )?;
    db.execute(
        "UPDATE host_messages SET settled=? WHERE job=? AND settled IS NULL",
        [&now(), parent],
    )?;
    Ok(Some(parent.to_owned()))
}
fn bind(host: &Host, r: &Value, q: &Request, c: &Value) -> Result<Value> {
    let db = &host.db;
    let id = string(r, "id")?;
    let dest = string(r, "target")?;
    let previous = db::one(db, "SELECT * FROM agent_runs WHERE job=?", [id])?;
    if let Some(row) = previous {
        ensure!(
            row["grant_id"] == q.token
                && workflow::item(db, id)?.is_some_and(|w| w["latest"] == id),
            "STALE_JOB"
        );
        return Ok(row);
    }
    let mut operation = q.intent.to_owned();
    let mut snapshot = None;
    let mut reply_to = None;
    let mut depth = 0;
    let _lock = grants::locked(&host.root)?;
    ensure!(
        digest(&grants::active(&host.root, &host.route)?[dest]) == q.token,
        "GRANT_UNAVAILABLE"
    );
    if q.respond {
        let prev = q.prior.context("NO_PARENT")?;
        reply_to = Some(prev);
        let parent=db::one(db,"SELECT a.*,j.code,j.request FROM agent_runs a JOIN jobs j ON a.job=j.id WHERE a.job=? AND a.grant_id=?",[prev,q.token])?.context("DELEGATION_DENIED")?;
        ensure!(
            parent["code"] == "CELL_INPUT_REQUIRED"
                && decode(string(&parent, "request")?.as_bytes())?["target"] == dest
                && r["context"].as_array().is_some_and(|a| a.len() == 1)
                && !host.cancelled(prev)?,
            "STALE_QUESTION"
        );
        depth = parent["depth"].as_i64().context("BAD_DEPTH")? + 1;
        operation = string(&parent, "intent")?.to_owned();
        snapshot = Some(string(&parent, "snapshot")?.to_owned());
    } else {
        if c["production"] == true {
            ensure!(
                q.pin.is_some_and(|s| hex_id(s, 40)),
                "REVISION_REQUIRED"
            );
            ensure!(q.action.is_none(), "DELEGATION_DENIED");
        }
        ensure!(
            match c["input"].as_str() {
                Some("git") => q.pin.is_none_or(|s| hex_id(s, 40)),
                Some("cell") => q.pin.is_some_and(|s| hex_id(s, 64)),
                _ => q.pin.is_none(),
            },
            "INVALID_DELEGATION"
        );
        ensure!(
            q.intent != "deliver" || c["scope"] == "deliver",
            "DELEGATION_DENIED"
        );
        if let Some(action) = q.action {
            ensure!(c["window"].is_object(), "DELEGATION_DENIED");
            if action != "open" {
                let w =
                    windows::lookup(db, q.prior.context("NO_PARENT")?)?.context("STALE_WINDOW")?;
                ensure!(
                    w["target"] == dest
                        && w["grant"] == q.token
                        && w["revision"] == q.pin.unwrap_or("")
                        && w["latest"] == q.prior.unwrap_or(""),
                    "STALE_WINDOW"
                );
            }
        } else if c.get("window").is_some() {
            ensure!(
                !windows::outstanding(db)?
                    .iter()
                    .any(|w| w["target"] == dest),
                "WINDOW_NOT_CLOSED"
            );
        }
    }
    let parent = q.prior.or_else(|| r["parent"].as_str());
    if let Some(p) = parent {
        ensure!(
            p != id && r.get("parent").is_none_or(|v| v == p),
            "STALE_PARENT"
        );
        if q.action.is_none() && !q.respond {
            // A revision after review has to be deliberate. Unknown effects require reconciliation.
            if db::exists(
                db,
                "SELECT 1 FROM jobs WHERE id=? AND code='AGENT_BLOCKED'",
                [p],
            )? {
                let review = workflow::offline_revision(db, &host.root, &host.route, p)?
                    .context("NOT_CONTINUABLE")?;
                ensure!(
                    review["grant"] == q.token
                        && review["intent"] == q.intent
                        && review["target"] == dest,
                    "NOT_CONTINUABLE"
                );
            }
            ensure!(
                workflow::item(db, p)?.is_some_and(|w| matches!(
                    w["status"].as_str(),
                    Some("review" | "changes_requested")
                )),
                "NOT_CONTINUABLE"
            );
            ensure!(
                db::exists(
                    db,
                    "SELECT 1 FROM agent_runs WHERE job=? AND grant_id=?",
                    [p, q.token]
                )?,
                "GRANT_UNAVAILABLE"
            );
        }
        if let Some(w) = workflow::item(db, p)? {
            // A cleanup following a cancelled, never-started continuation may still
            // refer to the prior live window. Parentage stays explicit in window_turns.
            if q.action != Some("close") {
                ensure!(w["latest"] == p, "STALE_PARENT");
            }
            if r.get("owner").is_some() && w["owner"] != "cell" && q.action != Some("close") {
                ensure!(r["owner"] == w["owner"], "STALE_OWNER");
            }
        }
    }
    let tx = db::write(db)?;
    if c["production"] == true {
        ensure!(
            !db::exists(
                &tx,
                "SELECT 1 FROM jobs j JOIN agent_runs a ON a.job=j.id
                 WHERE j.id<>?1 AND (?2 IS NULL OR j.id<>?2)
                   AND json_extract(j.request,'$.target')=?3
                   AND (j.state IN ('accepted','dispatching','running','needs_decision')
                        OR j.code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED'))",
                params![id, reply_to, dest],
            )?,
            "PRODUCTION_BUSY"
        );
    }
    if let Some(action) = q.action {
        windows::claim_within(
            &tx,
            windows::Claim {
                job: id,
                config: c,
                token: q.token,
                revision: q.pin.context("MISSING_PIN")?,
                action,
                parent: q.prior,
            },
        )
        .context("DELEGATION_DENIED")?;
    }
    let work_parent = if q.action == Some("close") {
        parent
            .map(|p| {
                workflow::item(&tx, p).map(|w| {
                    w.and_then(|w| w["latest"].as_str().map(str::to_owned))
                        .unwrap_or_else(|| p.to_owned())
                })
            })
            .transpose()?
    } else {
        parent.map(str::to_owned)
    };
    workflow::attach(
        &tx,
        r,
        work_parent.as_deref(),
        if q.respond {
            "cell_reply"
        } else {
            q.action.unwrap_or("delegate")
        },
    )?;
    if work_parent.is_some() {
        workflow::transition(&tx, id, "accepted", "ACCEPTED", &now())?;
    }
    tx.execute(
        "INSERT INTO agent_runs(job,grant_id,parent,depth,intent,snapshot) VALUES(?,?,?,?,?,?)",
        params![id, q.token, reply_to, depth, operation, snapshot],
    )?;
    tx.execute(
        "INSERT INTO execution(job,mode) VALUES(?,'host-agent')",
        [id],
    )?;
    if let Some(prev) = reply_to {
        windows::resume_question(&tx, prev, id, q.token)?;
        tx.execute("INSERT INTO work_answers VALUES(?,?)", [prev, id])?;
        tx.execute(
            "UPDATE host_messages SET reply=?,settled=? WHERE job=? AND reply IS NULL",
            [id, &now(), prev],
        )?;
        host.transition(
            prev,
            "blocked",
            "CELL_RESPONDED",
            "dsh",
            Some(&json!({"continuation":id}).to_string()),
        )?;
    }
    tx.commit()?;
    if work_parent.is_some() {
        host.publish_family(id)?;
    }
    db::one(db, "SELECT * FROM agent_runs WHERE job=?", [id])?.context("BIND_FAILED")
}
fn input(db: &Connection, row: &Value, r: &Value, c: &Value) -> Result<(Value, Option<String>)> {
    let mut original = r.clone();
    let mut cursor = row.clone();
    let mut turns = vec![];
    let mut choice = None;
    loop {
        let id = string(&cursor, "job")?;
        if choice.is_none() {
            choice=db::text(db,"SELECT choice FROM product_decisions p JOIN events e ON p.job=e.job AND p.seq=e.seq WHERE p.job=? AND e.code='ROADMAP_REQUIRED' ORDER BY e.seq DESC LIMIT 1",[id])?;
        }
        let Some(p) = cursor["parent"].as_str() else {
            break;
        };
        let question = db::text(db, "SELECT summary FROM agent_questions WHERE job=?", [p])?
            .context("NO_QUESTION")?;
        if turns.len() < 6 {
            turns.push(json!({"question":question,"reply":original["context"][0]}));
        }
        let prior_depth = cursor["depth"].as_i64().context("BAD_DEPTH")?;
        cursor = db::one(
            db,
            "SELECT a.*,j.request FROM agent_runs a JOIN jobs j ON a.job=j.id WHERE a.job=?",
            [p],
        )?
        .context("NO_PARENT")?;
        ensure!(
            cursor["depth"].as_i64() == Some(prior_depth - 1),
            "INVALID_ANCESTRY"
        );
        original = decode(string(&cursor, "request")?.as_bytes())?;
    }
    let first = parse(string(&original, "task")?)?;
    let ctx = original["context"].as_array().context("MISSING_CONTEXT")?;
    let mut data = json!({"project":c["project"],"scope":c["scope"],"brief":c["brief"],"intent":row["intent"],"task":ctx[0],"context":&ctx[1..]});
    if !turns.is_empty() {
        data["cell_reply"] = turns[0]["reply"].clone();
        if turns.len() > 1 {
            data["prior_reply"] = turns[1]["reply"].clone();
        }
        data["questions"] = json!(turns
            .iter()
            .take(6)
            .rev()
            .map(|t| t["question"].clone())
            .collect::<Vec<_>>());
    }
    if let Some(choice) = choice {
        data["product_choice"] = choice.into();
    }
    let job = string(row, "job")?;
    if let Some(code)=db::text(db,"SELECT e.code FROM events e JOIN resolutions s ON e.job=s.job AND e.seq=s.seq WHERE s.consumed=1 AND e.job=? AND e.state='needs_decision' ORDER BY e.seq DESC LIMIT 1",[job])?{data["resolved"]=code.into();}
    if let Some(w) = workflow::item(db, job)? {
        let prior=db::rows(db,"SELECT j.id,j.code,j.state,s.revision,
   (SELECT detail FROM work_log l WHERE l.job=j.id AND kind IN ('changes_requested','accepted_result') ORDER BY l.seq DESC LIMIT 1) AS review
   FROM work_jobs a JOIN jobs j ON j.id=a.job LEFT JOIN source_pins s ON j.id=s.job
   WHERE a.work_id=? AND j.id<>? ORDER BY a.rowid DESC LIMIT 6",[string(&w,"id")?,job])?;
        if !prior.is_empty() || w["goal"] != data["task"] {
            data["prior_turns"] = json!([{"original_goal":w["goal"],"original_criteria":decode(string(&w,"criteria")?.as_bytes())?,"prior_attempts_newest_first":prior}]);
        }
    }
    Ok((data, first.pin.map(str::to_owned)))
}
fn home(root: &Path, c: &Value, token: &str) -> Result<PathBuf> {
    let mut dir = root.join("private");
    for part in ["agents", string(c, "project")?, token] {
        dir = dir.join(part);
        mkdir(&dir)?;
    }
    for part in ["tools", "skills", "experience"] {
        mkdir(&dir.join(part))?;
    }
    Ok(dir)
}
fn backup_dir(root: &Path, c: &Value) -> Result<PathBuf> {
    let mut dir = root.join("private");
    for part in ["backups", string(c, "project")?, string(c, "target")?] {
        dir = dir.join(part);
        mkdir(&dir)?;
    }
    Ok(dir)
}
fn assert_source(project: &Path, files: &grants::Files) -> Result<()> {
    private(project)?;
    ensure!(project.canonicalize()? == project, "PROJECT_CHANGED");
    for (name, data) in files {
        let path = project.join(name);
        ensure!(
            path.canonicalize()? == path && read_file(&path, data.len())? == *data,
            "PROJECT_CHANGED"
        );
    }
    Ok(())
}
fn text_limit(value: &str, bytes: usize) -> &str {
    let mut end = bytes.min(value.len());
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    &value[..end]
}
fn encode(e: &mut Value) -> Result<String> {
    let raw = e.to_string();
    if raw.len() > 2048 {
        let summary = string(e, "summary")?;
        e["summary"] = if summary.len() + 2000 > raw.len() {
            text_limit(summary, summary.len() + 2000 - raw.len()).to_owned()
        } else {
            "See report.".to_string()
        }
        .into();
    }
    ensure!(e.to_string().len() <= 2048, "EVIDENCE_LIMIT");
    Ok(e.to_string())
}
fn make_question(host: &Host, job: &str, text: &str, details: &mut Value) -> Result<()> {
    let w = workflow::item(&host.db, job)?.context("MISSING_WORK")?;
    let recipient = string(&w, "owner")?;
    let r = encode(details)?;
    let tx = db::write(&host.db)?;
    tx.execute(
        "INSERT INTO agent_questions(job,summary) VALUES(?,?)",
        [job, text],
    )?;
    tx.execute(
        "INSERT INTO host_messages(id,work_id,job,recipient,question,issued) VALUES(?,?,?,?,?,?)",
        params![new_id(), string(&w, "id")?, job, recipient, text, now()],
    )?;
    host.transition(job, "blocked", "CELL_INPUT_REQUIRED", "dsh", Some(&r))?;
    tx.commit()?;
    host.publish(job)?;
    Ok(())
}
pub fn dispatch(host: &Host, r: &Value) -> Result<()> {
    host.phase("authorize_target");
    let db = &host.db;
    let root = host.root.as_path();
    let job = string(r, "id")?;
    let target = string(r, "target")?;
    let q = parse(string(r, "task")?)?;
    ensure!(
        r.get("previous").is_none() && r["context"].as_array().is_some_and(|ctx| !ctx.is_empty()),
        "INVALID_DELEGATION"
    );
    let record = grants::active(root, &host.route)?[target].clone();
    ensure!(
        record.is_object() && digest(&record) == q.token,
        "GRANT_UNAVAILABLE"
    );
    let c = &record["config"];
    let bound = bind(host, r, &q, c)?;
    let w = windows::lookup(db, job)?;
    if let Some(action) = q.action {
        ensure!(
            w.as_ref().is_some_and(|win| win["latest"] == job
                && win["action"] == action
                && win["grant"] == q.token),
            "STALE_WINDOW"
        );
    }
    let close = w.as_ref().is_some_and(|w| w["action"] == "close");
    let work_item = workflow::item(db, job)?.context("NO_WORK")?;
    ensure!(work_item["latest"] == job, "STALE_JOB");
    let remaining = workflow::remaining(&work_item, chrono::Utc::now().timestamp())?;
    if !close && remaining == 0 {
        return host.change(job, "needs_decision", "BUDGET_REQUIRED", "host", None);
    }
    let (mut data, pin) = input(db, &bound, r, c)?;
    let mut last_check = Instant::now() - Duration::from_secs(2);
    let mut tick = |code: &str| -> Result<()> {
        if !code.is_empty() || last_check.elapsed() >= Duration::from_millis(300) {
            last_check = Instant::now();
            host.check(job)?;
            recovery::heartbeat(db, job)?;
            ensure!(
                grants::active(root, &host.route)?[target] == record,
                "GRANT_UNAVAILABLE"
            );
            if !close
                && w.as_ref()
                    .and_then(|w| w["expires_at"].as_str())
                    .is_some_and(|end| end <= now().as_str())
            {
                bail!("WINDOW_EXPIRED")
            }
        }
        if !code.is_empty() {
            if matches!(code, "WAITING_TOKEN" | "WAITING_TOOL" | "WAITING_CODEX") {
                workflow::pause(db, job, chrono::Utc::now().timestamp())?;
            }
            if code == "HOST_CONTINUING"
                && !close
                && db::exists(
                    db,
                    "SELECT 1 FROM jobs WHERE id=? AND state='running'",
                    [job],
                )?
            {
                workflow::begin(db, job, chrono::Utc::now().timestamp())?;
            }
            host.progress(job, code)?;
        }
        Ok(())
    };
    host.phase("verify_source");
    let tmp = scratch()?;
    let project = tmp.path().join("project");
    let output = tmp.path().join("output");
    mkdir(&output)?;
    let mut bundle = None;
    let (files, meta) = if c["input"] == "git" {
        let previous = db::text(
            db,
            "SELECT revision FROM source_pins WHERE job=?1 OR job=?2 ORDER BY job=?1 DESC LIMIT 1",
            params![job, bound["parent"].as_str()],
        )?;
        if !bound["snapshot"].is_null() {
            ensure!(
                previous.is_some() && pin.as_ref().is_none_or(|p| Some(p) == previous.as_ref()),
                "PROJECT_CHANGED"
            );
        }
        let requested = previous.as_deref().or(pin.as_deref());
        let cache = w
            .as_ref()
            .map(|win| windows::base(root, win).map(|p| p.join("source")))
            .transpose()?;
        if w.as_ref()
            .is_some_and(|w| w["action"] != "open" || !bound["snapshot"].is_null())
        {
            ensure!(
                cache
                    .as_ref()
                    .is_some_and(|p| p.try_exists().unwrap_or(false)),
                "PROJECT_UNAVAILABLE"
            );
        }
        let (f, meta) = source::acquire(c, requested, &project, cache.as_deref(), &mut || tick(""))
            .context("PROJECT_UNAVAILABLE")?;
        if let Some(rev) = requested {
            ensure!(meta["revision"] == rev, "PROJECT_CHANGED");
        }
        let mut source = meta.clone();
        source.as_object_mut().unwrap().remove("executable");
        data["source"] = source;
        (f, meta)
    } else {
        bundle = pin;
        let files = grants::candidate(root, c, bundle.as_deref()).context("PROJECT_UNAVAILABLE")?;
        grants::stage(&project, &files, &Value::Null)?;
        (files, Value::Null)
    };
    let snapshot = grants::fingerprint(&files);
    ensure!(
        bound["snapshot"].is_null() || bound["snapshot"] == snapshot,
        "PROJECT_CHANGED"
    );
    let manifest = grants::manifest(&files, &meta);
    {
        let tx = db::write(db)?;
        if let Some(rev) = meta["revision"].as_str() {
            tx.execute("INSERT OR IGNORE INTO source_pins VALUES(?,?)", [job, rev])?;
        }
        tx.execute(
            "UPDATE agent_runs SET snapshot=? WHERE job=?",
            [&snapshot, job],
        )?;
        tx.execute(
            "INSERT OR IGNORE INTO snapshot_modes VALUES(?,?)",
            [job, &manifest.to_string()],
        )?;
        tx.commit()?;
    }
    tick("")?;
    host.phase("decision");
    if c["runtime"] == "host-cli" && c.get("desktop").is_some() {
        let allowed = consent::preflight(root, db, r, q.token, c, &data, &meta)
            .context("APPROVAL_INVALID")?;
        match allowed {
            None => return host.change(job, "accepted", "AWAITING_APPROVAL", "host", None),
            Some(false) => return host.change(job, "blocked", "APPROVAL_DENIED", "host", None),
            Some(true) => {}
        }
        host.phase("credentials");
        let mut session = consent::Session::new(root, job, q.token, c)?;
        match session.check_before_dispatch(&mut tick) {
            Ok(true) => {}
            Ok(false) => return host.change(job, "blocked", "APPROVAL_DENIED", "host", None),
            Err(error) if matches!(consent::safe_code(&error), "CLI_CHANGED" | "OP_CLI") => {
                let code = consent::safe_code(&error);
                if code == "CLI_CHANGED" {
                    host.phase("tool_bindings");
                }
                host.failed(job, &error)?;
                return host.change(job, "blocked", code, "host", None);
            }
            Err(error) => return Err(error),
        }
    }
    let settings = host.settings(job)?;
    let mut req = json!({"binary":host.route["binary"],"id":job,"work_id":work_item["id"],"target":target,
   "grant":q.token,"config":c,"data":data,"settings":settings,"manifest":manifest,"snapshot":snapshot,
   "remaining_seconds":if close{settings["minutes"].as_i64().unwrap_or(120)*60}else{remaining}});
    if let Some(w) = &w {
        req["window"] = windows::context(root, db, w)?;
    }
    if c["runtime"] == "host-cli" {
        req["agent_home"] = json!(home(root, c, q.token)?);
        if c["production"] == true {
            req["backup_dir"] = json!(backup_dir(root, c)?);
        }
    }
    host.phase("start_agent");
    host.fence(job, "host-agent")?;
    if !close {
        req["remaining_seconds"] = workflow::remaining(
            &workflow::item(db, job)?.context("NO_WORK")?,
            chrono::Utc::now().timestamp(),
        )?
        .into();
    }
    host.phase("agent_runtime");
    let mut verdict = runtime::run(root, db, tmp.path(), &req, &mut tick)?;
    host.check(job)?;
    host.phase("validate_agent_evidence");
    ensure!(
        db::exists(
            db,
            "SELECT 1 FROM events WHERE job=? AND code='OPERATOR_STARTED'",
            [job]
        )?,
        "MISSING_START"
    );
    let mut status = string(&verdict, "outcome")?.to_owned();
    ensure!(
        matches!(
            status.as_str(),
            "done" | "blocked" | "needs_cell" | "needs_auth" | "needs_decision"
        ),
        "INVALID_OUTCOME"
    );
    let summary = string(&verdict, "summary")?;
    ensure!(
        valid_text(summary) && !sensitive(summary) && summary.len() <= 1100,
        "UNSAFE_SUMMARY"
    );
    let mut summary = summary.to_string();
    let calls = verdict["commands"].as_i64().context("COMMAND_TOTAL")?;
    ensure!(
        (0..=10000).contains(&calls) && hex_id(string(&verdict, "trace")?, 64),
        "TRACE_INVALID"
    );
    db.execute(
        "UPDATE agent_runs SET calls=?,trace=? WHERE job=?",
        params![calls, string(&verdict, "trace")?, job],
    )?;
    if let Err(e) = assert_source(&project, &files) {
        host.failed(job, &e)?;
        status = "blocked".into();
        summary =
            "Tracked source changed after dispatch. The returned work cannot be accepted.".into();
    }
    let mut details = json!({"target":target,"grant":q.token,"project":c["project"],"intent":bound["intent"],"runtime":c["runtime"],
   "snapshot":snapshot,"commands":calls,"trace":verdict["trace"],"summary":summary});
    if let Some(key) = bundle.as_deref() {
        details["bundle"] = key.into();
    }
    if meta.is_object() {
        for k in ["revision", "tree"] {
            details[k] = meta[k].clone();
        }
    }
    if c["runtime"] != "macos" {
        details["cleanup"] = if w.is_some() && (!close || status != "done") {
            "workspace_removed"
        } else {
            "removed"
        }
        .into();
    }
    if close
        && status == "needs_cell"
        && db::exists(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_recovery_access'",
            [],
        )?
        && db::exists(
            db,
            "SELECT 1 FROM window_recovery_access WHERE job=?",
            [job],
        )?
    {
        status = "blocked".to_string();
    }
    let mut artifact = None;
    let mut partial_returned = None;
    if status == "done" {
        if calls == 0
            || !verdict["steps"]
                .as_array()
                .and_then(|s| s.last())
                .is_some_and(|s| s["verified"] == true && s["exit"] == 0)
        {
            status = "blocked".into();
            summary = "The final verification command was not observed.".into();
        } else if bound["intent"] == "deliver" {
            match grants::snapshot(&output, true) {
                Ok(files) => {
                    let attachment = grants::artifact(&files)?;
                    details["artifact"] = grants::fingerprint(&files).into();
                    if c["share"] == "cell" {
                        details["returned"] = digest(&attachment).into();
                    }
                    artifact = Some(files);
                }
                Err(e) => {
                    host.failed(job, &e)?;
                    status = "blocked".into();
                    summary = "Output validation failed. See the execution report.".to_owned();
                }
            }
        }
    }
    if status == "blocked"
        && c["share"] == "cell"
        && bound["intent"] == "deliver"
        && verdict["checked_output"].is_string()
    {
        if let Ok(files) = grants::snapshot(&output, true) {
            let hash = digest(&grants::artifact(&files)?);
            if verdict["checked_output"] == hash {
                partial_returned = Some(hash);
                artifact = Some(files);
            }
        }
    }
    tmp.close().context("WORKSPACE_CLEANUP_FAILED")?;
    if c["runtime"] == "host-cli" {
        host.progress(job, "HOST_WORKSPACE_REMOVED")?;
    }
    let _lock = grants::locked(root)?;
    ensure!(
        grants::active(root, &host.route)?[target] == record,
        "GRANT_UNAVAILABLE"
    );
    if meta.is_null() {
        ensure!(
            grants::candidate(root, c, bundle.as_deref())? == files,
            "PROJECT_CHANGED"
        );
    }
    verdict["outcome"] = status.clone().into();
    details["summary"] = summary.clone().into();
    if status != "done" && w.is_some() {
        details["cleanup"] = "workspace_removed".into();
    }
    match status.as_str() {
        "needs_auth" | "needs_decision" => {
            return host.change(
                job,
                "needs_decision",
                if status == "needs_auth" {
                    "HOST_AUTH_REQUIRED"
                } else {
                    "ROADMAP_REQUIRED"
                },
                "host",
                Some(&summary),
            )
        }
        "needs_cell" => {
            if work_item["owner"] == "cell" && bound["depth"].as_i64().unwrap_or_default() >= 2 {
                return host.change(job, "blocked", "CELL_INPUT_LIMIT", "dsh", Some(&summary));
            }
            return make_question(host, job, &summary, &mut details);
        }
        "blocked" if c["report"] != true || calls == 0 => {
            return host.change(job, "blocked", "AGENT_BLOCKED", "host", Some(&summary))
        }
        _ => {}
    }
    host.phase("publish_evidence");
    if let Some(out) = artifact {
        grants::save(root, job, &out, status != "done")?;
        if status == "done" {
            db.execute(
                "UPDATE agent_runs SET artifact=? WHERE job=?",
                params![string(&details, "artifact")?, job],
            )?;
        }
    }
    if c["report"] == true {
        details["report"] =
            runtime::publish(root, &req, &verdict, &details, partial_returned.as_deref())?.into();
    }
    let encoded = encode(&mut details)?;
    if status != "done" {
        return host.change(job, "blocked", "AGENT_INCOMPLETE", "host", Some(&encoded));
    }
    host.phase("record_success");
    recovery::seal(db, job, &encoded, &verdict["deployment"])?;
    recovery::commit(host, job)
}
#[cfg(test)]
mod lifecycle;
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_cross_scope_and_command_injection() {
        let grant = "a".repeat(64);
        let commit = "b".repeat(40);
        assert!(parse(&format!("delegate:{grant}:inspect:{commit}:close")).is_err());
        assert!(parse(&format!(
            "delegate:{grant}:inspect:{commit}:open:{}",
            new_id()
        ))
        .is_err());
        assert!(parse(&format!("delegate:{grant}:run")).is_err());
        assert!(parse(&format!("delegate:{grant}:inspect:{commit}:open")).is_ok());
        assert!(parse(&format!("respond:{grant}:{}", new_id())).is_ok());
    }

    #[test]
    fn production_bind_requires_exact_revision_and_serializes_active_jobs() -> Result<()> {
        let tmp = scratch()?;
        let root = tmp.path();
        init(root)?;
        let repo = root.join("repo");
        mkdir(&repo)?;
        let route = json!({"binary":"/bin/true","hourly_limit":12,"targets":{}});
        write_json(&root.join("route.json"), &route)?;
        let cfg = json!({
            "target":"prod-ops","project":"sample","runtime":"host-cli","input":"git",
            "repository":repo,"ref":"refs/heads/main","scope":"deliver","report":true,
            "share":"cell","production":true,"brief":"Production backup, migration and deploy.",
            "desktop":{"review":"ask","mcp":false,"bindings":[]}
        });
        let record = json!({"generation":"0".repeat(64),"config":cfg});
        mkdir(&root.join("private/grants"))?;
        write_json(&root.join("private/grants/prod-ops.json"), &record)?;
        let token = digest(&record);
        let h = Host::open(root, Default::default(), true)?;
        let commit = "a".repeat(40);

        // Missing revision must fail with REVISION_REQUIRED.
        let no_rev_id = new_id();
        let no_rev = json!({
            "v":2,"id":no_rev_id,"target":"prod-ops",
            "task":format!("delegate:{token}:deliver"),
            "context":["Deploy without pin"],"created_at":now(),"expires_at":after(&now(), 600)?
        });
        h.db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','ACCEPTED',1,?)",
            params![no_rev_id, no_rev.to_string(), now()],
        )?;
        let err = bind(&h, &no_rev, &parse(string(&no_rev, "task")?)?, &cfg)
            .unwrap_err()
            .to_string();
        assert!(err.contains("REVISION_REQUIRED"), "got {err}");

        // First pinned production job binds cleanly.
        let j1 = new_id();
        let r1 = json!({
            "v":2,"id":j1,"target":"prod-ops",
            "task":format!("delegate:{token}:deliver:{commit}"),
            "context":["Deploy v0.2.5"],"created_at":now(),"expires_at":after(&now(), 600)?
        });
        h.db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','ACCEPTED',1,?)",
            params![j1, r1.to_string(), now()],
        )?;
        bind(&h, &r1, &parse(string(&r1, "task")?)?, &cfg)?;

        // Concurrent second production job on the same target must fail with PRODUCTION_BUSY.
        let j2 = new_id();
        let r2 = json!({
            "v":2,"id":j2,"target":"prod-ops",
            "task":format!("delegate:{token}:deliver:{commit}"),
            "context":["Concurrent deploy"],"created_at":now(),"expires_at":after(&now(), 600)?
        });
        h.db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','ACCEPTED',1,?)",
            params![j2, r2.to_string(), now()],
        )?;
        let busy = bind(&h, &r2, &parse(string(&r2, "task")?)?, &cfg)
            .unwrap_err()
            .to_string();
        assert!(busy.contains("PRODUCTION_BUSY"), "got {busy}");

        // A technical CELL_INPUT_REQUIRED reply to j1 is allowed while j1 waits on Cell.
        h.db.execute(
            "UPDATE jobs SET state='blocked',code='CELL_INPUT_REQUIRED' WHERE id=?",
            [&j1],
        )?;
        h.db.execute(
            "UPDATE agent_runs SET snapshot=? WHERE job=?",
            [&"b".repeat(64), &j1],
        )?;
        let reply_id = new_id();
        let reply = json!({
            "v":2,"id":reply_id,"target":"prod-ops",
            "task":format!("respond:{token}:{j1}"),
            "context":["Confirmed backup digest"],"created_at":now(),"expires_at":after(&now(), 600)?
        });
        h.db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','ACCEPTED',1,?)",
            params![reply_id, reply.to_string(), now()],
        )?;
        bind(&h, &reply, &parse(string(&reply, "task")?)?, &cfg)?;
        assert!(backup_dir(root, &cfg)?.is_dir());
        Ok(())
    }
}
