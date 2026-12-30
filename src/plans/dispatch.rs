//! Single-use manifest state machine and recovery. No sender input reaches a shell.
use super::*;

fn current(host: &Host, destination: &str, plan: &str) -> bool {
    active(&host.root, &host.route, &now())
        .is_ok_and(|records| records.get(destination).is_some_and(|r| digest(r) == plan))
}
/// Return false after closing a paused plan whose authority or Cell report expired.
/// Other work is left alone for the scheduler's own continuation checks.
pub fn available(host: &Host, id: &str) -> Result<bool> {
    let db = &host.db;
    let Some(row) = db::one(
        db,
        "SELECT j.request,j.code,p.plan FROM jobs j JOIN execution e ON e.job=j.id
   JOIN plan_runs p ON p.origin=j.id OR p.continuation=j.id
   WHERE j.id=? AND e.mode IN ('host-verify','host-release')",
        [id],
    )?
    else {
        return Ok(true);
    };
    let request = decode(string(&row, "request")?.as_bytes())?;
    let t = string(&request, "target")?;
    let plan = string(&row, "plan")?;
    if !current(host, t, plan) {
        host.change(id, "blocked", "PLAN_UNAVAILABLE", "host", None)?;
        return Ok(false);
    }
    if row["code"] == "CELL_CHECK_REQUIRED" {
        let key = |outcome: &str| digest(&json!([t, format!("report:{id}:{plan}:{outcome}"), []]));
        if let Some(state)=db::text(db,"SELECT state FROM jobs WHERE task_key IN (?,?) AND state IN ('cancelled','expired') ORDER BY rowid LIMIT 1",[key("passed"),key("failed")])?{
   host.change(id,&state,&format!("REPORT_{}",state.to_ascii_uppercase()),"dsh",None)?;
   return Ok(false)
  }
    }
    Ok(true)
}
fn report(host: &Host, req: &Value, parent: &str, plan: &str, summary: &Value) -> Result<bool> {
    let id = string(req, "id")?;
    // Reserve the writer before reading the parent. Waiting on a deferred
    // read-to-write upgrade bypasses SQLite's configured busy timeout.
    let tx = db::write(&host.db)?;
    let Some(previous)=db::one(&tx,"SELECT j.state,j.code,j.request,p.continuation FROM plan_runs p JOIN jobs j ON j.id=p.origin WHERE p.plan=? AND p.origin=?",[plan,parent])? else{return Ok(false)};
    let before = decode(string(&previous, "request")?.as_bytes())?;
    if previous["state"] != "blocked"
        || before["target"] != req["target"]
        || before["task"] != format!("run:{plan}")
    {
        return Ok(false);
    }
    if !previous["continuation"].is_null() {
        if previous["continuation"] != id || previous["code"] != "CELL_REPORTED" {
            return Ok(false);
        }
        workflow::attach(&tx, req, Some(parent), "report")?;
    } else {
        if previous["code"] != "CELL_CHECK_REQUIRED" || host.cancelled(parent)? {
            return Ok(false);
        }
        ensure!(
            tx.execute(
                "UPDATE plan_runs SET continuation=? WHERE plan=? AND continuation IS NULL",
                [id, plan]
            )? == 1,
            "STALE_REPORT"
        );
        let mut safe = summary.clone();
        safe["continuation"] = id.into();
        host.transition(
            parent,
            "blocked",
            "CELL_REPORTED",
            "dsh",
            Some(&safe.to_string()),
        )?;
        workflow::attach(&tx, req, Some(parent), "report")?;
    }
    tx.commit()?;
    host.publish(parent)?;
    Ok(true)
}

/// Install the execution mode before any pause. A crash here must never count as a
/// decision, so the subsequent hold check looks for an actual consumed resolution.
fn bind(host: &Host, id: &str, mode: &str) -> Result<()> {
    host.db.execute(
        "INSERT OR IGNORE INTO execution(job,mode) VALUES(?,?)",
        [id, mode],
    )?;
    Ok(())
}
pub fn dispatch(host: &Host, req: &Value) -> Result<()> {
    let id = string(req, "id")?;
    let t = string(req, "target")?;
    let task = string(req, "task")?;
    let db = &host.db;
    let reject = |code: &str| host.change(id, "rejected", code, "dsh", None);
    let blocked = |code: &str| host.change(id, "blocked", code, "host", None);
    if !req["context"].as_array().is_some_and(Vec::is_empty)
        || req.get("previous").is_some()
        || req.get("work").is_some()
    {
        return reject("PLAN_FORMAT");
    }
    let records = active(&host.root, &host.route, &now())?;
    let Some(record) = records.get(t) else {
        return reject("PLAN_UNAVAILABLE");
    };
    let plan = digest(record);
    let manifest = &record["manifest"];
    let mode = mode(manifest);
    if db::exists(
        db,
        "SELECT 1 FROM execution WHERE job=? AND mode!=?",
        [id, mode],
    )? {
        return reject("PLAN_MISMATCH");
    }
    let mut summary =
        json!({"target":t,"plan":plan,"project":manifest["project"],"revision":revision(manifest)});
    if task == format!("run:{plan}") {
        let tx = db.unchecked_transaction()?;
        tx.execute(
            "INSERT OR IGNORE INTO plan_runs(plan,origin) VALUES(?,?)",
            [&plan, id],
        )?;
        if !db::exists(
            &tx,
            "SELECT 1 FROM plan_runs WHERE plan=? AND origin=?",
            [&plan, id],
        )? {
            tx.rollback()?;
            return reject("PLAN_CONSUMED");
        }
        workflow::attach(&tx, req, None, "legacy")?;
        bind(host, id, mode)?;
        tx.commit()?;
        if !manifest["cell_check"].is_null() {
            summary["cell_check"] = manifest["cell_check"].clone();
            return host.change(
                id,
                "blocked",
                "CELL_CHECK_REQUIRED",
                "dsh",
                Some(&summary.to_string()),
            );
        }
    } else {
        let parts: Vec<_> = task.split(':').collect();
        let ["report", parent, p, outcome @ ("passed" | "failed")] = parts.as_slice() else {
            return reject("PLAN_MISMATCH");
        };
        if !uid(parent) || *p != plan || manifest["cell_check"].is_null() {
            return reject("PLAN_MISMATCH");
        }
        if !report(host, req, parent, &plan, &summary)? {
            return reject("REPORT_UNEXPECTED");
        }
        bind(host, id, mode)?;
        if *outcome == "failed" {
            return host.change(id, "blocked", "CELL_CHECK_FAILED", "dsh", None);
        }
    }
    if let Some(hold) = manifest.get("hold") {
        let code = if hold["kind"] == "auth" {
            "HOST_AUTH_REQUIRED"
        } else {
            "ROADMAP_REQUIRED"
        };
        // Only a prior locally resolved decision can clear this hold. A budget top-up
        // alone cannot do so, even if an accepted job survives an interrupted dispatch.
        if !db::exists(db,"SELECT 1 FROM resolutions r JOIN events e ON e.job=r.job AND e.seq=r.seq WHERE r.job=? AND r.consumed=1 AND e.code=?",[id,code])?&&
   !db::exists(db,"SELECT 1 FROM events WHERE job=? AND state='dispatching' AND code='DISPATCHING'",[id])?{
   return host.change(id,"needs_decision",code,"host",None)
  }
    }
    host.phase("plan_snapshot");
    let files = match snapshot(manifest) {
        Ok(raw) => raw,
        Err(e) => {
            host.failed(id, &e)?;
            return blocked("SNAPSHOT_MISMATCH");
        }
    };
    if !current(host, t, &plan) {
        return blocked("PLAN_UNAVAILABLE");
    }
    host.fence(id, mode)?;
    let mut poll = || -> Result<()> {
        host.check(id)?;
        ensure!(current(host, t, &plan), "PLAN_UNAVAILABLE");
        if let Some(w) = workflow::item(db, id)? {
            ensure!(
                workflow::remaining(&w, chrono::Utc::now().timestamp())? > 0,
                "TIME_BUDGET_EXHAUSTED"
            );
        }
        Ok(())
    };
    host.phase("plan_operator");
    let verdict = operator::run(host, id, manifest, &files, &mut poll)?;
    poll()?;
    match verdict.as_str() {
        "needs_auth" => {
            return host.change(id, "needs_decision", "HOST_AUTH_REQUIRED", "host", None)
        }
        "needs_decision" => {
            return host.change(id, "needs_decision", "ROADMAP_REQUIRED", "host", None)
        }
        "ready" => {}
        _ => return blocked("OPERATOR_BLOCKED"),
    }
    host.phase("plan_independent_check");
    host.change(id, "running", "HOST_CHECK_STARTED", "host", None)?;
    let gate = operator::gate(&files, string(manifest, "gate")?, &mut poll);
    let code = match gate {
        Ok(Some(exit)) => exit,
        Ok(None) => return blocked("CHECK_UNAVAILABLE"),
        Err(e) if e.to_string() == "CHECK_SPAWN" || e.to_string().starts_with("CHECK_START_") => {
            host.failed(id, &e)?;
            return blocked("CHECK_UNAVAILABLE");
        }
        Err(e) => return Err(e),
    };
    poll()?;
    db.execute(
        "UPDATE execution SET check_exit=? WHERE job=?",
        params![code, id],
    )?;
    if code != 0 {
        return blocked("HOST_CHECK_FAILED");
    }
    host.change(id, "running", "HOST_CHECK_PASSED", "host", None)?;
    let mut artifacts = Files::new();
    let mut pins = json!({});
    for entry in manifest["artifacts"].as_array().context("BAD_ARTIFACTS")? {
        let name = entry.as_str().context("ARTIFACT_NAME")?;
        artifacts.insert(
            name.to_owned(),
            files.get(name).context("ARTIFACT_MISSING")?.clone(),
        );
        pins[name] = manifest["files"][name].clone();
    }
    summary["artifact"] = digest(&pins).into();
    let _lock = grants::locked(&host.root)?;
    if !current(host, t, &plan) {
        return blocked("PLAN_UNAVAILABLE");
    }
    poll()?;
    let code = if mode == "host-release" {
        host.phase("plan_local_promotion");
        let dest = &manifest["promotion"];
        let tx = db.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO promotions VALUES(?,?,?,?)",
            params![id, dest.to_string(), pins.to_string(), summary.to_string()],
        )?;
        host.transition(id, "running", "PROMOTING", "host", None)?;
        tx.commit()?;
        host.publish(id)?;
        let result = promotion::promote(dest, &plan, &artifacts, &mut || poll().is_err())?;
        if !matches!(result, "PROMOTED" | "ALREADY_PROMOTED") {
            return blocked(result);
        }
        result
    } else {
        "HOST_VERIFIED"
    };
    host.change(id, "completed", code, "none", Some(&summary.to_string()))
}

pub fn reconcile(host: &Host, id: &str) -> Result<bool> {
    let db = &host.db;
    let Some(row)=db::one(db,"SELECT p.destination,p.pins,p.summary,e.mode,e.check_exit,j.state,j.request
   FROM promotions p LEFT JOIN jobs j ON p.job=j.id LEFT JOIN execution e ON e.job=p.job WHERE p.job=?",[id])? else{return Ok(false)};
    host.phase("plan_reconciliation");
    let summary = decode(string(&row, "summary")?.as_bytes())?;
    let pins = decode(string(&row, "pins")?.as_bytes())?;
    let config = decode(string(&row, "destination")?.as_bytes())?;
    let request = decode(string(&row, "request")?.as_bytes())?;
    let plan = string(&summary, "plan")?;
    ensure!(
        uid(id)
            && matches!(string(&row, "state")?, "running" | "unknown")
            && row["mode"] == "host-release"
            && row["check_exit"].as_i64() == Some(0),
        "UNPROVEN_RELEASE"
    );
    ensure!(
        keys(
            &summary,
            &["plan", "target", "revision", "project", "artifact"],
            &[]
        ) && summary["artifact"] == digest(&pins)
            && summary["target"] == request["target"]
            && request["id"] == id
            && target(string(&summary, "project")?)
            && target(string(&summary, "target")?),
        "BAD_RELEASE_EVIDENCE"
    );
    let rev = string(&summary, "revision")?;
    ensure!(hex_id(rev, 40) || hex_id(rev, 64), "BAD_RELEASE_REVISION");
    ensure!(
        db::exists(
            db,
            "SELECT 1 FROM plan_runs WHERE plan=? AND COALESCE(continuation,origin)=?",
            [plan, id]
        )?,
        "BAD_RELEASE_ORIGIN"
    );
    let _lock = grants::locked(&host.root)?;
    match promotion::reconcile(&config, plan, &pins)? {
        "PROMOTED" => host.change(
            id,
            "completed",
            "PROMOTED",
            "none",
            Some(&summary.to_string()),
        )?,
        "RELEASE_ROLLED_BACK" => host.change(id, "blocked", "RELEASE_ROLLED_BACK", "host", None)?,
        _ => bail!("UNCERTAIN_RELEASE"),
    }
    Ok(true)
}
