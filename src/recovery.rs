//! A second process may repair a projection or resume a proven unsent attempt.
//! A command that might have reached a tool is never replayed to infer its outcome.
use crate::*;
use mail::Host;
use rusqlite::{params, Connection};
use serde_json::json;

pub fn armed_for_dispatch(db: &Connection, id: &str) -> Result<()> {
    let epoch: i64 = db.query_row("SELECT seq FROM jobs WHERE id=?", [id], |r| r.get(0))?;
    db.execute(
        "INSERT OR REPLACE INTO dispatch_records(job,epoch,kind,heartbeat)
    VALUES(?,?,'operator',?)",
        params![id, epoch, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}
pub fn heartbeat(db: &Connection, id: &str) -> Result<()> {
    let now = chrono::Utc::now().timestamp();
    db.execute(
        "UPDATE dispatch_records SET heartbeat=?1 WHERE job=?2 AND heartbeat<=?1-5",
        params![now, id],
    )?;
    Ok(())
}
/// Record a validated receipt after all local checks, file persistence and teardown.
/// Separating this durable write from the public projection makes a kill at the
/// next transaction recoverable. Only the Host can create these rows.
pub fn seal(db: &Connection, id: &str, encoded: &str, proof: &Value) -> Result<()> {
    let sequence: i64 = db.query_row(
        "SELECT epoch FROM dispatch_records WHERE job=?",
        [id],
        |r| r.get(0),
    )?;
    let receipt = json!({"job":id,"epoch":sequence,"encoded":encoded,"deployment":proof});
    ensure!(
        db.execute(
            "UPDATE dispatch_records SET completion=?,digest=? WHERE job=? AND completion IS NULL",
            params![receipt.to_string(), digest(&receipt), id]
        )? == 1,
        "ALREADY_SEALED"
    );
    Ok(())
}
pub fn commit(host: &Host, id: &str) -> Result<()> {
    let db = &host.db;
    let row=db::one(db,"SELECT d.epoch,d.completion,d.digest,a.intent,a.snapshot,a.trace,a.calls,a.grant_id,j.state
  FROM dispatch_records d JOIN agent_runs a ON d.job=a.job JOIN jobs j ON d.job=j.id WHERE d.job=?",[id])?.context("MISSING_RECEIPT")?;
    let receipt = decode(string(&row, "completion")?.as_bytes())?;
    ensure!(
        row["state"] == "running"
            && row["digest"] == digest(&receipt)
            && receipt["epoch"] == row["epoch"]
            && receipt["job"] == id,
        "BAD_SEAL"
    );
    let text = string(&receipt, "encoded")?;
    let details = decode(text.as_bytes())?;
    ensure!(
        row["grant_id"] == details["grant"]
            && row["trace"] == details["trace"]
            && row["snapshot"] == details["snapshot"]
            && row["calls"] == details["commands"]
            && row["intent"] == details["intent"],
        "EVIDENCE_MISMATCH"
    );
    let deliver = row["intent"] == "deliver";
    if let Some(hash) = details["report"].as_str() {
        runtime::restore(&host.root, id, hash)?;
    }
    if deliver {
        let files = grants::snapshot(&host.root.join("private/deliveries").join(id), true)?;
        ensure!(
            details["artifact"] == grants::fingerprint(&files),
            "ARTIFACT_CHANGED"
        );
    }
    let tx = db::write(db)?;
    if windows::lookup(&tx, id)?.is_some() {
        windows::stage(&tx, id, &receipt["deployment"])?;
    }
    tx.execute("UPDATE execution SET check_exit=0 WHERE job=?", [id])?;
    host.transition(
        id,
        "completed",
        if deliver {
            "AGENT_DELIVERED"
        } else {
            "AGENT_EXECUTED"
        },
        "none",
        Some(text),
    )?;
    tx.commit()?;
    host.publish_family(id)?;
    if host.root.join("private/desktop").is_dir() {
        consent::discard(&host.root, id)?;
    }
    Ok(())
}

pub fn recover(host: &Host, id: &str) -> Result<bool> {
    let db = &host.db;
    let Some(row) = db::one(
        db,
        "SELECT * FROM dispatch_records WHERE job=? AND kind='operator'",
        [id],
    )?
    else {
        return Ok(false);
    };
    let w = workflow::item(db, id)?.context("NO_WORK")?;
    let wid = string(&w, "id")?;
    ensure!(w["latest"] == id, "STALE_JOB");
    workflow::pause(db, id, row["heartbeat"].as_i64().context("BAD_CLOCK")?)?;
    let state = runtime::attempt(db, id)?;
    let phase = string(&state, "phase")?;
    workflow::log(db, wid, id, "RECOVERY_INSPECTION", phase)?;
    if phase == "not_sent" && state["reconciliation_required"] == false && !host.cancelled(id)? {
        let epoch = row["epoch"].as_i64().context("BAD_SEQUENCE")?;
        ensure!(db::exists(
            db,
            "SELECT 1 FROM events WHERE job=? AND seq=? AND code='DISPATCHING'",
            params![id, epoch]
        )?);
        ensure!(!db::exists(db,"SELECT 1 FROM events WHERE job=? AND seq>? AND code IN ('OPERATOR_STARTED','MAC_WORKING','LAB_WORKING','HOST_CLI_WORKING')",params![id,epoch])?,"PRIOR_EXECUTION_UNCERTAIN");
        host.change(id, "accepted", "RECOVERING", "host", None)?;
        return Ok(true);
    }
    if phase == "settled"
        && state["reconciliation_required"] == false
        && row["completion"].is_string()
    {
        let c = &state["checkpoint"];
        let receipt = decode(string(&row, "completion")?.as_bytes())?;
        let d = decode(string(&receipt, "encoded")?.as_bytes())?;
        ensure!(
            c["outcome"] == "done"
                && c["verified"] == true
                && ["trace", "snapshot", "commands"]
                    .iter()
                    .all(|k| c[*k] == d[*k]),
            "BAD_RECEIPT"
        );
        commit(host, id)?;
        return Ok(true);
    }
    // Record what actually survived so DSH can request an independent assessment
    // instead of treating process exit as cancellation or proof of recovery.
    if phase == "settled" && state["reconciliation_required"] == false {
        let c = &state["checkpoint"];
        if c["outcome"] == "needs_budget" && runtime::budget_ready(db, id)? {
            host.change(id, "needs_decision", "BUDGET_REQUIRED", "host", None)?;
            return Ok(true);
        }
        if matches!(c["outcome"].as_str(), Some("needs_auth" | "needs_decision")) {
            let code = if c["outcome"] == "needs_auth" {
                "HOST_AUTH_REQUIRED"
            } else {
                "ROADMAP_REQUIRED"
            };
            host.change(
                id,
                "needs_decision",
                code,
                "host",
                Some(string(c, "summary")?),
            )?;
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn stage() -> Result<(tempfile::TempDir, Host, String)> {
        let dir = scratch()?;
        let root = dir.path();
        let id = new_id();
        write_json(
            &root.join("route.json"),
            &json!({"targets":{},"hourly_limit":3,"binary":"/usr/bin/false"}),
        )?;
        let h = Host::open(root, Default::default(), true)?;
        let k = sha("assigned");
        h.accept(&json!({"v":2,"id":id,"task":format!("delegate:{k}:inspect"),"target":"measure","context":["measure"],"created_at":now(),"expires_at":after(&now(),3500)?}),"cell")?;
        h.db.execute(
            "INSERT INTO agent_runs(job,grant_id,depth,intent,snapshot) VALUES(?,?,0,'inspect',?)",
            params![id, k, sha("files")],
        )?;
        h.fence(&id, "host-agent")?;
        Ok((dir, h, id))
    }
    #[test]
    fn restart_resumes_only_unsent() -> Result<()> {
        let (dir, h, id) = stage()?;
        drop(h);
        let h = Host::open(dir.path(), Default::default(), true)?;
        assert_eq!(
            db::text(&h.db, "SELECT code FROM jobs WHERE id=?", [&id])?.unwrap(),
            "RECOVERING"
        );
        h.fence(&id, "host-agent")?;
        h.progress(&id, "OPERATOR_STARTED")?;
        drop(h);
        let h = Host::open(dir.path(), Default::default(), true)?;
        assert_eq!(
            db::text(&h.db, "SELECT state FROM jobs WHERE id=?", [&id])?.unwrap(),
            "unknown"
        );
        assert!(!h.tick()?);
        Ok(())
    }
    #[test]
    fn negative_review_preserves_settled_failure_and_rejects_uncertainty() -> Result<()> {
        for case in [
            "recorded",
            "tampered",
            "uncertain",
            "mismatched",
            "no_report",
            "window",
        ] {
            let (_dir, h, id) = stage()?;
            let db = &h.db;
            h.progress(&id, "OPERATOR_STARTED")?;
            db.execute_batch(
                "CREATE TABLE runtime_attempts(job,generation,work_id,phase,reason,stamp);
     CREATE TABLE runtime_receipts(job,generation,work_id,snapshot,receipt,receipt_digest);",
            )?;
            let cmd = sha("run");
            let output = sha("partial");
            let snapshot = sha("files");
            let trace = digest(&json!([["run", cmd, 1, output, false]]));
            db.execute(
                "INSERT INTO agent_checks VALUES(?,4,'run',?,1,?,0)",
                params![id, cmd, output],
            )?;
            db.execute(
                "UPDATE agent_runs SET calls=1,trace=? WHERE job=?",
                [&trace, &id],
            )?;
            let receipt = json!({"verified":false,"outcome":"blocked","trace":trace,"commands":1,"snapshot":snapshot,"last_step_seq":4});
            db.execute(
                "INSERT INTO runtime_attempts VALUES(?1,1,?1,'settled','blocked',?2)",
                params![id, now()],
            )?;
            db.execute(
                "INSERT INTO runtime_receipts VALUES(?1,1,?1,?2,?3,?4)",
                params![
                    id,
                    snapshot,
                    receipt.to_string(),
                    digest(&json!([id, 1, id, receipt]))
                ],
            )?;
            let mut evidence = json!({"target":"measure","project":"sample","runtime":"macos","summary":"incomplete","grant":sha("assigned"),"intent":"inspect","trace":trace,"commands":1,"snapshot":snapshot,"report":sha("report")});
            match case {
                "tampered" => {
                    db.execute("UPDATE agent_checks SET exit=0", [])?;
                }
                "uncertain" => {
                    db.execute("UPDATE runtime_attempts SET phase='uncertain'", [])?;
                }
                "mismatched" => evidence["snapshot"] = sha("other").into(),
                "no_report" => evidence["report"] = Value::Null,
                "window" => {
                    db.execute(
                        "INSERT INTO window_turns(job,root,action) VALUES(?1,?1,'open')",
                        [&id],
                    )?;
                }
                _ => {}
            }
            h.change(
                &id,
                "blocked",
                "AGENT_INCOMPLETE",
                "host",
                Some(&evidence.to_string()),
            )?;
            let owner = sha("cell-session");
            let call = |action: &str, who: &str| -> Result<Value> {
                let w = workflow::metadata(db, &id)?.unwrap();
                let mut r = json!({"id":new_id(),"work":id,"epoch":w["epoch"],"owner":who,"latest":id,"action":action});
                if action != "claim" {
                    r["note"] = "Review of the recorded operation".into();
                }
                workflow::control(db, &r)
            };
            assert_eq!(call("claim", &owner)?["ok"], true);
            assert_eq!(call("accept", &owner)?["ok"], false);
            assert_eq!(call("changes", &sha("other"))?["ok"], false);
            assert_eq!(call("changes", &owner)?["ok"], case == "recorded", "{case}");
            assert_eq!(
                db::text(db, "SELECT state FROM jobs WHERE id=?", [&id])?.unwrap(),
                "blocked"
            );
            assert_eq!(call("changes", &owner)?["ok"], false);
        }
        Ok(())
    }
    #[test]
    fn sealed_completion_is_repaired_without_rerun() -> Result<()> {
        for tamper in [false, true] {
            let (dir, h, id) = stage()?;
            h.progress(&id, "OPERATOR_STARTED")?;
            let db = &h.db;
            db.execute_batch(
                "CREATE TABLE runtime_attempts(job,generation,work_id,phase,reason,stamp);
     CREATE TABLE runtime_receipts(job,generation,work_id,snapshot,receipt,receipt_digest);",
            )?;
            let cmd = sha("verify");
            let output = sha("ok");
            let snapshot = sha("files");
            let trace = digest(&json!([["verify", cmd, 0, output, true]]));
            db.execute(
                "INSERT INTO agent_checks VALUES(?,4,'verify',?,0,?,1)",
                params![id, cmd, output],
            )?;
            db.execute(
                "UPDATE agent_runs SET calls=1,trace=? WHERE job=?",
                [&trace, &id],
            )?;
            let receipt = json!({"verified":true,"outcome":"done","trace":trace,"commands":1,"snapshot":snapshot,"last_step_seq":4});
            db.execute(
                "INSERT INTO runtime_attempts VALUES(?1,1,?1,'settled','done',?2)",
                params![id, now()],
            )?;
            db.execute(
                "INSERT INTO runtime_receipts VALUES(?1,1,?1,?2,?3,?4)",
                params![
                    id,
                    snapshot,
                    receipt.to_string(),
                    digest(&json!([id, 1, id, receipt]))
                ],
            )?;
            let evidence = json!({"target":"measure","project":"sample","runtime":"macos","summary":"ok","grant":sha("assigned"),"intent":"inspect","trace":trace,"commands":1,"snapshot":snapshot});
            seal(db, &id, &evidence.to_string(), &Value::Null)?;
            if tamper {
                db.execute("UPDATE agent_checks SET exit=1", [])?;
            }
            drop(h);
            let h = Host::open(dir.path(), Default::default(), true)?;
            assert_eq!(
                db::text(&h.db, "SELECT code FROM jobs WHERE id=?", [&id])?.unwrap(),
                if tamper {
                    "INTERRUPTED"
                } else {
                    "AGENT_EXECUTED"
                }
            );
            assert!(!h.tick()?);
            assert_eq!(
                h.db.query_row("SELECT COUNT(*) FROM agent_checks", [], |row| row
                    .get::<_, usize>(0))?,
                1
            );
        }
        Ok(())
    }
}
