//! Durable units of responsibility. Jobs are attempts; the original goal is immutable.
//! A session owner is a notification address within a single Cell, never an identity grant.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::json;

pub const DEFAULT_BUDGET: i64 = 7200;
pub fn resolve(db: &Connection, id: &str, seq: i64, choice: Option<&str>) -> Result<()> {
    ensure!(uid(id) && seq > 0);
    let tx = db::write(db)?;
    let kind = db::text(
        &tx,
        "SELECT code FROM jobs WHERE id=? AND seq=? AND state='needs_decision'",
        params![id, seq],
    )?
    .context("NOT_PAUSED")?;
    ensure!(
        !db::exists(
            &tx,
            "SELECT 1 FROM resolutions WHERE job=? AND seq=?",
            params![id, seq]
        )?,
        "ALREADY_RESOLVED"
    );
    match kind.as_str() {
        "BUDGET_REQUIRED" => {
            let n = choice.unwrap_or("7200").parse::<i64>()?;
            ensure!((60..=28800).contains(&n), "INVALID_EXTENSION");
            ensure!(
                tx.execute(
                    "UPDATE work_items SET budget=budget+? WHERE latest=? AND status='budget'",
                    params![n, id]
                )? == 1,
                "STALE_WORK"
            );
            tx.execute(
                "INSERT INTO timer_approvals VALUES(?,?,?)",
                params![id, seq, n],
            )?;
        }
        "ROADMAP_REQUIRED" => {
            if let Some(decision) = choice {
                ensure!(
                    valid_text(decision)
                        && decision.len() <= 512
                        && !sensitive(decision)
                        && !decision.chars().any(char::is_control),
                    "UNSAFE_DECISION"
                );
                tx.execute(
                    "INSERT OR REPLACE INTO product_decisions VALUES(?,?,?)",
                    params![id, seq, decision],
                )?;
            }
        }
        "HOST_AUTH_REQUIRED" => ensure!(choice.is_none(), "AUTH_VIA_HOST_ONLY"),
        _ => bail!("NOT_PAUSED"),
    }
    tx.execute(
        "INSERT OR REPLACE INTO resolutions(job,seq) VALUES(?,?)",
        params![id, seq],
    )?;
    tx.commit()?;
    Ok(())
}
pub fn item(db: &Connection, job: &str) -> Result<Option<Value>> {
    db::one(
        db,
        "SELECT w.* FROM work_items w JOIN work_jobs j ON j.work_id=w.id WHERE j.job=?",
        [job],
    )
}
pub fn log(db: &Connection, id: &str, job: &str, kind: &str, detail: &str) -> Result<()> {
    db.execute(
        "INSERT INTO work_log(work_id,job,kind,detail,stamp) VALUES(?,?,?,?,?)",
        [id, job, kind, detail, &now()],
    )?;
    Ok(())
}
pub fn attach(db: &Connection, r: &Value, parent: Option<&str>, kind: &str) -> Result<String> {
    let id = string(r, "id")?;
    let dest = string(r, "target")?;
    if let Some(w) = item(db, id)? {
        return Ok(string(&w, "id")?.to_owned());
    }
    let when = now();
    let owner = r["owner"].as_str().unwrap_or("cell");
    let wid = if let Some(prev) = parent {
        // Import pre-upgrade items lazily. Neither a copied envelope nor an old receipt is authorization.
        if item(db, prev)?.is_none() {
            let raw = db::text(db, "SELECT request FROM jobs WHERE id=?", [prev])?
                .context("NO_PARENT")?;
            let old = decode(raw.as_bytes())?;
            ensure!(
                old["id"] == prev && prev != id && old["target"] == dest,
                "INVALID_PARENT"
            );
            attach(db, &old, None, "legacy")?;
            db.execute("UPDATE work_items SET status='legacy' WHERE id=?", [prev])?;
        }
        let w = item(db, prev)?.context("NO_PARENT")?;
        ensure!(w["target"] == dest && w["latest"] == prev, "STALE_PARENT");
        if w["owner"] != "cell" && kind != "close" {
            ensure!(r.get("work").is_some(), "STALE_OWNER");
        }
        if r.get("work").is_some() {
            ensure!(
                w["id"] == r["work"] && w["epoch"] == r["epoch"] && w["owner"] == owner,
                "STALE_OWNER"
            );
            ensure!(
                kind == "close"
                    || !matches!(
                        w["status"].as_str(),
                        Some("running" | "accepted" | "budget" | "needs_decision" | "unknown")
                    ),
                "NOT_CONTINUABLE"
            );
        }
        let wid = string(&w, "id")?;
        ensure!(
            db.execute(
                "UPDATE work_items SET latest=?,updated=? WHERE id=? AND latest=?",
                [id, &when, wid, prev]
            )? == 1,
            "STALE_PARENT"
        );
        wid.to_string()
    } else {
        let task = string(r, "task")?;
        let goal = if task.starts_with("delegate:") {
            r["context"][0].as_str().context("MISSING_GOAL")?
        } else {
            task
        };
        db.execute("INSERT INTO work_items(id,goal,target,owner,status,updated,latest,criteria) VALUES(?,?,?,?,'accepted',?,?,?)",
   params![id,goal,dest,owner,when,id,r["context"].to_string()])?;
        id.to_owned()
    };
    db.execute(
        "INSERT INTO work_jobs VALUES(?,?,?,?)",
        params![id, wid, parent, kind],
    )?;
    log(db, &wid, id, kind, parent.unwrap_or(""))?;
    Ok(wid)
}
pub fn begin(db: &Connection, job: &str, at: i64) -> Result<i64> {
    let w = item(db, job)?.context("NO_WORK")?;
    ensure!(w["latest"] == job, "STALE_JOB");
    let left = remaining(&w, at)?;
    if left > 0 {
        ensure!(
            db.execute(
                "UPDATE work_items SET started=COALESCE(started,?),status='running' WHERE latest=?",
                params![at, job]
            )? == 1
        );
    }
    Ok(left)
}
pub fn remaining(w: &Value, at: i64) -> Result<i64> {
    let elapsed = w["started"].as_i64().map(|n| (at - n).max(0)).unwrap_or(0);
    Ok(
        (w["budget"].as_i64().context("BUDGET")? - w["spent"].as_i64().context("SPENT")? - elapsed)
            .max(0),
    )
}
/// Polling, recovery after crash and terminal changes all account against a single clock.
pub fn pause(db: &Connection, job: &str, at: i64) -> Result<()> {
    db.execute("UPDATE work_items SET spent=spent+max(0,?-started),started=NULL WHERE latest=? AND started IS NOT NULL",params![at,job])?;
    Ok(())
}
pub fn transition(db: &Connection, job: &str, state: &str, code: &str, stamp: &str) -> Result<()> {
    let Some(w) = item(db, job)? else {
        return Ok(());
    };
    let wid = string(&w, "id")?;
    log(db, wid, job, code, state)?;
    if w["latest"] != job {
        return Ok(());
    }
    if !matches!(state, "dispatching" | "running") {
        pause(db, job, timestamp(stamp)?)?;
    }
    let status = match code {
        "CELL_INPUT_REQUIRED" | "CELL_CHECK_REQUIRED" => "waiting_cell",
        "BUDGET_REQUIRED" => "budget",
        _ if state == "completed" => "review",
        _ => state,
    };
    db.execute(
        "UPDATE work_items SET status=?,updated=? WHERE id=?",
        [status, stamp, wid],
    )?;
    Ok(())
}
pub fn metadata(db: &Connection, job: &str) -> Result<Option<Value>> {
    let Some(w) = item(db, job)? else {
        return Ok(None);
    };
    let remain = remaining(&w, chrono::Utc::now().timestamp())?;
    Ok(Some(
        json!({"id":w["id"],"latest":w["latest"],"owner":w["owner"],"epoch":w["epoch"],"status":w["status"],"remaining_seconds":remain,"budget_seconds":w["budget"],"recovery":w["recovery"],"updated_at":w["updated"]}),
    ))
}
/// An offline inspection can be settled even though its grant has no report
/// channel. Never infer this from a model summary, an exit code, or a request.
/// Only the Host's current grant and an independently rehashed journal qualify.
pub(crate) fn offline_revision(
    db: &Connection,
    root: &Path,
    route: &Value,
    id: &str,
) -> Result<Option<Value>> {
    let Some(row) = recorded_block(db, id)? else {
        return Ok(None);
    };
    if !db::exists(db,"SELECT 1 FROM work_items WHERE latest=? AND status IN ('blocked','changes_requested') AND recovery='none'",[id])? {return Ok(None)}
    let grant = grants::active(root, route)?;
    let record = &grant[string(&row, "target")?];
    let cfg = &record["config"];
    if cfg["runtime"] != "macos"
        || cfg.get("window").is_some()
        || cfg["report"] == true
        || digest(record) != row["grant"]
    {
        return Ok(None);
    }
    Ok(Some(row))
}

/// A historical action record is never an offer to perform another action.
/// Its hashes remain checkable even after the job is superseded or revoked.
pub(crate) fn recorded_block(db: &Connection, id: &str) -> Result<Option<Value>> {
    let Some(row) = db::one(
        db,
        "SELECT j.result,a.grant_id,a.snapshot,a.trace,a.calls,a.intent,w.target,w.id AS work
        FROM jobs j JOIN agent_runs a ON j.id=a.job JOIN work_jobs x ON x.job=j.id
        JOIN work_items w ON w.id=x.work_id
        WHERE j.id=? AND j.state='blocked' AND j.code='AGENT_BLOCKED' AND a.calls>0
        AND NOT EXISTS(SELECT 1 FROM window_turns WHERE job=j.id)",
        [id],
    )?
    else {
        return Ok(None);
    };
    let t = string(&row, "target")?;
    let state = runtime::attempt(db, id)?;
    let c = &state["checkpoint"];
    if state["phase"] != "settled"
        || state["reconciliation_required"] != false
        || state["work_id"] != row["work"]
        || c["outcome"] != "blocked"
        || c["summary"] != row["result"]
        || c["commands"] != row["calls"]
        || !["trace", "snapshot"]
            .iter()
            .all(|k| row[*k] == c[*k] && row[*k].as_str().is_some_and(|s| hex_id(s, 64)))
    {
        return Ok(None);
    }
    Ok(Some(
        json!({"target":t,"grant":row["grant_id"],"intent":row["intent"],
        "snapshot":row["snapshot"],"trace":row["trace"],"commands":row["calls"]}),
    ))
}
fn partial_reviewable(db: &Connection, id: &str) -> Result<bool> {
    let Some(row)=db::one(db,"SELECT j.result,a.grant_id,a.snapshot,a.trace,a.calls FROM jobs j JOIN agent_runs a ON j.id=a.job
    WHERE j.id=? AND j.state='blocked' AND j.code='AGENT_INCOMPLETE' AND a.calls>0
    AND NOT EXISTS(SELECT 1 FROM window_turns WHERE job=j.id)",[id])? else{return Ok(false)};
    let state = runtime::attempt(db, id)?;
    if state["phase"] != "settled" || state["reconciliation_required"] != false {
        return Ok(false);
    }
    let c = &state["checkpoint"];
    let receipt = decode(string(&row, "result")?.as_bytes())?;
    Ok(c["outcome"] == "blocked"
        && c["remote_cleanup"] != false
        && receipt["grant"] == row["grant_id"]
        && receipt["report"].as_str().is_some_and(|s| hex_id(s, 64))
        && receipt["commands"] == row["calls"]
        && row["calls"] == c["commands"]
        && ["trace", "snapshot"]
            .iter()
            .all(|k| row[*k] == receipt[*k] && receipt[*k] == c[*k]))
}
/// Anchor a deliberate handover in the letters actually ingested. The Cell's
/// outbox is mutable. Do not copy private task text or Host-origin notes into
/// a control acknowledgement. One job can have several equivalent deliveries.
fn handover(db: &Connection, work: &str, latest: &str) -> Result<Option<Value>> {
    let mut anchors = json!({});
    for (name, job) in [("original", work), ("current", latest)] {
        let Some(raw) = db::text(
            db,
            "SELECT request FROM jobs WHERE id=? AND source='cell'",
            [job],
        )?
        else {
            return Ok(None);
        };
        let row = decode(raw.as_bytes())?;
        if row["id"] != job
            || !row["task"]
                .as_str()
                .is_some_and(|s| s.starts_with("delegate:") || s.starts_with("respond:"))
        {
            return Ok(None);
        }
        anchors[name] = digest(&json!([job, row["target"], row["task"], row["context"]])).into();
    }
    Ok(Some(anchors))
}
pub fn control(db: &Connection, r: &Value) -> Result<Value> {
    control_with(db, r, None)
}
/// The worker supplies trusted local policy. Inbox bytes can never select a policy file.
pub(crate) fn control_with(
    db: &Connection,
    r: &Value,
    host: Option<(&Path, &Value)>,
) -> Result<Value> {
    let id = string(r, "id")?;
    ensure!(
        uid(id)
            && keys(
                r,
                &["id", "work", "epoch", "owner", "latest", "action"],
                &["note"]
            )
    );
    let action = string(r, "action")?;
    ensure!(
        matches!(action, "claim" | "accept" | "changes" | "answer"),
        "INVALID_ACTION"
    );
    let w = string(r, "work")?;
    let latest = string(r, "latest")?;
    let owner = string(r, "owner")?;
    ensure!(uid(w) && uid(latest) && hex_id(owner, 64));
    let epoch = r["epoch"].as_i64().context("EPOCH")?;
    let hash = digest(r);
    let tx = db::write(db)?;
    if let Some(saved) = db::one(&tx, "SELECT * FROM work_control WHERE id=?", [id])? {
        ensure!(saved["digest"] == hash, "ID_CONFLICT");
        return decode(string(&saved, "response")?.as_bytes());
    }
    let note = r["note"].as_str().unwrap_or("");
    ensure!(
        note.len() <= 1500
            && !sensitive(note)
            && (action == "claim" && note.is_empty() || action != "claim" && valid_text(note)),
        "INVALID_NOTE"
    );
    let changed = if action == "claim" {
        tx.execute("UPDATE work_items SET owner=?,epoch=epoch+1,updated=? WHERE id=? AND latest=? AND epoch=? AND owner!=?",params![owner,now(),w,latest,epoch,owner])?
    } else if action == "answer" {
        let n=tx.execute("UPDATE work_items SET status='cell_replied',updated=? WHERE id=? AND latest=? AND epoch=? AND owner=? AND status='assigned'",params![now(),w,latest,epoch,owner])?;
        if n == 1 {
            ensure!(tx.execute("UPDATE host_messages SET reply=?,settled=? WHERE job=? AND work_id=? AND reply IS NULL",params![note,now(),latest,w])?==1,"ALREADY_SETTLED");
            log(&tx, w, latest, "CELL_REPLIED", note)?;
        }
        n
    } else {
        // This is a recipient's review, never proof of a side effect or an App decision.
        let status = if action == "accept" {
            "accepted_result"
        } else {
            "changes_requested"
        };
        // A negative review may also cover an incomplete, settled, non-window
        // inspection. Never convert it to success, reopen a window, or replace a
        // mandatory reconciliation with a client assertion.
        let partial = action == "changes"
            && (partial_reviewable(&tx, latest)?
                || match host {
                    Some((root, route)) => offline_revision(&tx, root, route, latest)?.is_some(),
                    None => false,
                });
        let prior = if partial { "blocked" } else { "review" };
        let terminal = if partial { "blocked" } else { "completed" };
        let n=tx.execute("UPDATE work_items SET status=?,updated=? WHERE id=? AND latest=? AND epoch=? AND owner=? AND status=?
      AND EXISTS(SELECT 1 FROM jobs WHERE id=latest AND state=?)",params![status,now(),w,latest,epoch,owner,prior,terminal])?;
        if n == 1 {
            log(&tx, w, latest, status, note)?;
        }
        n
    };
    let current = metadata(&tx, latest)?
        .filter(|m| m["id"] == w)
        .context("NOT_FOUND")?;
    let ok = changed == 1
        || (action == "claim" && current["owner"] == owner && current["latest"] == latest);
    if changed == 1 && action == "claim" {
        log(&tx, w, latest, "OWNER_TRANSFERRED", owner)?;
    }
    let mut response = json!({"id":id,"ok":ok,"current":current});
    if ok && action == "claim" {
        if let Ok(Some(anchors)) = handover(&tx, w, latest) {
            response["anchors"] = anchors;
        }
    }
    tx.execute(
        "INSERT INTO work_control VALUES(?,?,?)",
        params![id, hash, response.to_string()],
    )?;
    tx.commit()?;
    Ok(response)
}
/// Independent Host-origin request. The Cell chooses its own tools, permissions and
/// recipient session. Only a scoped notification and a plain-text request cross over.
pub fn assign(db: &Connection, dest: &str, text: &str) -> Result<String> {
    ensure!(
        target(dest) && valid_text(text) && !sensitive(text) && text.len() <= 1700,
        "INVALID_ASSIGNMENT"
    );
    let tx = db::write(db)?;
    if let Some(id) = db::text(
        &tx,
        "SELECT id FROM host_messages WHERE recipient=? AND question=? AND reply IS NULL",
        [dest, text],
    )? {
        return Ok(id);
    }
    let id = new_id();
    let time = now();
    tx.execute("INSERT INTO work_items(id,goal,target,owner,status,updated,latest,criteria) VALUES(?,?,?,'cell','assigned',?,?,'[]')",
    params![id,text,dest,time,id])?;
    tx.execute(
        "INSERT INTO work_jobs VALUES(?,?,NULL,'host_request')",
        [&id, &id],
    )?;
    tx.execute(
        "INSERT INTO host_messages(id,work_id,job,recipient,question,issued) VALUES(?,?,?,?,?,?)",
        params![id, id, id, dest, text, time],
    )?;
    log(&tx, &id, &id, "HOST_DELEGATED", dest)?;
    tx.commit()?;
    Ok(id)
}
pub fn publish_requests(root: &Path, db: &Connection) -> Result<()> {
    for r in db::rows(
        db,
        "SELECT h.id,h.recipient,h.issued,h.question,h.settled,w.owner,w.epoch
  FROM host_messages h JOIN work_items w ON w.id=h.work_id WHERE h.id=h.job",
        [],
    )? {
        let id = string(&r, "id")?;
        ensure!(uid(id));
        let p = root.join(format!("in/assignment-{id}.json"));
        if r["settled"].is_null() {
            write_json(
                &p,
                &json!({"v":1,"id":id,"sender":"host","target":r["recipient"],"created_at":r["issued"],"task":r["question"],"epoch":r["epoch"],"owner":r["owner"]}),
            )?;
        } else if p.try_exists()? {
            fs::remove_file(p)?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn completed_legacy_checks_wait_for_independent_review() -> Result<()> {
        let tmp = crate::scratch()?;
        let db = db::connect(tmp.path())?;
        let id = new_id();
        let r = json!({"id":id,"task":"check","target":"local","context":[]});
        attach(&db, &r, None, "initial")?;
        transition(&db, &id, "blocked", "CHECK_FAILED", &now())?;
        assert_eq!(item(&db, &id)?.unwrap()["status"], "blocked");
        transition(&db, &id, "completed", "CHECK_PASSED", &now())?;
        assert_eq!(item(&db, &id)?.unwrap()["status"], "review");
        Ok(())
    }
    #[test]
    fn parallel_origin_and_takeover() -> Result<()> {
        let tmp = scratch()?;
        let db = db::connect(tmp.path())?;
        let race =
            |action: &(dyn Fn(&Connection, usize) -> Result<Value> + Sync)| -> Result<Vec<Value>> {
                let writers = (0..8)
                    .map(|_| db::connect(tmp.path()))
                    .collect::<Result<Vec<_>>>()?;
                let barrier = std::sync::Barrier::new(writers.len());
                std::thread::scope(|scope| {
                    let rendezvous = &barrier;
                    writers
                        .into_iter()
                        .enumerate()
                        .map(|(i, conn)| {
                            scope.spawn(move || {
                                rendezvous.wait();
                                action(&conn, i)
                            })
                        })
                        .collect::<Vec<_>>()
                        .into_iter()
                        .map(|h| h.join().unwrap())
                        .collect()
                })
            };
        let ids = race(&|conn, _| Ok(assign(conn, "cell", "Please check the input rows")?.into()))?;
        assert!(ids.iter().all(|v| v == &ids[0]));
        let id = &ids[0];
        let replies = race(&|conn, i| {
            control(
                conn,
                &json!({"id":new_id(),"action":"claim","latest":id,
    "work":id,"epoch":1,"owner":sha(format!("observer-{i}"))}),
            )
        })?;
        assert_eq!(replies.iter().filter(|v| v["ok"] == true).count(), 1);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM host_messages", [], |row| row
                .get::<_, usize>(0))?,
            1
        );
        Ok(())
    }
    #[test]
    fn owner_transfer_and_cumulative_time() -> Result<()> {
        let tmp = crate::scratch()?;
        let db = db::connect(tmp.path())?;
        let j = new_id();
        let r = json!({"id":j,"task":"first","target":"local","context":[]});
        attach(&db, &r, None, "initial")?;
        assert_eq!(begin(&db, &j, 100)?, 7200);
        pause(&db, &j, 3600)?;
        pause(&db, &j, 3650)?;
        transition(&db, &j, "blocked", "CELL_INPUT_REQUIRED", &now())?;
        let c =
            json!({"id":new_id(),"action":"claim","latest":j,"work":j,"epoch":1,"owner":sha("a")});
        let a = control(&db, &c)?;
        assert_eq!(a, control(&db, &c)?);
        let mut stale = c.clone();
        stale["id"] = new_id().into();
        stale["owner"] = sha("b").into();
        assert_eq!(control(&db, &stale)?["ok"], false);
        let j2 = new_id();
        let mut r = r.clone();
        r["id"] = j2.clone().into();
        r["owner"] = sha("a").into();
        r["work"] = j.clone().into();
        r["epoch"] = 2.into();
        attach(&db, &r, Some(&j), "answer")?;
        assert_eq!(begin(&db, &j2, 4000)?, 3700);
        drop(db);
        let db = db::connect(tmp.path())?;
        assert_eq!(begin(&db, &j2, 7701)?, 0);
        let stop = chrono::DateTime::from_timestamp(7701, 0)
            .unwrap()
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        transition(&db, &j2, "needs_decision", "BUDGET_REQUIRED", &stop)?;
        db.execute(
            "INSERT INTO jobs(id,state,code,seq) VALUES(?,'needs_decision','BUDGET_REQUIRED',4)",
            [&j2],
        )?;
        assert!(resolve(&db, &j2, 3, None).is_err());
        resolve(&db, &j2, 4, None)?;
        assert!(resolve(&db, &j2, 4, None).is_err());
        let w = item(&db, &j2)?.unwrap();
        assert_eq!(w["goal"], "first");
        assert_eq!(w["budget"], 14400);
        assert_eq!(remaining(&w, 20000)?, 7199);
        Ok(())
    }
}
