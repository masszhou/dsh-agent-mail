//! Independent, Host-timed resource ledger. Job status alone never closes a window.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::json;
use std::path::PathBuf;
const ROW:&str="SELECT w.id,w.target,w.grant_id AS 'grant',w.revision,w.origin,w.minutes,
 w.max_minutes,w.state,w.latest,w.expires_at,w.hard_end,w.proof,t.action,t.parent,
 t.old_state,t.launched,t.proposed,t.evidence,w.cleanup_due FROM test_windows w JOIN window_turns t ON w.id=t.root";
pub fn lookup(db: &Connection, job: &str) -> Result<Option<Value>> {
    if !db::exists(
        db,
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='test_windows'",
        [],
    )? {
        return Ok(None);
    }
    db::one(db, &format!("{ROW} WHERE t.job=?"), [job])
}
pub fn outstanding(db: &Connection) -> Result<Vec<Value>> {
    if !db::exists(
        db,
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='test_windows'",
        [],
    )? {
        return Ok(Vec::new());
    }
    db::rows(
        db,
        &format!("{ROW} WHERE w.latest=t.job AND w.state NOT IN ('closed','released_unverified')"),
        [],
    )
}
pub fn scope_choice(db: &Connection, w: &Value, job: &str) -> Result<Option<bool>> {
    let id = string(w, "id")?;
    let g = string(w, "grant")?;
    if w["action"] == "close"
        && !job.is_empty()
        && db::exists(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_recovery_access'",
            [],
        )?
        && db::exists(
            db,
            "SELECT 1 FROM window_recovery_access WHERE job=? AND root=? AND grant_id=?",
            [job, id, g],
        )?
    {
        return Ok(Some(true));
    }
    if !db::exists(
        db,
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_access'",
        [],
    )? {
        return Ok(None);
    }
    Ok(db::one(
        db,
        "SELECT elevated FROM window_access WHERE root=? AND grant_id=?",
        [id, g],
    )?
    .map(|v| v["elevated"] == 1))
}
pub fn base(root: &Path, w: &Value) -> Result<PathBuf> {
    let id = string(w, "id")?;
    ensure!(uid(id));
    let dir = root.join("private/windows");
    mkdir(&dir)?;
    let path = dir.join(id);
    mkdir(&path)?;
    Ok(path)
}
pub fn context(root: &Path, db: &Connection, w: &Value) -> Result<Value> {
    let mut view = w.clone();
    let p = base(root, w)?.join("recovery");
    mkdir(&p)?;
    view["recovery_path"] = json!(p);
    if let Some(raw) = w["proof"].as_str() {
        view["proof"] = decode(raw.as_bytes())?;
    }
    let rows=db::rows(db,"SELECT t.job,t.action,j.state,j.code,j.updated,j.request,j.result,
 (SELECT count(*) FROM agent_checks WHERE job=t.job) AS recorded_steps,
 EXISTS(SELECT 1 FROM events WHERE job=t.job AND code='OPERATOR_STARTED') AS operator_start_recorded,
 EXISTS(SELECT 1 FROM events WHERE job=t.job AND state='unknown') AS previously_uncertain
 FROM window_turns t JOIN jobs j ON j.id=t.job WHERE t.root=? AND t.job!=? ORDER BY t.rowid DESC LIMIT 16",
 [string(w,"id")?,string(w,"latest")?])?;
    let mut notes = vec![];
    let mut attempts = vec![];
    for mut v in rows.into_iter().rev() {
        let req = decode(string(&v, "request")?.as_bytes())?;
        let res = v["result"]
            .as_str()
            .and_then(|s| decode(s.as_bytes()).ok())
            .unwrap_or_default();
        notes.push(json!({"goal":req["context"][0],"observation":res["summary"]}));
        let obj = v.as_object_mut().unwrap();
        obj.remove("request");
        obj.remove("result");
        for key in ["operator_start_recorded", "previously_uncertain"] {
            v[key] = (v[key] == 1).into();
        }
        match consent::history(root, string(&v, "job")?) {
            Ok(log) => {
                let mut codes = log
                    .iter()
                    .filter_map(|item| item["code"].as_str().filter(|s| s.starts_with("CLI ")))
                    .collect::<Vec<_>>();
                v["recorded_cli_results"] = codes.len().into();
                codes.drain(..codes.len().saturating_sub(12));
                v["recent_cli_results"] = json!(codes);
            }
            Err(_) => v["audit_unavailable"] = true.into(),
        }
        attempts.push(v);
    }
    notes.drain(..notes.len().saturating_sub(4));
    view["notes"] = notes.into();
    view["prior_attempts"] = attempts.into();
    view["opened_with_base_scope"] = (scope_choice(db, w, "")? == Some(false)).into();
    Ok(view)
}
pub fn offers(db: &Connection, grants: &Value, reply: &mut Value) -> Result<()> {
    let active = outstanding(db)?;
    let mut windows = vec![];
    let mut reviews = vec![];
    let mut releases = vec![];
    let clock = now();
    for (t, r) in grants.as_object().context("BAD_GRANTS")? {
        let c = &r["config"];
        if !c["window"].is_object() {
            continue;
        }
        let g = digest(r);
        let mut offer = c["window"].clone();
        offer["target"] = t.clone().into();
        offer["grant"] = g.clone().into();
        offer["expiry"] = "host".into();
        let mut review = "required";
        if let Some(w) = active.iter().find(|w| w["target"] == *t && w["grant"] == g) {
            let mut row = json!({});
            for k in ["id", "latest", "state", "expires_at", "revision"] {
                row[k] = w[k].clone()
            }
            let expired = w["expires_at"]
                .as_str()
                .is_some_and(|s| s <= clock.as_str());
            row["origin"] = if !expired && w["state"] == "ready" {
                w["origin"].clone()
            } else {
                Value::Null
            };
            if expired && (w["state"] == "ready" || w["state"] == "unverified") {
                row["state"] = "closing".into();
            }
            review = match scope_choice(
                db,
                w,
                if w["state"] == "closing" {
                    string(w, "latest")?
                } else {
                    ""
                },
            )? {
                None => "pending",
                Some(false) => "default",
                Some(true) => "enabled",
            };
            offer["current"] = row;
        }
        windows.push(offer);
        if c.get("window_brief").is_some() {
            reviews.push(json!({"target":t,"grant":g,"state":review}));
        }
        if let Some(row) = db::one(
            db,
            "SELECT r.root,r.latest,r.grant_id,j.result FROM window_releases r
    JOIN test_windows w ON w.id=r.root AND w.latest=r.latest AND w.target=r.target
    JOIN jobs j ON j.id=r.latest WHERE r.target=? AND w.state='released_unverified' ORDER BY r.rowid DESC LIMIT 1",
            [t],
        )? {
            let same_project = row["grant_id"] == g
                || row["result"]
                    .as_str()
                    .and_then(|s| decode(s.as_bytes()).ok())
                    .is_some_and(|v| v["project"] == c["project"])
                || db::rows(
                    db,
                    "SELECT j.result FROM window_turns t JOIN jobs j ON j.id=t.job
                     WHERE t.root=? AND j.result IS NOT NULL",
                    [string(&row, "root")?],
                )?
                .iter()
                .any(|turn| {
                    turn["result"]
                        .as_str()
                        .and_then(|s| decode(s.as_bytes()).ok())
                        .is_some_and(|v| v["project"] == c["project"])
                });
            if same_project {
                releases.push(json!({"target":t,"id":row["root"],"latest":row["latest"],"state":"released_unverified"}));
            }
        }
    }
    for (k, v) in [
        ("windows", windows),
        ("window_review", reviews),
        ("window_releases", releases),
    ] {
        if !v.is_empty() {
            reply[k] = v.into();
        }
    }
    Ok(())
}
pub struct Claim<'a> {
    pub job: &'a str,
    pub config: &'a Value,
    pub token: &'a str,
    pub revision: &'a str,
    pub action: &'a str,
    pub parent: Option<&'a str>,
}
pub fn claim(db: &Connection, q: Claim<'_>) -> Result<Value> {
    let tx = db::write(db)?;
    let value = claim_within(&tx, q)?;
    tx.commit()?;
    Ok(value)
}
pub(crate) fn claim_within(tx: &Connection, q: Claim<'_>) -> Result<Value> {
    ensure!(!tx.is_autocommit(), "WINDOW_CLAIM_OUTSIDE_TRANSACTION");
    let Claim {
        job,
        config: c,
        token,
        revision,
        action,
        parent,
    } = q;
    ensure!(c["window"].is_object() && hex_id(revision, 40) && uid(job) && hex_id(token, 64));
    let target = string(c, "target")?;
    if let Some(w) = lookup(tx, job)? {
        ensure!(
            w["latest"] == job
                && w["grant"] == token
                && w["action"] == action
                && w["revision"] == revision
                && matches!(
                    w["state"].as_str(),
                    Some("preparing" | "working" | "closing")
                )
        );
        return Ok(w);
    }
    let (root, old) = if action == "open" {
        ensure!(parent.is_none());
        let url = format!(
            "https://am-{}.{}",
            hex::encode(rand::random::<[u8; 10]>()),
            string(c, "preview_domain")?
        );
        tx.execute("INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest)
    VALUES(?,?,?,?,?,?,?,'preparing',?)",params![job,target,token,revision,url,c["window"]["minutes"].as_i64(),c["window"]["max_minutes"].as_i64(),job])?;
        (job.to_owned(), None)
    } else {
        let prev = parent.context("MISSING_PARENT")?;
        let w = lookup(tx, prev)?.context("NO_WINDOW")?;
        ensure!(
            w["latest"] == prev
                && w["target"] == target
                && w["revision"] == revision
                && w["grant"] == token,
            "STALE_WINDOW"
        );
        let old = string(&w, "state")?;
        let root = string(&w, "id")?;
        if action == "close" {
            ensure!(matches!(old, "ready" | "unverified" | "unknown" | "failed"))
        } else {
            ensure!(
                matches!(action, "continue" | "extend")
                    && matches!(old, "ready" | "unverified")
                    && string(&w, "expires_at")? > now().as_str()
            );
            if action == "extend" {
                ensure!(old == "ready" && string(&w, "expires_at")? < string(&w, "hard_end")?)
            }
        }
        ensure!(
            tx.execute(
                "UPDATE test_windows SET latest=?,state=?,cleanup_due=0 WHERE id=? AND latest=?",
                [
                    job,
                    if action == "close" {
                        "closing"
                    } else {
                        "working"
                    },
                    root,
                    prev
                ]
            )? == 1,
            "STALE_WINDOW"
        );
        (root.to_owned(), Some(old.to_owned()))
    };
    tx.execute(
        "INSERT INTO window_turns(job,root,action,parent,old_state) VALUES(?,?,?,?,?)",
        params![job, root, action, parent, old],
    )?;
    lookup(tx, job)?.context("NO_WINDOW")
}
/// A technical reply continues the SAME operation. It cannot change its target,
/// origin, grant, source, requested duration, or opening decision.
pub fn resume_question(
    db: &Connection,
    prev: &str,
    job: &str,
    token: &str,
) -> Result<Option<Value>> {
    let Some(w) = lookup(db, prev)? else {
        return Ok(None);
    };
    let closing = w["action"] == "close";
    ensure!(
        w["latest"] == prev
            && w["grant"] == token
            && matches!(
                w["state"].as_str(),
                Some("preparing" | "working" | "closing")
            ),
        "STALE_QUESTION"
    );
    if closing
        && db::exists(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='window_recovery_access'",
            [],
        )?
    {
        ensure!(
            !db::exists(
                db,
                "SELECT 1 FROM window_recovery_access WHERE job=?",
                [prev]
            )?,
            "STALE_QUESTION"
        );
    }
    if !closing {
        if let Some(end) = w["expires_at"].as_str() {
            ensure!(end > now().as_str(), "EXPIRED_WINDOW");
        }
    }
    let id = string(&w, "id")?;
    ensure!(
        db.execute(
            "UPDATE test_windows SET latest=? WHERE id=? AND latest=?",
            [job, id, prev]
        )? == 1
    );
    db.execute("INSERT INTO window_turns(job,root,action,parent,old_state,launched) SELECT ?,root,action,parent,old_state,launched FROM window_turns WHERE job=?",[job,prev])?;
    lookup(db, job)
}
pub fn stage(db: &Connection, job: &str, d: &Value) -> Result<()> {
    let w = lookup(db, job)?.context("NO_WINDOW")?;
    let p = &d["window"];
    let closing = w["action"] == "close";
    ensure!(
        w["latest"] == job
            && ["id", "action", "origin", "parent"]
                .iter()
                .all(|k| w[*k] == p[*k])
            && d["removed"] == closing
            && d["tls_verified"] == true
            && d["remote"] == true,
        "INVALID_WITNESS"
    );
    let proof = if closing {
        ensure!(
            matches!(d["withdrawn_status"].as_i64(), Some(404 | 410)),
            "INCOMPLETE_WITHDRAWAL"
        );
        None
    } else {
        let end = string(p, "expires_at")?;
        let max = if w["action"] == "open" {
            after(&now(), 60 * w["minutes"].as_i64().context("MINUTES")?)?
        } else if w["action"] == "extend" {
            after(
                string(&w, "expires_at")?,
                60 * w["minutes"].as_i64().context("MINUTES")?,
            )?
            .min(string(&w, "hard_end")?.to_owned())
        } else {
            string(&w, "expires_at")?.to_owned()
        };
        ensure!(
            timestamp(end)? > timestamp(&now())?
                && end <= max.as_str()
                && d["status"]
                    .as_i64()
                    .is_some_and(|s| (200..400).contains(&s))
                && hex_id(string(d, "response_sha256")?, 64),
            "INVALID_WITNESS"
        );
        Some(json!({"path":d["path"],"status":d["status"],"bytes":d["bytes"],"response_sha256":d["response_sha256"]}).to_string())
    };
    db.execute(
        "UPDATE window_turns SET proposed=?,evidence=? WHERE job=?",
        params![p["expires_at"].as_str(), proof, job],
    )?;
    Ok(())
}
pub fn transition(db: &Connection, job: &str, state: &str, code: &str) -> Result<()> {
    if code == "CELL_INPUT_REQUIRED" {
        return Ok(());
    }
    if state == "dispatching" {
        db.execute("UPDATE window_turns SET launched=1 WHERE job=?", [job])?;
        return Ok(());
    }
    if matches!(state, "running" | "accepted" | "needs_decision") {
        return Ok(());
    }
    let Some(w) = lookup(db, job)? else {
        return Ok(());
    };
    if w["latest"] != job
        || !matches!(
            w["state"].as_str(),
            Some("preparing" | "working" | "closing")
        )
    {
        return Ok(());
    }
    let id = string(&w, "id")?;
    let op = string(&w, "action")?;
    let launched = w["launched"] == 1;
    let outcome = if state == "completed" {
        if op == "close" {
            db.execute(
                "UPDATE test_windows SET state='closed',expires_at=NULL,cleanup_due=0 WHERE id=?",
                [id],
            )?;
            "verified"
        } else {
            let end = string(&w, "proposed")?;
            let ev = string(&w, "evidence")?;
            ensure!(end > now().as_str());
            let hard = match w["hard_end"].as_str() {
                Some(s) => s.to_owned(),
                None => after(
                    end,
                    60 * (w["max_minutes"].as_i64().context("DURATION")?
                        - w["minutes"].as_i64().context("DURATION")?),
                )?,
            };
            db.execute(
                "UPDATE test_windows SET state='ready',expires_at=?,hard_end=?,proof=? WHERE id=?",
                [end, &hard, ev, id],
            )?;
            "due"
        }
    } else if !launched && op == "open" {
        db.execute(
            "UPDATE test_windows SET state='closed',cleanup_due=0 WHERE id=?",
            [id],
        )?;
        "not_started"
    } else if !launched
        && (op != "close"
            || (state == "expired"
                && db::exists(db, "SELECT 1 FROM jobs WHERE id=? AND source='cell'", [job])?))
    {
        let prior = string(&w, "parent")?;
        db.execute(
            "UPDATE test_windows SET state=?,latest=? WHERE id=?",
            [string(&w, "old_state")?, prior, id],
        )?;
        // The attempt remains auditable. Only the live, unchanged window regains
        // ownership of the next operation, preserving its original authority.
        db.execute("UPDATE work_items SET latest=?1,status=COALESCE(
   (SELECT CASE WHEN state='completed' THEN 'review' ELSE state END FROM jobs WHERE id=?1),'blocked'),
   updated=?2,recovery='due' WHERE latest=?3",params![prior,now(),job])?;
        "due"
    } else if op == "close" {
        db.execute(
            "UPDATE test_windows SET state=?,cleanup_due=0 WHERE id=?",
            [
                if state == "unknown" {
                    "unknown"
                } else {
                    "failed"
                },
                id,
            ],
        )?;
        "unverified"
    } else if op == "open" || state == "unknown" {
        db.execute(
            "UPDATE test_windows SET state='unknown',cleanup_due=1 WHERE id=?",
            [id],
        )?;
        "unverified"
    } else {
        db.execute(
            "UPDATE test_windows SET state='unverified' WHERE id=?",
            [id],
        )?;
        "due"
    };
    db.execute(
        "UPDATE work_items SET recovery=? WHERE latest=?",
        [outcome, job],
    )?;
    Ok(())
}
/// Compute, but never execute, cleanup requests. The regular queue applies exactly the same authorization checks.
pub fn due(db: &Connection, grants: &Value, clock: &str) -> Result<Vec<Value>> {
    let mut todo = vec![];
    for w in outstanding(db)? {
        if !(w["cleanup_due"] == 1
            || ((w["state"] == "ready" || w["state"] == "unverified")
                && w["expires_at"].as_str().is_some_and(|t| t <= clock)))
        {
            continue;
        }
        let t = string(&w, "target")?;
        let g = string(&w, "grant")?;
        let latest = string(&w, "latest")?;
        if digest(&grants[t]) != g {
            continue;
        }
        // A request for an evidence file is still the same close operation.
        // Do not enqueue an independent Host copy behind a pending Cell one.
        let revision = string(&w, "revision")?;
        let task = format!("delegate:{g}:inspect:{revision}:close:{latest}");
        let deliver = (grants[t]["config"]["scope"] == "deliver")
            .then(|| format!("delegate:{g}:deliver:{revision}:close:{latest}"));
        let prior = db::rows(
            db,
            "SELECT state,source FROM jobs WHERE json_extract(request,'$.target')=?
                AND json_extract(request,'$.task') IN (?,?)",
            params![t, task, deliver],
        )?;
        if prior.iter().any(|r| {
            matches!(
                r["state"].as_str(),
                Some("accepted" | "dispatching" | "running" | "needs_decision")
            )
        }) {
            continue;
        }
        if prior
            .iter()
            .any(|r| r["source"] == "host" && r["state"] == "cancelled")
        {
            db.execute(
                "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
                [string(&w, "id")?],
            )?;
            db.execute(
                "UPDATE work_items SET recovery='unverified' WHERE latest=?",
                [latest],
            )?;
            continue;
        }
        let mut context=vec!["Host expiry or interruption. Close only this test window. Verify resource removal and restoration.".to_owned()];
        if !prior.is_empty() {
            context.push(format!(
                "Prior unclaimed cleanup requests: {}.",
                prior.len()
            ))
        }
        todo.push(json!({"v":2,"id":new_id(),"task":task,"target":t,"created_at":clock,"expires_at":after(clock,3600)?,"context":context}));
    }
    Ok(todo)
}
#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    // Frozen detached Git source. No checkout, user repository or remote.
    pub(crate) fn cached_revision(root: &Path, id: &str) -> Result<String> {
        use flate2::{write::ZlibEncoder, Compression};
        use sha1::Sha1;
        let git = base(root, &json!({"id":id}))?.join("source");
        crate::mkdir(&git.join("refs/heads"))?;
        let object = |kind: &str, data: &[u8]| -> Result<String> {
            let mut bytes = format!("{kind} {}\0", data.len()).into_bytes();
            bytes.extend(data);
            let oid = hex::encode(Sha1::digest(&bytes));
            let dir = git.join("objects").join(&oid[..2]);
            crate::mkdir(&dir)?;
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
            encoder.write_all(&bytes)?;
            crate::put(&dir.join(&oid[2..]), &encoder.finish()?)?;
            Ok(oid)
        };
        let mut name = b"100644 note.txt\0".to_vec();
        name.extend(hex::decode(object("blob", b"fixture\n")?)?);
        let tree = object("tree", &name)?;
        let author = "Test <fixture@example.invalid> 1700000000 +0000";
        let revision = object(
            "commit",
            format!("tree {tree}\nauthor {author}\ncommitter {author}\n\nsynthetic\n").as_bytes(),
        )?;
        crate::put(&git.join("HEAD"), format!("{revision}\n").as_bytes())?;
        Ok(revision)
    }

    #[test]
    fn scope_recovery_and_clock() -> Result<()> {
        let tmp = scratch()?;
        let db = db::connect(tmp.path())?;
        let id = new_id();
        let c = json!({"target":"host","window":{"minutes":60,"max_minutes":120},"preview_domain":"example.invalid"});
        let g = digest(&c);
        let v = "c".repeat(40);
        let open = |job| {
            claim(
                &db,
                Claim {
                    job,
                    config: &c,
                    token: &g,
                    revision: &v,
                    action: "open",
                    parent: None,
                },
            )
        };
        let w = open(&id)?;
        assert!(open(&new_id()).is_err());
        assert_eq!(scope_choice(&db, &w, &id)?, None);
        transition(&db, &id, "dispatching", "DISPATCHING")?;
        transition(&db, &id, "blocked", "CELL_INPUT_REQUIRED")?;
        let answer = new_id();
        let ww = resume_question(&db, &id, &answer, &g)?.unwrap();
        assert_eq!(w["id"], ww["id"]);
        assert!(resume_question(&db, &id, &new_id(), &g).is_err());
        transition(&db, &answer, "unknown", "INTERRUPTED")?;
        let expired = due(&db, &json!({"host":c}), &now())?;
        assert_eq!(expired.len(), 1);
        let close = string(&expired[0], "id")?;
        claim(
            &db,
            Claim {
                job: close,
                config: &c,
                token: &g,
                revision: &v,
                action: "close",
                parent: Some(&answer),
            },
        )?;
        assert!(stage(&db, close, &json!({"removed":true})).is_err());
        transition(&db, close, "unknown", "EXEC_UNCERTAIN")?;
        assert_eq!(outstanding(&db)?[0]["state"], "unknown");
        assert!(due(&db, &json!({"host":c}), &now())?.is_empty());
        Ok(())
    }
}
