//! Host-only continuity records. A stream is armed before the turn is sent.
//! Nothing that arrives via a Cell letter may select a thread or release a fence.
use super::{digest, field};
use anyhow::{ensure, Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};

pub(super) struct Ledger<'a> {
    db: &'a Connection,
    pub key: String,
    pub job: String,
    scope: String,
    pub thread: Option<String>,
    pub checkpoint: Value,
    pub previous_usage: Value,
    previous_job: Option<String>,
    snapshot: Value,
    verified_history: bool,
    generation: i64,
    before_seq: i64,
    pub armed: bool,
    recover: bool,
}

fn schema(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_threads(
        work_id TEXT PRIMARY KEY,scope TEXT NOT NULL,thread_id TEXT,phase TEXT NOT NULL,
        job TEXT NOT NULL,checkpoint TEXT NOT NULL,usage TEXT NOT NULL,generation INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS runtime_attempts(
        job TEXT NOT NULL, generation INTEGER NOT NULL, work_id TEXT NOT NULL, phase TEXT NOT NULL,
        reason TEXT, stamp TEXT NOT NULL, PRIMARY KEY(job,generation));
        CREATE TABLE IF NOT EXISTS runtime_receipts(
        job TEXT NOT NULL,generation INTEGER NOT NULL,work_id TEXT NOT NULL,snapshot TEXT,
        receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(job,generation));
        CREATE TABLE IF NOT EXISTS codex_usage(job TEXT PRIMARY KEY,facts TEXT NOT NULL);",
    )?;
    Ok(())
}

/// Durable execution state. An orphaned arm is never interpreted as an unsent job.
/// Only return a checkpoint after re-hashing both the receipt and its action log.
pub fn attempt(db: &Connection, job: &str) -> Result<Value> {
    use crate::db::{exists, one};
    let _snapshot = super::read_snapshot(db)?;
    let has = |name: &str| {
        exists(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
        )
    };
    let row = if has("runtime_attempts")? {
        one(
            db,
            "SELECT phase,reason,work_id,generation,stamp FROM runtime_attempts
            WHERE job=? ORDER BY generation DESC LIMIT 1",
            [job],
        )?
    } else {
        None
    };
    let Some(mut out) = row else {
        let prior = has("agent_checks")?
            && exists(db, "SELECT 1 FROM agent_checks WHERE job=?1 LIMIT 1", [job])?;
        return Ok(if prior {
            json!({"phase":"uncertain","reconciliation_required":true,"reason":"UNTRACKED_COMMANDS"})
        } else {
            json!({"phase":"not_sent","reconciliation_required":false,"reason":null})
        });
    };
    out["reconciliation_required"] = json!(true);
    if out["phase"] != "settled" {
        return Ok(out);
    }
    if has("runtime_receipts")? {
        if let Some(checkpoint) = verified_checkpoint(db, job, &out, has("agent_checks")?)? {
            out["checkpoint"] = checkpoint;
            out["reconciliation_required"] = json!(false);
            return Ok(out);
        }
    }
    out["reason"] = json!("PRIOR_EVIDENCE_UNVERIFIED");
    Ok(out)
}

fn verified_pause(pause: &Value, count: u64, verified: bool) -> bool {
    let acknowledged = pause["interrupt_ack"] == true && pause["turn_interrupted"] == true;
    pause["confirmed"] == true
        && pause["server_stopped"] == true
        && pause["stopped_at"].is_string()
        && match pause["boundary"].as_str() {
            Some("before_first_operation") => count == 0 && acknowledged,
            Some("verified_operation") => count > 0 && verified && acknowledged,
            Some("isolated_environment_removed") => {
                pause["containers_removed"] == true
                    && (acknowledged || pause["between_steps"] == true)
            }
            _ => false,
        }
}

/// Budget extension may resume an unsent job or a confirmed checkpoint. It
/// must not turn a timeout of unknown outcome into an implicit retry.
pub fn budget_ready(db: &Connection, job: &str) -> Result<bool> {
    let state = attempt(db, job)?;
    let checkpoint = &state["checkpoint"];
    let pause = &checkpoint["pause"];
    Ok(state["reconciliation_required"] == false
        && (state["phase"] == "not_sent"
            || state["phase"] == "settled"
                && state["reason"] == "needs_budget"
                && checkpoint["outcome"] == "needs_budget"
                && checkpoint["snapshot"]
                    .as_str()
                    .is_some_and(|s| crate::hex_id(s, 64))
                && checkpoint["commands"]
                    .as_u64()
                    .is_some_and(|n| verified_pause(pause, n, checkpoint["verified"] == true))))
}

fn verified_checkpoint(
    db: &Connection,
    job: &str,
    view: &Value,
    checks: bool,
) -> Result<Option<Value>> {
    let key = field(view, "work_id")?;
    let generation = view["generation"].as_i64().context("MISSING_GENERATION")?;
    let Some(row) = crate::db::one(
        db,
        "SELECT snapshot,receipt,receipt_digest FROM runtime_receipts
        WHERE job=?1 AND generation=?2 AND work_id=?3",
        params![job, generation, key],
    )?
    else {
        return Ok(None);
    };
    let Ok(receipt) = crate::decode(field(&row, "receipt")?.as_bytes()) else {
        return Ok(None);
    };
    if digest(&json!([job, generation, key, receipt])) != row["receipt_digest"]
        || receipt["outcome"] != view["reason"]
        || row["snapshot"] != receipt["snapshot"]
    {
        return Ok(None);
    }
    let Some(count) = receipt["commands"].as_u64().filter(|n| *n <= 10000) else {
        return Ok(None);
    };
    let Some(seq) = receipt["last_step_seq"].as_i64() else {
        return Ok(None);
    };
    let mut trace = vec![];
    if let Some(before) = receipt["before_seq"].as_i64() {
        if checks {
            let next: i64 = db.query_row(
                "SELECT COUNT(*) FROM agent_checks WHERE job=?1 AND seq>?2",
                params![job, before],
                |r| r.get(0),
            )?;
            if next != count as i64 {
                return Ok(None);
            }
        }
        if count > 0 && seq <= before {
            return Ok(None);
        }
    }
    if count > 0 {
        if !checks {
            return Ok(None);
        }
        let rows = crate::db::rows(
            db,
            "SELECT seq,action,program_digest,exit,output_digest,verified FROM agent_checks
            WHERE job=?1 AND seq<=?2 ORDER BY seq DESC LIMIT ?3",
            params![job, seq, count],
        )?;
        if rows.len() != count as usize || rows[0]["seq"] != seq {
            return Ok(None);
        }
        for row in rows.into_iter().rev() {
            if row["verified"] != 1 && row["verified"] != 0 {
                return Ok(None);
            }
            trace.push(json!([
                row["action"],
                row["program_digest"],
                row["exit"],
                row["output_digest"],
                row["verified"] == 1
            ]));
        }
    }
    if receipt["verified"] != trace.last().is_some_and(|step| step[4] == true)
        || digest(&Value::Array(trace)) != receipt["trace"]
    {
        return Ok(None);
    }
    Ok(Some(receipt))
}

impl<'a> Ledger<'a> {
    pub fn load(db: &'a Connection, req: &Value, elevated: bool, mode: &str) -> Result<Self> {
        schema(db)?;
        let _snapshot = super::read_snapshot(db)?;
        let job = field(req, "id")?.to_owned();
        let wid = field(req, "work_id")?;
        let inspection = req["inspection_only"] == true;
        let closing = req["window"]["action"] == "close";
        let key = if inspection {
            format!("{wid}/verify/{job}")
        } else if closing {
            format!("{wid}/close/{job}")
        } else {
            wid.to_string()
        };
        let scope = digest(&json!([
            req["target"],
            req["grant"],
            req["config"]["project"],
            req["config"]["runtime"],
            req["config"]["scope"],
            req["window"]["id"],
            req["agent_home"],
            mode,
            elevated,
            closing,
            inspection
        ]));
        let row=db.query_row("SELECT scope,thread_id,phase,checkpoint,usage,generation,job FROM runtime_threads WHERE work_id=?1",
            [&key],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,String>(2)?,
                r.get::<_,String>(3)?,r.get::<_,String>(4)?,r.get::<_,i64>(5)?,r.get::<_,String>(6)?))).optional()?;
        let mut me = Self {
            db,
            key,
            job,
            scope,
            thread: None,
            checkpoint: Value::Null,
            previous_usage: json!({}),
            generation: 0,
            before_seq: 0,
            armed: false,
            recover: false,
            previous_job: None,
            snapshot: req["snapshot"].clone(),
            verified_history: false,
        };
        if let Some((scope, thread, phase, checkpoint, usage, generation, previous_job)) = row {
            me.previous_job = Some(previous_job);
            me.generation = generation;
            if phase != "settled" {
                ensure!(req["reconciled"] == true, "PRIOR_EXECUTION_UNCERTAIN");
                // Never replay the prompt of a turn whose side effects were unclear.
                me.recover = true;
            } else if scope == me.scope {
                me.thread = thread;
                me.previous_usage = crate::decode(usage.as_bytes())?;
            }
            if scope == me.scope && phase == "settled" {
                me.checkpoint = crate::decode(checkpoint.as_bytes())?;
                me.verify_history()?;
            }
        }
        let prior:Option<(String,String)>=db.query_row("SELECT phase,coalesce(reason,'') FROM runtime_attempts WHERE job=?1 ORDER BY generation DESC LIMIT 1",
            [&me.job],|r|Ok((r.get(0)?,r.get(1)?))).optional()?;
        if let Some((phase, reason)) = prior {
            let resolved = matches!(
                (reason.as_str(), req["data"]["resolved"].as_str()),
                ("needs_auth", Some("HOST_AUTH_REQUIRED"))
                    | ("needs_decision", Some("ROADMAP_REQUIRED"))
            );
            let extension = reason == "needs_budget"
                && req["data"]["resolved"] == "BUDGET_REQUIRED"
                && me.verified_history
                && me.previous_job.as_ref() == Some(&me.job)
                && me.snapshot == me.checkpoint["snapshot"]
                && budget_ready(db, &me.job)?;
            ensure!(
                phase == "settled" && (resolved || extension),
                "DUPLICATE_RUNTIME_DISPATCH"
            );
        }
        Ok(me)
    }
    fn verify_history(&mut self) -> Result<()> {
        let Some(job) = self.previous_job.as_ref() else {
            return Ok(());
        };
        let verified = attempt(self.db, job)?;
        ensure!(
            verified["phase"] == "settled"
                && verified["generation"] == self.generation
                && verified["work_id"] == self.key
                && verified["reconciliation_required"] == false
                && verified["checkpoint"] == self.checkpoint,
            "PRIOR_EVIDENCE_UNVERIFIED"
        );
        if self.checkpoint.get("binding").is_some() {
            ensure!(
                self.checkpoint["binding"]
                    == digest(&json!([self.scope, self.thread, self.previous_usage])),
                "THREAD_MISMATCH"
            );
        } else {
            // A prior release may have bound commands but not the private
            // thread. Retain its observations without attaching a loose ID.
            self.thread = None;
            self.previous_usage = json!({});
            self.recover = true;
        }
        self.verified_history = true;
        Ok(())
    }
    pub fn missing(&mut self) -> Result<()> {
        self.verify_history()?;
        ensure!(self.verified_history, "PRIOR_EVIDENCE_UNVERIFIED");
        self.thread = None;
        self.previous_usage = json!({});
        self.recover = true;
        Ok(())
    }
    pub fn context(&self) -> Value {
        json!({"prior_receipt":self.checkpoint,"verified_history":self.verified_history,"reconstructed":self.recover,
            "source_changed":!self.checkpoint.is_null()&&self.checkpoint["snapshot"]!=self.snapshot,
            "continuity":if self.thread.is_some(){"resumed"}else if self.generation>0{"restored"}else{"new"}})
    }
    pub fn arm(&mut self, thread: &str) -> Result<()> {
        ensure!(
            !self.armed && !thread.is_empty() && thread.len() <= 128,
            "INVALID_THREAD"
        );
        if let Some(expect) = &self.thread {
            ensure!(thread == expect, "THREAD_MISMATCH")
        }
        let next = self
            .generation
            .checked_add(1)
            .context("GENERATION_OVERFLOW")?;
        let tx = crate::db::write(self.db)?;
        let before_seq = if crate::db::exists(
            &tx,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_checks'",
            [],
        )? {
            tx.query_row(
                "SELECT COALESCE(max(seq),0) FROM agent_checks WHERE job=?1",
                [&self.job],
                |r| r.get(0),
            )?
        } else {
            0
        };
        let changed = if self.generation == 0 {
            tx.execute("INSERT OR IGNORE INTO runtime_threads(work_id,scope,thread_id,phase,job,checkpoint,usage,generation)
                    VALUES(?1,?2,?3,'armed',?4,?5,?6,?7)",
                params![self.key,self.scope,thread,self.job,self.checkpoint.to_string(),self.previous_usage.to_string(),next])?
        } else {
            tx.execute("UPDATE runtime_threads SET scope=?2,thread_id=?3,phase='armed',job=?4,checkpoint=?5,usage=?6,generation=?7
                WHERE work_id=?1 AND generation=?8",
                params![self.key,self.scope,thread,self.job,self.checkpoint.to_string(),self.previous_usage.to_string(),next,self.generation])?
        };
        ensure!(changed == 1, "WORK_MOVED");
        tx.execute("INSERT INTO runtime_attempts(job,generation,work_id,phase,reason,stamp) VALUES(?1,?2,?3,'armed',?4,?5)",
            params![self.job,next,self.key,self.context()["continuity"].as_str(),crate::now()])?;
        tx.commit()?;
        self.before_seq = before_seq;
        self.armed = true;
        self.generation = next;
        self.thread = Some(thread.to_owned());
        Ok(())
    }
    pub fn settle(&mut self, verdict: &Value, usage: &Value) -> Result<()> {
        ensure!(self.armed, "UNARMED_RUNTIME");
        let count = verdict["commands"].as_u64().unwrap_or(0);
        let trace = verdict["trace"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| digest(&json!([])));
        let verified = verdict["steps"]
            .as_array()
            .and_then(|v| v.last())
            .is_some_and(|s| s["verified"] == true);
        let mut checkpoint = json!({"outcome":verdict["outcome"],"summary":verdict["summary"],
            "commands":count,"trace":trace,"snapshot":self.snapshot,"verified":verified});
        if let Some(raw) = verdict["model_outcome"].as_str() {
            checkpoint["model_outcome"] = json!(raw);
        }
        if let Some(by) = verdict["overridden_by"].as_str() {
            checkpoint["overridden_by"] = json!(by);
        }
        if verdict["outcome"] == "needs_budget" {
            let pause = &verdict["pause"];
            ensure!(
                verified_pause(pause, count, verified),
                "BUDGET_INTERRUPTION_UNVERIFIED"
            );
            checkpoint["pause"] = pause.clone();
        }
        if let Some(cleanup) = verdict["deployment"]["removed"].as_bool() {
            checkpoint["remote_cleanup"] = json!(cleanup);
        }
        let tx = crate::db::write(self.db)?;
        let seq: i64 = if count > 0 {
            tx.query_row(
                "SELECT COALESCE(max(seq),0) FROM agent_checks WHERE job=?1",
                [&self.job],
                |r| r.get(0),
            )?
        } else {
            0
        };
        checkpoint["last_step_seq"] = json!(seq);
        checkpoint["before_seq"] = json!(self.before_seq);
        checkpoint["binding"] = json!(digest(&json!([self.scope, self.thread, usage])));
        let h = digest(&json!([self.job, self.generation, self.key, checkpoint]));
        tx.execute(
            "INSERT INTO runtime_receipts(job,generation,work_id,snapshot,receipt,receipt_digest)
            VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                self.job,
                self.generation,
                self.key,
                self.snapshot.as_str(),
                checkpoint.to_string(),
                h
            ],
        )?;
        ensure!(
            tx.execute(
                "UPDATE runtime_threads SET phase='settled',checkpoint=?4,usage=?5
                WHERE work_id=?1 AND generation=?2 AND job=?3 AND phase='armed'",
                params![
                    self.key,
                    self.generation,
                    self.job,
                    checkpoint.to_string(),
                    usage.to_string()
                ]
            )? == 1,
            "WORK_MOVED"
        );
        ensure!(tx.execute("UPDATE runtime_attempts SET phase='settled',reason=?3,stamp=?4 WHERE job=?1 AND generation=?2 AND phase='armed'",
            params![self.job,self.generation,field(verdict,"outcome")?,crate::now()])?==1,"WORK_MOVED");
        tx.commit()?;
        self.armed = false;
        Ok(())
    }

    pub fn uncertain(&mut self, reason: &str) -> Result<()> {
        if self.armed {
            let tx = crate::db::write(self.db)?;
            tx.execute("UPDATE runtime_threads SET phase='uncertain' WHERE work_id=?1 AND generation=?2 AND job=?3 AND phase='armed'",
                params![self.key,self.generation,self.job])?;
            tx.execute("UPDATE runtime_attempts SET phase='uncertain',reason=?3,stamp=?4 WHERE job=?1 AND generation=?2 AND phase='armed'",
                params![self.job,self.generation,reason,crate::now()])?;
            tx.commit()?;
            self.armed = false;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn req(job: &str) -> Value {
        json!({"work_id":"item","id":job,"grant":"pin","target":"local","config":{"project":"alpha","runtime":"host-cli"}})
    }
    #[test]
    fn durable_receipt_is_required_before_resumption() {
        let db = Connection::open_in_memory().unwrap();
        assert_eq!(attempt(&db, "a").unwrap()["phase"], "not_sent");
        let mut ledger = Ledger::load(&db, &req("a"), false, "ask").unwrap();
        ledger.arm("thread").unwrap();
        assert_eq!(attempt(&db, "a").unwrap()["phase"], "armed");
        let trace = digest(&json!([["verify", "program", 0, "output", true]]));
        db.execute_batch(
            "CREATE TABLE agent_checks(job,seq,action,program_digest,exit,output_digest,verified);
           INSERT INTO agent_checks VALUES('a',4,'verify','program',0,'output',1);",
        )
        .unwrap();
        ledger.settle(&json!({"summary":"ok","outcome":"done","commands":1,"trace":trace,"steps":[{"verified":true}]}),&json!({})).unwrap();
        let state = attempt(&db, "a").unwrap();
        assert_eq!(state["checkpoint"]["verified"], true);
        assert_eq!(state["reconciliation_required"], false);
        let mut pending = Ledger::load(&db, &req("b"), false, "ask").unwrap();
        db.execute("UPDATE agent_checks SET exit=1 WHERE job='a'", [])
            .unwrap();
        let state = attempt(&db, "a").unwrap();
        assert!(state["checkpoint"].is_null());
        assert_eq!(state["reconciliation_required"], true);
        assert!(pending.missing().is_err());
        assert!(Ledger::load(&db, &req("b"), false, "ask").is_err());
        db.execute("UPDATE agent_checks SET exit=0 WHERE job='a'", [])
            .unwrap();
        db.execute("UPDATE runtime_receipts SET receipt='{}' WHERE job='a'", [])
            .unwrap();
        assert_eq!(
            attempt(&db, "a").unwrap()["reason"],
            "PRIOR_EVIDENCE_UNVERIFIED"
        );
    }

    #[test]
    fn swapped_thread_cannot_resume_even_if_work_id_matches() {
        let db = Connection::open_in_memory().unwrap();
        let mut ledger = Ledger::load(&db, &req("a"), false, "ask").unwrap();
        ledger.arm("thread").unwrap();
        ledger
            .settle(
                &json!({"summary":"query","outcome":"needs_cell"}),
                &json!({}),
            )
            .unwrap();
        db.execute("UPDATE runtime_threads SET thread_id='foreign'", [])
            .unwrap();
        let e = Ledger::load(&db, &req("b"), false, "ask").err().unwrap();
        assert_eq!(e.to_string(), "THREAD_MISMATCH");
    }

    #[test]
    fn safe_budget_resume_needs_confirmed_stop_same_snapshot_and_authority() {
        let db = Connection::open_in_memory().unwrap();
        let mut r = req("a");
        r["snapshot"] = json!(crate::sha("input"));
        let mut ledger = Ledger::load(&db, &r, false, "ask").unwrap();
        assert!(budget_ready(&db, "a").unwrap());
        ledger.arm("thread").unwrap();
        assert!(!budget_ready(&db, "a").unwrap());
        let mut pause = json!({"outcome":"needs_budget","summary":"paused","pause":{"boundary":"before_first_operation","confirmed":false}});
        assert!(ledger.settle(&pause, &json!({})).is_err());
        pause["pause"]["confirmed"] = json!(true);
        assert!(ledger.settle(&pause, &json!({})).is_err());
        pause["pause"]["server_stopped"] = json!(true);
        pause["pause"]["stopped_at"] = json!(crate::now());
        pause["pause"]["interrupt_ack"] = json!(true);
        assert!(ledger.settle(&pause, &json!({})).is_err());
        pause["pause"]["turn_interrupted"] = json!(true);
        ledger.settle(&pause, &json!({})).unwrap();
        assert!(budget_ready(&db, "a").unwrap());
        assert!(Ledger::load(&db, &r, false, "ask").is_err());
        r["data"] = json!({"resolved":"BUDGET_REQUIRED"});
        assert_eq!(
            Ledger::load(&db, &r, false, "ask")
                .unwrap()
                .thread
                .as_deref(),
            Some("thread")
        );
        assert!(Ledger::load(&db, &r, true, "ask").is_err());
        r["snapshot"] = json!(crate::sha("changed"));
        assert!(Ledger::load(&db, &r, false, "ask").is_err());
        db.execute("UPDATE runtime_receipts SET receipt='{}'", [])
            .unwrap();
        assert!(!budget_ready(&db, "a").unwrap());
    }

    #[test]
    fn interrupted_budget_can_only_be_inspected_or_reconciled() {
        let db = Connection::open_in_memory().unwrap();
        let mut ledger = Ledger::load(&db, &req("a"), false, "ask").unwrap();
        assert_eq!(attempt(&db, "a").unwrap()["phase"], "not_sent");
        ledger.arm("thread").unwrap();
        ledger.uncertain("TIME_BUDGET_EXHAUSTED").unwrap();
        let state = attempt(&db, "a").unwrap();
        assert_eq!(state["reason"], "TIME_BUDGET_EXHAUSTED");
        assert_eq!(state["phase"], "uncertain");
        assert_eq!(state["reconciliation_required"], true);
        assert!(Ledger::load(&db, &req("b"), false, "ask").is_err());
        let mut request = req("b");
        request["inspection_only"] = json!(true);
        let read = Ledger::load(&db, &request, false, "ask").unwrap();
        assert!(read.thread.is_none());
        request["inspection_only"] = json!(false);
        request["reconciled"] = json!(true);
        assert!(Ledger::load(&db, &request, false, "ask")
            .unwrap()
            .thread
            .is_none());
        request["id"] = json!("a");
        assert!(Ledger::load(&db, &request, false, "ask").is_err());
    }

    #[test]
    fn separately_approved_recovery_is_a_new_execution_not_a_replay() {
        let db = Connection::open_in_memory().unwrap();
        let mut r = req("a");
        r["window"] = json!({"id":"window","action":"close"});
        let mut first = Ledger::load(&db, &r, true, "ask").unwrap();
        first.arm("first").unwrap();
        first.uncertain("STREAM_CLOSED").unwrap();
        assert!(Ledger::load(&db, &r, true, "ask").is_err());
        r["id"] = json!("b");
        let mut second = Ledger::load(&db, &r, true, "ask").unwrap();
        assert!(second.thread.is_none());
        assert_ne!(first.key, second.key);
        second.arm("new").unwrap();
        assert_eq!(attempt(&db, "a").unwrap()["phase"], "uncertain");
        assert_eq!(attempt(&db, "b").unwrap()["phase"], "armed");
    }

    #[test]
    fn replay_and_interrupted_dispatch_are_fenced() {
        let db = Connection::open_in_memory().unwrap();
        let a = req("a");
        let mut l = Ledger::load(&db, &a, false, "ask").unwrap();
        let mut peer = Ledger::load(&db, &req("b"), false, "ask").unwrap();
        l.arm("thread").unwrap();
        assert!(peer.arm("other").is_err());
        drop(l);
        assert!(Ledger::load(&db, &a, false, "ask").is_err());
        assert!(Ledger::load(&db, &req("b"), false, "ask").is_err());
        let mut b = req("b");
        b["reconciled"] = json!(true);
        let mut next = Ledger::load(&db, &b, false, "ask").unwrap();
        assert!(next.thread.is_none());
        next.arm("fresh").unwrap();
        next.uncertain("STREAM_CLOSED").unwrap();
        assert!(Ledger::load(&db, &b, false, "ask").is_err());
        let mut read = req("check");
        read["inspection_only"] = json!(true);
        let isolated = Ledger::load(&db, &read, false, "ask").unwrap();
        assert!(isolated.thread.is_none());
    }
    #[test]
    fn resume_requires_same_scope_and_unique_dispatch() {
        let db = Connection::open_in_memory().unwrap();
        let a = req("a");
        let mut l = Ledger::load(&db, &a, false, "ask").unwrap();
        l.arm("thread").unwrap();
        l.settle(
            &json!({"outcome":"needs_cell","summary":"inspect"}),
            &json!({"total":5}),
        )
        .unwrap();
        assert!(Ledger::load(&db, &a, false, "ask").is_err());
        let b = req("b");
        let mut r = Ledger::load(&db, &b, false, "ask").unwrap();
        assert_eq!(r.thread.as_deref(), Some("thread"));
        assert_eq!(r.previous_usage["total"], 5);
        assert!(r.arm("wrong").is_err());
        let changed = Ledger::load(&db, &b, true, "ask").unwrap();
        assert!(changed.thread.is_none() && changed.checkpoint.is_null());
        r.missing().unwrap();
        assert!(r.thread.is_none());
        assert_eq!(r.context()["prior_receipt"]["summary"], "inspect");
        r.arm("restored").unwrap();
    }

    #[test]
    fn settle_records_raw_model_outcome_and_override_phase() {
        let db = Connection::open_in_memory().unwrap();
        let mut l = Ledger::load(&db, &req("a"), false, "ask").unwrap();
        l.arm("thread").unwrap();
        l.settle(
            &json!({
                "outcome": "blocked",
                "model_outcome": "needs_cell",
                "overridden_by": "reconcile",
                "summary": "CLI result uncertain. Agent summary: Clarify boundary."
            }),
            &json!({"total": 1}),
        )
        .unwrap();
        let state = attempt(&db, "a").unwrap();
        assert_eq!(state["reconciliation_required"], false);
        assert_eq!(state["checkpoint"]["outcome"], "blocked");
        assert_eq!(state["checkpoint"]["model_outcome"], "needs_cell");
        assert_eq!(state["checkpoint"]["overridden_by"], "reconcile");
        db.execute(
            "UPDATE runtime_receipts SET receipt=replace(receipt,'needs_cell','blocked') WHERE job='a'",
            [],
        )
        .unwrap();
        let tampered = attempt(&db, "a").unwrap();
        assert_eq!(tampered["reconciliation_required"], true);
        assert_eq!(tampered["reason"], "PRIOR_EVIDENCE_UNVERIFIED");
    }
}
