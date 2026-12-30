//! Scheduling, including follow-up admission and cleanup independent of model life.
use crate::*;
use mail::Host;
use rusqlite::params;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

// Pick exactly one worker from immutable request data, including after a
// restart or an App review. This is only routing. The delegation handler
// still validates the grant, parent and revision and claims the window.
fn is_close(task: &str) -> bool {
    task.starts_with("delegate:") && task.split(':').nth(4) == Some("close")
}

impl Host {
    pub fn settings(&self, id: &str) -> Result<Value> {
        let mut settings = runtime::settings::defaults();
        if let Some(raw) = db::text(
            &self.db,
            "SELECT settings FROM job_progress WHERE job=?",
            [id],
        )? {
            let cfg = decode(raw.as_bytes())?;
            runtime::settings::clean(&cfg, false)?;
            settings
                .as_object_mut()
                .unwrap()
                .extend(cfg.as_object().unwrap().clone());
        }
        Ok(settings)
    }
    pub fn check(&self, job: &str) -> Result<()> {
        ensure!(!self.stopped(), "HOST_STOPPED");
        ensure!(!self.cancelled(job)?, "CANCELLED");
        if self.db.is_autocommit() {
            self.scan(true)?
        }
        Ok(())
    }
    pub fn fence(&self, id: &str, mode: &str) -> Result<()> {
        self.check(id)?;
        let cleanup = windows::lookup(&self.db, id)?.is_some_and(|w| w["action"] == "close");
        let _dispatch_lock = lock_file(&self.root.join("private/dispatch.lock"), true)?;
        let tx = rusqlite::Transaction::new_unchecked(
            &self.db,
            rusqlite::TransactionBehavior::Immediate,
        )?;
        ensure!(
            db::exists(
                &tx,
                "SELECT 1 FROM jobs WHERE id=? AND state='accepted'",
                [id]
            )?,
            "ALREADY_STARTED"
        );
        tx.execute(
            "INSERT OR IGNORE INTO execution(job,mode) VALUES(?,?)",
            [id, mode],
        )?;
        ensure!(
            db::exists(
                &tx,
                "SELECT 1 FROM execution WHERE job=? AND mode=?",
                [id, mode]
            )?,
            "MODE_CHANGED"
        );
        if !cleanup && workflow::item(&tx, id)?.is_some() {
            ensure!(
                workflow::begin(&tx, id, chrono::Utc::now().timestamp())? > 0,
                "BUDGET_REQUIRED"
            );
        }
        self.transition(id, "dispatching", "DISPATCHING", "host", None)?;
        if mode == "host-agent" {
            recovery::armed_for_dispatch(&tx, id)?;
        }
        tx.commit()?;
        db::checkpoint(&self.root, &self.db, Some(id))?;
        self.publish(id)?;
        Ok(())
    }
    pub fn followups(&self) -> Result<()> {
        self.followups_for(false)
    }
    fn followups_for(&self, separate: bool) -> Result<()> {
        let db = &self.db;
        let clock = now();
        let active = grants::active(&self.root, &self.route)?;
        for row in db::rows(db,"SELECT j.id,j.code,j.state,j.updated,j.request,j.seq,j.source,a.grant_id FROM jobs j LEFT JOIN agent_runs a ON j.id=a.job
    WHERE j.state='needs_decision' OR j.code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED')",[])?{
   let id=string(&row,"id")?;let r=decode(string(&row,"request")?.as_bytes())?;
   if separate&&self.cleanup_only!=(row["source"]=="host"||is_close(string(&r,"task")?)){continue}
   if !plans::available(self,id)?{continue}
   if self.cancelled(id)?{self.change(id,"cancelled","CANCELLED","none",None)?;continue}
   if let Some(grant)=row["grant_id"].as_str(){
    if digest(&active[string(&r,"target")?])!=grant{self.change(id,"blocked","GRANT_UNAVAILABLE","host",None)?;continue}
   }
   if let Some(w)=windows::lookup(db,id)?{
    // Do not wait indefinitely for an answer with live, still-preparing resources.
    let cutoff=after(string(&row,"updated")?,60*w["minutes"].as_i64().unwrap_or(60))?;
    if (w["action"]!="close"&&w["expires_at"].as_str().is_some_and(|t|t<=clock.as_str()))||cutoff<=clock{
     self.change(id,"expired","EXPIRED","host",None)?;continue
    }
   }
   if row["state"]!="needs_decision"{continue}
   let tx=db::write(db)?;
   if tx.execute("UPDATE resolutions SET consumed=1 WHERE job=? AND seq=? AND consumed=0",params![id,row["seq"].as_i64()])?==1{
    tx.execute("UPDATE jobs SET notified=0 WHERE id=?",[id])?;
    self.transition(id,"accepted","HOST_RESUMED","host",None)?;tx.commit()?;self.publish(id)?;
   }
  }
        if !self.cleanup_only {
            for w in windows::outstanding(db)? {
                if w["action"] != "close"
                    && w["expires_at"]
                        .as_str()
                        .is_some_and(|end| end <= clock.as_str())
                {
                    let latest = string(&w, "latest")?;
                    if db::exists(
                        db,
                        "SELECT 1 FROM jobs WHERE id=? AND state='accepted'",
                        [latest],
                    )? {
                        self.change(latest, "expired", "EXPIRED", "host", None)?;
                    }
                }
            }
        }
        if separate && !self.cleanup_only {
            return Ok(());
        }
        for req in windows::due(db, &active, &clock)? {
            if self.accept(&req, "host")? == "NEW" {
                write_json(
                    &self.root.join(format!("out/{}.json", string(&req, "id")?)),
                    &req,
                )?;
            }
        }
        Ok(())
    }
    fn purge(&self) -> Result<()> {
        let dir = self.root.join("private/windows");
        if !dir.try_exists()? {
            return Ok(());
        }
        private(&dir)?;
        for entry in fs::read_dir(dir)? {
            let e = entry?;
            let name = e.file_name();
            let Some(id) = name.to_str().filter(|s| uid(s)) else {
                continue;
            };
            let Some(grant) = db::text(
                &self.db,
                "SELECT grant_id FROM test_windows WHERE id=? AND state='closed'",
                [id],
            )?
            else {
                continue;
            };
            let _lock = grants::locked(&self.root)?;
            private(&e.path())?;
            let key = consent::window_key(&grant, &json!({"id":id}));
            let folder = self.root.join("private/desktop");
            if folder.try_exists()? {
                private(&folder)?;
                let prefix = format!("permit-{key}-");
                for p in fs::read_dir(&folder)? {
                    let name = p?.file_name();
                    if let Some(resource) = name
                        .to_str()
                        .and_then(|s| s.strip_prefix(&prefix))
                        .and_then(|s| s.strip_suffix(".json"))
                    {
                        consent::remember(&self.root, &key, resource, Some(false))?;
                    }
                }
            }
            fs::remove_dir_all(e.path())?;
        }
        Ok(())
    }
    pub fn tick(&self) -> Result<bool> {
        self.schedule(false)
    }
    pub(crate) fn schedule(&self, separate: bool) -> Result<bool> {
        self.scan(false)?;
        // A stale close must still receive a terminal receipt if the window
        // finished while its request was queued.
        if self.cleanup_only
            && !db::exists(
                &self.db,
                "SELECT 1 FROM test_windows WHERE state NOT IN ('closed','released_unverified')
             UNION ALL SELECT 1 FROM jobs WHERE state IN ('accepted','needs_decision') LIMIT 1",
                [],
            )?
        {
            return Ok(false);
        }
        self.followups_for(separate)?;
        if !self.cleanup_only {
            self.purge()?;
        }
        let policy = runtime::settings::load(&self.root)?;
        let hourly = policy["global"]["hourly"]
            .as_i64()
            .or_else(|| self.route["hourly_limit"].as_i64())
            .context("HOURLY_LIMIT")?;
        let clock = now();
        let calls:i64=self.db.query_row("SELECT count(*) FROM events WHERE state='dispatching' AND code='DISPATCHING' AND stamp>?",[after(&clock,-3600)?],|row|row.get(0))?;
        for row in db::rows(&self.db,"SELECT id,request,source,code FROM jobs WHERE state='accepted' ORDER BY source!='host',code='WAITING_CAPACITY',rowid",[])?{
   let id=string(&row,"id")?;
   let mut r=decode(string(&row,"request")?.as_bytes())?;
   let task=string(&r,"task")?.to_owned();
   let is_close=is_close(&task);
   if separate&&self.cleanup_only!=(row["source"]=="host"||is_close){continue}
   if self.stopped(){break}
   if self.cancelled(id)?{self.change(id,"cancelled","CANCELLED","none",None)?;return Ok(true)}
   if self.cleanup_only{ensure!(is_close,"INVALID_RECOVERY_TASK");}
   let settings=self.settings(id)?;
   // Only the Host's actual resume event starts a new review period. Derive
   // it from persisted time so rescans and restarts cannot extend it.
   let resume=db::text(&self.db,"SELECT stamp FROM events WHERE job=? AND code='HOST_RESUMED' ORDER BY seq DESC LIMIT 1",[id])?;
   let ttl=settings["queue"].as_i64().context("QUEUE")?*60;
   let end=after(resume.as_deref().unwrap_or(string(&r,"created_at")?),ttl.min(3600))?;
   if resume.is_some()||end.as_str()<string(&r,"expires_at")?{r["expires_at"]=end.into();}
   if string(&r,"expires_at")?<=clock.as_str(){self.change(id,"expired","EXPIRED","dsh",None)?;return Ok(true)}
   if row["code"]=="AWAITING_APPROVAL"&&!consent::ready(&self.root,id){continue}
   if !is_close&&calls>=hourly{
    if row["code"]!="WAITING_CAPACITY"&&row["code"]!="AWAITING_APPROVAL"{self.change(id,"accepted","WAITING_CAPACITY","host",None)?;}
    continue
   }
   self.phase("dispatch");
   let result=if task.starts_with("delegate:")||task.starts_with("respond:"){delegation::dispatch(self,&r)}
   else if task.starts_with("run:")||task.starts_with("report:"){plans::dispatch(self,&r)}
   else{readonly::dispatch(self,&r)};
   if let Err(error)=result{
    self.failed(id,&error)?;
    let state=db::text(&self.db,"SELECT state FROM jobs WHERE id=?",[id])?.context("MISSING_JOB")?;
    let reason=error.to_string();
    let running=matches!(state.as_str(),"dispatching"|"running");
    if !is_close && matches!(reason.as_str(),"BUDGET_REQUIRED"|"TIME_BUDGET_EXHAUSTED")
       && (!running || runtime::budget_ready(&self.db,id).unwrap_or(false)){
     self.change(id,"needs_decision","BUDGET_REQUIRED","host",None)?;
    }else if running{
     self.change(id,"unknown","EXEC_UNCERTAIN","host",None)?;
    }else if state=="accepted"&&!self.stopped(){
     let code=match reason.as_str(){
      "CANCELLED"=>return self.change(id,"cancelled","CANCELLED","none",None).map(|_|true),
      "PROJECT_CHANGED"|"PROJECT_UNAVAILABLE"|"GRANT_UNAVAILABLE"|"DELEGATION_DENIED"|"SOURCE_UNAVAILABLE"|"APPROVAL_INVALID"|"STALE_OWNER"|"STALE_PARENT"|"STALE_QUESTION"|"STALE_WINDOW"|"INVALID_DELEGATION"|"WINDOW_NOT_CLOSED"|"NOT_CONTINUABLE"|"PRODUCTION_BUSY"|"REVISION_REQUIRED"=>reason.as_str(),
      _=>"HOST_PREPARATION_FAILED"
     };
     self.change(id,"blocked",code,"host",None)?;
    }
   }
   return Ok(true)
  }
        Ok(false)
    }
}
pub fn serve(root: &Path, args: &[String]) -> Result<()> {
    let mut roots = vec![root.to_owned()];
    let mut quiet = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--also" => roots.push(PathBuf::from(it.next().context("MISSING_ROOT")?)),
            "--quiet" | "--no-notifications" => quiet = true,
            _ => bail!("INVALID_SERVE_ARGUMENT"),
        }
    }
    for (i, p) in roots.iter().enumerate() {
        let dir = p.canonicalize()?;
        for other in &roots[..i] {
            let dir2 = other.canonicalize()?;
            ensure!(
                !dir.starts_with(&dir2) && !dir2.starts_with(&dir),
                "SHARED_ROOT"
            );
        }
    }
    let stop = Arc::new(AtomicBool::new(false));
    for sig in [libc::SIGINT, libc::SIGTERM] {
        signal_hook::flag::register(sig, stop.clone())?;
    }
    let hosts = roots
        .iter()
        .map(|p| Host::open(p, stop.clone(), quiet))
        .collect::<Result<Vec<_>>>()?;
    std::thread::scope(|scope| {
        let mut workers = vec![];
        let mut queue = vec![];
        for host in hosts {
            queue.push(host.cleanup_worker()?);
            queue.push(host);
        }
        for host in queue {
            let roots = &roots;
            workers.push(scope.spawn(move || -> Result<()> {
                let mut next_recovery = std::time::Instant::now();
                while !host.stopped() {
                    match host.schedule(true) {
                        Ok(true) => continue,
                        Ok(false) => {
                            if !host.cleanup_only && std::time::Instant::now() >= next_recovery {
                                if let Err(e) = grants::recover_previews(&host, roots) {
                                    eprintln!(
                                        "agent-mail preview recovery error: {}",
                                        &sha(e.to_string())[..12]
                                    );
                                }
                                next_recovery =
                                    std::time::Instant::now() + Duration::from_secs(300);
                            }
                            std::thread::sleep(Duration::from_millis(300))
                        }
                        Err(e) => {
                            eprintln!(
                                "agent-mail scheduler failure: {}",
                                sha(e.to_string()).get(..12).unwrap()
                            );
                            host.stop.store(true, Ordering::Release);
                            return Err(e);
                        }
                    }
                }
                Ok(())
            }));
        }
        for worker in workers {
            worker
                .join()
                .map_err(|_| anyhow::anyhow!("WORKER_INTERRUPTED"))??;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn busy_host(
        scope: &str,
        with_snapshot: bool,
    ) -> Result<(tempfile::TempDir, Host, String, String)> {
        let tmp = scratch()?;
        let root = tmp.path();
        init(root)?;
        let policy = json!({"binary":"/usr/bin/false","targets":{"local":{"handler":"text-only"}},"hourly_limit":1});
        write_json(&root.join("route.json"), &policy)?;
        mkdir(&root.join("private/approvals"))?;
        let cfg = json!({"target":"ephemeral","project":"sample","runtime":"host-cli","scope":scope,"input":"git",
   "report":true,"ref":"refs/heads/main","repository":root.join("unavailable"),"staging":true,"preview_domain":"example.invalid",
   "window":{"minutes":60,"max_minutes":120},"brief":"Verify ephemeral resources.",
   "window_brief":"Restore this isolated fixture only.",
   "desktop":{"review":"ask","mcp":false,"bindings":[]}});
        write_json(&root.join("private/approvals/t.json"), &cfg)?;
        let g = grants::issue(root, &policy, "t")?;
        let k = string(&g, "id")?;
        let host = Host::open(root, Default::default(), true)?;
        let id = new_id();
        let revision = if with_snapshot {
            windows::tests::cached_revision(root, &id)?
        } else {
            "f".repeat(40)
        };
        let r = json!({"v":2,"id":id,"target":"ephemeral","task":format!("delegate:{k}:inspect:{revision}:open"),
    "context":["live"],"created_at":now(),"expires_at":after(&now(),3600)?});
        host.accept(&r, "cell")?;
        windows::claim(
            &host.db,
            windows::Claim {
                job: &id,
                config: &cfg,
                token: k,
                revision: &revision,
                action: "open",
                parent: None,
            },
        )?;
        host.db.execute(
            "UPDATE test_windows SET state='ready', expires_at=?,hard_end=?",
            params![after(&now(), -1)?, now()],
        )?;
        host.change(&id, "completed", "AGENT_EXECUTED", "none", None)?;
        host.db
            .execute("UPDATE work_items SET spent=budget WHERE id=?", [&id])?;
        let other = new_id();
        host.accept(&json!({"v":2,"id":other,"target":"local","task":"unrelated wait","context":[],"created_at":now(),"expires_at":after(&now(),3600)?}),"cell")?;
        host.fence(&other, "text-only")?;
        Ok((tmp, host, id, other))
    }

    #[test]
    fn cleanup_survives_another_busy_job_and_exhausted_budget() -> Result<()> {
        let (tmp, host, id, other) = busy_host("inspect", false)?;
        let root = tmp.path();
        let cleanup = host.cleanup_worker()?;
        assert!(cleanup.schedule(true)?);
        let close = db::one(&host.db, "SELECT id,code FROM jobs WHERE source='host'", [])?.unwrap();
        // This reaches source verification despite quota exhaustion. The absent
        // source is deliberate; no process should run and no cleanup is claimed.
        assert_eq!(close["code"], "PROJECT_UNAVAILABLE");
        assert!(db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE id=? AND state='dispatching'",
            [other]
        )?);
        assert_eq!(
            workflow::item(&host.db, &id)?.unwrap()["recovery"],
            "unverified"
        );
        assert!(!cleanup.schedule(true)?);
        assert!(Host::open(root, Default::default(), true).is_err());
        Ok(())
    }

    fn cell_close(host: &Host, opening: &str) -> Result<Value> {
        let w = windows::lookup(&host.db, opening)?.unwrap();
        let grant = string(&w, "grant")?;
        let revision = string(&w, "revision")?;
        Ok(json!({"v":2,"id":new_id(),"target":"ephemeral",
            "task":format!("delegate:{grant}:inspect:{revision}:close:{opening}"),
            "context":["Testing is complete. Close this window."],"created_at":now(),"expires_at":after(&now(),3600)?}))
    }

    #[test]
    fn accepted_cell_close_owns_expiry_even_while_normal_worker_is_busy() -> Result<()> {
        let (_tmp, host, opening, busy) = busy_host("inspect", false)?;
        let req = cell_close(&host, &opening)?;
        let id = string(&req, "id")?;
        write_json(&host.root.join(format!("out/{id}.json")), &req)?;
        host.scan(false)?;
        assert!(db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE id=? AND source='cell' AND state='accepted'",
            [id]
        )?);
        let cleanup = host.cleanup_worker()?;
        assert!(windows::due(
            &cleanup.db,
            &grants::active(&host.root, &host.route)?,
            &now()
        )?
        .is_empty());
        let ran = cleanup.schedule(true)?;
        let job = db::one(
            &host.db,
            "SELECT state,code,source FROM jobs WHERE id=?",
            [id],
        )?
        .unwrap();
        assert!(ran, "explicit close after independent cleanup tick: {job}");
        assert_eq!(
            job,
            json!({"state":"blocked","code":"PROJECT_UNAVAILABLE","source":"cell"})
        );
        assert!(db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE id=? AND state='dispatching'",
            [&busy]
        )?);
        assert!(!db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE source='host'",
            []
        )?);
        assert!(!cleanup.schedule(true)?);
        Ok(())
    }

    #[test]
    fn deliver_and_inspect_close_refer_to_one_expiry_operation() -> Result<()> {
        let (_tmp, host, opening, _) = busy_host("deliver", false)?;
        let mut req = cell_close(&host, &opening)?;
        req["task"] = string(&req, "task")?
            .replace(":inspect:", ":deliver:")
            .into();
        let id = string(&req, "id")?;
        assert_eq!(host.accept(&req, "cell")?, "NEW");
        let cleanup = host.cleanup_worker()?;
        let due = windows::due(
            &cleanup.db,
            &grants::active(&host.root, &host.route)?,
            &now(),
        )?;
        assert!(
            due.is_empty(),
            "additional Host requests for the same window: {}",
            due.len()
        );
        assert!(cleanup.schedule(true)?);
        assert!(db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE id=? AND source='cell' AND code='PROJECT_UNAVAILABLE'",
            [id]
        )?);
        assert!(!db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE source='host'",
            []
        )?);
        Ok(())
    }

    #[test]
    fn cell_close_uses_one_review_and_never_races_the_ordinary_worker() -> Result<()> {
        let (_tmp, host, opening, _) = busy_host("inspect", true)?;
        let req = cell_close(&host, &opening)?;
        let id = string(&req, "id")?;
        assert_eq!(host.accept(&req, "cell")?, "NEW");
        let mut duplicate = req.clone();
        duplicate["id"] = new_id().into();
        assert_eq!(host.accept(&duplicate, "cell")?, "LINKED");
        let cleanup = host.cleanup_worker()?;
        assert!(!host.schedule(true)?);
        assert!(cleanup.schedule(true)?);
        assert!(!cleanup.schedule(true)?);
        let pending = consent::pending(&host.root)?;
        assert_eq!(pending.len(), 1);
        let review = &pending[0];
        assert_eq!(review["scope_review"], "recovery");
        assert_eq!(review["job"], id);
        assert_eq!(windows::lookup(&host.db, id)?.unwrap()["launched"], 0);
        consent::command(
            &host.root,
            &json!({"action":"answer","id":review["id"],
            "nonce":review["nonce"],"choice":"deny"}),
            &host.route,
        )?;
        assert!(!host.schedule(true)?);
        assert!(cleanup.schedule(true)?);
        assert!(!cleanup.schedule(true)?);
        assert!(consent::pending(&host.root)?.is_empty());
        for r in [&req, &duplicate] {
            let file = host.root.join(format!("in/{}.json", string(r, "id")?));
            let receipt = read_json(&file, 16384)?;
            assert_eq!(receipt["job"], id);
            assert_eq!(receipt["code"], "APPROVAL_DENIED");
        }
        assert_eq!(windows::lookup(&host.db, id)?.unwrap()["state"], "failed");
        assert!(!db::exists(
            &host.db,
            "SELECT 1 FROM events WHERE job=? AND state='dispatching'",
            [id]
        )?);
        assert!(!db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE source='host'",
            []
        )?);
        Ok(())
    }

    #[test]
    fn stale_close_cannot_start_again_even_after_the_prior_close_finishes() -> Result<()> {
        let (_tmp, host, opening, _) = busy_host("inspect", false)?;
        let req = cell_close(&host, &opening)?;
        let id = string(&req, "id")?;
        assert_eq!(host.accept(&req, "cell")?, "NEW");
        let record = grants::active(&host.root, &host.route)?["ephemeral"].clone();
        let window = windows::lookup(&host.db, &opening)?.unwrap();
        windows::claim(
            &host.db,
            windows::Claim {
                job: id,
                config: &record["config"],
                token: string(&window, "grant")?,
                revision: string(&window, "revision")?,
                action: "close",
                parent: Some(&opening),
            },
        )?;
        host.change(id, "dispatching", "DISPATCHING", "host", None)?;
        let cleanup = host.cleanup_worker()?;
        for completed in [false, true] {
            let mut other = cell_close(&host, &opening)?;
            other["context"] = json!([format!("Different request after completion={completed}")]);
            assert_eq!(host.accept(&other, "cell")?, "NEW");
            if completed {
                host.change(id, "completed", "AGENT_EXECUTED", "none", None)?;
            }
            assert!(cleanup.schedule(true)?);
            assert!(!cleanup.schedule(true)?);
            assert!(db::exists(
                &host.db,
                "SELECT 1 FROM jobs WHERE id=? AND code='STALE_WINDOW'",
                [string(&other, "id")?]
            )?);
            assert_eq!(windows::lookup(&host.db, &opening)?.unwrap()["latest"], id);
        }
        assert_eq!(
            db::rows(
                &host.db,
                "SELECT job FROM window_turns WHERE action='close'",
                []
            )?
            .len(),
            1
        );
        Ok(())
    }

    #[test]
    fn close_before_deadline_still_honors_expiry_cancel_and_grant() -> Result<()> {
        let (_tmp, host, opening, _) = busy_host("inspect", false)?;
        host.db.execute(
            "UPDATE test_windows SET expires_at=?,hard_end=?",
            params![after(&now(), 600)?, after(&now(), 3600)?],
        )?;
        runtime::settings::save(&host.root, &json!({"global":{"queue":1},"projects":{}}))?;
        let cleanup = host.cleanup_worker()?;
        for expected in [
            "EXPIRED",
            "CANCELLED",
            "GRANT_UNAVAILABLE",
            "PROJECT_UNAVAILABLE",
        ] {
            let mut req = cell_close(&host, &opening)?;
            req["context"] = json!([format!("Close case {expected}")]);
            if expected == "EXPIRED" {
                req["created_at"] = after(&now(), -120)?.into();
                req["expires_at"] = after(&now(), 120)?.into();
            } else if expected == "GRANT_UNAVAILABLE" {
                let grant = windows::lookup(&host.db, &opening)?.unwrap();
                req["task"] = string(&req, "task")?
                    .replace(string(&grant, "grant")?, &sha("unrelated"))
                    .into();
            }
            assert_eq!(host.accept(&req, "cell")?, "NEW");
            let id = string(&req, "id")?;
            if expected == "CANCELLED" {
                host.db.execute("INSERT INTO cancel VALUES(?)", [id])?;
            }
            assert!(cleanup.schedule(true)?);
            assert!(db::exists(
                &host.db,
                "SELECT 1 FROM jobs WHERE id=? AND code=?",
                [id, expected]
            )?);
            assert!(!db::exists(
                &host.db,
                "SELECT 1 FROM events WHERE job=? AND state='dispatching'",
                [id]
            )?);
            if expected != "PROJECT_UNAVAILABLE" {
                assert!(windows::lookup(&host.db, id)?.is_none());
            }
        }
        assert!(!db::exists(
            &host.db,
            "SELECT 1 FROM jobs WHERE source='host'",
            []
        )?);
        Ok(())
    }
}
