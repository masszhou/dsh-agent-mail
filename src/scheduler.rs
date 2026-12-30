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
   if separate&&self.cleanup_only!=(row["source"]=="host"){continue}
   let id=string(&row,"id")?;let r=decode(string(&row,"request")?.as_bytes())?;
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
        if self.cleanup_only&&!db::exists(&self.db,"SELECT 1 FROM test_windows WHERE state NOT IN ('closed','released_unverified') LIMIT 1",[])?{return Ok(false)}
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
   if separate&&self.cleanup_only!=(row["source"]=="host"){continue}
   if self.stopped(){break}
   if self.cancelled(id)?{self.change(id,"cancelled","CANCELLED","none",None)?;return Ok(true)}
   let mut r=decode(string(&row,"request")?.as_bytes())?;
   let task=string(&r,"task")?.to_owned();
   let is_close=task.starts_with("delegate:")&&task.split(':').nth(4)==Some("close");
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
      "PROJECT_CHANGED"|"PROJECT_UNAVAILABLE"|"GRANT_UNAVAILABLE"|"DELEGATION_DENIED"|"SOURCE_UNAVAILABLE"|"APPROVAL_INVALID"|"STALE_OWNER"|"STALE_PARENT"|"STALE_QUESTION"|"STALE_WINDOW"|"INVALID_DELEGATION"|"WINDOW_NOT_CLOSED"|"NOT_CONTINUABLE"=>reason.as_str(),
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
    #[test]
    fn cleanup_survives_another_busy_job_and_exhausted_budget() -> Result<()> {
        let tmp = scratch()?;
        let root = tmp.path();
        init(root)?;
        let policy = json!({"binary":"/usr/bin/false","targets":{"local":{"handler":"text-only"}},"hourly_limit":1});
        write_json(&root.join("route.json"), &policy)?;
        mkdir(&root.join("private/approvals"))?;
        let cfg = json!({"target":"ephemeral","project":"sample","runtime":"host-cli","scope":"inspect","input":"git",
   "report":true,"ref":"refs/heads/main","repository":root.join("unavailable"),"staging":true,"preview_domain":"example.invalid",
   "window":{"minutes":60,"max_minutes":120},"brief":"Verify ephemeral resources.",
   "desktop":{"review":"ask","mcp":false,"bindings":[]}});
        write_json(&root.join("private/approvals/t.json"), &cfg)?;
        let g = grants::issue(root, &policy, "t")?;
        let k = string(&g, "id")?;
        let revision = "f".repeat(40);
        let host = Host::open(root, Default::default(), true)?;
        let id = new_id();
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
}
