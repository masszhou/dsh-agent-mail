//! Durable transport. All authority, scheduling and job transitions are Host-side.
use crate::*;
use rusqlite::{params, Connection};
use serde_json::json;
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

pub fn parse(raw: &[u8], id: &str, clock: &str) -> Result<Value> {
    ensure!(raw.len() <= 4096);
    let r = decode(raw)?;
    ensure!(
        keys(
            &r,
            &[
                "v",
                "id",
                "target",
                "task",
                "context",
                "created_at",
                "expires_at"
            ],
            &["previous", "work", "parent", "epoch", "owner"]
        ) && r["v"] == 2
            && r["id"] == id
            && uid(id)
            && target(string(&r, "target")?)
    );
    if r.get("owner").is_some() {
        ensure!(hex_id(string(&r, "owner")?, 64));
    }
    if r.get("work").is_some() {
        ensure!(
            uid(string(&r, "work")?)
                && uid(string(&r, "parent")?)
                && r["epoch"].as_i64().is_some_and(|x| x > 0)
                && r["owner"].is_string()
                && r.get("previous").is_none()
        );
    } else {
        ensure!(r.get("epoch").is_none() && r.get("parent").is_none());
    }
    if r.get("previous").is_some() {
        ensure!(uid(string(&r, "previous")?));
    }
    let from = timestamp(string(&r, "created_at")?)?;
    let end = timestamp(string(&r, "expires_at")?)?;
    ensure!(from <= timestamp(clock)? && (1..=3600).contains(&(end - from)));
    let ctx = r["context"].as_array().context("BAD_CONTEXT")?;
    ensure!(ctx.len() <= 8);
    for text in std::iter::once(&r["task"]).chain(ctx) {
        let s = text.as_str().context("BAD_CONTEXT")?;
        ensure!(valid_text(s) && s.chars().count() <= 2048);
    }
    Ok(r)
}
pub fn reserved(task: &str) -> bool {
    ["delegate:", "respond:", "run:", "report:"]
        .iter()
        .any(|prefix| task.starts_with(prefix))
}
pub struct Host {
    pub db: Connection,
    pub root: PathBuf,
    pub route: Value,
    pub stop: Arc<AtomicBool>,
    _lock: File,
    cache: RefCell<BTreeMap<String, (u64, u64, i64, i64)>>,
    last_scan: Cell<Instant>,
    audit: Cell<Instant>,
    inbox_stamp: Cell<(i64, i64)>,
    pub stage: RefCell<String>,
    pub quiet: bool,
    pub(crate) cleanup_only: bool,
}
impl Host {
    pub fn open(root: &Path, stop: Arc<AtomicBool>, quiet: bool) -> Result<Self> {
        init(root)?;
        let root = root.canonicalize()?;
        let policy = route(&root)?;
        let lock = lock_file(&root.join("private/lock"), false)?;
        let db = db::connect(&root)?;
        db::enroll(&root, &db)?;
        let host = Self {
            root,
            db,
            route: policy,
            stop,
            _lock: lock,
            cache: RefCell::new(BTreeMap::new()),
            last_scan: Cell::new(Instant::now() - Duration::from_secs(3)),
            audit: Cell::new(Instant::now()),
            inbox_stamp: Cell::new((0, 0)),
            stage: RefCell::new(String::new()),
            quiet,
            cleanup_only: false,
        };
        host.recover()?;
        host.refresh()?;
        Ok(host)
    }
    /// A second SQLite connection, under the same exclusive daemon lock. Only
    /// automatic expiry tasks run here. There is still just one mailbox reader.
    pub(crate) fn cleanup_worker(&self) -> Result<Self> {
        Ok(Self {
            db: db::connect(&self.root)?,
            root: self.root.clone(),
            route: self.route.clone(),
            stop: self.stop.clone(),
            _lock: self._lock.try_clone()?,
            cache: RefCell::default(),
            last_scan: Cell::new(Instant::now()),
            audit: Cell::new(Instant::now()),
            inbox_stamp: Cell::new((0, 0)),
            stage: RefCell::default(),
            quiet: self.quiet,
            cleanup_only: true,
        })
    }
    pub fn phase(&self, stage: &str) {
        self.stage.replace(stage.to_owned());
    }
    pub fn failed(&self, job: &str, error: &anyhow::Error) -> Result<()> {
        let phase = self.stage.borrow().clone();
        let safe = error
            .chain()
            .filter_map(|e| {
                let s = e.to_string();
                if !s.is_empty()
                    && s.len() < 64
                    && s.bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                {
                    Some(s)
                } else {
                    e.downcast_ref::<std::io::Error>()
                        .map(|io| format!("IO_{}", io.raw_os_error().unwrap_or(-1)))
                }
            })
            .last()
            .unwrap_or_else(|| format!("CHECK_{}", &sha(error.to_string())[..12]));
        self.db.execute(
            "INSERT OR REPLACE INTO phase_faults SELECT id,seq,?,?,? FROM jobs WHERE id=?",
            params![phase, safe, now(), job],
        )?;
        eprintln!("agent-mail job={job} phase={phase} reason={safe}");
        Ok(())
    }
    pub fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }
    pub fn cancelled(&self, id: &str) -> Result<bool> {
        db::exists(&self.db, "SELECT 1 FROM cancel WHERE job=?", [id])
    }
    pub fn recover(&self) -> Result<()> {
        let db = &self.db;
        for row in db::rows(db,"SELECT j.id FROM jobs j JOIN rejected r ON r.id=j.id WHERE j.state='accepted' AND r.code!='ID_CONFLICT'",[])?{
   self.change(string(&row,"id")?,"rejected","SENSITIVE_INPUT","dsh",None)?;
  }
        for row in db::rows(
            db,
            "SELECT id FROM jobs WHERE state IN ('dispatching','running')",
            [],
        )? {
            let id = string(&row, "id")?;
            match plans::reconcile(self, id) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => self.failed(id, &e)?,
            }
            self.phase("recover");
            match recovery::recover(self, id) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    self.failed(id, &e)?;
                    if !db::exists(
                        db,
                        "SELECT 1 FROM jobs WHERE id=? AND state IN ('dispatching','running')",
                        [id],
                    )? {
                        continue;
                    }
                }
            }
            // An interrupted process must never receive a second opportunity to create resources.
            self.change(id, "unknown", "INTERRUPTED", "host", None)?;
        }
        Ok(())
    }
    pub fn deny(&self, id: &str, code: &str) -> Result<String> {
        self.db
            .execute("INSERT OR IGNORE INTO rejected VALUES (?,?)", [id, code])?;
        self.denial(id, code)?;
        Ok(code.to_owned())
    }
    fn denial(&self, id: &str, code: &str) -> Result<()> {
        ensure!(uid(id));
        write_json(
            &self.root.join(format!("in/{id}.reject")),
            &json!({"id":id,"code":code}),
        )
    }
    // Never serve evidence for an unpinned revision from a different source tree.
    fn reusable(&self, r: &Value, last: &Value) -> Result<bool> {
        let task = string(r, "task")?;
        let dest = string(r, "target")?;
        let mut prev = string(last, "id")?.to_owned();
        if task.ends_with(":open") {
            return Ok(!windows::lookup(&self.db, &prev)?
                .is_some_and(|w| w["state"] == "closed" || w["state"] == "released_unverified"));
        }
        if r.get("work").is_some() || task.split(':').count() > 4 {
            return Ok(true);
        }
        if let Some(w) = workflow::item(&self.db, &prev)? {
            prev = string(&w, "latest")?.to_owned();
        }
        let state = db::one(&self.db, "SELECT state,code FROM jobs WHERE id=?", [&prev])?
            .context("MISSING_JOB")?;
        let unavailable = matches!(
            state["code"].as_str(),
            Some("PROJECT_CHANGED" | "PROJECT_UNAVAILABLE")
        ) && !db::exists(
            &self.db,
            "SELECT 1 FROM events WHERE job=? AND state='dispatching'",
            [&prev],
        )?;
        if !unavailable && state["state"] != "completed" {
            return Ok(true);
        }
        let active = grants::active(&self.root, &self.route)?;
        let record = &active[dest];
        let c = &record["config"];
        if record.is_null() || task.split(':').nth(1) != Some(&digest(record)) {
            return Ok(false);
        }
        let pin = task.split(':').nth(3);
        if c["input"] == "git" {
            let prior = db::text(
                &self.db,
                "SELECT revision FROM source_pins WHERE job=?",
                [&prev],
            )?;
            if !unavailable && pin.is_some() && prior.as_deref() == pin {
                return Ok(true);
            }
            let dir = scratch()?;
            let checked = source::acquire(c, pin, &dir.path().join("project"), None, &mut || {
                ensure!(!self.stopped(), "HOST_STOPPED");
                discovery::poll(&self.root, &self.db, &self.route, true)
            });
            ensure!(!self.stopped(), "HOST_STOPPED");
            // A failed refresh must not cause another external dispatch. Record the
            // preparation failure, never return an unrelated successful revision.
            return match checked {
                Ok((_, v)) => Ok(!unavailable && v["revision"].as_str() == prior.as_deref()),
                Err(_) if unavailable => Ok(true),
                Err(_) => bail!("SOURCE_UNCONFIRMED"),
            };
        }
        let prior = db::text(
            &self.db,
            "SELECT snapshot FROM agent_runs WHERE job=? AND snapshot IS NOT NULL",
            [&prev],
        )?;
        Ok(match grants::candidate(&self.root, c, pin) {
            Ok(current) => !unavailable && prior == Some(grants::fingerprint(&current)),
            Err(_) if unavailable => true,
            Err(_) => bail!("SOURCE_UNCONFIRMED"),
        })
    }
    pub fn accept(&self, r: &Value, source: &str) -> Result<String> {
        let db = &self.db;
        let id = string(r, "id")?;
        ensure!(uid(id) && matches!(source, "cell" | "host"));
        let task = string(r, "task")?;
        let t = string(r, "target")?;
        if let Some(code) = db::text(db, "SELECT code FROM rejected WHERE id=?", [id])? {
            return Ok(code);
        }
        let hash = digest(r);
        if let Some(prior) = db::text(db, "SELECT digest FROM deliveries WHERE id=?", [id])? {
            if prior != hash {
                return self.deny(id, "ID_CONFLICT");
            }
            return Ok("DUPLICATE".into());
        }
        if sensitive(task)
            || r["context"]
                .as_array()
                .context("CONTEXT")?
                .iter()
                .any(|v| v.as_str().is_some_and(sensitive))
        {
            return self.deny(id, "SENSITIVE_INPUT");
        }
        if r.get("previous").is_some() && reserved(task) {
            return self.deny(id, "BAD_PREVIOUS");
        }
        let mut identity = json!([t, task, r["context"]]);
        if r.get("work").is_some() {
            identity
                .as_array_mut()
                .unwrap()
                .extend([r["work"].clone(), r["parent"].clone()]);
        }
        let key = digest(&identity);
        let previous = r["previous"].as_str();
        let last = db::one(
            db,
            "SELECT id,state,code,previous FROM jobs WHERE task_key=? ORDER BY rowid DESC LIMIT 1",
            [&key],
        )?;
        let mut link = last
            .as_ref()
            .is_some_and(|v| previous.is_none() || v["previous"] == r["previous"]);
        if previous.is_some()
            && !link
            && !last.as_ref().is_some_and(|v| {
                v["id"] == r["previous"]
                    && matches!(
                        v["state"].as_str(),
                        Some(
                            "blocked"
                                | "expired"
                                | "failed"
                                | "cancelled"
                                | "completed"
                                | "rejected"
                        )
                    )
            })
        {
            return self.deny(id, "BAD_PREVIOUS");
        }
        if link && task.starts_with("delegate:") {
            link = match self.reusable(r, last.as_ref().unwrap()) {
                Err(reason) if reason.to_string() == "SOURCE_UNCONFIRMED" => {
                    return self.deny(id, "SOURCE_UNCONFIRMED")
                }
                other => other?,
            };
        }
        let job = if link {
            string(last.as_ref().unwrap(), "id")?
        } else {
            id
        };
        let expired = string(r, "expires_at")? <= now().as_str();
        let tx = db::write(db)?;
        let mut ended = None;
        if !link {
            tx.execute(
                "INSERT INTO jobs(id,source,task_key,request,previous) VALUES(?,?,?,?,?)",
                params![id, source, key, r.to_string(), previous],
            )?;
            if expired {
                self.transition(id, "expired", "EXPIRED", "dsh", None)?;
                ended = delegation::end_response(self, r, "expired")?;
            } else {
                let settings = preferences(&self.root, t)?;
                tx.execute(
                    "INSERT INTO job_progress(job,settings) VALUES(?,?)",
                    params![id, settings.to_string()],
                )?;
                let continuation = r.get("work").is_some()
                    || task.starts_with("respond:")
                    || task.starts_with("report:")
                    || (task.starts_with("delegate:") && task.split(':').count() >= 6);
                if !continuation && (!task.starts_with("delegate:") || r["context"][0].is_string())
                {
                    workflow::attach(&tx, r, None, "initial")?;
                }
                self.transition(id, "accepted", "ACCEPTED", "host", None)?;
            }
        }
        tx.execute("INSERT INTO deliveries VALUES(?,?,?)", [id, &hash, job])?;
        tx.commit()?;
        if let Some(parent) = ended {
            self.publish_family(&parent)?;
        }
        self.publish(job)?;
        Ok(if link { "LINKED" } else { "NEW" }.to_owned())
    }
    pub fn transition(
        &self,
        id: &str,
        state: &str,
        code: &str,
        actor: &str,
        result: Option<&str>,
    ) -> Result<()> {
        ensure!(
            uid(id)
                && code.len() <= 64
                && code.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
                && code
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        );
        if let Some(s) = result {
            ensure!(
                s.len() <= 2048 && valid_text(s) && !sensitive(s),
                "UNSAFE_RESULT"
            );
        }
        let db = &self.db;
        let clock = now();
        ensure!(
            db.execute(
                "UPDATE jobs SET seq=seq+1,state=?,code=?,actor=?,updated=?,result=? WHERE id=?",
                params![state, code, actor, clock, result, id]
            )? == 1,
            "NO_JOB"
        );
        db.execute(
            "INSERT INTO events SELECT id,seq,state,code,updated FROM jobs WHERE id=?",
            [id],
        )?;
        workflow::transition(db, id, state, code, &clock)?;
        windows::transition(db, id, state, code)?;
        if matches!(
            code,
            "HOST_CLI_WORKING" | "HOST_CLI_VERIFIED" | "MAC_WORKING" | "MAC_VERIFIED"
        ) {
            db.execute("UPDATE job_progress SET steps=steps+1 WHERE job=?", [id])?;
        }
        if matches!(state, "running" | "accepted" | "dispatching") {
            db.execute("UPDATE job_progress SET stages=json_insert(stages,'$[#]',?1) WHERE job=?2 AND json_array_length(stages)<32 AND NOT EXISTS (SELECT 1 FROM json_each(stages) WHERE value=?1)",[code,id])?;
        }
        Ok(())
    }
    pub fn change(
        &self,
        id: &str,
        state: &str,
        code: &str,
        actor: &str,
        result: Option<&str>,
    ) -> Result<()> {
        let tx = db::write(&self.db)?;
        let mut ended = None;
        if matches!(state, "expired" | "cancelled") {
            if let Some(raw) = db::text(
                &tx,
                "SELECT request FROM jobs WHERE id=? AND state='accepted' AND request IS NOT NULL",
                [id],
            )? {
                ended = delegation::end_response(self, &decode(raw.as_bytes())?, state)?;
            }
        }
        self.transition(id, state, code, actor, result)?;
        tx.commit()?;
        if let Some(parent) = ended {
            self.publish_family(&parent)?;
        }
        if matches!(state, "running" | "dispatching" | "accepted") {
            self.publish(id)?
        } else {
            self.publish_family(id)?
        }
        if !matches!(state, "running" | "dispatching" | "accepted")
            && self.root.join("private/desktop").is_dir()
        {
            consent::discard(&self.root, id)?;
        }
        if !self.quiet
            && matches!(state, "needs_decision" | "unknown" | "failed")
            && actor == "host"
            && self
                .db
                .execute("UPDATE jobs SET notified=1 WHERE id=? AND notified=0", [id])?
                == 1
        {
            let _=std::process::Command::new("/usr/bin/osascript").args(["-e","display notification \"Open the local mailbox for details.\" with title \"Agent Mail\""]).output();
        }
        Ok(())
    }
    pub fn progress(&self, id: &str, code: &str) -> Result<()> {
        if code.is_empty() {
            return Ok(());
        }
        let row = db::one(&self.db, "SELECT state,code FROM jobs WHERE id=?", [id])?
            .context("MISSING_JOB")?;
        if row["state"] == "accepted" {
            if row["code"] == code {
                return Ok(());
            }
            self.change(id, "accepted", code, "host", None)
        } else if matches!(row["state"].as_str(), Some("dispatching" | "running")) {
            self.change(id, "running", code, "host", None)
        } else {
            bail!("STALE_TRANSITION")
        }
    }
    pub fn publish_family(&self, id: &str) -> Result<()> {
        let ids = db::rows(
            &self.db,
            "SELECT job FROM work_jobs WHERE work_id=(SELECT work_id FROM work_jobs WHERE job=?)",
            [id],
        )?;
        if ids.is_empty() {
            return self.publish(id);
        }
        for item in ids {
            self.publish(string(&item, "job")?)?;
        }
        Ok(())
    }
    pub fn publish(&self, id: &str) -> Result<()> {
        let db = &self.db;
        ensure!(uid(id));
        let rows=db::rows(db,"SELECT d.id AS delivery,j.id,j.state,j.code,j.seq,j.actor,j.updated,j.result,e.mode,e.check_exit,
   p.settings,p.steps,p.stages FROM deliveries d JOIN jobs j ON j.id=d.job LEFT JOIN execution e ON e.job=j.id
   LEFT JOIN job_progress p ON p.job=j.id WHERE j.id=?",[id])?;
        let work = workflow::metadata(db, id)?;
        for row in rows {
            let delivery = string(&row, "delivery")?;
            ensure!(uid(delivery));
            let mut r = json!({"v":2,"id":delivery,"job":id,"seq":row["seq"],"state":row["state"],"code":row["code"],"next":row["actor"],"updated_at":row["updated"]});
            for k in ["result", "mode", "check_exit"] {
                if !row[k].is_null() {
                    r[k] = row[k].clone();
                }
            }
            if let Some(w) = &work {
                r["work"] = w.clone();
            }
            if (row["mode"] == "host-agent" || work.is_some())
                && (matches!(row["state"].as_str(), Some("unknown" | "failed"))
                    || row["state"] == "blocked"
                        && !matches!(
                            row["code"].as_str(),
                            Some(
                                "CELL_INPUT_REQUIRED"
                                    | "CELL_RESPONDED"
                                    | "CELL_CHECK_REQUIRED"
                                    | "CELL_REPORTED"
                            )
                        ))
            {
                if let Ok(signals) = incident::summary(db, id) {
                    if row["code"] == "AGENT_BLOCKED" && signals["boundary"] == "recorded" {
                        if let Ok(Some(offer)) =
                            workflow::offline_revision(db, &self.root, &self.route, id)
                        {
                            r["rework"] = offer;
                        }
                        if let Ok(Some(record)) = workflow::recorded_block(db, id) {
                            r["recorded_attempt"] = json!({"snapshot":record["snapshot"],"trace":record["trace"],"commands":record["commands"]});
                        }
                    }
                    r["incident"] = signals;
                }
            }
            if let Some(s) = row["settings"].as_str() {
                let p = decode(s.as_bytes())?;
                if row["mode"] == "host-agent"
                    || matches!(
                        row["state"].as_str(),
                        Some("running" | "accepted" | "dispatching")
                    )
                {
                    r["progress"] = json!({"milestones":decode(string(&row,"stages")?.as_bytes())?,"steps":row["steps"],"accept":p["accept"],"stages":p["stages"],"interval":p["interval"]});
                }
            }
            if row["mode"] == "host-agent"
                && matches!(
                    row["code"].as_str(),
                    Some("AGENT_EXECUTED" | "AGENT_DELIVERED" | "AGENT_INCOMPLETE")
                )
            {
                if let Some(details) = row["result"]
                    .as_str()
                    .and_then(|s| decode(s.as_bytes()).ok())
                {
                    self.restore(id, &details)?;
                }
            }
            write_json(&self.root.join(format!("in/{delivery}.json")), &r)?;
        }
        Ok(())
    }
    fn restore(&self, id: &str, details: &Value) -> Result<()> {
        let mut returned = details["returned"].as_str().map(str::to_owned);
        let mut partial = false;
        if let Some(key) = details["report"].as_str().filter(|s| hex_id(s, 64)) {
            let name = format!("report-{id}.json");
            let dest = self.root.join("in").join(&name);
            let load = |path: &Path| {
                read_file(path, 8 * 1024 * 1024)
                    .ok()
                    .filter(|b| sha(b) == key)
            };
            let mut raw = load(&dest);
            if raw.is_none() {
                for p in [
                    self.root.join("private/reports").join(format!("{id}.json")),
                    self.root.join("private/reports").join(&name),
                ] {
                    if let Some(b) = load(&p) {
                        put(&dest, &b)?;
                        raw = Some(b);
                        break;
                    }
                }
            }
            if let Some(report) = raw.and_then(|b| decode(&b).ok()) {
                if report["job"] == id && report["partial"] == true {
                    partial = true;
                    returned = report["partial_returned"].as_str().map(str::to_owned);
                }
            }
        }
        if let Some(key) = returned.filter(|s| hex_id(s, 64)) {
            let dest = self.root.join(format!("in/delivery-{id}.json"));
            if !read_file(&dest, 4 * 1024 * 1024).is_ok_and(|b| sha(b) == key) {
                let p = self
                    .root
                    .join(if partial {
                        "private/observations"
                    } else {
                        "private/deliveries"
                    })
                    .join(id);
                if let Ok(files) = grants::snapshot(&p, true) {
                    let obj = grants::artifact(&files)?;
                    if (partial || details["artifact"] == grants::fingerprint(&files))
                        && digest(&obj) == key
                    {
                        write_json(&dest, &obj)?;
                    }
                }
            }
        }
        Ok(())
    }
    pub fn refresh(&self) -> Result<()> {
        self.audit.set(Instant::now());
        for row in db::rows(&self.db, "SELECT id,code FROM rejected", [])? {
            self.denial(string(&row, "id")?, string(&row, "code")?)?;
        }
        for row in db::rows(&self.db, "SELECT id FROM jobs", [])? {
            self.publish(string(&row, "id")?)?;
        }
        Ok(())
    }
    fn repair_missing(&self) -> Result<()> {
        let inbox = self.root.join("in");
        let s = inbox.symlink_metadata()?;
        ensure!(s.is_dir(), "INBOX_LINK");
        let stamp = (s.mtime(), s.mtime_nsec());
        if self.inbox_stamp.get() == stamp {
            return Ok(());
        }
        let names = fs::read_dir(&inbox)?
            .map(|e| Ok(e?.file_name()))
            .collect::<Result<BTreeSet<_>>>()?;
        for row in db::rows(&self.db, "SELECT id,job FROM deliveries", [])? {
            let id = string(&row, "id")?;
            if !names.contains(std::ffi::OsStr::new(&format!("{id}.json"))) {
                self.publish(string(&row, "job")?)?;
            }
        }
        for row in db::rows(&self.db, "SELECT id,code FROM rejected", [])? {
            let id = string(&row, "id")?;
            if !names.contains(std::ffi::OsStr::new(&format!("{id}.reject"))) {
                self.denial(id, string(&row, "code")?)?;
            }
        }
        self.inbox_stamp.set(stamp);
        Ok(())
    }
    pub fn scan(&self, busy: bool) -> Result<()> {
        if self.cleanup_only {
            return Ok(());
        }
        if busy && self.last_scan.get().elapsed() < Duration::from_millis(220) {
            return Ok(());
        }
        self.last_scan.set(Instant::now());
        discovery::poll(&self.root, &self.db, &self.route, busy)?;
        let mut names = BTreeSet::new();
        let mut cache = self.cache.borrow_mut();
        for e in fs::read_dir(self.root.join("out"))? {
            let e = e?;
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            let job = stem.strip_prefix("control-").unwrap_or(stem);
            if !uid(job) {
                continue;
            }
            names.insert(name.to_owned());
            let Ok(m) = e.path().symlink_metadata() else {
                continue;
            };
            let signature = (m.ino(), m.len(), m.ctime(), m.ctime_nsec());
            if cache.get(name) == Some(&signature) {
                continue;
            }
            let Ok(raw) = read_file(&e.path(), 4096) else {
                continue;
            };
            if job != stem {
                let Ok(req) = decode(&raw) else { continue };
                if req["id"] != job {
                    continue;
                }
                if self.root.join("in").join(name).try_exists()?
                    && db::exists(
                        &self.db,
                        "SELECT 1 FROM work_control WHERE id=? AND digest=?",
                        params![job, digest(&req)],
                    )?
                {
                    cache.insert(name.to_owned(), signature);
                    continue;
                }
                let result =
                    workflow::control_with(&self.db, &req, Some((&self.root, &self.route)))
                        .unwrap_or_else(|_| json!({"id":job,"ok":false}));
                if let Some(w) = result["current"]["id"].as_str() {
                    for row in db::rows(&self.db, "SELECT job FROM work_jobs WHERE work_id=?", [w])?
                    {
                        self.publish(string(&row, "job")?)?;
                    }
                }
                workflow::publish_requests(&self.root, &self.db)?;
                write_json(&self.root.join("in").join(name), &result)?;
            } else {
                let Ok(req) = parse(&raw, job, &now()) else {
                    continue;
                };
                // Never block a running command or its heartbeat on a new Git fetch.
                if busy
                    && req["task"]
                        .as_str()
                        .is_some_and(|s| s.starts_with("delegate:"))
                    && db::exists(
                        &self.db,
                        "SELECT 1 FROM jobs WHERE task_key=?",
                        [digest(&json!([req["target"], req["task"], req["context"]]))],
                    )?
                {
                    continue;
                }
                if let Err(e) = self.accept(&req, "cell") {
                    self.phase("admission");
                    self.failed(job, &e)?;
                    continue;
                }
            }
            cache.insert(name.to_owned(), signature);
        }
        cache.retain(|name, _| names.contains(name));
        workflow::publish_requests(&self.root, &self.db)?;
        self.repair_missing()?;
        if self.audit.get().elapsed() > Duration::from_secs(300) {
            self.refresh()?;
        }
        Ok(())
    }
}
fn preferences(root: &Path, target: &str) -> Result<Value> {
    Ok(runtime::settings::resolve(
        &runtime::settings::load(root)?,
        target,
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    pub fn fixture() -> Result<(tempfile::TempDir, Host)> {
        let tmp = scratch()?;
        let root = tmp.path();
        write_json(
            &root.join("route.json"),
            &json!({"binary":"/usr/bin/false","targets":{"local":{"handler":"text-only"}},"hourly_limit":6}),
        )?;
        let h = Host::open(root, Arc::new(AtomicBool::new(false)), true)?;
        Ok((tmp, h))
    }
    #[test]
    fn dedup_and_restart() -> Result<()> {
        let (tmp, h) = fixture()?;
        let root = tmp.path();
        assert!(Host::open(root, Arc::new(AtomicBool::new(false)), true).is_err());
        let id = new_id();
        let mut request = json!({"id":id,"v":2,"target":"local","task":"Count lines","context":[],"created_at":now(),"expires_at":after(&now(),3600)?});
        let send = |r: &Value| write_json(&root.join(format!("out/{}.json", string(r, "id")?)), r);
        send(&request)?;
        h.scan(false)?;
        let receipt = read_json(&root.join(format!("in/{id}.json")), 16384)?;
        assert_eq!(receipt["state"], "accepted");
        h.change(&id, "dispatching", "DISPATCHING", "host", None)?;
        db::checkpoint(root, &h.db, Some(&id))?;
        let duplicate = new_id();
        request["id"] = duplicate.clone().into();
        send(&request)?;
        h.scan(false)?;
        assert_eq!(
            read_json(&root.join(format!("in/{duplicate}.json")), 16384)?["job"],
            id
        );
        request["task"] = "mutated".into();
        send(&request)?;
        h.scan(false)?;
        assert_eq!(
            read_json(&root.join(format!("in/{duplicate}.reject")), 512)?["code"],
            "ID_CONFLICT"
        );
        drop(h);
        let fresh = Host::open(root, Arc::new(AtomicBool::new(false)), true)?;
        fresh.scan(false)?;
        assert_eq!(
            read_json(&root.join(format!("in/{id}.json")), 16384)?["state"],
            "unknown"
        );
        assert!(!db::exists(
            &fresh.db,
            "SELECT 1 FROM jobs WHERE state='accepted'",
            []
        )?);
        Ok(())
    }
}
