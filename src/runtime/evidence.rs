//! Public reports contain only bound hashes and selected, bounded projections.
//! The private journal is an ordered chain over the same command digests.
use super::{receipt, sources::Sources, trace};
use crate::{decode, digest, hex_id, put, read_file, sensitive, sha, string};
use anyhow::{ensure, Context, Result};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::LazyLock;
use unicode_normalization::UnicodeNormalization;

#[path = "output.rs"]
mod output;
pub(crate) use output::output_hint;

pub const MAX_REPORT: usize = 8 * 1024 * 1024;
static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)-----BEGIN|password|passwd|passphrase|secret|token|api[_-]?key|credential|authorization|cookie|session[_-]?id|private[_-]?key|access[_-]?key|database[_-]?url|connection[_-]?string|\bbearer\b|\bbasic\s+|\bdsn\b|(?:^|\b|_)(?:key|pwd|auth|user(?:name)?|db[_-]?(?:name|host|url|user|pass)|pg(?:host|user|database))\b["']?\s*[:=]|\b(?:AKIA|ASIA|xox[baprs]-|github_pat_|gh[pousr]_|sk[-_]|glpat-|eyJ)[a-z0-9_-]{6,}|[a-z0-9]{28}|[a-z0-9][a-z0-9_+-]{38}|\b(?:env|printenv|whoami|hostname|ifconfig)\b|\$\{?(?:home|user|logname|host|tmpdir|shell)\b|/(?:users|home|root|tmp|private|opt|var|etc|library|volumes|applications|system|mnt|media)(?:/|\b)|(?:^|[\s"'=])~[/a-z]|\b[a-z]:[\\/]|\.(?:aws|codex|ssh|gnupg|npmrc|netrc|env)\b|[\w.+-]@\w|\.local\b|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d+\.\d+|://|\b(?:postgres(?:ql)?|mysql|redis|mariadb|mongodb|jdbc|sqlite):|\\(?:[xuU][a-f0-9]|[0-7]{2}|/|\\)|%[a-f0-9]{2}"#).unwrap()
});
static NON_PRINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{Cf}\p{Zl}\p{Zp}]").unwrap());
static HERE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<<-?\s*['"]?([a-zA-Z_][a-zA-Z0-9_]*)['"]?"#).unwrap());
static PEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)-----begin ([A-Z0-9 -]{1,80}?)-----").unwrap());
static BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[:=]\s*[rbuf]{0,2}('{3}|"{3}|'|"|\[|\{|\()"#).unwrap());
static LOOPBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bhttps?://(?:127\.0\.0\.1|localhost)(?:[/: "']|$)"#).unwrap()
});
static STAGING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bprocess\.env\.(?:BASE_URL|PORT|NODE_EXTRA_CA_CERTS|SSL_CERT_FILE)\b").unwrap()
});
static MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"verified_[a-f0-9]{20}\b").unwrap());
static HASH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b").unwrap());
static OBSERVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._ -]{1,60}$").unwrap());

fn normalized(s: &str) -> String {
    s.nfkc().collect::<String>().to_lowercase()
}
fn clip(mut s: String, limit: usize) -> String {
    if s.len() > limit {
        let mut cut = limit - 12;
        while !s.is_char_boundary(cut) {
            cut -= 1
        }
        s.truncate(cut);
        s.push_str("\n[truncated]");
    }
    s
}
fn display(step: &mut Value, key: &str, text: Option<String>) {
    let view = format!("{key}_view");
    let display_hash = format!("{key}_display_sha256");
    if let Some(text) = text {
        let hash = sha(&text);
        step[&view] = json!(if step[format!("{key}_sha256")] == hash {
            "exact"
        } else {
            "redacted"
        });
        step[&display_hash] = json!(hash);
        step[key] = json!(text);
    } else {
        let m = step.as_object_mut().unwrap();
        m.remove(key);
        m.remove(&display_hash);
        step[&view] = json!("withheld");
    }
}
pub(super) fn filters(req: &Value) -> BTreeSet<String> {
    let cfg = &req["config"];
    let mut private = BTreeSet::new();
    for x in [
        "brief",
        "window_brief",
        "image",
        "repository",
        "preview_domain",
        "connection",
        "preview_driver",
        "ref",
    ]
    .iter()
    .map(|k| &cfg[*k])
    .chain(cfg["tools"].as_array().into_iter().flatten())
    {
        for s in x
            .as_str()
            .unwrap_or_default()
            .lines()
            .filter(|s| !s.trim().is_empty())
        {
            private.insert(normalized(s));
        }
    }
    private
}

struct Projection {
    private: BTreeSet<String>,
    known: BTreeSet<String>,
    native: bool,
}
impl Projection {
    fn new(req: &Value) -> Self {
        let mut known = BTreeSet::new();
        for v in req["manifest"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|item| &item["sha256"])
            .chain([
                &req["data"]["source"]["revision"],
                &req["data"]["source"]["tree"],
                &req["snapshot"],
            ])
        {
            if let Some(s) = v.as_str() {
                known.insert(s.to_owned());
            }
        }
        Self {
            native: req["config"]["runtime"] == "host-cli",
            known,
            private: filters(req),
        }
    }
    fn include_source(&mut self, req: &Value, work: &Path) {
        use sha1::{Digest, Sha1};
        // These are Git/source identifiers for display, never authentication.
        // Only add values reproducible from the verified byte-for-byte snapshot.
        let project = work.join("project");
        if !project.is_dir() {
            return;
        }
        let mut budget = 100 * 1024 * 1024;
        for entry in req["manifest"].as_array().into_iter().flatten().take(20000) {
            let Some(name) = entry["path"].as_str().filter(|s| crate::source::path_ok(s)) else {
                continue;
            };
            let file = project.join(name);
            if file.canonicalize().ok().as_ref() != Some(&file) {
                continue;
            }
            let Ok(bytes) = read_file(&file, budget) else {
                continue;
            };
            budget -= bytes.len();
            if sha(&bytes) != entry["sha256"] {
                continue;
            }
            self.known.insert(hex::encode(Sha1::digest(&bytes)));
            if req["data"]["source"]["revision"].is_string() {
                let mut blob = Sha1::new();
                blob.update(format!("blob {}\0", bytes.len()));
                blob.update(&bytes);
                self.known.insert(hex::encode(blob.finalize()));
            }
        }
    }

    fn safe(&self, raw: &str) -> bool {
        if NON_PRINT.is_match(raw) || raw.chars().any(|c| c != '\n' && c.is_control()) {
            return false;
        }
        let clean = normalized(raw);
        let scrubbed = STAGING.replace_all(raw, "[staging interface]");
        let scrubbed = HASH.replace_all(&scrubbed, "[hash]");
        let scrubbed = LOOPBACK.replace_all(&scrubbed, "[loopback]/");
        !sensitive(&clean)
            && !self.private.iter().any(|x| clean.contains(x))
            && !PRIVATE.is_match(&normalized(&scrubbed))
    }
    fn show(&self, s: &str) -> String {
        HASH.replace_all(s, |caps: &regex::Captures| {
            if self.known.contains(&caps[0].to_ascii_lowercase()) {
                caps[0].to_owned()
            } else {
                "[hash withheld]".to_owned()
            }
        })
        .into_owned()
    }
    fn observe(&self, text: &str) -> Option<String> {
        if normalized(text).contains("-----begin") {
            return None;
        }
        let mut rows = vec![];
        for line in text
            .lines()
            .filter(|s| s.starts_with("OBSERVE ") && s.len() <= 256)
        {
            if !self.safe(line) {
                continue;
            }
            let Ok(row) = decode(&line.as_bytes()[8..]) else {
                continue;
            };
            if crate::keys(&row, &["check", "expected", "actual"], &[])
                && row["check"].is_string()
                && row.as_object().unwrap().values().all(|v| {
                    v.is_boolean()
                        || v.as_i64()
                            .is_some_and(|n| n.unsigned_abs() <= 1_000_000_000)
                        || v.as_str().is_some_and(|s| OBSERVE.is_match(s))
                })
            {
                rows.push(line);
            }
        }
        (!rows.is_empty()).then(|| clip(rows.join("\n"), 4096))
    }
    // When any command line is sensitive, retain whole safe lines outside
    // private blocks. Newlines in private values and unclosed blocks cannot
    // turn the following value into an innocuous-looking command preview.
    fn redacted_lines(&self, cmd: &str) -> Option<String> {
        enum End {
            Line(String),
            Contains(String),
        }
        let mut until = None;
        let mut continuation = false;
        let mut lines = Vec::new();
        let mut visible = false;
        let mut used = 0;
        for raw in cmd.lines() {
            let line = raw.nfkc().collect::<String>();
            if let Some(end) = &until {
                let reaches = match end {
                    End::Line(s) => line.trim() == s,
                    End::Contains(s) => line.to_ascii_lowercase().contains(s),
                };
                if reaches {
                    until = None
                }
                continue;
            }
            if !continuation && !line.contains("<<") && self.safe(raw) {
                visible |= !raw.trim().is_empty();
                lines.push(self.show(raw));
            } else {
                lines.push("[redacted]".to_owned());
                continuation = line.trim_end().ends_with(['\\', '=', ':']);
                if let Some(c) = PEM.captures(&line) {
                    until = Some(End::Contains(format!(
                        "-----end {}-----",
                        c[1].to_ascii_lowercase()
                    )));
                } else if line.to_ascii_lowercase().contains("-----begin") {
                    break;
                } else if line.contains("<<") {
                    let Some(c) = HERE.captures(&line) else { break };
                    if line.matches("<<").count() != 1 {
                        break;
                    }
                    until = Some(End::Line(c[1].to_owned()));
                } else if let Some(c) = BLOCK.captures(&line) {
                    let close = match &c[1] {
                        "[" => "]",
                        "{" => "}",
                        "(" => ")",
                        s => s,
                    };
                    if !line[c.get(0)?.end()..].contains(close) {
                        until = Some(End::Contains(close.to_string()));
                    }
                }
            }
            used += lines.last()?.len() + 1;
            if used > 16384 {
                break;
            }
        }
        visible.then(|| clip(lines.join("\n"), 16384))
    }
    fn preview(&self, program: &str, output: &str) -> (Option<String>, Option<String>) {
        if program.len() > if self.native { 262144 } else { 32768 } || program.contains("TRACE") {
            return (None, None);
        }
        let cmd = MARKER.replace_all(program, "[verification marker]");
        let safe = self.safe(&cmd);
        let display = if safe {
            Some(clip(
                self.show(&cmd),
                if self.native { 16384 } else { 2048 },
            ))
        } else if self.native && cmd.contains('\n') {
            self.redacted_lines(&cmd)
        } else {
            None
        };
        if !safe || output.len() > 262144 {
            return (display, None);
        }
        let text = MARKER.replace_all(output, "[verification marker]");
        let view = if !text.contains("TRACE") && self.safe(&text) {
            Some(clip(self.show(&text), 4096))
        } else if self.native {
            self.observe(&text)
        } else {
            None
        };
        (display, view)
    }
}

pub(super) struct Audit {
    job: String,
    pub steps: Vec<Value>,
    projection: Projection,
    sources: Option<Sources>,
    events: Vec<Value>,
    limited: bool,
    previous: Option<String>,
    remaining: usize,
    oldest: usize,
    retained: usize,
    live_seq: i64,
    pub executor: Option<usize>,
}

pub(super) fn trace_digest(steps: &[Value]) -> String {
    digest(&Value::Array(
        steps
            .iter()
            .map(|s| {
                json!([
                    s["action"],
                    s["program_sha256"],
                    s["exit"],
                    s["output_sha256"],
                    s["verified"]
                ])
            })
            .collect(),
    ))
}

impl Audit {
    pub fn new(db: &Connection, work: &Path, req: &Value) -> Result<Self> {
        db.execute_batch("CREATE TABLE IF NOT EXISTS trace_frames(job TEXT NOT NULL, seq INTEGER NOT NULL,
            frame TEXT NOT NULL,digest TEXT NOT NULL,PRIMARY KEY(job,seq));
            CREATE TABLE IF NOT EXISTS agent_checks(job TEXT NOT NULL,seq INTEGER NOT NULL,action TEXT NOT NULL,
            program_digest TEXT NOT NULL,exit INTEGER NOT NULL,output_digest TEXT NOT NULL,verified INTEGER NOT NULL,PRIMARY KEY(job,seq));
            CREATE TABLE IF NOT EXISTS live_commands(job TEXT NOT NULL,item_id TEXT NOT NULL,seq INTEGER NOT NULL,
            action TEXT NOT NULL,status TEXT NOT NULL,program TEXT NOT NULL,output TEXT NOT NULL,exit INTEGER,
            digest TEXT NOT NULL,started_at TEXT NOT NULL,finished_at TEXT,elapsed_ms INTEGER,PRIMARY KEY(job,item_id));")?;
        let job = string(req, "id")?.to_owned();
        let mut projection = Projection::new(req);
        if req["config"]["report"] == true {
            projection.include_source(req, work);
        }
        let sources = if req["config"]["runtime"] == "isolated-linux" {
            None
        } else {
            Sources::new(work, &projection.private).ok()
        };
        let tx = crate::db::write(db)?;
        let previous = tx
            .query_row(
                "SELECT digest FROM trace_frames WHERE job=?1 ORDER BY seq DESC LIMIT 1",
                [&job],
                |r| r.get(0),
            )
            .optional()?;
        tx.execute("DELETE FROM trace_frames WHERE job IN (SELECT job FROM trace_frames WHERE job<>?1 GROUP BY job ORDER BY max(rowid) DESC LIMIT -1 OFFSET 29)",[&job])?;
        tx.execute("DELETE FROM live_commands WHERE job IN (SELECT job FROM live_commands WHERE job<>?1 GROUP BY job ORDER BY max(rowid) DESC LIMIT -1 OFFSET 29)",[&job])?;
        let live_seq: i64 = tx.query_row(
            "SELECT COALESCE(MAX(seq),0) FROM live_commands WHERE job=?1",
            [&job],
            |r| r.get(0),
        )?;
        tx.commit()?;
        Ok(Self {
            job,
            steps: vec![],
            projection,
            sources,
            events: vec![],
            limited: false,
            previous,
            remaining: 1536 * 1024,
            oldest: 0,
            retained: 0,
            live_seq,
            executor: None,
        })
    }
    pub fn record_live_start(&mut self, db: &Connection, item_id: &str, program: &str) {
        self.live_seq += 1;
        let (cmd, _) = self.projection.preview(program, "");
        let shown = cmd.unwrap_or_default();
        let digest = sha(program);
        let now = crate::now();
        let _ = db.execute(
            "INSERT OR REPLACE INTO live_commands(job,item_id,seq,action,status,program,output,exit,digest,started_at,finished_at,elapsed_ms)
             VALUES(?1,?2,?3,'run','running',?4,'',NULL,?5,?6,NULL,NULL)",
            params![self.job, item_id, self.live_seq, shown, digest, now],
        );
    }
    #[allow(clippy::too_many_arguments)]
    pub fn record_live_finish(
        &mut self,
        db: &Connection,
        item_id: &str,
        program: &str,
        code: u8,
        output: &str,
        verified: bool,
        elapsed_ms: u64,
    ) {
        let action = if verified { "verify" } else { "run" };
        let (cmd, out) = self.projection.preview(program, output);
        let shown_cmd = cmd.unwrap_or_default();
        let shown_out = out.unwrap_or_default();
        let now = crate::now();
        let updated = db
            .execute(
                "UPDATE live_commands SET action=?3,status='completed',program=?4,output=?5,exit=?6,finished_at=?7,elapsed_ms=?8
                 WHERE job=?1 AND item_id=?2",
                params![self.job, item_id, action, shown_cmd, shown_out, i64::from(code), now, elapsed_ms as i64],
            )
            .unwrap_or(0);
        if updated == 0 {
            self.live_seq += 1;
            let _ = db.execute(
                "INSERT OR REPLACE INTO live_commands(job,item_id,seq,action,status,program,output,exit,digest,started_at,finished_at,elapsed_ms)
                 VALUES(?1,?2,?3,?4,'completed',?5,?6,?7,?8,?9,?9,?10)",
                params![self.job, item_id, self.live_seq, action, shown_cmd, shown_out, i64::from(code), sha(program), now, elapsed_ms as i64],
            );
        }
    }
    pub fn record_live_declined(&self, db: &Connection, item_id: &str) {
        let _ = db.execute(
            "UPDATE live_commands SET status='declined',finished_at=?3 WHERE job=?1 AND item_id=?2",
            params![self.job, item_id, crate::now()],
        );
    }
    pub fn record(
        &mut self,
        db: &Connection,
        program: &str,
        code: u8,
        output: &str,
        verified: bool,
        elapsed: u64,
    ) -> Result<()> {
        ensure!(
            self.steps.len() < 10000 && !program.trim().is_empty(),
            "COMMAND_LIMIT"
        );
        let a = if verified { "verify" } else { "run" };
        self.record_raw(db, program, output.as_bytes(), a, code, verified, elapsed)
    }
    #[allow(clippy::too_many_arguments)]
    pub fn record_raw(
        &mut self,
        db: &Connection,
        program: &str,
        raw: &[u8],
        a: &str,
        code: u8,
        verified: bool,
        elapsed: u64,
    ) -> Result<()> {
        ensure!(
            self.steps.len() < 10000
                && !program.trim().is_empty()
                && matches!(a, "run" | "verify" | "deploy")
                && (!verified || (code == 0 && a == "verify")),
            "BAD_STEP"
        );
        let p = sha(program);
        let o = sha(raw);
        let output = std::str::from_utf8(raw).unwrap_or_default();

        let mut step = json!({"action":a,"exit":code,"verified":verified,"program_sha256":p,"output_sha256":o});
        let (cmd, out) = self.projection.preview(program, output);
        display(&mut step, "program", cmd);
        display(
            &mut step,
            "output",
            if std::str::from_utf8(raw).is_ok() {
                out
            } else {
                None
            },
        );
        self.retained += step.to_string().len();
        self.steps.push(step);
        self.reduce(MAX_REPORT);
        let mut frame = trace::parse(raw, &self.projection.private);
        if elapsed <= 86400000 {
            frame["elapsed_ms"] = json!(elapsed);
        }
        if frame["events_limited"] == true || frame["rejected"] != 0 {
            self.limited = true;
        }
        for event in frame["events"].as_array().unwrap() {
            if self.events.len() == 256 {
                self.limited = true;
                break;
            }
            let mut item = event.clone();
            item["step"] = json!(self.steps.len());
            self.events.push(item);
        }
        if self.remaining > 0 {
            if let Some(s) = self.sources.as_mut() {
                s.capture(&mut frame, program, output, code)
            } else {
                frame["sources"] = json!({"files":[],"limited":true})
            }
        }
        if let Some(index) = self.executor.take() {
            frame["executor"] = json!(index);
        }
        let hints = output::scan(raw);
        let mut raw = frame.to_string();
        if raw.len() > self.remaining {
            frame = json!({"events":[],"events_limited":true,"rejected":0,"exhausted":true,"executor":frame["executor"]});
            raw = frame.to_string();
        }
        self.remaining = self.remaining.saturating_sub(raw.len());
        // A fixed-size private field, also on exhausted frames. Never displace
        // original evidence, feed the public report, or affect the verdict.
        if hints != 0 {
            frame["output_mask_v1"] = json!(hints);
            raw = frame.to_string();
        }
        let tx = crate::db::write(db)?;
        let previous = crate::db::text(
            &tx,
            "SELECT digest FROM trace_frames WHERE job=?1 ORDER BY seq DESC LIMIT 1",
            [&self.job],
        )?;
        ensure!(previous == self.previous, "TRACE_CHAIN_MISMATCH");
        let seq: i64 = tx.query_row("SELECT seq FROM jobs WHERE id=?1", [&self.job], |r| {
            r.get(0)
        })?;
        let flag = i64::from(verified);
        tx.execute("INSERT INTO agent_checks(job,seq,action,program_digest,exit,output_digest,verified) VALUES(?1,?2,?3,?4,?5,?6,?7)",
            params![self.job,seq,a,p,code,o,flag])?;
        let h = digest(&json!([
            self.job,
            seq,
            a,
            p,
            code,
            o,
            flag,
            self.previous,
            raw
        ]));
        tx.execute(
            "INSERT INTO trace_frames(job,seq,frame,digest) VALUES(?1,?2,?3,?4)",
            params![self.job, seq, raw, h],
        )?;
        tx.commit()?;
        self.previous = Some(h);
        Ok(())
    }
    fn reduce(&mut self, limit: usize) {
        while self.retained > limit && self.oldest < self.steps.len() {
            let step = &mut self.steps[self.oldest];
            let before = step.to_string().len();
            display(step, "output", None);
            display(step, "program", None);
            self.retained = self.retained.saturating_sub(before) + step.to_string().len();
            self.oldest += 1;
        }
    }
    pub fn finish(self, verdict: &mut Value) {
        verdict["trace"] = json!(trace_digest(&self.steps));
        verdict["commands"] = json!(self.steps.len());
        verdict["steps"] = Value::Array(self.steps);
        if !self.events.is_empty() || self.limited {
            verdict["diagnostics"] =
                json!({"format":"trace-v1","limited":self.limited,"events":self.events});
        }
    }
}

fn manifest(req: &Value) -> Result<Value> {
    let entries = req["manifest"].as_array().context("SOURCE_MANIFEST")?;
    ensure!(entries.len() <= 20000, "SOURCE_LIMIT");
    let mut sorted = BTreeMap::new();
    let mut aliases = BTreeMap::new();
    let mut hashes = json!({});
    for item in entries {
        let path = string(item, "path")?;
        let size = item["size"]
            .as_u64()
            .filter(|n| *n <= 100 * 1024 * 1024)
            .context("SOURCE_LENGTH")?;
        let mode = string(item, "mode")?;
        ensure!(
            crate::source::path_ok(path)
                && !path.split('/').any(sensitive)
                && hex_id(string(item, "sha256")?, 64)
                && matches!(mode, "100755" | "100644")
                && !sorted.contains_key(path),
            "SOURCE_INVALID"
        );
        let mut prefix = String::new();
        for part in path.split('/') {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(part);
            let key = prefix
                .nfd()
                .collect::<String>()
                .to_lowercase()
                .replace('ß', "ss");
            let value = (prefix.clone(), prefix == path);
            ensure!(
                *aliases.entry(key).or_insert_with(|| value.clone()) == value
                    && aliases.len() <= 20000,
                "SOURCE_COLLISION"
            );
        }
        sorted.insert(
            path,
            json!({"path":path,"size":size,"mode":mode,"sha256":item["sha256"]}),
        );
        hashes[path] = item["sha256"].clone();
    }
    ensure!(req["snapshot"] == digest(&hashes), "SOURCE_MISMATCH");
    Ok(Value::Array(sorted.into_values().collect()))
}

pub(super) fn build(
    req: &Value,
    verdict: &Value,
    details: &Value,
    partial_returned: Option<&str>,
) -> Result<Value> {
    let id = string(req, "id")?;
    let partial = verdict["outcome"] == "blocked";
    ensure!(
        crate::uid(id)
            && crate::target(string(req, "target")?)
            && hex_id(string(req, "grant")?, 64)
            && (partial || verdict["outcome"] == "done"),
        "REPORT_STATE"
    );
    let steps = verdict["steps"].as_array().context("REPORT_STEPS")?;
    ensure!(
        !steps.is_empty()
            && steps.len() <= 10000
            && details["commands"] == steps.len()
            && verdict["trace"] == trace_digest(steps)
            && details["trace"] == verdict["trace"],
        "REPORT_TRACE"
    );
    for step in steps {
        receipt::step(step)?
    }
    if !partial {
        ensure!(steps.last().unwrap()["verified"] == true, "REPORT_VERIFY")
    }
    let mut report = json!({"job":id,"source":manifest(req)?,"trace":verdict["trace"],"trace_format":"steps-v1",
        "commands":steps.len(),"steps":steps});
    for key in ["target", "grant", "snapshot"] {
        ensure!(
            details[key] == req[key] && !req[key].is_null(),
            "REPORT_SCOPE"
        );
        report[key] = req[key].clone();
    }
    for key in ["revision", "tree"] {
        ensure!(
            details.get(key).is_some() == req["data"]["source"].get(key).is_some(),
            "REPORT_SOURCE"
        );
        if let Some(v) = details.get(key) {
            ensure!(
                v.as_str().is_some_and(|s| hex_id(s, 40)) && v == &req["data"]["source"][key],
                "REPORT_SOURCE"
            );
            report[key] = v.clone();
        }
    }
    if partial {
        report["partial"] = json!(true);
    }
    if let Some(hash) = partial_returned {
        ensure!(
            partial
                && verdict["checked_output"] == hash
                && hex_id(hash, 64)
                && req["config"]["share"] == "cell"
                && details["intent"] == "deliver",
            "REPORT_PARTIAL"
        );
        report["partial_returned"] = json!(hash);
    }
    if let Some(d) = verdict.get("diagnostics").filter(|d| !d.is_null()) {
        receipt::diagnostics(d, steps.len())?;
        report["diagnostics"] = d.clone();
    }
    if let Some(d) = verdict.get("deployment").filter(|d| !d.is_null()) {
        if !partial || d.get("window").is_none() {
            receipt::deployment(req, d, steps, partial)?;
            report["deployment"] = d.clone();
        }
    } else if !partial {
        ensure!(
            !steps.iter().any(|s| s["action"] == "deploy"),
            "MISSING_WITNESS"
        );
    }
    if !partial && req["config"]["staging"] == true {
        ensure!(
            report["deployment"]["tls_verified"] == true,
            "MISSING_WITNESS"
        );
    }
    let mut size = report.to_string().len();
    for field in ["output", "program"] {
        for step in report["steps"].as_array_mut().unwrap() {
            if size <= MAX_REPORT {
                break;
            }
            if step.get(field).is_some() {
                let old = step.to_string().len();
                display(step, field, None);
                size = size.saturating_sub(old) + step.to_string().len();
            }
        }
    }
    ensure!(size <= MAX_REPORT, "REPORT_LIMIT");
    Ok(report)
}

fn private_report(path: &Path) -> Result<Vec<u8>> {
    let meta = path.symlink_metadata()?;
    ensure!(
        meta.is_file() && meta.uid() == unsafe { libc::getuid() } && meta.mode() & 0o077 == 0,
        "REPORT_PERMISSIONS"
    );
    read_file(path, MAX_REPORT)
}

pub fn publish(
    root: &Path,
    request: &Value,
    verdict: &Value,
    details: &Value,
    partial_returned: Option<&str>,
) -> Result<String> {
    let mut report = build(request, verdict, details, partial_returned)?;
    let id = string(request, "id")?;
    let mut bytes = serde_json::to_vec(&report)?;
    // Optional Host-only measurements never decide success and never replace
    // the required deployment proof. Preserve compatibility with older logs.
    if request["config"]["runtime"] == "host-cli" && request["config"]["staging"] == true {
        if let Ok(rows) =
            crate::db::read(root).and_then(|db| super::witness::report_history(&db, id))
        {
            if !rows.is_empty() {
                report["witness"] = Value::Array(rows);
                let extended = serde_json::to_vec(&report)?;
                if extended.len() <= MAX_REPORT {
                    bytes = extended;
                }
            }
        }
    }
    let hash = sha(&bytes);
    crate::private(root)?;
    crate::private(&root.join("private"))?;
    crate::private(&root.join("in"))?;
    let dir = root.join("private/reports");
    crate::mkdir(&dir)?;
    let path = dir.join(format!("{id}.json"));
    if !path.try_exists()? {
        put(&path, &bytes)?;
    }
    ensure!(sha(private_report(&path)?) == hash, "REPORT_IMMUTABLE");
    restore(root, id, &hash)?;
    Ok(hash)
}
pub fn restore(root: &Path, id: &str, hash: &str) -> Result<()> {
    ensure!(crate::uid(id) && hex_id(hash, 64), "INVALID_REPORT");
    crate::private(root)?;
    for name in ["private", "private/reports", "in"] {
        crate::private(&root.join(name))?;
    }
    let path = root.join(format!("in/report-{id}.json"));
    if private_report(&path)
        .is_ok_and(|b| sha(&b) == hash && decode(&b).is_ok_and(|v| v["job"] == id))
    {
        return Ok(());
    }
    let bytes = private_report(&root.join(format!("private/reports/{id}.json")))?;
    ensure!(
        sha(&bytes) == hash && decode(&bytes)?["job"] == id,
        "REPORT_CORRUPT"
    );
    put(&path, &bytes)?;
    ensure!(sha(private_report(&path)?) == hash, "REPORT_WRITE");
    Ok(())
}

/// Read only committed Host history. Never re-execute a command to reconstruct missing evidence.
pub fn inspect(db: &Connection, prefix: Option<&str>) -> Result<Value> {
    let _snapshot = super::read_snapshot(db)?;
    let id: String = if let Some(p) = prefix {
        ensure!(
            (8..=36).contains(&p.len()) && p.bytes().all(|c| c == b'-' || c.is_ascii_hexdigit()),
            "TRACE_PREFIX"
        );
        let mut st=db.prepare("SELECT id FROM jobs WHERE id LIKE ?1 UNION SELECT job FROM deliveries WHERE id LIKE ?1 LIMIT 2")?;
        let ids = st
            .query_map([format!("{p}%")], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        ensure!(ids.len() == 1, "TRACE_AMBIGUOUS");
        ids[0].clone()
    } else {
        db.query_row("SELECT id FROM jobs WHERE state IN ('blocked','failed','unknown') ORDER BY updated DESC,rowid DESC LIMIT 1",[],|r|r.get(0))?
    };
    let (state, code): (String, String) =
        db.query_row("SELECT state,code FROM jobs WHERE id=?1", [&id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })?;
    let table = |name: &str| {
        db.query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    };
    let revision: Option<String> = if table("source_pins") {
        db.query_row(
            "SELECT revision FROM source_pins WHERE job=?1",
            [&id],
            |r| r.get(0),
        )
        .optional()?
    } else {
        None
    };
    let mut stamps = BTreeMap::new();
    let mut phases = vec![];
    let mut dispatches = vec![];
    let mut st = db.prepare("SELECT seq,code,stamp FROM events WHERE job=?1 ORDER BY seq")?;
    let mut rows = st.query([&id])?;
    while let Some(row) = rows.next()? {
        let seq: i64 = row.get(0)?;
        let c: String = row.get(1)?;
        let stamp: String = row.get(2)?;
        if c == "DISPATCHING" {
            dispatches.push(seq);
        }
        if c != "HOST_CLI_WORKING" {
            phases.push(json!({"seq":seq,"code":c,"at":stamp}));
        }
        stamps.insert(seq, stamp);
    }
    let mut frames = BTreeMap::new();
    if table("trace_frames") {
        let mut rows = db.prepare("SELECT seq,frame,digest FROM trace_frames WHERE job=?1")?;
        let mut rows = rows.query([&id])?;
        while let Some(row) = rows.next()? {
            frames.insert(
                row.get::<_, i64>(0)?,
                (row.get::<_, String>(1)?, row.get::<_, String>(2)?),
            );
        }
    }
    let mut attempts = BTreeMap::<usize, Vec<Value>>::new();
    let mut versions = BTreeMap::<(usize, String, String), usize>::new();
    let mut gaps = 0;
    let mut matched = 0;
    let mut nonzero = vec![];
    if table("agent_checks") {
        let mut previous: Option<String> = None;
        let mut st=db.prepare("SELECT seq,action,program_digest,exit,output_digest,verified FROM agent_checks WHERE job=?1 ORDER BY seq")?;
        let mut rows = st.query([&id])?;
        let mut i = 0;
        while let Some(row) = rows.next()? {
            let seq: i64 = row.get(0)?;
            let action: String = row.get(1)?;
            let p: String = row.get(2)?;
            let exit: i64 = row.get(3)?;
            let o: String = row.get(4)?;
            let flag: i64 = row.get(5)?;
            i += 1;
            let attempt = dispatches.partition_point(|x| *x <= seq).max(1);
            let steps = attempts.entry(attempt).or_default();
            if exit != 0 {
                nonzero.push(i);
            }
            let mut item = json!({"step":i,"attempt":attempt,"turn_step":steps.len()+1,"seq":seq,"at":stamps.get(&seq),
                "action":action,"program_sha256":p,"output_sha256":o,"exit":exit,"verified":flag==1});
            if let Some((raw, h)) = frames.remove(&seq) {
                ensure!(
                    digest(&json!([id, seq, action, p, exit, o, flag, previous, raw])) == h,
                    "TRACE_CHAIN_MISMATCH"
                );
                previous = Some(h);
                matched += 1;
                let mut frame = decode(raw.as_bytes())?;
                output::describe(&mut frame)?;
                item.as_object_mut()
                    .unwrap()
                    .extend(frame.as_object().context("TRACE_FORMAT")?.clone());
                for f in frame["sources"]["files"].as_array().into_iter().flatten() {
                    versions.insert(
                        (
                            attempt,
                            string(f, "path")?.to_owned(),
                            string(f, "sha256")?.to_owned(),
                        ),
                        i,
                    );
                }
                if let Some(refs) = item.get_mut("references").and_then(Value::as_array_mut) {
                    for r in refs {
                        r["observed_step"] = json!(versions.get(&(
                            attempt,
                            string(r, "path")?.to_owned(),
                            string(r, "last_seen_sha256")?.to_owned()
                        )));
                    }
                }
            } else {
                item["unavailable"] = json!(true);
            }
            if item["unavailable"] == true
                || item["events_limited"] == true
                || item["rejected"].as_u64().unwrap_or_default() > 0
            {
                gaps += 1;
            }
            steps.push(item);
        }
    }
    ensure!(frames.is_empty(), "TRACE_ORPHAN");
    let mut steps = vec![];
    let mut findings = vec![];
    let mut groups = BTreeMap::<(usize, u64), Vec<Value>>::new();
    for (n, items) in attempts {
        for step in &items {
            for event in step["events"].as_array().into_iter().flatten() {
                let Some(op) = event["op"].as_u64() else {
                    continue;
                };
                let mut v = event.clone();
                v["step"] = step["step"].clone();
                groups.entry((n, op)).or_default().push(v);
            }
        }
        for mut finding in trace::analyze(&items) {
            finding["attempt"] = json!(n);
            findings.push(finding);
        }
        steps.extend(items);
    }
    let operations = groups
        .into_iter()
        .map(|((attempt, op), events)| {
            let matching = findings
                .iter()
                .filter(|v| v["attempt"] == attempt && v["op"] == op)
                .collect::<Vec<_>>();
            json!({"attempt":attempt,"op":op,"evidence":events,"findings":matching})
        })
        .collect::<Vec<_>>();
    let runtime_faults = if table("runtime_faults") {
        crate::db::rows(db,"SELECT seq,stage,method,item,status,exit,commands,reason,stamp FROM runtime_faults WHERE job=? ORDER BY seq",[&id])?
    } else {
        vec![]
    };
    let witness = if table("runtime_witness") {
        super::witness::history(db, &id)?
    } else {
        vec![]
    };
    let executors = if table("runtime_executors") {
        crate::db::rows(db,"SELECT ordinal,parent,model,effort,phase,turns,commands,token_total,stamp FROM runtime_executors WHERE job=? ORDER BY ordinal",[&id])?
    } else {
        vec![]
    };
    let executor_events = if table("runtime_executor_events") {
        crate::db::rows(db,"SELECT seq,ordinal,event,kind,running,checked,pending,commands,stamp FROM runtime_executor_events WHERE job=? ORDER BY seq",[&id])?
    } else {
        vec![]
    };
    let executions = if table("runtime_attempts") {
        crate::db::rows(db,"SELECT generation,phase,reason,stamp FROM runtime_attempts WHERE job=? ORDER BY generation",[&id])?
    } else {
        vec![]
    };
    Ok(
        json!({"job":id,"state":state,"code":code,"revision":revision,"phases":phases,"operations":operations,
        "witness":witness,"runtime_faults":runtime_faults,"executors":executors,"executor_events":executor_events,"attempts":executions,"chain":if matched==0{"unavailable"}else if gaps>0{"partial"}else{"matched"},
        "matched":matched,"commands":steps.len(),"steps":steps,"findings":findings,"missing_or_limited":gaps,"nonzero":nonzero}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_leak_in_program_output_or_marker() {
        let view =
            Projection::new(&json!({"config":{"brief":"private-brief","runtime":"host-cli"}}));
        for secret in [
            "secret=b",
            "printenv",
            "ＰＡＳＳＷＯＲＤ",
            "private-brief",
            "cwd=/Users/test",
            "postgres://demo",
            "-----BEGIN",
        ] {
            let (program, out) = view.preview(secret, "unlabelled");
            assert!(program.is_none() && out.is_none());
        }
        let (cmd, out) = view.preview(
            "test -s project/file && echo verified_12345678901234567890",
            "secret=private\nOBSERVE {\"check\":\"health\",\"expected\":200,\"actual\":200}\n",
        );
        assert!(cmd.unwrap().contains("[verification marker]"));
        let out = out.unwrap();
        assert!(out.starts_with("OBSERVE") && !out.contains("private"));
        let (cmd, out) = view.preview("echo safe\npassword='hello\nsensitive'", "DO NOT SHOW");
        assert_eq!(cmd.unwrap(), "echo safe\n[redacted]");
        assert!(out.is_none());
    }
    #[test]
    fn audit_chain_partial_report_restoration_and_tamper() {
        let db = Connection::open_in_memory().unwrap();
        let id = crate::new_id();
        db.execute_batch(
            "CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER,state TEXT,code TEXT);
            CREATE TABLE events(job TEXT,seq INTEGER,code TEXT,stamp TEXT);
            CREATE TABLE deliveries(id TEXT,job TEXT);",
        )
        .unwrap();
        db.execute(
            "INSERT INTO jobs VALUES(?1,1,'blocked','AGENT_INCOMPLETE')",
            [&id],
        )
        .unwrap();
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let work = tempfile::tempdir().unwrap();
        crate::init(root.path()).unwrap();
        let hash = sha("data");
        let req = json!({"id":id,"manifest":[{"path":"unit","size":4,"sha256":hash,"mode":"100644"}],
            "config":{"runtime":"host-cli","share":"cell"},"snapshot":digest(&json!({"unit":hash})),"target":"ruby","grant":sha("grant")});
        let mut audit = Audit::new(&db, work.path(), &req).unwrap();
        audit
            .record(
                &db,
                "test -s unit",
                1,
                "TRACE {\"op\":1,\"phase\":\"return\",\"layer\":\"client\",\"status\":503}",
                false,
                5,
            )
            .unwrap();
        let mut verdict = json!({"outcome":"blocked","checked_output":hash});
        audit.finish(&mut verdict);
        let details = json!({"target":"ruby","grant":req["grant"],"snapshot":req["snapshot"],"commands":1,"trace":verdict["trace"],"intent":"deliver"});
        let h = publish(root.path(), &req, &verdict, &details, Some(&hash)).unwrap();
        let file = root.path().join(format!("in/report-{id}.json"));
        std::fs::write(&file, b"broken").unwrap();
        restore(root.path(), &id, &h).unwrap();
        let doc = crate::read_json(&file, MAX_REPORT).unwrap();
        assert_eq!(doc["partial_returned"], hash);
        assert_eq!(doc["diagnostics"]["events"][0]["step"], 1);
        assert_eq!(doc["trace_format"], "steps-v1");
        assert!(restore(root.path(), &id, &sha("other")).is_err());
        let local = inspect(&db, Some(&id)).unwrap();
        assert_eq!(local["chain"], "matched");
        assert_eq!(local["findings"][0]["finding"], "symptom_only");
        db.execute("UPDATE trace_frames SET frame='{}'", [])
            .unwrap();
        assert!(inspect(&db, Some(&id)).is_err());
    }
}

#[cfg(test)]
mod legacy {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    fn req() -> Value {
        json!({"id":crate::new_id(),"config":{"runtime":"host-cli","brief":"private instructions",
            "preview_domain":"preview.invalid","tools":["/srv/ops"]},"target":"sample","grant":sha("scope"),
            "manifest":[],"snapshot":digest(&json!({}))})
    }
    #[test]
    fn native_lines_survive_only_outside_complete_private_blocks() {
        let p = Projection::new(&req());
        for private in [
            "echo /Users/sample/hidden",
            "echo /srv/ops/hidden",
            "echo hidden.preview.invalid",
            "export API_KEY=hidden",
            "-----BEGIN PRIVATE KEY-----\nhidden\nsecond\n-----END PRIVATE KEY-----",
            "cat > .env <<'DATA'\nhidden\nsecond\nDATA",
            "password = '''\nhidden\nsecond\n'''",
            "token = \\\nhidden",
            "password=\nhidden",
            "password='hidden\nsecond'",
        ] {
            let (program, output) =
                p.preview(&format!("echo before\n{private}\necho after"), "unlabelled");
            assert!(output.is_none());
            let text = program.unwrap();
            assert!(
                text.contains("before")
                    && text.contains("after")
                    && !text.contains("hidden")
                    && !text.contains("second")
            );
        }
        let (program, _) = p.preview("-----BEGIN CERTIFICATE-----\nhidden\nnext\n", "unlabelled");
        assert!(program.is_none());
    }
    #[test]
    fn credentials_controls_and_multibyte_clipping() {
        let p = Projection::new(&req());
        for secret in [
            "hello\tworld",
            "hello\rworld",
            "\u{200b}text",
            "\u{202e}text",
            "ＰＡＳＳＷＯＲＤ = a",
            "Cookie: a=b",
            "Authorization: Basic a",
            "key=hidden",
            "DB_PASSWORD=hidden",
            "Bearer value",
            "-----BEGIN OPENSSH PRIVATE KEY-----",
            "jdbc:sqlite:store.db",
            "/var/folders/fixture",
            "C:\\Users\\demo",
            "~/private",
            "%2FUsers%2Fexample",
            r"\/Users\/example",
            "person@example.invalid",
            "host.local",
            "https://example.invalid",
            "10.1.2.3",
            "PRIVATE INSTRUCTIONS",
            "printenv",
            "echo $HOME",
            "pguser=fixture",
        ] {
            let (input, result) = p.preview("echo safe", secret);
            assert!(input.is_some() && result.is_none(), "{secret:?}");
            assert_eq!(p.preview(secret, "unlabelled"), (None, None));
        }
        let (input, result) = p.preview(&"echo 通过\n".repeat(2200), &"文档\n".repeat(1100));
        for (limit, text) in [(16384, input.unwrap()), (4096, result.unwrap())] {
            assert!(text.len() <= limit && text.ends_with("\n[truncated]"));
        }
        let data = "test\n".repeat(1400) + "password=secret";
        assert!(p.preview("echo safe", &data).1.is_none());
    }
    #[test]
    fn display_hashes_require_reproducible_approved_bytes() {
        use sha1::{Digest, Sha1};
        let work = crate::runtime::profile::temp().unwrap();
        let project = work.path().join("project");
        crate::mkdir(&project).unwrap();
        crate::put(&project.join("unit"), b"data").unwrap();
        let mut r = req();
        r["data"] = json!({"source":{"revision":"d".repeat(40),"tree":"a".repeat(40)}});
        r["manifest"] = json!([{"path":"unit","size":4,"sha256":sha("data"),"mode":"100644"}]);
        let mut p = Projection::new(&r);
        p.include_source(&r, work.path());
        let known = hex::encode(Sha1::digest(b"blob 4\0data"));
        let unknown = sha("not listed");
        assert_eq!(
            p.preview("echo check", &format!("{known}\n{unknown}"))
                .1
                .unwrap(),
            format!("{known}\n[hash withheld]")
        );
        assert!(p
            .preview("echo check", &format!("Bearer {known}"))
            .1
            .is_none());
    }
    #[test]
    fn source_aliases_and_unsafe_names_are_rejected() {
        for names in [
            vec!["/root/x"],
            vec!["../x"],
            vec!["a/./b"],
            vec!["a//b"],
            vec!["a\\b"],
            vec!["a/.git/x"],
            vec!["a/.env"],
            vec!["a/.ssh/x"],
            vec!["a\nb"],
            vec!["a:b"],
            vec!["x", "x/y"],
            vec!["A/first", "a/second"],
            vec!["café", "cafe\u{301}"],
        ] {
            let files = names
                .into_iter()
                .map(|name| (name.to_string(), b"data".to_vec()))
                .collect();
            let req = json!({"manifest":crate::grants::manifest(&files,&Value::Null),"snapshot":crate::grants::fingerprint(&files)});
            assert!(manifest(&req).is_err());
        }
    }
    #[test]
    fn budget_prefers_terminal_verification_and_raw_hashes_survive() {
        let db = Connection::open_in_memory().unwrap();
        let work = crate::runtime::profile::temp().unwrap();
        let req = req();
        let id = string(&req, "id").unwrap();
        db.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER);")
            .unwrap();
        db.execute("INSERT INTO jobs(id,seq) VALUES(?1,1)", [id])
            .unwrap();
        let mut log = Audit::new(&db, work.path(), &req).unwrap();
        let progress = "progress\n".repeat(390);
        log.record(&db, "echo progress", 0, &progress, false, 1)
            .unwrap();
        db.execute("UPDATE jobs SET seq=2", []).unwrap();
        log.record(&db, "echo final", 0, "done", true, 1).unwrap();
        let before = trace_digest(&log.steps);
        log.reduce(4096);
        assert_eq!(log.steps[0]["output_view"], "withheld");
        assert_eq!(log.steps[0]["output_sha256"], sha(&progress));
        assert_eq!(log.steps[1]["output_view"], "exact");
        assert_eq!(trace_digest(&log.steps), before);
    }
    #[test]
    fn repair_replaces_untrusted_links_and_requires_private_original() {
        let root = crate::runtime::profile::temp().unwrap();
        let r = root.path();
        crate::init(r).unwrap();
        let id = crate::new_id();
        let bytes = json!({"job":id}).to_string();
        let h = sha(&bytes);
        crate::mkdir(&r.join("private/reports")).unwrap();
        let private = r.join(format!("private/reports/{id}.json"));
        let public = r.join(format!("in/report-{id}.json"));
        let unrelated = r.join("untouched");
        put(&private, bytes.as_bytes()).unwrap();
        put(&unrelated, b"unchanged").unwrap();
        symlink(&unrelated, &public).unwrap();
        restore(r, &id, &h).unwrap();
        assert!(!public.is_symlink());
        assert_eq!(read_file(&unrelated, 64).unwrap(), b"unchanged");
        put(&public, b"damaged").unwrap();
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(restore(r, &id, &h).is_err());
        let wrong = json!({"job":crate::new_id()}).to_string();
        put(&private, wrong.as_bytes()).unwrap();
        assert!(restore(r, &id, &sha(&wrong)).is_err());
        assert_eq!(read_file(&public, 64).unwrap(), b"damaged");
    }
}
