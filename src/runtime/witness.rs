//! Independent HTTPS evidence. DNS/TLS/transport failure can never certify withdrawal.
use super::{process, profile, Notify};
use crate::{after, decode, digest, keys, read_file, sha, string, write_json};
use anyhow::{bail, ensure, Context, Result};
use rand::Rng;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

const MAX_RESPONSE: usize = 32 * 1024 * 1024;
pub(super) fn allowed_path(s: &str) -> bool {
    s.starts_with('/')
        && !s.starts_with("//")
        && s.len() <= 241
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./_~-".contains(&b))
        && !s.split('/').any(|p| matches!(p, "." | ".."))
}
fn domain(s: &str) -> bool {
    (3..=253).contains(&s.len())
        && s.contains('.')
        && s.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}
pub(super) fn origin_valid(origin: &str, suffix: &str) -> bool {
    let Some(name) = origin.strip_prefix("https://am-") else {
        return false;
    };
    let Some((id, dns)) = name.split_once('.') else {
        return false;
    };
    crate::hex_id(id, 20) && dns == suffix && domain(dns) && origin.len() <= 261
}
fn deleted(status: u64) -> bool {
    matches!(status, 404 | 410)
}
fn successful(v: &Value) -> bool {
    v["status"]
        .as_u64()
        .is_some_and(|s| (200..400).contains(&s))
}

#[cfg(test)]
mod fixture {
    use super::*;
    use std::{cell::RefCell, collections::VecDeque};
    type Requests = VecDeque<(String, String, u16)>;
    thread_local! {static QUEUE:RefCell<Option<Requests>>=const{RefCell::new(None)};}
    struct Scope;
    impl Drop for Scope {
        fn drop(&mut self) {
            QUEUE.with_borrow_mut(|q| *q = None);
        }
    }
    pub fn with_test_witness<F: FnOnce() -> T, T>(checks: Vec<(&str, &str, u16)>, test: F) -> T {
        let checks = checks
            .into_iter()
            .map(|(origin, path, status)| (origin.to_owned(), path.to_owned(), status))
            .collect();
        QUEUE.with_borrow_mut(|q| {
            assert!(q.is_none());
            *q = Some(checks);
        });
        let _scope = Scope;
        let result = test();
        QUEUE.with_borrow(|q| {
            assert!(
                q.as_ref().unwrap().is_empty(),
                "unused HTTPS observations: {:?}",
                q.as_ref().unwrap().len()
            )
        });
        result
    }
    pub(super) fn check(origin: &str, path: &str) -> Option<Value> {
        QUEUE.with_borrow_mut(|q| {
            let (expected, route, status) = q
                .as_mut()?
                .pop_front()
                .expect("unexpected test HTTPS observation");
            assert_eq!(expected, origin);
            assert_eq!(route, path);
            Some(json!({"path":path,"status":status,"bytes":2,"response_sha256":sha("ok")}))
        })
    }
}
#[cfg(test)]
pub use fixture::with_test_witness;

fn get(
    work: &Path,
    origin: &str,
    path: &str,
    local: bool,
    notify: &mut Notify<'_>,
) -> Result<Value> {
    ensure!(
        allowed_path(path) && origin.starts_with("https://"),
        "INVALID_WITNESS_PATH"
    );
    #[cfg(test)]
    if let Some(obs) = fixture::check(origin, path) {
        return Ok(obs);
    }
    #[cfg(test)]
    ensure!(local, "TEST_REMOTE_DISABLED");
    let dir = profile::temp()?;
    let mut cmd = Command::new("/usr/bin/curl");
    cmd.env_clear()
        .env("HOME", dir.path())
        .current_dir(dir.path())
        .args([
            "--disable",
            "--silent",
            "--proto",
            "=https",
            "--noproxy",
            "*",
            "--globoff",
            "--path-as-is",
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--max-filesize",
            "33554432",
            "--header",
            "Accept-Encoding: identity",
            "--header",
            "Cache-Control: no-cache",
            "--header",
            "Connection: close",
            "--write-out",
            "\n%{http_code}",
        ]);
    if local {
        let public = read_file(&work.join("ca.pem"), 32768)?;
        ensure!(
            public.is_ascii()
                && public
                    .windows(27)
                    .any(|s| s == b"-----BEGIN CERTIFICATE-----")
                && !public.windows(11).any(|s| s == b"PRIVATE KEY"),
            "INVALID_CERT"
        );
        let p = dir.path().join("ca.pem");
        crate::put(&p, &public)?;
        cmd.arg("--cacert").arg(p);
    }
    cmd.arg("--url").arg(format!("{origin}{path}"));
    let (rc, buf) = process::capture(&mut cmd, vec![], MAX_RESPONSE + 4, 10, notify)?;
    if rc != 0 {
        bail!(match rc {
            6 => "HTTPS_DNS",
            7 => "HTTPS_CONNECT",
            28 => "HTTPS_TIMEOUT",
            35 | 51 | 58 | 60 | 77 => "HTTPS_TLS",
            63 => "HTTPS_LIMIT",
            _ => "HTTPS_TRANSPORT",
        });
    }
    ensure!(buf.len() >= 4 && buf[buf.len() - 4] == 10, "HTTPS_INVALID");
    let n = buf.len() - 4;
    let status = std::str::from_utf8(&buf[n + 1..])?.parse::<u16>()?;
    ensure!((100..=599).contains(&status), "HTTPS_STATUS");
    Ok(json!({"path":path,"status":status,"bytes":n,"response_sha256":sha(&buf[..n])}))
}

fn witness_fault(error: &anyhow::Error) -> &'static str {
    match error.to_string().as_str() {
        "HTTPS_DNS" => "HTTPS_DNS",
        "HTTPS_TLS" => "HTTPS_TLS",
        "HTTPS_CONNECT" => "HTTPS_CONNECT",
        "HTTPS_TIMEOUT" | "OBSERVATION_TIMEOUT" => "HTTPS_TIMEOUT",
        "INVALID_CERT" => "INVALID_CERT",
        "HTTPS_TRANSPORT" => "HTTPS_TRANSPORT",
        "HTTPS_LIMIT" | "OBSERVATION_LIMIT" => "HTTPS_LIMIT",
        "CANCELLED" => "CANCELLED",
        _ => "HTTPS_NO_EVIDENCE",
    }
}

/// Keep evidence independent of the model stream, including 404 vs no TLS.
/// The request journal stores only a path digest and whether it is the root.
/// Pass the actual request path, so even transport failures have attribution.
fn record_observation(
    db: &Connection,
    id: &str,
    phase: &str,
    path: &str,
    result: &Result<Value>,
) -> Result<()> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS runtime_witness(job TEXT NOT NULL, seq INTEGER NOT NULL,
        phase TEXT NOT NULL, reason TEXT NOT NULL, status INTEGER, body_sha256 TEXT, bytes INTEGER, stamp TEXT NOT NULL,
        PRIMARY KEY(job,seq));
        CREATE TABLE IF NOT EXISTS runtime_witness_request(job TEXT NOT NULL, seq INTEGER NOT NULL,
        path_sha256 TEXT NOT NULL, root INTEGER NOT NULL, kind TEXT NOT NULL,
        PRIMARY KEY(job,seq))")?;
    let (reason, observed) = match result {
        Ok(v)
            if matches!(phase, "withdrawal" | "post_delete")
                && v["status"].as_u64().is_some_and(deleted) =>
        {
            ("WITHDRAWN", v)
        }
        Ok(v) if matches!(phase, "withdrawal" | "post_delete") => ("WITHDRAWAL_UNVERIFIED", v),
        Ok(v) if successful(v) => ("LIVE", v),
        Ok(v) => ("HTTPS_STATUS", v),
        Err(e) => (witness_fault(e), &Value::Null),
    };
    let tx = crate::db::write(db)?;
    let seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq),0)+1 FROM runtime_witness WHERE job=?1",
        [id],
        |r| r.get(0),
    )?;
    if seq > 128 {
        // Keep the first evidence and the latest sample. Never let a readiness
        // loop crowd out the final recheck or forensic withdrawal record.
        if tx.execute(
            "DELETE FROM runtime_witness WHERE job=?1 AND seq=?2 AND phase='readiness'",
            params![id, seq - 1],
        )? == 1
        {
            tx.execute(
                "DELETE FROM runtime_witness_request WHERE job=?1 AND seq=?2",
                params![id, seq - 1],
            )?;
        }
    }
    tx.execute(
        "INSERT INTO runtime_witness VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![
            id,
            seq,
            phase,
            reason,
            observed["status"].as_i64(),
            observed["response_sha256"].as_str(),
            observed["bytes"].as_i64(),
            crate::now()
        ],
    )?;
    if allowed_path(path) {
        tx.execute(
            "INSERT INTO runtime_witness_request(job,seq,path_sha256,root,kind)
             VALUES(?1,?2,?3,?4,'curl_get_v1')",
            params![id, seq, sha(path), path == "/"],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// A pre-upgrade observation has no known request identity. Do not infer it
/// from the current window or from another check with a similar response.
pub(super) fn history(db: &Connection, id: &str) -> Result<Vec<Value>> {
    const BASE: &str = "SELECT seq,phase,reason,status,body_sha256,bytes,stamp
        FROM runtime_witness WHERE job=?1 ORDER BY seq";
    const REQUESTS: &str = "SELECT w.seq,w.phase,w.reason,w.status,w.body_sha256,w.bytes,w.stamp,
        r.path_sha256,r.root FROM runtime_witness w LEFT JOIN runtime_witness_request r
        ON w.job=r.job AND w.seq=r.seq AND r.kind='curl_get_v1' WHERE w.job=?1 ORDER BY w.seq";
    // Older databases and read-only copies may lack request columns.
    if db.prepare(REQUESTS).is_err() {
        if db.prepare(BASE).is_ok() {
            return crate::db::rows(db, BASE, [id]);
        }
        // Early diagnostic snapshots may omit response digests and sizes.
        return crate::db::rows(
            db,
            "SELECT seq,phase,reason,status FROM runtime_witness WHERE job=?1 ORDER BY seq",
            [id],
        );
    }
    let mut rows = crate::db::rows(db, REQUESTS, [id])?;
    for row in &mut rows {
        let valid = matches!(row["root"].as_i64(), Some(0 | 1))
            && row["path_sha256"]
                .as_str()
                .is_some_and(|s| crate::hex_id(s, 64) && (s == sha("/")) == (row["root"] == 1));
        if valid {
            row["root"] = json!(row["root"] == 1);
            row["client"] = json!("curl");
            row["method"] = json!("GET");
            row["follow_redirects"] = json!(false);
        } else if let Some(fields) = row.as_object_mut() {
            fields.remove("root");
            fields.remove("path_sha256");
        }
    }
    Ok(rows)
}

/// Only project the closed vocabulary into the attachment. No untyped notes,
/// request headers, URL, raw path or body leave the Host through this channel.
pub(super) fn report_history(db: &Connection, id: &str) -> Result<Vec<Value>> {
    let mut rows = history(db, id)?;
    rows.retain(|r| {
        r["path_sha256"].is_string()
            && r["seq"].as_u64().is_some()
            && matches!(
                r["phase"].as_str(),
                Some(
                    "propagation"
                        | "readiness"
                        | "handoff"
                        | "pause"
                        | "withdrawal"
                        | "post_delete"
                )
            )
            && matches!(
                r["reason"].as_str(),
                Some(
                    "WITHDRAWN"
                        | "WITHDRAWAL_UNVERIFIED"
                        | "LIVE"
                        | "HTTPS_STATUS"
                        | "HTTPS_DNS"
                        | "HTTPS_TLS"
                        | "HTTPS_CONNECT"
                        | "HTTPS_TIMEOUT"
                        | "INVALID_CERT"
                        | "HTTPS_TRANSPORT"
                        | "HTTPS_LIMIT"
                        | "CANCELLED"
                        | "HTTPS_NO_EVIDENCE"
                )
            )
            && (r["status"].is_null()
                || r["status"]
                    .as_u64()
                    .is_some_and(|n| (100..=599).contains(&n)))
            && (r["bytes"].is_null()
                || r["bytes"]
                    .as_u64()
                    .is_some_and(|n| n <= MAX_RESPONSE as u64))
            && (r["body_sha256"].is_null()
                || r["body_sha256"]
                    .as_str()
                    .is_some_and(|s| crate::hex_id(s, 64)))
            && r["stamp"]
                .as_str()
                .is_some_and(|s| crate::timestamp(s).is_ok())
    });
    Ok(rows)
}

pub(super) fn output_digest(dir: &Path) -> Result<String> {
    let files = crate::grants::snapshot(dir, true)?;
    ensure!(!files.is_empty(), "OUTPUT_EMPTY");
    let mut data = json!({});
    for (name, bytes) in files {
        data[name] = json!(std::str::from_utf8(&bytes)?);
    }
    ensure!(data.to_string().len() <= 4 * 1024 * 1024, "OUTPUT_LIMIT");
    Ok(digest(&data))
}

struct Managed {
    driver: PathBuf,
    suffix: String,
    name: String,
    published: bool,
    pending: bool,
    live: bool,
    auth: bool,
    eligible: BTreeMap<String, String>,
    files: BTreeMap<String, String>,
    deletion_started: bool,
    withdrawal: Option<u64>,
    final_reads: Vec<u64>,
}
fn drive(path: &Path, request: &Value, notify: &mut Notify<'_>) -> Result<Value> {
    let info = path.symlink_metadata()?;
    ensure!(
        info.is_file()
            && info.nlink() == 1
            && info.uid() == unsafe { libc::getuid() }
            && info.mode() & 0o022 == 0
            && info.mode() & 0o100 != 0
            && path.canonicalize()? == path
            && path.extension().is_none_or(|v| v != "py"),
        "INVALID_DRIVER"
    );
    let mut cmd = Command::new(path);
    cmd.current_dir(path.parent().context("DRIVER_PATH")?)
        .env_clear()
        .env("HOME", std::env::var_os("HOME").context("HOME_MISSING")?)
        .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "en_US.UTF-8")
        .env("CI", "true");
    let (rc, bytes) = process::capture(&mut cmd, serde_json::to_vec(request)?, 4096, 150, notify)?;
    ensure!(rc == 0, "DRIVER_FAILED");
    let response = decode(&bytes)?;
    ensure!(response.is_object(), "DRIVER_REPLY");
    Ok(response)
}
pub fn recover_preview(path: &Path, notify: &mut Notify<'_>) -> Result<Value> {
    let reply = drive(path, &json!({"action":"recover"}), notify)?;
    ensure!(
        reply["state"] == "recovered" && reply["removed"].is_u64() && reply["pending"].is_u64(),
        "DRIVER_RECOVERY"
    );
    Ok(json!({"removed":reply["removed"],"pending":reply["pending"]}))
}

impl Managed {
    // Capture only permitted public bytes before the operator runs. Never
    // publish a runtime workspace path or use its later edits as release data.
    fn pinned(work: &Path, req: &Value) -> Result<BTreeMap<String, String>> {
        let mut files = BTreeMap::new();
        let mut budget = 100 * 1024 * 1024;
        for entry in req["manifest"].as_array().context("PREVIEW_MANIFEST")? {
            let path = string(entry, "path")?;
            if !allowed_path(&format!("/{path}"))
                || path.split('/').any(|p| p.starts_with('.') || p.is_empty())
                || entry["size"].as_u64().is_none_or(|n| n > 1048576)
            {
                continue;
            }
            let actual = work.join("project").join(path);
            ensure!(actual.canonicalize()? == actual, "PREVIEW_PATH");
            let data = read_file(&actual, budget.min(1048576))?;
            budget -= data.len();
            ensure!(
                entry["size"] == data.len() && sha(&data) == entry["sha256"],
                "PREVIEW_BYTES"
            );
            if data.contains(&0) {
                continue;
            }
            if let Ok(text) = String::from_utf8(data) {
                files.insert(path.to_owned(), text);
            }
        }
        Ok(files)
    }
    fn select(&mut self, work: &Path) -> Result<()> {
        let v = crate::read_json(&work.join("publish.json"), 16384)?;
        let names = v["files"].as_array().context("PREVIEW_SELECTION")?;
        ensure!((1..=200).contains(&names.len()), "PREVIEW_SELECTION");
        ensure!(keys(&v, &["files"], &[]), "PREVIEW_SELECTION");
        let mut bytes = 0;
        for path in names {
            let path = path.as_str().context("PREVIEW_PATH")?;
            ensure!(
                allowed_path(&format!("/{path}"))
                    && path
                        .split('/')
                        .all(|s| !s.starts_with('.') && !s.is_empty()),
                "PREVIEW_PATH"
            );
            let data = self.eligible.get(path).context("UNTRACKED_PREVIEW")?;
            bytes += data.len();
            ensure!(bytes <= 1048576, "PREVIEW_BYTES");
            self.files.insert(format!("/{path}"), data.clone());
        }
        Ok(())
    }
    fn publish(
        &mut self,
        work: &Path,
        db: &Connection,
        id: &str,
        origin: &mut String,
        notify: &mut Notify<'_>,
    ) -> Result<()> {
        if self.published
            || work
                .join("publish.json")
                .symlink_metadata()
                .is_err_and(|e| e.kind() == ErrorKind::NotFound)
        {
            return Ok(());
        }
        self.published = true;
        if self.select(work).is_err() {
            return write_json(
                &work.join("published.json"),
                &json!({"state":"invalid_selection"}),
            );
        }
        notify("")?;
        self.pending = true;
        let reply = drive(
            &self.driver,
            &json!({"action":"publish","name":self.name,"files":self.files}),
            notify,
        )?;
        if reply["state"] == "auth" {
            self.pending = false;
            self.auth = true;
            return write_json(&work.join("published.json"), &json!({"state":"auth"}));
        }
        let host = string(&reply, "host")?;
        ensure!(
            reply["state"] == "live"
                && domain(host)
                && host.starts_with(&format!("{}.", self.name))
                && host.ends_with(&format!(".{}", self.suffix)),
            "INVALID_PREVIEW_HOST"
        );
        *origin = format!("https://{host}");
        self.live = true;
        let (first, source) = self.files.first_key_value().context("NO_PREVIEW_PATH")?;
        let hash = sha(source);
        let mut consecutive = 0;
        let end = Instant::now() + Duration::from_secs(30);
        for i in 1..=12 {
            notify("")?;
            if Instant::now() >= end {
                break;
            }
            let read = get(work, origin, first, false, notify);
            record_observation(db, id, "propagation", first, &read)?;
            match read {
                Ok(f) if f["status"] == 200 => {
                    ensure!(
                        f["response_sha256"] == hash && f["bytes"] == source.len(),
                        "PREVIEW_CONTENT_CHANGED"
                    );
                    consecutive += 1;
                    if consecutive == 3 {
                        notify("HOST_PREVIEW_LIVE")?;
                        return write_json(
                            &work.join("published.json"),
                            &json!({"state":"live","origin":origin,"readiness_attempts":i}),
                        );
                    }
                }
                _ => consecutive = 0,
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        bail!("PREVIEW_NOT_READY")
    }
    fn delete(&mut self, notify: &mut Notify<'_>) -> Result<()> {
        if !self.pending {
            return Ok(());
        }
        ensure!(!self.deletion_started, "PREVIEW_DELETION_UNCONFIRMED");
        self.deletion_started = true;
        self.live = false;
        let reply = drive(
            &self.driver,
            &json!({"action":"delete","name":self.name}),
            &mut |code| {
                let _ = notify(code);
                Ok(())
            },
        )?;
        ensure!(reply["state"] == "deleted", "PREVIEW_DELETION_UNCONFIRMED");
        self.pending = false;
        notify("HOST_PREVIEW_DELETED")
    }
    fn retire(
        &mut self,
        work: &Path,
        db: &Connection,
        id: &str,
        origin: &str,
        proof: &Value,
        notify: &mut Notify<'_>,
    ) -> Result<()> {
        let path = string(proof, "path")?;
        let data = self.files.get(path).context("PREVIEW_PATH")?;
        ensure!(
            proof["response_sha256"] == sha(data) && proof["bytes"] == data.len(),
            "PREVIEW_CONTENT_CHANGED"
        );
        let reply = drive(
            &self.driver,
            &json!({"action":"withdraw","name":self.name}),
            notify,
        )?;
        ensure!(reply["state"] == "withdrawn", "PREVIEW_WITHDRAWAL");
        let end = Instant::now() + Duration::from_secs(40);
        for _ in 0..15 {
            notify("")?;
            if Instant::now() >= end {
                break;
            }
            let result = get(work, origin, path, false, notify);
            record_observation(db, id, "withdrawal", path, &result)?;
            if let Ok(f) = result {
                let status = f["status"].as_u64().unwrap_or(0);
                if deleted(status) {
                    self.withdrawal = Some(status);
                    break;
                }
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        ensure!(self.withdrawal.is_some(), "PREVIEW_WITHDRAWAL");
        notify("HOST_PREVIEW_WITHDRAWN")?;
        self.delete(notify)?;
        let end = Instant::now() + Duration::from_secs(40);
        for _ in 0..12 {
            notify("")?;
            if Instant::now() >= end {
                break;
            }
            let result = get(work, origin, path, false, notify);
            record_observation(db, id, "post_delete", path, &result)?;
            let status = result
                .ok()
                .and_then(|f| f["status"].as_u64())
                .unwrap_or_default();
            self.final_reads.push(status);
            if self
                .final_reads
                .iter()
                .rev()
                .take(3)
                .filter(|s| deleted(**s))
                .count()
                == 3
            {
                return write_json(
                    &work.join("retired.json"),
                    &json!({"state":"deleted","withdrawn_status":self.withdrawal,"post_delete_statuses":self.final_reads}),
                );
            }
            std::thread::sleep(Duration::from_secs(2));
        }
        bail!("PREVIEW_DELETE_UNVERIFIED")
    }
}

pub(super) struct Witness {
    work: PathBuf,
    origin: Option<String>,
    port: Option<u16>,
    managed: Option<Managed>,
    proof: Option<Value>,
    delivery: bool,
    attempt: u64,
    checked: Option<String>,
    readiness: u64,
    next: Instant,
    last_fault: Option<&'static str>,
}

impl Witness {
    pub fn new(work: &Path, req: &Value, host: &mut Value) -> Result<Self> {
        let cfg = &req["config"];
        let mut s = Self {
            work: work.to_owned(),
            origin: None,
            port: None,
            managed: None,
            proof: None,
            delivery: req["data"]["intent"] == "deliver",
            attempt: 0,
            checked: None,
            readiness: 0,
            next: Instant::now(),
            last_fault: None,
        };
        if cfg["production"] == true && req["inspection_only"] != true {
            host["deployment"] = json!("Controlled production deployment authorized within host.brief for this single approved run.");
            return Ok(s);
        }
        if cfg["staging"] != true || req["inspection_only"] == true {
            host["deployment"] =
                json!("No deployment. Work only within the approved project scope.");
            return Ok(s);
        }
        if let Some(suffix) = cfg["preview_domain"].as_str() {
            ensure!(domain(suffix), "INVALID_PREVIEW_DOMAIN");
            let name = format!("am-{}", hex::encode(rand::thread_rng().gen::<[u8; 10]>()));
            let origin = if req["window"].is_object() {
                string(&req["window"], "origin")?.to_owned()
            } else {
                format!("https://{name}.{suffix}")
            };
            ensure!(origin_valid(&origin, suffix), "INVALID_ORIGIN");
            if let Some(driver) = cfg["preview_driver"].as_str() {
                ensure!(!req["window"].is_object(), "WINDOW_PUBLICATION_CONFLICT");
                s.managed = Some(Managed {
                    driver: PathBuf::from(driver),
                    suffix: suffix.into(),
                    name,
                    published: false,
                    pending: false,
                    live: false,
                    auth: false,
                    eligible: Managed::pinned(work, req)?,
                    files: BTreeMap::new(),
                    deletion_started: false,
                    withdrawal: None,
                    final_reads: vec![],
                });
                host["deployment"] =
                    json!("Temporary public release via the Host's managed publication interface.");
            } else {
                host["preview_origin"] = json!(origin);
            }
            s.origin = Some(origin)
        } else {
            ensure!(!req["window"].is_object(), "WINDOW_DOMAIN_MISSING");
            let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
            s.port = Some(port);
            s.origin = Some(format!("https://127.0.0.1:{port}"));
            host["port"] = json!(port);
        }
        Ok(s)
    }
    pub fn poll(&mut self, db: &Connection, req: &Value, notify: &mut Notify<'_>) -> Result<()> {
        if Instant::now() < self.next {
            return Ok(());
        }
        self.next = Instant::now() + Duration::from_millis(200);
        if self.delivery {
            if let Ok(check) = crate::read_json(&self.work.join("check-output.json"), 32) {
                if let Some(n) = check.as_u64().filter(|n| *n > self.attempt && *n <= 20) {
                    self.attempt = n;
                    self.checked = output_digest(&self.work.join("output")).ok();
                    let mut data = json!({"attempt":n,"accepted":self.checked.is_some()});
                    if self.checked.is_none() {
                        data["reason"]=json!("Check file names, UTF-8, size, mode, sensitive fields and private paths.");
                    }
                    write_json(&self.work.join("checked-output.json"), &data)?;
                }
            }
        }
        let Some(origin) = self.origin.as_mut() else {
            return Ok(());
        };
        let window = &req["window"];
        if window["action"] == "close" {
            return Ok(());
        }
        if let Some(driver) = self.managed.as_mut() {
            driver.publish(&self.work, db, string(req, "id")?, origin, notify)?;
            if !driver.live {
                return Ok(());
            }
        }
        if self.proof.is_none() {
            let Ok(ready) = crate::read_json(&self.work.join("ready.json"), 512) else {
                return Ok(());
            };
            let Some(path) = ready["path"].as_str().filter(|p| allowed_path(p)) else {
                return Ok(());
            };
            if !keys(&ready, &["path"], &["attempt"])
                || self
                    .managed
                    .as_ref()
                    .is_some_and(|m| !m.files.contains_key(path))
            {
                return Ok(());
            }
            // One GET per operator request. Re-reading a stale ready file must
            // never turn an earlier 503 into an unexplained green sample.
            let n = ready.get("attempt").map_or(Some(1), Value::as_u64);
            let Some(attempt) = n.filter(|n| *n == self.readiness + 1 && *n <= 20) else {
                return Ok(());
            };
            self.readiness = attempt;
            let result = get(&self.work, origin, path, self.port.is_some(), notify);
            record_observation(db, string(req, "id")?, "readiness", path, &result)?;
            match result {
                Ok(facts) if successful(&facts) => {
                    if window.is_object() {
                        ensure!(
                            db.execute(
                                "UPDATE test_windows SET proof=?1 WHERE id=?2 AND latest=?3",
                                params![
                                    facts.to_string(),
                                    string(window, "id")?,
                                    string(req, "id")?
                                ]
                            )? == 1,
                            "WINDOW_CHANGED"
                        );
                    }
                    write_json(&self.work.join("witness.json"), &facts)?;
                    self.proof = Some(facts);
                    notify("HOST_HTTPS_VERIFIED")?;
                }
                issue => {
                    let reason = issue.as_ref().err().map_or("HTTPS_STATUS", witness_fault);
                    self.last_fault = Some(reason);
                    let status = issue.as_ref().ok().and_then(|v| v["status"].as_i64());
                    write_json(
                        &self.work.join("witness-failure.json"),
                        &json!({"attempt":attempt,"reason":reason,"status":status}),
                    )?;
                    notify("HOST_WITNESS_FAILED")?;
                }
            }
        }
        if let Some(driver) = self.managed.as_mut() {
            if crate::read_json(&self.work.join("retire.json"), 100)
                .is_ok_and(|v| v == json!({"remove":true}))
            {
                let Some(proof) = self.proof.as_ref() else {
                    return driver.delete(notify);
                };
                driver.retire(&self.work, db, string(req, "id")?, origin, proof, notify)?;
            }
        }
        Ok(())
    }
    pub fn cleanup(&mut self, notify: &mut Notify<'_>) -> Result<()> {
        if let Some(driver) = self.managed.as_mut() {
            driver.delete(notify)?;
        }
        Ok(())
    }
    pub fn can_pause_verified(&self, req: &Value) -> bool {
        if self.origin.is_none() {
            return true;
        }
        if self.proof.is_none() {
            return false;
        }
        let w = &req["window"];
        if w.is_object() {
            // An as-yet unhanded opening has no effective expiry. A prior
            // retained window keeps its independent hard deadline on pause.
            return matches!(w["action"].as_str(), Some("continue" | "extend"))
                && w["expires_at"]
                    .as_str()
                    .is_some_and(|end| end > crate::now().as_str());
        }
        self.managed
            .as_ref()
            .is_none_or(|m| !m.pending && m.withdrawal.is_some())
    }
    pub fn confirm_pause(
        &self,
        db: &Connection,
        req: &Value,
        verdict: &mut Value,
        notify: &mut Notify<'_>,
    ) -> Result<()> {
        if verdict["pause"]["boundary"] == "before_first_operation" {
            ensure!(
                self.proof.is_none() && self.managed.as_ref().is_none_or(|m| !m.published),
                "BUDGET_INTERRUPTION_UNVERIFIED"
            );
            return Ok(());
        }
        ensure!(
            self.can_pause_verified(req),
            "BUDGET_INTERRUPTION_UNVERIFIED"
        );
        if req["window"].is_object() {
            let origin = self.origin.as_deref().context("MISSING_WITNESS")?;
            let proof = self.proof.as_ref().context("MISSING_WITNESS")?;
            let path = string(proof, "path")?;
            let result = get(&self.work, origin, path, false, notify);
            record_observation(db, string(req, "id")?, "pause", path, &result)?;
            ensure!(
                successful(&result?) && self.can_pause_verified(req),
                "BUDGET_INTERRUPTION_UNVERIFIED"
            );
            verdict["pause"]["unchanged_deadline"] = req["window"]["expires_at"].clone();
        } else if self.origin.is_some() {
            self.finish(db, req, verdict, notify)?;
            ensure!(
                verdict["outcome"] == "needs_budget" && verdict["deployment"]["removed"] == true,
                "BUDGET_INTERRUPTION_UNVERIFIED"
            );
        }
        Ok(())
    }
    pub fn finish(
        &self,
        db: &Connection,
        req: &Value,
        verdict: &mut Value,
        notify: &mut Notify<'_>,
    ) -> Result<()> {
        if self.delivery && verdict["outcome"] == "blocked" {
            if let Some(hash) = &self.checked {
                if output_digest(&self.work.join("output"))
                    .as_ref()
                    .is_ok_and(|s| s == hash)
                {
                    verdict["checked_output"] = json!(hash);
                }
            }
        }
        let Some(origin) = self.origin.as_ref() else {
            return Ok(());
        };
        let window = &req["window"];
        let mut proof;
        let withdrawn;
        if window.is_object() {
            let close = window["action"] == "close";
            if verdict["outcome"] != "done" {
                if close {
                    // Even when a close turn is blocked or asks the Cell a question,
                    // still capture the Host's independent read-only HTTPS withdrawal
                    // observation for the report history without certifying closure.
                    let path = window["proof"]["path"].as_str().unwrap_or("/");
                    let result = get(&self.work, origin, path, false, notify);
                    let _ = record_observation(db, string(req, "id")?, "withdrawal", path, &result);
                }
                return Ok(());
            }
            withdrawn = close;
            let mut item = json!({"id":window["id"],"origin":origin,"action":window["action"],"expires_at":null});
            if window["action"] != "open" {
                item["parent"] = window["parent"].clone();
            }
            if close {
                proof=window["proof"].as_object().map(|m|json!({"path":m["path"],"status":m["status"],"bytes":m["bytes"],"response_sha256":m["response_sha256"]})).unwrap_or_else(||json!({"path":"/","absence_only":true}));
                let path = string(&proof, "path")?;
                let result = get(&self.work, origin, path, false, notify);
                record_observation(db, string(req, "id")?, "withdrawal", path, &result)?;
                let status = result?["status"].as_u64().context("HTTPS_STATUS")?;
                ensure!(deleted(status), "HTTPS_WITHDRAWAL_UNVERIFIED");
                proof["withdrawn_status"] = json!(status);
            } else {
                let first = self
                    .proof
                    .as_ref()
                    .context(self.last_fault.unwrap_or("LIVE_WITNESS_MISSING"))?;
                let path = string(first, "path")?;
                let result = get(&self.work, origin, path, false, notify);
                record_observation(db, string(req, "id")?, "handoff", path, &result)?;
                proof = result?;
                ensure!(successful(&proof), "WINDOW_NO_LONGER_LIVE");
                item["expires_at"] = json!(expiry(window, &crate::now())?);
            }
            proof["window"] = item;
        } else {
            withdrawn = true;
            if let Some(port) = self.port {
                let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
                ensure!(
                    TcpStream::connect_timeout(&address, Duration::from_secs(1))
                        .is_err_and(|e| e.kind() == ErrorKind::ConnectionRefused),
                    "LOCAL_SERVICE_UNCONFIRMED"
                );
            }
            if self.managed.as_ref().is_some_and(|m| m.auth) {
                verdict["outcome"] = json!("needs_auth");
                verdict["summary"] = json!("Sign in to the Host preview provider and resume.");
                return Ok(());
            }
            let Some(first) = &self.proof else {
                if verdict["outcome"] == "done" {
                    verdict["outcome"] = json!("blocked");
                    verdict["summary"] = json!(self.last_fault.unwrap_or("LIVE_WITNESS_MISSING"));
                }
                return Ok(());
            };
            proof = first.clone();
            if let Some(m) = self.managed.as_ref() {
                ensure!(
                    !m.pending
                        && m.withdrawal.is_some()
                        && m.final_reads.len() >= 3
                        && m.final_reads.iter().rev().take(3).all(|s| deleted(*s)),
                    "PREVIEW_DELETE_UNVERIFIED"
                );
                proof["withdrawn_status"] = json!(m.withdrawal);
                proof["resource_sha256"] = json!(sha(&m.name));
                proof["post_delete_statuses"] = json!(m.final_reads);
            } else if self.port.is_some() {
                proof["ports_closed"] = json!(true);
            } else {
                let path = string(first, "path")?;
                let result = get(&self.work, origin, path, false, notify);
                record_observation(db, string(req, "id")?, "withdrawal", path, &result)?;
                let status = result?["status"].as_u64().context("HTTPS_STATUS")?;
                ensure!(deleted(status), "HTTPS_WITHDRAWAL_UNVERIFIED");
                proof["withdrawn_status"] = json!(status);
            }
        }
        proof["remote"] = json!(self.port.is_none());
        proof["kind"] = json!("host-cli");
        proof["removed"] = json!(withdrawn);
        proof["tls_verified"] = json!(true);
        verdict["deployment"] = proof;
        if withdrawn {
            notify("HOST_STAGE_REMOVED")?;
        }
        Ok(())
    }
}

fn expiry(window: &Value, now: &str) -> Result<String> {
    let minutes = window["minutes"]
        .as_i64()
        .filter(|n| (1..=1440).contains(n))
        .context("WINDOW_INTERVAL")?;
    if window["action"] == "open" {
        return after(now, minutes * 60);
    }
    let end = string(window, "expires_at")?;
    ensure!(
        crate::timestamp(end)? > crate::timestamp(now)?,
        "WINDOW_EXPIRED"
    );
    if window["action"] == "continue" {
        return Ok(end.into());
    }
    ensure!(window["action"] == "extend", "WINDOW_ACTION");
    let hard = string(window, "hard_end")?;
    ensure!(
        crate::timestamp(hard)? > crate::timestamp(end)?,
        "WINDOW_LIMIT"
    );
    Ok(after(end, minutes * 60)?.min(hard.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn same_status_and_body_distinguish_root_from_a_private_path() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let id = crate::new_id();
        db.execute_batch(
            "CREATE TABLE jobs(id TEXT PRIMARY KEY,state TEXT,code TEXT);
                          CREATE TABLE deliveries(id TEXT,job TEXT);
                          CREATE TABLE events(job TEXT,seq INTEGER,code TEXT,stamp TEXT);",
        )?;
        db.execute(
            "INSERT INTO jobs VALUES(?1,'blocked','AGENT_INCOMPLETE')",
            [&id],
        )?;
        let private = "/confidential-route";
        for path in ["/", private] {
            let reply = json!({"status":404,"bytes":3,"response_sha256":sha("foo"),"body":"redacted-body","path":path});
            record_observation(&db, &id, "readiness", path, &Ok(reply))?;
        }
        let report = super::super::evidence::inspect(&db, Some(&id))?;
        let observations = &report["witness"];
        assert_eq!(observations[0]["path_sha256"], sha("/"));
        assert_eq!(observations[1]["path_sha256"], sha(private));
        assert_eq!(observations[0]["root"], true);
        assert_eq!(observations[1]["root"], false);
        for row in observations.as_array().unwrap() {
            assert_eq!(row["method"], "GET");
            assert_eq!(row["status"], 404);
            assert_eq!(row["follow_redirects"], false);
            assert_eq!(row["body_sha256"], sha("foo"));
        }
        let raw = report.to_string();
        assert!(!raw.contains(private) && !raw.contains("redacted-body"));
        Ok(())
    }
    #[test]
    fn read_only_legacy_journals_never_infer_request_identity() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE runtime_witness(job,seq,phase,reason,status,body_sha256,bytes,stamp);
            INSERT INTO runtime_witness VALUES('old',1,'readiness','HTTPS_STATUS',404,NULL,0,'older');
            PRAGMA query_only=ON;")?;
        let old = history(&db, "old")?;
        assert_eq!(old[0]["status"], 404);
        assert!(old[0].get("path_sha256").is_none());
        assert!(report_history(&db, "old")?.is_empty());
        db.execute_batch(
            "PRAGMA query_only=OFF;
            CREATE TABLE runtime_witness_request(job,seq,root);
            INSERT INTO runtime_witness_request VALUES('old',1,1);
            PRAGMA query_only=ON;",
        )?;
        assert_eq!(history(&db, "old")?, old);
        db.execute_batch(
            "PRAGMA query_only=OFF;
            ALTER TABLE runtime_witness DROP COLUMN body_sha256;
            PRAGMA query_only=ON;",
        )?;
        assert_eq!(history(&db, "old")?[0]["status"], 404);
        Ok(())
    }

    #[test]
    fn partial_attachment_contains_only_host_request_metadata() -> Result<()> {
        use super::super::evidence::{publish, Audit};
        let root = crate::scratch()?;
        let work = crate::scratch()?;
        let db = crate::db::connect(root.path())?;
        let id = crate::new_id();
        let path = "/undisclosed";
        let query = "/undisclosed?anything=private-value";
        let reply = json!({"status":404,"bytes":3,"response_sha256":sha("foo"),"body":"redacted-body","path":query});
        record_observation(&db, &id, "readiness", path, &Ok(reply))?;
        record_observation(
            &db,
            &id,
            "readiness",
            "/",
            &Err(anyhow::anyhow!("HTTPS_TLS")),
        )?;
        record_observation(
            &db,
            &id,
            "readiness",
            query,
            &Err(anyhow::anyhow!("INVALID_WITNESS_PATH")),
        )?;
        let stored = crate::db::rows(&db, "SELECT * FROM runtime_witness_request", [])?;
        assert_eq!(stored.len(), 2);
        let shadow = Connection::open_in_memory()?;
        shadow.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER)")?;
        shadow.execute("INSERT INTO jobs VALUES(?1,1)", [&id])?;
        let hash = sha("data");
        let req = json!({"id":id,"manifest":[{"path":"unit","size":4,"sha256":hash,"mode":"100644"}],
            "config":{"runtime":"host-cli","staging":true,"share":"cell"},"snapshot":digest(&json!({"unit":hash})),
            "target":"sample","grant":sha("grant")});
        let mut audit = Audit::new(&shadow, work.path(), &req)?;
        audit.record(&shadow, "test -s unit", 1, "", false, 5)?;
        let mut verdict = json!({"outcome":"blocked"});
        audit.finish(&mut verdict);
        let details = json!({"target":"sample","grant":req["grant"],"snapshot":req["snapshot"],"commands":1,"trace":verdict["trace"],"intent":"inspect"});
        let digest = publish(root.path(), &req, &verdict, &details, None)?;
        let bytes = crate::read_file(
            &root.path().join(format!("in/report-{id}.json")),
            1024 * 1024,
        )?;
        assert_eq!(digest, sha(&bytes));
        let doc = crate::decode(&bytes)?;
        assert_eq!(doc["partial"], true);
        assert!(doc.get("deployment").is_none());
        assert_eq!(doc["witness"][0]["path_sha256"], sha(path));
        assert_eq!(doc["witness"][1]["reason"], "HTTPS_TLS");
        assert_eq!(doc["witness"][1]["root"], true);
        assert_eq!(doc["witness"].as_array().unwrap().len(), 2);
        for raw in [
            doc.to_string(),
            json!(stored).to_string(),
            json!(history(&db, &id)?).to_string(),
        ] {
            assert!(
                !raw.contains(path)
                    && !raw.contains("private-value")
                    && !raw.contains("redacted-body")
            );
        }
        Ok(())
    }
    #[test]
    fn bounded_window_no_implicit_extension() {
        let now = "2026-01-01T10:00:00Z";
        let mut w = json!({"action":"open","minutes":60,"expires_at":"2026-01-01T11:00:00Z","hard_end":"2026-01-01T11:30:00Z"});
        assert_eq!(expiry(&w, now).unwrap(), w["expires_at"]);
        w["action"] = json!("continue");
        assert_eq!(expiry(&w, "2026-01-01T10:32:00Z").unwrap(), w["expires_at"]);
        assert!(expiry(&w, "2026-01-01T11:00:00Z").is_err());
        w["action"] = json!("extend");
        assert_eq!(expiry(&w, now).unwrap(), w["hard_end"]);
    }
    #[test]
    fn status_is_distinct_from_tls_failure_and_body_is_never_saved() {
        let db = Connection::open_in_memory().unwrap();
        let data = json!({"status":404,"bytes":3,"response_sha256":sha("foo"),"body":"sensitive","path":"/private"});
        for phase in ["readiness", "withdrawal"] {
            record_observation(&db, "x", phase, "/private", &Ok(data.clone())).unwrap();
        }
        record_observation(
            &db,
            "x",
            "withdrawal",
            "/private",
            &Err(anyhow::anyhow!("HTTPS_TLS")),
        )
        .unwrap();
        let codes: String = db
            .query_row(
                "SELECT group_concat(reason) FROM runtime_witness WHERE job='x' ORDER BY seq",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(codes, "HTTPS_STATUS,WITHDRAWN,HTTPS_TLS");
        let implicit: i64 = db
            .query_row(
                "SELECT count(*) FROM runtime_witness WHERE status IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(implicit, 1);
    }
    #[test]
    fn no_redirect_or_ambiguous_endpoint() {
        for p in [
            "/?secret=x",
            "//other",
            "/a/../b",
            "/x@host",
            "/a%20b",
            "/a\nb",
        ] {
            assert!(!allowed_path(p))
        }
        assert!(allowed_path("/check-v1/health"));
        assert!(!origin_valid(
            "https://am-00000000000000000000.example.invalid.attacker",
            "example.invalid"
        ));
        assert!(origin_valid(
            "https://am-00000000000000000000.example.invalid",
            "example.invalid"
        ));
        for code in [0, 200, 401, 403, 500, 502, 503] {
            assert!(!deleted(code))
        }
        assert!(deleted(404) && deleted(410));
    }
}

#[cfg(test)]
mod regression {
    use super::*;
    use std::os::unix::fs::symlink;

    fn managed(work: &Path) -> Result<Witness> {
        let project = work.join("project");
        crate::mkdir(&project)?;
        crate::put(&project.join("index.txt"), b"ok")?;
        let req = json!({"config":{"staging":true,"preview_domain":"example.invalid","preview_driver":"no-such-driver"},
            "manifest":[{"path":"index.txt","size":2,"sha256":sha("ok")}]});
        Witness::new(work, &req, &mut json!({}))
    }

    #[test]
    fn file_selection_is_pinned_before_operator_edit_and_must_be_public() -> Result<()> {
        let dir = profile::temp()?;
        let work = dir.path();
        let mut witness = managed(work)?;
        let handler = witness.managed.as_mut().unwrap();
        crate::put(&work.join("project/index.txt"), b"operator edit")?;
        write_json(&work.join("publish.json"), &json!({"files":["index.txt"]}))?;
        handler.select(work)?;
        assert_eq!(handler.files["/index.txt"], "ok");
        for bad in [
            json!({"files":[]}),
            json!({"files":[".git"]}),
            json!({"files":["../x"]}),
            json!({"files":["untracked"]}),
            json!({"files":["index.txt"],"inject":"payload"}),
            json!({"files":["index.txt",{}]}),
            json!({"files":vec!["index.txt";201]}),
        ] {
            write_json(&work.join("publish.json"), &bad)?;
            assert!(handler.select(work).is_err());
        }
        Ok(())
    }

    #[test]
    fn invalid_or_linked_selection_is_terminal_and_cannot_trigger_driver() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let work = dir.path();
        let mut witness = managed(work)?;
        let req = json!({"id":crate::new_id()});
        write_json(
            &work.join("operator-selected.json"),
            &json!({"files":["index.txt"]}),
        )?;
        symlink(
            work.join("operator-selected.json"),
            work.join("publish.json"),
        )?;
        let mut notify = |_: &str| -> Result<()> { panic!("unexpected publication") };
        witness.poll(&db, &req, &mut notify)?;
        assert_eq!(
            crate::read_json(&work.join("published.json"), 512)?["state"],
            "invalid_selection"
        );
        write_json(&work.join("publish.json"), &json!({"files":["index.txt"]}))?;
        witness.next = Instant::now();
        witness.poll(&db, &req, &mut notify)?;
        witness.cleanup(&mut notify)?;
        assert!(!witness.managed.unwrap().pending);
        Ok(())
    }

    #[test]
    fn cancellation_before_publication_never_attempts_side_effect() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let work = dir.path();
        let mut witness = managed(work)?;
        write_json(&work.join("publish.json"), &json!({"files":["index.txt"]}))?;
        let req = json!({"id":crate::new_id()});
        let err = witness
            .poll(&db, &req, &mut |_| anyhow::bail!("CANCELLED"))
            .unwrap_err();
        assert_eq!(err.to_string(), "CANCELLED");
        assert!(!witness.managed.unwrap().pending);
        Ok(())
    }

    #[test]
    fn readiness_failure_requires_a_new_operator_request() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let req = json!({"id":crate::new_id(),"config":{"staging":true,"preview_domain":"example.invalid"}});
        let mut w = Witness::new(dir.path(), &req, &mut json!({}))?;
        let origin = w.origin.clone().unwrap();
        let ready = dir.path().join("ready.json");
        write_json(&ready, &json!({"path":"/health"}))?;
        let mut stages = vec![];
        let mut notify = |s: &str| {
            stages.push(s.to_string());
            Ok(())
        };
        with_test_witness(
            vec![(&origin, "/health", 503), (&origin, "/health", 200)],
            || -> Result<()> {
                w.poll(&db, &req, &mut notify)?;
                let fault = crate::read_json(&dir.path().join("witness-failure.json"), 256)?;
                assert_eq!(
                    fault,
                    json!({"attempt":1,"reason":"HTTPS_STATUS","status":503})
                );
                for n in [1, 3, 21] {
                    write_json(&ready, &json!({"path":"/health","attempt":n}))?;
                    w.next = Instant::now();
                    w.poll(&db, &req, &mut notify)?;
                    assert!(w.proof.is_none());
                }
                write_json(&ready, &json!({"path":"/health","attempt":2}))?;
                w.next = Instant::now();
                w.poll(&db, &req, &mut notify)?;
                assert_eq!(w.proof.as_ref().unwrap()["status"], 200);
                Ok(())
            },
        )?;
        assert_eq!(stages, ["HOST_WITNESS_FAILED", "HOST_HTTPS_VERIFIED"]);
        Ok(())
    }

    #[test]
    fn confirmed_pause_cannot_grant_more_window_time_or_leave_an_unreleased_opening() -> Result<()>
    {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let origin = format!("https://am-{}.example.invalid", "b".repeat(20));
        let expires = crate::after(&crate::now(), 60)?;
        let mut req = json!({"id":crate::new_id(),"config":{"staging":true,"preview_domain":"example.invalid"},
            "window":{"action":"open","origin":origin,"expires_at":expires}});
        let mut w = Witness::new(dir.path(), &req, &mut json!({}))?;
        w.proof = Some(json!({"path":"/health"}));
        assert!(!w.can_pause_verified(&req));
        req["window"]["action"] = json!("continue");
        let mut verdict = json!({"pause":{"boundary":"verified_operation"}});
        with_test_witness(vec![(&origin, "/health", 200)], || {
            w.confirm_pause(&db, &req, &mut verdict, &mut |_| Ok(()))
        })?;
        assert_eq!(verdict["pause"]["unchanged_deadline"], expires);
        req["window"]["expires_at"] = json!("2000-01-01T00:00:00Z");
        assert!(!w.can_pause_verified(&req));
        Ok(())
    }

    #[test]
    fn final_http_status_can_override_earlier_witness() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let origin = format!("https://am-{}.example.invalid", "a".repeat(20));
        let id = crate::new_id();
        db.execute_batch("CREATE TABLE test_windows(id TEXT,latest TEXT,proof TEXT)")?;
        db.execute("INSERT INTO test_windows(id,latest) VALUES(?1,?1)", [&id])?;
        let req = json!({"id":id,"config":{"staging":true,"preview_domain":"example.invalid"},
            "window":{"id":id,"action":"open","origin":origin,"minutes":60}});
        let mut w = Witness::new(dir.path(), &req, &mut json!({}))?;
        write_json(&dir.path().join("ready.json"), &json!({"path":"/health"}))?;
        let mut notify = |_: &str| Ok(());
        with_test_witness(
            vec![(&origin, "/health", 200), (&origin, "/health", 503)],
            || -> Result<()> {
                w.poll(&db, &req, &mut notify)?;
                let mut answer = json!({"outcome":"done"});
                let error = w.finish(&db, &req, &mut answer, &mut notify).unwrap_err();
                assert_eq!(error.to_string(), "WINDOW_NO_LONGER_LIVE");
                assert!(answer["deployment"].is_null());
                Ok(())
            },
        )?;
        let events = crate::db::rows(
            &db,
            "SELECT phase,status FROM runtime_witness ORDER BY seq",
            [],
        )?;
        assert_eq!(events[0], json!({"phase":"readiness","status":200}));
        assert_eq!(events[1], json!({"phase":"handoff","status":503}));
        Ok(())
    }

    #[test]
    fn first_failed_credential_check_returns_only_preflighted_unchanged_files() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let out = dir.path().join("output");
        crate::mkdir(&out)?;
        let req =
            json!({"id":crate::new_id(),"config":{"staging":false},"data":{"intent":"deliver"}});
        let mut w = Witness::new(dir.path(), &req, &mut json!({}))?;
        let path = out.join("result.json");
        write_json(&path, &json!({"status":401}))?;
        write_json(&dir.path().join("check-output.json"), &json!(1))?;
        let mut notify = |_: &str| Ok(());
        w.poll(&db, &req, &mut notify)?;
        let checked = crate::read_json(&dir.path().join("checked-output.json"), 512)?;
        assert_eq!(checked["accepted"], true);
        let mut before = json!({"outcome":"blocked"});
        w.finish(&db, &req, &mut before, &mut notify)?;
        assert_eq!(before["checked_output"], output_digest(&out)?);
        write_json(&path, &json!({"status":200}))?;
        let mut changed = json!({"outcome":"blocked"});
        w.finish(&db, &req, &mut changed, &mut notify)?;
        assert!(changed["checked_output"].is_null());
        Ok(())
    }

    #[test]
    fn production_grant_authorizes_deployment_except_in_inspection_only_mode() -> Result<()> {
        let dir = profile::temp()?;
        let prod_req = json!({"id":crate::new_id(),"config":{"production":true,"staging":false},"data":{"intent":"deliver"}});
        let mut prod_host = json!({});
        let _ = Witness::new(dir.path(), &prod_req, &mut prod_host)?;
        let prod_text = prod_host["deployment"].as_str().unwrap_or("");
        assert!(!prod_text.contains("No deployment"));
        assert!(prod_text.contains("Controlled production deployment authorized"));

        let inspect_req = json!({"id":crate::new_id(),"inspection_only":true,"config":{"production":true,"staging":false},"data":{"intent":"inspect"}});
        let mut inspect_host = json!({});
        let _ = Witness::new(dir.path(), &inspect_req, &mut inspect_host)?;
        assert!(inspect_host["deployment"]
            .as_str()
            .unwrap_or("")
            .contains("No deployment"));

        let ordinary_req = json!({"id":crate::new_id(),"config":{"staging":false},"data":{"intent":"deliver"}});
        let mut ordinary_host = json!({});
        let _ = Witness::new(dir.path(), &ordinary_req, &mut ordinary_host)?;
        assert!(ordinary_host["deployment"]
            .as_str()
            .unwrap_or("")
            .contains("No deployment"));
        Ok(())
    }

    #[test]
    #[ignore = "Uses disposable 127.0.0.1 HTTPS, system curl and temporary self-signed test certificates."]
    fn loopback_tls() -> Result<()> {
        use super::super::process::{ReadEvent, Transport};
        use std::process::Stdio;
        let db = Connection::open_in_memory()?;
        let work = profile::temp()?;
        let folder = work.path();
        let id = crate::new_id();
        let req = json!({"id":id,"config":{"staging":true}});
        let mut host = json!({});
        let mut w = Witness::new(folder, &req, &mut host)?;
        let mut notify = |_: &str| Ok(());
        let config="[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=localhost\n[v3]\nsubjectAltName=IP:127.0.0.1,DNS:localhost\nbasicConstraints=critical,CA:TRUE\n";
        crate::put(&folder.join("fixture.conf"), config.as_bytes())?;
        let status = Command::new("/usr/bin/openssl")
            .env_clear()
            .env("HOME", folder)
            .current_dir(folder)
            .args([
                "req",
                "-config",
                "fixture.conf",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-keyout",
                "test.key",
                "-out",
                "ca.pem",
            ])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        ensure!(status.success(), "TLS fixture generation");
        let node = std::env::var("AGENT_MAIL_TEST_NODE")?;
        let script = r#"const fs=require('node:fs'),https=require('node:https');
const server=https.createServer({key:fs.readFileSync('test.key'),cert:fs.readFileSync('ca.pem')},(req,res)=>{
res.statusCode=req.url==='/ready'?200:404;res.end('fixture')});
server.listen(Number(process.argv[1]),'127.0.0.1',()=>console.log('bound'));
process.stdin.resume();process.stdin.on('end',()=>server.close());"#;
        let mut cmd = Command::new(node);
        cmd.env_clear()
            .env("HOME", folder)
            .current_dir(folder)
            .args(["-e", script, &host["port"].to_string()]);
        let mut child = Transport::spawn(&mut cmd, 2048)?;
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            ensure!(Instant::now() < deadline, "TLS fixture startup");
            match child.recv()? {
                ReadEvent::Wait => continue,
                ReadEvent::Eof => bail!("TLS fixture ended"),
                ReadEvent::Line(data) => {
                    ensure!(data == b"bound\n");
                    break;
                }
            }
        }
        let origin = w.origin.as_deref().unwrap();
        let cert = read_file(&folder.join("ca.pem"), 32768)?;
        crate::put(
            &folder.join("ca.pem"),
            b"-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n",
        )?;
        let observed = get(folder, origin, "/ready", true, &mut notify).unwrap_err();
        ensure!(
            matches!(witness_fault(&observed), "HTTPS_TLS" | "HTTPS_TRANSPORT"),
            "unexpected TLS classification {observed}"
        );
        crate::put(&folder.join("ca.pem"), &cert)?;
        let gone = get(folder, origin, "/absent", true, &mut notify)?;
        assert_eq!(gone["status"], 404);
        write_json(&folder.join("ready.json"), &json!({"path":"/ready"}))?;
        w.poll(&db, &req, &mut notify)?;
        let facts = crate::read_json(&folder.join("witness.json"), 512)?;
        assert_eq!(
            facts,
            json!({"status":200,"path":"/ready","bytes":7,"response_sha256":sha("fixture")})
        );
        let mut verdict = json!({"outcome":"done"});
        assert_eq!(
            w.finish(&db, &req, &mut verdict, &mut notify)
                .unwrap_err()
                .to_string(),
            "LOCAL_SERVICE_UNCONFIRMED"
        );
        child.close_input();
        ensure!(child.wait(deadline), "TLS fixture shutdown");
        w.finish(&db, &req, &mut verdict, &mut notify)?;
        assert_eq!(verdict["deployment"]["removed"], true);
        assert_eq!(verdict["deployment"]["ports_closed"], true);
        assert_eq!(verdict["deployment"]["tls_verified"], true);
        Ok(())
    }

    #[test]
    fn blocked_close_still_records_independent_https_withdrawal_observation() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let dir = profile::temp()?;
        let id = crate::new_id();
        let origin = "https://am-0123456789abcdef0123.example.invalid".to_owned();
        let req = json!({
            "id": id,
            "config": {"staging": true, "preview_domain": "example.invalid"},
            "window": {
                "id": crate::new_id(),
                "action": "close",
                "origin": origin,
                "parent": crate::new_id(),
                "proof": {"path": "/health", "status": 200, "bytes": 2, "response_sha256": sha("ok")}
            }
        });
        let w = Witness::new(dir.path(), &req, &mut json!({}))?;
        let mut notify = |_: &str| Ok(());
        with_test_witness(vec![(&origin, "/health", 404)], || -> Result<()> {
            let mut verdict = json!({"outcome": "blocked", "summary": "Sub-resource unqueried."});
            w.finish(&db, &req, &mut verdict, &mut notify)?;
            assert_eq!(verdict["outcome"], "blocked");
            assert!(verdict["deployment"].is_null());
            Ok(())
        })?;
        let history = report_history(&db, &id)?;
        assert_eq!(history.len(), 1);
        assert_eq!(history[0]["phase"], "withdrawal");
        assert_eq!(history[0]["status"], 404);
        assert_eq!(history[0]["reason"], "WITHDRAWN");
        assert_eq!(history[0]["path_sha256"], sha("/health"));
        Ok(())
    }
}
