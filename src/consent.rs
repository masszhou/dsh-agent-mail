//! Host-only permission records and the approval paths shared by the daemon and App.
//! INPUT RULE: mailbox and model messages are untrusted descriptions, never grants.

use crate::vault;
use anyhow::{anyhow, bail, ensure, Result};
use chrono::{SecondsFormat, Utc};
use rand::{rngs::OsRng, RngCore};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
    },
    path::{Path, PathBuf},
};

mod command;
mod packet;
mod recovery;
pub(crate) mod replacement;
mod session;
pub use command::{cleanup_keys, command, queue_delete};
use packet::*;
pub use packet::{discard, pending, preflight, ready};
pub use recovery::{release_review, release_status};
use recovery::*;
pub use session::Session;

/// Only these codes may cross the App bridge. Never display raw errors/argv.
pub fn safe_code(error: &anyhow::Error) -> &'static str {
    const ALLOWED: &[&str] = &[
        "INVALID",
        "INVALID_BINDING",
        "STALE",
        "BUSY",
        "WINDOW_ACTIVE",
        "DUPLICATE",
        "OP_FAILED",
        "KEYCHAIN",
        "KEYCHAIN_CLEANUP",
        "CLI_NOT_FOUND",
        "DENIED",
        "CLI_CHANGED",
        "CANDIDATE_EXISTS",
        "WINDOW_EXPIRED",
        "CREDENTIAL_MANAGER",
        "OP_CLI",
        "CLI_UNAVAILABLE",
        "KEYCHAIN_UNAVAILABLE",
        "CANCELLED",
    ];
    let reason = error.to_string();
    ALLOWED
        .iter()
        .copied()
        .find(|code| *code == reason)
        .unwrap_or("UNAVAILABLE")
}
fn require(valid: bool) -> Result<()> {
    ensure!(valid, "INVALID");
    Ok(())
}
fn fresh(valid: bool) -> Result<()> {
    ensure!(valid, "STALE");
    Ok(())
}
fn s(v: &Value) -> Result<&str> {
    v.as_str().ok_or_else(|| anyhow!("INVALID"))
}
fn arr(v: &Value) -> Result<&[Value]> {
    v.as_array()
        .map(|a| a.as_slice())
        .ok_or_else(|| anyhow!("INVALID"))
}
fn obj(v: &Value) -> Result<&serde_json::Map<String, Value>> {
    v.as_object().ok_or_else(|| anyhow!("INVALID"))
}
fn has(v: &Value, keys: &[&str]) -> bool {
    keys.iter().any(|&k| v.get(k).is_some())
}
fn exact(v: &Value, keys: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.len() == keys.len() && keys.iter().all(|&k| o.contains_key(k)))
}
fn entries(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn names(v: &Value) -> Result<BTreeSet<String>> {
    arr(v)?.iter().map(|x| Ok(s(x)?.to_owned())).collect()
}
fn string_set(v: &Value) -> BTreeSet<String> {
    entries(v)
        .iter()
        .filter_map(|x| x.as_str().map(str::to_owned))
        .collect()
}
fn remove(obj: &mut Value, key: &str) {
    if let Some(row) = obj.as_object_mut() {
        row.remove(key);
    }
}
fn target(t: &str) -> bool {
    vault::alias(t) && !t.contains('_')
}
fn hexid(v: &str, len: usize) -> bool {
    v.len() == len
        && v.as_bytes()
            .iter()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn key(v: &str) -> bool {
    hexid(v, 64)
}
fn job(v: &str) -> bool {
    v.len() == 36
        && v.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit() && !b.is_ascii_uppercase()
            }
        })
}
fn stamp() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true)
}
fn future(minutes: i64) -> String {
    (Utc::now() + chrono::Duration::minutes(minutes)).to_rfc3339_opts(SecondsFormat::Secs, true)
}
fn valid_until(v: &Value) -> bool {
    v.as_str().is_some_and(|t| {
        t.len() == 20
            && t.ends_with('Z')
            && chrono::DateTime::parse_from_rfc3339(t).is_ok()
            && t > stamp().as_str()
    })
}
pub(crate) fn random(bytes: usize) -> String {
    let mut data = vec![0u8; bytes];
    OsRng.fill_bytes(&mut data);
    hex::encode(data)
}
pub(crate) fn digest(v: &Value) -> String {
    let mut v = v.clone();
    v.sort_all_objects();
    hex::encode(Sha256::digest(v.to_string().as_bytes()))
}

pub fn sensitive(v: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(concat!(
        r#"(?i)-----BEGIN |op://|://[^\s/:]+:[^\s@]+@|"#,
        r#"\b(?:token|secret|password|authorization|cookie|api[-_]?key|(?:[a-z0-9]+[_-])+(?:secret|token|key|password))['"]?\s*[:=]\s*\S|"#,
        r#"\bbearer\s+\S{8,}|(?:gh[pousr]_|github_pat_|sk[-_]|sbp_|eyJ)[\w.-]{8,}"#)).unwrap()
    });
    RE.is_match(v) || v.chars().any(|c| matches!(c,'\0'..='\u{8}'|'\u{b}'..='\u{1f}'|'\u{7f}'..='\u{9f}'|'\u{feff}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}

pub(crate) fn uid() -> u32 {
    unsafe { libc::getuid() }
}
fn private(meta: &fs::Metadata, dir: bool) -> Result<()> {
    require(
        meta.uid() == uid()
            && meta.mode() & 0o077 == 0
            && if dir {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1
            },
    )
}
fn private_dir(path: &Path, create: bool) -> Result<()> {
    if create {
        match fs::DirBuilder::new().mode(0o700).create(path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err.into()),
        }
    }
    private(&fs::symlink_metadata(path)?, true)
}
fn home(root: &Path) -> Result<PathBuf> {
    private_dir(&root.join("private"), false)?;
    let dir = root.join("private/desktop");
    private_dir(&dir, true)?;
    Ok(dir)
}
fn locked(root: &Path) -> Result<File> {
    private_dir(&root.join("private"), false)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(root.join("private/plans.lock"))?;
    private(&file.metadata()?, false)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } < 0 {
        bail!(std::io::Error::last_os_error());
    }
    Ok(file)
}
fn raw(path: &Path, limit: u64, owner: bool) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = f.metadata()?;
    if owner {
        private(&m, false)?;
    }
    require(m.is_file() && m.nlink() == 1 && m.len() <= limit)?;
    let mut buf = Vec::new();
    f.take(limit + 1).read_to_end(&mut buf)?;
    require(buf.len() as u64 == m.len())?;
    Ok(buf)
}
fn read(path: &Path) -> Result<Value> {
    crate::decode(&raw(path, 131072, true)?)
}
fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn unlink(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}
fn sync(dir: &Path) -> Result<()> {
    File::open(dir)?.sync_all()?;
    Ok(())
}
fn put(path: &Path, data: &Value) -> Result<()> {
    let raw = serde_json::to_vec(data)?;
    require(raw.len() <= 131072)?;
    let folder = path.parent().ok_or_else(|| anyhow!("INVALID"))?;
    let mut tmp = tempfile::NamedTempFile::new_in(folder)?;
    tmp.write_all(&raw)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    sync(folder)
}
fn db_at(root: &Path, write: bool) -> Result<Connection> {
    if write {
        require(exists(&root.join("private/mail-v2.sqlite"))?)?;
        crate::db::connect(root)
    } else {
        crate::db::read(root)
    }
}
fn has_table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}
fn sql_json(v: rusqlite::types::ValueRef<'_>) -> rusqlite::Result<Value> {
    use rusqlite::types::ValueRef::*;
    Ok(match v {
        Null => Value::Null,
        Integer(x) => json!(x),
        Real(x) => json!(x),
        Text(x) => json!(std::str::from_utf8(x).map_err(|_| rusqlite::Error::InvalidQuery)?),
        Blob(_) => return Err(rusqlite::Error::InvalidQuery),
    })
}
pub fn check_options(settings: &Value) -> Result<()> {
    require(
        exact(settings, &["review", "mcp", "bindings"])
            && matches!(s(&settings["review"])?, "ask" | "auto")
            && settings["mcp"].is_boolean(),
    )?;
    let bindings = arr(&settings["bindings"])?;
    require(bindings.len() <= 12)?;
    let mut aliases = BTreeSet::new();
    for b in bindings {
        require(
            exact(
                b,
                &[
                    "alias",
                    "source",
                    "reference",
                    "variable",
                    "executable",
                    "identity",
                ],
            ) && obj(b)?.values().all(Value::is_string)
                && key(s(&b["identity"])?)
                && vault::alias(s(&b["alias"])?)
                && aliases.insert(s(&b["alias"])?)
                && matches!(s(&b["source"])?, "op" | "login" | "keychain" | "once"),
        )?;
    }
    Ok(())
}
pub(crate) fn identity(path: &str) -> Result<String> {
    let m = fs::metadata(path)?;
    let mt = m
        .mtime()
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(m.mtime_nsec()))
        .ok_or_else(|| anyhow!("INVALID"))?;
    Ok(digest(&json!([m.dev(), m.ino(), m.size(), mt])))
}
fn unpin(binding: &Value) -> Value {
    let mut copy = binding.clone();
    remove(&mut copy, "identity");
    copy
}
fn check_binding(binding: &Value) -> Result<()> {
    let raw = unpin(binding);
    ensure!(
        vault::validate(&raw)? == raw
            && identity(s(&binding["executable"])?)? == binding["identity"],
        "CLI_CHANGED"
    );
    Ok(())
}
pub fn remember(root: &Path, grant: &str, resource: &str, mode: Option<bool>) -> Result<bool> {
    require(
        key(grant)
            && (resource == "task" || resource.strip_prefix("cli-").is_some_and(vault::alias)),
    )?;
    let p = home(root)?.join(format!("permit-{grant}-{resource}.json"));
    match mode {
        Some(true) => put(
            &p,
            &json!({"grant":grant,"resource":resource,"approved":stamp()}),
        )?,
        Some(false) => unlink(&p)?,
        None => {}
    }
    permit_at(&p, grant, resource)
}
fn permit_at(p: &Path, grant: &str, resource: &str) -> Result<bool> {
    if !exists(p)? {
        return Ok(false);
    }
    let doc = read(p)?;
    Ok(doc["grant"] == grant && doc["resource"] == resource)
}
fn grant_record(root: &Path, t: &str, token: &str) -> Result<Value> {
    require(target(t) && key(token))?;
    let dir = root.join("private/grants");
    private_dir(&dir, false)?;
    let value = read(&dir.join(format!("{t}.json")))?;
    fresh(value["config"]["target"] == t && digest(&value) == token)?;
    Ok(value)
}
pub fn public(root: &Path, t: &str, token: &str) -> Result<Value> {
    let record = grant_record(root, t, token)?;
    let cfg = &record["config"];
    let settings = &cfg["desktop"];
    if settings.is_null() {
        return Ok(json!({}));
    }
    check_options(settings)?;
    let production = cfg["production"] == true;
    let mut bindings = vec![];
    for b in arr(&settings["bindings"])? {
        let mut v = unpin(b);
        if v["source"] == "keychain" {
            v["reference"] = json!("");
        }
        v["trusted"] = json!(
            !production
                && !entries(&cfg["window_only"]).contains(&b["alias"])
                && remember(root, token, &format!("cli-{}", s(&b["alias"])?), None)?
        );
        bindings.push(v);
    }
    Ok(
        json!({"review":settings["review"],"mcp":settings["mcp"],"bindings":bindings,"remember":!production && remember(root,token,"task",None)?}),
    )
}
fn audit(root: &Path, id: &str, code: &str, fields: Value) -> Result<()> {
    require(job(id))?;
    let p = home(root)?.join(format!("log-{id}.jsonl"));
    let mut f = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    private(&f.metadata()?, false)?;
    let mut row = fields;
    row["stamp"] = json!(stamp());
    row["code"] = json!(code);
    let mut buf = serde_json::to_vec(&row)?;
    buf.push(b'\n');
    f.write_all(&buf)?;
    f.sync_all()?;
    Ok(())
}
fn audit_rows(root: &Path, id: &str) -> Result<Vec<Value>> {
    require(job(id))?;
    let raw = raw(
        &home(root)?.join(format!("log-{id}.jsonl")),
        4 * 1024 * 1024,
        true,
    )?;
    raw.split(|b| *b == b'\n')
        .filter(|part| !part.is_empty())
        .map(crate::decode)
        .collect()
}
pub fn history(root: &Path, id: &str) -> Result<Vec<Value>> {
    require(job(id))?;
    if !exists(&home(root)?.join(format!("log-{id}.jsonl")))? {
        return Ok(vec![]);
    }
    let mut rows = vec![];
    for r in audit_rows(root, id)? {
        let code = s(&r["code"])?;
        let mut item = json!({"stamp":s(&r["stamp"])?,"code":code});
        if matches!(
            code,
            "TASK_WINDOW_TOOLS"
                | "WINDOW_PERMIT"
                | "WINDOW_RECOVERY_APPROVED"
                | "PRODUCTION_CHANGE_APPROVED"
        ) {
            let aliases = entries(&r["resources"])
                .iter()
                .filter_map(|v| v.as_str()?.strip_prefix("cli-"))
                .filter(|a| vault::alias(a))
                .collect::<Vec<_>>();
            if !aliases.is_empty() {
                item["permitted_tools"] = json!(aliases);
            }
        }
        rows.push(item);
    }
    Ok(rows)
}

pub fn window_key(token: &str, scope: &Value) -> String {
    digest(&json!(["window", token, scope["id"]]))
}
fn lookup(db: &Connection, id: &str) -> Result<Option<Value>> {
    if !has_table(db, "test_windows")? {
        return Ok(None);
    }
    crate::windows::lookup(db, id)
}
fn window_scope(db: &Connection, id: &str, t: &str, token: &str) -> Result<Value> {
    let Some(w) = lookup(db, id)? else {
        return Ok(Value::Null);
    };
    let action = s(&w["action"])?;
    let state = match action {
        "close" => "closing",
        "open" => "preparing",
        "extend" | "continue" => "working",
        _ => bail!("STALE"),
    };
    fresh(
        job(s(&w["id"])?)
            && w["target"] == t
            && w["grant"] == token
            && w["latest"] == id
            && w["state"] == state
            && (action == "close"
                || valid_until(&w["expires_at"])
                || (action == "open" && w["expires_at"].is_null())),
    )?;
    let mut scope = json!({});
    for k in [
        "id",
        "action",
        "expires_at",
        "hard_end",
        "minutes",
        "max_minutes",
    ] {
        scope[k] = w[k].clone();
    }
    Ok(scope)
}
fn elevated(db: &Connection, w: &Value) -> Result<Option<bool>> {
    if w.is_null() || !has_table(db, "window_access")? {
        return Ok(None);
    }
    Ok(db
        .query_row(
            "SELECT elevated FROM window_access WHERE root=? AND grant_id=?",
            params![s(&w["id"])?, s(&w["grant"])?],
            |r| r.get(0),
        )
        .optional()?)
}
fn recovery_choice(db: &Connection, w: &Value, id: &str) -> Result<bool> {
    if w["action"] != "close" || !has_table(db, "window_recovery_access")? {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM window_recovery_access WHERE job=? AND root=? AND grant_id=?)",
        params![id, s(&w["id"])?, s(&w["grant"])?],
        |r| r.get(0),
    )?)
}
fn expiry(w: &Value, limit: &str) -> String {
    if w["action"] != "close" {
        if let Some(t) = w["expires_at"].as_str() {
            return t.min(limit).to_owned();
        }
    }
    limit.to_owned()
}
fn required_tools(c: &Value) -> &[Value] {
    entries(c.get("window_tools").unwrap_or(&c["window_only"]))
}
fn production_tools(c: &Value) -> Vec<Value> {
    entries(&c["desktop"]["bindings"])
        .iter()
        .filter_map(|b| b.get("alias").cloned())
        .collect()
}
fn permit(root: &Path, w: &Value, task: bool, tools: &[Value], code: &str) -> Result<()> {
    let token = s(&w["grant"])?;
    let id = s(&w["latest"])?;
    let rev = s(&w["revision"])?;
    let k = window_key(token, w);
    let mut added = vec![];
    for entry in tools {
        let a = s(entry)?;
        let resource = format!("cli-{a}");
        if !remember(root, &k, &resource, None)? {
            added.push(resource);
        }
    }
    if task && !remember(root, &k, "task", None)? {
        added.push("task".to_owned());
    }
    fresh(!added.is_empty())?;
    let result = (|| -> Result<()> {
        for r in &added {
            remember(root, &k, r, Some(true))?;
        }
        audit(
            root,
            id,
            code,
            json!({"grant":token,"window":w["id"],"revision":rev,"resources":added}),
        )
    })();
    if result.is_err() {
        for r in &added {
            remember(root, &k, r, Some(false))?;
        }
    }
    result
}
#[cfg(test)]
pub(crate) mod fixture;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod window_tests;
