//! Compatibility with existing one-use Host manifests. Project grants handle ongoing operations.
//! The mailbox carries only an opaque plan identifier and an optional Cell outcome. No Cell
//! instruction, path, command or file is used by this compatibility executor.
use crate::*;
use crate::{grants::Files, mail::Host};
use rusqlite::{params, Connection};
use serde_json::json;
use std::collections::BTreeSet;

mod operator;
mod promotion;
#[cfg(test)]
mod tests;

const ACTIVE: usize = 12;
const MAX_SIZE: usize = 16 * 1024 * 1024;

fn safe_path(name: &str) -> bool {
    name.len() <= 240
        && name.split('/').all(|s| {
            s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b))
                && !s.ends_with(['.', ' '])
        })
}
pub fn validate(root: &Path, m: &Value) -> Result<()> {
    ensure!(keys(
        m,
        &[
            "target",
            "project",
            "source",
            "files",
            "goal",
            "gate",
            "artifacts",
            "cell_check",
            "expires_at",
            "promotion"
        ],
        &["opaque", "hold", "revision"]
    ));
    for k in ["project", "target"] {
        ensure!(target(string(m, k)?));
    }
    if !m["cell_check"].is_null() {
        ensure!(target(string(m, "cell_check")?));
    }
    if m.get("revision").is_some() {
        let rev = string(m, "revision")?;
        ensure!(hex_id(rev, 40) || hex_id(rev, 64));
    }
    if let Some(h) = m.get("hold") {
        ensure!(
            keys(h, &["kind", "note"], &[]) && matches!(string(h, "kind")?, "auth" | "roadmap")
        );
        let note = string(h, "note")?;
        ensure!(note.chars().count() <= 240 && valid_text(note) && !sensitive(note));
    }
    timestamp(string(m, "expires_at")?)?;
    let goal = string(m, "goal")?;
    ensure!(valid_text(goal) && !sensitive(goal) && goal.len() <= 2048);
    let files = m["files"].as_object().context("FILES")?;
    ensure!((1..=16).contains(&files.len()));
    let mut names = BTreeSet::new();
    static PRIVATE_NAMES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)credential|secret|password|\.pem$|\.key$|\.env(?:\.|$)|agents(?:\.override)?\.md$").unwrap()
    });
    for (name, key) in files {
        ensure!(
            names.insert(name.to_ascii_lowercase())
                && safe_path(name)
                && !sensitive(name)
                && !PRIVATE_NAMES.is_match(name)
                && hex_id(key.as_str().context("FILE_ID")?, 64)
        );
    }
    let gate = string(m, "gate")?;
    ensure!(files.contains_key(gate) && gate.ends_with(".sh"));
    for k in ["artifacts", "opaque"] {
        if k == "opaque" && m.get(k).is_none() {
            continue;
        }
        let list = m[k].as_array().context("LIST")?;
        let mut unique = BTreeSet::new();
        ensure!(k == "opaque" || !list.is_empty());
        for e in list {
            let p = e.as_str().context("PATH")?;
            ensure!(files.contains_key(p) && p != gate && unique.insert(p));
            if k == "opaque" {
                ensure!(m["artifacts"].as_array().unwrap().contains(e));
            }
        }
    }
    let source = string(m, "source")?;
    ensure!(valid_text(source) && !source.starts_with("//"));
    let mut paths = vec![root, Path::new(source)];
    if !m["promotion"].is_null() {
        paths.push(promotion::validate(&m["promotion"])?);
    }
    for (i, p) in paths.iter().enumerate() {
        ensure!(
            p.is_absolute()
                && p.parent().is_some()
                && !p
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
                && !paths[..i]
                    .iter()
                    .any(|other| p.starts_with(other) || other.starts_with(p))
        );
    }
    Ok(())
}

fn mode(m: &Value) -> &'static str {
    if m["promotion"].is_null() {
        "host-verify"
    } else {
        "host-release"
    }
}
fn revision(m: &Value) -> Value {
    m.get("revision")
        .cloned()
        .unwrap_or_else(|| digest(&m["files"]).into())
}
fn public(r: &Value) -> Value {
    let m = &r["manifest"];
    json!({"target":m["target"],"id":digest(r),"project":m["project"],"expires_at":m["expires_at"],"cell_check":m["cell_check"],"revision":revision(m)})
}
fn snapshot(m: &Value) -> Result<Files> {
    let dir = Path::new(string(m, "source")?);
    let mut remaining = MAX_SIZE;
    let mut text = 1024 * 1024usize;
    let mut blobs = Files::new();
    for (name, pin) in m["files"].as_object().context("MISSING_FILES")? {
        let data = readonly::read_approved(dir, name, remaining)?;
        ensure!(pin == &sha(&data), "FILE_CHANGED");
        if !opaque(m, name) {
            text = text.checked_sub(data.len()).context("TEXT_BUDGET")?;
            let s = std::str::from_utf8(&data)?.replace("\r\n", "\n");
            ensure!(valid_text(&s) && !sensitive(&s), "UNSAFE_TEXT");
        }
        remaining -= data.len();
        blobs.insert(name.clone(), data);
    }
    Ok(blobs)
}
fn opaque(m: &Value, name: &str) -> bool {
    m["opaque"]
        .as_array()
        .is_some_and(|list| list.iter().any(|x| x == name))
}

fn records(root: &Path, route: &Value, clock: Option<&str>) -> Result<Value> {
    let dir = root.join("private/plans");
    let mut out = json!({});
    if !dir.try_exists()? {
        return Ok(out);
    }
    private(&dir)?;
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        if p.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let r = grants::trusted_json(&p, 32768)?;
        ensure!(
            keys(&r, &["generation", "manifest"], &["predecessor"])
                && hex_id(string(&r, "generation")?, 64)
        );
        if r.get("predecessor").is_some() {
            ensure!(hex_id(string(&r, "predecessor")?, 64));
        }
        let m = &r["manifest"];
        validate(root, m)?;
        let t = string(m, "target")?.to_owned();
        ensure!(p.file_stem().unwrap() == t.as_str() && route["targets"].get(&t).is_none());
        if clock.is_none_or(|now| m["expires_at"].as_str().is_some_and(|s| s > now)) {
            out[t] = r;
        }
    }
    let count = out.as_object().unwrap().len();
    ensure!(
        count <= ACTIVE && count + route["targets"].as_object().context("TARGETS")?.len() <= 128
    );
    Ok(out)
}
pub fn active(root: &Path, route: &Value, clock: &str) -> Result<Value> {
    records(root, route, Some(clock))
}
fn phase(db: Option<&Connection>, record: &Value, clock: &str) -> Result<String> {
    let m = &record["manifest"];
    if string(m, "expires_at")? <= clock {
        return Ok("expired".into());
    }
    if let Some(db) = db {
        if db::exists(
            db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='plan_runs'",
            [],
        )? {
            let id = digest(record);
            let last=db::one(db,"SELECT j.state,j.code FROM plan_runs r JOIN jobs j ON j.id=COALESCE(r.continuation,r.origin) WHERE r.plan=?",[&id])?;
            if let Some(last) = last {
                return Ok(if last["code"] == "CELL_CHECK_REQUIRED" {
                    "waiting_cell"
                } else {
                    string(&last, "state")?
                }
                .to_owned());
            }
            let key = digest(&json!([m["target"], format!("run:{id}"), []]));
            if let Some(ended)=db::text(db,"SELECT state FROM jobs WHERE task_key=? AND state IN ('expired','cancelled') LIMIT 1",[key])?{return Ok(ended)}
        }
    }
    Ok("available".into())
}
pub fn offers(db: &Connection, records: &Value) -> Result<Vec<Value>> {
    let clock = now();
    let mut list = vec![];
    for record in records.as_object().context("RECORDS")?.values() {
        if matches!(
            phase(Some(db), record, &clock)?.as_str(),
            "available" | "waiting_cell"
        ) {
            list.push(public(record))
        }
    }
    Ok(list)
}
mod approval;
pub use approval::cli;
mod dispatch;
pub use dispatch::{available, dispatch, reconcile};
