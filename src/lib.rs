//! Host-owned state. A letter can request work, never grant access.
use anyhow::{bail, ensure, Context, Result};
use regex::Regex;
use serde::de::{Error as _, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::sync::LazyLock;
pub mod db;
pub mod workflow;

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}
pub fn timestamp(s: &str) -> Result<i64> {
    ensure!(
        s.len() == 20 && s.ends_with('Z') && s.as_bytes()[10] == b'T',
        "BAD_TIMESTAMP"
    );
    let parsed = chrono::DateTime::parse_from_rfc3339(s)?;
    ensure!(
        parsed.format("%Y-%m-%dT%H:%M:%SZ").to_string() == s
            && parsed.timestamp_subsec_nanos() == 0,
        "BAD_TIMESTAMP"
    );
    Ok(parsed.timestamp())
}
pub fn after(s: &str, secs: i64) -> Result<String> {
    Ok(
        chrono::DateTime::from_timestamp(timestamp(s)?.checked_add(secs).context("BAD_TIME")?, 0)
            .context("BAD_TIME")?
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    )
}
pub fn uid(id: &str) -> bool {
    uuid::Uuid::try_parse(id).is_ok_and(|u| {
        u.get_version_num() == 4 && u.get_variant() == uuid::Variant::RFC4122 && u.to_string() == id
    })
}
pub fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}
pub fn hex_id(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}
pub fn target(s: &str) -> bool {
    (1..=48).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
pub fn sha(bytes: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(bytes.as_ref()))
}
pub fn digest(value: &Value) -> String {
    sha(value.to_string())
}
pub fn string<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v.get(k).and_then(Value::as_str).context("MISSING_FIELD")
}
pub fn keys(v: &Value, required: &[&str], optional: &[&str]) -> bool {
    v.as_object().is_some_and(|o| {
        required.iter().all(|k| o.contains_key(*k))
            && o.keys()
                .all(|k| required.contains(&k.as_str()) || optional.contains(&k.as_str()))
    })
}
pub fn valid_text(s: &str) -> bool {
    !s.trim().is_empty() && !s.chars().any(|c|matches!(c,'\0'..='\u{8}'|'\u{b}'..='\u{1f}'|'\u{7f}'..='\u{9f}'|'\u{feff}'|'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
}
pub fn sensitive(s: &str) -> bool {
    static PAT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)-----BEGIN [^\n]*PRIVATE KEY|\b(?:sk-|gh[pousr]_|github_pat_)[a-z0-9_-]{12,}|\b(?:password|api[_-]?key|(?:access|refresh)[_-]?token|client[_-]?secret|authorization)["']?\s*[:=]\s*\S+|\bbearer\s+\S{8,}|://[^/\s]+:[^/\s]+@|/(?:Users|home|private|Volumes|var/folders|tmp)/|\b[a-z0-9][a-z0-9-]{0,62}\.local(?:[/\s:?#"']|$)"#).unwrap()
    });
    PAT.is_match(s)
}
// Reject repeated keys even at nested levels. The same bytes must mean the same thing on both sides.
struct Unique(Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Json;
        impl<'de> Visitor<'de> for Json {
            type Value = Unique;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("JSON")
            }
            fn visit_i64<E>(self, x: i64) -> Result<Unique, E> {
                Ok(Unique(x.into()))
            }
            fn visit_u64<E>(self, x: u64) -> Result<Unique, E> {
                Ok(Unique(x.into()))
            }
            fn visit_f64<E: serde::de::Error>(self, x: f64) -> Result<Unique, E> {
                Ok(Unique(
                    serde_json::Number::from_f64(x)
                        .ok_or_else(|| E::custom("INVALID_NUMBER"))?
                        .into(),
                ))
            }
            fn visit_unit<E>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }
            fn visit_bool<E>(self, x: bool) -> Result<Unique, E> {
                Ok(Unique(x.into()))
            }
            fn visit_str<E>(self, x: &str) -> Result<Unique, E> {
                Ok(Unique(x.into()))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut list = vec![];
                while let Some(Unique(v)) = a.next_element()? {
                    list.push(v)
                }
                Ok(Unique(list.into()))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Unique, A::Error> {
                let mut map = Map::new();
                while let Some((k, Unique(v))) = a.next_entry::<String, Unique>()? {
                    if map.insert(k, v).is_some() {
                        return Err(A::Error::custom("DUPLICATE_KEY"));
                    }
                }
                Ok(Unique(map.into()))
            }
        }
        d.deserialize_any(Json)
    }
}
pub fn decode(raw: &[u8]) -> Result<Value> {
    Ok(serde_json::from_slice::<Unique>(raw)?.0)
}
pub fn private(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir)?;
    ensure!(
        m.is_dir() && m.uid() == unsafe { libc::getuid() } && m.mode() & 0o077 == 0,
        "PRIVATE_DIRECTORY_REQUIRED"
    );
    Ok(())
}
pub fn mkdir(dir: &Path) -> Result<()> {
    if !dir.try_exists()? {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    private(dir)
}
pub fn init(root: &Path) -> Result<()> {
    mkdir(root)?;
    for d in ["private", "in", "out", "evidence"] {
        mkdir(&root.join(d))?;
    }
    Ok(())
}
pub fn read_file(p: &Path, max: usize) -> Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.len() <= max as u64,
        "BAD_FILE"
    );
    let mut bytes = Vec::new();
    f.take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == m.len() as usize, "CHANGED_FILE");
    Ok(bytes)
}
pub fn read_json(p: &Path, max: usize) -> Result<Value> {
    decode(&read_file(p, max)?)
}
pub fn put(p: &Path, raw: &[u8]) -> Result<()> {
    let parent = p.parent().context("missing parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.write_all(raw)?;
    tmp.as_file().sync_all()?;
    tmp.persist(p)?;
    File::open(parent)?.sync_all()?;
    Ok(())
}
pub fn write_json(p: &Path, obj: &Value) -> Result<()> {
    let raw = serde_json::to_vec(obj)?;
    if !read_file(p, raw.len()).is_ok_and(|b| b == raw) {
        put(p, &raw)?
    }
    Ok(())
}
pub fn lock_file(p: &Path, wait: bool) -> Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    ensure!(
        f.metadata()?.is_file() && f.metadata()?.nlink() == 1,
        "INVALID_LOCK"
    );
    let op = if wait {
        libc::LOCK_EX
    } else {
        libc::LOCK_EX | libc::LOCK_NB
    };
    ensure!(
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), op) } == 0,
        "ALREADY_RUNNING"
    );
    Ok(f)
}
pub fn route(root: &Path) -> Result<Value> {
    let r = read_json(&root.join("route.json"), 65536)?;
    ensure!(
        keys(&r, &["binary", "targets", "hourly_limit"], &[])
            && Path::new(string(&r, "binary")?).is_absolute()
            && r["hourly_limit"]
                .as_i64()
                .is_some_and(|n| (1..=120).contains(&n)),
        "INVALID_ROUTE"
    );
    let targets = r["targets"].as_object().context("INVALID_ROUTE")?;
    ensure!(targets.len() <= 128);
    let excluded = Regex::new(r"(?i)credential|secret|password|\.pem$|\.key$|\.env(?:\.|$)")?;
    let repository = Regex::new(r"^[a-zA-Z0-9_-]+/[a-zA-Z0-9._-]+$")?;
    for (name, c) in targets {
        ensure!(target(name));
        match string(c, "handler")? {
            "text-only" => ensure!(keys(c, &["handler"], &[])),
            "files-read" | "isolated-check" => {
                let check = c["handler"] == "isolated-check";
                ensure!(keys(
                    c,
                    &["handler", "directory", "files"],
                    if check { &["check"] } else { &[] }
                ));
                let dir = string(c, "directory")?;
                ensure!(
                    dir.starts_with('/')
                        && dir != "/"
                        && !dir[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
                        && !dir.chars().any(char::is_control)
                );
                let files = c["files"].as_array().context("files")?;
                ensure!((1..=16).contains(&files.len()) && (!check || c["check"].is_object()));
                if check {
                    readonly::validate_check(&c["check"])?;
                }
                let mut names = std::collections::BTreeSet::new();
                for v in files {
                    let n = v.as_str().context("path")?;
                    ensure!(names.insert(n.to_ascii_lowercase()));
                    ensure!(
                        n.len() <= 240
                            && !excluded.is_match(n)
                            && !sensitive(n)
                            && n.split('/').all(|p| p
                                .as_bytes()
                                .first()
                                .is_some_and(u8::is_ascii_alphanumeric)
                                && p.bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_. -".contains(&b)))
                    );
                }
            }
            // Kept only for compatible migration of a historical read-only profile.
            "forum-review" => ensure!(
                keys(c, &["handler", "repo", "decision"], &[])
                    && c["decision"].is_boolean()
                    && repository.is_match(string(c, "repo")?)
            ),
            _ => bail!("INVALID_ROUTE"),
        }
    }
    Ok(r)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ambiguous_payloads() {
        assert!(decode(br#"{"a":[{"x":0,"\u0078":1}]}"#).is_err());
        assert!(decode(br#"{}{}"#).is_err());
        assert!(timestamp("2020-02-31T12:10:59Z").is_err());
        assert!(!valid_text("\u{202e}ok"));
        assert!(sensitive("Authorization: [sample]"));
        assert!(!sensitive("Review the project"));
        assert_eq!(
            decode("{\"名\":1,\"a\":true}".as_bytes())
                .unwrap()
                .to_string(),
            "{\"a\":true,\"名\":1}"
        );
    }
    #[test]
    fn reject_linked_mail() {
        let tmp = tempfile::tempdir().unwrap();
        let f = tmp.path().join("m");
        put(&f, b"{}").unwrap();
        let l = tmp.path().join("link");
        std::os::unix::fs::symlink(&f, &l).unwrap();
        assert!(read_file(&l, 100).is_err());
        fs::hard_link(&f, tmp.path().join("h")).unwrap();
        assert!(read_file(&f, 100).is_err());
    }
}
pub fn scratch() -> Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt;
    Ok(tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)?)
}
pub mod child;
pub mod grants;
pub mod source;
pub mod windows;

pub mod consent;
pub mod discovery;
pub mod mail;
pub mod plans;
pub mod vault;

pub mod runtime;

pub mod compat;
pub mod delegation;
pub mod desktop;
pub mod incident;
pub mod readonly;
pub mod recovery;
pub mod scheduler;
