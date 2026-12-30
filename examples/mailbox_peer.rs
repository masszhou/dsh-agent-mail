//! Independent v2 POSIX sender. No Host code, access to credentials, or database.
//! cargo run --locked --example mailbox_peer -- /run/agent-mail probe
//! printf '%s' '{"target":"sample","task":"Echo"}' | ./mailbox_peer /run/agent-mail submit
//! ./mailbox_peer /run/agent-mail status UUID
use anyhow::{anyhow, bail, ensure, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::de::{Error as _, MapAccess, Visitor};
use serde::Deserializer;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use uuid::Uuid;

const MODES: [&str; 4] = ["text-only", "files-read", "evidence-only", "isolated-check"];
fn id(value: &str) -> bool {
    Uuid::try_parse(value).is_ok_and(|v| {
        v.get_version_num() == 4
            && v.get_variant() == uuid::Variant::RFC4122
            && v.to_string() == value
    })
}
fn target(value: &str) -> bool {
    (1..=48).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn wire(value: &Value) -> Result<String> {
    let s = value
        .as_str()
        .context("INVALID_HANDOFF")?
        .replace("\r\n", "\n");
    ensure!(!s.trim().is_empty() && s.chars().count()<=2048 && !s.chars().any(|c|matches!(c as u32,0..=8|11..=31|127..=159|0xfeff|0x202a..=0x202e|0x2066..=0x2069)),"INVALID_HANDOFF");
    Ok(s)
}
fn stamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Secs, true)
}
fn parse_time(value: &Value) -> Result<DateTime<Utc>> {
    let s = value.as_str().context("INVALID_HANDOFF")?;
    let time = s.parse::<DateTime<Utc>>()?;
    ensure!(stamp(time) == s, "INVALID_HANDOFF");
    Ok(time)
}
fn encode(data: &Value, uid: &str, now: DateTime<Utc>) -> Result<Vec<u8>> {
    ensure!(
        id(uid)
            && data["target"].as_str().is_some_and(target)
            && data.as_object().is_some_and(|o| o
                .keys()
                .all(|k| matches!(k.as_str(), "target" | "task" | "context" | "previous"))),
        "INVALID_HANDOFF"
    );
    let mut context = vec![];
    if let Some(fields) = data.get("context") {
        let fields = fields.as_array().context("INVALID_HANDOFF")?;
        ensure!(fields.len() <= 8, "INVALID_HANDOFF");
        for text in fields {
            context.push(wire(text)?);
        }
    }
    let mut row = json!({"v":2,"id":uid,"target":data["target"],"task":wire(&data["task"])?,"context":context,
        "created_at":stamp(now),"expires_at":stamp(now+chrono::Duration::hours(1))});
    if let Some(previous) = data.get("previous") {
        ensure!(previous.as_str().is_some_and(id), "INVALID_HANDOFF");
        row["previous"] = previous.clone();
    }
    let raw = serde_json::to_vec(&row)?;
    ensure!(raw.len() <= 4096, "INVALID_HANDOFF");
    Ok(raw)
}

// The v2 sender reads a flat object and primitive arrays. Ignore any
// additional provider diagnostics, never return them to an agent as output.
fn object(raw: &[u8]) -> Result<Value> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("one JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
            let mut fields = Map::new();
            while let Some((key, value)) = a.next_entry::<String, Value>()? {
                if fields.insert(key, value).is_some() {
                    return Err(A::Error::custom("INVALID_HANDOFF"));
                }
            }
            Ok(Value::Object(fields))
        }
    }
    let mut d = serde_json::Deserializer::from_slice(raw);
    let v = d.deserialize_map(Unique)?;
    d.end()?;
    Ok(v)
}

fn read(path: &Path, limit: usize) -> Result<Option<Value>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let m = file.metadata()?;
    ensure!(
        m.is_file() && m.nlink() == 1 && m.len() <= limit as u64,
        "INVALID_HANDOFF"
    );
    let mut raw = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut raw)?;
    ensure!(raw.len() == m.len() as usize, "INVALID_HANDOFF");
    Ok(Some(object(&raw)?))
}

struct Mailbox {
    sender: PathBuf,
    receiver: PathBuf,
    #[cfg(test)]
    fixture: bool,
}
impl Mailbox {
    fn new(base: &Path) -> Self {
        Self {
            sender: base.join("out"),
            receiver: base.join("in"),
            #[cfg(test)]
            fixture: false,
        }
    }
    fn check(&self) -> Result<()> {
        let a = self.sender.symlink_metadata()?;
        let b = self.receiver.symlink_metadata()?;
        ensure!(
            a.is_dir() && b.is_dir() && (a.dev(), a.ino()) != (b.dev(), b.ino()),
            "INVALID_HANDOFF"
        );
        #[cfg(test)]
        if self.fixture {
            return Ok(());
        }
        let p = CString::new(self.receiver.as_os_str().as_encoded_bytes())?;
        // SAFETY: p is an owned, NUL-terminated POSIX path.
        ensure!(
            unsafe { libc::access(p.as_ptr(), libc::W_OK) } != 0,
            "INBOX_WRITABLE"
        );
        Ok(())
    }
    fn send(&self, name: &str, payload: &[u8]) -> Result<()> {
        self.check()?;
        let mut f = tempfile::NamedTempFile::new_in(&self.sender)?;
        f.write_all(payload)?;
        f.as_file().sync_all()?;
        f.persist_noclobber(self.sender.join(name))?;
        Ok(())
    }
    fn probe(&self) -> Result<Value> {
        let uid = Uuid::new_v4().to_string();
        let name = format!("hello-{uid}.json");
        let body = json!({"hello":1,"id":uid,"versions":[2],"created_at":stamp(Utc::now())});
        self.send(&name, &serde_json::to_vec(&body)?)?;
        let result = (|| -> Result<Value> {
            let deadline = Instant::now() + Duration::from_millis(3500);
            while Instant::now() < deadline {
                if let Some(reply) = read(&self.receiver.join(&name), 8192)? {
                    return hello(&uid, &reply);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Ok(json!({"state":"unconfirmed"}))
        })();
        if let Err(e) = fs::remove_file(self.sender.join(name)) {
            if e.kind() != io::ErrorKind::NotFound {
                return Err(e.into());
            }
        }
        result
    }
    fn submit(&self, data: &Value) -> Result<Value> {
        let uid = Uuid::new_v4().to_string();
        self.send(&format!("{uid}.json"), &encode(data, &uid, Utc::now())?)?;
        Ok(json!({"id":uid,"state":"submitted"}))
    }
    fn status(&self, uid: &str) -> Result<Value> {
        ensure!(id(uid), "INVALID_HANDOFF");
        self.check()?;
        if let Some(refusal) = read(&self.receiver.join(format!("{uid}.reject")), 512)? {
            ensure!(
                refusal["id"] == uid
                    && matches!(
                        refusal["code"].as_str(),
                        Some("BAD_PREVIOUS" | "SENSITIVE_INPUT" | "ID_CONFLICT")
                    ),
                "INVALID_HANDOFF"
            );
            return Ok(json!({"id":uid,"state":"rejected","code":refusal["code"]}));
        }
        let name = format!("{uid}.json");
        if let Some(row) = read(&self.receiver.join(&name), 8192)? {
            return status(uid, &row);
        }
        if let Some(request) = read(&self.sender.join(&name), 4096)? {
            ensure!(request["id"] == uid && request["v"] == 2, "INVALID_HANDOFF");
            let expired = parse_time(&request["expires_at"])? <= Utc::now();
            return Ok(json!({"id":uid,"state":if expired{"unconfirmed"}else{"submitted"}}));
        }
        Ok(json!({"id":uid,"state":"not_found"}))
    }
}
fn hello(uid: &str, r: &Value) -> Result<Value> {
    ensure!(
        r["hello"] == 1 && r["id"] == uid && r["busy"].is_boolean(),
        "INVALID_HANDOFF"
    );
    if r["selected"] == 0 {
        return Ok(json!({"state":"incompatible"}));
    }
    let targets = r["targets"].as_array().context("INVALID_HANDOFF")?;
    ensure!(
        r["selected"] == 2
            && targets.len() <= 128
            && r["max_request_bytes"] == 4096
            && r["max_result_bytes"] == 2048
            && r["ttl_seconds"] == 3600,
        "INVALID_HANDOFF"
    );
    let default = json!(vec!["unknown"; targets.len()]);
    let modes = r
        .get("access")
        .unwrap_or(&default)
        .as_array()
        .context("INVALID_HANDOFF")?;
    ensure!(modes.len() == targets.len(), "INVALID_HANDOFF");
    let mut found = BTreeSet::new();
    let mut access = vec![];
    for (name, mode) in targets.iter().zip(modes) {
        let t = name.as_str().context("INVALID_HANDOFF")?;
        ensure!(
            target(t)
                && found.insert(t)
                && mode
                    .as_str()
                    .is_some_and(|s| s == "unknown" || MODES.contains(&s)),
            "INVALID_HANDOFF"
        );
        access.push(json!({"target":t,"mode":mode}));
    }
    Ok(json!({"state":"reachable","protocol":2,"targets":targets,"busy":r["busy"],"access":access}))
}
fn status(uid: &str, row: &Value) -> Result<Value> {
    let state = row["state"].as_str().context("INVALID_HANDOFF")?;
    let code = row["code"].as_str().context("INVALID_HANDOFF")?;
    let pending = matches!(state, "accepted" | "dispatching" | "running");
    ensure!(
        row["v"] == 2
            && row["id"] == uid
            && row["job"].as_str().is_some_and(id)
            && row["seq"]
                .as_u64()
                .is_some_and(|seq| (1..1 << 53).contains(&seq))
            && (pending
                || matches!(
                    state,
                    "completed"
                        | "blocked"
                        | "failed"
                        | "expired"
                        | "rejected"
                        | "cancelled"
                        | "unknown"
                        | "needs_decision"
                ))
            && matches!(row["next"].as_str(), Some("host" | "dsh" | "none"))
            && (1..=64).contains(&code.len())
            && code.as_bytes()[0].is_ascii_uppercase()
            && code
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_'),
        "INVALID_HANDOFF"
    );
    parse_time(&row["updated_at"])?;
    let mut view = json!({});
    for k in ["id", "job", "seq", "state", "code", "next", "updated_at"] {
        view[k] = row[k].clone();
    }
    if let Some(mode) = row.get("mode") {
        ensure!(
            mode.as_str().is_some_and(|m| MODES.contains(&m)),
            "INVALID_HANDOFF"
        );
        view["mode"] = mode.clone();
    }
    if let Some(exit) = row.get("check_exit") {
        ensure!(
            row["mode"] == "isolated-check" && exit.as_u64().is_some_and(|n| n < 125),
            "INVALID_HANDOFF"
        );
        view["check_exit"] = exit.clone();
    }
    match code {
        "CHECK_PASSED" => ensure!(
            row["check_exit"] == 0 && state == "completed",
            "INVALID_HANDOFF"
        ),
        "CHECK_FAILED" => ensure!(
            row["check_exit"].as_u64().is_some_and(|n| n > 0),
            "INVALID_HANDOFF"
        ),
        _ => {}
    }
    if let Some(result) = row.get("result") {
        let text = wire(result)?;
        ensure!(
            !pending && text.len() <= 2048 && result == text.as_str(),
            "INVALID_HANDOFF"
        );
        view["result"] = result.clone();
        view["trust"] = json!("untrusted_data");
    }
    Ok(view)
}

fn run() -> Result<Value> {
    let mut args = std::env::args_os().skip(1);
    let base = args.next().context("USAGE")?;
    let mb = Mailbox::new(Path::new(&base));
    match args.next().and_then(|a| a.into_string().ok()).as_deref() {
        Some("probe") if args.len() == 0 => mb.probe(),
        Some("submit") if args.len() == 0 => {
            let mut buf = vec![];
            io::stdin().take(16385).read_to_end(&mut buf)?;
            ensure!(buf.len() <= 16384, "INVALID_HANDOFF");
            mb.submit(&object(&buf)?)
        }
        Some("status") if args.len() == 1 => mb.status(
            args.next()
                .unwrap()
                .to_str()
                .ok_or_else(|| anyhow!("USAGE"))?,
        ),
        _ => bail!("USAGE"),
    }
}
fn main() {
    match run() {
        Ok(value) => println!("{value}"),
        Err(e) => {
            eprintln!(
                "{}",
                match e.to_string().as_str() {
                    "INBOX_WRITABLE" => "INBOX_WRITABLE",
                    "USAGE" => "Usage: mailbox_peer BASE probe|submit|status [ID]",
                    _ => "INVALID_HANDOFF",
                }
            );
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_mail as host;
    #[test]
    fn independent_vectors_match_the_host() -> Result<()> {
        let cases: Value = serde_json::from_str(include_str!("../test/text-vectors.json"))?;
        let uid = host::new_id();
        let now = Utc::now();
        for v in cases.as_array().unwrap() {
            let text = v["value"].as_str().map(str::to_owned).unwrap_or_else(|| {
                v["unit"]
                    .as_str()
                    .unwrap()
                    .repeat(v["count"].as_u64().unwrap() as usize)
                    + v["tail"].as_str().unwrap_or("")
            });
            let expected = text.replace("\r\n", "\n");
            for request in [
                json!({"target":"sample","task":text}),
                json!({"target":"sample","task":"Example","context":[text]}),
            ] {
                let payload = encode(&request, &uid, now);
                assert_eq!(v["valid"], payload.is_ok(), "{}", v["case"]);
                if let Ok(raw) = payload {
                    let parsed = host::mail::parse(&raw, &uid, &stamp(now))?;
                    assert!(parsed["task"] == expected || parsed["context"][0] == expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn writable_inbox_forged_receipts_and_hidden_data_are_rejected() -> Result<()> {
        let t = host::scratch()?;
        host::init(t.path())?;
        let mut b = Mailbox::new(t.path());
        let err = b
            .submit(&json!({"target":"sample","task":"check"}))
            .unwrap_err();
        assert_eq!(err.to_string(), "INBOX_WRITABLE");
        assert_eq!(fs::read_dir(&b.sender)?.count(), 0);
        b.fixture = true;
        let uid = host::new_id();
        let path = b.receiver.join(format!("{uid}.json"));
        assert_eq!(b.status(&uid)?["state"], "not_found");
        assert!(b.status("../invalid").is_err());
        assert!(object(br#"{"id":"a","id":"b"}"#).is_err());
        let row = json!({"v":2,"id":uid,"job":uid,"seq":1,"updated_at":host::now(),
            "mode":"isolated-check","state":"completed","code":"CHECK_PASSED","check_exit":0,
            "result":"OK","next":"dsh","hidden":"never surface"});
        host::write_json(&path, &row)?;
        let view = b.status(&uid)?;
        assert_eq!(view["trust"], "untrusted_data");
        assert!(view.get("hidden").is_none());
        for mutation in [
            json!({"seq":0}),
            json!({"state":"running"}),
            json!({"check_exit":2}),
            json!({"code":"CHECK_FAILED"}),
            json!({"mode":"text-only"}),
            json!({"result":"a".repeat(2049)}),
        ] {
            let mut bad = row.clone();
            bad.as_object_mut()
                .unwrap()
                .extend(mutation.as_object().unwrap().clone());
            host::write_json(&path, &bad)?;
            assert!(b.status(&uid).is_err());
        }
        fs::remove_file(&path)?;
        std::os::unix::fs::symlink(b.sender.join("missing"), path)?;
        assert!(b.status(&uid).is_err());
        Ok(())
    }

    #[test]
    fn peer_and_real_host_exchange_v2_receipts_and_replay_only_on_request() -> Result<()> {
        let t = host::scratch()?;
        host::init(t.path())?;
        host::write_json(
            &t.path().join("route.json"),
            &json!({"binary":"/usr/bin/true","targets":{"sample":{"handler":"text-only"}},"hourly_limit":2}),
        )?;
        let h = host::mail::Host::open(t.path(), Default::default(), true)?;
        let mut b = Mailbox::new(t.path());
        b.fixture = true;
        let thread = std::thread::spawn(move || -> Result<_> {
            let r = b.probe()?;
            Ok((b, r))
        });
        let until = Instant::now() + Duration::from_secs(5);
        while !thread.is_finished() && Instant::now() < until {
            h.scan(false)?;
            std::thread::sleep(Duration::from_millis(10));
        }
        let (b, caps) = thread.join().unwrap()?;
        assert_eq!(
            caps,
            json!({"state":"reachable","protocol":2,"targets":["sample"],
            "busy":false,"access":[{"target":"sample","mode":"text-only"}]})
        );
        let mut data =
            json!({"task":"Echo","target":"sample","context":["中文\r\nsecond line 🐦"]});
        let submit = |data: &Value| -> Result<String> {
            let v = b.submit(data)?;
            let id = v["id"].as_str().unwrap();
            assert_eq!(b.status(id)?["state"], "submitted");
            h.scan(false)?;
            Ok(id.to_string())
        };
        let first = submit(&data)?;
        assert_eq!(b.status(&first)?["state"], "accepted");
        h.change(
            &first,
            "completed",
            "ANSWER",
            "dsh",
            Some("中文\nsecond line 🐦"),
        )?;
        let answer = b.status(&first)?;
        assert_eq!(answer["result"], "中文\nsecond line 🐦");
        assert_eq!(answer["trust"], "untrusted_data");
        let alias = submit(&data)?;
        assert_ne!(first, alias);
        assert_eq!(b.status(&alias)?["job"], first);
        data["previous"] = json!(first);
        let next = submit(&data)?;
        assert_eq!(b.status(&next)?["job"], next);
        data["previous"] = json!(host::new_id());
        let denied = submit(&data)?;
        assert_eq!(b.status(&denied)?["code"], "BAD_PREVIOUS");
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/runners/peer.rs"]
mod interoperability;
