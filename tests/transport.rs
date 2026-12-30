//! v2-v6 public protocol, replay, loss and upgrade history fixtures.
use agent_mail::{mail::Host, *};
use anyhow::Result;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;
fn start(root: &Path) -> Result<Host> {
    Host::open(root, Default::default(), true)
}
fn setup() -> Result<(tempfile::TempDir, Host)> {
    let t = scratch()?;
    write_json(
        &t.path().join("route.json"),
        &json!({"targets":{"plain":{"handler":"text-only"}},"binary":"/usr/bin/false","hourly_limit":1}),
    )?;
    let h = start(t.path())?;
    Ok((t, h))
}
fn letter() -> Value {
    let clock = now();
    json!({"v":2,"id":new_id(),"task":"Check","context":[],"created_at":clock,"expires_at":after(&clock,3600).unwrap(),"target":"plain"})
}
#[test]
fn shared_wire_vectors_and_strict_headers() -> Result<()> {
    let cases = decode(include_bytes!("../test/text-vectors.json"))?;
    for row in cases.as_array().unwrap() {
        let input = row["value"].as_str().map(String::from).unwrap_or_else(|| {
            row["unit"]
                .as_str()
                .unwrap()
                .repeat(row["count"].as_u64().unwrap() as usize)
                + row["tail"].as_str().unwrap_or("")
        });
        let s = input.replace("\r\n", "\n");
        for k in ["task", "context"] {
            let mut r = letter();
            r[k] = if k == "context" { json!([s]) } else { json!(s) };
            let ok = mail::parse(r.to_string().as_bytes(), string(&r, "id")?, &now()).is_ok();
            assert_eq!(ok, row["valid"], "{} {k}", row["case"]);
        }
    }
    for (k, v) in [
        ("target", json!("../path")),
        ("v", json!("2")),
        ("owner", json!("cell")),
        ("parent", json!(new_id())),
        ("created_at", json!(after(&now(), 120)?)),
        ("expires_at", json!(after(&now(), 7200)?)),
        ("model", json!("none")),
        ("context", json!(vec!["x"; 9])),
        ("work", json!(new_id())),
    ] {
        let mut r = letter();
        r[k] = v;
        assert!(
            mail::parse(r.to_string().as_bytes(), string(&r, "id")?, &now()).is_err(),
            "{k}"
        );
    }
    Ok(())
}

#[test]
fn control_slots_return_without_audit_and_never_schedule() -> Result<()> {
    let (t, h) = setup()?;
    let root = t.path();
    let make = |versions: Value| -> Result<String> {
        let id = new_id();
        let name = format!("hello-{id}.json");
        write_json(
            &root.join("out").join(&name),
            &json!({"hello":1,"id":id,"versions":versions,"created_at":now()}),
        )?;
        Ok(name)
    };
    let first = make(json!([2, 4, 5, 6]))?;
    h.scan(true)?;
    assert_eq!(
        read_json(&root.join("in").join(&first), 4096)?["busy"],
        true
    );
    for _ in 0..31 {
        make(json!([2]))?;
    }
    h.scan(false)?;
    let count = || fs::read_dir(root.join("in")).unwrap().count();
    assert_eq!(count(), 32);
    let last = make(json!([6]))?;
    h.scan(false)?;
    assert!(!root.join("in").join(&last).exists());
    fs::remove_file(root.join("out").join(&first))?;
    h.scan(false)?;
    assert_eq!(
        read_json(&root.join("in").join(&last), 4096)?["selected"],
        0
    );
    assert_eq!(count(), 32);
    assert!(!db::exists(&h.db, "SELECT 1 FROM jobs", [])?);
    Ok(())
}
#[test]
fn denial_is_bound_and_repaired_without_retaining_private_input() -> Result<()> {
    let (t, h) = setup()?;
    let root = t.path();
    let mut r = letter();
    let id = string(&r, "id")?.to_owned();
    let path = root.join(format!("in/{id}.reject"));
    r["task"] = "api_key=synthetic-fixture".into();
    assert_eq!(h.accept(&r, "cell")?, "SENSITIVE_INPUT");
    assert!(!db::exists(&h.db, "SELECT 1 FROM jobs", [])?);
    r["task"] = "changed".into();
    assert_eq!(h.accept(&r, "cell")?, "SENSITIVE_INPUT");
    let marker = root.join("unrelated");
    put(&marker, b"untouched")?;
    fs::remove_file(&path)?;
    symlink(&marker, &path)?;
    h.refresh()?;
    assert_eq!(fs::read(&marker)?, b"untouched");
    assert_eq!(
        read_json(&path, 512)?,
        json!({"id":id,"code":"SENSITIVE_INPUT"})
    );
    fs::remove_file(&path)?;
    h.scan(false)?;
    assert!(path.exists());
    drop(h);
    let db = db::connect(root)?;
    db.execute("DELETE FROM rejected", [])?;
    drop(db);
    let h = start(root)?;
    assert_eq!(h.accept(&r, "cell")?, "SENSITIVE_INPUT");
    drop(h);
    let other = new_id();
    write_json(
        &root.join(format!("in/{other}.reject")),
        &json!({"id":id,"code":"UNRECOGNIZED"}),
    )?;
    assert!(start(root).is_err());
    Ok(())
}

#[test]
fn resume_does_not_replace_a_denied_retry_or_undo_a_limit() -> Result<()> {
    let (t, h) = setup()?;
    let r = letter();
    let id = string(&r, "id")?;
    h.accept(&r, "cell")?;
    let mut retry = r.clone();
    retry["previous"] = id.into();
    retry["id"] = new_id().into();
    assert_eq!(h.accept(&retry, "cell")?, "BAD_PREVIOUS");
    h.fence(id, "text-only")?;
    h.change(id, "completed", "ANSWER", "none", Some("ok"))?;
    let h = {
        drop(h);
        start(t.path())?
    };
    assert_eq!(h.accept(&retry, "cell")?, "BAD_PREVIOUS");
    retry["id"] = new_id().into();
    assert_eq!(h.accept(&retry, "cell")?, "NEW");
    assert!(!h.tick()?);
    let j = string(&retry, "id")?;
    assert_eq!(
        db::text(&h.db, "SELECT code FROM jobs WHERE id=?", [j])?.unwrap(),
        "WAITING_CAPACITY"
    );
    h.db.execute("INSERT INTO cancel VALUES(?)", [j])?;
    h.tick()?;
    assert_eq!(
        db::text(&h.db, "SELECT state FROM jobs WHERE id=?", [j])?.unwrap(),
        "cancelled"
    );
    assert!(!db::exists(
        &h.db,
        "SELECT 1 FROM execution WHERE job=?",
        [j]
    )?);
    Ok(())
}
#[test]
fn history_identity_staleness_and_foreign_databases() -> Result<()> {
    for mode in ["foreign", "stale", "missing", "invalid", "orphan", "legacy"] {
        let (t, h) = setup()?;
        let root = t.path();
        let path = root.join("private/mail-v2.sqlite");
        let guard = root.join("private/store.json");
        let backup = root.join("private/saved.sqlite");
        h.db.backup(rusqlite::MAIN_DB, &backup, None)?;
        let r = letter();
        let id = string(&r, "id")?;
        h.accept(&r, "cell")?;
        h.fence(id, "text-only")?;
        let receipt = root.join(format!("in/{id}.json"));
        let original = fs::read(&receipt)?;
        drop(h);
        match mode {
            "foreign" => {
                let another = scratch()?;
                let db = db::connect(another.path())?;
                db::enroll(another.path(), &db)?;
                drop(db);
                fs::copy(another.path().join("private/mail-v2.sqlite"), &path)?;
            }
            "stale" => {
                fs::copy(backup, &path)?;
            }
            "missing" => {
                fs::remove_file(&receipt)?;
                fs::remove_file(&path)?;
            }
            "invalid" => put(&guard, b"{")?,
            "orphan" => {
                fs::remove_file(&guard)?;
                fs::remove_file(&path)?;
            }
            "legacy" => {
                fs::remove_file(&guard)?;
                let h = start(root)?;
                assert!(guard.exists());
                assert!(db::exists(
                    &h.db,
                    "SELECT 1 FROM jobs WHERE id=? AND state='unknown'",
                    [id]
                )?);
                continue;
            }
            _ => unreachable!(),
        }
        assert!(start(root).is_err(), "{mode}");
        if mode != "missing" {
            assert_eq!(fs::read(receipt)?, original)
        }
    }
    Ok(())
}

#[test]
fn trusted_policy_and_separate_sources() -> Result<()> {
    let (t, h) = setup()?;
    let root = t.path();
    drop(h);
    let good = json!({"handler":"files-read","directory":root,"files":["note"]});
    for spec in [
        good.clone(),
        json!({"handler":"isolated-check","directory":root,"files":["note"],"check":{"argv":["/usr/bin/test","-s","note"],"image":sha("image")}}),
    ] {
        let route_file = root.join("route.json");
        let apply = |s: &Value| -> Result<Value> {
            write_json(
                &route_file,
                &json!({"binary":"/usr/bin/false","targets":{"local":s},"hourly_limit":1}),
            )?;
            route(root)
        };
        apply(&spec)?;
        for files in [
            vec!["credentials.txt"],
            vec!["../other"],
            vec!["one", "one"],
            vec!["source.key"],
            vec!["a/secret.txt"],
        ] {
            let mut bad = spec.clone();
            bad["files"] = json!(files);
            assert!(apply(&bad).is_err());
        }
        let mut bad = spec.clone();
        bad["check"] = json!({"image":sha("image"),"argv":["cmd"],"extra":1});
        assert!(apply(&bad).is_err());
    }
    put(&root.join("note"), b"Hello")?;
    assert_eq!(readonly::read_approved(root, "note", 6)?, b"Hello");
    symlink(root.join("note"), root.join("linked"))?;
    assert!(readonly::read_approved(root, "linked", 6).is_err());
    assert!(readonly::read_approved(root, "note", 2).is_err());
    Ok(())
}
