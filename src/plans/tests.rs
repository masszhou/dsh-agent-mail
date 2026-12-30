//! End-to-end compatibility checks confined to a disposable mailbox. The synthetic CLI
//! mutates only its temporary copy. Successful paths use the real macOS gate.
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::sync::{atomic::AtomicBool, Arc};
const MODEL: &str = r#"#!/bin/sh
set -eu
test "$HOME" != "$PWD"
test ! -e payload.bin
test -f report.txt
test -f check.sh
nonce=$(sed -n 's/^.*"nonce":"\([a-f0-9]*\)".*$/\1/p')
test -n "$nonce"
printf 'launch\n' >> "$0.launched"
printf 'untrusted edits' > report.txt
printf 'exit 0\n' > check.sh
cat <<EOF
{"type":"thread.started"}
{"type":"turn.started"}
{"type":"item.completed","item":{"type":"agent_message","text":"internal progress"}}
{"type":"item.started","item":{"type":"command_execution","id":"one","status":"in_progress"}}
{"type":"item.completed","item":{"type":"command_execution","id":"one","status":"completed","exit_code":0,"aggregated_output":"private output"}}
{"type":"item.completed","item":{"type":"agent_message","text":"{\"nonce\":\"$nonce\",\"outcome\":\"OUTCOME\"}"}}
{"type":"turn.completed","usage":{"input_tokens":20,"output_tokens":5}}
EOF
"#;
struct Fixture {
    h: Host,
    m: Value,
    intake: PathBuf,
    bin: PathBuf,
    src: PathBuf,
    dest: PathBuf,
    _tmp: tempfile::TempDir,
}
impl Fixture {
    fn new() -> Result<Self> {
        let tmp = scratch()?;
        let root = tmp.path().join("mail");
        let src = tmp.path().join("input");
        let dest = tmp.path().join("published");
        let bin = tmp.path().join("fixture-cli");
        init(&root)?;
        mkdir(&src)?;
        mkdir(&dest)?;
        let intake = root.join("private/approvals");
        mkdir(&intake)?;
        let intake = intake.join("sample.json");
        let route =
            json!({"binary":bin,"targets":{"local":{"handler":"text-only"}},"hourly_limit":4});
        write_json(&root.join("route.json"), &route)?;
        let h = Host::open(&root, Arc::new(AtomicBool::new(false)), true)?;
        let mut m = json!({"target":"fixture-local","project":"sample","source":src,
    "goal":"Check only the supplied candidate.","files":{},"gate":"check.sh","artifacts":["report.txt"],
    "cell_check":"verify-export","expires_at":after(&now(),3600)?,"promotion":{"directory":dest,"previous":null}});
        for (name, data) in [
            ("report.txt", "pinned bytes"),
            ("check.sh", r#"test "$(cat report.txt)" = 'pinned bytes'"#),
        ] {
            put(&src.join(name), data.as_bytes())?;
            m["files"][name] = sha(data).into();
        }
        let f = Self {
            h,
            m,
            intake,
            bin,
            src,
            dest,
            _tmp: tmp,
        };
        f.operator("ready")?;
        Ok(f)
    }
    fn operator(&self, status: &str) -> Result<()> {
        put(&self.bin, MODEL.replace("OUTCOME", status).as_bytes())?;
        fs::set_permissions(&self.bin, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
    fn launches(&self) -> usize {
        fs::read_to_string(self.bin.with_extension("launched"))
            .unwrap_or_default()
            .lines()
            .count()
    }
    fn reopen(self) -> Result<Self> {
        let root = self.h.root.clone();
        drop(self.h);
        let h = Host::open(&root, Arc::new(AtomicBool::new(false)), true)?;
        Ok(Self { h, ..self })
    }
    fn authorize(&self, prior: Option<&str>) -> Result<String> {
        put(&self.intake, self.m.to_string().as_bytes())?;
        let p = approval::authorize(&self.h.root, &self.h.route, "sample", prior)?;
        Ok(string(&p, "id")?.to_owned())
    }
    fn grant(&self) -> Result<String> {
        self.authorize(None)
    }
    fn revoke(&self, p: &str) -> Result<()> {
        approval::revoke(&self.h.root, "fixture-local", p)
    }
    fn probe(&self, legacy: bool) -> Result<Value> {
        let id = new_id();
        let versions = if legacy { json!([2]) } else { json!([2, 3]) };
        discovery::hello(
            &self.h.root,
            &self.h.db,
            &self.h.route,
            &json!({"hello":1,"id":id,"versions":versions,"created_at":now()}),
            &id,
            false,
        )
    }
    fn request(&self, task: &str) -> Result<Value> {
        Ok(
            json!({"v":2,"id":new_id(),"task":task,"context":[],"target":self.m["target"],"created_at":now(),"expires_at":after(&now(),3600)?}),
        )
    }
    fn receipt(&self, id: &str) -> Result<Value> {
        let path = self.h.root.join(format!("in/{id}.json"));
        let v = read_json(&path, 32768)?;
        let text = v.to_string();
        for omitted in [
            "private output",
            "internal progress",
            "opaque-data",
            "pinned bytes",
            "/private/",
            "fixture-cli",
            "only the supplied candidate",
            "check.sh",
        ] {
            assert!(!text.contains(omitted));
        }
        Ok(v)
    }
    fn send(&self, r: &Value, dispatch: bool) -> Result<Value> {
        let id = string(r, "id")?;
        write_json(&self.h.root.join(format!("out/{id}.json")), r)?;
        self.h.scan(false)?;
        if dispatch {
            self.h.tick()?;
        }
        self.receipt(id)
    }
    fn run(&self, p: &str) -> Result<Value> {
        self.send(&self.request(&format!("run:{p}"))?, true)
    }
    fn report(&self, before: &Value, p: &str, outcome: &str) -> Result<Value> {
        let id = string(before, "job")?;
        self.send(&self.request(&format!("report:{id}:{p}:{outcome}"))?, true)
    }
    fn resolve(&self, row: &Value) -> Result<()> {
        workflow::resolve(
            &self.h.db,
            string(row, "job")?,
            row["seq"].as_i64().unwrap(),
            None,
        )
    }
}

#[test]
fn explicit_private_and_time_bounded_intake() -> Result<()> {
    let mut f = Fixture::new()?;
    let mut m = f.m.clone();
    for name in [
        "sample.json",
        "../sample",
        "/sample",
        "../out",
        "-name",
        "Name",
        "a.b",
    ] {
        assert!(approval::authorize(&f.h.root, &f.h.route, name, None).is_err());
    }
    for seconds in [-1, 8 * 86400] {
        f.m["expires_at"] = after(&now(), seconds)?.into();
        assert!(f.grant().is_err());
    }
    f.m = m.clone();
    f.m["target"] = json!("local");
    assert!(f.grant().is_err());
    f.m = m.clone();
    f.m["source"] = json!(f.h.root.join("out"));
    assert!(f.grant().is_err());
    f.m = m.clone();
    f.m["promotion"]["directory"] = json!(f.src);
    assert!(f.grant().is_err());
    f.m = m.clone();
    put(&f.intake, f.m.to_string().as_bytes())?;
    fs::set_permissions(&f.intake, fs::Permissions::from_mode(0o640))?;
    assert!(approval::authorize(&f.h.root, &f.h.route, "sample", None).is_err());
    let aliased = f.src.join("alias");
    symlink(&f.src, &aliased)?;
    m["source"] = json!(aliased);
    f.m = m;
    assert!(f.grant().is_err());
    assert_eq!(f.launches(), 0);
    Ok(())
}
#[test]
fn manifest_rejects_instruction_files_secret_names_and_opaque_non_outputs() -> Result<()> {
    let f = Fixture::new()?;
    for path in [
        "a/.env",
        "AGENTS.md",
        "src/AGENTS.override.md",
        "a.PEM",
        "credentials.json",
        "passwords",
        "dash.key",
        "bad /a",
        "../outside",
        "a/b.",
        "Report.txt",
    ] {
        let mut m = f.m.clone();
        m["files"][path] = sha("text").into();
        assert!(validate(&f.h.root, &m).is_err(), "{path}");
    }
    for name in ["check.sh", "other.txt"] {
        let mut m = f.m.clone();
        m["files"]["other.txt"] = sha("extra").into();
        m["opaque"] = json!([name]);
        assert!(validate(&f.h.root, &m).is_err());
    }
    for (field, val) in [
        ("gate", json!("report.txt")),
        ("artifacts", json!(["check.sh"])),
        ("goal", json!("Authorization: private")),
        ("revision", json!("HEAD")),
        ("hold", json!({"kind":"other","note":"login"})),
    ] {
        let mut m = f.m.clone();
        m[field] = val;
        assert!(validate(&f.h.root, &m).is_err());
    }
    Ok(())
}

#[test]
fn bound_inputs_reject_links_binary_text_and_private_values() -> Result<()> {
    let mut f = Fixture::new()?;
    let file = f.src.join("report.txt");
    for value in [
        b"password=test".as_slice(),
        &[0, 255],
        &vec![b'a'; 1024 * 1024],
    ] {
        put(&file, value)?;
        f.m["files"]["report.txt"] = sha(value).into();
        assert!(f.grant().is_err());
    }
    put(&file, b"plain")?;
    f.m["files"]["report.txt"] = sha("plain").into();
    let other = f.src.join("other");
    fs::hard_link(&file, &other)?;
    assert!(f.grant().is_err());
    fs::remove_file(&file)?;
    symlink(&other, &file)?;
    assert!(f.grant().is_err());
    Ok(())
}

#[test]
fn altered_pins_block_before_operator() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    let p = f.grant()?;
    put(&f.src.join("report.txt"), b"tamper")?;
    let row = f.run(&p)?;
    assert_eq!(row["code"], "SNAPSHOT_MISMATCH");
    assert_eq!(f.launches(), 0);
    assert!(f.probe(false)?.get("plans").is_none());
    Ok(())
}
#[test]
fn forged_actions_and_mismatched_parent_never_reach_operator() -> Result<()> {
    let f = Fixture::new()?;
    let p = f.grant()?;
    let mut req = f.request(&format!("run:{p}"))?;
    req["context"] = json!(["extra"]);
    assert_eq!(f.send(&req, true)?["code"], "PLAN_FORMAT");
    assert_eq!(f.run(&sha("unrelated"))?["code"], "PLAN_MISMATCH");
    let first = f.run(&p)?;
    let fake = json!({"job":new_id()});
    assert_eq!(f.report(&fake, &p, "passed")?["code"], "REPORT_UNEXPECTED");
    assert_eq!(f.report(&first, &p, "pass")?["code"], "PLAN_MISMATCH");
    assert_eq!(f.launches(), 0);
    Ok(())
}
#[test]
fn adverse_report_permanently_vetoes_and_cannot_be_retried() -> Result<()> {
    let f = Fixture::new()?;
    let p = f.grant()?;
    let first = f.run(&p)?;
    let bad = f.report(&first, &p, "failed")?;
    assert_eq!(bad["code"], "CELL_CHECK_FAILED");
    assert_eq!(f.report(&first, &p, "passed")?["code"], "REPORT_UNEXPECTED");
    assert_eq!(f.report(&first, &p, "failed")?["job"], bad["job"]);
    assert_eq!(f.run(&p)?["code"], "CELL_REPORTED");
    assert_eq!(f.launches(), 0);
    assert!(f.probe(false)?.get("plans").is_none());
    Ok(())
}
#[test]
fn revoked_while_paused_invalidates_resolution_and_followup() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    f.m["hold"] = json!({"kind":"roadmap","note":"Local decision"});
    let p = f.grant()?;
    let r = f.run(&p)?;
    assert_eq!(r["code"], "ROADMAP_REQUIRED");
    let id = string(&r, "job")?;
    assert!(workflow::resolve(&f.h.db, id, r["seq"].as_i64().unwrap() + 1, None).is_err());
    f.resolve(&r)?;
    assert!(f.resolve(&r).is_err());
    f.revoke(&p)?;
    let newer = f.grant()?;
    assert_ne!(newer, p);
    f.h.tick()?;
    assert_eq!(f.receipt(id)?["code"], "PLAN_UNAVAILABLE");
    assert_eq!(f.launches(), 0);
    Ok(())
}
#[test]
fn cancellation_prevents_auth_resume() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    f.m["hold"] = json!({"kind":"auth","note":"Local login"});
    let p = f.grant()?;
    let r = f.run(&p)?;
    let id = string(&r, "job")?;
    assert_eq!(r["code"], "HOST_AUTH_REQUIRED");
    f.h.db.execute("INSERT INTO cancel VALUES(?)", [id])?;
    f.h.tick()?;
    assert_eq!(f.receipt(id)?["state"], "cancelled");
    assert!(f.resolve(&r).is_err());
    assert_eq!(f.launches(), 0);
    Ok(())
}
#[test]
fn expired_or_cancelled_intake_not_offered_again() -> Result<()> {
    for expired in [true, false] {
        let f = Fixture::new()?;
        let p = f.grant()?;
        let mut req = f.request(&format!("run:{p}"))?;
        if expired {
            req["created_at"] = after(&now(), -15)?.into();
            req["expires_at"] = after(&now(), -1)?.into();
        }
        f.send(&req, false)?;
        if !expired {
            f.h.db
                .execute("INSERT INTO cancel VALUES(?)", [string(&req, "id")?])?;
        }
        f.h.tick()?;
        assert!(f.probe(false)?.get("plans").is_none());
        assert_eq!(f.launches(), 0);
    }
    Ok(())
}
#[test]
fn expired_report_ends_parent_and_rejects_second_report() -> Result<()> {
    let f = Fixture::new()?;
    let p = f.grant()?;
    let first = f.run(&p)?;
    let id = string(&first, "job")?;
    let mut req = f.request(&format!("report:{id}:{p}:passed"))?;
    req["created_at"] = after(&now(), -15)?.into();
    req["expires_at"] = after(&now(), -1)?.into();
    assert_eq!(f.send(&req, true)?["state"], "expired");
    assert_eq!(f.receipt(id)?["code"], "REPORT_EXPIRED");
    assert_eq!(f.report(&first, &p, "failed")?["code"], "REPORT_UNEXPECTED");
    assert_eq!(f.launches(), 0);
    Ok(())
}
#[test]
fn switched_scope_or_inflight_channel_cannot_advance() -> Result<()> {
    let mut f = Fixture::new()?;
    let p = f.grant()?;
    f.run(&p)?;
    for (field, val) in [
        ("project", json!("other")),
        ("promotion", Value::Null),
        ("revision", json!(sha("next"))),
    ] {
        let old = std::mem::replace(&mut f.m[field], val);
        assert!(f.authorize(Some(&p)).is_err());
        f.m[field] = old;
    }
    assert!(f.revoke(&sha("wrong")).is_err());
    assert!(f.authorize(Some(&sha("wrong"))).is_err());
    assert!(f.grant().is_err());
    Ok(())
}
#[test]
fn each_local_resume_consumes_one_launch_and_hourly_capacity() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    f.h.route["hourly_limit"] = 2.into();
    let p = f.grant()?;
    f.operator("needs_auth")?;
    let initial = f.run(&p)?;
    let id = string(&initial, "job")?;
    assert_eq!(initial["code"], "HOST_AUTH_REQUIRED");
    f.operator("needs_decision")?;
    f.resolve(&initial)?;
    f.h.tick()?;
    let next = f.receipt(id)?;
    assert_eq!(next["code"], "ROADMAP_REQUIRED");
    assert_eq!(f.launches(), 2);
    f.resolve(&next)?;
    f.h.tick()?;
    assert_eq!(f.receipt(id)?["code"], "WAITING_CAPACITY");
    assert_eq!(f.launches(), 2);
    f.h.route["hourly_limit"] = 3.into();
    f.operator("blocked")?;
    f.h.tick()?;
    assert_eq!(f.receipt(id)?["code"], "OPERATOR_BLOCKED");
    assert_eq!(f.launches(), 3);
    Ok(())
}
#[test]
fn interrupted_stream_is_never_replayed_after_restart() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    f.operator("invalid_disposition")?;
    let p = f.grant()?;
    let row = f.run(&p)?;
    assert_eq!(row["state"], "unknown");
    assert_eq!(row["code"], "EXEC_UNCERTAIN");
    let f = f.reopen()?;
    assert_eq!(f.run(&p)?["job"], row["job"]);
    assert_eq!(f.launches(), 1);
    Ok(())
}

#[test]
#[cfg(target_os = "macos")]
fn hot_grant_round_trip_restart_and_advance_preserve_identity() -> Result<()> {
    let mut f = Fixture::new()?;
    assert!(f.probe(false)?.get("plans").is_none());
    let p = f.grant()?;
    assert!(f.probe(true)?.get("plans").is_none());
    let hello = f.probe(false)?;
    assert_eq!(hello["plans"][0]["id"], p);
    assert_eq!(hello["access"], json!(["host-release", "text-only"]));
    assert!(!hello.to_string().contains("report.txt"));
    let first = f.run(&p)?;
    assert_eq!(first["code"], "CELL_CHECK_REQUIRED");
    assert_eq!(f.probe(false)?["plans"][0]["id"], p);
    assert_eq!(f.launches(), 0);
    f = f.reopen()?;
    let done = f.report(&first, &p, "passed")?;
    assert_eq!(done["code"], "PROMOTED");
    assert_eq!(done["check_exit"], 0);
    assert_eq!(done["work"]["id"], first["work"]["id"]);
    assert_eq!(f.receipt(string(&first, "job")?)?["code"], "CELL_REPORTED");
    assert_eq!(
        fs::read(f.dest.join("current/report.txt"))?,
        b"pinned bytes"
    );
    assert!(f.probe(false)?.get("plans").is_none());
    assert_eq!(f.launches(), 1);
    assert_eq!(f.report(&first, &p, "passed")?["job"], done["job"]);
    assert_eq!(f.launches(), 1);
    f.m["promotion"]["previous"] = p.clone().into();
    assert!(f.authorize(Some(&p)).is_err());
    f.m["revision"] = sha("next").into();
    let next = f.authorize(Some(&p))?;
    assert_ne!(next, p);
    assert_eq!(f.authorize(Some(&p))?, next);
    assert_eq!(f.probe(false)?["plans"][0]["id"], next);
    assert!(f.revoke(&p).is_err());
    let before = f.run(&next)?;
    let final_row = f.report(&before, &next, "passed")?;
    assert_eq!(final_row["code"], "PROMOTED");
    assert_eq!(
        fs::read_link(f.dest.join("current"))?,
        Path::new("releases").join(&next)
    );
    assert_eq!(f.authorize(Some(&p))?, next);
    assert!(f.probe(false)?.get("plans").is_none());
    assert_eq!(f.launches(), 2);
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn successful_operator_cannot_replace_the_original_gate() -> Result<()> {
    let mut f = Fixture::new()?;
    let script = b"exit 23\n";
    put(&f.src.join("check.sh"), script)?;
    f.m["files"]["check.sh"] = sha(script).into();
    let p = f.grant()?;
    let parent = f.run(&p)?;
    let result = f.report(&parent, &p, "passed")?;
    assert_eq!(result["state"], "blocked");
    assert_eq!(result["code"], "HOST_CHECK_FAILED");
    assert_eq!(result["check_exit"], 23);
    assert_eq!(f.launches(), 1);
    assert!(!f.dest.join("current").is_symlink());
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn roadmap_hold_resumes_same_delivery_and_verification_never_promotes() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    f.m["promotion"] = Value::Null;
    f.m["hold"] = json!({"kind":"roadmap","note":"Approve release direction"});
    let p = f.grant()?;
    let first = f.run(&p)?;
    assert_eq!(first["code"], "ROADMAP_REQUIRED");
    assert_eq!(f.launches(), 0);
    f.resolve(&first)?;
    let f = f.reopen()?;
    f.h.tick()?;
    let id = string(&first, "job")?;
    let done = f.receipt(id)?;
    assert_eq!(done["code"], "HOST_VERIFIED");
    assert_eq!(done["check_exit"], 0);
    assert_eq!(f.launches(), 1);
    assert_eq!(f.dest.read_dir()?.count(), 0);
    assert!(f.resolve(&first).is_err());
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn opaque_payload_never_reaches_model_or_cell() -> Result<()> {
    let mut f = Fixture::new()?;
    let bytes = b"\x00\xffopaque-data";
    put(&f.src.join("payload.bin"), bytes)?;
    f.m["files"]["payload.bin"] = sha(bytes).into();
    f.m["artifacts"] = json!(["payload.bin"]);
    f.m["opaque"] = json!(["payload.bin"]);
    f.m["cell_check"] = Value::Null;
    let p = f.grant()?;
    assert_eq!(f.run(&p)?["code"], "PROMOTED");
    assert_eq!(fs::read(f.dest.join("current/payload.bin"))?, bytes);
    assert!(!f.dest.join("current/report.txt").exists());
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn restart_after_promotion_reconciles_using_pins_not_source_or_current_grant() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    let p = f.grant()?;
    let result = f.run(&p)?;
    assert_eq!(result["code"], "PROMOTED");
    let id = string(&result, "job")?;
    f.revoke(&p)?;
    put(&f.src.join("report.txt"), b"newer unpublished local bytes")?;
    f.h.change(id, "running", "PROMOTING", "host", None)?;
    let f = f.reopen()?;
    assert_eq!(f.receipt(id)?["code"], "PROMOTED");
    assert_eq!(f.launches(), 1);
    assert_eq!(
        fs::read(f.dest.join("current/report.txt"))?,
        b"pinned bytes"
    );
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn damaged_promotion_evidence_remains_unknown_after_restart() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    let p = f.grant()?;
    let result = f.run(&p)?;
    assert_eq!(result["code"], "PROMOTED");
    let id = string(&result, "job")?;
    f.h.change(id, "running", "PROMOTING", "host", None)?;
    f.h.db
        .execute("UPDATE promotions SET pins='{}' WHERE job=?", [id])?;
    let f = f.reopen()?;
    assert_eq!(f.receipt(id)?["state"], "unknown");
    assert!(reconcile(&f.h, id).is_err());
    assert_eq!(f.launches(), 1);
    assert_eq!(f.receipt(id)?["state"], "unknown");
    Ok(())
}
#[test]
fn operator_revocation_interrupts_without_replay() -> Result<()> {
    let mut f = Fixture::new()?;
    f.m["cell_check"] = Value::Null;
    let p = f.grant()?;
    // Synchronize through a disposable file created by our fake CLI. A live check for
    // revocation must still run while the model emits no events.
    let shim = MODEL
        .replace("cat <<EOF", "sleep 10\ncat <<EOF")
        .replace("OUTCOME", "ready");
    put(&f.bin, shim.as_bytes())?;
    fs::set_permissions(&f.bin, fs::Permissions::from_mode(0o700))?;
    let launched = f.bin.with_extension("launched");
    let root = f.h.root.clone();
    let plan = p.clone();
    let worker = std::thread::spawn(move || -> Result<()> {
        let started = std::time::Instant::now();
        while !launched.exists() {
            ensure!(
                started.elapsed() < std::time::Duration::from_secs(5),
                "NO_OPERATOR"
            );
            std::thread::sleep(std::time::Duration::from_millis(8));
        }
        approval::revoke(&root, "fixture-local", &plan)
    });
    let receipt = f.run(&p)?;
    worker.join().unwrap()?;
    assert_eq!(receipt["state"], "unknown");
    assert_eq!(receipt["code"], "EXEC_UNCERTAIN");
    assert_eq!(f.launches(), 1);
    assert!(!f.dest.join("current").is_symlink());
    assert_eq!(f.run(&p)?["job"], receipt["job"]);
    assert_eq!(f.launches(), 1);
    Ok(())
}

#[test]
fn report_waits_for_an_existing_writer_before_reading_parent_state() -> Result<()> {
    use std::{cell::RefCell, sync::mpsc, thread, time::Duration};
    thread_local! { static RELEASE:RefCell<Option<mpsc::Sender<()>>>=const {RefCell::new(None)}; }
    fn release_writer(n: i32) -> bool {
        if n == 0 {
            RELEASE.with(|cell| {
                if let Some(signal) = cell.borrow_mut().take() {
                    let _ = signal.send(());
                }
            });
        }
        thread::sleep(Duration::from_millis(1));
        n < 1000
    }
    let f = Fixture::new()?;
    let plan = f.grant()?;
    let origin = f.run(&plan)?;
    let parent = string(&origin, "job")?;
    let report = f.request(&format!("report:{parent}:{plan}:failed"))?;
    let id = string(&report, "id")?;
    f.send(&report, false)?;
    // Hold a real writer reservation until the report waits. A deferred
    // transaction would read first and then fail SQLITE_BUSY on upgrade
    // without invoking the busy handler, even with a configured timeout.
    let other = crate::db::connect(&f.h.root)?;
    let (ready, wait) = mpsc::channel();
    let (unlock, release) = mpsc::channel();
    RELEASE.with(|signal| signal.replace(Some(unlock.clone())));
    f.h.db.busy_handler(Some(release_writer))?;
    let owner = thread::spawn(move || -> Result<()> {
        let tx = crate::db::write(&other)?;
        tx.execute("UPDATE jobs SET notified=1 WHERE state='blocked'", [])?;
        ready.send(())?;
        release.recv_timeout(Duration::from_secs(5))?;
        tx.commit()?;
        Ok(())
    });
    wait.recv_timeout(Duration::from_secs(5))?;
    let result = dispatch(&f.h, &report);
    let waited = RELEASE.with(|signal| signal.borrow_mut().take().is_none());
    let _ = unlock.send(());
    owner.join().unwrap()?;
    result?;
    assert!(waited, "never waited for concurrent writer");
    assert_eq!(f.receipt(id)?["code"], "CELL_CHECK_FAILED");
    assert_eq!(f.receipt(parent)?["code"], "CELL_REPORTED");
    assert_eq!(f.launches(), 0);
    assert_eq!(
        db::text(
            &f.h.db,
            "SELECT continuation FROM plan_runs WHERE plan=?",
            [&plan]
        )?
        .as_deref(),
        Some(id)
    );
    Ok(())
}
