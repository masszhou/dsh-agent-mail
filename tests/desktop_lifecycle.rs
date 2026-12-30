//! Exercise the real compiled Host in isolated mailboxes. Never open a user's
//! service, read real credentials or permit a foreground model to run.
use agent_mail::{self as host, db};
use anyhow::Result;
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

const EXE: &str = env!("CARGO_BIN_EXE_agent-mail");

struct Fixture {
    temp: tempfile::TempDir,
    root: PathBuf,
    svc: PathBuf,
}

impl Fixture {
    fn new() -> Result<Self> {
        let temp = host::scratch()?;
        let root = temp.path().join("Test's mailbox");
        let svc = temp.path().join("agent-mail");
        Ok(Self { temp, root, svc })
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(EXE);
        cmd.env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", self.temp.path())
            .env("LANG", "en_US.UTF-8")
            .current_dir(self.temp.path())
            .arg("--root")
            .arg(&self.root)
            .args(args)
            .stdin(Stdio::null());
        cmd
    }
    fn ok(&self, args: &[&str]) -> Result<Output> {
        let out = self.command(args).output()?;
        assert!(
            out.status.success(),
            "{args:?} failed. stderr {} stdout {}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        Ok(out)
    }
    fn deny(&self, args: &[&str]) -> Result<Output> {
        let out = self.command(args).output()?;
        assert!(!out.status.success(), "{args:?} should be refused");
        Ok(out)
    }
    fn bridge(&self, bytes: &[u8], success: bool) -> Result<Value> {
        let mut child = self
            .command(&["bridge"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(bytes)?;
        let out = child.wait_with_output()?;
        assert_eq!(out.status.success(), success);
        assert!(out.stderr.is_empty(), "Unexpected bridge diagnostic");
        host::decode(&out.stdout)
    }
    fn legacy(&self) -> Result<()> {
        host::init(&self.root)?;
        host::mkdir(&self.root.join("bin"))?;
        host::write_json(
            &self.root.join("route.json"),
            &json!({"targets":{"plain":{"handler":"text-only"}},"binary":"/usr/bin/true","hourly_limit":3}),
        )?;
        host::put(&self.root.join("bin/.version"), b"0.15.0\n")?;
        // Never executable. Recovery must not call this file for validation.
        host::put(&self.root.join("bin/mail.py"), b"old release canary\n")?;
        host::put(&self.root.join("bin/previous.txt"), b"keep this\n")?;
        host::put(
            &self.root.join("compose.mail.yaml"),
            b"keep previous mount\n",
        )?;
        let db = db::connect(&self.root)?;
        db::enroll(&self.root, &db)?;
        host::put(
            &self.root.join("private/codex-settings.json"),
            br#"{"global":{"minutes":90},"projects":{}}"#,
        )?;
        Ok(())
    }
    fn snapshot(&self) -> Result<Vec<Vec<u8>>> {
        [
            "route.json",
            "private/store.json",
            "private/mail-v2.sqlite",
            "private/codex-settings.json",
            "compose.mail.yaml",
        ]
        .map(|path| fs::read(self.root.join(path)).map_err(Into::into))
        .into_iter()
        .collect()
    }
    fn grant(&self) -> Result<Value> {
        let record = json!({"generation":"a".repeat(64),"config":{
            "target":"worker","project":"sample","runtime":"host-cli","scope":"deliver","brief":"Test only",
            "input":"git","report":true,"staging":true,"repository":"https://github.com/example/repo.git",
            "ref":"refs/heads/main","preview_domain":"preview.invalid",
            "desktop":{"review":"ask","mcp":false,"bindings":[]},
            "window":{"minutes":60,"max_minutes":120}
        }});
        host::mkdir(&self.root.join("private/grants"))?;
        host::write_json(&self.root.join("private/grants/worker.json"), &record)?;
        Ok(record)
    }
}

#[test]
fn fresh_install_stable_entrypoints_and_bridge_protocol() -> Result<()> {
    let f = Fixture::new()?;
    f.ok(&["install", "--codex", "/usr/bin/true", "--check"])?;
    assert!(!f.root.exists() && !f.svc.exists());
    f.ok(&["install", "--codex", "/usr/bin/true"])?;
    assert!(f.root.join("bin/agent-mail").is_file());
    assert!(!f.root.join("bin/mail.py").exists());
    for name in [
        "start", "stop", "status", "check", "diagnose", "update", "rollback", "plans", "watch",
        "decide",
    ] {
        let path = f.svc.join(format!("{name}.command"));
        assert_eq!(path.metadata()?.mode() & 0o777, 0o700);
        let text = fs::read_to_string(path)?;
        assert!(!text.contains("python") && !text.contains("control.py"));
    }
    let child = Command::new(f.svc.join("check.command"))
        .env_clear()
        .env("HOME", f.temp.path())
        .env("PATH", "/usr/bin:/bin")
        .output()?;
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(String::from_utf8_lossy(&child.stdout).contains("Worker inactive."));
    #[cfg(target_os = "macos")]
    {
        let record = Command::new("/usr/bin/codesign")
            .args(["-dv", "--verbose=4"])
            .arg(f.root.join("bin/agent-mail"))
            .output()?;
        assert!(
            record.status.success()
                && String::from_utf8_lossy(&record.stderr)
                    .contains("Identifier=app.agentmail.mac.host")
        );
    }
    let snapshot = f.bridge(br#"{"action":"snapshot"}"#, true)?;
    assert_eq!(snapshot["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(snapshot["jobs"], json!([]));
    let refused = f.bridge(
        br#"{"action":"snapshot","action":"other","token":"hidden"}"#,
        false,
    )?;
    assert!(refused["failure"].is_string() && !refused.to_string().contains("hidden"));
    let bad = f.bridge(br#"{"action":"start"}"#, false)?;
    assert_eq!(bad["failure"], "UNEXPECTED_SERVICE");
    f.deny(&["install"])?;
    f.deny(&["upgrade"])?;
    f.deny(&["rollback"])?;
    assert!(!f.root.join("private/mail-v2.sqlite").exists());
    Ok(())
}

#[test]
fn legacy_upgrade_and_rollback_preserve_history_and_custom_data() -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    let before = f.snapshot()?;
    f.ok(&["upgrade", "--check"])?;
    assert!(f.root.join("bin/mail.py").exists());
    assert!(!f.svc.exists());
    f.ok(&["upgrade"])?;
    assert_eq!(f.snapshot()?, before);
    assert!(!f.root.join("bin/mail.py").exists());
    assert!(f.root.join("bin/agent-mail").exists());
    assert!(!f.root.join("private/host-switch.json").exists());
    f.ok(&["rollback", "--check"])?;
    f.ok(&["rollback"])?;
    assert_eq!(f.snapshot()?, before);
    assert_eq!(fs::read(f.root.join("bin/previous.txt"))?, b"keep this\n");
    assert!(!f.root.join("bin/agent-mail").exists());
    f.deny(&["rollback"])?;
    Ok(())
}

#[test]
fn refuses_pending_work_swapped_files_locks_and_unsafe_rollback() -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    let lock = host::lock_file(&f.root.join("private/lock"), true)?;
    f.ok(&["upgrade", "--check"])?;
    f.deny(&["upgrade"])?;
    drop(lock);
    let request = f.root.join(format!("out/{}.json", host::new_id()));
    host::put(&request, b"{}")?;
    f.deny(&["upgrade", "--check"])?;
    fs::remove_file(request)?;
    let dir = f.root.join("private/desktop");
    host::mkdir(&dir)?;
    for tag in ["pending", "reply", "delete"] {
        let req = dir.join(format!("{tag}-a.json"));
        host::put(&req, b"{}")?;
        f.deny(&["upgrade", "--check"])?;
        fs::remove_file(req)?;
    }
    let db = db::connect(&f.root)?;
    let id = host::new_id();
    db.execute("INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest)
        VALUES(?1,'worker','test','test','https://example.invalid',60,120,'ready',?1)",[&id])?;
    for state in [
        "ready",
        "unverified",
        "preparing",
        "working",
        "closing",
        "unknown",
        "failed",
    ] {
        db.execute("UPDATE test_windows SET state=?", [state])?;
        f.deny(&["upgrade", "--check"])?;
    }
    db.execute("UPDATE test_windows SET state='closed'", [])?;
    drop(db);
    host::mkdir(&f.svc)?;
    std::os::unix::fs::symlink(f.root.join("route.json"), f.svc.join("start.command"))?;
    f.deny(&["upgrade"])?;
    assert!(f.root.join("bin/mail.py").exists());
    fs::remove_file(f.svc.join("start.command"))?;
    f.ok(&["upgrade"])?;
    let meta = host::read_json(&f.root.join("bin/.agent-mail.json"), 65536)?;
    let before = f
        .root
        .join("private/host-releases")
        .join(meta["previous"].as_str().unwrap())
        .join("before/bin/mail.py");
    host::put(&before, b"modified\n")?;
    f.deny(&["rollback", "--check"])?;
    assert!(f.root.join("bin/agent-mail").is_file());
    Ok(())
}

#[test]
fn forward_upgrade_keeps_verified_lineage_of_dormant_windows_without_replaying() -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    let record = f.grant()?;
    let grant = host::digest(&record);
    let id = host::new_id();
    let revision = "a".repeat(40);
    let db = db::connect(&f.root)?;
    db.execute("INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest)
        VALUES(?1,'worker',?2,?3,'https://example.invalid',60,120,'failed',?1)",[&id,&grant,&revision])?;
    db.execute(
        "INSERT INTO window_turns(job,root,action) VALUES(?1,?1,'open')",
        [&id],
    )?;
    db.execute("INSERT INTO source_pins VALUES(?,?)", [&id, &revision])?;
    db.execute(
        "INSERT INTO agent_runs(job,grant_id,depth,intent) VALUES(?,?,0,'deliver')",
        [&id, &grant],
    )?;
    db.execute(
        "INSERT INTO jobs(id,state,code) VALUES(?,'blocked','AGENT_INCOMPLETE')",
        [&id],
    )?;
    f.ok(&["upgrade", "--check"])?;
    db.execute("UPDATE test_windows SET cleanup_due=1", [])?;
    f.deny(&["upgrade", "--check"])?;
    db.execute(
        "UPDATE test_windows SET cleanup_due=0, state='unknown', grant_id='old'",
        [],
    )?;
    f.deny(&["upgrade", "--check"])?;
    db.execute("UPDATE test_windows SET grant_id=?", [&grant])?;
    db.execute("UPDATE jobs SET state='unknown', code='EXEC_UNCERTAIN'", [])?;
    drop(db);
    let before = f.snapshot()?;
    f.ok(&["upgrade", "--check"])?;
    f.ok(&["upgrade"])?;
    assert_eq!(before, f.snapshot()?);
    assert_eq!(
        host::read_json(&f.root.join("private/grants/worker.json"), 8192)?,
        record
    );
    let report = host::decode(&f.ok(&["doctor"])?.stdout)?;
    assert_eq!(report["outstanding_windows"], 1);
    assert_eq!(report["attention"], 1);
    f.deny(&["rollback"])?;
    Ok(())
}

#[test]
fn legacy_rollback_recognizes_prior_failures_but_rejects_changed_approvals_or_new_issues(
) -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    let grant = f.grant()?;
    let id = host::new_id();
    db::connect(&f.root)?.execute(
       "INSERT INTO jobs(id,state,code,seq,updated) VALUES(?,'failed','INTERRUPTED',8,'2026-01-03T00:01:02Z')",[&id])?;
    f.ok(&["upgrade"])?;
    f.ok(&["rollback", "--check"])?;
    let path = f.root.join("private/grants/worker.json");
    let mut changed = grant.clone();
    changed["generation"] = json!("c".repeat(64));
    host::write_json(&path, &changed)?;
    let err = f.deny(&["rollback", "--check"])?;
    assert_eq!(
        String::from_utf8_lossy(&err.stderr).lines().next().unwrap(),
        "GRANTS_OR_PLANS_REQUIRE_CURRENT_HOST"
    );
    assert_eq!(host::read_json(&path, 65536)?, changed);
    host::write_json(&path, &grant)?;
    let db = db::connect(&f.root)?;
    db.execute("UPDATE jobs SET seq=9 WHERE id=?", [&id])?;
    let err = f.deny(&["rollback", "--check"])?;
    assert_eq!(
        String::from_utf8_lossy(&err.stderr).lines().next().unwrap(),
        "RESOLVE_WORK_BEFORE_ROLLBACK"
    );
    db.execute("UPDATE jobs SET seq=8 WHERE id=?", [&id])?;
    drop(db);
    let response = f.ok(&["rollback"])?;
    assert!(String::from_utf8_lossy(&response.stdout).contains("old Python Host"));
    assert_eq!(host::read_json(&path, 65536)?, grant);
    assert_eq!(
        fs::read(f.root.join("bin/mail.py"))?,
        b"old release canary\n"
    );
    assert!(db::exists(
        &db::read(&f.root)?,
        "SELECT 1 FROM jobs WHERE id=? AND state='failed' AND seq=8",
        [&id]
    )?);
    Ok(())
}

#[test]
fn custom_launchers_invalid_apps_and_unknown_arguments_do_not_initialize_data() -> Result<()> {
    let f = Fixture::new()?;
    f.deny(&[
        "install",
        "--codex",
        "/usr/bin/true",
        "--app",
        "/usr/bin/true",
    ])?;
    f.deny(&["install", "--codex", "/usr/bin/true", "--check", "--check"])?;
    assert!(!f.root.exists() && !f.svc.exists());
    host::mkdir(&f.svc)?;
    host::put(&f.svc.join("start.command"), b"# operator launcher\n")?;
    let err = f.deny(&["install", "--codex", "/usr/bin/true", "--check"])?;
    assert_eq!(
        String::from_utf8_lossy(&err.stderr).lines().next().unwrap(),
        "CUSTOM_LAUNCHER_PRESERVED"
    );
    f.deny(&["install", "--codex", "/usr/bin/true"])?;
    assert!(!f.root.exists());
    assert_eq!(
        fs::read(f.svc.join("start.command"))?,
        b"# operator launcher\n"
    );
    Ok(())
}

#[test]
fn rollback_preserves_closed_reverse_assignment_and_waits_for_each_control_receipt() -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    f.ok(&["upgrade"])?;
    let h = host::mail::Host::open(&f.root, Default::default(), true)?;
    let work = host::workflow::assign(&h.db, "sample", "Review synthetic export")?;
    h.scan(false)?;
    let owner = host::sha("session");
    let payload = |action: &str, epoch: i64| json!({"action":action,"id":host::new_id(),"work":work,"latest":work,"epoch":epoch,"owner":owner});
    let submit = |r: &Value| {
        host::write_json(
            &f.root
                .join(format!("out/control-{}.json", r["id"].as_str().unwrap())),
            r,
        )
    };
    let doctor = || host::decode(&f.ok(&["doctor"])?.stdout);
    let claim = payload("claim", 1);
    submit(&claim)?;
    assert_eq!(doctor()?["pending_work_controls"], 1);
    assert_eq!(doctor()?["pending_assistance"], 1);
    f.deny(&["rollback", "--check"])?;
    h.scan(false)?;
    assert_eq!(doctor()?["pending_work_controls"], 0);
    let mut reply = payload("answer", 2);
    reply["note"] = json!("Checked the synthetic report");
    submit(&reply)?;
    h.scan(false)?;
    assert_eq!(doctor()?["pending_assistance"], 0);
    assert_eq!(doctor()?["pending_work_controls"], 0);
    drop(h);
    let path = f
        .root
        .join(format!("in/control-{}.json", reply["id"].as_str().unwrap()));
    let record = host::read_json(&path, 4096)?;
    assert_eq!(record["ok"], true);
    host::write_json(&path, &json!({"id":record["id"],"ok":false}))?;
    assert_eq!(
        doctor()?["pending_work_controls"],
        1,
        "a refusal cannot replace a recorded success"
    );
    f.deny(&["rollback", "--check"])?;
    fs::remove_file(&path)?;
    assert_eq!(doctor()?["pending_work_controls"], 1);
    f.deny(&["rollback", "--check"])?;
    assert!(!path.exists(), "diagnostics must never replay a control");
    host::write_json(&path, &record)?;
    f.ok(&["rollback", "--check"])?;
    let before = f.snapshot()?;
    f.ok(&["rollback"])?;
    assert_eq!(before, f.snapshot()?);
    let db = db::read(&f.root)?;
    assert_eq!(
        db::text(&db, "SELECT status FROM work_items WHERE id=?", [&work])?.as_deref(),
        Some("cell_replied")
    );
    assert_eq!(
        db::text(&db, "SELECT reply FROM host_messages WHERE id=?", [&work])?.as_deref(),
        Some("Checked the synthetic report")
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM work_control", [], |row| row
            .get::<_, usize>(0))?,
        2
    );
    Ok(())
}

#[test]
fn operator_can_only_stage_a_private_candidate_and_app_binds_the_exact_file() -> Result<()> {
    let f = Fixture::new()?;
    f.legacy()?;
    let old = f.grant()?;
    let token = host::digest(&old);
    let bind = json!({"action":"attach","grant":token,"target":"worker","confirm":true,
        "binding":{"alias":"checker","source":"login","executable":"/usr/bin/true"}});
    f.bridge(bind.to_string().as_bytes(), true)?;
    let snapshot = || f.bridge(br#"{"action":"snapshot"}"#, true);
    let before = snapshot()?;
    let prior = &before["grants"][0];
    let path = f.temp.path().join("sample checker");
    fs::copy("/usr/bin/false", &path)?;
    let args = ["stage-tool", "worker", "checker", path.to_str().unwrap()];
    let cmd = f.ok(&args)?;
    assert!(!String::from_utf8_lossy(&cmd.stdout).contains(path.to_str().unwrap()));
    let failure = f.deny(&args)?;
    let message = String::from_utf8_lossy(&failure.stderr);
    assert!(message.starts_with("CANDIDATE_EXISTS\n"));
    assert!(message.contains("Pending") && !message.contains(path.to_str().unwrap()));
    let proposed = snapshot()?;
    let card = &proposed["grants"][0];
    let candidate = &card["candidate"];
    assert_eq!(prior["id"], card["id"]);
    assert_eq!(prior["bindings"], card["bindings"]);
    assert_eq!(candidate["sha256"], host::sha(fs::read(&path)?));
    assert_ne!(candidate["identity"], candidate["original"]);
    assert!(fs::read_dir(f.root.join("in"))?.next().is_none());
    assert!(fs::read_dir(f.root.join("out"))?.next().is_none());
    let decision = json!({"action":"replace_tool","target":"worker","grant":prior["id"],
        "alias":"checker","candidate":candidate["id"],"confirm":true});
    f.bridge(decision.to_string().as_bytes(), true)?;
    let snapshot = snapshot()?;
    let actual = &snapshot["grants"][0];
    assert_ne!(prior["id"], actual["id"]);
    assert_eq!(actual["bindings"][0]["executable"], json!(path));
    assert!(actual.get("candidate").is_none());
    assert_eq!(
        f.bridge(decision.to_string().as_bytes(), false)?["failure"],
        "STALE"
    );
    Ok(())
}
