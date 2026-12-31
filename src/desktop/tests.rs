//! Operator fixtures. These tests never launch a real Agent, prompt for
//! credentials, or change launchd, project state or the user's source tree.
use super::*;

struct Mail {
    _holder: tempfile::TempDir,
    root: PathBuf,
}

impl Mail {
    fn new() -> Result<Self> {
        let t = crate::scratch()?;
        let root = t.path().join("Synthetic mailbox");
        crate::init(&root)?;
        crate::write_json(
            &root.join("route.json"),
            &json!({
                "binary":"/usr/bin/true","targets":{"hidden":{"handler":"text-only"}},"hourly_limit":3
            }),
        )?;
        Ok(Self { _holder: t, root })
    }
    fn db(&self) -> Result<Connection> {
        crate::db::connect(&self.root)
    }
    fn call(&self, v: Value) -> Result<Value> {
        bridge::wire(&self.root, serde_json::to_vec(&v)?.as_slice())
    }
    fn snapshot(&self) -> Result<Value> {
        self.call(json!({"action":"snapshot"}))
    }
    fn enqueue(&self, id: &str, state: &str, code: &str) -> Result<()> {
        let db = self.db()?;
        let stamp = "2026-01-15T00:01:02Z";
        let req = json!({"id":id,"target":"worker","task":format!("delegate:{}:deliver","a".repeat(64)),
            "context":["Check a synthetic handoff","Verify the outcome"]});
        db.execute(
            "INSERT INTO jobs(id,request,seq,state,code,updated) VALUES (?,?,4,?,?,?)",
            [id, &req.to_string(), state, code, stamp],
        )?;
        db.execute("INSERT INTO deliveries(id,job) VALUES(?1,?1)", [id])?;
        db.execute(
            "INSERT INTO events VALUES(?,1,'accepted','ACCEPTED',?)",
            [id, stamp],
        )?;
        db.execute(
            "INSERT INTO events VALUES(?,4,?,?,?)",
            [id, state, code, stamp],
        )?;
        db.execute(
            "INSERT INTO agent_runs(job,grant_id,depth,intent) VALUES(?,?,0,'deliver')",
            [id, &"a".repeat(64)],
        )?;
        crate::workflow::attach(&db, &req, None, "initial")?;
        crate::workflow::transition(&db, id, state, code, stamp)?;
        Ok(())
    }
    fn grant(&self) -> Result<Value> {
        let dir = self.root.join("private/grants");
        crate::mkdir(&dir)?;
        let record = json!({"generation":"b".repeat(64),"config":{
            "target":"worker","project":"sample","runtime":"host-cli","scope":"deliver","brief":"Test only",
            "input":"git","share":"cell","report":true,"staging":true,"repository":"https://github.com/example/repo.git",
            "ref":"refs/heads/main","preview_domain":"preview.invalid",
            "desktop":{"review":"ask","mcp":false,"bindings":[]},
            "window":{"minutes":60,"max_minutes":120}
        }});
        crate::write_json(&dir.join("worker.json"), &record)?;
        Ok(record)
    }
}

#[test]
fn unused_snapshot_diagnosis_and_status_do_not_create_history() -> Result<()> {
    let m = Mail::new()?;
    let snap = m.snapshot()?;
    assert_eq!(snap["online"], false);
    assert_eq!(snap["integrated"], true);
    for k in ["jobs", "grants", "pending", "windows"] {
        assert_eq!(snap[k], json!([]));
    }
    assert_eq!(snap["codex"]["defaults"]["minutes"], 120);
    assert_eq!(snap["codex"]["defaults"]["hourly"], 3);
    let doctor = monitor::report(&m.root)?;
    assert_eq!(doctor["state"], "stopped");
    assert_eq!(doctor["history"], "new");
    assert_eq!(doctor["worker_lock"], "free");
    assert_eq!(doctor["standing_grants"], 0);
    assert_eq!(doctor["outstanding_windows"], 0);
    assert!(monitor::rows(&m.root, None)?.is_empty());
    assert_eq!(fs::read_dir(m.root.join("private"))?.count(), 0);
    assert!(!doctor.to_string().contains("hidden"));
    assert!(!doctor.to_string().contains("/usr/bin"));
    let lock = crate::lock_file(&m.root.join("private/lock"), true)?;
    assert_eq!(monitor::report(&m.root)?["worker_lock"], "held");
    assert_eq!(m.snapshot()?["online"], true);
    drop(lock);
    assert_eq!(m.snapshot()?["online"], false);
    Ok(())
}

#[test]
fn bridge_rejects_bad_frames_links_and_fake_launchers() -> Result<()> {
    let m = Mail::new()?;
    for bytes in [
        b"{".to_vec(),
        b"[]".to_vec(),
        br#"{"action":"snapshot","action":"snapshot"}"#.to_vec(),
        br#"{"action":"snapshot","x":{"k":1,"k":2}}"#.to_vec(),
        br#"{"action":"snapshot"}{}"#.to_vec(),
        vec![32u8; 131073],
    ] {
        assert!(bridge::wire(&m.root, bytes.as_slice()).is_err());
    }
    for value in [
        json!({"action":"invalid","token":"synthetic"}),
        json!({"action":"detail","id":"../illegal"}),
        json!({"action":"detail","id":crate::new_id()}),
        json!({"action":"start"}),
        json!({"action":"stop"}),
    ] {
        assert!(m.call(value).is_err());
    }
    let link = m.root.parent().unwrap().join("link");
    std::os::unix::fs::symlink(&m.root, &link)?;
    assert!(bridge::wire(&link, &br#"{"action":"snapshot"}"#[..]).is_err());
    assert!(!m.root.join("private/lock").exists());
    Ok(())
}

#[test]
fn delivery_evidence_checks_digests_and_keeps_context_and_history() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "blocked", "AGENT_INCOMPLETE")?;
    let db = m.db()?;
    let step = json!({"action":"verify","program":"exit 1","program_sha256":sha("exit 1"),"output":"diagnostic","exit":1});
    let files = json!({"result.txt":"partial data"});
    let report = json!({"job":id,"partial":true,"partial_returned":crate::digest(&files),"steps":[step],
        "deployment":{"status":200,"tls_verified":true,"ports_closed":true,"removed":true,"private":"must not appear"}});
    let receipt = json!({"summary":"Verification incomplete","trace":"a".repeat(64),"report":crate::digest(&report),
        "project":"earlier","runtime":"host-cli","revision":"b".repeat(40)});
    let report_path = m.root.join(format!("in/report-{id}.json"));
    let files_path = m.root.join(format!("in/delivery-{id}.json"));
    crate::write_json(&report_path, &report)?;
    crate::write_json(&files_path, &files)?;
    db.execute(
        "UPDATE jobs SET result=? WHERE id=?",
        [&receipt.to_string(), &id],
    )?;
    db.execute(
        "INSERT INTO source_pins VALUES(?,?)",
        [&id, &"b".repeat(40)],
    )?;
    db.execute(
        "INSERT INTO agent_checks VALUES (?,1,'verify',?,1,?,0)",
        [&id, &sha("exit 1"), &sha("diagnostic")],
    )?;
    db.execute(
        "INSERT INTO codex_usage VALUES(?,?)",
        [&id, &json!({"total":92,"model":"synthetic"}).to_string()],
    )?;
    let item = &m.snapshot()?["jobs"][0];
    assert_eq!(item["id"], id);
    assert_eq!(item["goal"], "Check a synthetic handoff");
    assert_eq!(item["steps"], 1);
    assert_eq!(item["errors"], 1);
    assert_eq!(item["report"], true);
    assert_eq!(item["delivery"], false);
    assert_eq!(item["project"], "earlier");
    assert_eq!(item["revision"], "b".repeat(40));
    assert_eq!(item["work"]["turns"], 1);
    let req = json!({"action":"detail","id":id});
    let d = m.call(req.clone())?;
    assert_eq!(d["context"], json!(["Verify the outcome"]));
    assert_eq!(d["events"][1]["code"], "AGENT_INCOMPLETE");
    assert_eq!(d["steps"][0]["digest"], step["program_sha256"]);
    assert_eq!(d["grant_id"], "a".repeat(64));
    assert_eq!(d["codex"]["total"], 92);
    assert_eq!(d["attachment"]["files"][0]["preview"], "partial data");
    assert_eq!(d["attachment"]["partial"], true);
    assert_eq!(d["attachment"]["verified"], true);
    assert!(d["deployment"]
        .as_array()
        .unwrap()
        .contains(&json!("status = 200")));
    assert!(!d.to_string().contains("must not appear"));
    crate::put(&files_path, b"{}")?;
    let changed = m.call(req.clone())?;
    assert_eq!(changed["steps"], d["steps"]);
    assert_eq!(changed["attachment"]["verified"], false);
    assert_eq!(changed["attachment"]["files"], json!([]));
    crate::put(&report_path, b"{}")?;
    assert!(m.call(req.clone()).is_err());
    fs::remove_file(report_path)?;
    assert!(m.call(req).is_err());
    Ok(())
}

#[test]
fn on_hold_jobs_never_claim_delivery_and_app_history_survives_old_tables() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "running", "HOST_CLI_WORKING")?;
    m.db()?.execute_batch("DROP TABLE source_pins; DROP TABLE agent_checks; DROP TABLE test_windows; DROP TABLE work_jobs; DROP TABLE work_items;")?;
    let row = &m.snapshot()?["jobs"][0];
    assert_eq!(row["revision"], "");
    assert_eq!(row["steps"], 0);
    assert_eq!(row["delivery"], false);
    assert_eq!(row["report"], false);
    assert!(row["work"].is_null());
    let d = m.call(json!({"action":"detail","id":id}))?;
    assert_eq!(d["steps"], json!([]));
    Ok(())
}

#[test]
fn counts_pending_missing_unknown_without_exposing_or_changing_data() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    let pending = m.root.join(format!("out/{id}.json"));
    crate::put(&pending, b"{}")?;
    assert_eq!(monitor::report(&m.root)?["pending_files"], 1);
    assert_eq!(monitor::rows(&m.root, None)?[0]["state"], "unreadable");
    m.enqueue(&id, "unknown", "EXEC_UNCERTAIN")?;
    let report = monitor::report(&m.root)?;
    assert_eq!(report["pending_files"], 0);
    assert_eq!(report["attention"], 1);
    assert_eq!(report["missing_receipts"], 1);
    assert_eq!(report["jobs"]["unknown"], 1);
    let body = report.to_string();
    assert!(!body.contains(&id) && !body.contains("synthetic") && !body.contains("hidden"));
    assert!(!m.root.join(format!("in/{id}.json")).exists());
    let db = m.db()?;
    db.execute("INSERT INTO rejected VALUES(?,'ID_CONFLICT')", [&id])?;
    let rows = monitor::rows(&m.root, Some(&id))?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["code"], "ID_CONFLICT");
    assert_eq!(rows[1]["code"], "EXEC_UNCERTAIN");
    assert_eq!(rows[1]["events"][1]["seq"], 4);
    assert!(!json!(rows).to_string().contains("synthetic handoff"));
    crate::db::enroll(&m.root, &db)?;
    drop(db);
    fs::remove_file(m.root.join(PRIVATE_DB))?;
    assert_eq!(
        monitor::report(&m.root).unwrap_err().to_string(),
        "HISTORY_MISSING"
    );
    assert!(!m.root.join(PRIVATE_DB).exists());
    Ok(())
}

#[test]
fn resource_accountability_does_not_depend_on_job_or_turn() -> Result<()> {
    let m = Mail::new()?;
    let db = m.db()?;
    let id = crate::new_id();
    db.execute("INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest,expires_at)
        VALUES(?1,'worker','test','test','https://example.invalid',60,120,'ready',?1,'9999-12-31T23:59:59Z')",[&id])?;
    let r = monitor::report(&m.root)?;
    assert_eq!(r["outstanding_windows"], 1);
    assert_eq!(r["cleanup_windows"], 0);
    for state in [
        "closing",
        "failed",
        "unknown",
        "closed",
        "released_unverified",
    ] {
        db.execute("UPDATE test_windows SET state=?,expires_at=NULL", [state])?;
        let r = monitor::report(&m.root)?;
        let n = if matches!(state, "closed" | "released_unverified") {
            0
        } else {
            1
        };
        assert_eq!(r["outstanding_windows"], n);
        assert_eq!(r["cleanup_windows"], n);
    }
    db.execute(
        "UPDATE test_windows SET state='ready', expires_at='2000-01-01T00:00:00Z'",
        [],
    )?;
    assert_eq!(monitor::report(&m.root)?["cleanup_windows"], 1);
    Ok(())
}

#[test]
fn preferences_pin_the_exact_project_and_never_grant_a_tool() -> Result<()> {
    let m = Mail::new()?;
    let record = m.grant()?;
    let grant = crate::digest(&record);
    let snap = m.snapshot()?;
    let entry = &snap["grants"][0];
    assert_eq!(entry["id"], grant);
    assert_eq!(entry["project"], "sample");
    assert_eq!(entry["domain"], "preview.invalid");
    assert_eq!(entry["window"]["minutes"], 60);
    assert_eq!(entry["review"], "ask");
    assert_eq!(entry["bindings"], json!([]));
    let before = read(&m.root.join("private/grants/worker.json"), 8192)?;
    m.call(
        json!({"action":"preferences","values":{"model":"demo","effort":"high","accept":true}}),
    )?;
    let mut args =
        json!({"action":"preferences","values":{"effort":"low"},"target":"worker","grant":"wrong"});
    assert!(m.call(args.clone()).is_err());
    args["grant"] = json!(grant);
    m.call(args.clone())?;
    assert_eq!(
        m.snapshot()?["codex"]["projects"]["worker"]["effort"],
        "low"
    );
    args["values"] = json!({"hourly":2500});
    assert!(m.call(args.clone()).is_err());
    args["values"] = json!({});
    m.call(args)?;
    let snapshot = m.snapshot()?;
    assert!(snapshot["codex"]["projects"].get("worker").is_none());
    assert_eq!(snapshot["codex"]["global"]["model"], "demo");
    assert_eq!(
        read(&m.root.join("private/grants/worker.json"), 8192)?,
        before
    );
    Ok(())
}

#[test]
fn stale_cancel_and_product_decision_cannot_advance_another_job() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "needs_decision", "ROADMAP_REQUIRED")?;
    for (seq, v) in [(4, ""), (4, "two\nlines"), (5, "ok")] {
        assert!(m
            .call(json!({"action":"resolve","id":id,"seq":seq,"choice":v}))
            .is_err());
    }
    let resolve = json!({"action":"resolve","id":id,"seq":4,"choice":"Choice B"});
    m.call(resolve.clone())?;
    assert!(m.call(resolve).is_err());
    let other = crate::new_id();
    m.enqueue(&other, "accepted", "AWAITING_APPROVAL")?;
    for (seq, confirm) in [(4, false), (3, true)] {
        assert!(m
            .call(json!({"action":"cancel","id":other,"seq":seq,"confirm":confirm}))
            .is_err());
    }
    m.call(json!({"action":"cancel","id":other,"seq":4,"confirm":true}))?;
    assert_eq!(
        crate::db::text(&m.db()?, "SELECT job FROM cancel", [])?,
        Some(other)
    );
    Ok(())
}

#[test]
fn exhausted_work_requires_one_explicit_budget_authorization() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "needs_decision", "BUDGET_REQUIRED")?;
    let db = m.db()?;
    db.execute("UPDATE work_items SET spent=7200", [])?;
    let work = &m.snapshot()?["jobs"][0]["work"];
    assert_eq!(work["status"], "budget");
    assert_eq!(work["budget"], 7200);
    assert_eq!(work["spent"], 7200);
    let mut resolve = json!({"action":"resolve","id":id,"seq":4,"choice":"7200"});
    assert!(m.call(resolve.clone()).is_err());
    resolve["confirm"] = json!(true);
    resolve["choice"] = json!("720000");
    assert!(m.call(resolve.clone()).is_err());
    resolve["choice"] = json!("1800");
    m.call(resolve.clone())?;
    assert!(m.call(resolve).is_err());
    let work = &m.snapshot()?["jobs"][0]["work"];
    assert_eq!(work["spent"], 7200);
    assert_eq!(work["budget"], 9000);
    assert_eq!(work["goal"], "Check a synthetic handoff");
    Ok(())
}

#[test]
fn probe_verifies_current_protocol_grants_and_work_without_submitting_tasks() -> Result<()> {
    let m = Mail::new()?;
    m.grant()?;
    let root = m.root.clone();
    let worker = std::thread::spawn(move || -> Result<()> {
        let db = crate::db::connect(&root)?;
        let route = crate::route(&root)?;
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            if fs::read_dir(root.join("out"))?.next().is_some() {
                crate::discovery::poll(&root, &db, &route, false)?;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    });
    let r = service::probe(&m.root);
    worker.join().unwrap()?;
    let r = r?;
    assert_eq!(r["selected"], 6);
    assert_eq!(r["work"]["bidirectional"], true);
    assert_eq!(r["grants"][0]["project"], "sample");
    assert!(!r.to_string().contains("repo.git"));
    assert_eq!(fs::read_dir(m.root.join("out"))?.count(), 0);
    assert!(!crate::db::exists(
        &m.db()?,
        "SELECT 1 FROM jobs LIMIT 1",
        []
    )?);
    Ok(())
}

// Exercise the exact shape emitted for a real pending operation, including
// the case in which the user interrupts the approval and returns later.
fn review_fixture() -> Result<(crate::consent::fixture::Fixture, Value, Value)> {
    let mut f = crate::consent::fixture::Fixture::new(true)?;
    f.add_tool("checker", "login", "exit 0")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let item = f.ask("open")?;
    crate::write_json(&f.root.join("route.json"), &f.route)?;
    let snapshot = bridge::wire(&f.root, br#"{"action":"snapshot"}"#.as_slice())?;
    assert_eq!(snapshot["pending"].as_array().unwrap().len(), 1);
    assert_eq!(snapshot["pending"][0], item);
    assert_eq!(snapshot["pending"][0]["grant"], snapshot["grants"][0]["id"]);
    Ok((f, item, snapshot))
}

#[test]
fn pending_window_tool_is_part_of_the_single_review() -> Result<()> {
    let (f, item, snapshot) = review_fixture()?;
    assert_eq!(item["required_tools"], json!(["checker"]));
    assert_eq!(
        snapshot["grants"][0]["window_checks"],
        item["required_tools"]
    );
    let mut answer = crate::consent::fixture::approve_window(&item);
    answer["tools"] = json!([]);
    assert!(bridge::wire(&f.root, answer.to_string().as_bytes()).is_err());
    assert_eq!(f.verify()?, None);
    let response = crate::consent::fixture::approve_window(&item).to_string();
    bridge::wire(&f.root, response.as_bytes())?;
    assert_eq!(f.verify()?, Some(true));
    assert!(bridge::wire(&f.root, response.as_bytes()).is_err());
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "Requires the detached SwiftUI test binary in AGENT_MAIL_WINDOW_TEST"]
fn swift_approval_and_denial_round_trip() -> Result<()> {
    let fixture = std::env::var_os("AGENT_MAIL_WINDOW_TEST").context("BUILD_WINDOW_TEST")?;
    let swift = |root: &Path, snapshot: &Value, action: &str| -> Result<Vec<u8>> {
        let mut child = Command::new(&fixture)
            .current_dir(root)
            .args(["--synthetic-snapshot", action])
            .env_clear()
            .env("HOME", root)
            .env("PATH", "/usr/bin:/bin")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        child
            .stdin
            .take()
            .unwrap()
            .write_all(&serde_json::to_vec(&snapshot)?)?;
        let output = child.wait_with_output()?;
        assert!(output.status.success());
        Ok(output.stdout)
    };
    for (action, allow) in [("deny", false), ("approve", true)] {
        let (f, _, snapshot) = review_fixture()?;
        let bytes = swift(&f.root, &snapshot, action)?;
        bridge::wire(&f.root, bytes.as_slice())?;
        assert_eq!(f.verify()?, Some(allow));
    }
    let m = Mail::new()?;
    let db = m.db()?;
    let id = crate::workflow::assign(&db, "cell", "Check custody")?;
    let stamp = crate::now();
    let inspect = || crate::decode(&swift(&m.root, &m.snapshot()?, "custody")?);
    let mut last = inspect()?;
    assert_eq!(last["caption"], "Waiting for DSH");
    assert_eq!(last["waiting"], true);
    assert_eq!(last["claimed"], false);
    for epoch in 1..=2 {
        let owner = sha(format!("synthetic {epoch}"));
        let claim = json!({"id":crate::new_id(),"action":"claim","latest":id,"work":id,"epoch":epoch,"owner":owner});
        assert_eq!(crate::workflow::control(&db, &claim)?["ok"], true);
        db.execute(
            "UPDATE work_items SET updated=?1 WHERE id=?2",
            [&stamp, &id],
        )?;
        let next = inspect()?;
        assert_eq!(next["caption"], "Claimed by DSH");
        assert_eq!(next["claimed"], true);
        assert_eq!(next["epoch"], epoch + 1);
        assert_ne!(next["cache"], last["cache"]);
        assert!(!next.to_string().contains(&owner));
        last = next;
    }
    let answer = json!({"id":crate::new_id(),"action":"answer","latest":id,"work":id,"epoch":3,"owner":sha("synthetic 2"),"note":"Verified"});
    assert_eq!(crate::workflow::control(&db, &answer)?["ok"], true);
    let after = inspect()?;
    assert_eq!(after["caption"], "DSH replied");
    assert_eq!(after["waiting"], false);
    // Test the actual Swift button callbacks against a pending proposal.
    // An active window removes the approve button. Neither the stale
    // proposal nor a second click can ever apply to a new grant.
    let mut f = crate::consent::fixture::Fixture::new(true)?;
    crate::write_json(&f.root.join("route.json"), &f.route)?;
    f.add_tool("checker", "login", "exit 42")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let program = f.root.join("replacement checker");
    crate::consent::fixture::script(&program, "exit 0")?;
    let stage = json!({"action":"stage_tool","target":"ops","alias":"checker","grant":f.token,"executable":program});
    let snapshot = || bridge::wire(&f.root, br#"{"action":"snapshot"}"#.as_slice());
    f.cmd(&stage)?;
    let before = snapshot()?;
    let discard = swift(&f.root, &before, "keep-tool")?;
    bridge::wire(&f.root, discard.as_slice())?;
    assert!(snapshot()?["grants"][0]["candidate"].is_null());
    assert_eq!(snapshot()?["grants"][0]["id"], f.token);
    f.cmd(&stage)?;
    f.create("open")?;
    f.status("ready")?;
    let active = bridge::wire(&f.root, br#"{"action":"snapshot"}"#.as_slice())?;
    assert_eq!(
        crate::decode(&swift(&f.root, &active, "blocked-tool")?)?,
        json!({"blocked":true})
    );
    f.status("closed")?;
    let open = bridge::wire(&f.root, br#"{"action":"snapshot"}"#.as_slice())?;
    let bytes = swift(&f.root, &open, "new-tool")?;
    let msg = crate::decode(&bytes)?;
    assert_eq!(msg["action"], "replace_tool");
    assert_eq!(msg["confirm"], true);
    assert!(msg.get("executable").is_none());
    bridge::wire(&f.root, bytes.as_slice())?;
    assert!(bridge::wire(&f.root, bytes.as_slice()).is_err());
    let after = bridge::wire(&f.root, br#"{"action":"snapshot"}"#.as_slice())?;
    let grant = &after["grants"][0];
    assert_ne!(grant["id"], f.token);
    assert_eq!(grant["bindings"][0]["executable"], json!(program));
    assert_eq!(grant["window_checks"], json!(["checker"]));
    assert!(grant["candidate"].is_null());

    // Round-trip an unverified release through the real SwiftUI WindowRelease
    // card for a previously-ready window whose close ended in `unknown`.
    let mut r = crate::consent::fixture::Fixture::new(true)?;
    crate::write_json(&r.root.join("route.json"), &r.route)?;
    r.add_tool("checker", "login", "exit 1")?;
    r.scope(&["checker"], &["checker"], &[])?;
    let p = r.ask("open")?;
    r.cmd(&crate::consent::fixture::approve_window(&p))?;
    assert_eq!(r.verify()?, Some(true));
    r.run()?;
    r.status("ready")?;
    let open_id = r.id().to_owned();
    let close_id = r.create("close")?;
    assert_eq!(r.verify()?, Some(true));
    r.run()?;
    r.db.execute(
        "UPDATE jobs SET state='unknown',code='EXEC_UNCERTAIN',result=NULL WHERE id=?",
        [&close_id],
    )?;
    crate::windows::transition(&r.db, &close_id, "unknown", "EXEC_UNCERTAIN")?;
    let stalled = bridge::wire(&r.root, br#"{"action":"snapshot"}"#.as_slice())?;
    assert_eq!(stalled["windows"][0]["state"], "unknown");
    assert_eq!(stalled["windows"][0]["was_ready"], true);
    let release_bytes = swift(&r.root, &stalled, "release")?;
    bridge::wire(&r.root, release_bytes.as_slice())?;
    let released = bridge::wire(&r.root, br#"{"action":"snapshot"}"#.as_slice())?;
    assert!(released["windows"].as_array().unwrap().is_empty());
    let detail = bridge::wire(
        &r.root,
        json!({"action":"detail","id":close_id}).to_string().as_bytes(),
    )?;
    assert_eq!(detail["released_unverified"], true);
    assert!(detail["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["code"] == "WINDOW_RELEASED_UNVERIFIED"));
    let _ = open_id;

    // Round-trip a production change approval and denial through the real SwiftUI card.
    for (action, expected) in [("deny", false), ("approve", true)] {
        let p = crate::consent::fixture::Fixture::new(false)?;
        crate::write_json(&p.root.join("route.json"), &p.route)?;
        let repo = p.root.join("prod-repo");
        fs::create_dir_all(&repo)?;
        p.cmd(&json!({
            "action":"register","confirm":true,"name":"prod-ops","project":"sample",
            "ref":"refs/heads/main","repository":repo,"tracking":false,"share":true,
            "scope":"deliver","level":"production","review":"ask",
            "brief":"Controlled production maintenance."
        }))?;
        let mut token = crate::digest(&crate::grants::records(&p.root, &p.route)?["prod-ops"]);
        let cli = p.root.join("prod-cli");
        crate::consent::fixture::script(&cli, "exit 0")?;
        p.cmd(&json!({
            "action":"attach","target":"prod-ops","grant":token,"confirm":true,
            "binding":{"alias":"deploy","source":"login","variable":"","reference":"","executable":cli}
        }))?;
        let record = crate::grants::records(&p.root, &p.route)?["prod-ops"].clone();
        token = crate::digest(&record);
        let cfg = record["config"].clone();
        let job_id = crate::new_id();
        let rev = p.meta["revision"].as_str().unwrap();
        let req = json!({
            "v":2,"id":job_id,"target":"prod-ops",
            "task":format!("delegate:{token}:deliver:{rev}"),
            "context":["Deploy pinned production commit"],
            "created_at":crate::now(),"expires_at":crate::after(&crate::now(), 600)?
        });
        p.db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','AWAITING_APPROVAL',1,?)",
            rusqlite::params![job_id, req.to_string(), crate::now()],
        )?;
        let data = json!({"intent":"deliver","task":"Deploy pinned production commit","context":[]});
        assert_eq!(
            crate::consent::preflight(&p.root, &p.db, &req, &token, &cfg, &data, &p.meta)?,
            None
        );
        let snap = bridge::wire(&p.root, br#"{"action":"snapshot"}"#.as_slice())?;
        let bytes = swift(&p.root, &snap, action)?;
        bridge::wire(&p.root, bytes.as_slice())?;
        assert_eq!(
            crate::consent::preflight(&p.root, &p.db, &req, &token, &cfg, &data, &p.meta)?,
            Some(expected)
        );
    }
    Ok(())
}

#[test]
fn reverse_assignment_claim_and_reply_are_visible_without_model_or_task_privileges() -> Result<()> {
    let m = Mail::new()?;
    let db = m.db()?;
    let id = crate::workflow::assign(&db, "cell", "Check the synthetic project")?;
    let snapshot = m.snapshot()?;
    let row = &snapshot["jobs"][0];
    assert_eq!(row["host_request"], true);
    assert_eq!(row["state"], "assigned");
    assert_eq!(row["work"]["goal"], "Check the synthetic project");
    assert_eq!(snapshot["pending"], json!([]));
    assert_eq!(monitor::report(&m.root)?["pending_assistance"], 1);
    let status = monitor::rows(&m.root, Some(&id))?;
    assert_eq!(status[0]["code"], "HOST_DELEGATED");
    assert!(!json!(status).to_string().contains("synthetic"));
    let owner = sha("recipient");
    let claim = json!({"id":crate::new_id(),"action":"claim","latest":id,"work":id,"epoch":1,"owner":owner});
    assert_eq!(crate::workflow::control(&db, &claim)?["ok"], true);
    let answer = json!({"id":crate::new_id(),"action":"answer","latest":id,"work":id,"epoch":2,"owner":owner,"note":"Review complete"});
    assert_eq!(crate::workflow::control(&db, &answer)?["ok"], true);
    assert_eq!(monitor::report(&m.root)?["pending_assistance"], 0);
    let after = m.snapshot()?;
    assert_eq!(after["jobs"][0]["summary"], "Review complete");
    assert_eq!(after["jobs"][0]["code"], "CELL_REPLIED");
    let d = m.call(json!({"action":"detail","id":id}))?;
    assert_eq!(d["events"][0]["code"], "HOST_DELEGATED");
    assert_eq!(d["events"][1]["code"], "OWNER_TRANSFERRED");
    assert_eq!(d["events"][2]["code"], "CELL_REPLIED");
    assert!(!d.to_string().contains(&owner));
    assert!(!crate::db::exists(&db, "SELECT 1 FROM jobs", [])?);
    Ok(())
}

#[test]
fn signoff_updates_work_without_rewriting_host_result_or_exporting_private_errors() -> Result<()> {
    for (action, result) in [
        ("accept", "accepted_result"),
        ("changes", "changes_requested"),
    ] {
        let m = Mail::new()?;
        let db = m.db()?;
        let id = crate::new_id();
        m.enqueue(&id, "completed", "AGENT_EXECUTED")?;
        assert_eq!(m.snapshot()?["jobs"][0]["work"]["status"], "review");
        let owner = sha("sample session");
        let claim = json!({"id":crate::new_id(),"action":"claim","latest":id,"work":id,"epoch":1,"owner":owner});
        assert_eq!(crate::workflow::control(&db, &claim)?["ok"], true);
        let feedback = json!({"id":crate::new_id(),"action":action,"latest":id,"work":id,"epoch":2,
            "owner":owner,"note":"Reviewed sample"});
        assert_eq!(crate::workflow::control(&db, &feedback)?["ok"], true);
        let after = m.snapshot()?;
        assert_eq!(after["jobs"][0]["state"], "completed");
        assert_eq!(after["jobs"][0]["work"]["status"], result);
        db.execute("INSERT INTO phase_faults VALUES(?1,4,'dispatch','IO_5',?2),(?1,5,'unexpected','private error with input',?2)",
             [&id,&crate::now()])?;
        let detail = m.call(json!({"action":"detail","id":id}))?;
        let events = detail["events"].as_array().unwrap();
        assert!(events
            .iter()
            .any(|e| e["code"] == result && e["note"] == "Reviewed sample"));
        assert!(events
            .iter()
            .any(|e| e["code"] == "HOST_PHASE_FAULT" && e["note"] == "dispatch · IO_5"));
        assert!(!detail.to_string().contains("private error"));
    }
    Ok(())
}

#[test]
fn runtime_receipts_only_show_verified_commands_and_no_thread_identity() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "completed", "AGENT_EXECUTED")?;
    let db = m.db()?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS runtime_attempts(
        job TEXT NOT NULL,generation INTEGER NOT NULL,work_id TEXT NOT NULL,phase TEXT NOT NULL,
        reason TEXT,stamp TEXT NOT NULL,PRIMARY KEY(job,generation));
        CREATE TABLE IF NOT EXISTS runtime_receipts(
        job TEXT NOT NULL,generation INTEGER NOT NULL,work_id TEXT NOT NULL,snapshot TEXT,
        receipt TEXT NOT NULL,receipt_digest TEXT NOT NULL,PRIMARY KEY(job,generation));",
    )?;
    db.execute(
        "INSERT INTO runtime_attempts VALUES(?1,4,?1,'settled','done',?2)",
        [&id, &crate::now()],
    )?;
    let details = || m.call(json!({"action":"detail","id":id}));
    assert_eq!(details()?["events"][2]["code"], "RUNTIME_UNCERTAIN");
    let program = sha("run");
    let output = sha("verified");
    db.execute(
        "INSERT INTO agent_checks VALUES(?1,1,'verify',?2,0,?3,1)",
        [&id, &program, &output],
    )?;
    let receipt = json!({"outcome":"done","verified":true,"commands":1,"last_step_seq":1,
        "trace":crate::digest(&json!([["verify",program,0,output,true]])),"summary":"not in timeline"});
    db.execute(
        "INSERT INTO runtime_receipts VALUES(?1,4,?1,NULL,?2,?3)",
        [
            &id,
            &receipt.to_string(),
            &crate::digest(&json!([id, 4, id, receipt])),
        ],
    )?;
    let d = details()?;
    assert_eq!(d["events"][2]["code"], "RUNTIME_TRACE_VERIFIED");
    assert_eq!(d["events"][2]["generation"], 4);
    assert!(!d.to_string().contains("not in timeline"));
    db.execute("UPDATE agent_checks SET exit=1 WHERE job=?", [&id])?;
    assert_eq!(details()?["events"][2]["code"], "RUNTIME_UNCERTAIN");
    Ok(())
}

#[test]
fn one_broken_grant_is_visible_without_masking_valid_approvals_or_leaking_file_contents(
) -> Result<()> {
    let m = Mail::new()?;
    m.grant()?;
    let dir = m.root.join("private/grants");
    crate::write_json(
        &dir.join("broken.json"),
        &json!({"config":"must-never-appear-in-diagnostics"}),
    )?;
    crate::write_json(&dir.join("Private name.json"), &json!({"generation":"bad"}))?;
    let snap = m.snapshot()?;
    let doctor = monitor::report(&m.root)?;
    assert_eq!(snap["grant_issues"], doctor["grant_issues"]);
    assert_eq!(
        doctor["grant_issues"],
        json!([
            {"target":"?","code":"GRANT_FORMAT"},{"target":"broken","code":"GRANT_FORMAT"}
        ])
    );
    assert_eq!(doctor["attention"], 2);
    assert_eq!(doctor["standing_grants"], 1);
    assert_eq!(snap["grants"][0]["target"], "worker");
    for d in [snap, doctor] {
        let text = d.to_string();
        ensure!(!text.contains("Private name") && !text.contains("must-never-appear"));
    }
    Ok(())
}

#[test]
fn waiting_on_cell_never_falls_behind_the_visible_history_limit() -> Result<()> {
    let m = Mail::new()?;
    let id = crate::new_id();
    m.enqueue(&id, "blocked", "CELL_INPUT_REQUIRED")?;
    let db = m.db()?;
    db.execute_batch("WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<=300)
        INSERT INTO jobs(id,request,seq,state,code,updated)
        SELECT printf('10000000-0000-4000-8000-%012d',i),'{\"target\":\"sample\",\"task\":\"fixture\"}',2,'completed','ANSWER','2026-02-01T00:00:00Z' FROM n")?;
    assert_eq!(monitor::report(&m.root)?["awaiting_cell"], 1);
    assert_eq!(m.snapshot()?["jobs"][0]["id"], id);
    Ok(())
}

#[test]
fn rapid_handoffs_expose_epoch_without_recipient_identity() -> Result<()> {
    let m = Mail::new()?;
    let db = m.db()?;
    let id = crate::workflow::assign(&db, "cell", "Check custody")?;
    let stamp = crate::now();
    for epoch in 1..=3 {
        let snap = m.snapshot()?;
        let work = &snap["jobs"][0]["work"];
        assert_eq!(work["epoch"], epoch);
        assert_eq!(work["claimed"], epoch != 1);
        assert!(work.get("owner").is_none());
        let rows = monitor::rows(&m.root, Some(&id))?;
        assert_eq!(rows[0]["epoch"], epoch);
        if epoch < 3 {
            let owner = sha(format!("sample session {epoch}"));
            let envelope = json!({"id":crate::new_id(),"action":"claim","latest":id,"work":id,"epoch":epoch,"owner":owner});
            assert_eq!(crate::workflow::control(&db, &envelope)?["ok"], true);
            db.execute(
                "UPDATE work_items SET updated=?1 WHERE id=?2",
                [&stamp, &id],
            )?;
            assert!(!m.snapshot()?.to_string().contains(&owner));
        }
    }
    let timeline = m.call(json!({"action":"detail","id":id}))?;
    assert_eq!(
        timeline["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|e| e["code"] == "OWNER_TRANSFERRED")
            .count(),
        2
    );
    Ok(())
}

#[test]
fn desktop_snapshot_exposes_release_review_blockers_and_timeline_audit() -> Result<()> {
    let m = Mail::new()?;
    let record = m.grant()?;
    let grant = crate::digest(&record);
    let rev = "a".repeat(40);
    let open = crate::new_id();
    let close = crate::new_id();
    let db = m.db()?;
    let open_req = json!({"v":2,"id":open,"target":"worker","task":format!("delegate:{grant}:inspect:{rev}:open"),"context":["Open test"]});
    let close_req = json!({"v":2,"id":close,"target":"worker","task":format!("delegate:{grant}:inspect:{rev}:close:{open}"),"context":["Close test"]});
    db.execute(
        "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?1,'cell',?2,'completed','AGENT_EXECUTED',2,'2026-12-30T12:00:00Z')",
        rusqlite::params![open, open_req.to_string()],
    )?;
    db.execute(
        "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?1,'cell',?2,'blocked','AGENT_INCOMPLETE',2,'2026-12-30T12:10:00Z')",
        rusqlite::params![close, close_req.to_string()],
    )?;
    db.execute(
        "INSERT INTO test_windows(id,target,grant_id,revision,origin,minutes,max_minutes,state,latest,expires_at,hard_end,proof,cleanup_due)
         VALUES(?1,'worker',?2,?3,'https://am-0123456789abcdef0123.preview.invalid',60,120,'unknown',?4,'2026-12-30T13:00:00Z','2026-12-30T14:00:00Z','{\"status\":200}',1)",
        rusqlite::params![open, grant, rev, close],
    )?;
    db.execute(
        "INSERT INTO window_turns(job,root,action,parent,old_state,launched) VALUES(?1,?1,'open',NULL,NULL,1)",
        [&open],
    )?;
    db.execute(
        "INSERT INTO window_turns(job,root,action,parent,old_state,launched) VALUES(?1,?2,'close',?2,'ready',1)",
        [&close, &open],
    )?;

    // cleanup_due=1 -> not releasable, explicit blocker exposed.
    let snap = m.snapshot()?;
    assert_eq!(snap["windows"].as_array().unwrap().len(), 1);
    assert!(snap["windows"][0]["releasable"].is_null());
    assert_eq!(snap["windows"][0]["release_blocker"], "CLEANUP_SCHEDULED");
    assert_eq!(snap["windows"][0]["was_ready"], true);

    // cleanup_due=0 -> releasable review digest exposed for unknown/failed window.
    db.execute("UPDATE test_windows SET cleanup_due=0 WHERE id=?", [&open])?;
    let snap = m.snapshot()?;
    let review = snap["windows"][0]["releasable"]
        .as_str()
        .context("expected releasable digest")?
        .to_owned();
    assert!(snap["windows"][0]["release_blocker"].is_null());
    assert_eq!(snap["windows"][0]["was_ready"], true);

    // Release through desktop bridge: removes from active warnings and records audit event.
    m.call(json!({
        "action":"release_unverified",
        "id":open,
        "latest":close,
        "target":"worker",
        "revision":rev,
        "grant":grant,
        "review":review,
        "confirm":true
    }))?;
    assert!(m.snapshot()?["windows"].as_array().unwrap().is_empty());
    for job_id in [&open, &close] {
        let detail = m.call(json!({"action":"detail","id":job_id}))?;
        assert_eq!(detail["released_unverified"], true);
        assert!(detail["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["code"] == "WINDOW_RELEASED_UNVERIFIED"));
    }
    Ok(())
}
