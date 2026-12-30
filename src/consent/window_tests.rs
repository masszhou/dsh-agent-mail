//! A6 lifecycle checks. All grants, jobs, reports and synthetic HTTPS observations
//! belong to this temporary mailbox. No actual provider, vault or real Cell is used.
use super::{fixture::*, *};
use crate::{db, mail::Host, windows};
use std::sync::{atomic::AtomicBool, Arc};

fn host(f: &Fixture) -> Result<Host> {
    put(&f.root.join("route.json"), &f.route)?;
    Host::open(&f.root, Arc::new(AtomicBool::new(false)), true)
}
fn live() -> Result<Fixture> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "exit 0")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let packet = f.ask("open")?;
    f.cmd(&approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    Ok(f)
}
fn request(f: &Fixture, parent: &str, action: &str, task: &str) -> Result<Value> {
    let id = crate::new_id();
    let token = &f.token;
    let pin = s(&f.meta["revision"])?;
    Ok(
        json!({"v":2,"id":id,"task":format!("delegate:{token}:inspect:{pin}:{action}:{parent}"),"target":"ops",
    "context":[task],"created_at":stamp(),"expires_at":future(10)}),
    )
}
fn job(f: &Fixture, id: &str) -> Result<Value> {
    db::one(&f.db, "SELECT state,code FROM jobs WHERE id=?", [id])?
        .ok_or_else(|| anyhow!("MISSING_JOB"))
}
fn window(f: &Fixture) -> Result<Value> {
    lookup(&f.db, f.id())?.ok_or_else(|| anyhow!("MISSING_WINDOW"))
}
fn expired(f: &Fixture) -> Result<()> {
    f.db.execute(
        "UPDATE test_windows SET expires_at=? WHERE latest=?",
        params![future(-2), f.id()],
    )?;
    Ok(())
}
#[test]
fn explicit_cancellation_before_cleanup_claim_stays_visible_and_does_not_retry() -> Result<()> {
    let f = live()?;
    expired(&f)?;
    let h = host(&f)?;
    h.followups()?;
    let id = db::text(&f.db, "SELECT id FROM jobs WHERE source='host'", [])?.unwrap();
    f.db.execute("INSERT INTO cancel VALUES(?)", [&id])?;
    h.tick()?;
    assert_eq!(job(&f, &id)?["state"], "cancelled");
    drop(h);
    let fresh = host(&f)?;
    fresh.followups()?;
    assert_eq!(
        db::rows(&f.db, "SELECT id FROM jobs WHERE source='host'", [])?.len(),
        1
    );
    assert_eq!(window(&f)?["state"], "failed");
    assert_eq!(window(&f)?["cleanup_due"], 0);
    let q = request(&f, f.id(), "close", "Verify residual resources")?;
    let next = windows::claim(
        &f.db,
        windows::Claim {
            job: s(&q["id"])?,
            config: &f.cfg,
            token: &f.token,
            revision: s(&f.meta["revision"])?,
            action: "close",
            parent: Some(f.id()),
        },
    )?;
    assert_eq!(next["state"], "closing");
    Ok(())
}
#[test]
fn unlaunched_continuation_does_not_orphan_the_live_parent() -> Result<()> {
    let f = live()?;
    let h = host(&f)?;
    // Missing fixture source is intentional. Both jobs must be routable to the
    // same live window and stop before dispatch at exactly the same preflight.
    for text in ["First technical comment", "Second technical comment"] {
        let req = request(&f, f.id(), "continue", text)?;
        assert_eq!(h.accept(&req, "cell")?, "NEW");
        h.tick()?;
        let id = s(&req["id"])?;
        assert_eq!(job(&f, id)?["code"], "PROJECT_UNAVAILABLE");
        assert_eq!(window(&f)?["latest"], f.id());
        assert_eq!(window(&f)?["state"], "ready");
        assert!(!db::exists(
            &f.db,
            "SELECT 1 FROM events WHERE job=? AND state='dispatching'",
            [id]
        )?);
    }
    Ok(())
}
#[test]
fn invalid_extension_cannot_consume_the_live_parents_authority() -> Result<()> {
    let f = live()?;
    f.db.execute(
        "UPDATE test_windows SET hard_end=expires_at WHERE id=?",
        [f.id()],
    )?;
    let h = host(&f)?;
    let r = request(&f, f.id(), "extend", "Extend beyond hard deadline")?;
    assert_eq!(h.accept(&r, "cell")?, "NEW");
    h.tick()?;
    let code = job(&f, s(&r["id"])?)?;
    assert!(matches!(
        code["code"].as_str(),
        Some("DELEGATION_DENIED" | "STALE_WINDOW")
    ));
    let next = request(&f, f.id(), "continue", "Report a finding without extension")?;
    assert_eq!(h.accept(&next, "cell")?, "NEW");
    h.tick()?;
    assert_eq!(job(&f, s(&next["id"])?)?["code"], "PROJECT_UNAVAILABLE");
    assert_eq!(window(&f)?["latest"], f.id());
    Ok(())
}
#[test]
fn waiting_followup_ends_at_the_original_window_deadline() -> Result<()> {
    let mut f = live()?;
    let parent = f.id().to_owned();
    let key = window_key(&f.token, &json!({"id":parent}));
    remember(&f.root, &key, "task", Some(false))?;
    let _p = f.ask("continue")?;
    let r = request(&f, &parent, "continue", "Later review")?;
    let mut posted = r.clone();
    posted["id"] = json!(f.id());
    f.db.execute(
        "UPDATE jobs SET request=?,source='cell',updated=? WHERE id=?",
        params![posted.to_string(), stamp(), f.id()],
    )?;
    expired(&f)?;
    let h = host(&f)?;
    h.tick()?;
    assert_eq!(job(&f, f.id())?["code"], "EXPIRED");
    assert!(pending(&f.root)?.is_empty());
    assert_eq!(window(&f)?["launched"], 0);
    Ok(())
}
#[test]
fn opening_technical_reply_retains_parentless_window_and_original_authority() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.scope(&[], &[], &[])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let answer = crate::new_id();
    windows::transition(&f.db, f.id(), "blocked", "CELL_INPUT_REQUIRED")?;
    let resumed = windows::resume_question(&f.db, f.id(), &answer, &f.token)?.unwrap();
    assert_eq!(resumed["action"], "open");
    assert!(resumed["parent"].is_null());
    assert_eq!(windows::scope_choice(&f.db, &resumed, &answer)?, Some(true));
    let proof = json!({"window":{"id":f.id(),"action":"open","origin":resumed["origin"],"expires_at":future(59)},
  "tls_verified":true,"remote":true,"removed":false,"path":"/","bytes":2,"status":200,"response_sha256":crate::sha("ok")});
    windows::stage(&f.db, &answer, &proof)?;
    windows::transition(&f.db, &answer, "completed", "AGENT_EXECUTED")?;
    assert_eq!(window(&f)?["state"], "ready");
    assert_eq!(window(&f)?["latest"], answer);
    Ok(())
}

#[test]
fn broken_op_configuration_opens_remediation_before_any_tool_launch() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.set_provider("echo read >> \"$HOME/reads\"; printf fixture-token")?;
    f.add_tool("checker", "op", "exit 0")?;
    f.scope(&["checker"], &[], &[])?;
    let packet = f.ask("open")?;
    f.cmd(&approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    let path = f.root.join(".config/dsh-agent-mail/op.json");
    let original = fs::read(&path)?;
    crate::put(&path, b"malformed")?;
    let mut repaired = false;
    let mut session = f.session()?;
    let result = session.check_open_credentials_with(&mut |code| {
        if code.is_empty() && !pending(&f.root)?.is_empty() {
            let p = f.prompt()?;
            assert_eq!(p["kind"], "credential");
            assert_eq!(p["alias"], "checker");
            assert!(!p.to_string().contains("op://"));
            assert!(!repaired && !f.root.join("reads").exists());
            crate::put(&path, &original)?;
            f.cmd(&answer_for(&p, "once"))?;
            repaired = true;
        }
        Ok(())
    })?;
    assert!(repaired && result);
    assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\n");
    assert_eq!(window(&f)?["launched"], 0);
    assert!(f.traces()?.iter().any(|entry| entry == "OP_CLI"));
    Ok(())
}

fn discovery(f: &Fixture) -> Result<Value> {
    let mut reply = json!({});
    windows::offers(
        &f.db,
        &crate::grants::active(&f.root, &f.route)?,
        &mut reply,
    )?;
    let wire = reply.to_string();
    for private in [
        "window_only",
        "window_brief",
        "window_checks",
        "window_witnesses",
        "checker",
        "desktop",
        "bindings",
        s(&f.cfg["window_brief"])?,
    ] {
        assert!(!wire.contains(private), "private setting disclosed");
    }
    Ok(reply)
}

fn observation(w: &Value) -> Value {
    let mut proof =
        json!({"window":{},"remote":true,"tls_verified":true,"removed":w["action"]=="close"});
    for k in ["id", "action", "parent", "origin"] {
        proof["window"][k] = w[k].clone();
    }
    if w["action"] == "close" {
        proof["withdrawn_status"] = json!(410);
    } else {
        proof["window"]["expires_at"] = w["expires_at"].clone();
        proof["path"] = json!("/health");
        proof["status"] = json!(200);
        proof["bytes"] = json!(2);
        proof["response_sha256"] = json!(crate::sha("ok"));
    }
    proof
}

#[test]
fn failed_extension_withholds_address_and_never_extends_without_witness() -> Result<()> {
    let mut f = live()?;
    let before = discovery(&f)?;
    assert_eq!(before["window_review"][0]["state"], "enabled");
    let original = &before["windows"][0]["current"];
    assert_eq!(original["state"], "ready");
    assert!(original["origin"].is_string());
    let h = host(&f)?;
    let turn = f.create("extend")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    h.change(&turn, "blocked", "AGENT_INCOMPLETE", "host", None)?;
    let hidden = discovery(&f)?;
    let updated = &hidden["windows"][0]["current"];
    assert_eq!(updated["latest"], turn);
    assert_eq!(updated["state"], "unverified");
    assert_eq!(updated["expires_at"], original["expires_at"]);
    assert!(updated["origin"].is_null());
    assert!(windows::claim(
        &f.db,
        windows::Claim {
            job: &crate::new_id(),
            config: &f.cfg,
            token: &f.token,
            revision: s(&f.meta["revision"])?,
            action: "extend",
            parent: Some(&turn)
        }
    )
    .is_err());
    let follow = f.create("continue")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let proof = observation(&window(&f)?);
    let mut bad = proof.clone();
    bad["window"]["expires_at"] = json!(future(80));
    assert!(windows::stage(&f.db, &follow, &bad).is_err());
    windows::stage(&f.db, &follow, &proof)?;
    h.change(&follow, "completed", "AGENT_EXECUTED", "none", None)?;
    let renewed = discovery(&f)?;
    let ready = &renewed["windows"][0]["current"];
    assert_eq!(ready["state"], "ready");
    assert_eq!(ready["origin"], original["origin"]);
    assert_eq!(ready["expires_at"], original["expires_at"]);
    Ok(())
}

#[test]
fn unconfirmed_close_requires_new_evidence_and_preserves_interruption_context() -> Result<()> {
    let mut f = live()?;
    let opening = f.id().to_owned();
    let h = host(&f)?;
    let close = f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    h.change(&close, "running", "OPERATOR_STARTED", "host", None)?;
    let mut sess = f.session()?;
    sess.record(
        json!({"alias":"checker","result":"CLI_FAILED","exit":7,"args":"private-arguments"}),
    )?;
    let proof = observation(&window(&f)?);
    for (field, val) in [
        ("tls_verified", json!(false)),
        ("withdrawn_status", json!(503)),
        ("remote", json!(false)),
        ("removed", json!(false)),
    ] {
        let mut bad = proof.clone();
        bad[field] = val;
        assert!(windows::stage(&f.db, &close, &bad).is_err());
    }
    let mut bad = proof.clone();
    bad["window"]["origin"] = json!("https://unrelated.invalid");
    assert!(windows::stage(&f.db, &close, &bad).is_err());
    h.change(&close, "unknown", "EXEC_UNCERTAIN", "host", None)?;
    assert!(!sess.current());
    let d = discovery(&f)?;
    assert_eq!(d["windows"][0]["current"]["state"], "unknown");
    assert!(d["windows"][0]["current"]["origin"].is_null());
    h.followups()?;
    assert!(!db::exists(
        &f.db,
        "SELECT 1 FROM jobs WHERE source='host'",
        []
    )?);
    let next = f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let w = window(&f)?;
    let ctx = windows::context(&f.root, &f.db, &w)?;
    let prior = arr(&ctx["prior_attempts"])?;
    assert_eq!(prior.len(), 2);
    assert_eq!(prior[0]["job"], opening);
    assert_eq!(prior[1]["job"], close);
    assert!(!ctx["prior_attempts"]
        .to_string()
        .contains("private-arguments"));
    assert_eq!(prior[1]["previously_uncertain"], true);
    assert_eq!(prior[1]["operator_start_recorded"], true);
    assert_eq!(prior[1]["recorded_steps"], 0);
    assert_eq!(prior[1]["recorded_cli_results"], 1);
    assert_eq!(
        prior[1]["recent_cli_results"],
        json!(["CLI checker · CLI_FAILED · exit 7"])
    );
    assert!(windows::stage(&f.db, &next, &proof).is_err());
    windows::stage(&f.db, &next, &observation(&w))?;
    h.change(&next, "completed", "AGENT_EXECUTED", "none", None)?;
    assert_eq!(window(&f)?["state"], "closed");
    assert!(discovery(&f)?["windows"][0].get("current").is_none());
    assert_eq!(job(&f, &close)?["state"], "unknown");
    Ok(())
}

#[test]
fn overnight_expired_cleanup_envelope_is_replaced_once_for_exact_grant() -> Result<()> {
    let f = live()?;
    expired(&f)?;
    let mut other = crate::grants::active(&f.root, &f.route)?;
    other["ops"]["generation"] = json!(random(32));
    assert!(windows::due(&f.db, &other, &stamp())?.is_empty());
    assert!(windows::due(&f.db, &json!({}), &stamp())?.is_empty());
    let h = host(&f)?;
    h.followups()?;
    let first = db::text(&f.db, "SELECT id FROM jobs WHERE source='host'", [])?.unwrap();
    // Simulate sleep by aging only the stored envelope. No clock jumps and no process invocation.
    f.db.execute(
        "UPDATE jobs SET request=json_set(request,'$.expires_at',?,'$.created_at',?) WHERE id=?",
        params![future(-2), future(-61), first],
    )?;
    drop(h);
    let h = host(&f)?;
    h.tick()?;
    assert_eq!(job(&f, &first)?["code"], "EXPIRED");
    assert_eq!(window(&f)?["latest"], f.id());
    for _ in 0..2 {
        h.followups()?;
    }
    let jobs = db::rows(
        &f.db,
        "SELECT state,request FROM jobs WHERE source='host' ORDER BY rowid",
        [],
    )?;
    assert_eq!(jobs.len(), 2);
    assert_eq!(jobs[1]["state"], "accepted");
    let req = crate::decode(s(&jobs[1]["request"])?.as_bytes())?;
    assert!(s(&req["task"])?.ends_with(&format!(":close:{}", f.id())));
    assert_eq!(req["context"][1], "Prior unclaimed cleanup requests: 1.");
    Ok(())
}

#[test]
fn cleanup_credential_wait_has_its_own_deadline_and_no_automatic_replay() -> Result<()> {
    for approve in [false, true] {
        let mut f = live()?;
        expired(&f)?;
        let h = host(&f)?;
        let close = f.create("close")?;
        assert_eq!(f.verify()?, Some(true));
        f.run()?;
        h.change(&close, "needs_decision", "HOST_AUTH_REQUIRED", "host", None)?;
        drop(h);
        let fresh = host(&f)?;
        fresh.followups()?;
        assert_eq!(job(&f, &close)?["code"], "HOST_AUTH_REQUIRED");
        let seq: i64 =
            f.db.query_row("SELECT seq FROM jobs WHERE id=?", [&close], |r| r.get(0))?;
        if approve {
            crate::workflow::resolve(&f.db, &close, seq, None)?;
        } else {
            f.db.execute(
                "UPDATE jobs SET updated=? WHERE id=?",
                params![future(-61), close],
            )?;
        }
        fresh.followups()?;
        if approve {
            let w = window(&f)?;
            assert_eq!(w["latest"], close);
            assert_eq!(w["action"], "close");
            assert_eq!(w["launched"], 1);
            assert_eq!(job(&f, &close)?["code"], "HOST_RESUMED");
        } else {
            assert_eq!(window(&f)?["state"], "failed");
            assert_eq!(job(&f, &close)?["code"], "EXPIRED");
            assert!(crate::workflow::resolve(&f.db, &close, seq, None).is_err());
        }
        fresh.followups()?;
        assert!(!db::exists(
            &f.db,
            "SELECT 1 FROM jobs WHERE source='host'",
            []
        )?);
    }
    Ok(())
}

// Pre-migration windows saved a detached checkout's .git directory. Assemble
// its exact loose objects locally; no remote, branch or disposable repository
// under the user's home is required.
fn detached_snapshot(base: &Path) -> Result<String> {
    use flate2::{write::ZlibEncoder, Compression};
    use sha1::{Digest, Sha1};
    crate::mkdir(&base.join("refs/heads"))?;
    crate::mkdir(&base.join("objects"))?;
    let object = |kind: &str, data: &[u8]| -> Result<String> {
        let mut body = format!("{kind} {}\0", data.len()).into_bytes();
        body.extend_from_slice(data);
        let id = hex::encode(Sha1::digest(&body));
        let folder = base.join("objects").join(&id[..2]);
        crate::mkdir(&folder)?;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&body)?;
        crate::put(&folder.join(&id[2..]), &encoder.finish()?)?;
        Ok(id)
    };
    let blob = object("blob", b"fixture\n")?;
    let mut name = b"100644 note.txt\0".to_vec();
    name.extend(hex::decode(blob)?);
    let tree = object("tree", &name)?;
    let author = "Test <fixture@example.invalid> 1700000000 +0000";
    let revision = object(
        "commit",
        format!("tree {tree}\nauthor {author}\ncommitter {author}\n\nsynthetic\n").as_bytes(),
    )?;
    crate::put(&base.join("HEAD"), format!("{revision}\n").as_bytes())?;
    Ok(revision)
}

#[test]
fn legacy_interrupted_open_only_offers_cleanup_from_its_own_detached_tree() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "exit 42")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let snapshot = f.root.join("fixture-cache");
    let revision = detached_snapshot(&snapshot)?;
    f.meta["revision"] = json!(revision);
    let opening = f.create("open")?;
    let cache = windows::base(&f.root, &window(&f)?)?.join("source");
    fs::rename(snapshot, &cache)?;
    let packet = json!({"v":2,"id":opening,"target":"ops",
        "task":format!("delegate:{}:inspect:{revision}:open",f.token),
        "created_at":future(-20),"expires_at":future(-10),"context":["Legacy request"]});
    f.db.execute(
        "UPDATE jobs SET request=?,source='cell' WHERE id=?",
        params![packet.to_string(), opening],
    )?;
    f.db.execute(
        "INSERT INTO window_access VALUES(?,?,0)",
        params![opening, f.token],
    )?;
    f.run()?;
    assert!(crate::workflow::item(&f.db, &opening)?.is_none());
    let h = host(&f)?;
    assert_eq!(job(&f, &opening)?["state"], "unknown");
    assert_eq!(window(&f)?["cleanup_due"], 1);
    h.tick()?;
    let closed = db::text(&f.db, "SELECT id FROM jobs WHERE source='host'", [])?.unwrap();
    assert_eq!(job(&f, &closed)?["code"], "AWAITING_APPROVAL");
    let p = pending(&f.root)?
        .pop()
        .ok_or_else(|| anyhow!("NO_RECOVERY_CARD"))?;
    assert_eq!(p["job"], closed);
    assert_eq!(p["window"]["id"], opening);
    assert_eq!(p["window"]["action"], "close");
    assert_eq!(p["scope_review"], "recovery");
    assert_eq!(p["required_tools"], json!(["checker"]));
    assert!(s(&p["body"])?.contains(&revision));
    assert_eq!(
        crate::workflow::item(&f.db, &opening)?.unwrap()["latest"],
        closed
    );
    assert!(!db::exists(
        &f.db,
        "SELECT 1 FROM events WHERE state='dispatching'",
        []
    )?);
    assert!(f.cmd(&answer_for(&p, "task")).is_err());
    f.cmd(&answer_for(&p, "deny"))?;
    h.tick()?;
    assert_eq!(job(&f, &closed)?["code"], "APPROVAL_DENIED");
    assert_eq!(window(&f)?["state"], "failed");
    assert_eq!(window(&f)?["cleanup_due"], 0);
    h.followups()?;
    assert_eq!(
        db::rows(&f.db, "SELECT id FROM jobs WHERE source='host'", [])?.len(),
        1
    );
    assert!(cache.join("HEAD").is_file());
    let r = request(
        &f,
        &closed,
        "close",
        "Check only this interrupted test instance",
    )?;
    assert_eq!(h.accept(&r, "cell")?, "NEW");
    h.tick()?;
    let new_id = s(&r["id"])?;
    assert_eq!(job(&f, new_id)?["code"], "AWAITING_APPROVAL");
    let fresh = pending(&f.root)?
        .pop()
        .ok_or_else(|| anyhow!("NO_NEW_CARD"))?;
    assert_eq!(fresh["job"], new_id);
    assert_ne!(fresh["nonce"], p["nonce"]);
    assert_eq!(fresh["scope_review"], "recovery");
    assert!(f.cmd(&approve_window(&p)).is_err());
    f.cmd(&approve_window(&fresh))?;
    assert!(ready(&f.root, new_id));
    // Stop at the App boundary. No operator, credential or tool should have run.
    assert!(!db::exists(
        &f.db,
        "SELECT 1 FROM events WHERE state='dispatching'",
        []
    )?);
    assert!(db::rows(&f.db, "SELECT job FROM agent_checks", [])?.is_empty());
    assert!(job(&f, &opening)?["state"] == "unknown");
    Ok(())
}

#[test]
fn close_technical_reply_resumes_after_window_expiry_but_blocks_pinned_recovery() -> Result<()> {
    let mut f = live()?;
    let opening = f.id().to_owned();
    // Move the window's live deadline into the past; close clarification must
    // still be able to resume independently of the live window timer.
    f.db.execute(
        "UPDATE test_windows SET expires_at='2001-01-01T00:00:00Z' WHERE id=?",
        [&opening],
    )?;
    let close = f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    windows::transition(&f.db, &close, "blocked", "CELL_INPUT_REQUIRED")?;
    assert_eq!(window(&f)?["state"], "closing");
    let answer = crate::new_id();
    let resumed = windows::resume_question(&f.db, &close, &answer, &f.token)?.unwrap();
    assert_eq!(resumed["action"], "close");
    assert_eq!(resumed["parent"], opening);
    assert_eq!(windows::scope_choice(&f.db, &resumed, &answer)?, Some(true));
    let proof = observation(&resumed);
    windows::stage(&f.db, &answer, &proof)?;
    windows::transition(&f.db, &answer, "completed", "AGENT_EXECUTED")?;
    assert_eq!(window(&f)?["state"], "closed");
    assert_eq!(window(&f)?["latest"], answer);

    // A one-off pinned recovery job must never silently transfer across job IDs.
    let mut rec = Fixture::new(true)?;
    rec.add_tool("checker", "login", "echo '{\"verified\":true}'")?;
    rec.scope(&["checker"], &["checker"], &[])?;
    let open_id = rec.create("open")?;
    rec.run()?;
    rec.db.execute(
        "INSERT INTO window_access VALUES(?,?,0)",
        params![open_id, rec.token],
    )?;
    rec.db.execute(
        "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
        [&open_id],
    )?;
    let rp = rec.ask("close")?;
    let rec_close = rec.id().to_owned();
    assert_eq!(rp["scope_review"], "recovery");
    rec.cmd(&approve_window(&rp))?;
    assert_eq!(rec.verify()?, Some(true));
    rec.run()?;
    let mut rec_session = rec.session()?;
    rec_session.record(
        json!({"alias":"checker","result":"TIMEOUT_UNKNOWN","exit":null,"launched":true}),
    )?;
    let mut ask = json!({"outcome": "needs_cell", "summary": "Ask during recovery."});
    rec_session.reconcile(&mut ask)?;
    assert_eq!(ask["outcome"], "blocked");
    assert!(windows::resume_question(&rec.db, &rec_close, &crate::new_id(), &rec.token).is_err());
    Ok(())
}
