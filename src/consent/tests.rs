//! C1-C5: reproduce legacy authority failures against real private files,
//! SQLite, the App command API and ephemeral synthetic providers.
use super::{fixture::*, *};

#[test]
fn task_reply_pins_original_revision_and_survives_restart() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let p = f.ask("")?;
    assert_eq!(p["choices"], json!(["deny", "task", "project"]));
    assert!(s(&p["body"])?.contains(s(&f.meta["revision"])?));
    assert!(!ready(&f.root, f.id()));
    let req = answer_for(&p, "task");
    f.cmd(&req)?;
    assert!(ready(&f.root, f.id()));
    assert!(f.cmd(&req).is_err());
    assert!(pending(&f.root)?.is_empty());
    let reopened = crate::db::connect(&f.root)?;
    assert_eq!(
        preflight(&f.root, &reopened, &f.req, &f.token, &f.cfg, &f.data, &f.meta)?,
        Some(true)
    );
    assert_eq!(f.traces()?, vec!["TASK_TASK"]);
    assert!(!remember(&f.root, &f.token, "task", None)?);
    assert!(f.cmd(&req).is_err());
    Ok(())
}

#[test]
fn prompt_nonces_are_isolated_and_stale_answers_never_apply() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let a = f.ask("")?;
    let b = f.ask("")?;
    assert_eq!(pending(&f.root)?.len(), 2);
    let mut req = answer_for(&a, "task");
    req["id"] = b["id"].clone();
    assert!(f.cmd(&req).is_err());
    for c in ["unknown", "once", "window", "session"] {
        assert!(f.cmd(&answer_for(&b, c)).is_err());
    }
    let mut unsupported = answer_for(&b, "project");
    unsupported["tools"] = json!(["extra"]);
    unsupported["confirm"] = json!(true);
    assert!(f.cmd(&unsupported).is_err());
    f.cmd(&answer_for(&b, "task"))?;
    assert_eq!(f.verify()?, Some(true));
    assert_eq!(pending(&f.root)?, vec![a.clone()]);
    discard(&f.root, s(&a["job"])?)?;
    assert!(f.cmd(&answer_for(&a, "task")).is_err());
    assert!(pending(&f.root)?.is_empty());
    Ok(())
}

#[test]
fn revision_data_shape_nonce_and_prompt_modifications_invalidate_acceptance() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let p = f.ask("")?;
    f.cmd(&answer_for(&p, "project"))?;
    let mut data = f.data.clone();
    data["task"] = json!("Investigate a synthetic test\n\nSample evidence");
    data["context"] = json!([]);
    assert!(preflight(&f.root, &f.db, &f.req, &f.token, &f.cfg, &data, &f.meta).is_err());
    let mut meta = f.meta.clone();
    meta["revision"] = json!("2".repeat(40));
    assert!(preflight(&f.root, &f.db, &f.req, &f.token, &f.cfg, &f.data, &meta).is_err());
    let path = home(&f.root)?.join(format!("pending-{}.json", s(&p["id"])?));
    for (field, val) in [
        ("nonce", json!(random(24))),
        ("body", json!("Different task")),
        ("choices", json!(["deny", "project"])),
        ("alias", json!("other")),
        ("expires", json!("2000-01-01T00:00:00Z")),
    ] {
        let mut tampered = p.clone();
        tampered[field] = val;
        put(&path, &tampered)?;
        assert!(f.verify().is_err(), "{field}");
        assert!(!remember(&f.root, &f.token, "task", None)?);
    }
    Ok(())
}

#[test]
fn denial_is_bound_and_cannot_be_promoted() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let p = f.ask("")?;
    f.cmd(&answer_for(&p, "deny"))?;
    let path = home(&f.root)?.join(format!("reply-{}.json", s(&p["id"])?));
    let old = read(&path)?;
    let mut hacked = old.clone();
    hacked["choice"] = json!("project");
    put(&path, &hacked)?;
    assert!(f.verify().is_err());
    assert!(!remember(&f.root, &f.token, "task", None)?);
    put(&path, &old)?;
    assert_eq!(f.verify()?, Some(false));
    Ok(())
}

#[test]
fn expired_revoked_cancelled_and_malformed_approvals_do_not_dispatch() -> Result<()> {
    for reason in [
        "expired",
        "revoked",
        "cancelled",
        "malformed",
        "expired_request",
    ] {
        let mut f = Fixture::new(false)?;
        let p = f.ask("")?;
        let path = home(&f.root)?.join(format!("pending-{}.json", s(&p["id"])?));
        match reason {
            "expired" => {
                let mut delayed = p.clone();
                delayed["expires"] = json!("2000-01-01T00:00:00Z");
                put(&path, &delayed)?;
            }
            "revoked" => {
                let path = f.root.join("private/grants/ops.json");
                let mut row = read(&path)?;
                row["generation"] = json!(random(32));
                put(&path, &row)?;
            }
            "cancelled" => {
                f.db.execute("INSERT INTO cancel VALUES(?)", [f.id()])?;
            }
            "malformed" => {
                put(&path, &json!({"id":true}))?;
            }
            _ => {
                f.req["expires_at"] = json!("2000-01-01T00:00:00Z");
                f.db.execute(
                    "UPDATE jobs SET request=? WHERE id=?",
                    params![f.req.to_string(), f.id()],
                )?;
            }
        }
        assert!(ready(&f.root, f.id()), "{reason}");
        if reason != "expired_request" {
            assert!(f.cmd(&answer_for(&p, "project")).is_err());
        }
        assert!(!matches!(f.verify(), Ok(Some(true))));
        assert!(!remember(&f.root, &f.token, "task", None)?);
    }
    Ok(())
}

#[test]
fn project_approval_reuse_until_forget_does_not_restore_stale_reply() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let p = f.ask("")?;
    f.cmd(&answer_for(&p, "project"))?;
    f.edit(json!({"action":"forget"}))?;
    assert_eq!(f.verify()?, None);
    let current = f.prompt()?;
    assert_ne!(current["nonce"], p["nonce"]);
    f.cmd(&answer_for(&current, "project"))?;
    assert_eq!(f.verify()?, Some(true));
    f.create("")?;
    assert_eq!(f.verify()?, Some(true));
    assert!(remember(&f.root, &f.token, "task", None)?);
    f.edit(json!({"action":"forget"}))?;
    let prompt = f.ask("")?;
    f.cmd(&answer_for(&prompt, "task"))?;
    f.edit(json!({"action":"forget"}))?;
    assert_eq!(f.verify()?, Some(true));
    Ok(())
}

#[test]
fn corrupted_unrelated_records_do_not_block_progress() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let k = random(32);
    let path = home(&f.root)?.join(format!("pending-{k}.json"));
    crate::put(&path, b"{bad")?;
    let p = f.ask("")?;
    assert_eq!(pending(&f.root)?, vec![p.clone()]);
    f.cmd(&answer_for(&p, "task"))?;
    assert_eq!(f.verify()?, Some(true));
    Ok(())
}

#[test]
fn registration_binding_identity_generation_and_retirement() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let original = f.token.clone();
    for req in [
        json!({"action":"configure","review":"wildcard"}),
        json!({"action":"configure","review":"ask","mcp":1}),
        json!({"action":"attach","binding":{},"confirm":false}),
    ] {
        assert!(f.edit(req).is_err());
        assert_eq!(original, f.token);
    }
    let b = f.add_tool("example", "login", "exit 0")?;
    assert!(public(&f.root, "ops", &original).is_err());
    let trust = public(&f.root, "ops", &f.token)?;
    assert_eq!(trust["bindings"][0]["trusted"], false);
    assert!(trust["bindings"][0].get("identity").is_none());
    assert!(f
        .edit(json!({"action":"attach","binding":unpin(&b),"confirm":true}))
        .is_err());
    assert!(f
        .edit(json!({"action":"configure","review":"legacy"}))
        .is_err());
    remember(&f.root, &f.token, "task", Some(true))?;
    f.edit(json!({"action":"create","name":"clone","review":"ask","brief":"New environment","domain":"example.invalid"}))?;
    let clone = crate::grants::records(&f.root, &f.route)?["clone"].clone();
    assert_eq!(
        public(&f.root, "clone", &digest(&clone))?,
        json!({"review":"ask","mcp":false,"bindings":[],"remember":false})
    );
    f.cmd(&json!({"action":"retire","target":"clone","grant":digest(&clone)}))?;
    assert!(remember(&f.root, &f.token, "task", None)?);
    f.edit(json!({"action":"detach","alias":"example"}))?;
    assert!(!remember(&f.root, &f.token, "task", None)?);
    f.edit(json!({"action":"configure","review":"legacy"}))?;
    assert_eq!(public(&f.root, "ops", &f.token)?, json!({}));
    Ok(())
}

#[test]
fn keychain_pointers_are_private_and_failed_deletion_remains_queued() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let mut b = f.add_tool("example", "login", "exit 0")?;
    f.edit(json!({"action":"detach","alias":"example"}))?;
    let token = f.token.clone();
    b["source"] = json!("keychain");
    b["variable"] = json!("SAMPLE_VALUE");
    // Unit tests never use the native keychain. Failed save leaves grant intact.
    let e = f
        .edit(json!({"action":"attach","confirm":true,"binding":unpin(&b),"token":"synthetic"}))
        .unwrap_err();
    assert_eq!(safe_code(&e), "KEYCHAIN");
    assert_eq!(f.token, token);
    let key = random(16);
    b["reference"] = json!(key);
    f.cfg["desktop"]["bindings"] = json!([b]);
    let rec = json!({"generation":random(32),"config":f.cfg});
    put(&f.root.join("private/grants/ops.json"), &rec)?;
    f.token = digest(&rec);
    assert!(!public(&f.root, "ops", &f.token)?.to_string().contains(&key));
    queue_delete(&f.root, &key)?;
    cleanup_keys(&f.root, &f.route)?;
    assert!(!home(&f.root)?.join(format!("delete-{key}.json")).exists());
    let e = f
        .edit(json!({"action":"detach","alias":"example"}))
        .unwrap_err();
    assert_eq!(safe_code(&e), "KEYCHAIN_CLEANUP");
    assert!(home(&f.root)?.join(format!("delete-{key}.json")).exists());
    assert_eq!(
        crate::grants::records(&f.root, &f.route)?["ops"]["config"]["desktop"]["bindings"],
        json!([])
    );
    Ok(())
}

#[test]
fn local_decisions_respect_offered_scope_and_redact_events() -> Result<()> {
    let mut f = Fixture::new(false)?;
    f.create("")?;
    f.run()?;
    let mut session = f.session()?;
    let cmd = "item/commandExecution/requestApproval";
    let p = json!({"command":"example show","availableDecisions":["accept","decline"],"proposedExecpolicyAmendment":["future"]});
    let result = session.review(cmd, &p, &mut |event| {
        if event.is_empty() {
            let req = f.prompt()?;
            assert_eq!(req["choices"], json!(["deny", "once"]));
            assert_eq!(
                crate::decode(s(&req["body"])?.as_bytes())?,
                json!({"command":"example show"})
            );
            f.cmd(&answer_for(&req, "once"))?;
        }
        Ok(())
    })?;
    assert_eq!(result, json!({"decision":"accept"}));
    let perm = json!({"network":{"enabled":true}});
    for (choice, scope) in [("once", "turn"), ("session", "session"), ("deny", "turn")] {
        let verdict = session.review(
            "item/permissions/requestApproval",
            &json!({"permissions":perm}),
            &mut f.choose("permissions", choice),
        )?;
        assert_eq!(verdict["scope"], scope);
        assert_eq!(
            verdict["permissions"],
            if choice == "deny" {
                json!({})
            } else {
                perm.clone()
            }
        );
    }
    let result = session.review(
        "item/fileChange/requestApproval",
        &json!({"grantRoot":"sample"}),
        &mut f.choose("codex", "session"),
    )?;
    assert_eq!(result["decision"], "acceptForSession");
    for method in [cmd, "unknown", "item/fileChange/requestApproval"] {
        assert_eq!(
            session.review(method, &json!({}), &mut |_| panic!("unexpected review"))?["decision"],
            "decline"
        );
    }
    assert_eq!(
        session.review(
            cmd,
            &json!({"command":"read op://Fixture/Sample/field"}),
            &mut |_| panic!("unexpected review")
        )?["decision"],
        "decline"
    );
    assert!(!remember(&f.root, &f.token, "task", None)?);
    session.observed(
        "item/autoApprovalReview/completed",
        &json!({"review":{"status":"private text"}}),
    )?;
    session.observed(
        "item/completed",
        &json!({"item":{"type":"mcpToolCall","arguments":"private text"}}),
    )?;
    assert!(f.traces()?.iter().any(|c| c == "AUTO_REVIEW_UNKNOWN"));
    f.no_secrets(&["private text", "op://"])?;
    Ok(())
}

#[test]
fn denial_or_lost_result_overrules_model_success() -> Result<()> {
    let mut f = Fixture::new(false)?;
    f.create("")?;
    f.run()?;
    for (code, expected) in [
        ("DENIED", "blocked"),
        ("AUTH_REQUIRED", "needs_auth"),
        ("CLI_CHANGED", "blocked"),
        ("TIMEOUT_UNKNOWN", "blocked"),
        ("KEYCHAIN_UNAVAILABLE", "needs_auth"),
        ("CANCELLED", "blocked"),
        ("DELIVERY_UNKNOWN", "blocked"),
        ("CLI_FAILED", "done"),
        ("OK", "done"),
    ] {
        let mut session = f.session()?;
        session.record(
            json!({"alias":"tool","result":code,"exit":if code=="OK"{Some(0)}else{None}}),
        )?;
        let mut result = json!({"outcome":"done"});
        session.reconcile(&mut result)?;
        assert_eq!(result["outcome"], expected);
    }
    for (method, params) in [
        (
            "item/autoApprovalReview/completed",
            json!({"review":{"status":"denied"}}),
        ),
        ("item/completed", json!({"item":{"status":"declined"}})),
        ("agentMail/approvalDeclined", json!({})),
    ] {
        let mut session = f.session()?;
        session.observed(method, &params)?;
        let mut outcome = json!({"outcome":"done"});
        session.reconcile(&mut outcome)?;
        assert_eq!(outcome["outcome"], "blocked");
    }
    Ok(())
}

#[test]
fn fresh_window_requires_one_complete_confirmed_scope_despite_project_permission() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "exit 0")?;
    f.add_tool("extra", "login", "exit 0")?;
    f.scope(&["checker"], &["checker"], &[])?;
    remember(&f.root, &f.token, "task", Some(true))?;
    let item = f.ask("open")?;
    assert_eq!(item["required_tools"], json!(["checker"]));
    assert_eq!(item["choices"], json!(["deny", "window"]));
    assert_eq!(item["scope_review"], "open");
    let r = approve_window(&item);
    for (field, val) in [
        ("confirm", json!(false)),
        ("confirm", json!(1)),
        ("activate_window", json!(false)),
        ("choice", json!("project")),
        ("tools", json!([])),
        ("tools", json!(["extra"])),
        ("tools", json!(["checker", "checker"])),
        ("tools", json!(["checker", "extra"])),
        ("extra", json!(true)),
        ("recovery_digest", json!(random(32))),
    ] {
        let mut altered = r.clone();
        altered[field] = val;
        assert!(f.cmd(&altered).is_err(), "{field}");
        assert_eq!(f.verify()?, None);
        assert!(!f.session()?.elevated);
    }
    for k in ["confirm", "activate_window", "tools"] {
        let mut altered = r.clone();
        remove(&mut altered, k);
        assert!(f.cmd(&altered).is_err());
    }
    f.cmd(&r)?;
    assert!(!f.session()?.elevated);
    assert_eq!(f.verify()?, Some(true));
    let key = window_key(&f.token, &item["window"]);
    assert!(remember(&f.root, &key, "task", None)?);
    assert!(remember(&f.root, &key, "cli-checker", None)?);
    assert!(!remember(&f.root, &key, "cli-extra", None)?);
    assert!(f.session()?.elevated);
    assert_eq!(
        f.traces()?,
        vec![
            "WINDOW_REVIEW_OFFERED",
            "WINDOW_SCOPE_ENABLED",
            "TASK_WINDOW_TOOLS"
        ]
    );
    assert_eq!(
        history(&f.root, f.id())?[2]["permitted_tools"],
        json!(["checker"])
    );
    assert!(f
        .edit(json!({"action":"configure","review":"auto"}))
        .is_err());
    f.run()?;
    f.status("ready")?;
    for action in ["continue", "extend", "close"] {
        f.create(action)?;
        assert_eq!(f.verify()?, Some(true));
        assert!(pending(&f.root)?.is_empty());
        assert!(f.session()?.elevated);
        f.run()?;
        f.status(if action == "close" { "closed" } else { "ready" })?;
    }
    let item = f.ask("open")?;
    assert_ne!(key, window_key(&f.token, &item["window"]));
    assert!(!f.session()?.elevated);
    Ok(())
}

#[test]
fn window_denial_empty_approved_tool_set_and_nonce_reset() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.scope(&[], &[], &[])?;
    let p = f.ask("open")?;
    assert_eq!(p["required_tools"], json!([]));
    let mut fail = approve_window(&p);
    remove(&mut fail, "activate_window");
    assert!(f.cmd(&fail).is_err());
    f.cmd(&approve_window(&p))?;
    f.edit(json!({"action":"forget"}))?;
    assert_eq!(f.verify()?, None);
    let next = f.prompt()?;
    assert_ne!(p["nonce"], next["nonce"]);
    assert!(f.cmd(&approve_window(&p)).is_err());
    f.cmd(&answer_for(&next, "deny"))?;
    assert_eq!(f.verify()?, Some(false));
    assert!(!f.session()?.elevated);
    assert!(f.traces()?.contains(&"TASK_DENY".to_owned()));
    Ok(())
}

#[test]
fn plain_window_still_requires_open_review_and_never_activates_privileged_tools() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("optional", "login", "exit 0")?;
    remember(&f.root, &f.token, "task", Some(true))?;
    let p = f.ask("open")?;
    assert_eq!(p["choices"], json!(["deny", "task", "window"]));
    let mut r = answer_for(&p, "window");
    r["tools"] = json!(["unlisted"]);
    r["confirm"] = json!(true);
    assert!(f.cmd(&r).is_err());
    r["tools"] = json!(["optional"]);
    f.cmd(&r)?;
    let path = home(&f.root)?.join(format!("reply-{}.json", s(&p["id"])?));
    let old = read(&path)?;
    let mut tampered = old.clone();
    remove(&mut tampered, "tools");
    put(&path, &tampered)?;
    assert!(f.verify().is_err());
    put(&path, &old)?;
    assert_eq!(f.verify()?, Some(true));
    assert!(!f.session()?.elevated);
    assert!(remember(
        &f.root,
        &window_key(&f.token, &p["window"]),
        "cli-optional",
        None
    )?);
    Ok(())
}

#[test]
fn supplemental_tool_is_additive_local_and_not_a_pending_reply() -> Result<()> {
    let mut f = Fixture::new(true)?;
    let b = f.add_tool("extra", "login", "exit 0")?;
    f.scope(&[], &[], &[])?;
    let p = f.ask("open")?;
    let k = window_key(&f.token, &p["window"]);
    let permit = json!({"action":"window_permit","target":"ops","grant":f.token,"id":f.id(),"latest":f.id(),
        "revision":f.meta["revision"],"confirm":true,"task":false,"tools":["extra"]});
    assert!(f.cmd(&permit).is_err());
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    for (field, v) in [
        ("confirm", json!(false)),
        ("id", json!(crate::new_id())),
        ("latest", json!(crate::new_id())),
        ("grant", json!(random(32))),
        ("revision", json!("2".repeat(40))),
        ("tools", json!(["missing"])),
        ("tools", json!(["extra", "extra"])),
        ("extra", json!(1)),
    ] {
        let mut bad = permit.clone();
        bad[field] = v;
        assert!(f.cmd(&bad).is_err(), "{field}");
    }
    let mut session = f.session()?;
    let denied = session.authorize(&b, &json!({"cwd":".","args":["check"]}), &mut |code| {
        if code.is_empty() {
            let p = f.prompt()?;
            assert_eq!(p["kind"], "tool");
            assert_eq!(p["choices"], json!(["deny", "once", "task", "window"]));
            assert_eq!(safe_code(&f.cmd(&permit).unwrap_err()), "BUSY");
            f.cmd(&answer_for(&p, "deny"))?;
        }
        Ok(())
    })?;
    assert!(!denied);
    assert!(!remember(&f.root, &k, "cli-extra", None)?);
    f.cmd(&permit)?;
    assert!(remember(&f.root, &k, "cli-extra", None)?);
    assert!(!remember(&f.root, &f.token, "cli-extra", None)?);
    assert!(f.cmd(&permit).is_err());
    f.edit(json!({"action":"forget"}))?;
    assert!(!remember(&f.root, &k, "cli-extra", None)?);
    f.status("ready")?;
    f.cmd(&permit)?;
    f.edit(json!({"action":"forget"}))?;
    f.db.execute(
        "UPDATE test_windows SET expires_at='2000-01-01T00:00:00Z' WHERE id=?",
        [f.id()],
    )?;
    assert!(f.cmd(&permit).is_err());
    Ok(())
}

#[test]
fn interrupted_partial_permit_rolls_back_without_elevating_other_resources() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("extra", "login", "exit 0")?;
    f.scope(&[], &[], &[])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let log = home(&f.root)?.join(format!("log-{}.jsonl", f.id()));
    fs::hard_link(&log, f.root.join("blocked-audit"))?;
    let permit = json!({"action":"window_permit","target":"ops","grant":f.token,"id":f.id(),"latest":f.id(),
        "revision":f.meta["revision"],"confirm":true,"task":false,"tools":["extra"]});
    assert!(f.cmd(&permit).is_err());
    let k = window_key(&f.token, &p["window"]);
    assert!(!remember(&f.root, &k, "cli-extra", None)?);
    assert!(remember(&f.root, &k, "task", None)?);
    Ok(())
}

#[test]
fn cleanup_uses_pinned_cli_evidence_and_never_accepts_model_claims_alone() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("proof", "login", "exit 0")?;
    f.add_tool("witness", "login", "exit 0")?;
    f.scope(&["proof", "witness"], &["proof"], &["witness"])?;
    let item = f.ask("open")?;
    f.cmd(&approve_window(&item))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut session = f.session()?;
    let verdict = |session: &Session| -> Result<Value> {
        let mut r = json!({"outcome":"done","summary":"Cleanup is complete."});
        session.reconcile(&mut r)?;
        Ok(r["outcome"].clone())
    };
    assert_eq!(verdict(&session)?, "blocked");
    let mut e = json!({"alias":"proof","result":"OK","verified":true,"exit":0});
    session.record(e.clone())?;
    assert_eq!(verdict(&session)?, "blocked");
    session.record(json!({"alias":"witness","result":"OK","exit":0}))?;
    assert_eq!(verdict(&session)?, "done");
    e["verified"] = json!(false);
    session.record(e)?;
    assert_eq!(verdict(&session)?, "blocked");
    assert!(f.traces()?.iter().any(|e| e == "WINDOW_EVIDENCE_MISSING"));
    Ok(())
}

#[test]
fn preflight_uses_approved_fields_once_and_prelaunch_repair_does_not_run_tools() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.set_provider(
        r#"
test "$1" = read && test "$2" = --no-newline && test "$3" = "op://Fixture/Sample/field" || exit 9
echo read >> "$HOME/reads"
if ! test -f "$HOME/repaired"; then echo "field not found: private diagnostic" >&2; exit 1; fi
printf %s synthetic-value"#,
    )?;
    for alias in ["first", "second", "other"] {
        f.add_tool(alias, "op", "exit 55")?;
    }
    f.scope(&["first", "second"], &[], &[])?;
    let item = f.ask("open")?;
    assert!(!f.root.join("reads").exists());
    f.cmd(&approve_window(&item))?;
    assert_eq!(f.verify()?, Some(true));
    assert!(!f.root.join("reads").exists());
    let mut asked = false;
    let mut events = vec![];
    let result = f.session()?.check_open_credentials_with(&mut |code| {
        if !code.is_empty() {
            events.push(code.to_owned());
        }
        if code.is_empty() && !pending(&f.root)?.is_empty() {
            let prompt = f.prompt()?;
            assert_eq!(prompt["kind"], "credential");
            assert_eq!(prompt["alias"], "first");
            assert!(!prompt.to_string().contains("op://"));
            assert!(!prompt.to_string().contains("private diagnostic"));
            assert!(!asked);
            asked = true;
            assert_eq!(lookup(&f.db, f.id())?.unwrap()["launched"], 0);
            fs::write(f.root.join("repaired"), b"1")?;
            f.cmd(&answer_for(&prompt, "once"))?;
        }
        Ok(())
    })?;
    assert!(result && asked);
    assert_eq!(events, vec!["WAITING_TOKEN", "HOST_CONTINUING"]);
    assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\nread\n");
    assert!(f.traces()?.iter().all(|c| !c.starts_with("CLI ")));
    assert!(f.traces()?.iter().any(|c| c == "OP_FIELD_READY"));
    f.no_secrets(&["private diagnostic", "synthetic-value", "op://"])?;
    Ok(())
}

#[test]
fn denied_or_interrupted_preflight_has_no_side_effects() -> Result<()> {
    for reason in ["denied", "cancelled", "credential"] {
        let mut f = Fixture::new(true)?;
        f.set_provider("echo read >> \"$HOME/reads\"; echo 'service account missing' >&2; exit 2")?;
        f.add_tool("selected", "op", "exit 123")?;
        f.scope(&["selected"], &[], &[])?;
        let item = f.ask("open")?;
        if reason == "denied" {
            f.cmd(&answer_for(&item, "deny"))?;
            assert_eq!(f.verify()?, Some(false));
            assert!(!f.root.join("reads").exists());
        } else {
            f.cmd(&approve_window(&item))?;
            assert_eq!(f.verify()?, Some(true));
            let mut session = f.session()?;
            if reason == "cancelled" {
                assert!(session.check_open_credentials(&|| true).is_err());
                assert!(!f.root.join("reads").exists());
            } else {
                assert!(!session.check_open_credentials_with(&mut f.choose("credential", "deny"))?);
                assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\n");
            }
        }
        assert!(pending(&f.root)?.is_empty());
        assert_eq!(lookup(&f.db, f.id())?.unwrap()["launched"], 0);
        assert!(f.traces()?.iter().all(|c| !c.starts_with("CLI ")));
    }
    Ok(())
}

fn incomplete(f: &Fixture, id: &str) -> Result<()> {
    let report =
        json!({"job":id,"revision":f.meta["revision"],"grant":f.token,"partial":true,"steps":[]});
    put(&f.root.join(format!("in/report-{id}.json")), &report)?;
    f.db.execute(
        "UPDATE jobs SET state='blocked',code='AGENT_INCOMPLETE',result=? WHERE id=?",
        params![
            json!({"project":"sample","report":digest(&report)}).to_string(),
            id
        ],
    )?;
    Ok(())
}
fn failed_open(elevated: bool) -> Result<Fixture> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "exit 0")?;
    f.add_tool("witness", "login", "exit 0")?;
    f.scope(&["checker", "witness"], &["checker"], &["witness"])?;
    let id = f.create("open")?;
    f.run()?;
    f.db.execute(
        "INSERT INTO window_access VALUES(?,?,?)",
        params![id, f.token, elevated],
    )?;
    let fields = json!({"grant":f.token,"window":id,"revision":f.meta["revision"]});
    if elevated {
        audit(&f.root, &id, "WINDOW_SCOPE_ENABLED", fields)?;
        f.db.execute(
            "UPDATE jobs SET state='cancelled',code='RECONCILED' WHERE id=?",
            [&id],
        )?;
        f.db.execute(
            "INSERT INTO events VALUES(?,1,'unknown','INTERRUPTED',?)",
            params![id, stamp()],
        )?;
    } else {
        audit(&f.root, &id, "WINDOW_SCOPE_DEFAULT", fields.clone())?;
        audit(&f.root, &id, "TASK_WINDOW", fields)?;
        incomplete(&f, &id)?;
    }
    f.db.execute(
        "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
        [&id],
    )?;
    Ok(f)
}
fn add_reader(f: &Fixture) -> Result<Value> {
    let dir = f.root.join("private/recovery-tools");
    crate::mkdir(&dir)?;
    let mut b = f.cfg["desktop"]["bindings"][0].clone();
    let reader = f.root.join("status-only");
    script(&reader, r#"printf '%s\n' '{"verified":true}'"#)?;
    b["executable"] = json!(reader);
    b["identity"] = json!(identity(s(&b["executable"])?)?);
    let offer =
        json!({"grant":f.token,"window":f.id(),"note":"Only status queries","bindings":[b]});
    put(&dir.join("ops.json"), &offer)?;
    Ok(offer)
}
fn interrupted_close_with_saved_permissions(reader: bool) -> Result<(Fixture, Value, Value)> {
    let mut f = failed_open(true)?;
    let k = window_key(&f.token, &json!({"id":f.id()}));
    for resource in ["task", "cli-checker"] {
        remember(&f.root, &k, resource, Some(true))?;
    }
    let (offer, p) = if reader {
        let offer = add_reader(&f)?;
        let p = f.ask("close")?;
        f.cmd(&approve_window(&p))?;
        (offer, p)
    } else {
        f.create("close")?;
        (Value::Null, Value::Null)
    };
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    assert_eq!(f.session()?.readers.contains("checker"), reader);
    let old = f.id().to_owned();
    f.db.execute(
        "UPDATE jobs SET state='unknown',code='INTERRUPTED' WHERE id=?",
        [&old],
    )?;
    crate::windows::transition(&f.db, &old, "unknown", "INTERRUPTED")?;
    Ok((f, offer, p))
}

#[test]
fn interrupted_pinned_recovery_requires_a_new_reader_review() -> Result<()> {
    let (mut f, offer, p) = interrupted_close_with_saved_permissions(true)?;
    let id = f.create("close")?;
    let w = lookup(&f.db, &id)?.unwrap();
    assert_eq!(w["old_state"], "unknown");
    assert_eq!(f.verify()?, None);
    let next = f.prompt()?;
    assert_ne!(p["nonce"], next["nonce"]);
    assert_eq!(next["scope_review"], "recovery");
    assert_eq!(next["recovery_review"]["digest"], digest(&offer));
    assert!(f.cmd(&approve_window(&p)).is_err());
    f.cmd(&approve_window(&next))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut session = f.session()?;
    let reader = &offer["bindings"][0];
    assert!(session.readers.contains("checker"));
    assert!(!session.authorize(
        reader,
        &json!({"args":["delete"],"cwd":"."}),
        &mut |_| panic!("unexpected prompt")
    )?);
    assert!(session.authorize(
        reader,
        &json!({"args":["status"],"cwd":"."}),
        &mut |_| panic!("unexpected prompt")
    )?);
    Ok(())
}

#[test]
fn interrupted_recovery_removed_reader_cannot_fall_back_to_saved_consent() -> Result<()> {
    let (mut f, _, _) = interrupted_close_with_saved_permissions(true)?;
    fs::remove_file(f.root.join("private/recovery-tools/ops.json"))?;
    let next = f.ask("close")?;
    assert_eq!(next["scope_review"], "recovery");
    assert!(next.get("recovery_review").is_none());
    assert!(s(&next["body"])?.contains("原程序"));
    f.cmd(&answer_for(&next, "deny"))?;
    assert_eq!(f.verify()?, Some(false));
    f.db.execute(
        "UPDATE jobs SET state='blocked',code='APPROVAL_DENIED' WHERE id=?",
        [f.id()],
    )?;
    crate::windows::transition(&f.db, f.id(), "blocked", "APPROVAL_DENIED")?;
    let retry = f.ask("close")?;
    assert_eq!(retry["scope_review"], "recovery");
    assert_ne!(retry["nonce"], next["nonce"]);
    f.cmd(&approve_window(&retry))?;
    assert_eq!(f.verify()?, Some(true));
    assert!(recovery_choice(
        &f.db,
        &lookup(&f.db, f.id())?.unwrap(),
        f.id()
    )?);
    Ok(())
}

#[test]
fn interrupted_recovery_without_readers_preserves_normal_window_approval() -> Result<()> {
    let (mut f, _, _) = interrupted_close_with_saved_permissions(false)?;
    let id = f.create("close")?;
    assert_eq!(lookup(&f.db, &id)?.unwrap()["old_state"], "unknown");
    assert_eq!(f.verify()?, Some(true));
    assert!(pending(&f.root)?.is_empty());
    f.run()?;
    let mut session = f.session()?;
    assert!(session.elevated && session.readers.is_empty());
    assert!(session.authorize(
        &f.cfg["desktop"]["bindings"][0],
        &json!({"args":["status"],"cwd":"."}),
        &mut |_| panic!("unexpected prompt")
    )?);
    Ok(())
}

#[test]
fn one_time_status_reader_is_pinned_and_denies_writes_and_stale_settings() -> Result<()> {
    let mut f = failed_open(false)?;
    let root = f.id().to_owned();
    let offer = add_reader(&f)?;
    let path = f.root.join("private/recovery-tools/ops.json");
    for (field, v) in [
        ("alias", json!("unlisted")),
        ("source", json!("once")),
        ("identity", json!(random(32))),
    ] {
        let mut bad = offer.clone();
        bad["bindings"][0][field] = v;
        put(&path, &bad)?;
        assert!(recovery_offer(&f.root, &f.cfg, &f.token, &root).is_err());
    }
    put(&path, &offer)?;
    assert!(recovery_offer(&f.root, &f.cfg, &f.token, &crate::new_id())?.is_none());
    let p = f.ask("close")?;
    let mut r = approve_window(&p);
    assert_eq!(r["recovery_digest"], digest(&offer));
    remove(&mut r, "recovery_digest");
    assert!(f.cmd(&r).is_err());
    r["recovery_digest"] = json!(random(32));
    assert!(f.cmd(&r).is_err());
    let mut changed = offer.clone();
    changed["note"] = json!("Changed");
    put(&path, &changed)?;
    assert!(f.cmd(&approve_window(&p)).is_err());
    put(&path, &offer)?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut session = f.session()?;
    assert!(session.elevated && session.readers.contains("checker"));
    let b = &offer["bindings"][0];
    assert!(
        !session.authorize(b, &json!({"args":["delete"],"cwd":"."}), &mut |_| panic!(
            "unexpected prompt"
        ))?
    );
    assert!(
        session.authorize(b, &json!({"args":["status"],"cwd":"."}), &mut |_| panic!(
            "unexpected prompt"
        ))?
    );
    put(&path, &changed)?;
    assert!(f.session().is_err());
    assert_eq!(
        elevated(&f.db, &lookup(&f.db, &root)?.unwrap())?,
        Some(false)
    );
    Ok(())
}

#[test]
fn explicit_release_requires_fresh_review_and_preserves_every_failure() -> Result<()> {
    for activated in [false, true] {
        let mut f = failed_open(activated)?;
        let opening = f.id().to_owned();
        let wkey = window_key(&f.token, &json!({"id":opening}));
        if activated {
            remember(&f.root, &wkey, "task", Some(true))?;
            remember(&f.root, &wkey, "cli-witness", Some(true))?;
            f.create("close")?;
            assert_eq!(f.verify()?, Some(true));
        } else {
            add_reader(&f)?;
            let p = f.ask("close")?;
            f.cmd(&approve_window(&p))?;
            assert_eq!(f.verify()?, Some(true));
        }
        f.run()?;
        let mut session = f.session()?;
        let id = f.id();
        incomplete(&f, id)?;
        f.db.execute(
            "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
            [&opening],
        )?;
        let w = lookup(&f.db, id)?.unwrap();
        let record = crate::grants::records(&f.root, &f.route)?["ops"].clone();
        let review = || release_review(&f.root, &f.db, &w, &record);
        // Even without passing witness/check evidence, a stopped failed window
        // can be explicitly released by the owner with a fresh review digest.
        let initial = review().ok_or_else(|| anyhow!("expected release review"))?;
        session.record(
            json!({"alias":"checker","result":"OK","exit":0,"verified":true,"status_check":true}),
        )?;
        let first = review().ok_or_else(|| anyhow!("expected updated release review"))?;
        assert_ne!(initial, first);

        // Changing window state or appending audit/report/delivery evidence
        // must invalidate any previously reviewed confirmation digest.
        let audit_path = home(&f.root)?.join(format!("log-{opening}.jsonl"));
        let original_log = fs::read(&audit_path)?;
        audit(
            &f.root,
            &opening,
            "CLI checker · OK · exit 0",
            json!({"alias":"checker","result":"OK","exit":0}),
        )?;
        assert_ne!(review().as_ref(), Some(&first));
        crate::put(&audit_path, &original_log)?;
        assert_eq!(review().as_ref(), Some(&first));

        let report = f.root.join(format!("in/report-{id}.json"));
        let original = fs::read(&report)?;
        let mut linked = crate::decode(&original)?;
        let attachment = f.root.join(format!("in/delivery-{id}.json"));
        let file = json!({"receipt":"test fixture"});
        linked["partial_returned"] = json!(digest(&file));
        let set_report = |doc: &Value| -> Result<()> {
            put(&report, doc)?;
            f.db.execute(
                "UPDATE jobs SET result=json_set(result,'$.report',?) WHERE id=?",
                params![digest(doc), id],
            )?;
            Ok(())
        };
        set_report(&linked)?;
        let with_report = review().ok_or_else(|| anyhow!("expected review with report"))?;
        assert_ne!(with_report, first);
        put(&attachment, &file)?;
        let with_attachment =
            review().ok_or_else(|| anyhow!("expected review with attachment"))?;
        assert_ne!(with_attachment, with_report);
        set_report(&crate::decode(&original)?)?;
        let next = review().ok_or_else(|| anyhow!("expected fresh review"))?;
        assert_ne!(first, next);

        let mut r = json!({"action":"release_unverified","id":opening,"latest":id,"target":"ops","revision":f.meta["revision"],"grant":f.token,"confirm":true,"review":first});
        assert!(f.cmd(&r).is_err());
        r["review"] = json!(next);
        for field in [
            "confirm", "target", "revision", "grant", "latest", "id", "review",
        ] {
            let mut denied = r.clone();
            remove(&mut denied, field);
            assert!(f.cmd(&denied).is_err());
        }
        assert_eq!(lookup(&f.db, id)?.unwrap()["state"], "failed");
        f.cmd(&r)?;
        assert!(f.cmd(&r).is_err());
        assert_eq!(lookup(&f.db, id)?.unwrap()["state"], "released_unverified");
        // Window-scoped permits are revoked while history remains untouched.
        assert!(!remember(&f.root, &wkey, "task", None)?);
        assert!(!remember(&f.root, &wkey, "cli-witness", None)?);
        assert_eq!(fs::read(&report)?, original);
        assert_eq!(read(&attachment)?, file);
        let mut probe = json!({});
        crate::windows::offers(
            &f.db,
            &crate::grants::active(&f.root, &f.route)?,
            &mut probe,
        )?;
        assert_eq!(
            probe["window_releases"],
            json!([{"target":"ops","id":opening,"latest":id,"state":"released_unverified"}])
        );
        assert!(probe["windows"][0].get("current").is_none());
        assert_eq!(probe["window_review"][0]["state"], "required");
        assert_eq!(
            f.db.query_row("SELECT code FROM jobs WHERE id=?", [id], |row| row
                .get::<_, String>(0))?,
            "AGENT_INCOMPLETE"
        );
        assert!(f.ask("open")?["recovery_review"].is_null());
    }
    Ok(())
}

#[test]
fn unverified_release_covers_incomplete_open_ready_window_and_unknown_close_while_blocking_active_work(
) -> Result<()> {
    // 1. Elevated open ending in AGENT_INCOMPLETE + failed close with missing witness evidence
    // (the exact failure shape that previously had no owner release option).
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "echo '{\"verified\":true}'")?;
    f.add_tool("witness", "login", "exit 1")?;
    f.scope(&["checker", "witness"], &["checker"], &["witness"])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let opening = f.id().to_owned();
    incomplete(&f, &opening)?;
    f.db.execute(
        "UPDATE test_windows SET state='unknown',cleanup_due=1 WHERE id=?",
        [&opening],
    )?;
    // While auto-cleanup is scheduled (cleanup_due=1), release must stay blocked with a clear code.
    let scheduled = lookup(&f.db, &opening)?.unwrap();
    assert_eq!(
        release_status(&f.root, &f.db, &scheduled),
        Err("CLEANUP_SCHEDULED")
    );
    let close = f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    // While close is still running/dispatched, release must be blocked.
    f.db.execute(
        "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
        [&opening],
    )?;
    let while_running = lookup(&f.db, &close)?.unwrap();
    assert_eq!(
        release_status(&f.root, &f.db, &while_running),
        Err("JOB_ACTIVE")
    );
    // Waiting on Cell also counts as active.
    f.db.execute(
        "UPDATE jobs SET state='blocked',code='CELL_INPUT_REQUIRED' WHERE id=?",
        [&close],
    )?;
    assert_eq!(
        release_status(&f.root, &f.db, &while_running),
        Err("JOB_ACTIVE")
    );
    incomplete(&f, &close)?;
    // A queued follow-up close job referencing this window must also block release.
    let queued = crate::new_id();
    let queued_req = json!({
        "v":2,"id":queued,"target":"ops",
        "task":format!("delegate:{}:inspect:{}:close:{close}", f.token, s(&f.meta["revision"])?),
        "context":["Retry close"],"created_at":stamp(),"expires_at":future(10)
    });
    f.db.execute(
        "INSERT INTO jobs(id,source,request,state,code,updated) VALUES(?,'cell',?,'accepted','ACCEPTED',?)",
        params![queued, queued_req.to_string(), stamp()],
    )?;
    let ready_to_check = lookup(&f.db, &close)?.unwrap();
    assert_eq!(
        release_status(&f.root, &f.db, &ready_to_check),
        Err("JOB_ACTIVE")
    );
    assert!(f
        .cmd(&json!({
            "action":"release_unverified","id":opening,"latest":close,"target":"ops",
            "revision":f.meta["revision"],"grant":f.token,"confirm":true,"review":random(32)
        }))
        .is_err());
    f.db.execute(
        "UPDATE jobs SET state='cancelled',code='CANCELLED' WHERE id=?",
        [&queued],
    )?;
    let digest_token = release_status(&f.root, &f.db, &ready_to_check)
        .map_err(|code| anyhow!("expected releasable review, got {code}"))?;
    f.cmd(&json!({
        "action":"release_unverified","id":opening,"latest":close,"target":"ops",
        "revision":f.meta["revision"],"grant":f.token,"confirm":true,"review":digest_token
    }))?;
    assert_eq!(
        lookup(&f.db, &close)?.unwrap()["state"],
        "released_unverified"
    );

    // 2. Previously-ready window (with proof/expires_at/hard_end) whose close ended in `unknown` (cleanup_due=0).
    let p2 = f.ask("open")?;
    f.cmd(&approve_window(&p2))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let open2 = f.id().to_owned();
    f.status("ready")?;
    let proof_json = json!({"path":"/","status":200,"bytes":2,"response_sha256":crate::sha("ok")}).to_string();
    f.db.execute(
        "UPDATE test_windows SET proof=? WHERE id=?",
        params![proof_json, open2],
    )?;
    let close2 = f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.db.execute(
        "UPDATE jobs SET state='unknown',code='EXEC_UNCERTAIN',result=NULL WHERE id=?",
        [&close2],
    )?;
    crate::windows::transition(&f.db, &close2, "unknown", "EXEC_UNCERTAIN")?;
    let unknown_w = lookup(&f.db, &close2)?.unwrap();
    assert_eq!(unknown_w["state"], "unknown");
    assert_eq!(unknown_w["cleanup_due"], 0);
    let digest2 = release_status(&f.root, &f.db, &unknown_w)
        .map_err(|code| anyhow!("expected releasable unknown review, got {code}"))?;
    f.cmd(&json!({
        "action":"release_unverified","id":open2,"latest":close2,"target":"ops",
        "revision":f.meta["revision"],"grant":f.token,"confirm":true,"review":digest2
    }))?;
    let released2 = lookup(&f.db, &close2)?.unwrap();
    assert_eq!(released2["state"], "released_unverified");
    assert_eq!(released2["proof"], proof_json);
    let mut probe = json!({});
    crate::windows::offers(
        &f.db,
        &crate::grants::active(&f.root, &f.route)?,
        &mut probe,
    )?;
    assert_eq!(
        probe["window_releases"],
        json!([{"target":"ops","id":open2,"latest":close2,"state":"released_unverified"}])
    );

    // 3. Single-turn failed window (id == latest, e.g. auto-close cancelled before claim) with result IS NULL.
    let p3 = f.ask("open")?;
    f.cmd(&approve_window(&p3))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let open3 = f.id().to_owned();
    f.db.execute(
        "UPDATE jobs SET state='cancelled',code='RECONCILED',result=NULL WHERE id=?",
        [&open3],
    )?;
    f.db.execute(
        "UPDATE test_windows SET state='failed',cleanup_due=0 WHERE id=?",
        [&open3],
    )?;
    let single = lookup(&f.db, &open3)?.unwrap();
    let digest3 = release_status(&f.root, &f.db, &single)
        .map_err(|code| anyhow!("expected single-turn release, got {code}"))?;
    f.cmd(&json!({
        "action":"release_unverified","id":open3,"latest":open3,"target":"ops",
        "revision":f.meta["revision"],"grant":f.token,"confirm":true,"review":digest3
    }))?;
    let mut probe3 = json!({});
    crate::windows::offers(
        &f.db,
        &crate::grants::active(&f.root, &f.route)?,
        &mut probe3,
    )?;
    assert_eq!(
        probe3["window_releases"],
        json!([{"target":"ops","id":open3,"latest":open3,"state":"released_unverified"}])
    );
    Ok(())
}

#[test]
fn replacing_the_token_fifo_cannot_receive_an_app_secret() -> Result<()> {
    let mut f = Fixture::new(false)?;
    f.add_tool("checker", "once", "exit 17")?;
    f.create("")?;
    f.run()?;
    let mut session = f.session()?;
    let dir = home(&f.root)?;
    let mut attempted = false;
    let value = "synthetic-input-marker";
    let token = session.once("checker", &mut |phase| {
        if phase.is_empty() && !attempted {
            let item = f.prompt()?;
            assert_eq!(item["kind"], "token");
            let path = dir.join(format!("input-{}", s(&item["id"])?));
            fs::remove_file(&path)?;
            let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
            require(unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0)?;
            let mut reader = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(&path)?;
            let mut confirm = answer_for(&item, "once");
            confirm["token"] = json!(value);
            assert!(f.cmd(&confirm).is_err());
            assert_eq!(reader.read(&mut [0u8; 256])?, 0);
            f.cmd(&answer_for(&item, "deny"))?;
            attempted = true;
        }
        Ok(())
    })?;
    assert!(attempted && token.is_none());
    assert!(pending(&f.root)?.is_empty());
    assert!(!fs::read_dir(dir)?
        .filter_map(Result::ok)
        .any(|p| p.file_name().to_string_lossy().starts_with("input-")));
    f.no_secrets(&[value])?;
    Ok(())
}

#[test]
fn changed_alias_blocks_new_work_and_preserves_other_verified_cleanup_tools() -> Result<()> {
    for changed in [false, true] {
        let mut f = Fixture::new(true)?;
        let checker = f.add_tool("checker", "login", "exit 0")?;
        let witness = f.add_tool("witness", "login", "exit 0")?;
        f.scope(&["checker", "witness"], &["checker"], &["witness"])?;
        let p = f.ask("open")?;
        f.cmd(&approve_window(&p))?;
        assert_eq!(f.verify()?, Some(true));
        f.run()?;
        let work = f.root.join("fixture-work");
        crate::mkdir(&work)?;
        let path = Path::new(s(&checker["executable"])?);
        if changed {
            script(path, "exit 1")?;
        } else {
            fs::remove_file(path)?;
        }
        assert!(f.session()?.broker(&work).is_err());
        f.status("ready")?;
        f.create("close")?;
        assert_eq!(f.verify()?, Some(true));
        f.run()?;
        let mut session = f.session()?;
        let broker = session.broker(&work)?;
        let policy = broker.instructions();
        assert!(policy.contains("aliases: witness.") && policy.contains("unavailable: checker."));
        assert!(f.traces()?.iter().any(|e| e == "CLI_CHANGED checker"));
        let call = json!({"args":["status"],"cwd":"."});
        assert!(!session.authorize(&checker, &call, &mut |_| panic!("Unexpected new authority"))?);
        assert!(session.authorize(&witness, &call, &mut |_| panic!("Unexpected new authority"))?);
        session.record(json!({"alias":"witness","result":"OK","exit":0}))?;
        let mut result = json!({"outcome":"done"});
        session.reconcile(&mut result)?;
        assert_eq!(result["outcome"], "blocked");
    }
    Ok(())
}

#[test]
fn recovery_denial_or_expiry_cannot_elevate_a_later_attempt() -> Result<()> {
    for deny in [false, true] {
        let mut f = failed_open(false)?;
        let root = f.id().to_owned();
        add_reader(&f)?;
        let p = f.ask("close")?;
        let old = f.id().to_owned();
        assert_eq!(p["scope_review"], "recovery");
        if deny {
            f.cmd(&answer_for(&p, "deny"))?;
            assert_eq!(f.verify()?, Some(false));
        } else {
            let mut past = p.clone();
            past["expires"] = json!(future(-1));
            put(
                &home(&f.root)?.join(format!("pending-{}.json", s(&p["id"])?)),
                &past,
            )?;
            assert!(f.cmd(&approve_window(&p)).is_err());
            assert!(f.verify().is_err());
            discard(&f.root, &old)?;
        }
        assert!(!f.session()?.elevated);
        f.db.execute(
            "UPDATE jobs SET state='blocked',code='APPROVAL_DENIED' WHERE id=?",
            [&old],
        )?;
        crate::windows::transition(&f.db, &old, "blocked", "APPROVAL_DENIED")?;
        let retry = f.ask("close")?;
        assert_ne!(p["nonce"], retry["nonce"]);
        assert!(f.cmd(&approve_window(&p)).is_err());
        assert_eq!(f.verify()?, None);
        f.cmd(&approve_window(&retry))?;
        assert_eq!(f.verify()?, Some(true));
        let w = lookup(&f.db, f.id())?.unwrap();
        assert_eq!(w["id"], root);
        assert!(!recovery_choice(
            &f.db,
            &lookup(&f.db, &old)?.unwrap(),
            &old
        )?);
        assert!(recovery_choice(&f.db, &w, f.id())?);
        assert_eq!(elevated(&f.db, &w)?, Some(false));
        assert!(f.session()?.elevated);
    }
    Ok(())
}

#[test]
fn active_recovery_session_must_still_match_its_reviewed_reader() -> Result<()> {
    for case in ["edit", "remove", "unpin"] {
        let mut f = failed_open(false)?;
        let offer = add_reader(&f)?;
        let p = f.ask("close")?;
        f.cmd(&approve_window(&p))?;
        assert_eq!(f.verify()?, Some(true));
        f.run()?;
        let mut session = f.session()?;
        let b = &offer["bindings"][0];
        let row = json!({"args":["status"],"cwd":"."});
        assert!(session.authorize(b, &row, &mut |_| panic!("unexpected prompt"))?);
        let path = f.root.join("private/recovery-tools/ops.json");
        match case {
            "edit" => {
                let mut updated = offer.clone();
                updated["note"] = "Changed since review".into();
                put(&path, &updated)?;
            }
            "remove" => fs::remove_file(&path)?,
            "unpin" => {
                f.db.execute("DELETE FROM window_recovery_pins WHERE job=?", [f.id()])?;
            }
            _ => unreachable!(),
        }
        assert!(
            !session.authorize(b, &row, &mut |_| panic!("unexpected prompt"))?,
            "{case}"
        );
        assert!(
            f.session().is_err(),
            "{case}: cannot replace a pinned reader by restarting"
        );
        assert!(f.traces()?.iter().all(|c| !c.starts_with("CLI ")));
    }
    Ok(())
}
#[test]
fn replacing_a_witness_requires_fresh_approval_and_verified_status_even_with_saved_access(
) -> Result<()> {
    let mut f = failed_open(true)?;
    let root = f.id().to_owned();
    let key = window_key(&f.token, &json!({"id":root}));
    for item in ["task", "cli-witness"] {
        remember(&f.root, &key, item, Some(true))?;
    }
    let mut offer = add_reader(&f)?;
    offer["bindings"][0]["alias"] = json!("witness");
    put(&f.root.join("private/recovery-tools/ops.json"), &offer)?;
    let prompt = f.ask("close")?;
    assert_eq!(prompt["scope_review"], "recovery");
    assert_eq!(prompt["recovery_review"]["digest"], digest(&offer));
    f.cmd(&approve_window(&prompt))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut session = f.session()?;
    assert!(session.readers.contains("witness"));
    assert!(session.checks.contains("checker"));
    assert!(session.witnesses.contains("witness"));
    session.record(
        json!({"alias":"checker","result":"OK","exit":0,"verified":true,"status_check":true}),
    )?;
    for (verified, expected) in [(false, "blocked"), (true, "done"), (false, "blocked")] {
        session.record(json!({"alias":"witness","result":"OK","exit":0,"verified":verified,"status_check":true}))?;
        let mut result = json!({"outcome":"done"});
        session.reconcile(&mut result)?;
        assert_eq!(result["outcome"], expected);
    }
    Ok(())
}

#[test]
fn production_grant_requires_indivisible_per_job_approval_and_never_remembers() -> Result<()> {
    let f = Fixture::new(false)?;
    let repo = f.root.join("prod-repo");
    fs::create_dir_all(&repo)?;
    // Register a production grant through the desktop command path.
    f.cmd(&json!({
        "action":"register","confirm":true,"name":"prod-ops","project":"sample",
        "ref":"refs/heads/main","repository":repo,"tracking":false,"share":true,
        "scope":"deliver","level":"production","review":"ask",
        "brief":"Authorized production backup, migration, worker deploy and rollback for sample."
    }))?;
    let records = crate::grants::records(&f.root, &f.route)?;
    let mut prod_grant = digest(&records["prod-ops"]);
    assert_eq!(records["prod-ops"]["config"]["production"], true);
    assert!(records["prod-ops"]["config"].get("staging").is_none());
    assert!(records["prod-ops"]["config"].get("window").is_none());
    // Legacy mode and windows are rejected on production grants.
    assert!(f
        .cmd(&json!({
            "action":"configure","target":"prod-ops","grant":prod_grant,
            "review":"legacy","confirm":true
        }))
        .is_err());
    assert!(f
        .cmd(&json!({
            "action":"configure","target":"prod-ops","grant":prod_grant,
            "review":"ask","confirm":true,"window":{"minutes":60,"max_minutes":120}
        }))
        .is_err());

    // Attach one login tool and one 1Password tool.
    f.set_provider("echo read >> \"$HOME/prod-op-reads\"; printf prod-token")?;
    let login_bin = f.root.join("prod-cli");
    script(&login_bin, "exit 0")?;
    f.cmd(&json!({
        "action":"attach","target":"prod-ops","grant":prod_grant,"confirm":true,
        "binding":{"alias":"deploy","source":"login","variable":"","reference":"","executable":login_bin}
    }))?;
    prod_grant = digest(&crate::grants::records(&f.root, &f.route)?["prod-ops"]);
    let op_bin = f.root.join("prod-db");
    script(&op_bin, "exit 0")?;
    f.cmd(&json!({
        "action":"attach","target":"prod-ops","grant":prod_grant,"confirm":true,
        "binding":{"alias":"psql","source":"op","variable":"PGPASSWORD","reference":"op://Prod/DB/pass","executable":op_bin}
    }))?;
    let record = crate::grants::records(&f.root, &f.route)?["prod-ops"].clone();
    prod_grant = digest(&record);
    let cfg = record["config"].clone();

    // Even if a stray permit file exists on disk, production public() and preflight() ignore it.
    remember(&f.root, &prod_grant, "task", Some(true))?;
    remember(&f.root, &prod_grant, "cli-deploy", Some(true))?;
    let pub_view = public(&f.root, "prod-ops", &prod_grant)?;
    assert_eq!(pub_view["remember"], false);
    assert!(arr(&pub_view["bindings"])?.iter().all(|b| b["trusted"] == false));

    let rev = s(&f.meta["revision"])?.to_owned();
    let enqueue = |db: &Connection, id: &str| -> Result<Value> {
        let req = json!({
            "v":2,"id":id,"target":"prod-ops",
            "task":format!("delegate:{prod_grant}:deliver:{rev}"),
            "context":["Run production backup, migration and deploy"],
            "created_at":stamp(),"expires_at":future(15)
        });
        db.execute(
            "INSERT INTO jobs(id,source,request,state,code,seq,updated) VALUES(?,'cell',?,'accepted','AWAITING_APPROVAL',1,?)",
            params![id, req.to_string(), stamp()],
        )?;
        db.execute(
            "INSERT INTO agent_runs(job,grant_id,depth,intent) VALUES(?,?,0,'deliver')",
            params![id, prod_grant],
        )?;
        Ok(req)
    };

    let job1 = crate::new_id();
    let req1 = enqueue(&f.db, &job1)?;
    let data = json!({"intent":"deliver","task":"Run production backup, migration and deploy","context":[]});
    assert_eq!(
        preflight(&f.root, &f.db, &req1, &prod_grant, &cfg, &data, &f.meta)?,
        None
    );
    let card = pending(&f.root)?
        .into_iter()
        .find(|p| p["job"] == job1)
        .ok_or_else(|| anyhow!("MISSING_PROD_CARD"))?;
    assert_eq!(card["scope_review"], "production");
    assert_eq!(card["choices"], json!(["deny", "task"]));
    assert_eq!(card["allow_tools"], true);
    assert_eq!(card["required_tools"], json!(["deploy", "psql"]));

    // Reject partial / project / unconfirmed / wrong-tool answers.
    for bad in [
        answer_for(&card, "task"),
        answer_for(&card, "project"),
        json!({"action":"answer","id":card["id"],"nonce":card["nonce"],"choice":"task","confirm":true,"authorize_production":true,"tools":["deploy"]}),
        json!({"action":"answer","id":card["id"],"nonce":card["nonce"],"choice":"task","confirm":true,"activate_window":true,"tools":["deploy","psql"]}),
    ] {
        assert!(f.cmd(&bad).is_err());
    }

    // Valid indivisible production approval.
    f.cmd(&json!({
        "action":"answer","id":card["id"],"nonce":card["nonce"],"choice":"task",
        "confirm":true,"authorize_production":true,"tools":["deploy","psql"]
    }))?;
    assert_eq!(
        preflight(&f.root, &f.db, &req1, &prod_grant, &cfg, &data, &f.meta)?,
        Some(true)
    );
    f.db.execute("UPDATE jobs SET state='running',code='OPERATOR_STARTED' WHERE id=?", [&job1])?;

    // Session loads approved tools for THIS job only and runs 1Password preflight.
    let mut session = Session::new(&f.root, &job1, &prod_grant, &cfg)?;
    assert!(session.check_open_credentials(&|| false)?);
    assert_eq!(fs::read_to_string(f.root.join("prod-op-reads"))?, "read\n");
    for b in arr(&cfg["desktop"]["bindings"])? {
        assert!(session.authorize(
            b,
            &json!({"args":["status"],"cwd":"."}),
            &mut |_| panic!("unexpected tool prompt after production approval")
        )?);
    }

    // If job1 ends in `unknown`, job2 still requires a fresh review card AND displays an unknown warning.
    f.db.execute("UPDATE jobs SET state='unknown',code='EXEC_UNCERTAIN' WHERE id=?", [&job1])?;
    let job2 = crate::new_id();
    let req2 = enqueue(&f.db, &job2)?;
    assert_eq!(
        preflight(&f.root, &f.db, &req2, &prod_grant, &cfg, &data, &f.meta)?,
        None
    );
    let card2 = pending(&f.root)?
        .into_iter()
        .find(|p| p["job"] == job2)
        .ok_or_else(|| anyhow!("MISSING_PROD_CARD_2"))?;
    assert!(s(&card2["body"])?.contains(&job1[..8]));
    assert!(s(&card2["body"])?.contains("unknown"));
    // Without approval for job2, Session::new must fail.
    assert!(Session::new(&f.root, &job2, &prod_grant, &cfg).is_err());
    Ok(())
}
