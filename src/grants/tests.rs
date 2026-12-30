//! Standing authority migration. No real login, network, release folder or user repository.
use super::*;
use std::os::unix::fs::{symlink, PermissionsExt};

fn fixtures() -> Result<(tempfile::TempDir, Value)> {
    let temp = scratch()?;
    let root = temp.path();
    init(root)?;
    mkdir(&root.join("private/approvals"))?;
    let r = json!({"binary":"/usr/bin/false","targets":{"text":{"handler":"text-only"}},"hourly_limit":6});
    write_json(&root.join("route.json"), &r)?;
    Ok((temp, r))
}
fn local() -> Value {
    json!({"runtime":"macos","input":"cell","scope":"inspect","target":"sample","project":"alpha","brief":"Verify current sample."})
}
fn native() -> Value {
    json!({"runtime":"host-cli","scope":"inspect","target":"sample","project":"alpha","brief":"Verify current sample.",
           "input":"git","repository":"https://github.com/example/example.git","ref":"refs/heads/main","report":true})
}
fn preview(driver: &Path) -> Value {
    let mut c = native();
    c["staging"] = true.into();
    c["preview_domain"] = "demo.example.invalid".into();
    c["preview_driver"] = json!(driver);
    c
}
fn install(root: &Path, r: &Value, c: &Value) -> Result<Value> {
    write_json(&root.join("private/approvals/sample.json"), c)?;
    issue(root, r, "sample")
}
fn patched(c: &Value, patch: &Value) -> Value {
    let mut current = c.clone();
    current
        .as_object_mut()
        .unwrap()
        .extend(patch.as_object().unwrap().clone());
    current
}
fn no(c: &Value, field: &str) -> Value {
    let mut next = c.clone();
    next.as_object_mut().unwrap().remove(field);
    next
}
#[test]
fn git_requires_report_for_every_eligible_runtime() -> Result<()> {
    let r = json!({"targets":{}});
    for runtime in ["host-cli", "isolated-linux", "macos"] {
        let mut c = native();
        c["runtime"] = runtime.into();
        if runtime == "isolated-linux" {
            c["image"] = "e".repeat(64).into();
        }
        assert!(validate(&no(&c, "report"), &r).is_err(), "{runtime}");
        assert_eq!(validate(&c, &r).is_ok(), runtime != "macos");
    }
    for patch in [
        json!({"report":1}),
        json!({"report":false}),
        json!({"ref":"HEAD"}),
        json!({"ref":"refs/heads/bad..name"}),
        json!({"input":"cell"}),
        json!({"image":"1".repeat(64)}),
        json!({"connection":"unexpected","staging":true}),
        json!({"tracking":"other"}),
        json!({"tracking":"origin"}),
        json!({"repository":"/a/../b"}),
        json!({"repository":"relative"}),
        json!({"repository":"/srv/x\u{200b}/repo"}),
    ] {
        assert!(
            validate(&patched(&native(), &patch), &r).is_err(),
            "{patch}"
        );
    }
    let mut git = native();
    git["repository"] = "/var/fixtures/repository".into();
    git["tracking"] = "origin".into();
    validate(&git, &r)?;
    Ok(())
}
#[test]
fn tool_roots_have_real_depth_and_printable_components() -> Result<()> {
    let r = json!({"targets":{}});
    for tools in [
        json!([]),
        json!(["relative"]),
        json!(["/a/b"]),
        json!(["/a/b/"]),
        json!(["/a//b"]),
        json!(["/a/./b"]),
        json!(["/a/b/../c"]),
        json!(["/a/b/c:/bin"]),
        json!(["/a/b/\u{200b}c"]),
        json!(["/a/b/\u{e000}c"]),
        json!([true]),
        json!(vec!["/srv/demo/cli"; 13]),
    ] {
        let cfg = patched(&native(), &json!({"tools":tools}));
        assert!(validate(&cfg, &r).is_err(), "{tools}");
    }
    validate(
        &patched(
            &native(),
            &json!({"tools":["/srv/demo/工具","/srv/test/tool data"]}),
        ),
        &r,
    )
}
#[test]
fn standing_scope_does_not_depend_on_the_sender_or_private_project_path() -> Result<()> {
    let (temp, r) = fixtures()?;
    for fields in [
        json!({"target":"text"}),
        json!({"target":"invalid alias"}),
        json!({"project":"../other"}),
        json!({"scope":"all"}),
        json!({"runtime":"isolated-linux"}),
        json!({"runtime":"other"}),
        json!({"brief":"api_key=synthetic"}),
        json!({"brief":"界".repeat(342)}),
        json!({"image":"f".repeat(64)}),
        json!({"task":"framework"}),
        json!({"revision":"f".repeat(40)}),
        json!({"command":"custom"}),
        json!({"share":"cell"}),
        json!({"staging":true}),
        json!({"report":true}),
    ] {
        assert!(
            install(temp.path(), &r, &patched(&local(), &fields)).is_err(),
            "{fields}"
        );
    }
    let mut delivery = local();
    delivery["scope"] = "deliver".into();
    for share in [
        Value::Null,
        json!(false),
        json!(1),
        json!(""),
        json!("private"),
        json!("Cell"),
        json!("cell/"),
        json!([]),
        json!({}),
    ] {
        assert!(validate(&patched(&delivery, &json!({"share":share})), &r).is_err());
    }
    let authorized = patched(&delivery, &json!({"share":"cell","brief":"界".repeat(341)}));
    let g = install(temp.path(), &r, &authorized)?;
    assert_eq!(g["share"], "cell");
    assert_eq!(g["input"], "cell");
    assert!(g.get("brief").is_none());
    assert!(!temp.path().join("private/projects").exists());
    Ok(())
}
#[test]
fn window_scope_is_private_bounded_and_linked_to_declared_aliases() -> Result<()> {
    let (_temp, r) = fixtures()?;
    let alias = |a: &str, src: &str| {
        json!({"alias":a,"source":src,"identity":"a".repeat(64),
         "executable":"/srv/private/tool","variable":if src=="op"{"SAMPLE_API"}else{""},"reference":if src=="op"{"op://Sample/Demo/password"}else{""}})
    };
    let c = patched(
        &native(),
        &json!({"staging":true,"preview_domain":"preview.example.invalid","window":{"minutes":60,"max_minutes":120},
        "desktop":{"review":"ask","mcp":false,"bindings":[alias("checker","login"),alias("witness","op")]},
        "window_brief":"界".repeat(682),"window_only":["checker"],"window_tools":["checker","witness"],
        "window_checks":["checker"],"window_witnesses":["witness"]}),
    );
    validate(&c, &r)?;
    for change in [
        json!({"window_brief":"界".repeat(683)}),
        json!({"window_brief":""}),
        json!({"window_brief":"op://Example/Sample/test"}),
        json!({"window_only":["checker","checker"]}),
        json!({"window_only":"checker"}),
        json!({"window_only":["missing"]}),
        json!({"window_tools":["missing"]}),
        json!({"window_tools":["checker","checker"]}),
        json!({"window_checks":["witness"]}),
        json!({"window_checks":["checker","checker"]}),
        json!({"window_tools":[]}),
        json!({"window_witnesses":[]}),
        json!({"window":{"minutes":60,"max_minutes":59}}),
        json!({"window":{"minutes":true,"max_minutes":60}}),
        json!({"window":{"minutes":60,"max_minutes":1441}}),
        json!({"window":{"minutes":60,"max_minutes":120,"scope":"all"}}),
        json!({"window":{"minutes":0,"max_minutes":120}}),
        json!({"preview_domain":"localhost"}),
        json!({"preview_domain":"127.0.0.1"}),
        json!({"preview_domain":"foo-.invalid"}),
    ] {
        assert!(validate(&patched(&c, &change), &r).is_err(), "{change}");
    }
    for field in [
        "window",
        "desktop",
        "window_brief",
        "preview_domain",
        "staging",
    ] {
        assert!(validate(&no(&c, field), &r).is_err(), "{field}");
    }
    let offer = public(&json!({"generation":"e".repeat(64),"config":c}));
    assert_eq!(offer["remote"], true);
    for marker in [
        "repository",
        "desktop",
        "check",
        "witness",
        "preview",
        "bindings",
        "window",
        "op://",
        "/srv",
        "界",
    ] {
        assert!(
            !offer.to_string().contains(marker),
            "private scope disclosed"
        );
    }
    Ok(())
}
#[test]
fn compatibility_preview_only_works_with_public_git_and_explicit_recovery() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let driver = root.join("bin/worker-preview");
    let c = preview(&driver);
    validate(&c, &r)?;
    let c = patched(&c, &json!({"preview_recovery":true}));
    validate(&c, &r)?;
    for option in [json!(false), json!(1), json!("true"), Value::Null] {
        assert!(validate(&patched(&c, &json!({"preview_recovery":option})), &r).is_err());
    }
    for field in [
        "preview_domain",
        "staging",
        "input",
        "report",
        "preview_driver",
    ] {
        assert!(validate(&no(&c, field), &r).is_err(), "{field}");
    }
    for change in [
        json!({"preview_driver":"../driver"}),
        json!({"preview_driver":"/srv/demo/driver.sh"}),
        json!({"repository":root}),
        json!({"repository":"git@github.com:example/demo.git"}),
        json!({"repository":"https://example.invalid/fixture.git"}),
        json!({"input":"cell"}),
        json!({"runtime":"isolated-linux","image":"a".repeat(64)}),
        json!({"staging":false}),
    ] {
        assert!(validate(&patched(&c, &change), &r).is_err(), "{change}");
    }
    let issued = install(root, &r, &c)?;
    assert_eq!(issued["remote"], true);
    for field in [
        "preview_driver",
        "preview_recovery",
        "preview_domain",
        "repository",
        "brief",
    ] {
        assert!(issued.get(field).is_none());
    }
    let other = patched(
        &no(&c, "preview_recovery"),
        &json!({"target":"another","preview_driver":root.join("bin/another")}),
    );
    assert!(install(root, &r, &other).is_err());
    Ok(())
}
#[test]
fn legacy_preview_configuration_remains_auditable_but_inactive() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let c = preview(&root.join("old/driver.py"));
    let path = root.join("private/grants/sample.json");
    mkdir(path.parent().unwrap())?;
    write_json(&path, &json!({"config":c,"generation":"a".repeat(64)}))?;
    let all = records(root, &r)?;
    assert_eq!(all["sample"]["config"], c);
    assert!(active(root, &r)?.get("sample").is_none());
    assert!(diagnostics(root, &r)?.is_empty());
    assert!(install(root, &r, &c).is_err());
    revoke(root, "sample", &digest(&all["sample"]))?;
    assert_eq!(records(root, &r)?, json!({}));
    Ok(())
}

#[test]
fn old_canonical_records_and_snapshot_hashes_are_stable_across_upgrade() -> Result<()> {
    let (temp, r) = fixtures()?;
    let root = temp.path();
    let dir = root.join("private/grants");
    mkdir(&dir)?;
    let canonical = r#"{"config":{"brief":"检查样本。","input":"cell","project":"alpha","runtime":"macos","scope":"inspect","target":"sample"},"generation":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
    put(&dir.join("sample.json"), canonical.as_bytes())?;
    let old = records(root, &r)?;
    let offer = public(&old["sample"]);
    assert_eq!(offer["id"], sha(canonical));
    assert_eq!(offer, install(root, &r, &old["sample"]["config"])?);
    let mut files = Files::new();
    files.insert("报告.md".into(), b"one".to_vec());
    files.insert("notes.txt".into(), b"two".to_vec());
    let expected = format!(
        r#"{{"notes.txt":"{}","报告.md":"{}"}}"#,
        sha("two"),
        sha("one")
    );
    assert_eq!(fingerprint(&files), sha(expected));
    let before = fingerprint(&files);
    let listing = manifest(&files, &json!({"executable":["notes.txt"]}));
    assert_eq!(
        listing[0],
        json!({"path":"notes.txt","size":3,"sha256":sha("two"),"mode":"100755"})
    );
    assert_eq!(listing[1]["mode"], "100644");
    files.insert("notes.txt".into(), b"updated".to_vec());
    assert_ne!(fingerprint(&files), before);
    Ok(())
}

#[test]
fn a_new_generation_cannot_inherit_privileges_preferences_or_queued_work() -> Result<()> {
    let (temp, r) = fixtures()?;
    let root = temp.path();
    let c = local();
    let record = install(root, &r, &c)?;
    let key = string(&record, "id")?;
    let mut cfg = runtime::settings::load(root)?;
    cfg["projects"] = json!({"sample":{"effort":"high"},"other":{"effort":"low"}});
    runtime::settings::save(root, &cfg)?;
    consent::remember(root, key, "task", Some(true))?;
    assert_eq!(issue(root, &r, "sample")?, record);
    assert!(install(root, &r, &patched(&c, &json!({"scope":"deliver"}))).is_err());
    let host = mail::Host::open(root, Default::default(), true)?;
    let request = |name: &str| {
        json!({"v":2,"id":new_id(),"task":format!("delegate:{key}:inspect:{}","b".repeat(64)),
        "target":"sample","context":[name],"created_at":now(),"expires_at":after(&now(),600).unwrap()})
    };
    let paused = request("needs authentication");
    let wait = request("queued");
    for req in [&wait, &paused] {
        assert_eq!(host.accept(req, "cell")?, "NEW");
    }
    let id = string(&paused, "id")?;
    host.db.execute(
        "INSERT INTO agent_runs(job,grant_id,depth,intent) VALUES(?,?,0,'inspect')",
        [id, key],
    )?;
    host.change(id, "needs_decision", "HOST_AUTH_REQUIRED", "host", None)?;
    revoke(root, "sample", key)?;
    assert_eq!(active(root, &r)?, json!({}));
    assert_eq!(
        runtime::settings::load(root)?["projects"],
        json!({"other":{"effort":"low"}})
    );
    let fresh = install(root, &r, &c)?;
    assert_ne!(fresh["id"], key);
    assert!(!consent::remember(
        root,
        string(&fresh, "id")?,
        "task",
        None
    )?);
    assert!(revoke(root, "sample", key).is_err());
    drop(host);
    let restarted = mail::Host::open(root, Default::default(), true)?;
    restarted.tick()?;
    for q in [&paused, &wait] {
        let id = string(q, "id")?;
        assert_eq!(
            db::text(&restarted.db, "SELECT code FROM jobs WHERE id=?", [id])?.as_deref(),
            Some("GRANT_UNAVAILABLE")
        );
        assert!(!db::exists(
            &restarted.db,
            "SELECT 1 FROM events WHERE job=? AND state='dispatching'",
            [id]
        )?);
    }
    Ok(())
}

#[test]
fn approval_files_cannot_be_chosen_by_a_cell_or_aliased() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let p = root.join("private/approvals/sample.json");
    let cell = root.join("out/from-cell.json");
    write_json(&cell, &local())?;
    for name in [
        "../out/from-cell",
        "/from-cell",
        "sample.json",
        "Sample",
        "../approvals/sample",
        "",
    ] {
        assert!(issue(root, &r, name).is_err(), "{name}");
    }
    symlink(&cell, &p)?;
    assert!(issue(root, &r, "sample").is_err());
    fs::remove_file(&p)?;
    fs::hard_link(&cell, &p)?;
    assert!(issue(root, &r, "sample").is_err());
    fs::remove_file(&p)?;
    write_json(&p, &local())?;
    fs::set_permissions(&p, fs::Permissions::from_mode(0o644))?;
    assert!(issue(root, &r, "sample").is_err());
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600))?;
    issue(root, &r, "sample")?;
    assert!(active(root, &r)?["sample"].is_object());
    Ok(())
}

#[test]
fn invalid_local_settings_are_isolated_redacted_and_never_implicitly_replaced() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let good = install(root, &r, &local())?;
    let folder = root.join("private/grants");
    let file = |t: &str| folder.join(format!("{t}.json"));
    let entry = |t: &str| json!({"generation":"a".repeat(64),"config":patched(&local(),&json!({"target":t}))});
    put(&file("format"), br#"{"private":"not for the application","#)?;
    let mut policy = entry("policy");
    policy["config"]["scope"] = "unexpected".into();
    write_json(&file("policy"), &policy)?;
    write_json(&file("conflict"), &entry("unrelated"))?;
    write_json(&file("error"), &entry("error"))?;
    fs::set_permissions(file("error"), fs::Permissions::from_mode(0o644))?;
    symlink(root.join("private/missing"), file("broken"))?;
    let (all, on, issues) = snapshot_records(root, &r)?;
    assert_eq!(
        issues,
        json!([
            {"target":"broken","code":"GRANT_FILE"},{"target":"conflict","code":"GRANT_CONFLICT"},
            {"target":"error","code":"GRANT_FILE"},{"target":"format","code":"GRANT_FORMAT"},
            {"target":"policy","code":"GRANT_POLICY"}
        ])
        .as_array()
        .unwrap()
        .clone()
    );
    assert_eq!(all, on);
    assert_eq!(all.as_object().unwrap().len(), 1);
    assert_eq!(public(&on["sample"]), good);
    assert!(install(root, &r, &entry("broken")["config"]).is_err());
    assert!(file("broken").is_symlink());
    assert!(install(root, &r, &entry("format")["config"]).is_err());
    assert!(fs::read_to_string(file("format"))?.contains("not for the application"));
    Ok(())
}

#[test]
fn slots_include_plans_and_valid_and_held_project_names() -> Result<()> {
    let (tmp, mut r) = fixtures()?;
    let root = tmp.path();
    let dir = root.join("private/plans");
    mkdir(&dir)?;
    put(&dir.join("held.json"), b"{}")?;
    assert!(install(root, &r, &patched(&local(), &json!({"target":"held"}))).is_err());
    for i in 0..126 {
        r["targets"][format!("t{i}")] = json!({"handler":"text-only"});
    }
    assert!(install(root, &r, &local()).is_err());
    fs::remove_file(dir.join("held.json"))?;
    let mut snapshot = local();
    install(root, &r, &snapshot)?;
    assert!(install(
        root,
        &r,
        &patched(&local(), &json!({"target":"one-too-many"}))
    )
    .is_err());
    r["targets"] = json!({});
    for i in 0..15 {
        snapshot["target"] = json!(format!("additional{i}"));
        install(root, &r, &snapshot)?;
    }
    assert!(install(root, &r, &patched(&local(), &json!({"target":"seventeen"}))).is_err());
    assert_eq!(records(root, &r)?.as_object().unwrap().len(), 16);
    Ok(())
}

#[test]
fn closing_authority_cannot_be_revoked_while_a_window_is_outstanding() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let db = db::connect(root)?;
    let cfg = patched(
        &native(),
        &json!({"staging":true,"preview_domain":"preview.example.invalid",
        "desktop":{"review":"ask","bindings":[],"mcp":false},"window":{"minutes":60,"max_minutes":120}}),
    );
    let offer = install(root, &r, &cfg)?;
    let token = string(&offer, "id")?;
    let id = new_id();
    windows::claim(
        &db,
        windows::Claim {
            job: &id,
            config: &cfg,
            token,
            revision: &"b".repeat(40),
            action: "open",
            parent: None,
        },
    )?;
    for phase in [
        "preparing",
        "working",
        "ready",
        "unverified",
        "closing",
        "unknown",
        "failed",
    ] {
        db.execute("UPDATE test_windows SET state=? WHERE id=?", [phase, &id])?;
        assert!(revoke(root, "sample", token).is_err(), "{phase}");
        assert_eq!(public(&active(root, &r)?["sample"]), offer);
    }
    db.execute("UPDATE test_windows SET state='closed' WHERE id=?", [id])?;
    revoke(root, "sample", token)?;
    assert_eq!(active(root, &r)?, json!({}));
    Ok(())
}

fn bundle(root: &Path, raw: &[u8]) -> Result<Files> {
    let id = sha(raw);
    put(&root.join(format!("out/bundle-{id}.json")), raw)?;
    candidate(root, &local(), Some(&id))
}

#[test]
fn cell_bundle_must_match_its_only_authorized_source() -> Result<()> {
    let (temp, r) = fixtures()?;
    let root = temp.path();
    let data = br#"{"note.txt":"cell-only"}"#;
    let key = sha(data);
    let path = root.join(format!("out/bundle-{key}.json"));
    let project = root.join("private/projects/alpha");
    mkdir(&project)?;
    put(&project.join("note.txt"), b"host-only")?;
    let c = no(&local(), "input");
    install(root, &r, &c)?;
    assert!(candidate(root, &local(), None).is_err());
    assert!(candidate(root, &local(), Some(&key)).is_err());
    assert_eq!(bundle(root, data)?["note.txt"], b"cell-only");
    assert_eq!(candidate(root, &c, None)?["note.txt"], b"host-only");
    assert!(candidate(root, &c, Some(&key)).is_err());
    for bytes in [
        &b"{}"[..],
        &br#"{"note.txt":3}"#[..],
        &br#"{"a":"text","\u0061":"b"}"#[..],
        &b" \n \r"[..],
        &b"\xff"[..],
    ] {
        assert!(bundle(root, bytes).is_err());
    }
    put(&path, b"tampered")?;
    assert!(candidate(root, &local(), Some(&key)).is_err());
    let elsewhere = root.join("private/elsewhere");
    put(&elsewhere, data)?;
    fs::remove_file(&path)?;
    symlink(&elsewhere, &path)?;
    assert!(candidate(root, &local(), Some(&key)).is_err());
    fs::remove_file(path)?;
    fs::rename(root.join("out"), root.join("mail-elsewhere"))?;
    symlink(root.join("mail-elsewhere"), root.join("out"))?;
    assert!(bundle(root, data).is_err(), "redirected out directory");
    Ok(())
}

#[test]
fn bundle_keeps_crlf_through_staging_and_recheck() -> Result<()> {
    let (temp, _) = fixtures()?;
    let root = temp.path();
    let mixed = "line\r\n第二行\nthird\r\n\r\nlast\r\n";
    let raw = json!({"unix.txt":"plain\n","mixed.txt":mixed}).to_string();
    let files = bundle(root, raw.as_bytes())?;
    assert_eq!(files["mixed.txt"], mixed.as_bytes());
    assert_eq!(
        fingerprint(&files),
        digest(&json!({"unix.txt":sha("plain\n"),"mixed.txt":sha(mixed)}))
    );
    let dir = root.join("stage");
    stage(&dir, &files, &Value::Null)?;
    assert_eq!(fs::read(dir.join("mixed.txt"))?, mixed.as_bytes());
    assert_eq!(snapshot(&dir, false)?, files);
    assert_eq!(candidate(root, &local(), Some(&sha(&raw)))?, files);
    assert!(snapshot(&dir, true).is_err());
    for bad in [
        json!({"sample.txt":"lone\r"}),
        json!({"sample.txt":"bad\r\r\n"}),
        json!({"sample.txt":"\r\n \r\n"}),
        json!({"sample.txt":"header\r\napi_key=synthetic\r\n"}),
        json!({"bad\r\nname":"ok\r\n"}),
        json!({"sample.txt":"header\r\n\x01"}),
    ] {
        assert!(bundle(root, bad.to_string().as_bytes()).is_err());
    }
    Ok(())
}

#[test]
fn bundle_aliases_instructions_and_partial_paths_are_rejected() -> Result<()> {
    let (temp, _) = fixtures()?;
    let root = temp.path();
    let mut invalid = Vec::new();
    for path in [
        "",
        "/root.txt",
        "../escape",
        "a/../b",
        "./test",
        "a//b",
        "a/",
        "a\\b",
        ".hidden",
        "a/.env",
        "a/.git/config",
        "AGENTS.md",
        "sub/agents.OVERRIDE.md",
        "reports/tmp/data.txt",
        "node_modules/pkg/data",
        "project/NODE_MODULES/data",
        "keys/server.pem",
        "keys/access.key",
        "auth.json",
        "keys/id_rsa",
        "foo:bar",
        "sub/folder./file",
        " space/dir",
        "uid\u{202e}.txt",
        "AGENTſ.md",
        "file\u{200b}.txt",
        "demo\u{a0}.md",
        "row\u{2028}.md",
        &("a/".repeat(16) + "file"),
        &"a".repeat(241),
    ] {
        let text = json!({path:"synthetic"}).to_string();
        if bundle(root, text.as_bytes()).is_ok() {
            invalid.push(path.to_owned())
        }
    }
    for (a, b) in [
        ("a", "A"),
        ("a/b", "a"),
        ("Co/a", "co/B"),
        ("x/é", "x/e\u{301}"),
        ("o/ß.txt", "O/SS.txt"),
        ("sigma/ς", "sigma/σ"),
        ("report/ﬂow", "report/flow"),
        ("ß", "ẞ"),
    ] {
        let text = json!({a:"one",b:"two"}).to_string();
        if bundle(root, text.as_bytes()).is_ok() {
            invalid.push(format!("alias {a} = {b}"))
        }
    }
    assert!(
        invalid.is_empty(),
        "accepted forbidden fixture paths: {invalid:?}"
    );
    for key in ["api_key", "password", "access_token", "client_secret"] {
        let text = json!({"notes.txt":format!("{key}=synthetic")}).to_string();
        assert!(bundle(root, text.as_bytes()).is_err());
    }
    assert_eq!(
        bundle(root, "{\"员工资料.md\":\"合成\"}".as_bytes())?.len(),
        1
    );
    Ok(())
}

#[test]
fn snapshot_validation_refuses_unsafe_exports_before_staging() -> Result<()> {
    let (temp, _) = fixtures()?;
    let base = temp.path();
    let project = base.join("private/projects/alpha");
    mkdir(&project)?;
    let source = project.join("ordinary.txt");
    put(&source, b"valid")?;
    let mut missed = vec![];
    for (name, data) in [
        (".hidden", &b"hidden"[..]),
        ("AGENTS.md", b"instructions"),
        ("credentials.txt", b"data"),
        ("raw.bin", b"\xff"),
        ("sample", b"body\0"),
        ("key-source", b"-----BEGIN PRIVATE KEY-----"),
        ("too-big", &vec![b'a'; 4 * 1024 * 1024 + 1]),
        ("host-path.rs", b"/Users/sample/private"),
        (
            "local-connection.md",
            b"postgres://sample:synthetic@localhost/db",
        ),
        ("hidden-id.ts", b"sample -----BEGIN SAMPLE PRIVATE KEY"),
        ("secret.pem", b"inert"),
    ] {
        let path = project.join(name);
        put(&path, data)?;
        if snapshot(&project, false).is_ok() {
            missed.push(name)
        }
        fs::remove_file(path)?;
    }
    assert!(missed.is_empty(), "unsafe exports not rejected: {missed:?}");
    let alias = project.join("test-alias");
    symlink(&source, &alias)?;
    assert!(snapshot(&project, false).is_err());
    fs::remove_file(&alias)?;
    fs::hard_link(&source, &alias)?;
    assert!(snapshot(&project, false).is_err());
    fs::remove_file(&alias)?;
    assert_eq!(snapshot(&project, false)?["ordinary.txt"], b"valid");
    put(
        &project.join("source.ts"),
        b"const password = getCredentialFromManager()",
    )?;
    assert_eq!(
        snapshot(&project, false)?.len(),
        2,
        "source mentioning field names is valid"
    );
    Ok(())
}

#[test]
fn a_delivery_is_all_or_nothing_and_must_not_replace_prior_evidence() -> Result<()> {
    let (temp, _) = fixtures()?;
    let root = temp.path();
    let dir = root.join("work");
    mkdir(&dir)?;
    assert!(snapshot(&dir, true).is_err());
    let valid = dir.join("evidence.md");
    put(&valid, b"safe evidence")?;
    for (path, data) in [
        (" report.txt", &b"ok"[..]),
        ("a:b.txt", b"ok"),
        ("a\\b.txt", b"ok"),
        ("action.sh", b"exit 0"),
        ("script.txt", b" #!/bin/sh\nexit 0"),
        ("leak.json", b"api_key=synthetic"),
        ("binary.txt", b"\xff"),
        ("x.log", &vec![b'a'; 2 * 1024 * 1024 + 1]),
        ("a.txt", b"/Users/Example User/Development"),
        ("a.txt", b"/private/tmp/work/report"),
        ("a.txt", b"/Volumes/data"),
        ("a.txt", b"/var/folders/sample"),
        ("a.txt", b"example-mac.local"),
    ] {
        let item = dir.join(path);
        put(&item, data)?;
        assert!(snapshot(&dir, true).is_err(), "{path}");
        fs::remove_file(item)?;
    }
    fs::set_permissions(&valid, fs::Permissions::from_mode(0o700))?;
    assert!(snapshot(&dir, true).is_err());
    fs::set_permissions(&valid, fs::Permissions::from_mode(0o600))?;
    let files = snapshot(&dir, true)?;
    let id = new_id();
    let target = root.join("private/deliveries").join(&id);
    let mut unsafe_output = files.clone();
    unsafe_output.insert("foo.sh".into(), b"invalid".to_vec());
    assert!(save(root, &id, &unsafe_output, false).is_err());
    assert!(!target.exists());
    save(root, &id, &files, false)?;
    assert_eq!(snapshot(&target, true)?, files);
    assert!(save(root, &id, &files, false).is_err());
    for idx in 1..=32 {
        put(&dir.join(format!("file-{idx}.md")), b"file")?;
    }
    assert!(snapshot(&dir, true).is_err());
    fs::remove_file(dir.join("file-32.md"))?;
    assert_eq!(snapshot(&dir, true)?.len(), 32);
    Ok(())
}

#[test]
fn exact_utf8_raw_and_escaped_output_limits() -> Result<()> {
    let (temp, _) = fixtures()?;
    let root = temp.path();
    let limit = 4 * 1024 * 1024;
    let room = limit - br#"{"a":""}"#.len();
    let mut bytes = json!({"a":"字".repeat(room/3)+&"x".repeat(room%3)})
        .to_string()
        .into_bytes();
    assert_eq!(bytes.len(), limit);
    assert_eq!(bundle(root, &bytes)?["a"].len(), room);
    bytes.push(b' ');
    assert!(bundle(root, &bytes).is_err());
    let mut many = json!({});
    for i in 0..1000 {
        many[format!("file-{i}")] = "valid".into();
    }
    assert_eq!(bundle(root, many.to_string().as_bytes())?.len(), 1000);
    many["too-many"] = "over".into();
    assert!(bundle(root, many.to_string().as_bytes()).is_err());
    let mut nested = json!({});
    for i in 0..751 {
        nested[format!("d{i}/a/b/x.txt")] = "valid".into();
    }
    assert!(bundle(root, nested.to_string().as_bytes()).is_err());
    let room = limit - br#"{"notes.txt":""}"#.len();
    let mut files = Files::new();
    files.insert(
        "notes.txt".into(),
        ("\"".repeat(room / 2) + &"x".repeat(room % 2)).into_bytes(),
    );
    assert_eq!(artifact(&files)?.to_string().len(), limit);
    files.get_mut("notes.txt").unwrap().push(b'x');
    assert!(artifact(&files).is_err());
    Ok(())
}

fn driver(folder: &Path, answer: &Value, barrier: bool) -> Result<PathBuf> {
    mkdir(folder)?;
    let path = folder.join("fixture-preview");
    let wait = if barrier {
        r#"i=0
while test ! -f proceed; do
 i=$((i + 1))
 test "$i" -lt 200 || exit 4
 /bin/sleep 0.02
done"#
    } else {
        ""
    };
    let text = format!(
        r#"#!/bin/sh
request=$(/bin/cat)
test "$request" = '{{"action":"recover"}}' || exit 9
printf 'call\n' >> calls
{wait}
printf '%s\n' '{answer}'
"#
    );
    put(&path, text.as_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

#[test]
fn preview_recovery_is_a_separate_explicit_authority_and_keeps_discovery_live() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let dir = root.join("driver");
    let path = driver(
        &dir,
        &json!({"state":"recovered","removed":2,"pending":1,"private":"not to disclose"}),
        false,
    )?;
    let cfg = preview(&path);
    let g = install(root, &r, &cfg)?;
    let h = mail::Host::open(root, Default::default(), true)?;
    let status = root.join("private/preview-recovery.json");
    recover_previews(&h, &[])?;
    assert!(!status.try_exists()? && !dir.join("calls").try_exists()?);
    revoke(root, "sample", string(&g, "id")?)?;
    let opt = patched(&cfg, &json!({"preview_recovery":true}));
    let g = install(root, &r, &opt)?;
    let hello = new_id();
    write_json(
        &root.join(format!("out/hello-{hello}.json")),
        &json!({"hello":1,"id":hello,"versions":[2],"created_at":now()}),
    )?;
    recover_previews(&h.cleanup_worker()?, &[])?;
    assert!(!dir.join("calls").try_exists()?);
    recover_previews(&h, &[])?;
    let result = read_json(&status, 1024)?;
    assert!(result["checked_at"].is_i64());
    assert_eq!(
        no(&result, "checked_at"),
        json!({"drivers":1,"pending":1,"removed":2,"errors":0})
    );
    assert_eq!(
        read_json(&root.join(format!("in/hello-{hello}.json")), 1024)?["busy"],
        true
    );
    revoke(root, "sample", string(&g, "id")?)?;
    recover_previews(&h, &[])?;
    assert_eq!(fs::read_to_string(dir.join("calls"))?, "call\n");
    Ok(())
}

#[test]
fn cross_mailbox_preview_recovery_cannot_share_a_journal() -> Result<()> {
    let (one, route_one) = fixtures()?;
    let (two, route_two) = fixtures()?;
    let dir = one.path().join("driver");
    let file = driver(
        &dir,
        &json!({"state":"recovered","pending":0,"removed":1}),
        false,
    )?;
    let cfg = patched(&preview(&file), &json!({"preview_recovery":true}));
    install(one.path(), &route_one, &cfg)?;
    install(two.path(), &route_two, &cfg)?;
    let roots = vec![one.path().to_owned(), two.path().to_owned()];
    for root in &roots {
        let h = mail::Host::open(root, Default::default(), true)?;
        recover_previews(&h, &roots)?;
        let stats = read_json(&root.join("private/preview-recovery.json"), 1024)?;
        assert_eq!(
            no(&stats, "checked_at"),
            json!({"drivers":1,"pending":0,"removed":0,"errors":1})
        );
    }
    assert!(!dir.join("calls").try_exists()?);
    Ok(())
}

#[test]
fn preview_driver_errors_report_counts_only_and_never_restart_a_turn() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let dir = root.join("driver");
    let h = mail::Host::open(root, Default::default(), true)?;
    for invalid in [
        json!({"state":"error","private":"test-only"}),
        json!({"state":"recovered","pending":false,"removed":-1}),
        json!({"state":"recovered","pending":0,"removed":true}),
    ] {
        let path = driver(&dir, &invalid, false)?;
        install(
            root,
            &r,
            &patched(&preview(&path), &json!({"preview_recovery":true})),
        )?;
        recover_previews(&h, &[])?;
        let stats = read_json(&root.join("private/preview-recovery.json"), 1024)?;
        assert_eq!(
            no(&stats, "checked_at"),
            json!({"drivers":1,"removed":0,"pending":0,"errors":1})
        );
    }
    fs::set_permissions(
        dir.join("fixture-preview"),
        fs::Permissions::from_mode(0o777),
    )?;
    recover_previews(&h, &[])?;
    let stats = read_json(&root.join("private/preview-recovery.json"), 1024)?;
    assert_eq!(stats["errors"], 1);
    assert_eq!(fs::read_to_string(dir.join("calls"))?, "call\ncall\ncall\n");
    assert!(!db::exists(&h.db, "SELECT 1 FROM jobs", [])?);
    Ok(())
}

#[test]
fn another_preview_revoked_while_first_is_running_never_starts() -> Result<()> {
    let (tmp, r) = fixtures()?;
    let root = tmp.path();
    let a = root.join("first");
    let b = root.join("second");
    let success = json!({"state":"recovered","pending":0,"removed":1});
    let first = driver(&a, &success, true)?;
    let second = driver(&b, &success, false)?;
    install(
        root,
        &r,
        &patched(
            &preview(&first),
            &json!({"preview_recovery":true,"target":"first"}),
        ),
    )?;
    let later = install(
        root,
        &r,
        &patched(
            &preview(&second),
            &json!({"preview_recovery":true,"target":"second"}),
        ),
    )?;
    let h = mail::Host::open(root, Default::default(), true)?;
    std::thread::scope(|scope| -> Result<()> {
        let revoker = scope.spawn(|| -> Result<()> {
            let end = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !a.join("calls").try_exists()? {
                ensure!(std::time::Instant::now() < end, "MISSING_FIRST_START");
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            revoke(root, "second", string(&later, "id")?)?;
            put(&a.join("proceed"), b"yes")?;
            Ok(())
        });
        recover_previews(&h, &[])?;
        revoker.join().unwrap()
    })?;
    assert!(!b.join("calls").try_exists()?);
    let stats = read_json(&root.join("private/preview-recovery.json"), 1024)?;
    assert_eq!(
        no(&stats, "checked_at"),
        json!({"drivers":1,"removed":1,"pending":0,"errors":0})
    );
    Ok(())
}

#[test]
fn rejected_staging_creates_nothing_through_a_replaced_parent() -> Result<()> {
    let (temp, _) = fixtures()?;
    let work = temp.path().join("stage");
    let other = temp.path().join("other");
    mkdir(&work)?;
    mkdir(&other)?;
    symlink(&other, work.join("link"))?;
    let files = Files::from([("link/nested/file.txt".to_owned(), b"private".to_vec())]);
    assert!(stage(&work, &files, &Value::Null).is_err());
    assert_eq!(
        fs::read_dir(&other)?.count(),
        0,
        "linked parent was written before rejection"
    );
    let files = Files::from([("file.txt".to_owned(), b"private".to_vec())]);
    assert!(stage(&work.join("link/new"), &files, &Value::Null).is_err());
    assert_eq!(
        fs::read_dir(&other)?.count(),
        0,
        "linked staging root was written before rejection"
    );
    Ok(())
}

#[test]
fn standing_and_legacy_slots_agree_about_retired_names() -> Result<()> {
    let (temp, route) = fixtures()?;
    let root = temp.path();
    install(root, &route, &local())?;
    let plans = root.join("private/plans");
    mkdir(&plans)?;
    let blocked = plans.join("sample.json");
    symlink("missing.json", &blocked)?;
    assert_eq!(slots(root, "plans")?, 1);
    assert!(active(root, &route)?.get("sample").is_none());
    assert_eq!(
        diagnostics(root, &route)?,
        [json!({"target":"sample","code":"GRANT_CONFLICT"})]
    );
    assert!(install(root, &route, &local()).is_err());
    fs::remove_file(blocked)?;
    assert!(active(root, &route)?.get("sample").is_some());
    Ok(())
}
#[test]
fn mismatched_target_cannot_revoke_displaced_authority() -> Result<()> {
    let (temp, route) = fixtures()?;
    let root = temp.path();
    let grant = install(root, &route, &local())?;
    let path = root.join("private/grants/sample.json");
    let displaced = path.with_file_name("other.json");
    fs::rename(&path, &displaced)?;
    assert!(revoke(root, "other", grant["id"].as_str().unwrap()).is_err());
    assert!(displaced.exists());
    fs::rename(&displaced, &path)?;
    revoke(root, "sample", grant["id"].as_str().unwrap())?;
    Ok(())
}
