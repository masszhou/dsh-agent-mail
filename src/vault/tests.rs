use super::*;
use crate::consent::fixture::Fixture;
use std::os::unix::fs::{symlink, PermissionsExt};

#[test]
fn rejects_mutable_program_unsafe_variables_and_vault_readers() -> Result<()> {
    let mut f = Fixture::new(false)?;
    let op = f.set_provider("exit 79")?;
    let b = f.add_tool("normal", "once", "exit 0")?;
    let exe = PathBuf::from(crate::string(&b, "executable")?);
    let link = f.root.join("tool-link");
    symlink(&exe, &link)?;
    let mut binding =
        json!({"alias":"test","source":"once","variable":"FIXTURE_ACCESS","executable":link});
    assert_eq!(validate(&binding)?["executable"], json!(exe));
    for variable in [
        "NPM_TOKEN",
        "CLOUDFLARE_API_TOKEN",
        "PGPASSWORD",
        "SUPABASE_ACCESS_TOKEN",
    ] {
        binding["variable"] = json!(variable);
        assert!(validate(&binding).is_ok());
    }
    for variable in [
        "",
        "LC_CTYPE",
        "PATH",
        "HOME",
        "SSL_CERT_FILE",
        "ENV",
        "XDG_CONFIG_HOME",
        "GIT_CONFIG",
        "OP_SERVICE_ACCOUNT_TOKEN",
        "CODEX_HOME",
        "NODE_OPTIONS",
        "DYLD_LIBRARY_PATH",
        "PYTHONPATH",
        "NPM_CONFIG_USERCONFIG",
        "A=B",
        "foo",
    ] {
        binding["variable"] = json!(variable);
        assert!(validate(&binding).is_err(), "{variable}");
    }
    binding["variable"] = json!("FIXTURE_ACCESS");
    for alias in ["..", "-name", "Name", "x/../../a", "a b", "a.b", "🚫", ""] {
        binding["alias"] = json!(alias);
        assert!(validate(&binding).is_err());
    }
    binding["alias"] = json!("test");
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o722))?;
    assert!(validate(&binding).is_err());
    let reader_alias = f.root.join("hidden-reader");
    fs::hard_link(&op, &reader_alias)?;
    for src in ["login", "op", "keychain", "once"] {
        let b = json!({"alias":"alias","source":src,"executable":reader_alias});
        assert_eq!(validate(&b).unwrap_err().to_string(), "CREDENTIAL_MANAGER");
    }
    Ok(())
}

#[test]
fn private_override_rejects_repeated_keys_symlinks_and_unsafe_ownership() -> Result<()> {
    let f = Fixture::new(false)?;
    let op = f.set_provider("printf synthetic")?;
    let field = "op://Fixture/Sample/password";
    let config = f.root.join(".config/dsh-agent-mail/op.json");
    assert!(check_op(field, Some("synthetic")));
    assert!(!check_op(field, Some("different")));
    for body in [
        format!(r#"{{"executable":{0},"executable":{0}}}"#, json!(op)),
        format!(r#"{{"executable":{},"args":[]}}"#, json!(op)),
        r#"{"executable":"relative"}"#.into(),
        r#"[]"#.into(),
    ] {
        crate::put(&config, body.as_bytes())?;
        assert_eq!(
            read_op(field, &mut |_| Ok(())).unwrap_err().to_string(),
            "OP_CLI"
        );
    }
    let link = f.root.join("symlink");
    symlink(&op, &link)?;
    crate::write_json(&config, &json!({"executable":link}))?;
    assert!(op_program().is_err());
    let op = f.set_provider("printf synthetic")?;
    fs::set_permissions(&config, fs::Permissions::from_mode(0o644))?;
    assert!(op_program().is_err());
    fs::set_permissions(&config, fs::Permissions::from_mode(0o400))?;
    fs::set_permissions(&op, fs::Permissions::from_mode(0o755))?;
    assert!(op_program().is_err());
    fs::set_permissions(&op, fs::Permissions::from_mode(0o500))?;
    fs::hard_link(&op, f.root.join("dup"))?;
    assert!(op_program().is_err());
    Ok(())
}
#[test]
fn field_formats_and_invalid_probe_never_run_provider() -> Result<()> {
    let f = Fixture::new(false)?;
    f.set_provider("echo read >> \"$HOME/reads\"; printf fixture")?;
    for r in [
        "op://Example/Test/password",
        "op://示例/条目/字段",
        "op://Vault/Item/section/field",
    ] {
        assert!(valid_ref(r));
    }
    for r in [
        "",
        "op://Vault/Item",
        "op://bad/../../field",
        "op://Vault//field",
        "op://Vault/name/field?opt",
        "op://Vault/name/field#hash",
        "op:// Vault/name/field",
        "op://Vault/name/field\n",
        "op://Vault/%2f/field",
        "op://Vault/name/one/two/three",
    ] {
        assert!(!valid_ref(r));
        assert!(!check_op(r, None));
    }
    for marker in ["", "\n", " ", "\0"] {
        assert!(!check_op("op://Fixture/Item/password", Some(marker)));
    }
    assert!(!f.root.join("reads").exists());
    Ok(())
}
#[test]
fn hints_distinguish_credential_failure_from_expected_anonymous_access() -> Result<()> {
    for (diagnostic, hint) in [
        ("Service Account key invalid", "OP_ACCOUNT"),
        ("Keychain unreadable", "OP_ACCOUNT"),
        ("not signed in", "OP_UNLOCK"),
        ("locked", "OP_UNLOCK"),
        ("field not found", "OP_FIELD"),
        ("isn't a valid vault", "OP_UNAVAILABLE"),
        ("request failed", "OP_UNAVAILABLE"),
    ] {
        assert_eq!(op_hint(diagnostic.as_bytes()), hint);
    }
    assert!(AUTH_REJECTION.is_match("invalid login credentials"));
    assert!(AUTH_REJECTION.is_match("password authentication failed for user"));
    assert!(!AUTH_REJECTION.is_match("HTTP 401 Unauthorized"));
    assert!(!AUTH_REJECTION.is_match("HTTP 403"));
    let f = Fixture::new(false)?;
    f.set_provider(
        "printf 'ignored sensitive details'; echo 'keychain account details' >&2; exit 1",
    )?;
    assert_eq!(
        read_op("op://Test/Sample/password", &mut |_| Ok(()))
            .unwrap_err()
            .to_string(),
        "OP_ACCOUNT"
    );
    assert!(!check_op("op://Test/Sample/password", None));
    Ok(())
}
#[test]
fn zero_cost_keychain_tests_reject_missing_id_and_ignore_actual_user_entries() {
    assert!(save("fixture").is_err());
    assert!(forget("").is_err());
    assert!(keychain::read("../").is_err());
    assert!(keychain::read(&"a".repeat(32)).is_err());
}
#[test]
fn simultaneous_stream_filtering_blocks_raw_encoded_and_split_credentials() {
    let marker = "Synthetic Field 564!";
    for raw in [
        marker.to_owned(),
        STANDARD_NO_PAD.encode(marker),
        hex::encode_upper(marker),
        "Synthetic\nField 564!".into(),
        "Synthetic%20Field%20564%21".into(),
        "api_key = short".into(),
        "abcDEF".repeat(10),
        r#"{"access_token":"sensitive"}"#.into(),
        "op://Test/example/token".into(),
        "Basic ab".into(),
    ] {
        let raw_bytes = raw.as_bytes();
        assert!(
            safe(raw_bytes, b"diagnostic", Some(marker)).is_none(),
            "failed mask"
        );
    }
    assert!(safe(b"Synthetic Field ", b"564!", Some(marker)).is_none());
    let public = format!(
        "{}\nhttps://testing-worker-78b41230122ab5.example.invalid\n",
        "-".repeat(72)
    );
    assert_eq!(
        safe(public.as_bytes(), b"", None),
        Some((public, String::new()))
    );
}
#[test]
fn safe_allows_hex_digests_and_long_identifiers_while_blocking_opaque_tokens() {
    let git_sha = "7489c044c0065599a1b2c3d4e5f60718293a4b5c";
    let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let deployment_out = format!(
        "Created: 2026-12-30T10:00:00Z\nVersion ID: 123e4567-e89b-12d3-a456-426614174000\nCommit: {git_sha}\nDigest: {sha256}\nWorker: production-edge-gateway-service-primary-deployment-name\nMetric: database_connection_pool_read_replica_latency_ms\n"
    );
    assert_eq!(
        safe(deployment_out.as_bytes(), b"", None),
        Some((deployment_out.clone(), String::new()))
    );
    // An actual injected secret that happens to be 40-char hex must STILL be blocked via `leak`.
    assert!(safe(deployment_out.as_bytes(), b"", Some(git_sha)).is_none());
    assert!(safe(deployment_out.as_bytes(), b"", Some(sha256)).is_none());
    // High-entropy opaque tokens without an explicit label must still be withheld.
    for opaque in [
        "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
        "dGhpcyBpcyBhIHN5bnRoZXRpYyBiYXNlNjQgdG9rZW4=",
        "x9k2m7p4q1w8e5r3t6y0u2i4o6a8s1d3f5g7h9j2",
        "result=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
    ] {
        assert!(
            safe(opaque.as_bytes(), b"", None).is_none(),
            "opaque token was not withheld: {opaque}"
        );
    }
}
#[test]
fn legacy_json_and_uri_component_spellings_are_also_withheld() {
    let pairs = [
        ("abc~f*g+ h", "abc~f%2Ag%2B%20h"),
        ("abc~f*g+ h", "abc%7Ef*g%2B+h"),
        ("中文🎵", r"\u4e2d\u6587\ud83c\udfb5"),
        ("ï-test-é\"", r#"\u00ef-test-\u00e9\""#),
    ];
    let missed: Vec<_> = pairs
        .iter()
        .enumerate()
        .filter_map(|(index, (token, spelling))| {
            safe(spelling.as_bytes(), b"diagnostic", Some(token)).map(|_| index)
        })
        .collect();
    assert!(missed.is_empty(), "unfiltered encodings: {missed:?}");
}
#[test]
fn draining_both_streams_timeout_and_cancellation_have_distinct_codes() -> Result<()> {
    fn local(cmd: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .arg("-c")
            .arg(cmd);
        command
    }
    let body = run(
        local("cat; echo error >&2; exit 19"),
        256,
        5,
        Some(b"literal"),
        &mut |_| Ok(()),
    )?;
    assert_eq!(body.code, 19);
    assert_eq!(&body.out[..], b"literal");
    assert_eq!(&body.err[..], b"error\n");
    let err = run(
        local("printf 'x%n'; printf 'be verbose' >&2"),
        3,
        5,
        None,
        &mut |_| Ok(()),
    )
    .err()
    .unwrap();
    assert_eq!(err.to_string(), "OUTPUT_LIMIT_UNKNOWN");
    let err = run(local("sleep 5"), 64, 1, None, &mut |_| Ok(()))
        .err()
        .unwrap();
    assert_eq!(err.to_string(), "TIMEOUT_UNKNOWN");
    let mut beats = 0;
    let err = run(local("sleep 5"), 64, 5, None, &mut |_| {
        beats += 1;
        ensure!(beats < 3);
        Ok(())
    })
    .err()
    .unwrap();
    assert_eq!(err.to_string(), "CANCELLED");
    Ok(())
}

use crate::consent::{
    self,
    fixture::{answer_for, script},
    Session,
};
struct Pipe {
    reader: File,
    msg: PathBuf,
    path: PathBuf,
}
impl Pipe {
    fn new(work: &Path, alias: &str, cwd: &str, args: &[&str]) -> Result<Self> {
        let dir = work.join(".mail-cli");
        let id = random(16);
        let path = dir.join(format!("{id}.pipe"));
        let msg = dir.join(format!("{id}.req"));
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        ensure!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0);
        let reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)?;
        crate::write_json(&msg, &json!({"alias":alias,"args":args,"cwd":cwd}))?;
        Ok(Self { reader, msg, path })
    }
    fn receive(self) -> Result<Value> {
        use std::io::{BufRead, BufReader};
        // A broker reply, like the real client expects, ends at LF. Do not
        // wait for EOF on a nonblocking FIFO after a complete response.
        let mut bytes = vec![];
        if let Err(e) = BufReader::new(self.reader).read_until(b'\n', &mut bytes) {
            return Err(anyhow!(
                "FIFO receive failure after {} bytes: {}",
                bytes.len(),
                e
            ));
        }
        ensure!(bytes.ends_with(b"\n"), "INCOMPLETE_REPLY");
        crate::decode(&bytes)
    }
}
fn run_fixture(source: &str, body: &str) -> Result<(Fixture, Session, Broker, PathBuf)> {
    let mut f = Fixture::new(false)?;
    f.add_tool("sample", source, body)?;
    f.create("")?;
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work.join("project"))?;
    let mut session = f.session()?;
    let broker = session.broker(&work)?;
    Ok((f, session, broker, work))
}
#[test]
fn bound_directory_and_op_repair_never_resolve_a_second_path() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture(
        "op",
        r#"test "$DEMO_ACCESS" = "value-example" && printf 'ok\n' >> actual && printf 'verified\n'"#,
    )?;
    f.set_provider(r#"echo read >> "$HOME/reads"; if test ! -f "$HOME/fixed"; then echo 'field not found: private' >&2; exit 1;fi; printf 'value-example'"#)?;
    let io = Pipe::new(&work, "sample", "project", &["inspect"])?;
    let mut decisions = vec![];
    broker.poll(&mut session, &mut |event| {
        if event.is_empty() {
            for p in consent::pending(&f.root)? {
                decisions.push(p["kind"].clone());
                assert!(!p.to_string().contains("op://"));
                if p["kind"] == "credential" {
                    fs::rename(work.join("project"), work.join("preserved"))?;
                    crate::mkdir(&work.join("project"))?;
                    fs::write(f.root.join("fixed"), b"x")?;
                }
                f.cmd(&answer_for(&p, "once"))?;
            }
        }
        Ok(())
    })?;
    let r = io.receive()?;
    assert_eq!(r["result"], "OK");
    assert_eq!(r["stdout"], "verified\n");
    assert_eq!(decisions, vec!["tool", "credential"]);
    assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\nread\n");
    assert_eq!(fs::read_to_string(work.join("preserved/actual"))?, "ok\n");
    assert!(!work.join("project/actual").exists());
    f.no_secrets(&["value-example", "op://", "field not found: private"])?;
    Ok(())
}
#[test]
fn approval_precedes_credential_access_and_a_rejection_never_replays() -> Result<()> {
    for mode in ["deny", "anonymous", "rejected"] {
        let (f, mut session, mut broker, work) = run_fixture(
            "op",
            r#"echo call >> count; if test "$1" = rejected; then echo 'password authentication failed' >&2; else echo 'HTTP 401 Unauthorized' >&2;fi;exit 9"#,
        )?;
        f.set_provider("echo read >> \"$HOME/reads\"; printf 'synthetic-only'")?;
        let io = Pipe::new(&work, "sample", ".", &[mode])?;
        let mut decisions = vec![];
        broker.poll(&mut session, &mut |code| {
            if code.is_empty() {
                for p in consent::pending(&f.root)? {
                    if p["kind"] == "tool" {
                        assert!(!f.root.join("reads").exists());
                    }
                    decisions.push(p["kind"].clone());
                    f.cmd(&answer_for(
                        &p,
                        if mode == "deny" { "deny" } else { "once" },
                    ))?;
                }
            }
            Ok(())
        })?;
        let result = io.receive()?;
        if mode == "deny" {
            assert_eq!(result["result"], "DENIED");
            assert!(!f.root.join("reads").exists());
            assert!(!work.join("count").exists());
        } else {
            assert_eq!(result["result"], "CLI_FAILED");
            assert_eq!(result["exit"], 9);
            assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\n");
            assert_eq!(fs::read_to_string(work.join("count"))?, "call\n");
            assert_eq!(
                result["stderr"]
                    .as_str()
                    .unwrap()
                    .contains("Verify effects"),
                mode == "rejected"
            );
        }
        assert_eq!(
            decisions,
            if mode == "rejected" {
                vec!["tool", "credential"]
            } else {
                vec!["tool"]
            }
        );
        f.no_secrets(&["synthetic-only", "op://"])?;
    }
    Ok(())
}
#[test]
fn malformed_reply_does_not_depend_on_fifo_writer_eof() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture("login", "echo started > called")?;
    let io = Pipe::new(&work, "sample", "..", &[])?;
    // Keep an extra write descriptor open until after the client reads the
    // broker's entire response, as when another process forks before exec.
    let _writer = OpenOptions::new().write(true).open(&io.path)?;
    broker.poll(&mut session, &mut |_| panic!("unexpected approval"))?;
    assert_eq!(io.receive()?["result"], "BAD_REQUEST");
    assert!(f.traces()?.is_empty());
    assert!(!work.join("called").exists());
    Ok(())
}
#[test]
fn malformed_calls_do_not_reach_approval_or_execute() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture("login", "echo started > called")?;
    symlink(f.root.clone(), work.join("link"))?;
    for (a, cwd) in [
        ("sample", ".."),
        ("sample", "link"),
        ("sample", "/"),
        ("unbound", "."),
        ("sample", "project/.."),
    ] {
        let io = Pipe::new(&work, a, cwd, &[])?;
        broker.poll(&mut session, &mut |_| panic!("unexpected approval"))?;
        assert_eq!(io.receive()?["result"], "BAD_REQUEST");
    }
    let io = Pipe::new(&work, "sample", ".", &[])?;
    fs::hard_link(&io.msg, f.root.join("tamper"))?;
    broker.poll(&mut session, &mut |_| panic!("unexpected approval"))?;
    assert_eq!(io.receive()?["result"], "BAD_REQUEST");
    let io = Pipe::new(&work, "sample", ".", &[])?;
    fs::remove_file(&io.path)?;
    fs::write(&io.path, b"do not replace")?;
    broker.poll(&mut session, &mut |_| panic!("unexpected approval"))?;
    assert_eq!(fs::read(&io.path)?, b"do not replace");
    assert!(f.traces()?.is_empty());
    assert!(!work.join("called").exists());
    Ok(())
}
#[test]
fn late_decision_cannot_execute_swapped_binary_or_after_consumer_disconnect() -> Result<()> {
    for case in ["swap", "disconnect", "cancel"] {
        let (f, mut session, mut broker, work) = run_fixture("login", "echo started > called")?;
        let io = Pipe::new(&work, "sample", ".", &["inspect"])?;
        broker.poll(&mut session, &mut |code| {
            if code.is_empty() {
                for p in consent::pending(&f.root)? {
                    f.cmd(&answer_for(&p, "once"))?;
                    match case {
                        "swap" => script(&f.root.join("stub-sample"), "echo other > called")?,
                        "disconnect" => fs::remove_file(&io.path)?,
                        "cancel" => {
                            f.db.execute("INSERT INTO cancel VALUES(?)", [f.id()])?;
                        }
                        _ => unreachable!(),
                    }
                }
            }
            Ok(())
        })?;
        let r = io.receive()?;
        if case == "swap" {
            assert_eq!(r["result"], "CLI_CHANGED");
        }
        assert!(r["exit"].is_null());
        assert!(!work.join("called").exists());
    }
    Ok(())
}
#[test]
fn credential_client_lost_before_repair_never_reaches_a_second_field_read() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture("op", "echo started > called")?;
    f.set_provider("echo read >> \"$HOME/reads\"; echo 'not found' >&2; exit 1")?;
    let io = Pipe::new(&work, "sample", ".", &["inspect"])?;
    broker.poll(&mut session, &mut |code| {
        if code.is_empty() {
            for p in consent::pending(&f.root)? {
                if p["kind"] == "credential" {
                    fs::remove_file(&io.path)?;
                }
                f.cmd(&answer_for(&p, "once"))?;
            }
        }
        Ok(())
    })?;
    assert_eq!(io.receive()?["result"], "CANCELLED");
    assert!(!work.join("called").exists());
    assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\n");
    assert!(f
        .traces()?
        .iter()
        .any(|e| e == "CLI_CLIENT_LOST_BEFORE_START"));
    Ok(())
}
#[test]
fn multiple_clients_have_separate_responses_and_aliases_do_not_impersonate_logins() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture("login", "printf '%s' \"$1\"")?;
    let a = Pipe::new(&work, "sample", ".", &["first"])?;
    let b = Pipe::new(&work, "sample", ".", &["second"])?;
    for _ in 0..2 {
        broker.poll(&mut session, &mut f.choose("tool", "task"))?;
    }
    assert_eq!(a.receive()?["stdout"], "first");
    assert_eq!(b.receive()?["stdout"], "second");
    assert_eq!(
        f.traces()?
            .iter()
            .filter(|e| e.as_str() == "TOOL_REVIEW")
            .count(),
        1
    );
    Ok(())
}
#[test]
fn installed_commands_contain_no_secrets_and_are_reclaimable() -> Result<()> {
    let (f, _session, broker, work) = run_fixture("once", "exit 0")?;
    let folder = f.root.join("privileged tools");
    broker.install_commands(&folder)?;
    let script = fs::read_to_string(folder.join("sample"))?;
    assert!(script.contains("__host-cli"));
    for key in ["DEMO_ACCESS", "stub-sample", "op://"] {
        assert!(!script.contains(key));
        assert!(!broker.instructions().contains(key));
    }
    assert!(work.join(".mail-cli").exists());
    drop(broker);
    fs::remove_dir_all(folder)?;
    Ok(())
}

#[test]
fn revoke_during_credential_repair_prevents_re_read_and_command() -> Result<()> {
    let (f, mut session, mut broker, work) = run_fixture("op", "echo called > called")?;
    consent::remember(&f.root, &f.token, "cli-sample", Some(true))?;
    f.set_provider("echo read >> \"$HOME/reads\"; if ! test -f \"$HOME/fixed\"; then echo 'field not found' >&2; exit 1;fi; printf synthetic")?;
    let io = Pipe::new(&work, "sample", ".", &["inspect"])?;
    let mut reviewed = false;
    broker.poll(&mut session, &mut |event| {
        if event.is_empty() {
            for p in consent::pending(&f.root)? {
                assert_eq!(p["kind"], "credential");
                assert!(!reviewed);
                f.cmd(&json!({"action":"forget","target":"ops","grant":f.token}))?;
                fs::write(f.root.join("fixed"), b"x")?;
                f.cmd(&answer_for(&p, "once"))?;
                reviewed = true;
            }
        }
        Ok(())
    })?;
    let r = io.receive()?;
    assert!(reviewed);
    assert!(!work.join("called").exists());
    assert_eq!(fs::read_to_string(f.root.join("reads"))?, "read\n");
    assert_eq!(r["result"], "DENIED");
    Ok(())
}

#[test]
fn cleanup_records_only_fresh_boolean_status_from_a_successful_exact_call() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool(
        "checker",
        "login",
        r#"
case "$(cat fixture)" in
    ok) echo '{"verified":true}' ;;
    string) echo '{"verified":"true"}' ;;
    failed) echo '{"verified":true}'; exit 1 ;;
    duplicate) echo '{"verified":false,"verified":true}' ;;
    no) echo '{"verified":false}' ;;
    *) exit 99 ;;
esac"#,
    )?;
    f.add_tool("witness", "login", "exit 0")?;
    f.scope(&["checker", "witness"], &["checker"], &["witness"])?;
    let owner = f.ask("open")?;
    f.cmd(&crate::consent::fixture::approve_window(&owner))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut session = f.session()?;
    let mut broker = session.broker(&work)?;
    let mut invoke = |alias: &str, args: &[&str]| -> Result<(Value, Value)> {
        let pipe = Pipe::new(&work, alias, ".", args)?;
        broker.poll(&mut session, &mut |event| {
            assert!(event.is_empty());
            assert!(consent::pending(&f.root)?.is_empty());
            Ok(())
        })?;
        let r = pipe.receive()?;
        let mut outcome = json!({"outcome":"done"});
        session.reconcile(&mut outcome)?;
        Ok((r["exit"].clone(), outcome["outcome"].clone()))
    };
    fs::write(work.join("fixture"), "ok")?;
    assert_eq!(
        invoke("checker", &["status"])?,
        (json!(0), json!("blocked"))
    );
    assert_eq!(invoke("witness", &["read"])?, (json!(0), json!("done")));
    for mode in [
        "string",
        "no",
        "failed",
        "duplicate",
        "extra",
        "missing",
        "ok",
    ] {
        let args: &[&str] = match mode {
            "extra" => &["status", "--extra"],
            "missing" => &[],
            _ => &["status"],
        };
        fs::write(
            work.join("fixture"),
            if args.len() == 1 { mode } else { "ok" },
        )?;
        let (code, result) = invoke("checker", args)?;
        assert_eq!(code, if mode == "failed" { 1 } else { 0 }, "{mode}");
        assert_eq!(
            result,
            if mode == "ok" { "done" } else { "blocked" },
            "{mode}"
        );
    }
    Ok(())
}

#[test]
#[cfg(target_os = "macos")]
fn readable_module_uses_the_host_node_binary_and_forwards_only_literal_arguments() -> Result<()> {
    let mut f = Fixture::new(false)?;
    f.set_provider("printf synthetic-field")?;
    let module = f.root.join("sample.mjs");
    crate::put(&module,br#"process.stdout.write(process.env.PROBE_TOKEN === 'synthetic-field' ? process.argv[2] : 'missing')"#)?;
    fs::set_permissions(&module, fs::Permissions::from_mode(0o600))?;
    f.edit(json!({"action":"attach","confirm":true,"binding":{"alias":"synthetic","source":"op","reference":"op://Fixture/Sample/field","variable":"PROBE_TOKEN","executable":module}}))?;
    f.create("")?;
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut session = f.session()?;
    let mut broker = session.broker(&work)?;
    let pipe = Pipe::new(&work, "synthetic", ".", &["one $literal *"])?;
    broker.poll(&mut session, &mut f.choose("tool", "once"))?;
    let result = pipe.receive()?;
    assert_eq!(result["exit"], 0);
    assert_eq!(result["stdout"], "one $literal *");
    f.no_secrets(&["synthetic-field", "op://"])?;
    Ok(())
}

#[test]
fn expiry_during_field_read_prevents_the_already_approved_command() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.set_provider(
        r#"
echo read >> "$HOME/start"
while ! test -f "$HOME/resume";do sleep 0.02;done
printf synthetic-field"#,
    )?;
    f.add_tool("sample", "op", "echo called > calls")?;
    f.scope(&["sample"], &[], &[])?;
    let open = f.ask("open")?;
    f.cmd(&crate::consent::fixture::approve_window(&open))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("continue")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut session = f.session()?;
    let mut broker = session.broker(&work)?;
    let pipe = Pipe::new(&work, "sample", ".", &["run"])?;
    let until = Instant::now() + Duration::from_secs(8);
    broker.poll(&mut session, &mut |event| {
        assert!(event.is_empty());
        ensure!(Instant::now() < until, "synthetic field read timed out");
        if f.root.join("start").exists() && !f.root.join("resume").exists() {
            assert_eq!(
                f.db.execute(
                    "UPDATE test_windows SET expires_at='2001-01-01T00:00:00Z' WHERE latest=?",
                    [f.id()]
                )?,
                1
            );
            fs::write(f.root.join("resume"), b"1")?;
        }
        Ok(())
    })?;
    let result = pipe.receive()?;
    assert_eq!(fs::read_to_string(f.root.join("start"))?, "read\n");
    assert_eq!(result["result"], "WINDOW_EXPIRED");
    assert!(result["exit"].is_null());
    assert!(!work.join("calls").exists());
    f.no_secrets(&["synthetic-field", "op://"])?;
    Ok(())
}

#[test]
fn cleanup_credential_repair_preserves_the_original_exit_until_an_explicit_status_check(
) -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool(
        "checker",
        "login",
        r#"
echo call >> calls
if ! test -f fixed;then echo '{"credential_issue":"OP_UNAVAILABLE","verified":false}'; exit 3;fi
echo '{"verified":true}'"#,
    )?;
    f.scope(&["checker"], &["checker"], &[])?;
    let packet = f.ask("open")?;
    f.cmd(&crate::consent::fixture::approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut session = f.session()?;
    let mut broker = session.broker(&work)?;
    let pipe = Pipe::new(&work, "checker", ".", &["status"])?;
    let mut prompts = 0;
    broker.poll(&mut session, &mut |event| {
        if event.is_empty() {
            for p in consent::pending(&f.root)? {
                prompts += 1;
                assert_eq!(p["kind"], "credential");
                assert_eq!(p["alias"], "checker");
                let body = p["body"].as_str().unwrap();
                assert!(body.contains("1Password") && body.contains("不会自动重放"));
                fs::write(work.join("fixed"), b"1")?;
                f.cmd(&answer_for(&p, "once"))?;
            }
        }
        Ok(())
    })?;
    assert_eq!(prompts, 1);
    let response = pipe.receive()?;
    assert_eq!(response["result"], "CLI_FAILED");
    assert_eq!(response["exit"], 3);
    assert_eq!(fs::read_to_string(work.join("calls"))?, "call\n");
    let mut verdict = json!({"outcome":"done"});
    session.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "blocked");
    let pipe = Pipe::new(&work, "checker", ".", &["status"])?;
    broker.poll(&mut session, &mut |event| {
        assert!(event.is_empty());
        Ok(())
    })?;
    assert_eq!(pipe.receive()?["exit"], 0);
    let mut verdict = json!({"outcome":"done"});
    session.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "done");
    assert_eq!(fs::read_to_string(work.join("calls"))?, "call\ncall\n");
    Ok(())
}

#[path = "bounded_tests.rs"]
mod bounded_tests;
