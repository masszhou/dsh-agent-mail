//! C3/C4. Exercise the installed Rust client protocol, a real Host approval,
//! and a synthetic local tool. No developer's login, keychain or project used.
use agent_mail::{consent, db, digest, grants, mkdir, new_id, put, scratch};
use anyhow::{ensure, Result};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn rust_host_cli_literal_arguments_exit_streams_and_single_use_secret() -> Result<()> {
    let home = scratch()?;
    // The test subprocess can only resolve synthetic settings. Avoid changing
    // process-wide HOME for parallel tests.
    let output = Command::new(std::env::current_exe()?)
        .args(["--exact", "isolated_host_cli_subprocess", "--nocapture"])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("AGENT_MAIL_TEST_HOME", home.path())
        .output()?;
    ensure!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}
#[test]
fn isolated_host_cli_subprocess() -> Result<()> {
    let Some(temp) = std::env::var_os("AGENT_MAIL_TEST_HOME") else {
        return Ok(());
    };
    let temp = Path::new(&temp);
    ensure!(
        std::env::var_os("HOME").as_deref() == Some(temp.as_os_str())
            && fs::read_dir(temp)?.next().is_none()
    );
    let root = temp.join("mail");
    let work = temp.join("work");
    let project = work.join("project");
    mkdir(&project)?;
    let tool = temp.join("local-fixture");
    put(
        &tool,
        br#"#!/bin/sh
set -e
[ "$DEMO_ACCESS" = 'synthetic-only' ] || exit 34
[ -z "$EXTRANEOUS" ] || exit 35
[ -f sample.txt ] || exit 36
printf 'executed\n' >> calls
case "$1" in
  fail) printf 'failure\n' >&2; exit 23;;
  echo) printf '%s' "$DEMO_ACCESS";;
  large) /usr/bin/yes x | /usr/bin/head -c 100000; printf 'diagnostic\n' >&2;;
  *) printf '<%s>' "$@";;
esac
"#,
    )?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    fs::write(project.join("sample.txt"), b"sample")?;
    let conn = db::connect(&root)?;
    db::enroll(&root, &conn)?;
    let route = json!({"targets":{},"binary":"/usr/bin/true","hourly_limit":10});
    consent::command(
        &root,
        &json!({"action":"register","confirm":true,"name":"ops","project":"fixture",
        "scope":"inspect","review":"ask","brief":"local only","repository":"/local/fixture",
        "ref":"refs/heads/main","level":"build"}),
        &route,
    )?;
    let grant = digest(&grants::records(&root, &route)?["ops"]);
    consent::command(
        &root,
        &json!({"action":"attach","confirm":true,"target":"ops","grant":grant,
        "binding":{"alias":"synthetic","executable":tool,"source":"once","variable":"DEMO_ACCESS"}}),
        &route,
    )?;
    let entry = grants::records(&root, &route)?["ops"].clone();
    let grant = digest(&entry);
    let id = new_id();
    conn.execute(
        "INSERT INTO jobs(id,state,code,request) VALUES(?,'running','OPERATOR_STARTED','{}')",
        [&id],
    )?;
    let mut session = consent::Session::new(&root, &id, &grant, &entry["config"])?;
    let mut broker = session.broker(&work)?;
    assert!(!broker.instructions().contains("DEMO_ACCESS"));
    let mut calls = 0;
    for (argv, status) in [
        (vec!["one two", "$(false)", "*", ""], 0),
        (vec!["fail"], 23),
        (vec!["echo"], 0),
        (vec!["large"], 125),
    ] {
        let mut p = Command::new(env!("CARGO_BIN_EXE_agent-mail"))
            .arg("__host-cli")
            .arg(&work)
            .arg("synthetic")
            .args(&argv)
            .current_dir(&project)
            .env("EXTRANEOUS", "not forwarded")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        if argv[0] == "large" {
            drop(p.stdout.take());
        }
        let mut decisions = vec![];
        let deadline = Instant::now() + Duration::from_secs(8);
        while p.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                let _ = p.kill();
                let _ = p.wait();
                anyhow::bail!("Rust CLI client deadline");
            }
            broker.poll(&mut session,&mut |event|{
                ensure!(Instant::now()<deadline,"approval timeout");
                if event.is_empty(){
                    for packet in consent::pending(&root)?{
                        let kind=packet["kind"].as_str().unwrap();
                        let mut answer=json!({"action":"answer","id":packet["id"],"nonce":packet["nonce"],"choice":"once"});
                        match kind{
                            "tool"=>{answer["choice"]=json!("task");}
                            "token"=>{answer["token"]=json!("synthetic-only");}
                            _=>anyhow::bail!("unexpected approval"),
                        }
                        decisions.push(kind.to_owned());
                        assert!(packet["body"].as_str().unwrap().contains(argv[0]));
                        consent::command(&root,&answer,&route)?;
                    }
                }
                Ok(())
            })?;
            std::thread::sleep(Duration::from_millis(12));
        }
        let output = p.wait_with_output()?;
        let stderr = String::from_utf8(output.stderr)?;
        let stdout = String::from_utf8(output.stdout)?;
        assert_eq!(output.status.code(), Some(status), "{stderr}");
        assert_eq!(
            decisions,
            if calls == 0 {
                vec!["tool", "token"]
            } else {
                vec!["token"]
            }
        );
        assert!(!stderr.contains("synthetic-only") && !stdout.contains("synthetic-only"));
        calls += 1;
        assert_eq!(
            fs::read_to_string(project.join("calls"))?.lines().count(),
            calls
        );
        match argv[0] {
            "echo" => assert!(stderr.contains("withheld")),
            "fail" => assert_eq!(stderr, "failure\n"),
            "large" => {
                assert!(stderr.contains("OUTPUT_DELIVERY_FAILED") && stderr.contains("tool exit 0"))
            }
            _ => assert_eq!(stdout, "<one two><$(false)><*><>"),
        }
    }
    let history = consent::history(&root, &id)?;
    assert!(!json!(history).to_string().contains("synthetic-only"));
    assert_eq!(
        history
            .iter()
            .filter(|e| e["code"].as_str().unwrap().starts_with("CLI "))
            .count(),
        calls
    );
    assert!(consent::pending(&root)?.is_empty());
    assert!(fs::read_dir(work.join(".mail-cli"))?.next().is_none());
    Ok(())
}

#[test]
fn rust_host_cli_large_output_and_omission_end_to_end() -> Result<()> {
    let home = scratch()?;
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "isolated_host_cli_large_output_subprocess",
            "--nocapture",
        ])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("AGENT_MAIL_TEST_LARGE_HOME", home.path())
        .output()?;
    ensure!(
        output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
        "large output fixture failed: {} {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(())
}

#[test]
fn isolated_host_cli_large_output_subprocess() -> Result<()> {
    let Some(temp) = std::env::var_os("AGENT_MAIL_TEST_LARGE_HOME") else {
        return Ok(());
    };
    let temp = Path::new(&temp);
    let root = temp.join("mail");
    let work = temp.join("work");
    let project = work.join("project");
    mkdir(&project)?;
    let tool = temp.join("large-fixture");
    put(
        &tool,
        br#"#!/bin/sh
set -eu
echo "begin:$1" >> markers
case "$1" in
  verbose)
    printf '%*s' 300000 ''
    printf '%*s' 200000 '' >&2
    echo "end:$1" >> markers
    exit 0
    ;;
  huge)
    printf '%*s' 4500000 ''
    echo "end:$1" >> markers
    exit 23
    ;;
  *)
    exit 99
    ;;
esac
"#,
    )?;
    fs::set_permissions(&tool, fs::Permissions::from_mode(0o700))?;
    let conn = db::connect(&root)?;
    db::enroll(&root, &conn)?;
    let route = json!({"targets":{},"binary":"/usr/bin/true","hourly_limit":10});
    consent::command(
        &root,
        &json!({"action":"register","confirm":true,"name":"ops","project":"fixture",
        "scope":"inspect","review":"ask","brief":"local only","repository":"/local/fixture",
        "ref":"refs/heads/main","level":"build"}),
        &route,
    )?;
    let grant = digest(&grants::records(&root, &route)?["ops"]);
    consent::command(
        &root,
        &json!({"action":"attach","confirm":true,"target":"ops","grant":grant,
        "binding":{"alias":"synthetic","executable":tool,"source":"login"}}),
        &route,
    )?;
    let entry = grants::records(&root, &route)?["ops"].clone();
    let grant = digest(&entry);
    let id = new_id();
    conn.execute(
        "INSERT INTO jobs(id,state,code,request) VALUES(?,'running','OPERATOR_STARTED','{}')",
        [&id],
    )?;
    let mut session = consent::Session::new(&root, &id, &grant, &entry["config"])?;
    let mut broker = session.broker(&work)?;

    for (mode, expected_exit) in [("verbose", 0), ("huge", 23)] {
        let out_path = temp.join(format!("{mode}.out"));
        let err_path = temp.join(format!("{mode}.err"));
        let out_file = fs::File::create(&out_path)?;
        let err_file = fs::File::create(&err_path)?;
        let mut p = Command::new(env!("CARGO_BIN_EXE_agent-mail"))
            .arg("__host-cli")
            .arg(&work)
            .arg("synthetic")
            .arg(mode)
            .current_dir(&project)
            .stdout(Stdio::from(out_file))
            .stderr(Stdio::from(err_file))
            .spawn()?;
        let deadline = Instant::now() + Duration::from_secs(20);
        while p.try_wait()?.is_none() {
            if Instant::now() >= deadline {
                let _ = p.kill();
                let _ = p.wait();
                anyhow::bail!("large output client deadline for {mode}");
            }
            broker.poll(&mut session, &mut |event| {
                ensure!(Instant::now() < deadline, "approval timeout");
                if event.is_empty() {
                    for packet in consent::pending(&root)? {
                        consent::command(
                            &root,
                            &json!({"action":"answer","id":packet["id"],"nonce":packet["nonce"],"choice":"task"}),
                            &route,
                        )?;
                    }
                }
                Ok(())
            })?;
            std::thread::sleep(Duration::from_millis(5));
        }
        let status = p.wait()?;
        let stdout = fs::read_to_string(&out_path)?;
        let stderr = fs::read_to_string(&err_path)?;
        assert_eq!(status.code(), Some(expected_exit), "{mode}: {stderr}");
        if mode == "verbose" {
            assert_eq!(stdout.len(), 300_000);
            assert_eq!(stderr.len(), 200_000);
        } else {
            assert!(stdout.is_empty());
            assert!(stderr.contains("OUTPUT_OMITTED") && stderr.contains("exit=23"));
        }
    }
    assert_eq!(
        fs::read_to_string(project.join("markers"))?,
        "begin:verbose\nend:verbose\nbegin:huge\nend:huge\n"
    );
    let mut verdict = json!({"outcome":"done","summary":"All commands finished cleanly."});
    session.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "done");
    assert_eq!(verdict["summary"], "All commands finished cleanly.");
    Ok(())
}
