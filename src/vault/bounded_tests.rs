use super::*;
use crate::consent::fixture::approve_window;

fn closing(body: &str, check: bool) -> Result<(Fixture, Session, Broker, PathBuf)> {
    let mut f = Fixture::new(true)?;
    f.add_tool("synthetic", "login", body)?;
    if check {
        f.scope(&["synthetic"], &["synthetic"], &[])?;
    } else {
        f.scope(&["synthetic"], &[], &["synthetic"])?;
    }
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut session = f.session()?;
    let broker = session.broker(&work)?;
    Ok((f, session, broker, work))
}
fn audit(f: &Fixture) -> Result<Value> {
    let path = f
        .root
        .join("private/desktop")
        .join(format!("log-{}.jsonl", f.id()));
    fs::read_to_string(path)?
        .lines()
        .rev()
        .map(|line| crate::decode(line.as_bytes()))
        .find(|row| row.as_ref().is_ok_and(|v| v.get("output_sha256").is_some()))
        .ok_or_else(|| anyhow!("no CLI evidence"))?
}
fn send(broker: &mut Broker, s: &mut Session, work: &Path, args: &[&str]) -> Result<Value> {
    let pipe = Pipe::new(work, "synthetic", ".", args)?;
    // Drain the FIFO concurrently just like the real __host-cli client process,
    // so multi-hundred-KiB or multi-MiB replies never stall on the OS pipe buffer.
    let reader = std::thread::spawn(move || -> Result<Value> {
        let mut reader = pipe.reader;
        let mut bytes = Vec::new();
        let mut buf = [0u8; 65536];
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end && bytes.len() <= MAX_REPLY {
            match reader.read(&mut buf) {
                Ok(0) if !bytes.is_empty() => bail!("INCOMPLETE_REPLY"),
                Ok(0) => {}
                Ok(n) => {
                    bytes.extend_from_slice(&buf[..n]);
                    if bytes.ends_with(b"\n") {
                        return crate::decode(&bytes);
                    }
                    continue;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(e) => return Err(e.into()),
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        bail!("INCOMPLETE_REPLY")
    });
    broker.poll(s, &mut |event| {
        ensure!(event.is_empty());
        Ok(())
    })?;
    reader.join().expect("reader thread panicked")
}
fn outcome(s: &Session) -> Result<Value> {
    let mut v = json!({"outcome":"done"});
    s.reconcile(&mut v)?;
    Ok(v["outcome"].clone())
}

#[test]
fn verbose_cli_above_legacy_128k_delivers_full_output_and_exit_status() -> Result<()> {
    let (f, mut s, mut b, work) = closing(
        r#"
set -eu
echo started >> effects
printf '%*s' "$1" ''
printf '%*s' "$2" '' >&2
echo finished >> effects
exit "$3"
"#,
        false,
    )?;
    for (out, err, code) in [
        (131_073usize, 0usize, 0),
        (0, 262_144, 0),
        (262_144, 262_144, 23),
        (1_200_000, 300_000, 0),
    ] {
        let reply = send(
            &mut b,
            &mut s,
            &work,
            &[&out.to_string(), &err.to_string(), &code.to_string()],
        )?;
        assert_eq!(reply["exit"], code);
        assert_eq!(reply["result"], if code == 0 { "OK" } else { "CLI_FAILED" });
        assert_eq!(reply["stdout"].as_str().unwrap().len(), out);
        assert_eq!(reply["stderr"].as_str().unwrap().len(), err);
        let ev = audit(&f)?;
        assert_eq!(ev["launched"], true);
        assert_eq!(ev["stdout_bytes"], out);
        assert_eq!(ev["stderr_bytes"], err);
        assert_eq!(ev["streams_complete"], true);
        assert_eq!(ev["output_omitted"], false);
        assert_eq!(ev["exit"], code);
    }
    assert_eq!(
        fs::read_to_string(work.join("effects"))?,
        "started\nfinished\n".repeat(4)
    );
    assert_eq!(outcome(&s)?, "done");
    Ok(())
}

#[test]
fn heavily_escaped_large_reply_stays_within_transport_bound_and_delivers() -> Result<()> {
    // 500 KiB of quotes expands to ~1 MiB of JSON, exercising > 1 MiB FIFO delivery.
    let (f, mut s, mut b, work) = closing(
        r#"
set -eu
python3 -c 'import sys; sys.stdout.write("\"" * 600000)' 2>/dev/null || \
  tr '\0' '"' < /dev/zero | head -c 600000
"#,
        false,
    )?;
    let reply = send(&mut b, &mut s, &work, &["quotes"])?;
    assert_eq!(reply["exit"], 0);
    assert_eq!(reply["result"], "OK");
    assert_eq!(reply["stdout"].as_str().unwrap().len(), 600_000);
    let ev = audit(&f)?;
    assert_eq!(ev["output_omitted"], false);
    assert_eq!(ev["stdout_bytes"], 600_000);
    assert_eq!(outcome(&s)?, "done");
    Ok(())
}

#[test]
fn over_limit_cli_drains_both_streams_returns_actual_exit_and_preserves_audit() -> Result<()> {
    let (f, mut s, mut b, work) = closing(
        r#"
set -eu
if [ "$1" = status ]; then echo '{"verified":true}'; exit 0; fi
echo started >> effects
printf '%*s' "$1" ''
printf '%*s' "$2" '' >&2
/bin/sleep 0.05
echo finished >> effects
exit "$3"
"#,
        true,
    )?;
    let over = CLI_LIMIT + 1;
    let half = CLI_LIMIT / 2;
    for (out, err, code) in [
        (over, 0, 0),
        (0, over, 0),
        (half, half + 1, 23),
        (CLI_LIMIT + 512 * 1024, 512 * 1024, 0),
    ] {
        let reply = send(
            &mut b,
            &mut s,
            &work,
            &[&out.to_string(), &err.to_string(), &code.to_string()],
        )?;
        assert_eq!(reply["exit"], code);
        assert_eq!(reply["result"], if code == 0 { "OK" } else { "CLI_FAILED" });
        assert_eq!(reply["stdout"], "");
        let text = reply["stderr"].as_str().unwrap();
        assert!(text.contains("OUTPUT_OMITTED") && text.contains(&format!("exit={code}")));
        let ev = audit(&f)?;
        assert_eq!(ev["launched"], true);
        assert_eq!(ev["stdout_bytes"], out);
        assert_eq!(ev["stderr_bytes"], err);
        assert_eq!(ev["streams_complete"], true);
        assert_eq!(ev["output_omitted"], true);
        assert_eq!(ev["omission_reason"], "limit");
        assert_eq!(ev["exit"], code);
        assert_ne!(ev["output_sha256"], digest(&json!(["", ""])));
        assert_eq!(outcome(&s)?, "blocked");
    }
    assert_eq!(
        fs::read_to_string(work.join("effects"))?,
        "started\nfinished\n".repeat(4)
    );
    assert_eq!(send(&mut b, &mut s, &work, &["status"])?["exit"], 0);
    assert_eq!(outcome(&s)?, "done");
    Ok(())
}

#[test]
fn omitted_status_and_witness_never_count_and_do_not_reuse_prior_evidence() -> Result<()> {
    let over = CLI_LIMIT + 1;
    for check in [true, false] {
        let (f, mut s, mut b, work) = closing(
            &format!(
                r#"
printf '{{"verified":true}}\n'
if [ -e verbose ];then printf '%*s' {over} '' >&2;fi
"#
            ),
            check,
        )?;
        assert_eq!(send(&mut b, &mut s, &work, &["status"])?["exit"], 0);
        assert_eq!(outcome(&s)?, "done");
        fs::write(work.join("verbose"), "1")?;
        let reply = send(&mut b, &mut s, &work, &["status"])?;
        assert_eq!(reply["exit"], 0);
        assert_eq!(reply["stdout"], "");
        let ev = audit(&f)?;
        assert_eq!(ev["output_omitted"], true);
        assert_eq!(ev["omission_reason"], "limit");
        if check {
            assert_eq!(ev["status_check"], true);
            assert_eq!(ev["verified"], false);
        }
        assert_eq!(outcome(&s)?, "blocked");
        fs::remove_file(work.join("verbose"))?;
        assert_eq!(send(&mut b, &mut s, &work, &["status"])?["exit"], 0);
        assert_eq!(outcome(&s)?, "done");
    }
    Ok(())
}

#[test]
fn revoke_during_drain_and_cancel_after_spawn_keep_effects_unknown() -> Result<()> {
    for revoke in [true, false] {
        let (f, mut s, mut b, work) = closing(
            r#"
if [ "$1" = status ];then echo '{"verified":true}'; exit 0;fi
printf '%s\n' "$$" > begin.tmp && mv begin.tmp begin
printf '%*s' 200000 ''
/bin/sleep 1
echo unsafe > finished
"#,
            true,
        )?;
        let pipe = Pipe::new(&work, "synthetic", ".", &["perform"])?;
        let mut acted = false;
        b.poll(&mut s, &mut |event| {
            ensure!(event.is_empty());
            if !acted && work.join("begin").exists() {
                acted = true;
                if !revoke {
                    bail!("cancelled by fixture");
                }
                let w = crate::windows::lookup(&f.db, f.id())?.unwrap();
                let key = consent::window_key(&f.token, &w);
                consent::remember(&f.root, &key, "cli-synthetic", Some(false))?;
            }
            Ok(())
        })?;
        let reply = pipe.receive()?;
        assert!(acted);
        let ev = audit(&f)?;
        assert_eq!(ev["launched"], true);
        assert!(ev["exit"].is_null());
        assert!(ev["output_sha256"].is_null());
        assert_eq!(
            reply["result"],
            if revoke {
                "PERMIT_REVOKED_UNKNOWN"
            } else {
                "CANCELLED"
            }
        );
        assert!(!work.join("finished").exists());
        let pid: i32 = fs::read_to_string(work.join("begin"))?.trim().parse()?;
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0);
        if !revoke {
            assert_eq!(send(&mut b, &mut s, &work, &["status"])?["exit"], 0);
            assert_eq!(audit(&f)?["verified"], true);
        }
        assert_eq!(outcome(&s)?, "blocked");
    }
    Ok(())
}

#[test]
fn interrupted_by_signal_keeps_unknown_and_cannot_be_cleared_by_status() -> Result<()> {
    let (f, mut s, mut b, work) = closing(
        r#"
if [ "$1" = status ];then echo '{"verified":true}'; exit 0;fi
echo begin > effect
kill -TERM $$
"#,
        true,
    )?;
    let reply = send(&mut b, &mut s, &work, &["perform"])?;
    assert_eq!(reply["result"], "SIGNAL_UNKNOWN");
    let ev = audit(&f)?;
    assert_eq!(ev["signal"], 15);
    assert!(ev["exit"].is_null());
    assert!(ev["output_sha256"].is_null());
    assert_eq!(send(&mut b, &mut s, &work, &["status"])?["exit"], 0);
    assert_eq!(audit(&f)?["verified"], true);
    assert_eq!(outcome(&s)?, "blocked");
    Ok(())
}

#[test]
fn omitted_content_never_exposes_split_markers_or_a_partial_stream() -> Result<()> {
    let over = CLI_LIMIT + 1;
    let (f, mut s, mut b, work) = run_fixture(
        "op",
        &format!(
            r#"
echo "early-fixture-value"
printf '%*s' {over} ''
echo "$DEMO_ACCESS" >&2
echo "late-fixture-value" >&2
exit 9
"#
        ),
    )?;
    f.set_provider("printf 'synthetic-only-field'")?;
    let pipe = Pipe::new(&work, "sample", ".", &["observe"])?;
    b.poll(&mut s, &mut |event| {
        if event.is_empty() {
            for p in consent::pending(&f.root)? {
                assert_eq!(p["kind"], "tool");
                f.cmd(&answer_for(&p, "once"))?;
            }
        }
        Ok(())
    })?;
    let reply = pipe.receive()?;
    assert_eq!(reply["exit"], 9);
    assert_eq!(reply["stdout"], "");
    assert!(reply["stderr"].as_str().unwrap().contains("OUTPUT_OMITTED"));
    let markers = [
        "early-fixture-value",
        "late-fixture-value",
        "synthetic-only-field",
    ];
    for field in markers {
        assert!(!reply.to_string().contains(field));
    }
    f.no_secrets(&markers)?;
    Ok(())
}

fn local(body: &str) -> Command {
    let mut cmd = Command::new("/bin/sh");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .arg("-c")
        .arg(body);
    cmd
}

#[test]
fn credential_channel_limits_remain_strict() -> Result<()> {
    for cap in [MAX_TOKEN, 32768] {
        let command = || local(&format!("printf '%*s' {cap} ''; printf '1' >&2"));
        let err = run_checked(command(), cap, 2, None, &mut |_| Ok(()), &mut || Ok(None))
            .err()
            .unwrap();
        assert_eq!(err.to_string(), "OUTPUT_LIMIT_UNKNOWN");
    }
    let f = Fixture::new(false)?;
    f.set_provider("printf '%*s' 32769 ''")?;
    let err = read_op("op://Fixture/Sample/field", &mut |_| Ok(())).unwrap_err();
    assert_eq!(err.to_string(), "OP_UNAVAILABLE");
    Ok(())
}

#[test]
fn verbose_and_quiet_hangs_and_inherited_pipes_still_time_out() -> Result<()> {
    let active = r#"
printf '%s\n' "$$" > pid.tmp && mv pid.tmp pid
while :; do
    printf '%*s' 16384 ''
    printf '%*s' 16384 '' >&2
    /bin/sleep 0.02
done
"#;
    for (kind, body) in [
        (
            "idle",
            "printf '%s\\n' \"$$\" > pid.tmp && mv pid.tmp pid; /bin/sleep 8",
        ),
        (
            "inherited",
            "printf '%s\\n' \"$$\" > pid.tmp && mv pid.tmp pid; /bin/sleep 8 & exit 0",
        ),
        (
            "overflow",
            "printf '%s\\n' \"$$\" > pid.tmp && mv pid.tmp pid; printf '%*s' 200000 ''; /bin/sleep 8",
        ),
        ("both-live", active),
    ] {
        let tmp = crate::scratch()?;
        let mut cmd = local(body);
        cmd.current_dir(tmp.path());
        let mut stats = ToolCapture::default();
        let start = Instant::now();
        let err = run_cli_checked(
            cmd,
            128 * 1024,
            1,
            &mut |_| Ok(()),
            &mut || Ok(None),
            &mut || Ok(()),
            &mut stats,
        )
        .err()
        .ok_or_else(|| anyhow!("timeout did not fire for {kind}"))?;
        assert_eq!(err.to_string(), "TIMEOUT_UNKNOWN");
        assert!(start.elapsed() < Duration::from_secs(4));
        assert!(stats.launched && !stats.streams_complete && stats.observed_exit.is_none());
        if kind == "overflow" {
            assert!(stats.omitted);
            assert_eq!(stats.stdout_bytes, 200_000);
        }
        if kind == "both-live" {
            assert!(stats.omitted && stats.stdout_bytes > 65536 && stats.stderr_bytes > 65536);
        }
        let pid: i32 = fs::read_to_string(tmp.path().join("pid"))?.trim().parse()?;
        assert_ne!(unsafe { libc::kill(pid, 0) }, 0);
    }
    Ok(())
}

#[test]
fn ongoing_checks_do_not_obtain_global_launch_lock_or_write_client_heartbeats() -> Result<()> {
    let over = CLI_LIMIT + 1;
    let (f, mut s, mut b, work) = closing(
        &format!(
            r#"
echo ready > started
n=0
while [ ! -e locked ] && [ "$n" -lt 100 ]; do
    n=$((n+1))
    /bin/sleep 0.02
done
test -e locked || exit 98
/bin/sleep 0.35
printf '%*s' {over} ''
"#
        ),
        true,
    )?;
    let pipe = Pipe::new(&work, "synthetic", ".", &["perform"])?;
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let mut wait = Some(wait);
    let mut holder = None;
    b.poll(&mut s, &mut |event| {
        ensure!(event.is_empty());
        if work.join("started").exists() && holder.is_none() {
            let file = File::open(f.root.join("private/plans.lock"))?;
            ensure!(unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0);
            let wait = wait.take().unwrap();
            holder = Some(std::thread::spawn(move || {
                let ended = wait.recv_timeout(Duration::from_secs(3)).is_ok();
                drop(file);
                ended
            }));
            fs::write(work.join("locked"), "ok")?;
        }
        Ok(())
    })?;
    let _ = release.send(());
    let ended = holder.unwrap().join().unwrap();
    let mut bytes = Vec::new();
    use std::io::{BufRead, BufReader};
    BufReader::new(pipe.reader).read_until(b'\n', &mut bytes)?;
    let spaces = bytes.iter().take_while(|&&b| b == b' ').count();
    assert!(ended);
    assert_eq!(spaces, 3);
    assert_eq!(crate::decode(&bytes)?["exit"], 0);
    Ok(())
}

#[test]
fn masked_output_cannot_supply_a_required_witness_even_when_exit_zero() -> Result<()> {
    let (f, mut s, mut broker, work) = closing(
        r#"
echo 'Final state verified'
if [ -e hide ]; then echo 'Authorization: Bearer synthetic-only-value' >&2; fi
"#,
        false,
    )?;
    assert_eq!(send(&mut broker, &mut s, &work, &["list"])?["exit"], 0);
    assert_eq!(outcome(&s)?, "done");
    fs::write(work.join("hide"), "hidden")?;
    let reply = send(&mut broker, &mut s, &work, &["list"])?;
    let v = outcome(&s)?;
    let event = audit(&f)?;
    assert_eq!(reply["exit"], 0);
    assert_eq!(reply["stdout"], "");
    assert!(reply["stderr"].as_str().unwrap().contains("withheld"));
    assert_eq!(v, "blocked");
    assert_eq!(event["output_omitted"], true);
    assert_eq!(event["omission_reason"], "sensitive");
    f.no_secrets(&["synthetic-only-value"])?;
    fs::remove_file(work.join("hide"))?;
    assert_eq!(send(&mut broker, &mut s, &work, &["list"])?["exit"], 0);
    assert_eq!(outcome(&s)?, "done");
    Ok(())
}

#[test]
fn reconcile_preserves_agent_summary_and_separates_uncertain_from_verified_evidence() -> Result<()>
{
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "echo '{\"verified\":true}'")?;
    f.add_tool("deploy", "login", "exit 0")?;
    f.scope(&["checker", "deploy"], &["checker"], &["deploy"])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut s = f.session()?;
    s.record(json!({"alias":"deploy","result":"TIMEOUT_UNKNOWN","exit":null,"launched":true}))?;
    s.record(
        json!({"alias":"checker","result":"OK","exit":0,"status_check":true,"verified":true}),
    )?;
    let mut verdict = json!({
        "outcome": "done",
        "summary": "Subsequent deploy and delete succeeded; login preflight remains blocked."
    });
    s.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "blocked");
    let text = verdict["summary"].as_str().unwrap();
    assert!(text.len() <= 1100);
    assert!(crate::valid_text(text) && !crate::sensitive(text));
    assert!(text.contains("deploy(TIMEOUT_UNKNOWN)"));
    assert!(text.contains("verified=checker"));
    assert!(text.contains("login preflight remains blocked"));

    // Long UTF-8/CJK agent summaries must still be clipped cleanly within 1100 bytes.
    let mut long_verdict = json!({
        "outcome": "done",
        "summary": "中文排错记录：部署与回收已核对。".repeat(40)
    });
    s.reconcile(&mut long_verdict)?;
    let clipped = long_verdict["summary"].as_str().unwrap();
    assert!(clipped.len() <= 1100);
    assert!(clipped.ends_with("..."));
    assert!(crate::valid_text(clipped) && !crate::sensitive(clipped));

    // Sensitive agent summaries must never be echoed into the reconciled summary.
    let mut leaky = json!({
        "outcome": "done",
        "summary": "Failed with password=supersecretvalue in /Users/example/file"
    });
    s.reconcile(&mut leaky)?;
    let safe_text = leaky["summary"].as_str().unwrap();
    assert!(!safe_text.contains("supersecretvalue"));
    assert!(!safe_text.contains("/Users/"));
    assert!(safe_text.contains("deploy(TIMEOUT_UNKNOWN)"));
    Ok(())
}

#[test]
fn reconcile_close_missing_evidence_names_missing_and_omitted_tools_without_erasing_summary(
) -> Result<()> {
    let (_f, mut s, mut b, work) = closing(
        r#"
if [ "$1" = hide ]; then echo 'Authorization: Bearer synthetic-token'; exit 0; fi
echo '{"verified":true}'
"#,
        true,
    )?;
    assert_eq!(send(&mut b, &mut s, &work, &["hide"])?["exit"], 0);
    let mut verdict = json!({
        "outcome": "done",
        "summary": "Deleted preview worker; status output was withheld."
    });
    s.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "blocked");
    let text = verdict["summary"].as_str().unwrap();
    assert!(text.len() <= 1100);
    assert!(text.contains("synthetic"));
    assert!(text.contains("withheld/omitted"));
    assert!(text.contains("Deleted preview worker"));
    Ok(())
}

fn last_reconcile_audit(f: &Fixture) -> Result<Value> {
    let path = f
        .root
        .join("private/desktop")
        .join(format!("log-{}.jsonl", f.id()));
    fs::read_to_string(path)?
        .lines()
        .rev()
        .map(|line| crate::decode(line.as_bytes()))
        .find(|row| {
            row.as_ref().is_ok_and(|v| {
                matches!(
                    v["code"].as_str(),
                    Some("RECONCILE_OVERRIDE" | "RECONCILE_NOTE")
                )
            })
        })
        .ok_or_else(|| anyhow!("no reconcile audit row"))?
}

#[test]
fn reconcile_preserves_needs_cell_and_pause_after_operational_failure_while_vetoing_done(
) -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "echo '{\"verified\":true}'")?;
    f.add_tool("deploy", "login", "exit 0")?;
    f.scope(&["checker", "deploy"], &["checker"], &["deploy"])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let mut s = f.session()?;
    s.record(json!({"alias":"deploy","result":"TIMEOUT_UNKNOWN","exit":null,"launched":true}))?;
    s.record(
        json!({"alias":"checker","result":"OK","exit":0,"status_check":true,"verified":true}),
    )?;

    // Technical follow-up to Cell must survive an earlier operational CLI failure
    // while explicitly disclosing the prior uncertainty in the question summary.
    let mut ask = json!({
        "outcome": "needs_cell",
        "summary": "Confirm whether interactive sign-in is human-owned after backing-store seeding."
    });
    s.reconcile(&mut ask)?;
    assert_eq!(ask["outcome"], "needs_cell");
    let text = ask["summary"].as_str().unwrap();
    assert!(text.len() <= 1100);
    assert!(text.contains("deploy(TIMEOUT_UNKNOWN)"));
    assert!(text.contains("verified=checker"));
    assert!(text.contains("interactive sign-in is human-owned"));
    let ev = last_reconcile_audit(&f)?;
    assert_eq!(ev["code"], "RECONCILE_NOTE");
    assert_eq!(ev["model_outcome"], "needs_cell");
    assert_eq!(ev["final_outcome"], "needs_cell");

    // Budget pause must remain needs_budget so pause settlement never fails.
    let mut pause = json!({
        "outcome": "needs_budget",
        "summary": "Pausing after preflight step."
    });
    s.reconcile(&mut pause)?;
    assert_eq!(pause["outcome"], "needs_budget");

    // Claiming completion must still be unconditionally vetoed and audited.
    let mut done = json!({
        "outcome": "done",
        "summary": "Environment ready."
    });
    s.reconcile(&mut done)?;
    assert_eq!(done["outcome"], "blocked");
    let ev = last_reconcile_audit(&f)?;
    assert_eq!(ev["code"], "RECONCILE_OVERRIDE");
    assert_eq!(ev["model_outcome"], "done");
    assert_eq!(ev["final_outcome"], "blocked");
    Ok(())
}

#[test]
fn reconcile_blocks_needs_cell_when_authority_ended_and_allows_it_on_normal_close() -> Result<()> {
    for code in [
        "CANCELLED",
        "WINDOW_EXPIRED_UNKNOWN",
        "PERMIT_REVOKED_UNKNOWN",
    ] {
        let mut f = Fixture::new(true)?;
        f.add_tool("deploy", "login", "exit 0")?;
        f.scope(&["deploy"], &[], &["deploy"])?;
        let p = f.ask("open")?;
        f.cmd(&approve_window(&p))?;
        assert_eq!(f.verify()?, Some(true));
        f.run()?;
        let mut s = f.session()?;
        s.record(json!({"alias":"deploy","result":code,"exit":null,"launched":true}))?;
        let mut ask = json!({
            "outcome": "needs_cell",
            "summary": "Clarify preflight boundary."
        });
        s.reconcile(&mut ask)?;
        assert_eq!(ask["outcome"], "blocked", "{code}");
        let ev = last_reconcile_audit(&f)?;
        assert_eq!(ev["code"], "RECONCILE_OVERRIDE");
        assert_eq!(ev["model_outcome"], "needs_cell");
        assert_eq!(ev["final_outcome"], "blocked");
    }

    // Normal close turns keep needs_cell open even after an operational CLI failure,
    // disclosing the uncertainty in summary while still vetoing done.
    let (f, mut s, _b, _work) = closing("echo '{\"verified\":true}'", true)?;
    s.record(json!({"alias":"synthetic","result":"TIMEOUT_UNKNOWN","exit":null,"launched":true}))?;
    let mut ask = json!({
        "outcome": "needs_cell",
        "summary": "Clarify unqueried sub-resource evidence scope."
    });
    s.reconcile(&mut ask)?;
    assert_eq!(ask["outcome"], "needs_cell");
    let text = ask["summary"].as_str().unwrap();
    assert!(text.contains("synthetic(TIMEOUT_UNKNOWN)"));
    assert!(text.contains("Clarify unqueried sub-resource evidence scope"));
    let ev = last_reconcile_audit(&f)?;
    assert_eq!(ev["code"], "RECONCILE_NOTE");
    assert_eq!(ev["model_outcome"], "needs_cell");
    assert_eq!(ev["final_outcome"], "needs_cell");

    let mut done = json!({"outcome": "done", "summary": "Cleanup complete."});
    s.reconcile(&mut done)?;
    assert_eq!(done["outcome"], "blocked");
    Ok(())
}

#[test]
fn close_witness_nonzero_absence_exit_satisfies_observation_while_recording_exact_exit(
) -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.add_tool("checker", "login", "echo '{\"verified\":true}'")?;
    f.add_tool(
        "provider",
        "login",
        r#"
if [ "$1" = absent ]; then echo 'resource not found (NOT_FOUND)' >&2; exit 1; fi
if [ "$1" = hide ]; then echo 'Authorization: Bearer synthetic-token' >&2; exit 1; fi
exit 0
"#,
    )?;
    f.scope(&["checker", "provider"], &["checker"], &["provider"])?;
    let p = f.ask("open")?;
    f.cmd(&approve_window(&p))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let mut s = f.session()?;
    let mut b = s.broker(&work)?;

    // Structured check passes (exit 0 + verified=true), witness not yet run -> blocked.
    let pipe = Pipe::new(&work, "checker", ".", &["status"])?;
    b.poll(&mut s, &mut |event| {
        ensure!(event.is_empty());
        Ok(())
    })?;
    assert_eq!(pipe.receive()?["exit"], 0);
    assert_eq!(outcome(&s)?, "blocked");

    // Witness queries deleted target and exits 1 with clean unwithheld absence output.
    let pipe = Pipe::new(&work, "provider", ".", &["absent"])?;
    b.poll(&mut s, &mut |event| {
        ensure!(event.is_empty());
        Ok(())
    })?;
    let reply = pipe.receive()?;
    assert_eq!(reply["result"], "CLI_FAILED");
    assert_eq!(reply["exit"], 1);
    assert!(reply["stderr"].as_str().unwrap().contains("NOT_FOUND"));
    let mut verdict = json!({"outcome": "done", "summary": "Target confirmed absent."});
    s.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "done");

    let path = f
        .root
        .join("private/desktop")
        .join(format!("log-{}.jsonl", f.id()));
    let evidence = fs::read_to_string(path)?
        .lines()
        .rev()
        .map(|line| crate::decode(line.as_bytes()))
        .find(|row| {
            row.as_ref()
                .is_ok_and(|v| v["code"] == "WINDOW_CLI_EVIDENCE")
        })
        .ok_or_else(|| anyhow!("missing WINDOW_CLI_EVIDENCE"))??;
    assert_eq!(evidence["observed_exits"]["checker"], 0);
    assert_eq!(evidence["observed_exits"]["provider"], 1);

    // A subsequent withheld/sensitive witness call still invalidates observation.
    let pipe = Pipe::new(&work, "provider", ".", &["hide"])?;
    b.poll(&mut s, &mut |event| {
        ensure!(event.is_empty());
        Ok(())
    })?;
    assert_eq!(pipe.receive()?["exit"], 1);
    assert_eq!(outcome(&s)?, "blocked");
    Ok(())
}
