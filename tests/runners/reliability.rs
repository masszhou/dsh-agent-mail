use super::support::*;
use agent_mail as mail;
use agent_mail::mail::Host;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

#[test]
fn missing_reply_is_reissued_during_the_next_scan_without_invoking_again() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    setup(root, "test", 2)?;
    let h = open(root)?;
    let r = request("test");
    send(root, &r)?;
    h.scan(false)?;
    echo(&h, &r, "ok")?;
    let id = mail::string(&r, "id")?;
    let old = get(root, id)?;
    fs::remove_file(root.join(format!("in/{id}.json")))?;
    h.scan(false)?;
    assert!(
        root.join(format!("in/{id}.json")).is_file(),
        "idle scan did not restore deleted terminal receipt"
    );
    assert_eq!(get(root, id)?, old);
    assert_eq!(
        count(&h, "SELECT count(*) FROM events WHERE state='running'")?,
        1
    );
    Ok(())
}
fn start_peer(root: &Path) -> Result<Peer> {
    Peer::spawn(node("endurance.mjs", root).arg(root))
}
fn call(peer: &mut Peer, host: &Host, action: &str, args: Value) -> Result<Value> {
    peer.send(&json!({"action":action,"args":args}).to_string())?;
    let reply = peer.line(6, || host.scan(false))?;
    mail::decode(reply.as_bytes())
}

#[test]
fn endurance_cold_process_duplicate_repair_and_integrity() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    setup(root, "test", 120)?;
    let mut host = open(root)?;
    let mut peer = start_peer(root)?;
    let start = Instant::now();
    let seconds = param("AM_SOAK_SECONDS", 8);
    let interval = param("AM_SOAK_INTERVAL_MS", 600);
    ensure!(seconds > 0 && interval > 0 && (seconds <= 15 || interval >= 31000));
    let mut rounds = 0;
    let mut restarts = 0;
    let mut repairs = 0;
    let mut polls = 0;
    let mut peak = 0;
    let until = start + Duration::from_secs(seconds);
    while Instant::now() < until || rounds < 11 && seconds == 8 && interval == 600 {
        let began = Instant::now();
        let reply = call(&mut peer, &host, "probe", json!({}))?;
        assert_eq!(reply["state"], "reachable", "{reply}");
        let elapsed = began.elapsed();
        rounds += 1;
        let sample = format!("sample-{rounds}");
        let args = json!({"target":"test","task":"Echo","context":[sample]});
        let first = call(&mut peer, &host, "submit", args.clone())?;
        if rounds % 7 == 0 {
            host.scan(false)?;
            drop(host);
            host = open(root)?;
            restarts += 1;
        }
        let other = call(&mut peer, &host, "submit", args)?;
        host.scan(false)?;
        let r = next(&host)?.expect("pending mailbox submission");
        echo(&host, &r, &sample)?;
        assert!(next(&host)?.is_none());
        if rounds % 5 == 0 {
            fs::remove_file(root.join(format!("in/{}.json", mail::string(&first, "id")?)))?;
            host.scan(false)?;
            repairs += 1;
        }
        if rounds % 11 == 0 {
            peer.finish(5)?;
            peer = start_peer(root)?;
        }
        let mut job = Value::Null;
        for packet in [&first, &other] {
            let r = call(&mut peer, &host, "status", json!({"id":packet["id"]}))?;
            if job.is_null() {
                job = r["job"].clone();
            }
            assert_eq!(job, r["job"]);
            assert_eq!(r["state"], "completed");
            assert_eq!(r["result"], sample);
        }
        let calls = count(&host, "SELECT COUNT(*) FROM events WHERE state='running'")?;
        assert_eq!(calls, rounds);
        let limit = (began + Duration::from_millis(interval)).min(until);
        while limit > Instant::now() {
            std::thread::sleep(
                limit
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(1)),
            );
            let idle = Instant::now();
            assert!(!host.tick()?);
            peak = peak.max(idle.elapsed().as_micros());
            polls += 1;
        }
        println!(
            "{}",
            json!({"utc":mail::now(),"rounds":rounds,"submissions":2*rounds,"executions":calls,
            "elapsed_ms":start.elapsed().as_millis(),"restarts":restarts,"repairs":repairs,"idle_polls":polls,
            "probe_ms":elapsed.as_millis(),"max_idle_us":peak})
        );
    }
    integrity(&host)?;
    assert_eq!(count(&host, "SELECT count(*) FROM deliveries")?, rounds * 2);
    assert_eq!(receipt_files(root)?.len(), rounds * 2);
    peer.finish(5)?;
    Ok(())
}
fn param(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .map_or(default, |v| v.parse().expect("Invalid test parameter"))
}

const PHASES: [&str; 8] = [
    "before_scan",
    "accepted",
    "dispatching",
    "checkpoint",
    "invoked",
    "running",
    "answered",
    "completed",
];
fn halt(at: &str, stage: &str) {
    if at == stage {
        std::process::exit(71)
    }
}
fn record(h: &Host, req: &Value, at: &str) -> Result<()> {
    use std::io::Write;
    let id = mail::string(req, "id")?;
    if at == "dispatching" {
        // Inject a process exit at the durable transition immediately before
        // the additional on-disk checkpoint and the first visible side effect.
        let tx = h.db.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO execution(job,mode) VALUES(?,'text-only')",
            [id],
        )?;
        mail::workflow::begin(&tx, id, chrono::Utc::now().timestamp())?;
        h.transition(id, "dispatching", "DISPATCHING", "host", None)?;
        tx.commit()?;
        halt(at, "dispatching");
    }
    h.fence(id, "text-only")?;
    halt(at, "checkpoint");
    let mut calls = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(h.root.join("invocations"))?;
    writeln!(calls, "{}", mail::string(req, "task")?)?;
    calls.sync_all()?;
    halt(at, "invoked");
    h.change(id, "running", "RUNNING", "host", None)?;
    halt(at, "running");
    h.check(id)?;
    halt(at, "answered");
    h.change(id, "completed", "ANSWER", "none", Some("ack"))?;
    halt(at, "completed");
    Ok(())
}
fn crash_child(at: &str) -> Result<()> {
    let root = std::env::current_dir()?;
    ensure!(
        root.starts_with(std::env::temp_dir().canonicalize()?)
            && root.ends_with("disposable")
            && mail::uid(&fs::read_to_string(root.join("crash-test-marker"))?)
    );
    let h = open(&root)?;
    halt(at, "before_scan");
    h.scan(false)?;
    halt(at, "accepted");
    let r = next(&h)?.expect("accepted fixture");
    record(&h, &r, at)?;
    anyhow::bail!("phase not reached")
}
#[test]
fn crash_matrix_and_durable_dispatch_limit() -> Result<()> {
    if let Ok(phase) = std::env::var("AM_CRASH_FIXTURE") {
        return crash_child(&phase);
    }
    let rounds = param("AM_CRASH_ROUNDS", 8);
    let limit = param("AM_CRASH_LIMIT", 120);
    let interval = param("AM_CRASH_INTERVAL_MS", 0);
    ensure!((1..=1000).contains(&rounds) && (1..=120).contains(&limit) && interval <= 3600000);
    let t = mail::scratch()?;
    let root = t.path().join("disposable");
    setup(&root, "test", limit as i64)?;
    mail::put(&root.join("crash-test-marker"), mail::new_id().as_bytes())?;
    drop(open(&root)?);
    let mut expected = std::collections::BTreeSet::new();
    let mut unknown = 0;
    let mut completed = 0;
    let mut deferred = 0;
    let start = Instant::now();
    for i in 0..rounds {
        let phase = PHASES[i as usize % PHASES.len()];
        let began = Instant::now();
        let req = request("test");
        let uid = mail::string(&req, "id")?;
        send(&root, &req)?;
        let calls = count(
            &open(&root)?,
            "SELECT count(*) FROM events WHERE state='dispatching'",
        )?;
        let capped = calls >= limit as usize;
        if !capped {
            let mut child = std::process::Command::new(std::env::current_exe()?);
            child
                .env_clear()
                .env("HOME", t.path())
                .env("TMPDIR", t.path())
                .env("AM_CRASH_FIXTURE", phase)
                .current_dir(&root)
                .args([
                    "--exact",
                    "reliability::crash_matrix_and_durable_dispatch_limit",
                ]);
            let (rc, _) = mail::child::capture(&mut child, b"", 4096, 30, &mut || Ok(()))?;
            assert_eq!(rc, 71, "fixture did not stop in {phase}");
        }
        let h = open(&root)?;
        let alias = mail::new_id();
        let mut copy = req.clone();
        copy["id"] = json!(alias);
        send(&root, &copy)?;
        let path = root.join(format!("in/{uid}.json"));
        if path.exists() {
            fs::remove_file(path)?;
        }
        h.scan(false)?;
        if capped {
            assert!(!h.tick()?);
            deferred += 1;
        } else if let Some(waiting) = next(&h)? {
            record(&h, &waiting, "")?;
        }
        let a = get(&root, uid)?;
        let b = get(&root, &alias)?;
        for k in ["job", "state", "seq"] {
            assert_eq!(a[k], b[k], "phase {phase}");
        }
        if capped {
            assert_eq!(a["code"], "WAITING_CAPACITY");
            assert_eq!(
                count(&h, "SELECT count(*) FROM events WHERE state='dispatching'")?,
                limit as usize
            );
        } else if matches!(
            phase,
            "dispatching" | "checkpoint" | "invoked" | "running" | "answered"
        ) {
            assert_eq!(a["state"], "unknown");
            assert_eq!(a["code"], "INTERRUPTED");
            if matches!(phase, "invoked" | "running" | "answered") {
                expected.insert(uid.to_owned());
            }
            unknown += 1;
            let early = mail::new_id();
            copy["id"] = json!(early);
            copy["previous"] = a["job"].clone();
            send(&root, &copy)?;
            h.scan(false)?;
            assert!(next(&h)?.is_none());
            assert_eq!(
                mail::read_json(&root.join(format!("in/{early}.reject")), 512)?["code"],
                "BAD_PREVIOUS"
            );
        } else {
            assert_eq!(a["state"], "completed");
            assert_eq!(a["result"], "ack");
            assert_eq!(b["result"], "ack");
            completed += 1;
            expected.insert(uid.to_owned());
        }
        let log = fs::read_to_string(root.join("invocations")).unwrap_or_default();
        let actual: std::collections::BTreeSet<_> = log.lines().map(str::to_owned).collect();
        assert_eq!(actual.len(), log.lines().count(), "duplicate invocation");
        assert_eq!(expected, actual);
        integrity(&h)?;
        assert_eq!(
            count(&h, "SELECT count(*) FROM deliveries")?,
            (i as usize + 1) * 2
        );
        println!(
            "{}",
            json!({"round":i+1,"phase":phase,"unknown":unknown,"completed":completed,
            "deferred":deferred,"invocations":expected.len(),"cycle_ms":began.elapsed().as_millis()})
        );
        drop(h);
        if i + 1 < rounds && interval > 0 {
            std::thread::sleep(
                Duration::from_millis((i + 1) * interval).saturating_sub(start.elapsed()),
            );
        }
    }
    Ok(())
}

#[test]
#[cfg_attr(
    target_os = "macos",
    ignore = "Needs a native sandbox-exec child. Run under the macOS account outside an existing sandbox."
)]
fn actual_offline_text_cli_honors_capacity_and_resumes_after_limit_change() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path().join("mail");
    let model = text_model(t.path())?;
    setup(&root, "test", 1)?;
    let mut route = mail::route(&root)?;
    route["binary"] = json!(model);
    mail::write_json(&root.join("route.json"), &route)?;
    let mut a = request("test");
    a["context"] = json!(["Synthetic reply A"]);
    let mut b = request("test");
    b["context"] = json!(["Synthetic reply B"]);
    let aid = mail::string(&a, "id")?;
    let bid = mail::string(&b, "id")?;
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_agent-mail"));
    cmd.env_clear()
        .env("HOME", t.path())
        .env("TMPDIR", t.path())
        .env("PATH", "/usr/bin:/bin")
        .current_dir(t.path())
        .arg("--root")
        .arg(&root)
        .args(["serve", "--quiet"]);
    use std::os::unix::process::CommandExt;
    let mut daemon = mail::child::ChildGuard(cmd.process_group(0).spawn()?);
    let watch = |id: &str, code: &str| -> Result<Value> {
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            if let Ok(r) = get(&root, id) {
                if r["code"] == code {
                    return Ok(r);
                }
                ensure!(
                    matches!(
                        r["state"].as_str(),
                        Some("accepted" | "running" | "dispatching")
                    ),
                    "expected {code}, received {} {}",
                    r["state"],
                    r["code"]
                );
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        anyhow::bail!("timeout waiting for {code}")
    };
    send(&root, &a)?;
    assert_eq!(watch(aid, "ANSWER")?["result"], a["context"][0]);
    send(&root, &b)?;
    assert_eq!(watch(bid, "WAITING_CAPACITY")?["state"], "accepted");
    let db = mail::db::read(&root)?;
    ensure!(!mail::db::exists(
        &db,
        "SELECT 1 FROM execution WHERE job=?",
        [bid]
    )?);
    {
        let _lock = mail::grants::locked(&root)?;
        mail::runtime::settings::save(&root, &json!({"global":{"hourly":2},"projects":{}}))?;
    }
    assert_eq!(watch(bid, "ANSWER")?["result"], b["context"][0]);
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM events WHERE state='dispatching'",
            [],
            |r| r.get::<_, usize>(0)
        )?,
        2
    );
    // SAFETY: this PID belongs to the child held by this fixture.
    ensure!(unsafe { libc::kill(daemon.0.id() as i32, libc::SIGTERM) } == 0);
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if let Some(status) = daemon.0.try_wait()? {
            ensure!(status.success());
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(30));
    }
    anyhow::bail!("fixture worker did not stop")
}

#[test]
#[ignore = "Opt-in filesystem benchmark with 0, 100, 1000 and 5000 prior deliveries"]
fn benchmark_idle_scan_audit_and_delivery() -> Result<()> {
    let samples = param("AM_SAMPLES", 5);
    ensure!((1..=25).contains(&samples));
    let t = mail::scratch()?;
    setup(t.path(), "text", 120)?;
    let h = open(t.path())?;
    for n in [0, 100, 1000, 5000] {
        let tx = h.db.unchecked_transaction()?;
        for _ in count(&h, "SELECT count(*) FROM jobs")?..n {
            let r = request("text");
            let id = mail::string(&r, "id")?;
            fs::write(t.path().join(format!("out/{id}.json")), r.to_string())?;
            tx.execute(
                "INSERT INTO jobs(id,source,task_key,request,state,code,actor,seq,updated,result)
                      VALUES(?1,'cell',?1,?2,'completed','ANSWER','none',4,?3,'ok')",
                rusqlite::params![id, r.to_string(), mail::string(&r, "created_at")?],
            )?;
            tx.execute(
                "INSERT INTO deliveries VALUES(?1,?2,?1)",
                [id, &mail::digest(&r)],
            )?;
            fs::write(t.path().join(format!("in/{id}.json")),json!({"v":2,"id":id,"job":id,
                "seq":4,"state":"completed","code":"ANSWER","next":"none","updated_at":r["created_at"],
                "result":"ok"}).to_string())?;
        }
        tx.commit()?;
        h.scan(false)?;
        let mut metrics = json!({"history":n,"samples":samples});
        for name in ["idle", "survey", "audit", "delivery"] {
            let mut timings = vec![];
            for _ in 0..samples {
                let start = Instant::now();
                match name {
                    "idle" => h.scan(true)?,
                    "survey" => h.scan(false)?,
                    "audit" => h.refresh()?,
                    _ => {
                        let row = request("text");
                        send(t.path(), &row)?;
                        h.scan(false)?;
                        echo(&h, &row, "ok")?;
                        ensure!(get(t.path(), mail::string(&row, "id")?)?["state"] == "completed");
                    }
                }
                timings.push(start.elapsed().as_micros());
            }
            timings.sort();
            metrics[format!("{name}_median_ms")] = json!(timings[timings.len() / 2] as f64 / 1000.);
        }
        println!("{metrics}");
    }
    Ok(())
}
