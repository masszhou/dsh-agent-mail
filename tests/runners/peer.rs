// Rust v2 <-> Node current round trip. The optional Linux peer is the actual
// target executable on a read-only mount, not the Host test build.
use super::*;
use agent_mail as mail;
use std::process::{Command, Stdio};
use std::thread::{sleep, spawn};

fn line(cmd: &mut Command, request: &Value) -> Result<Value> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    writeln!(child.stdin.take().context("STDIN")?, "{request}")?;
    let deadline = Instant::now() + Duration::from_secs(12);
    while child.try_wait()?.is_none() {
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!("PEER_TIMEOUT");
        }
        sleep(Duration::from_millis(20));
    }
    let out = child.wait_with_output()?;
    ensure!(out.status.success(), "PEER_EXIT");
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn rust(root: &Path, linux: bool, action: &str, r: &Value) -> Result<Value> {
    if linux {
        let binary = PathBuf::from(std::env::var_os("AM_LINUX_PEER").context("AM_LINUX_PEER")?)
            .canonicalize()?;
        let image = std::env::var("AM_TEST_IMAGE")?;
        ensure!(
            !image.is_empty()
                && !image.starts_with('-')
                && image
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-_:/@".contains(&c))
        );
        ensure!(
            binary.is_file()
                && !binary.to_string_lossy().contains([':', ',', '\n'])
                && !root.to_string_lossy().contains([':', ',', '\n'])
        );
        let mut cmd = Command::new("podman");
        cmd.args([
            "run",
            "--rm",
            "--pull=never",
            "-i",
            "--network",
            "none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
        ])
        .arg("-v")
        .arg(format!("{}/in:/run/agent-mail/in:ro", root.display()))
        .arg("-v")
        .arg(format!("{}/out:/run/agent-mail/out:rw", root.display()))
        .arg("-v")
        .arg(format!("{}:/mailbox_peer:ro", binary.display()))
        .args([
            "--entrypoint",
            "/mailbox_peer",
            &image,
            "/run/agent-mail",
            action,
        ]);
        if action == "status" {
            cmd.arg(mail::string(r, "id")?);
        }
        line(&mut cmd, r)
    } else {
        let mut mailbox = Mailbox::new(root);
        mailbox.fixture = true;
        match action {
            "submit" => mailbox.submit(r),
            "status" => mailbox.status(mail::string(r, "id")?),
            "probe" => mailbox.probe(),
            _ => bail!("FIXTURE_ACTION"),
        }
    }
}

fn scenario(linux: bool) -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path().to_owned();
    mail::init(&root)?;
    mail::write_json(
        &root.join("route.json"),
        &json!({"targets":{"sample":{"handler":"text-only"}},"binary":"/usr/bin/false","hourly_limit":3}),
    )?;
    let h = mail::mail::Host::open(&root, Default::default(), true)?;
    let node = |action: &str, args: Value| -> Result<Value> {
        let mut cmd = Command::new("node");
        cmd.arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("test/endurance.mjs"))
            .arg(&root)
            .current_dir(&root)
            .env_clear()
            .env("HOME", &root)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default());
        line(&mut cmd, &json!({"action":action,"args":args}))
    };
    let other = root.clone();
    let probe = spawn(move || rust(&other, linux, "probe", &json!({})));
    while !probe.is_finished() {
        h.scan(false)?;
        sleep(Duration::from_millis(20));
    }
    assert_eq!(
        probe.join().unwrap()?,
        json!({"state":"reachable","protocol":2,"targets":["sample"],"busy":false,
       "access":[{"target":"sample","mode":"text-only"}]})
    );
    let task = json!({"target":"sample","task":"Echo","context":["中文\r\nsecond line 🐦"]});
    let send = |r: &Value, dispatch: bool| -> Result<Value> {
        let letter = rust(&root, linux, "submit", r)?;
        h.scan(false)?;
        let id = mail::string(&letter, "id")?;
        if dispatch {
            let request = mail::read_json(&root.join(format!("out/{id}.json")), 4096)?;
            let result = request["context"][0].as_str().context("CONTEXT")?;
            assert_eq!(result, "中文\nsecond line 🐦");
            h.fence(id, "text-only")?;
            h.change(id, "running", "RUNNING", "host", None)?;
            h.change(id, "completed", "ANSWER", "none", Some(result))?;
        }
        rust(&root, linux, "status", &letter)
    };
    let first = send(&task, true)?;
    assert_eq!(first["result"], "中文\nsecond line 🐦");
    assert_eq!(first["trust"], "untrusted_data");
    let compare = |mut new: Value, old: &Value| -> Result<()> {
        if let Some(work) = new.as_object_mut().unwrap().remove("work") {
            // v2 has no work projection. Validate it independently on v6.
            assert_eq!(work["id"], old["job"]);
            assert_eq!(work["latest"], old["job"]);
        }
        assert_eq!(&new, old);
        Ok(())
    };
    compare(node("status", json!({"id":first["id"]}))?, &first)?;
    let alias = node(
        "submit",
        json!({"target":"sample","task":"Echo","context":["中文\nsecond line 🐦"]}),
    )?;
    h.scan(false)?;
    let linked = rust(&root, linux, "status", &alias)?;
    compare(node("status", json!({"id":alias["id"]}))?, &linked)?;
    assert_ne!(linked["id"], first["id"]);
    assert_eq!(linked["job"], first["job"]);
    assert_eq!(linked["result"], first["result"]);
    let mut retry = task;
    retry["previous"] = linked["job"].clone();
    let second = send(&retry, true)?;
    assert_ne!(second["job"], first["job"]);
    assert_eq!(second["id"], second["job"]);
    assert_eq!(second["result"], first["result"]);
    retry["previous"] = json!("00000000-0000-4000-8000-000000000001");
    let denied = send(&retry, false)?;
    assert_eq!(denied["state"], "rejected");
    assert_eq!(denied["code"], "BAD_PREVIOUS");
    for (table, total) in [("deliveries", 3), ("rejected", 1), ("jobs", 2)] {
        let count: i64 =
            h.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
        assert_eq!(count, total);
    }
    Ok(())
}
#[test]
fn rust_and_node_alias_retry_and_reject() -> Result<()> {
    scenario(false)
}
#[test]
#[ignore = "AM_TEST_IMAGE plus an AM_LINUX_PEER executable built for its architecture"]
fn disconnected_linux_rust_and_node_on_read_only_mount() -> Result<()> {
    scenario(true)
}
