//! Public compatibility CLI. No model or credential provider is launched.
use agent_mail::{after, decode, init, mkdir, now, put, scratch, sha, write_json};
use anyhow::Result;
use serde_json::json;
use std::process::Command;

#[test]
fn plans_cli_authorizes_lists_and_revokes_only_the_current_private_generation() -> Result<()> {
    let tmp = scratch()?;
    let root = tmp.path().join("mail");
    init(&root)?;
    let dir = root.join("private/approvals");
    mkdir(&dir)?;
    let src = tmp.path().join("sample");
    mkdir(&src)?;
    let manifest = json!({
     "project":"sample","target":"sample-test","source":src,
     "goal":"Run the approved file checks.","files":{"check.sh":sha("exit 0\n"),"asset.txt":sha("fixture")},
     "gate":"check.sh","artifacts":["asset.txt"],"cell_check":null,"promotion":null,"expires_at":after(&now(),600)?
    });
    put(&src.join("check.sh"), b"exit 0\n")?;
    put(&src.join("asset.txt"), b"fixture")?;
    write_json(&dir.join("sample.json"), &manifest)?;
    write_json(
        &root.join("route.json"),
        &json!({"targets":{},"binary":"/usr/bin/false","hourly_limit":1}),
    )?;
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_agent-mail"))
            .arg("--root")
            .arg(&root)
            .args(args)
            .env_clear()
            .env("HOME", tmp.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(tmp.path())
            .output()
    };
    let denied = run(&["authorize", "../out/sample"])?;
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let authorized = run(&["authorize", "sample"])?;
    assert!(authorized.status.success());
    let public = decode(&authorized.stdout)?;
    assert_eq!(public["target"], "sample-test");
    assert!(
        public.get("source").is_none()
            && public.get("files").is_none()
            && public.get("goal").is_none()
    );
    let id = public["id"].as_str().unwrap();
    let listed = run(&["plans"])?;
    assert!(listed.status.success());
    let offer = decode(&listed.stdout)?;
    assert_eq!(offer["id"], id);
    assert_eq!(offer["phase"], "available");
    assert_eq!(offer["mode"], "host-verify");
    assert!(!run(&["advance", "sample", &sha("other")])?.status.success());
    assert!(!run(&["revoke", "sample-test", &sha("stale")])?
        .status
        .success());
    let removed = run(&["revoke", "sample-test", id])?;
    assert!(removed.status.success());
    assert_eq!(removed.stdout, b"Plan revoked.\n");
    assert!(run(&["plans"])?.stdout.is_empty());
    Ok(())
}
