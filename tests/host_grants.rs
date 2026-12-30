//! Public grant lifecycle through the compiled CLI and private synthetic Host.
use agent_mail::{decode, init, mkdir, scratch, write_json};
use anyhow::Result;
use serde_json::json;
use std::process::Command;

#[test]
fn grant_cli_keeps_generations_separate_and_only_displays_public_data() -> Result<()> {
    let tmp = scratch()?;
    let root = tmp.path().join("mail");
    init(&root)?;
    let dir = root.join("private/approvals");
    mkdir(&dir)?;
    let mut manifest = json!({"runtime":"host-cli","scope":"inspect","target":"sample","project":"alpha","brief":"Review the synthetic input.",
        "input":"git","repository":"https://github.com/example/placeholder.git","ref":"refs/heads/main","report":true});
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
    let denied = run(&["grant", "../out/sample"])?;
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let first = run(&["grant", "sample"])?;
    assert!(first.status.success());
    let public = decode(&first.stdout)?;
    assert_eq!(public["target"], "sample");
    assert!(
        public.get("brief").is_none()
            && public.get("repository").is_none()
            && public.get("desktop").is_none()
    );
    let id = public["id"].as_str().unwrap();
    assert_eq!(run(&["grants"])?.stdout, first.stdout);
    assert_eq!(run(&["grant", "sample"])?.stdout, first.stdout);
    manifest["brief"] = "A different operation.".into();
    write_json(&dir.join("sample.json"), &manifest)?;
    assert!(!run(&["grant", "sample"])?.status.success());
    assert_eq!(run(&["grants"])?.stdout, first.stdout);
    let revoked = run(&["ungrant", "sample", id])?;
    assert!(revoked.status.success());
    assert_eq!(revoked.stdout, b"Standing grant revoked.\n");
    let second = run(&["grant", "sample"])?;
    assert!(second.status.success());
    let second_id = decode(&second.stdout)?["id"].as_str().unwrap().to_owned();
    assert_ne!(id, second_id);
    assert!(!run(&["ungrant", "sample", id])?.status.success());
    assert_eq!(run(&["grants"])?.stdout, second.stdout);
    assert!(run(&["ungrant", "sample", &second_id])?.status.success());
    assert!(run(&["grants"])?.stdout.is_empty());
    Ok(())
}
