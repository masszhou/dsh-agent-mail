//! Shared process fixture for both the in-crate HTTPS observer and the
//! optional disconnected DSH test. This binary never connects to a model.
use super::mail;
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

pub fn binary(root: &Path) -> Result<PathBuf> {
    let node = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("node"))
        .find(|p| p.is_absolute() && p.is_file())
        .context("node")?
        .canonicalize()?;
    let name = node.to_str().context("node path")?;
    ensure!(!name.contains(['\n', ' ']));
    let bin = root.join("synthetic-codex.cjs");
    if std::env::var_os("AM_SYNTHETIC_HOME").is_some() {
        mail::put(&root.join("fixture-preferences"), b"fixture")?;
    }
    let script = format!(
        "#!{name}\n{}",
        include_str!("../../test/synthetic-codex.cjs")
    );
    mail::put(&bin, script.as_bytes())?;
    std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700))?;
    Ok(bin)
}
pub fn setup(root: &Path, cfg: &Value) -> Result<Value> {
    mail::init(root)?;
    let route = json!({"binary":binary(root)?,"targets":{},"hourly_limit":24});
    mail::write_json(&root.join("route.json"), &route)?;
    mail::mkdir(&root.join("private/approvals"))?;
    mail::write_json(&root.join("private/approvals/fixture.json"), cfg)?;
    mail::grants::issue(root, &route, "fixture")
}

/// Runtime resumption reads local model preferences. Exercise that code using
/// a known synthetic profile in a child process. Never change HOME globally
/// while another test or CLI subprocess may be using it.
pub fn isolated(body: impl FnOnce() -> Result<()>) -> Result<()> {
    use std::{env, process::Command};
    const FIXTURE: &str = "AM_SYNTHETIC_HOME";
    let name = std::thread::current()
        .name()
        .context("TEST_NAME")?
        .to_owned();
    if let Some(dir) = env::var_os(FIXTURE) {
        ensure!(env::var_os("HOME").as_ref() == Some(&dir));
        let path = Path::new(&dir);
        mail::private(path)?;
        ensure!(mail::read_file(&path.join("name"), 1024)? == name.as_bytes());
        body()?;
        return mail::put(&path.join("done"), name.as_bytes());
    }
    let tmp = mail::scratch()?;
    let dir = tmp.path();
    mail::mkdir(&dir.join(".codex"))?;
    mail::put(
        &dir.join(".codex/config.toml"),
        b"model=\"fixture\"\nmodel_reasoning_effort=\"high\"\n",
    )?;
    mail::put(&dir.join("name"), name.as_bytes())?;
    let mut command = Command::new(env::current_exe()?);
    command
        .current_dir(dir)
        .env_clear()
        .env("PATH", env::var_os("PATH").unwrap_or_default())
        .env("HOME", dir)
        .env(FIXTURE, dir)
        .env("TMPDIR", dir)
        .args(["--include-ignored", "--exact", &name, "--nocapture"]);
    if let Some(path) = env::var_os("AM_TEST_ARCHIVE") {
        command.env("AM_TEST_ARCHIVE", Path::new(&path).canonicalize()?);
    }
    let output = command.output()?;
    ensure!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    ensure!(
        mail::read_file(&dir.join("done"), 1024)? == name.as_bytes(),
        "FIXTURE_NOT_EXERCISED"
    );
    Ok(())
}
