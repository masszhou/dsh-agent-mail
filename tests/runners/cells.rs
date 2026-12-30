//! Explicitly opt-in, disposable Podman scenarios. Never attach to a user's
//! container, sessions or project mounts. Parent processes own synthetic data.
use super::{mail, standing, support::*};
use anyhow::{ensure, Context, Result};
use mail::{db, mail::Host};
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::thread::sleep;
use std::time::{Duration, Instant};
pub const PACKAGE: &[&str] = &[
    "package.json",
    "client.mjs",
    "index.mjs",
    "cordis.patch.yml",
    "icon.svg",
    "locale/en.json",
    "locale/zh.json",
];

pub fn image() -> Result<String> {
    let s = std::env::var("AM_TEST_IMAGE").context("AM_TEST_IMAGE")?;
    ensure!(
        !s.is_empty()
            && !s.starts_with('-')
            && s.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_:/@".contains(&c)),
        "INVALID_IMAGE"
    );
    Ok(s)
}
fn mount(cmd: &mut Command, src: &Path, dst: &str, mode: &str) -> Result<()> {
    let path = src.canonicalize()?;
    ensure!(!path.to_string_lossy().contains([':', ',', '\n']));
    cmd.arg("-v")
        .arg(format!("{}:{dst}:{mode}", path.display()));
    Ok(())
}
pub fn verify_package(package: &Path) -> Result<String> {
    for name in PACKAGE {
        let file = package.join(name);
        ensure!(
            file.canonicalize()?.starts_with(package)
                && fs::read(&file)? == fs::read(source().join(name))?,
            "INSTALLED_PACKAGE_DIFFERS"
        );
    }
    let cfg = mail::read_json(&package.join("package.json"), 65536)?;
    ensure!(cfg["name"] == "dsh-agent-mail" && cfg.get("scripts").is_none());
    Ok(mail::string(&cfg, "version")?.to_owned())
}
pub fn command(
    root: &Path,
    image: &str,
    script: &str,
    args: &[&str],
    inbox: Option<&Path>,
) -> Result<Command> {
    candidate_command(root, image, script, args, inbox, None)
}
pub fn candidate_command(
    root: &Path,
    image: &str,
    script: &str,
    args: &[&str],
    inbox: Option<&Path>,
    archive: Option<&Path>,
) -> Result<Command> {
    let mut cmd = Command::new("podman");
    cmd.args([
        "run",
        "--pull=never",
        "--rm",
        "-i",
        "--network",
        "none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
    ]);
    if let Some(pkg) = std::env::var_os("MAIL_TEST_PACKAGE") {
        let path = Path::new(&pkg).canonicalize()?;
        let version = verify_package(&path)?;
        // Mount only verified release files, including when a package manager
        // installed this package alongside other, unrelated dependencies.
        for name in PACKAGE {
            mount(
                &mut cmd,
                &path.join(name),
                &format!("/mail/node_modules/dsh-agent-mail/{name}"),
                "ro",
            )?;
        }
        cmd.arg("-e").arg(format!("MAIL_TEST_VERSION={version}"));
    } else {
        for name in ["index.mjs", "client.mjs"] {
            mount(
                &mut cmd,
                &source().join(name),
                &format!("/mail/{name}"),
                "ro",
            )?;
        }
    }
    for name in ["runtime.mjs", script] {
        mount(
            &mut cmd,
            &source().join("test").join(name),
            &format!("/mail/test/{name}"),
            "ro",
        )?;
    }
    mount(&mut cmd, &root.join("out"), "/run/agent-mail/out", "rw")?;
    mount(
        &mut cmd,
        inbox.unwrap_or(&root.join("in")),
        "/run/agent-mail/in",
        "ro",
    )?;
    if script == "blind.mjs" {
        let project = archive.context("EXPLICIT_PROJECT")?;
        cmd.args([
            "--http-proxy=false",
            "--pids-limit=128",
            "--memory=1g",
            "--cpus=2",
        ]);
        mount(&mut cmd, project, "/project", "ro")?;
    } else if let Some(file) = archive {
        mount(&mut cmd, file, "/candidate.tgz", "ro")?;
    }
    cmd.args(["--entrypoint", "node", image])
        .arg(format!("/mail/test/{script}"))
        .args(args);
    Ok(cmd)
}
pub fn spawn(h: &Host, script: &str, args: &[&str]) -> Result<Peer> {
    Peer::spawn(&mut command(&h.root, &image()?, script, args, None)?)
}
pub fn drive(mut cell: Peer, timeout: u64, mut poll: impl FnMut() -> Result<()>) -> Result<()> {
    let end = Instant::now() + Duration::from_secs(timeout);
    while !cell.done()? {
        ensure!(Instant::now() < end, "CELL_TIMEOUT");
        poll()?;
        while let Some(line) = cell.next_line()? {
            println!("{line}")
        }
        sleep(Duration::from_millis(40));
    }
    while let Some(line) = cell.next_line()? {
        println!("{line}")
    }
    Ok(())
}
#[test]
fn disconnected_mount_contract_and_package_bytes() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    setup(root, "sample", 3)?;
    let package = root.join("plugin");
    mail::mkdir(&package.join("locale"))?;
    for name in PACKAGE {
        fs::copy(source().join(name), package.join(name))?;
    }
    assert_eq!(verify_package(&package)?, env!("CARGO_PKG_VERSION"));
    fs::write(package.join("client.mjs"), "modified")?;
    assert!(verify_package(&package).is_err());
    let c = command(root, "sample:local", "probe.mjs", &["normal"], None)?;
    let args = c
        .get_args()
        .map(|arg| arg.to_string_lossy())
        .collect::<Vec<_>>()
        .join(" ");
    for fragment in [
        "--pull=never",
        "--network none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        ":/run/agent-mail/in:ro",
        ":/run/agent-mail/out:rw",
    ] {
        ensure!(args.contains(fragment), "missing restriction {fragment}");
    }
    ensure!(!args.contains("/private/approvals") && !args.contains("/private/projects"));
    Ok(())
}
fn saw_busy(h: &Host) -> Result<bool> {
    for entry in fs::read_dir(h.root.join("in"))? {
        let file = entry?.path();
        if file
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("hello-")
            && mail::read_json(&file, 65536)?["busy"] == true
        {
            return Ok(true);
        }
    }
    Ok(false)
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn interop_probe_split_offline_busy_and_unload() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    setup(root, "sample", 2)?;
    let h = open(root)?;
    let split = root.join("different-inbox");
    mail::mkdir(&split)?;
    for kind in ["normal", "offline", "split"] {
        let cell = Peer::spawn(&mut command(
            root,
            &image()?,
            "probe.mjs",
            &[kind],
            (kind == "split").then_some(&split),
        )?)?;
        let mut active = None;
        drive(cell, 30, || {
            if kind == "offline" {
                return Ok(());
            }
            h.scan(active.is_some())?;
            if let Some(ref r) = active {
                if saw_busy(&h)? {
                    h.change(
                        mail::string(r, "id")?,
                        "completed",
                        "ANSWER",
                        "none",
                        Some(r["context"][0].as_str().context("HELLO")?),
                    )?;
                    active = None;
                }
            } else if let Some(r) = next(&h)? {
                let id = mail::string(&r, "id")?;
                h.fence(id, "text-only")?;
                h.change(id, "running", "RUNNING", "host", None)?;
                active = Some(r);
            }
            Ok(())
        })?;
        assert_eq!(count(&h, "SELECT count(*) FROM jobs")?, 1);
    }
    ensure!(fs::read_dir(&split)?.next().is_none());
    ensure!(fs::read_dir(root.join("out"))?.all(|f| !f
        .unwrap()
        .file_name()
        .to_string_lossy()
        .starts_with("hello-")));
    let root = t.path().join("unload");
    mail::init(&root)?;
    Peer::spawn(&mut command(&root, &image()?, "unload.mjs", &[], None)?)?.finish(20)?;
    assert_eq!(receipt_files(&root)?.len(), 2);
    Ok(())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn provider_schema_openai_completions_and_responses() -> Result<()> {
    for api in ["openai-completions", "openai-responses"] {
        for scenario in ["success", "rejected"] {
            let t = mail::scratch()?;
            setup(t.path(), "host-codex", 3)?;
            let h = open(t.path())?;
            let mut n = 0;
            drive(spawn(&h, "provider.mjs", &[api, scenario])?, 45, || {
                h.scan(false)?;
                if let Some(r) = next(&h)? {
                    n += 1;
                    echo(&h, &r, r["context"][0].as_str().context("CONTEXT")?)?;
                }
                Ok(())
            })?;
            let expected = usize::from(scenario != "rejected");
            assert_eq!(n, expected);
            assert_eq!(receipt_files(t.path())?.len(), expected);
            assert_eq!(count(&h, "SELECT count(*) FROM rejected")?, 0);
        }
    }
    Ok(())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn resume_one_delivery_in_a_fresh_cell() -> Result<()> {
    let t = mail::scratch()?;
    setup(t.path(), "example", 3)?;
    let h = open(t.path())?;
    spawn(&h, "resume.mjs", &["send"])?.finish(20)?;
    let files = receipt_files(t.path())?;
    assert_eq!(files.len(), 1);
    let id = files[0].file_stem().unwrap().to_str().unwrap();
    let cell = spawn(&h, "resume.mjs", &["collect", id])?;
    assert_eq!(cell.line(15, || Ok(()))?, "attached");
    h.scan(false)?;
    echo(&h, &next(&h)?.context("REQUEST")?, "once")?;
    assert!(next(&h)?.is_none());
    cell.finish(20)?;
    assert_eq!(receipt_files(t.path())?.len(), 1);
    assert_eq!(
        count(&h, "SELECT count(*) FROM events WHERE code='DISPATCHING'")?,
        1
    );
    Ok(())
}
pub fn late(expire: bool) -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    setup(root, "example", 3)?;
    let mut cell = Some(Peer::spawn(&mut command(
        root,
        &image()?,
        "offline.mjs",
        &[if expire { "unconfirmed" } else { "completed" }],
        None,
    )?)?);
    ensure!(cell
        .as_ref()
        .unwrap()
        .line(30, || Ok(()))?
        .starts_with("watching "));
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(if expire { 3605 } else { 5 }) {
        if cell.as_mut().unwrap().done()? {
            ensure!(expire && start.elapsed().as_secs() >= 3597);
            break;
        }
        sleep(Duration::from_secs(1));
    }
    if expire {
        cell.take().unwrap().finish(150)?;
        assert_eq!(fs::read_dir(root.join("in"))?.count(), 0);
    }
    let h = open(root)?;
    h.scan(false)?;
    if !expire {
        echo(&h, &next(&h)?.context("REQUEST")?, "sample")?;
        cell.take().unwrap().finish(20)?;
    }
    ensure!(next(&h)?.is_none());
    let events = db::rows(&h.db, "SELECT state FROM events ORDER BY rowid", [])?;
    let actual = events
        .iter()
        .map(|e| e["state"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        actual,
        if expire {
            vec!["expired"]
        } else {
            vec!["accepted", "dispatching", "running", "completed"]
        }
    );
    Ok(())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn offline_delay_and_completion() -> Result<()> {
    late(false)
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn two_cells_no_activity_or_delivery_leaks() -> Result<()> {
    let t = mail::scratch()?;
    let make = |side: &str| -> Result<(Host, Peer)> {
        let root = t.path().join(side);
        setup(&root, "example", 3)?;
        let mut route = mail::route(&root)?;
        route["targets"][side] = json!({"handler":"text-only"});
        mail::write_json(&root.join("route.json"), &route)?;
        let h = open(&root)?;
        let cell = spawn(&h, "two_cells.mjs", &[side])?;
        Ok((h, cell))
    };
    let (red, mut first) = make("red")?;
    let (blue, mut second) = make("blue")?;
    let until = Instant::now() + Duration::from_secs(35);
    let mut order = vec![];
    let mut held = None;
    while !first.done()? || !second.done()? {
        ensure!(Instant::now() < until, "CELL_TIMEOUT");
        red.scan(held.is_some())?;
        blue.scan(false)?;
        if order.is_empty() {
            if let Some(r) = next(&red)? {
                let id = mail::string(&r, "id")?;
                red.fence(id, "text-only")?;
                red.change(id, "running", "RUNNING", "host", None)?;
                second.send(id)?;
                order.push("red");
                held = Some(id.to_owned());
            }
        } else if let Some(id) = &held {
            if receipt_files(&red.root)?.len() == 2 && receipt_files(&blue.root)?.len() == 1 {
                red.change(id, "completed", "ANSWER", "none", Some("red"))?;
                held = None;
            }
        } else {
            for (host, side) in [(&blue, "blue"), (&red, "red")] {
                if let Some(r) = next(host)? {
                    echo(host, &r, side)?;
                    order.push(side);
                }
            }
        }
        sleep(Duration::from_millis(40));
    }
    assert_eq!(order, ["red", "blue", "red"]);
    for (h, n) in [(&red, 2), (&blue, 1)] {
        assert_eq!(
            count(h, "SELECT count(*) FROM jobs WHERE state='completed'")?,
            n
        );
        integrity(h)?;
    }
    Ok(())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn standing_delegation_owner_wake_reply_and_artifact() -> Result<()> {
    let t = mail::scratch()?;
    let (grant, readings) = standing::project(t.path())?;
    for (intent, total) in [("inspect", 2), ("deliver", 3)] {
        let h = open(t.path())?;
        assert_eq!(
            mail::grants::public(&mail::grants::records(t.path(), &h.route)?["worker"]),
            grant
        );
        drive(spawn(&h, "standing.mjs", &[intent, &readings])?, 40, || {
            h.tick()?;
            Ok(())
        })?;
        assert_eq!(count(&h, "SELECT count(*) FROM deliveries")?, total);
        if intent == "inspect" {
            assert!(!t.path().join("private/deliveries").exists())
        } else {
            standing::audit(&h, &grant, &readings)?;
        }
    }
    Ok(())
}
pub fn pinned(image: &str) -> Result<String> {
    let out = Command::new("podman")
        .args(["image", "inspect", "--format", "{{.Id}}", image])
        .output()?;
    ensure!(out.status.success());
    let raw = String::from_utf8(out.stdout)?;
    let id = raw.trim().trim_start_matches("sha256:");
    ensure!(mail::hex_id(id, 64));
    Ok(id.into())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell"]
fn checks_duplicate_retry_and_nonzero_exit() -> Result<()> {
    let t = mail::scratch()?;
    let root = t.path();
    mail::init(root)?;
    let dir = root.join("approved");
    mail::mkdir(&dir)?;
    fs::write(dir.join("sample.txt"), b"sample\r\n")?;
    fs::write(dir.join("other.txt"), b"excluded")?;
    let program = r#"const fs = require('node:fs')
const assert = require('node:assert/strict')
assert.equal(process.cwd(),'/input')
assert.equal(process.getuid(),65534)
assert.deepEqual(fs.readdirSync('.'), ['sample.txt'])
assert.deepEqual(fs.readFileSync('sample.txt'), Buffer.from([115,97,109,112,108,101,13,10]))
assert.throws(() => fs.writeFileSync('sample.txt','edited'), {code:'EROFS'})
assert(!fs.existsSync('/run/agent-mail'))
assert(!process.env.HTTP_PROXY)
process.exit(Number(process.argv[1]))"#;
    let mut targets = json!({});
    let id = pinned(&image()?)?;
    for (target, exit) in [("check", "0"), ("fail", "7")] {
        targets[target] = json!({"handler":"isolated-check","directory":dir,"files":["sample.txt"],
            "check":{"image":id,"argv":["node","-e",program,exit]}});
    }
    mail::write_json(
        &root.join("route.json"),
        &json!({"binary":text_model(root)?,"targets":targets,"hourly_limit":3}),
    )?;
    let h = open(root)?;
    drive(spawn(&h, "checks.mjs", &[])?, 70, || {
        h.tick()?;
        Ok(())
    })?;
    assert_eq!(count(&h, "SELECT count(*) FROM deliveries")?, 5);
    assert_eq!(count(&h, "SELECT count(*) FROM jobs")?, 3);
    let results = db::rows(&h.db, "SELECT check_exit FROM execution ORDER BY rowid", [])?;
    assert_eq!(
        results
            .iter()
            .map(|r| &r["check_exit"])
            .collect::<Vec<&Value>>(),
        vec![&json!(0), &json!(0), &json!(7)]
    );
    integrity(&h)
}
