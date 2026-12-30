//! Private per-user launchd control. No launcher paths come from a request.
use super::*;

const LABEL: &str = "local.dsh.agent-mail";
fn domain() -> String {
    format!("gui/{}", uid())
}
fn target() -> String {
    format!("{}/{LABEL}", domain())
}
fn plist() -> PathBuf {
    home().join(format!("Library/LaunchAgents/{LABEL}.plist"))
}

pub(super) fn system_root(root: &Path) -> bool {
    if root != default_root() || !cfg!(target_os = "macos") {
        return false;
    }
    // Never register a test HOME masquerading as the user's launch domain.
    let mut buffer = vec![0u8; 16384];
    let mut record = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut out = std::ptr::null_mut();
    // SAFETY: all pointers outlive this call. On success pw_dir points into buffer.
    unsafe {
        if libc::getpwuid_r(
            uid(),
            record.as_mut_ptr(),
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &mut out,
        ) != 0
            || out.is_null()
            || (*out).pw_dir.is_null()
        {
            return false;
        }
        std::ffi::CStr::from_ptr((*out).pw_dir).to_bytes() == home().as_os_str().as_encoded_bytes()
    }
}

fn spec(root: &Path) -> Value {
    json!({"Label":LABEL,"ProgramArguments":[root.join("bin/agent-mail"),"serve"],
        "RunAtLoad":true,"KeepAlive":{"SuccessfulExit":false},"ThrottleInterval":30,
        "WorkingDirectory":root,"Umask":63,"ProcessType":"Background"})
}

fn is_legacy(root: &Path, doc: &Value) -> bool {
    let Some(interpreter) = doc["ProgramArguments"][0].as_str() else {
        return false;
    };
    if !Path::new(interpreter).is_absolute()
        || !Path::new(interpreter)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("python3"))
    {
        return false;
    }
    let mut old = spec(root);
    old["ProgramArguments"] = json!([interpreter, "-EsB", root.join("bin/mail.py"), "serve"]);
    old == *doc
}

fn convert(bytes: &[u8], format: &str) -> Result<Vec<u8>> {
    let mut child = Command::new("/usr/bin/plutil")
        .args(["-convert", format, "-o", "-", "--", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child.stdin.take().context("PLIST_IO")?.write_all(bytes)?;
    let result = child.wait_with_output()?;
    ensure!(result.status.success(), "PLIST_INVALID");
    Ok(result.stdout)
}

fn check_plist(root: &Path, raw: &[u8], legacy: bool) -> Result<()> {
    let actual = crate::decode(&convert(raw, "json")?)?;
    ensure!(
        actual == spec(root) || (legacy && is_legacy(root, &actual)),
        "UNEXPECTED_SERVICE"
    );
    Ok(())
}

pub(super) fn current(root: &Path, legacy: bool) -> Result<Option<Vec<u8>>> {
    ensure!(system_root(root), "UNEXPECTED_SERVICE");
    let path = plist();
    match path.symlink_metadata() {
        Ok(m) => ensure!(
            m.is_file()
                && m.uid() == uid()
                && m.mode() & 0o022 == 0
                && path.canonicalize()? == path,
            "UNEXPECTED_SERVICE"
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let raw = read(&path, 65536)?;
    check_plist(root, &raw, legacy)?;
    Ok(Some(raw))
}

fn launchctl(args: &[&str]) -> Result<()> {
    let code = Command::new("/bin/launchctl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    ensure!(code.success(), "LAUNCHCTL_FAILED");
    Ok(())
}

pub(super) fn loaded(root: &Path) -> Result<bool> {
    ensure!(system_root(root), "UNEXPECTED_SERVICE");
    let output = Command::new("/bin/launchctl")
        .args(["print", &target()])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Ok(false);
    }
    let wanted = format!("path = {}", plist().display());
    ensure!(
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.trim() == wanted),
        "UNEXPECTED_SERVICE"
    );
    Ok(true)
}

fn wait(root: &Path, active: bool) -> Result<()> {
    let until = Instant::now() + Duration::from_secs(12);
    while Instant::now() < until {
        if loaded(root)? == active && monitor::held(root)? == active {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("Service state did not settle. Check launchd and worker lock.")
}

pub(super) fn status(root: &Path) -> Result<String> {
    let service = if loaded(root)? { "loaded" } else { "unloaded" };
    let worker = if monitor::held(root)? {
        "active"
    } else {
        "inactive"
    };
    Ok(format!("LaunchAgent {service} worker {worker}"))
}

pub(super) fn start(root: &Path, saved: Option<&[u8]>) -> Result<()> {
    ensure!(system_root(root), "UNEXPECTED_SERVICE");
    let existing = current(root, saved.is_some())?;
    if loaded(root)? {
        ensure!(existing.is_some(), "UNEXPECTED_SERVICE");
        return wait(root, true);
    }
    ensure!(!monitor::held(root)?, "ALREADY_RUNNING");
    let raw = if let Some(bytes) = saved {
        check_plist(root, bytes, true)?;
        bytes.to_vec()
    } else {
        convert(&serde_json::to_vec(&spec(root))?, "xml1")?
    };
    let path = plist();
    if let Some(old) = existing {
        ensure!(old == raw, "UNEXPECTED_SERVICE")
    } else {
        let dir = path.parent().context("PLIST_INVALID")?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let m = dir.symlink_metadata()?;
        ensure!(
            dir.canonicalize()? == dir && m.is_dir() && m.uid() == uid() && m.mode() & 0o022 == 0,
            "UNEXPECTED_SERVICE"
        );
        let mut f = tempfile::NamedTempFile::new_in(dir)?;
        f.write_all(&raw)?;
        f.as_file().sync_all()?;
        f.persist_noclobber(&path)?;
    }
    launchctl(&[
        "bootstrap",
        &domain(),
        path.to_str().context("PLIST_INVALID")?,
    ])?;
    wait(root, true)
}

pub(super) fn stop(root: &Path, legacy: bool) -> Result<()> {
    let existing = current(root, legacy)?;
    if loaded(root)? {
        ensure!(existing.is_some(), "UNEXPECTED_SERVICE");
        let report = monitor::report(root)?;
        ensure!(
            report["pending_work_controls"] == 0,
            "WORK_CONTROL_UNCONFIRMED"
        );
        ensure!(
            report["awaiting_cell"] == 0
                && report["pending_assistance"] == 0
                && ["running", "accepted", "dispatching"]
                    .iter()
                    .all(|s| report["jobs"][*s] == 0),
            "PENDING_WORK"
        );
        launchctl(&["bootout", &target()])?;
    }
    wait(root, false)?;
    if existing.is_some() {
        ensure!(current(root, legacy)? == existing, "UNEXPECTED_SERVICE");
        fs::remove_file(plist())?;
    }
    Ok(())
}

fn validate_hello(root: &Path, id: &str, reply: &Value) -> Result<()> {
    ensure!(
        reply["hello"] == 1
            && reply["id"] == id
            && reply["selected"] == 6
            && reply["work"]["version"] == 1
            && reply["work"]["bidirectional"] == true
            && reply["work"]["ownership"] == "epoch"
            && reply["busy"].is_boolean(),
        "Unexpected Host response"
    );
    let route = crate::route(root)?;
    let grants = crate::grants::active(root, &route)?;
    let mut expected = grants
        .as_object()
        .context("GRANTS_INVALID")?
        .values()
        .map(crate::grants::public)
        .map(|r| r.to_string())
        .collect::<Vec<_>>();
    let mut seen = reply["grants"]
        .as_array()
        .context("NO_GRANT_LIST")?
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>();
    expected.sort();
    seen.sort();
    ensure!(expected == seen, "Worker and local grants differ.");
    let names = reply["targets"].as_array().context("NO_TARGETS")?;
    let access = reply["access"].as_array().context("NO_ACCESS")?;
    ensure!(
        names.len() <= 128 && names.len() == access.len(),
        "Invalid capabilities"
    );
    let mut unique = BTreeSet::new();
    for (name, mode) in names.iter().zip(access) {
        let t = name.as_str().context("Invalid target")?;
        ensure!(
            crate::target(t) && unique.insert(t) && mode.as_str().is_some_and(crate::target),
            "Invalid capabilities"
        );
        ensure!(
            (mode == "host-agent") == grants.get(t).is_some(),
            "Invalid project grant"
        );
    }
    ensure!(
        grants
            .as_object()
            .context("INVALID")?
            .keys()
            .all(|t| unique.contains(t.as_str())),
        "Incomplete grant list"
    );
    Ok(())
}

/// Round trip only, never issue a task or transfer session ownership.
pub(super) fn probe(root: &Path) -> Result<Value> {
    let id = crate::new_id();
    let name = format!("hello-{id}.json");
    let sent = root.join("out").join(&name);
    let response = root.join("in").join(name);
    let mut temp = tempfile::NamedTempFile::new_in(root.join("out"))?;
    temp.write_all(&serde_json::to_vec(
        &json!({"hello":1,"id":id,"versions":[2,3,4,5,6],"created_at":crate::now()}),
    )?)?;
    temp.as_file().sync_all()?;
    let guard = temp.persist_noclobber(&sent)?;
    let result = (|| -> Result<Value> {
        let until = Instant::now() + Duration::from_secs(9);
        while Instant::now() < until {
            if response.try_exists()? {
                let reply = crate::read_json(&response, 65536)?;
                validate_hello(root, &id, &reply)?;
                return Ok(reply);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        bail!("Mailbox handshake timed out. Check worker status.")
    })();
    if sent.symlink_metadata().is_ok_and(|m| {
        guard
            .metadata()
            .is_ok_and(|g| g.ino() == m.ino() && g.dev() == m.dev())
    }) {
        fs::remove_file(&sent)?;
    }
    result
}

pub(super) fn launch(root: &Path, cmd: &str) -> Result<()> {
    ensure!(system_root(root), "UNEXPECTED_SERVICE");
    inspect(root)?;
    let _guard = crate::lock_file(&root.join("private/host-install.lock"), false)?;
    let bin = root.join("bin/agent-mail");
    private_dir(&root.join("bin"))?;
    let m = bin.symlink_metadata()?;
    ensure!(
        m.is_file() && m.mode() & 0o022 == 0 && m.uid() == uid() && m.nlink() == 1,
        "UNEXPECTED_SERVICE"
    );
    if cmd == "start" {
        install::verify_installed(root)?;
        ensure!(
            monitor::report(root)?["binary_executable"] == true,
            "CODEX_NOT_FOUND"
        );
        start(root, None)?;
        probe(root)?;
    } else {
        ensure!(cmd == "stop", "INVALID");
        stop(root, false)?;
    }
    Ok(())
}

pub(super) fn check(root: &Path) -> Result<()> {
    inspect(root)?;
    let report = monitor::report(root)?;
    println!(
        "Agent Mail Host {VERSION} | history {} | pending {} | missing receipts {} | attention {}",
        report["history"].as_str().unwrap_or("-"),
        report["pending_files"],
        report["missing_receipts"],
        report["attention"]
    );
    println!(
        "Open test windows {} | cleanup {} | standing grants {} | inactive {} | available plans {}",
        report["outstanding_windows"],
        report["cleanup_windows"],
        report["standing_grants"],
        report["inactive_grants"],
        report["active_plans"]
    );
    if report["pending_work_controls"] != 0 {
        println!(
            "Work handoffs awaiting acknowledgment {}. Check the original request. Do not resend.",
            report["pending_work_controls"]
        );
    }
    if let Some(issues) = report["grant_issues"].as_array() {
        for entry in issues {
            println!(
                "Inactive grant {} | {}",
                entry["target"].as_str().unwrap_or("?"),
                entry["code"].as_str().unwrap_or("GRANT_ERROR")
            );
        }
    }
    if root.join("bin/agent-mail").is_file() {
        install::verify_installed(root)?
    }
    if system_root(root) {
        println!("{}", status(root)?)
    }
    if monitor::held(root)? {
        let reply = probe(root)?;
        println!(
            "Mailbox reachable | protocol {} | busy {} | verified grants {}",
            reply["selected"],
            reply["busy"],
            reply["grants"].as_array().context("NO_GRANT_LIST")?.len()
        );
    } else {
        println!("Worker inactive. No probe sent.")
    }
    Ok(())
}

pub(super) fn decide(root: &Path) -> Result<()> {
    ensure!(system_root(root), "UNEXPECTED_SERVICE");
    inspect(root)?;
    install::verify_installed(root)?;
    let app = install::default_service().join("Agent Mail.app");
    ensure!(app.is_dir(), "Open Agent Mail to review decisions.");
    let status = Command::new("/usr/bin/open")
        .arg(&app)
        .args(["--args", "--approvals"])
        .status()?;
    ensure!(status.success(), "Could not open Agent Mail");
    println!("Open Pending in Agent Mail to review decisions. No approval was sent.");
    Ok(())
}

pub(super) fn restore_inactive(root: &Path, raw: &[u8]) -> Result<()> {
    ensure!(
        system_root(root) && !loaded(root)? && current(root, true)?.is_none(),
        "UNEXPECTED_SERVICE"
    );
    check_plist(root, raw, true)?;
    crate::put(&plist(), raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authority_and_arguments_are_exact() -> Result<()> {
        let t = tempfile::tempdir()?;
        let root = t.path().join("Spaced & safe <dir>");
        let desired = spec(&root);
        assert!(desired["ProgramArguments"][0]
            .as_str()
            .unwrap()
            .ends_with("/bin/agent-mail"));
        assert!(!desired.to_string().contains("python"));
        assert!(!system_root(&root));
        assert!(launch(&root, "start").is_err());
        assert!(launch(&root, "stop").is_err());
        assert!(decide(&root).is_err());
        let mut legacy = desired.clone();
        legacy["ProgramArguments"] = json!([
            "/usr/bin/python3",
            "-EsB",
            root.join("bin/mail.py"),
            "serve"
        ]);
        assert!(is_legacy(&root, &legacy));
        legacy["EnvironmentVariables"] = json!({"UNEXPECTED":"value"});
        assert!(!is_legacy(&root, &legacy));
        #[cfg(target_os = "macos")]
        {
            let raw = convert(&serde_json::to_vec(&desired)?, "xml1")?;
            check_plist(&root, &raw, false)?;
            assert!(check_plist(t.path(), &raw, false).is_err());
        }
        Ok(())
    }
}
