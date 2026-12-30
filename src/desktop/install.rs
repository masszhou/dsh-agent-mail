//! A user-level, recoverable switch of code and operator launchers.
//! All durable history, consent, recovery data and project files stay in place.
//! Restore never invokes an old executable as an upgrade validation step.
use super::*;

const BUNDLE: &str = "Agent Mail.app";
const HELPER: &str = "Contents/Helpers/agent-mail";
const META: &str = ".agent-mail.json";
const JOURNAL: &str = "private/host-switch.json";
const RELEASES: &str = "private/host-releases";
const ACTIONS: [&str; 11] = [
    "app", "check", "decide", "diagnose", "plans", "rollback", "start", "status", "stop", "update",
    "watch",
];
const UNMARKED: &str = "4faa9f29be1ae16743c5eac7f28630ce4f7374e1c699a129209674e9155a9fbb";

pub(super) fn default_service() -> PathBuf {
    home().join("runtime-services/agent-mail")
}

#[derive(Default)]
struct Options {
    dir: Option<PathBuf>,
    app: Option<PathBuf>,
    codex: Option<PathBuf>,
    check: bool,
    recover: bool,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self> {
        let mut it = args.iter();
        let mut o = Self::default();
        while let Some(k) = it.next() {
            match k.as_str() {
                "--service-dir" if o.dir.is_none() => {
                    o.dir = Some(PathBuf::from(it.next().context("Missing service path")?))
                }
                "--app" if o.app.is_none() => {
                    o.app = Some(PathBuf::from(it.next().context("Missing App path")?))
                }
                "--codex" if o.codex.is_none() => {
                    o.codex = Some(PathBuf::from(it.next().context("Missing Codex path")?))
                }
                "--check" if !o.check => o.check = true,
                "--recover-interrupted" if !o.recover => o.recover = true,
                _ => bail!("Unknown or duplicate installation option"),
            }
        }
        ensure!(
            !o.recover || (!o.check && o.app.is_none() && o.codex.is_none()),
            "Recovery must be a separate command"
        );
        Ok(o)
    }
}

fn trusted_file(path: &Path) -> Result<()> {
    let m = path.symlink_metadata()?;
    ensure!(
        m.is_file() && m.uid() == uid() && m.mode() & 0o022 == 0 && m.nlink() == 1,
        "Untrusted installation file"
    );
    Ok(())
}

pub(super) fn version_tuple(s: &str) -> Result<[u32; 3]> {
    let parts = s
        .split('.')
        .map(|x| {
            ensure!(
                (1..=6).contains(&x.len())
                    && x.bytes().all(|n| n.is_ascii_digit())
                    && (x == "0" || !x.starts_with('0')),
                "Invalid version"
            );
            Ok(x.parse::<u32>()?)
        })
        .collect::<Result<Vec<_>>>()?;
    parts.try_into().map_err(|_| anyhow!("Invalid version"))
}

fn codesign(path: &Path) -> Result<()> {
    #[cfg(target_os = "macos")]
    ensure!(
        Command::new("/usr/bin/codesign")
            .args(["--verify", "--deep", "--strict"])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success(),
        "Code signature verification failed"
    );
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    Ok(())
}

#[cfg(target_os = "macos")]
fn signing_details(path: &Path) -> Result<(String, String)> {
    let result = Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=4"])
        .arg(path)
        .stdin(Stdio::null())
        .output()?;
    ensure!(result.status.success(), "Missing signing identity");
    let description = String::from_utf8_lossy(&result.stderr);
    let field = |key: &str| {
        description
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap_or("")
            .to_owned()
    };
    Ok((field("Identifier="), field("TeamIdentifier=")))
}

#[cfg(target_os = "macos")]
fn sign_standalone(path: &Path) -> Result<()> {
    let (identifier, team) = signing_details(path)?;
    if identifier == "app.agentmail.mac.host" {
        return Ok(());
    }
    ensure!(
        team.is_empty() || team == "not set",
        "Refusing to replace an existing signing identity"
    );
    let status = Command::new("/usr/bin/codesign")
        .args([
            "--force",
            "--sign",
            "-",
            "--timestamp=none",
            "--options",
            "runtime",
            "--identifier",
            "app.agentmail.mac.host",
        ])
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .status()?;
    ensure!(status.success(), "Could not sign local Host executable");
    Ok(())
}

#[cfg(target_os = "macos")]
fn matching_identity(before: &Path, after: &Path) -> Result<()> {
    let (id, team) = signing_details(after)?;
    ensure!(id == "app.agentmail.mac.host", "Unexpected helper identity");
    if before.is_file() {
        let prior = signing_details(before)?.1;
        if !prior.is_empty() && prior != "not set" {
            ensure!(
                prior == team,
                "Signing team changed. Build the new release with the original certificate."
            );
        }
    }
    Ok(())
}

pub(super) fn bundle_info(path: &Path, key: &str) -> Result<String> {
    let out = Command::new("/usr/bin/plutil")
        .args(["-extract", key, "raw", "-o", "-", "--"])
        .arg(path.join("Contents/Info.plist"))
        .stdin(Stdio::null())
        .output()?;
    ensure!(out.status.success(), "Missing application metadata");
    Ok(String::from_utf8(out.stdout)?.trim().to_owned())
}

pub(super) fn check_app(path: &Path, version: &str) -> Result<()> {
    ensure!(
        path.symlink_metadata()?.is_dir() && path.canonicalize()? == path,
        "Invalid App directory"
    );
    trusted_file(&path.join(HELPER))?;
    trusted_file(&path.join("Contents/MacOS/AgentMail"))?;
    codesign(path)?;
    ensure!(
        bundle_info(path, "CFBundleIdentifier")? == "app.agentmail.mac"
            && bundle_info(path, "CFBundleShortVersionString")? == version,
        "App identifier or release does not match"
    );
    Ok(())
}

fn metadata(bin: &Path) -> Result<Value> {
    private_dir(bin)?;
    trusted_file(&bin.join("agent-mail"))?;
    trusted_file(&bin.join(META))?;
    trusted_file(&bin.join(".version"))?;
    let item = crate::read_json(&bin.join(META), 16384)?;
    let v = crate::string(&item, "version")?;
    version_tuple(v)?;
    ensure!(
        read(&bin.join(".version"), 64)? == format!("{v}\n").as_bytes()
            && item["sha256"] == sha(read(&bin.join("agent-mail"), 256 * 1024 * 1024)?)
            && item["service"].is_string()
            && item["app"].is_boolean(),
        "Host integrity check failed"
    );
    Ok(item)
}

pub(super) fn installed_info(root: &Path) -> Result<Value> {
    let bin = root.join("bin");
    let info = metadata(&bin)?;
    ensure!(
        info["version"] == VERSION,
        "Use the installed Host to run this command."
    );
    codesign(&bin.join("agent-mail"))?;
    Ok(info)
}

pub(super) fn verify_installed(root: &Path) -> Result<()> {
    let info = installed_info(root)?;
    let service = Path::new(crate::string(&info, "service")?);
    ensure!(
        service.canonicalize()? == service,
        "Unexpected control directory"
    );
    private_dir(service)?;
    if info["app"] == true {
        check_app(&service.join(BUNDLE), VERSION)?;
        ensure!(
            info["sha256"] == sha(read(&service.join(BUNDLE).join(HELPER), 256 * 1024 * 1024)?),
            "Host and App helper differ"
        );
    }
    Ok(())
}

fn legacy_info(bin: &Path, service: &Path) -> Result<Value> {
    private_dir(bin)?;
    trusted_file(&bin.join("mail.py"))?;
    let mut files = json!({});
    for entry in fs::read_dir(bin)? {
        let file = entry?.path();
        if file.extension().is_none_or(|s| s != "py") {
            continue;
        }
        trusted_file(&file)?;
        let name = file
            .file_name()
            .and_then(|s| s.to_str())
            .context("Non-UTF8 legacy file")?;
        files[name] = json!(sha(read(&file, 1024 * 1024)?));
    }
    let marker = bin.join(".version");
    let version = if marker.try_exists()? {
        trusted_file(&marker)?;
        String::from_utf8(read(&marker, 64)?)?.trim().to_owned()
    } else if crate::digest(&files) == UNMARKED {
        "0.13.0".to_owned()
    } else {
        bail!("Unidentified legacy Host. Restore its original version marker before migration.")
    };
    let release = version_tuple(&version)?;
    ensure!(
        ([0, 13, 0]..=[0, 15, 0]).contains(&release),
        "Unsupported legacy release"
    );
    if service.join(".managed/control.py").try_exists()? {
        let catalog = service
            .join(".managed/versions")
            .join(&version)
            .join("release.json");
        trusted_file(&catalog)?;
        let pin = crate::read_json(&catalog, 65536)?;
        ensure!(
            pin["version"] == version && pin["files"] == files,
            "Legacy Host no longer matches its recorded release"
        );
    }
    Ok(json!({"version":version,"legacy":true,"app":service.join(BUNDLE).is_dir()}))
}

fn previous(root: &Path, service: &Path) -> Result<Option<Value>> {
    let bin = root.join("bin");
    if !bin.try_exists()? {
        return Ok(None);
    }
    if fs::read_dir(&bin)?.next().is_none() {
        private_dir(&bin)?;
        return Ok(None);
    }
    if bin.join("agent-mail").try_exists()? {
        let info = metadata(&bin)?;
        ensure!(
            info["service"] == json!(service),
            "The service directory cannot change during an upgrade"
        );
        return Ok(Some(info));
    }
    Ok(Some(legacy_info(&bin, service)?))
}

fn choose_codex(path: Option<&Path>) -> Result<PathBuf> {
    let path = match path {
        Some(p) => p.to_path_buf(),
        None => std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
            .filter(|path| path.is_absolute())
            .map(|p| p.join("codex"))
            .find(|p| p.is_file())
            .context("Codex CLI required")?,
    };
    ensure!(
        path.is_absolute()
            && path
                .metadata()
                .is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0),
        "Codex executable required"
    );
    Ok(path)
}

fn initialize(root: &Path, options: &Options) -> Result<()> {
    ensure!(root.is_absolute(), "Use an absolute mailbox path");
    if root.join("route.json").try_exists()? {
        return inspect(root);
    }
    ensure!(
        !options.recover
            && !root.join(PRIVATE_DB).try_exists()?
            && !root.join("private/store.json").try_exists()?
            && !root.join("bin").try_exists()?,
        "Cannot reinitialize a mailbox"
    );
    let binary = choose_codex(options.codex.as_deref())?;
    if options.check {
        return Ok(());
    }
    crate::init(root)?;
    inspect(root)?;
    let cfg = json!({"binary":binary, "targets":{"host-codex":{"handler":"text-only"}}, "hourly_limit":12});
    let mut tmp = tempfile::NamedTempFile::new_in(root)?;
    tmp.write_all(&serde_json::to_vec(&cfg)?)?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(root.join("route.json"))?;
    Ok(())
}

fn pending_controls(root: &Path) -> Result<bool> {
    let dir = root.join("private/desktop");
    if !dir.try_exists()? {
        return Ok(false);
    }
    private_dir(&dir)?;
    for item in fs::read_dir(dir)? {
        let name = item?.file_name();
        let name = name.to_string_lossy();
        if name.ends_with(".json")
            && ["pending-", "reply-", "delete-"]
                .iter()
                .any(|k| name.starts_with(k))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

// A stranded failed or unknown window may need a *new* runtime for recovery.
// The migration moves only executables; it cannot clear evidence or requeue work.
fn dormant(root: &Path, expected: u64) -> Result<()> {
    let db = history(root)?.context("Missing recovery history")?;
    let grants = crate::grants::records(root, &crate::route(root)?)?;
    let rows = crate::windows::outstanding(&db)?;
    ensure!(
        expected > 0 && expected == rows.len() as u64,
        "Incomplete window journal"
    );
    for w in rows {
        let token = crate::string(&w, "grant")?;
        let grant = &grants[crate::string(&w, "target")?];
        ensure!(
            matches!(w["state"].as_str(), Some("failed" | "unknown"))
                && w["cleanup_due"] == 0
                && !grant["config"]["window"].is_null()
                && crate::digest(grant) == token,
            "Pending window or changed grant"
        );
        ensure!(
            crate::db::exists(
                &db,
                "SELECT 1 FROM window_turns t
            JOIN window_turns op ON op.job=t.root AND op.root=t.root AND op.action='open'
            JOIN source_pins s ON s.job=t.root JOIN agent_runs a ON a.job=t.job
            JOIN agent_runs original ON original.job=t.root AND original.grant_id=a.grant_id
            JOIN jobs j ON j.id=t.job WHERE t.root=? AND t.job=? AND s.revision=? AND a.grant_id=?
            AND (j.state IN ('blocked','expired','cancelled','rejected','unknown','failed')
                    OR (j.state='completed' AND t.action!='close'))",
                [
                    crate::string(&w, "id")?,
                    crate::string(&w, "latest")?,
                    crate::string(&w, "revision")?,
                    token
                ]
            )?,
            "Incomplete recovery lineage"
        );
    }
    Ok(())
}

fn idle(root: &Path, allow_dormant: bool) -> Result<()> {
    let report = monitor::report(root)?;
    ensure!(
        report["binary_executable"] == true,
        "Codex executable unavailable"
    );
    ensure!(
        report["pending_work_controls"] == 0,
        "WORK_CONTROL_UNCONFIRMED"
    );
    ensure!(
        report["awaiting_cell"] == 0
            && report["pending_assistance"] == 0
            && report["missing_receipts"] == 0
            && report["pending_files"] == 0
            && ["accepted", "dispatching", "running", "needs_decision"]
                .iter()
                .all(|s| report["jobs"][*s] == 0)
            && !pending_controls(root)?,
        "Outstanding work or receipts. No switch permitted."
    );
    let n = report["outstanding_windows"]
        .as_u64()
        .context("Bad report")?;
    if n > 0 {
        ensure!(
            allow_dormant,
            "Outstanding windows need verification before rollback."
        );
        dormant(root, n)?;
    }
    Ok(())
}

// Persist only digests of the permissions and the historical failures.
// Neither the update nor a rollback exports or overwrites operator choices.
fn permissions_snapshot(root: &Path) -> Result<Value> {
    let mut snapshot = json!({});
    for path in [
        "route.json",
        "private/plans",
        "private/grants",
        "private/projects",
    ] {
        snapshot[path] = json!(fingerprint(&root.join(path))?);
    }
    let mut historical = vec![];
    if let Some(db) = history(root)? {
        historical=crate::db::rows(&db,
          "SELECT id,seq,state,code,updated FROM jobs WHERE state IN ('failed','unknown') ORDER BY id",[])?;
    }
    Ok(
        json!({"permissions":crate::digest(&snapshot),"prior_failures":crate::digest(&json!(historical))}),
    )
}

fn approve_rollback(root: &Path, original: &Value, legacy: bool) -> Result<()> {
    let live = permissions_snapshot(root)?;
    if legacy {
        ensure!(
            live["permissions"] == original["permissions"],
            "Current grants and plans require the Rust Host. No data removed."
        );
    }
    ensure!(
        live["prior_failures"] == original["prior_failures"]
            || live["prior_failures"] == crate::digest(&json!([])),
        "Resolve unfinished history before rollback."
    );
    Ok(())
}

fn quote(path: &Path) -> Result<String> {
    let text = path.to_str().context("Invalid path")?;
    ensure!(!text.chars().any(|c| c.is_control()), "Invalid path");
    Ok(format!("'{}'", text.replace('\'', "'\\''")))
}

fn launcher(root: &Path, service: &Path, action: &str) -> Result<String> {
    ensure!(ACTIONS.contains(&action), "Unknown launcher");
    let command = format!(
        "{} --root {}",
        quote(&root.join("bin/agent-mail"))?,
        quote(root)?
    );
    let args = match action {
        "app" => format!("exec /usr/bin/open {}", quote(&service.join(BUNDLE))?),
        "watch" => format!("exec {command} status --watch \"$@\""),
        "plans" => format!(
            r#"if [ "$#" -eq 0 ]; then
  {command} grants
  exec {command} plans
fi
case "$1" in
  plans|grants|grant|ungrant|authorize|advance|revoke|resolve|cancel|reconcile-stopped) exec {command} "$@" ;;
  *) echo "Use a plan or project command." >&2; exit 2 ;;
esac"#
        ),
        _ => format!("exec {command} {action} \"$@\""),
    };
    Ok(format!("#!/bin/sh\nset -eu\numask 077\n{args}\n"))
}

fn put_executable(path: &Path, raw: &[u8]) -> Result<()> {
    crate::put(path, raw)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn copy(src: &Path, dst: &Path) -> Result<()> {
    let m = src.symlink_metadata()?;
    ensure!(
        m.uid() == uid() && m.mode() & 0o022 == 0,
        "Untrusted release file"
    );
    if m.is_dir() {
        fs::DirBuilder::new().mode(0o700).create(dst)?;
        for item in fs::read_dir(src)? {
            let file = item?;
            copy(&file.path(), &dst.join(file.file_name()))?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(m.mode() & 0o777))?;
        File::open(dst)?.sync_all()?;
    } else {
        trusted_file(src)?;
        fs::copy(src, dst)?;
        File::open(dst)?.sync_all()?;
    }
    Ok(())
}

fn fingerprint(path: &Path) -> Result<Option<String>> {
    let m = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(
        m.uid() == uid() && m.mode() & 0o022 == 0,
        "Untrusted switch item"
    );
    if m.is_dir() {
        let mut manifest = json!({});
        for item in fs::read_dir(path)? {
            let item = item?;
            let key = item
                .file_name()
                .into_string()
                .map_err(|_| anyhow!("Unsupported filename"))?;
            manifest[key] = json!(fingerprint(&item.path())?.context("Release changed")?);
        }
        Ok(Some(crate::digest(&json!([
            "directory",
            m.mode(),
            manifest
        ]))))
    } else {
        trusted_file(path)?;
        Ok(Some(crate::digest(&json!([
            "file",
            m.mode(),
            sha(read(path, 256 * 1024 * 1024)?)
        ]))))
    }
}

fn release(root: &Path, id: &str) -> Result<PathBuf> {
    ensure!(is_id(id), "Invalid release reference");
    Ok(root.join(RELEASES).join(id))
}

fn components() -> Vec<String> {
    let mut list = vec![
        "bin".to_owned(),
        BUNDLE.to_owned(),
        "compose.mail.yaml".to_owned(),
    ];
    list.extend(ACTIONS.iter().map(|n| format!("{n}.command")));
    list
}

fn live(root: &Path, service: &Path, key: &str) -> Result<PathBuf> {
    ensure!(
        components().iter().any(|k| k == key),
        "Invalid switch component"
    );
    Ok(if matches!(key, "bin" | "compose.mail.yaml") {
        root.join(key)
    } else {
        service.join(key)
    })
}

fn legacy_launcher(body: &str, action: &str) -> bool {
    if action == "app" {
        return body == "#!/bin/zsh -f\nset -eu\ncd -- \"${0:A:h}\"\nexec /usr/bin/open \"$PWD/Agent Mail.app\"\n";
    }
    let Some(command) =
        body.strip_prefix("#!/bin/zsh -f\nset -eu\numask 077\ncd -- \"${0:A:h}\"\nexec ")
    else {
        return false;
    };
    let Some(python) = command.strip_suffix(&format!(
        " -EsB \"$PWD/.managed/control.py\" {action} \"$@\"\n"
    )) else {
        return false;
    };
    python.starts_with('/')
        && python
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_+-.@".contains(&c))
        && Path::new(python)
            .file_name()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.starts_with("python3"))
}

fn validate_controls(root: &Path, service: &Path, from: &Value, app: bool) -> Result<()> {
    if !service.try_exists()? {
        return Ok(());
    }
    for action in ACTIONS {
        if action == "app" && !app {
            continue;
        }
        let src = service.join(format!("{action}.command"));
        if fingerprint(&src)?.is_none() {
            continue;
        }
        ensure!(
            !from.is_null(),
            "Refusing to overwrite an existing launcher"
        );
        let body = String::from_utf8(read(&src, 16384)?)?;
        ensure!(
            body == launcher(root, service, action)?
                || (from["legacy"] == true && legacy_launcher(&body, action)),
            "An existing launcher has been customized. No changes made."
        );
    }
    let bundle = service.join(BUNDLE);
    if app && fingerprint(&bundle)?.is_some() {
        ensure!(from["app"] == true, "Unrecognized existing application");
        codesign(&bundle)?;
        ensure!(
            bundle_info(&bundle, "CFBundleIdentifier")? == "app.agentmail.mac",
            "Unknown App"
        );
    }
    Ok(())
}

/// Only the entries in this manifest may move. Each before-image is retained,
/// so a power loss between renames is recoverable without a checkout.
fn plan(
    root: &Path,
    service: &Path,
    dir: &Path,
    from: &Value,
    to: &Value,
    running: bool,
) -> Result<Value> {
    validate_controls(root, service, from, to["app"] == true)?;
    let mut items = vec![];
    for key in components() {
        let src = live(root, service, &key)?;
        let before = fingerprint(&src)?;
        let after = fingerprint(&dir.join("after").join(&key))?;
        if after.is_none() || before == after {
            continue;
        }
        items.push(json!({"key":key,"before":before,"after":after}));
    }
    ensure!(
        items.iter().any(|x| x["key"] == "bin"),
        "Nothing to install"
    );
    Ok(
        json!({"id":dir.file_name().and_then(|n|n.to_str()),"items":items,"from":from,"to":to,"service":service,"running":running,"baseline":permissions_snapshot(root)?}),
    )
}

fn sync_rename(src: &Path, dst: &Path) -> Result<()> {
    ensure!(
        matches!(dst.symlink_metadata(),Err(e) if e.kind()==io::ErrorKind::NotFound),
        "Destination occupied"
    );
    fs::rename(src, dst)?;
    File::open(src.parent().context("Missing parent")?)?.sync_all()?;
    File::open(dst.parent().context("Missing parent")?)?.sync_all()?;
    Ok(())
}

fn matches(path: &Path, expected: &Value) -> Result<bool> {
    Ok(json!(fingerprint(path)?) == *expected)
}

fn apply(root: &Path, service: &Path, dir: &Path, journal: &Value) -> Result<()> {
    for item in journal["items"].as_array().context("Invalid manifest")? {
        let key = crate::string(item, "key")?;
        let target = live(root, service, key)?;
        let candidate = dir.join("after").join(key);
        ensure!(
            matches(&target, &item["before"])? && matches(&candidate, &item["after"])?,
            "Release changed before commit"
        );
        if !item["before"].is_null() {
            sync_rename(&target, &dir.join("before").join(key))?;
        }
        if !item["after"].is_null() {
            sync_rename(&candidate, &target)?;
        }
    }
    Ok(())
}

fn restore(root: &Path, service: &Path, dir: &Path, journal: &Value) -> Result<()> {
    for item in journal["items"]
        .as_array()
        .context("Invalid manifest")?
        .iter()
        .rev()
    {
        let key = crate::string(item, "key")?;
        let target = live(root, service, key)?;
        if matches(&target, &item["before"])? {
            continue;
        }
        let before = dir.join("before").join(key);
        ensure!(
            matches(&before, &item["before"])?,
            "Damaged rollback files. No user data was changed."
        );
        if target.try_exists()? {
            ensure!(
                matches(&target, &item["after"])?,
                "Installation changed during rollback"
            );
            sync_rename(&target, &dir.join("after").join(key))?;
        }
        if !item["before"].is_null() {
            sync_rename(&before, &target)?;
        }
    }
    Ok(())
}

fn prepare_release(
    root: &Path,
    service: &Path,
    dir: &Path,
    opts: &Options,
    from: &Value,
) -> Result<Value> {
    let out = dir.join("after");
    let bin = out.join("bin");
    crate::mkdir(&bin)?;
    let mut commit = None;
    let src = if let Some(source) = &opts.app {
        let bundle = source.canonicalize()?;
        check_app(&bundle, VERSION)?;
        let app = out.join(BUNDLE);
        copy(&bundle, &app)?;
        check_app(&app, VERSION)?;
        let pin = bundle_info(&app, "AgentMailCommit").unwrap_or_default();
        if crate::hex_id(&pin, 40) {
            commit = Some(pin);
        }
        app.join(HELPER)
    } else {
        ensure!(
            from["app"] != true,
            "Upgrade requires --app PATH to keep the App and Host together."
        );
        std::env::current_exe()?.canonicalize()?
    };
    trusted_file(&src)?;
    let raw = read(&src, 256 * 1024 * 1024)?;
    put_executable(&bin.join("agent-mail"), &raw)?;
    #[cfg(target_os = "macos")]
    {
        if opts.app.is_none() {
            sign_standalone(&bin.join("agent-mail"))?;
        }
        matching_identity(&root.join("bin/agent-mail"), &bin.join("agent-mail"))?;
    }
    codesign(&bin.join("agent-mail"))?;
    let release = json!({
        "version":VERSION,"sha256":sha(read(&bin.join("agent-mail"),256*1024*1024)?),"commit":commit,
        "previous":if !from.is_null(){dir.file_name().and_then(|n|n.to_str())}else{None},
        "app":opts.app.is_some(),"service":service
    });
    crate::put(&bin.join(".version"), format!("{VERSION}\n").as_bytes())?;
    crate::write_json(&bin.join(META), &release)?;
    if !root.join("compose.mail.yaml").try_exists()? {
        crate::put(
            &out.join("compose.mail.yaml"),
            include_bytes!("../../compose.mail.yaml"),
        )?;
    }
    for action in ACTIONS {
        if action == "app" && opts.app.is_none() {
            continue;
        }
        put_executable(
            &out.join(format!("{action}.command")),
            launcher(root, service, action)?.as_bytes(),
        )?;
    }
    Ok(release)
}

fn rollback_manifest(root: &Path, service: &Path, from: &Value) -> Result<(PathBuf, Value)> {
    let id = from["previous"]
        .as_str()
        .context("No previous installation available")?;
    let dir = release(root, id)?;
    private_dir(&dir)?;
    private_dir(&dir.join("before"))?;
    let manifest = crate::read_json(&dir.join("manifest.json"), 65536)?;
    ensure!(
        manifest["id"] == id && manifest["service"] == json!(service) && manifest["to"] == *from,
        "Previous installation does not match"
    );
    let old = &manifest["from"];
    approve_rollback(root, &manifest["baseline"], old["legacy"] == true)?;
    ensure!(
        version_tuple(crate::string(old, "version")?)?
            < version_tuple(crate::string(from, "version")?)?,
        "Invalid rollback target"
    );
    let bin = dir.join("before/bin");
    if old["legacy"] == true {
        ensure!(
            legacy_info(&bin, service)?["version"] == old["version"],
            "Missing previous Host"
        );
        if let Some(db) = history(root)? {
            if table(&db, "window_releases")?
                && crate::db::exists(&db, "SELECT 1 FROM window_releases LIMIT 1", [])?
            {
                ensure!(
                    String::from_utf8(read(&bin.join("windows.py"), 1024 * 1024)?)?
                        .contains("released_unverified"),
                    "Previous Host cannot distinguish released windows."
                );
            }
            if table(&db,"execution")?&&crate::db::exists(&db,"SELECT 1 FROM execution WHERE check_exit IS NOT NULL OR mode IN ('host-agent','host-release','host-verify') LIMIT 1",[])?{
                ensure!(bin.join("isolated.py").is_file(),"Previous Host cannot preserve existing check history.");
            }
            if table(&db, "work_items")? {
                ensure!(
                    !crate::db::exists(
                        &db,
                        "SELECT 1 FROM work_items w WHERE status NOT IN
                    ('closed','completed','cancelled','expired','rejected','failed')
                    AND NOT(status IN ('review','accepted_result') AND EXISTS
                       (SELECT 1 FROM jobs WHERE id=w.latest AND state='completed'))
                    AND NOT(status='cell_replied' AND EXISTS(
                       SELECT 1 FROM host_messages h JOIN work_jobs k ON k.job=h.job
                       WHERE h.work_id=w.id AND h.id=h.job AND h.job=w.latest
                       AND k.work_id=w.id AND k.kind='host_request' AND h.reply IS NOT NULL
                       AND h.settled IS NOT NULL)) LIMIT 1",
                        []
                    )?,
                    "Unfinished work requires this Host."
                );
            }
        }
    } else {
        ensure!(metadata(&bin)? == *old, "Invalid rollback image");
        codesign(&bin.join("agent-mail"))?;
    }
    for item in manifest["items"]
        .as_array()
        .context("Invalid rollback manifest")?
    {
        let key = crate::string(item, "key")?;
        ensure!(
            matches(&live(root, service, key)?, &item["after"])?
                && matches(&dir.join("before").join(key), &item["before"])?,
            "Installed files or backups have been modified."
        );
    }
    Ok((dir, manifest))
}

fn prepare_rollback(
    root: &Path,
    service: &Path,
    dir: &Path,
    from: &Value,
    running: bool,
) -> Result<Value> {
    let (previous, manifest) = rollback_manifest(root, service, from)?;
    if running && manifest["from"]["legacy"] == true {
        ensure!(
            previous.join("original.plist").is_file(),
            "STOP_BEFORE_LEGACY_ROLLBACK"
        );
    }
    let mut items = vec![];
    for item in manifest["items"]
        .as_array()
        .context("Invalid rollback manifest")?
    {
        let key = crate::string(item, "key")?;
        if !item["before"].is_null() {
            copy(
                &previous.join("before").join(key),
                &dir.join("after").join(key),
            )?;
        }
        items.push(json!({"key":key,"before":item["after"],"after":item["before"]}));
    }
    Ok(
        json!({"id":dir.file_name().and_then(|n|n.to_str()),"items":items,"from":from,
        "to":manifest["from"],"service":service,"running":running,"baseline":manifest["baseline"]}),
    )
}

fn staged_check(root: &Path, bin: &Path, expected: &Value) -> Result<()> {
    ensure!(metadata(bin)? == *expected, "Host identity changed");
    let executable = bin.join("agent-mail");
    let version = Command::new(&executable)
        .arg("--version")
        .stdin(Stdio::null())
        .output()?;
    ensure!(
        version.status.success()
            && String::from_utf8_lossy(&version.stdout).trim()
                == format!("agent-mail {}", crate::string(expected, "version")?),
        "Staged version mismatch"
    );
    let check = Command::new(&executable)
        .arg("--root")
        .arg(root)
        .arg("doctor")
        .current_dir(root)
        .stdin(Stdio::null())
        .output()?;
    ensure!(
        check.status.success() && crate::decode(&check.stdout)?["binary_executable"] == true,
        "Host self-check failed"
    );
    Ok(())
}

fn commit(root: &Path, service: &Path, dir: &Path, manifest: &Value, forward: bool) -> Result<()> {
    let _worker = crate::lock_file(&root.join("private/lock"), false)?;
    let _grants = crate::grants::locked(root)?;
    idle(root, forward)?;
    if forward {
        ensure!(
            manifest["baseline"] == permissions_snapshot(root)?,
            "APPROVALS_CHANGED_DURING_SWITCH"
        );
    } else {
        approve_rollback(
            root,
            &manifest["baseline"],
            manifest["to"]["legacy"] == true,
        )?;
    }
    apply(root, service, dir, manifest)?;
    let to = &manifest["to"];
    if to["legacy"] != true {
        staged_check(root, &root.join("bin"), to)?;
        if to["app"] == true {
            check_app(&service.join(BUNDLE), crate::string(to, "version")?)?
        }
    }
    Ok(())
}

fn recover(root: &Path, service: &Path) -> Result<()> {
    let journal = root.join(JOURNAL);
    let id = String::from_utf8(read(&journal, 64)?)?;
    let dir = release(root, &id)?;
    private_dir(&dir)?;
    let m = crate::read_json(&dir.join("manifest.json"), 65536)?;
    ensure!(
        m["id"] == id && m["service"] == json!(service),
        "Unexpected switch journal"
    );
    let running = m["running"] == true;
    let system = service::system_root(root);
    let original = if system && dir.join("original.plist").try_exists()? {
        Some(read(&dir.join("original.plist"), 65536)?)
    } else {
        None
    };
    idle(root, true)?;
    if system && (service::loaded(root)? || service::current(root, true)?.is_some()) {
        service::stop(root, true)?;
    }
    {
        let _worker = crate::lock_file(&root.join("private/lock"), false)?;
        let _grants = crate::grants::locked(root)?;
        idle(root, true)?;
        restore(root, service, &dir, &m)?;
    }
    if running && system {
        service::start(root, original.as_deref())?;
    } else if let Some(raw) = original {
        service::restore_inactive(root, &raw)?;
    }
    fs::remove_file(journal)?;
    Ok(())
}

fn switch(
    root: &Path,
    service: &Path,
    dir: &Path,
    m: &Value,
    forward: bool,
    system: bool,
) -> Result<()> {
    let running = m["running"] == true;
    let plist = if system {
        service::current(root, m["from"]["legacy"] == true)?
    } else {
        None
    };
    ensure!(
        !running || plist.is_some(),
        "Missing LaunchAgent registration"
    );
    if let Some(raw) = plist.as_deref() {
        crate::put(&dir.join("original.plist"), raw)?;
    }
    crate::write_json(&dir.join("manifest.json"), m)?;
    crate::put(&root.join(JOURNAL), crate::string(m, "id")?.as_bytes())?;
    let change = || -> Result<()> {
        if system && (running || plist.is_some()) {
            service::stop(root, m["from"]["legacy"] == true)?;
        }
        commit(root, service, dir, m, forward)?;
        if running {
            if m["to"]["legacy"] == true {
                let prev = release(root, crate::string(&m["from"], "previous")?)?;
                let raw = read(&prev.join("original.plist"), 65536)?;
                service::start(root, Some(&raw))?;
            } else {
                service::start(root, None)?;
                service::probe(root)?;
            }
        }
        Ok(())
    };
    if let Err(e) = change() {
        if let Err(restore) = recover(root, service) {
            bail!("Switch failed ({e}). Recovery suspended ({restore}). Verify pending work, then run upgrade --recover-interrupted.");
        }
        return Err(e.context("Switch failed. Prior version restored."));
    }
    fs::remove_file(root.join(JOURNAL))?;
    Ok(())
}

fn service_dir(root: &Path, o: &Options) -> Result<PathBuf> {
    let dir = if service::system_root(root) {
        default_service()
    } else if root.join("bin").join(META).is_file() {
        PathBuf::from(crate::string(&metadata(&root.join("bin"))?, "service")?)
    } else {
        root.parent().context("Invalid root")?.join("agent-mail")
    };
    let path = o.dir.clone().unwrap_or_else(|| dir.clone());
    ensure!(
        path.is_absolute()
            && !root.starts_with(&path)
            && !path.starts_with(root)
            && (!service::system_root(root) || path == dir),
        "Invalid service directory"
    );
    Ok(path)
}

pub(super) fn run(root: &Path, cmd: &str, args: &[String]) -> Result<()> {
    let opts = Options::parse(args)?;
    let system = service::system_root(root);
    let rollback = cmd == "rollback";
    ensure!(
        !rollback || opts.app.is_none() && opts.codex.is_none() && !opts.recover,
        "Invalid rollback options"
    );
    ensure!(
        cmd == "install" || opts.codex.is_none(),
        "Only a new install accepts --codex"
    );
    let service = service_dir(root, &opts)?;
    if let Some(app) = &opts.app {
        check_app(&app.canonicalize()?, VERSION)?;
    }
    if service.try_exists()? {
        private_dir(&service)?;
        ensure!(
            service.canonicalize()? == service,
            "Unexpected control directory"
        );
    }
    if cmd == "install" {
        if !root.join("route.json").try_exists()? {
            validate_controls(root, &service, &Value::Null, opts.app.is_some())?;
        }
        initialize(root, &opts)?;
        if opts.check && !root.join("route.json").try_exists()? {
            println!("Fresh install preflight passed. No changes made.");
            return Ok(());
        }
    }
    inspect(root)?;
    if opts.recover {
        let _lock = crate::lock_file(&root.join("private/host-install.lock"), false)?;
        recover(root, &service)?;
        println!("Interrupted code switch recovered.");
        return Ok(());
    }
    ensure!(
        !root.join(JOURNAL).try_exists()?,
        "Interrupted installation. Run upgrade --recover-interrupted."
    );
    let initial = previous(root, &service)?.unwrap_or_default();
    if cmd == "install" {
        ensure!(initial.is_null(), "Host already installed. Use upgrade.")
    } else {
        ensure!(!initial.is_null(), "No previous Host found. Use install.")
    }
    if !initial.is_null() && !rollback {
        ensure!(
            version_tuple(VERSION)? > version_tuple(crate::string(&initial, "version")?)?,
            "Use a newer verified version."
        );
        ensure!(
            initial["app"] != true || opts.app.is_some(),
            "Include --app PATH to upgrade the App and Host together."
        );
    }
    if !rollback {
        validate_controls(root, &service, &initial, opts.app.is_some())?;
    }
    idle(root, !rollback)?;
    if rollback {
        rollback_manifest(root, &service, &initial)?;
    }
    if opts.check {
        if system {
            let running = service::loaded(root)?;
            let registration = service::current(root, initial["legacy"] == true)?;
            ensure!(!running || registration.is_some(), "UNEXPECTED_SERVICE");
            ensure!(running == monitor::held(root)?, "FOREGROUND_SERVICE");
        }
        println!(
            "Preflight passed. Worker {}. No changes made.",
            if monitor::held(root)? {
                "active"
            } else {
                "inactive"
            }
        );
        return Ok(());
    }
    crate::mkdir(&service)?;
    ensure!(
        service.canonicalize()? == service,
        "Unexpected service directory"
    );
    let _guard = crate::lock_file(&root.join("private/host-install.lock"), false)?;
    let _managed = if service.join(".managed").try_exists()? {
        private_dir(&service.join(".managed"))?;
        Some(crate::lock_file(
            &service.join(".managed/operation.lock"),
            false,
        )?)
    } else {
        None
    };
    let running = system && service::loaded(root)?;
    ensure!(
        running == monitor::held(root)?,
        "Foreground service or inconsistent worker state. No changes made."
    );
    ensure!(
        previous(root, &service)?.unwrap_or_default() == initial,
        "Installation changed"
    );
    idle(root, !rollback)?;
    let versions = root.join(RELEASES);
    crate::mkdir(&versions)?;
    ensure!(
        service.metadata()?.dev() == versions.metadata()?.dev(),
        "Mailbox and service directory must use the same volume."
    );
    let dir = versions.join(crate::new_id());
    crate::mkdir(&dir)?;
    crate::mkdir(&dir.join("before"))?;
    crate::mkdir(&dir.join("after"))?;
    let m = if rollback {
        prepare_rollback(root, &service, &dir, &initial, running)?
    } else {
        let next = prepare_release(root, &service, &dir, &opts, &initial)?;
        plan(root, &service, &dir, &initial, &next, running)?
    };
    if m["to"]["legacy"] == true {
        println!(
            "Explicit rollback restores the old Python Host and its original project permissions."
        );
    }
    if m["to"]["legacy"] != true {
        staged_check(root, &dir.join("after/bin"), &m["to"])?;
    }
    switch(root, &service, &dir, &m, !rollback, system)?;
    println!(
        "Agent Mail Host {} installed. History and permissions preserved.",
        crate::string(&m["to"], "version")?
    );
    if !running {
        println!("Worker inactive. Run start.command when ready.")
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Switch {
        _t: tempfile::TempDir,
        root: PathBuf,
        service: PathBuf,
        dir: PathBuf,
        manifest: Value,
        history: Vec<u8>,
    }
    impl Switch {
        fn staged() -> Result<Self> {
            let t = crate::scratch()?;
            let root = t.path().join("mailbox");
            let service = t.path().join("agent-mail");
            crate::init(&root)?;
            crate::write_json(
                &root.join("route.json"),
                &json!({"targets":{"plain":{"handler":"text-only"}},"binary":"/usr/bin/true","hourly_limit":3}),
            )?;
            crate::db::connect(&root)?;
            let history = fs::read(root.join(PRIVATE_DB))?;
            crate::mkdir(&service)?;
            let dir = release(&root, &crate::new_id())?;
            for p in [
                root.join("bin"),
                root.join(RELEASES),
                dir.clone(),
                dir.join("before"),
                dir.join("after"),
                dir.join("after/bin"),
            ] {
                crate::mkdir(&p)?;
            }
            crate::put(&root.join("bin/old"), b"preserve")?;
            crate::put(&dir.join("after/bin/new"), b"candidate")?;
            crate::put(&dir.join("after/start.command"), b"new launcher")?;
            let manifest = plan(
                &root,
                &service,
                &dir,
                &json!({"legacy":true}),
                &json!({"legacy":false}),
                false,
            )?;
            Ok(Self {
                _t: t,
                root,
                service,
                dir,
                manifest,
                history,
            })
        }
        fn record(&self) -> Result<()> {
            crate::write_json(&self.dir.join("manifest.json"), &self.manifest)?;
            crate::put(
                &self.root.join(JOURNAL),
                crate::string(&self.manifest, "id")?.as_bytes(),
            )
        }
        fn original(&self) -> Result<()> {
            assert_eq!(fs::read(self.root.join("bin/old"))?, b"preserve");
            assert_eq!(fs::read(self.root.join(PRIVATE_DB))?, self.history);
            assert!(
                !self.root.join("bin/new").exists() && !self.service.join("start.command").exists()
            );
            assert!(!self.root.join(JOURNAL).exists());
            Ok(())
        }
    }

    #[test]
    fn modified_candidate_after_switch_begins_restores_first_item() -> Result<()> {
        let f = Switch::staged()?;
        // Simulate post-validation interference in the *second* component.
        crate::put(&f.dir.join("after/start.command"), b"changed")?;
        let err = switch(&f.root, &f.service, &f.dir, &f.manifest, true, false).unwrap_err();
        assert_eq!(
            err.root_cause().to_string(),
            "Release changed before commit"
        );
        assert_eq!(
            super::super::diagnostic(err).to_string(),
            "SWITCH_FAILED_PRIOR_VERSION_RESTORED"
        );
        f.original()
    }

    #[test]
    fn recovery_between_renames_requires_correct_service_and_intact_backup() -> Result<()> {
        let f = Switch::staged()?;
        f.record()?;
        sync_rename(&f.root.join("bin"), &f.dir.join("before/bin"))?;
        assert!(recover(&f.root, &f.service.with_file_name("wrong")).is_err());
        let prior = f.dir.join("before/bin/old");
        crate::put(&prior, b"changed")?;
        assert!(recover(&f.root, &f.service).is_err());
        assert!(f.root.join(JOURNAL).is_file() && !f.root.join("bin").exists());
        crate::put(&prior, b"preserve")?;
        run(&f.root, "upgrade", &["--recover-interrupted".into()])?;
        f.original()
    }

    #[test]
    fn recovery_keeps_changed_or_busy_installation_untouched() -> Result<()> {
        let f = Switch::staged()?;
        f.record()?;
        apply(&f.root, &f.service, &f.dir, &f.manifest)?;
        let incoming = f.root.join("out").join(format!("{}.json", crate::new_id()));
        crate::put(&incoming, b"{}")?;
        assert!(recover(&f.root, &f.service).is_err());
        assert_eq!(fs::read(&incoming)?, b"{}");
        fs::remove_file(incoming)?;
        let launcher = f.service.join("start.command");
        crate::put(&launcher, b"external modification")?;
        assert!(recover(&f.root, &f.service).is_err());
        assert_eq!(fs::read(&launcher)?, b"external modification");
        assert_eq!(fs::read(f.root.join("bin/new"))?, b"candidate");
        assert!(f.root.join(JOURNAL).exists());
        crate::put(&launcher, b"new launcher")?;
        recover(&f.root, &f.service)?;
        f.original()
    }

    #[test]
    fn only_known_legacy_controls_may_be_replaced() {
        let old = r#"#!/bin/zsh -f
set -eu
umask 077
cd -- "${0:A:h}"
exec /usr/local/bin/python3.12 -EsB "$PWD/.managed/control.py" start "$@"
"#;
        assert!(legacy_launcher(old, "start"));
        assert!(!legacy_launcher(old, "stop"));
        assert!(!legacy_launcher(&format!("# customized\n{old}"), "start"));
        assert!(!legacy_launcher(
            &old.replace("python3.12", "python3;echo"),
            "start"
        ));
    }
}
