//! One job-local CLI request at a time. Clients have a FIFO, no credentials,
//! and no socket. The Host pins cwd and the selected executable across review.
use super::*;
use crate::consent::Session;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::CString,
    os::unix::{
        fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
        io::FromRawFd,
    },
};

fn name(v: &str) -> Result<CString> {
    ensure!(
        v != "." && v != ".." && !v.is_empty() && !v.contains('/'),
        "BAD_REQUEST"
    );
    CString::new(v).map_err(|_| anyhow!("BAD_REQUEST"))
}
fn open_child(root: &File, v: &str, flags: i32) -> Result<File> {
    let s = name(v)?;
    let fd = unsafe {
        libc::openat(
            root.as_raw_fd(),
            s.as_ptr(),
            flags | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    ensure!(fd >= 0, "BAD_REQUEST");
    // SAFETY: openat returned an owned descriptor and it is moved into File once.
    Ok(unsafe { File::from_raw_fd(fd) })
}
fn subdir(root: &File, rel: &str) -> Result<File> {
    ensure!(rel.len() <= 1024 && printable(rel), "BAD_REQUEST");
    let mut folder = root.try_clone()?;
    if rel != "." {
        for part in rel.split('/') {
            folder = open_child(&folder, part, libc::O_RDONLY | libc::O_DIRECTORY)?;
        }
    }
    Ok(folder)
}
fn clear_entry(root: &File, n: &str) {
    if let Ok(c) = name(n) {
        unsafe {
            libc::unlinkat(root.as_raw_fd(), c.as_ptr(), 0);
        }
    }
}

struct Queue {
    work: PathBuf,
    root: File,
    inbox: File,
}
impl Queue {
    fn new(work: &Path) -> Result<Self> {
        let root = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(work)?;
        let m = root.metadata()?;
        ensure!(
            m.uid() == uid() && m.mode() & 0o077 == 0,
            "PRIVATE_WORK_REQUIRED"
        );
        let ok = unsafe { libc::mkdirat(root.as_raw_fd(), c".mail-cli".as_ptr(), 0o700) };
        ensure!(ok == 0, "CLI_QUEUE_EXISTS");
        let inbox = subdir(&root, ".mail-cli")?;
        Ok(Self {
            work: work.to_path_buf(),
            root,
            inbox,
        })
    }
    fn next(&self) -> Result<Option<String>> {
        let dir = self.work.join(".mail-cli");
        ensure!(
            same(&fs::symlink_metadata(&dir)?, &self.inbox.metadata()?),
            "CLI_QUEUE_REPLACED"
        );
        for entry in fs::read_dir(dir)? {
            let Some(name) = entry?.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if let Some(id) = name.strip_suffix(".req").filter(|k| crate::hex_id(k, 32)) {
                return Ok(Some(id.to_owned()));
            }
        }
        Ok(None)
    }
    fn read(&self, id: &str) -> Result<Value> {
        let f = open_child(&self.inbox, &format!("{id}.req"), libc::O_RDONLY)?;
        let m = f.metadata()?;
        ensure!(
            m.is_file()
                && m.nlink() == 1
                && m.uid() == uid()
                && m.mode() & 0o077 == 0
                && m.len() <= MAX_ARGS as u64,
            "BAD_REQUEST"
        );
        let mut bytes = vec![];
        f.take((MAX_ARGS + 1) as u64).read_to_end(&mut bytes)?;
        ensure!(bytes.len() as u64 == m.len(), "BAD_REQUEST");
        let row = crate::decode(&bytes)?;
        ensure!(
            crate::keys(&row, &["alias", "args", "cwd"], &[])
                && row["alias"].as_str().is_some_and(alias)
                && row["args"].as_array().is_some_and(|args| args.len() <= 256
                    && args.iter().all(|v| v.as_str().is_some_and(printable)))
                && row["cwd"].is_string(),
            "BAD_REQUEST"
        );
        Ok(row)
    }
    fn open_reply(&self, id: &str) -> Result<File> {
        let f = open_child(&self.inbox, &format!("{id}.pipe"), libc::O_WRONLY)?;
        let m = f.metadata()?;
        ensure!(
            m.file_type().is_fifo() && m.uid() == uid() && m.nlink() == 1 && m.mode() & 0o077 == 0,
            "INVALID_PIPE"
        );
        Ok(f)
    }
}
#[derive(PartialEq, Eq)]
struct Pin {
    dev: u64,
    ino: u64,
    ctime: i64,
    cnanos: i64,
    mtime: i64,
    mnanos: i64,
    len: u64,
}
fn pin(path: &str) -> Result<Pin> {
    let s = fs::symlink_metadata(path).map_err(|_| anyhow!("CLI_CHANGED"))?;
    ensure!(s.is_file(), "CLI_CHANGED");
    Ok(Pin {
        dev: s.dev(),
        ino: s.ino(),
        ctime: s.ctime(),
        cnanos: s.ctime_nsec(),
        mtime: s.mtime(),
        mnanos: s.mtime_nsec(),
        len: s.size(),
    })
}
struct Binding {
    data: Value,
    pin: Pin,
}
impl Binding {
    fn new(b: Value, work: &Path) -> Result<Self> {
        let mut data = b;
        let expected = data
            .as_object_mut()
            .and_then(|b| b.remove("identity"))
            .ok_or_else(|| anyhow!("INVALID_BINDING"))?;
        let canonical = validate(&data)?;
        let path = crate::string(&canonical, "executable")?;
        ensure!(
            data == canonical && !Path::new(path).starts_with(work),
            "INVALID_BINDING"
        );
        let p = pin(path)?;
        ensure!(
            crate::consent::identity(path)? == expected && pin(path)? == p,
            "CLI_CHANGED"
        );
        Ok(Self { data, pin: p })
    }
    fn verify(&self) -> Result<()> {
        ensure!(
            pin(crate::string(&self.data, "executable")?)? == self.pin,
            "CLI_CHANGED"
        );
        Ok(())
    }
}
fn connected(writer: &mut File) -> Result<()> {
    // On macOS poll() may report writable after the last reader left. A
    // space is harmless leading JSON whitespace and proves reader liveness.
    ensure!(
        writer.metadata()?.nlink() == 1 && writer.write(b" ").is_ok_and(|n| n == 1),
        "CANCELLED"
    );
    Ok(())
}
struct Reply {
    result: String,
    exit: Option<i32>,
    out: String,
    err: String,
}
impl Reply {
    fn error(error: &str) -> Self {
        Self {
            result: error.to_owned(),
            exit: None,
            out: String::new(),
            err: String::new(),
        }
    }
    fn from_error(err: &anyhow::Error) -> Self {
        let raw = err.to_string();
        Self::error(match raw.as_str() {
            "BAD_REQUEST"
            | "AUTH_REQUIRED"
            | "DENIED"
            | "CANCELLED"
            | "CLI_CHANGED"
            | "CLI_UNAVAILABLE"
            | "TIMEOUT_UNKNOWN"
            | "OUTPUT_LIMIT_UNKNOWN"
            | "PERMIT_REVOKED_UNKNOWN"
            | "WINDOW_EXPIRED_UNKNOWN"
            | "CLI_CHANGED_UNKNOWN"
            | "SIGNAL_UNKNOWN"
            | "WINDOW_EXPIRED"
            | "KEYCHAIN_UNAVAILABLE" => &raw,
            _ => "EXECUTION_UNKNOWN",
        })
    }
    fn send(&self, mut f: File) -> Result<()> {
        let mut data = serde_json::to_vec(
            &json!({"result":self.result,"exit":self.exit,"stdout":self.out,"stderr":self.err}),
        )?;
        data.push(b'\n');
        ensure!(data.len() <= MAX_REPLY, "DELIVERY_UNKNOWN");
        let mut part = data.as_slice();
        let end = Instant::now() + Duration::from_secs(15);
        while !part.is_empty() {
            ensure!(Instant::now() < end, "DELIVERY_UNKNOWN");
            match f.write(part) {
                Ok(0) => bail!("DELIVERY_UNKNOWN"),
                Ok(n) => part = &part[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5))
                }
                Err(_) => bail!("DELIVERY_UNKNOWN"),
            }
        }
        Ok(())
    }
}

struct Call<'a, 'n> {
    row: &'a Value,
    binding: &'a Binding,
    cwd: File,
    notify: &'a mut Notify<'n>,
}
impl Call<'_, '_> {
    fn execute(&mut self, session: &mut Session, f: &mut File, event: &mut Value) -> Result<Reply> {
        let b = &self.binding.data;
        let a = crate::string(b, "alias")?;
        (self.notify)("")?;
        ensure!(session.authorize(b, self.row, self.notify)?, "DENIED");
        self.binding.verify()?;
        connected(f)?;
        let source = crate::string(b, "source")?;
        let reference = crate::string(b, "reference")?;
        let credential = match source {
            "once" => Some(
                session
                    .once(a, self.notify)?
                    .ok_or_else(|| anyhow!("AUTH_REQUIRED"))?,
            ),
            "keychain" => Some(keychain::read_checked(reference, &mut || {
                session.tool_launch_guard()
            })?),
            "op" => loop {
                ensure!(session.current(), "WINDOW_EXPIRED");
                connected(f)?;
                match read_op_checked(reference, self.notify, &mut || session.tool_launch_guard()) {
                    Ok(value) => break Some(value),
                    Err(e) => {
                        let hint = e.to_string();
                        if !hint.starts_with("OP_") {
                            return Err(e);
                        }
                        if let Err(e) = connected(f) {
                            event["client_lost_before_start"] = json!(true);
                            return Err(e);
                        }
                        ensure!(session.recover(a, &hint, self.notify)?, "DENIED");
                        if let Err(e) = connected(f) {
                            event["client_lost_before_start"] = json!(true);
                            return Err(e);
                        }
                        self.binding.verify()?;
                    }
                }
            },
            "login" => None,
            _ => bail!("DENIED"),
        };
        let bin = crate::string(b, "executable")?;
        let mut cmd = if matches!(
            Path::new(bin).extension().and_then(|s| s.to_str()),
            Some("js" | "cjs" | "mjs")
        ) {
            let mut cmd = Command::new(program(&find("node")?)?);
            cmd.arg(bin);
            cmd
        } else {
            Command::new(bin)
        };
        let args = self.row["args"]
            .as_array()
            .ok_or_else(|| anyhow!("BAD_REQUEST"))?;
        for arg in args {
            cmd.arg(arg.as_str().ok_or_else(|| anyhow!("BAD_REQUEST"))?);
        }
        let temp = crate::scratch()?;
        let dir = if source == "login" {
            home()?
        } else {
            temp.path().to_path_buf()
        };
        cmd.env_clear()
            .env("PATH", PATH)
            .env("HOME", dir)
            .env("TMPDIR", temp.path())
            .env("LC_ALL", "en_US.UTF-8")
            .env("CI", "true")
            .env("NO_COLOR", "1")
            .env("GIT_TERMINAL_PROMPT", "0");
        if let Some(value) = credential.as_ref() {
            cmd.env(crate::string(b, "variable")?, value.as_str());
        }
        let fd = self.cwd.as_raw_fd();
        // SAFETY: cwd was opened with O_DIRECTORY and pinned across review.
        // fchdir is async-signal-safe and the descriptor is close-on-exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fchdir(fd) < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        ensure!(session.current(), "WINDOW_EXPIRED");
        self.binding.verify()?;
        connected(f)?;
        let mut stats = ToolCapture::default();
        let run = run_cli_checked(
            cmd,
            CLI_LIMIT,
            300,
            self.notify,
            &mut || {
                let guard = session.tool_launch_guard()?;
                self.binding.verify()?;
                connected(f)?;
                Ok(guard)
            },
            &mut || {
                session.tool_active()?;
                self.binding.verify()
            },
            &mut stats,
        );
        event["launched"] = json!(stats.launched);
        event["stdout_bytes"] = json!(stats.stdout_bytes);
        event["stderr_bytes"] = json!(stats.stderr_bytes);
        event["streams_complete"] = json!(stats.streams_complete);
        event["output_omitted"] = json!(stats.omitted);
        if stats.omitted {
            event["omission_reason"] = json!("limit");
        }
        event["observed_exit"] = json!(stats.observed_exit);
        event["signal"] = json!(stats.signal);
        let captured = run?;
        let (out, err) = if stats.omitted {
            (
                String::new(),
                format!(
                    "Host CLI: OUTPUT_OMITTED stdout_bytes={} stderr_bytes={} limit={} exit={}. Output withheld. Check final state read-only before any retry.\n",
                    stats.stdout_bytes, stats.stderr_bytes, CLI_LIMIT, captured.code
                ),
            )
        } else {
            safe(
                &captured.out,
                &captured.err,
                credential.as_ref().map(|t| t.as_str()),
            )
            .unwrap_or_else(|| {
                event["output_omitted"] = json!(true);
                event["omission_reason"] = json!("sensitive");
                (
                    String::new(),
                    "CLI output withheld (potentially sensitive).\n".into(),
                )
            })
        };
        let mut result = Reply {
            result: if captured.code == 0 {
                "OK"
            } else {
                "CLI_FAILED"
            }
            .into(),
            exit: Some(captured.code),
            out,
            err,
        };
        let mut issue = None;
        if session.checks.contains(a) {
            let response = crate::decode(result.out.as_bytes()).unwrap_or_default();
            let check = self.row["args"] == json!(["status"]);
            event["status_check"] = json!(check);
            event["verified"] = json!(
                event["output_omitted"] != true
                    && check
                    && captured.code == 0
                    && response["verified"] == true
            );
            if let Some(v @ ("OP_ACCOUNT" | "OP_CLI" | "OP_UNLOCK" | "OP_UNAVAILABLE")) =
                response["credential_issue"].as_str()
            {
                issue = Some(v.to_owned());
            }
        }
        if source == "op"
            && !stats.omitted
            && AUTH_REJECTION.is_match(&String::from_utf8_lossy(&captured.err))
        {
            issue = Some("OP_REJECTED".into());
        }
        if captured.code != 0 {
            if let Some(problem) = issue {
                // The command already ran. A repaired credential never triggers replay.
                let fixed = session.recover(a, &problem, self.notify)?;
                result.err.push_str(if fixed {
                    "\nHost CLI: Owner reviewed credentials. Verify effects before any retry.\n"
                } else {
                    "\nHost CLI: Owner declined credential review. Do not retry.\n"
                });
            }
        }
        Ok(result)
    }
}

pub struct Broker {
    bindings: BTreeMap<String, Binding>,
    seen: BTreeSet<String>,
    queue: Option<Queue>,
    disabled: BTreeSet<String>,
    restricted: BTreeSet<String>,
    installed: std::cell::RefCell<Option<File>>,
}
impl Drop for Broker {
    fn drop(&mut self) {
        // Keep aliases immutable throughout the run. The private directory
        // must be writable again before TempDir reclaims it. Use the open
        // directory handle so a replacement path is never chmod'ed.
        if let Some(dir) = self.installed.get_mut().take() {
            let _ = dir.set_permissions(fs::Permissions::from_mode(0o700));
        }
    }
}
impl Broker {
    pub(crate) fn new(
        work: &Path,
        items: Vec<Value>,
        disabled: BTreeSet<String>,
        restricted: BTreeSet<String>,
    ) -> Result<Self> {
        let work = work.canonicalize()?;
        let mut bindings = BTreeMap::new();
        for b in items {
            let a = crate::string(&b, "alias")?.to_owned();
            ensure!(
                bindings.insert(a, Binding::new(b, &work)?).is_none(),
                "INVALID_BINDING"
            );
        }
        let queue = if bindings.is_empty() {
            None
        } else {
            Some(Queue::new(&work)?)
        };
        Ok(Self {
            bindings,
            seen: BTreeSet::new(),
            queue,
            disabled,
            restricted,
            installed: std::cell::RefCell::new(None),
        })
    }
    pub fn install_commands(&self, folder: &Path) -> Result<()> {
        self.install(folder, &std::env::current_exe()?)
    }
    fn install(&self, folder: &Path, executable: &Path) -> Result<()> {
        fn quoted(p: &Path) -> Result<String> {
            let s = p.to_str().ok_or_else(|| anyhow!("BAD_PATH"))?;
            ensure!(printable(s), "BAD_PATH");
            Ok(format!("'{}'", s.replace('\'', "'\\''")))
        }
        ensure!(self.installed.borrow().is_none(), "ALREADY_INSTALLED");
        fs::DirBuilder::new().mode(0o700).create(folder)?;
        crate::private(folder)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(folder)?;
        let script = |alias: &str, body: String| -> Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o500)
                .open(folder.join(alias))?;
            writeln!(f, "#!/bin/sh\n{body}")?;
            Ok(())
        };
        if let Some(queue) = &self.queue {
            ensure!(!folder.canonicalize()?.starts_with(&queue.work), "BAD_PATH");
            let path = folder.join(".agent-mail-cli");
            let mut src = File::open(executable)?;
            let mut dst = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o500)
                .open(&path)?;
            std::io::copy(&mut src, &mut dst)?;
            dst.sync_all()?;
            for a in self.bindings.keys() {
                script(
                    a,
                    format!(
                        "exec {} __host-cli {} {} \"$@\"",
                        quoted(&path)?,
                        quoted(&queue.work)?,
                        a
                    ),
                )?;
            }
        }
        for a in &self.disabled {
            script(a, "echo 'Host CLI: CLI_CHANGED' >&2\nexit 125".into())?;
        }
        for a in &self.restricted {
            script(
                a,
                "echo 'Host CLI: CLI_NOT_AUTHORIZED' >&2\nexit 125".into(),
            )?;
        }
        directory.set_permissions(fs::Permissions::from_mode(0o500))?;
        self.installed.replace(Some(directory));
        Ok(())
    }
    pub fn instructions(&self) -> String {
        let mut note = String::new();
        if !self.bindings.is_empty() {
            note.push_str("The Host supports these credentialed CLI aliases: ");
            note.push_str(&self.bindings.keys().cloned().collect::<Vec<_>>().join(", "));
            note.push_str(". Use each alias directly on PATH from the task workspace. Arguments and exit status are forwarded. Use relative files for input; no stdin. Read stdout and stderr separately to completion. Use pipefail. OUTPUT_OMITTED means the process exited with the reported code but output exceeded the retention limit and was withheld; obtain a concise read-only check before relying on its effects. On OUTPUT_DELIVERY_FAILED, missing result, timeout or exit 125 verify existing effects before any retry. The CLI may already have run. Never supply or display passwords, tokens, secret references or login/export commands. Avoid project-supplied scripts, plugins and config hooks during credentialed commands. A denial is final. If AUTH_REQUIRED or KEYCHAIN_UNAVAILABLE, return needs_auth.");
        }
        if !self.disabled.is_empty() {
            note.push_str(" These aliases changed or are unavailable: ");
            note.push_str(&self.disabled.iter().cloned().collect::<Vec<_>>().join(", "));
            note.push_str(". Do not invoke or replace them. Use remaining approved tools for cleanup. If restoration cannot be verified return blocked.");
        }
        note
    }
    pub fn poll(&mut self, session: &mut Session, notify: &mut Notify<'_>) -> Result<()> {
        let Some(queue) = &self.queue else {
            return Ok(());
        };
        let Some(id) = queue.next()? else {
            return Ok(());
        };
        let writer = queue.open_reply(&id);
        let row = queue.read(&id);
        clear_entry(&queue.inbox, &format!("{id}.req"));
        let Ok(mut writer) = writer else {
            return Ok(());
        };
        let bad = || Reply::error("BAD_REQUEST");
        if self.seen.len() >= 256 || !self.seen.insert(id) {
            let _ = bad().send(writer);
            return Ok(());
        }
        let Ok(row) = row else {
            let _ = bad().send(writer);
            return Ok(());
        };
        let a = crate::string(&row, "alias")?;
        let Some(binding) = self.bindings.get(a) else {
            let _ = bad().send(writer);
            return Ok(());
        };
        let Ok(cwd) = subdir(&queue.root, crate::string(&row, "cwd")?) else {
            let _ = bad().send(writer);
            return Ok(());
        };
        let start = Instant::now();
        let mut event = json!({"alias":a,"argv_sha256":digest(&row),"launched":false});
        let mut call = Call {
            row: &row,
            binding,
            cwd,
            notify,
        };
        let result = call
            .execute(session, &mut writer, &mut event)
            .unwrap_or_else(|e| Reply::from_error(&e));
        event["result"] = json!(result.result);
        event["exit"] = json!(result.exit);
        // Digest only the sanitized reply, never raw credentials. Don't claim
        // an empty response for an interrupted command whose result is unknown.
        event["output_sha256"] = json!(result
            .exit
            .map(|_| digest(&json!([result.out, result.err]))));
        if result.exit.is_some() {
            event["hash_scope"] = json!("sanitized_reply");
        }
        event["elapsed_ms"] = json!(start.elapsed().as_millis() as u64);
        let launched = event["launched"].clone();
        let observed_exit = event["observed_exit"].clone();
        session.record(event)?;
        if result.send(writer).is_err() {
            session.record(json!({
                "alias": a,
                "result": "DELIVERY_UNKNOWN",
                "exit": null,
                "launched": launched,
                "observed_exit": observed_exit,
            }))?;
        }
        Ok(())
    }
}

fn emit(mut f: impl Write, text: &str) -> bool {
    f.write_all(text.as_bytes())
        .and_then(|()| f.flush())
        .is_ok()
}
fn deliver(r: &Value) -> Result<i32> {
    let out = emit(std::io::stdout().lock(), crate::string(r, "stdout")?);
    let err = emit(std::io::stderr().lock(), crate::string(r, "stderr")?);
    let Some(code) = r["exit"].as_i64() else {
        emit(
            std::io::stderr().lock(),
            &format!("Host CLI: {}\n", crate::string(r, "result")?),
        );
        return Ok(125);
    };
    if !out || !err {
        emit(std::io::stderr().lock(),&format!("Host CLI: OUTPUT_DELIVERY_FAILED, tool exit {code}. Verify effects before any retry.\n"));
        if code == 0 {
            return Ok(125);
        }
    }
    Ok(u8::try_from(code).map_or(126, i32::from))
}
fn client(work: &Path, a: &str, args: &[String]) -> Result<i32> {
    ensure!(alias(a) && work.is_absolute(), "BAD_REQUEST");
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(work)?;
    let dir = subdir(&root, ".mail-cli")?;
    let cwd = std::env::current_dir()?;
    let rel = cwd
        .strip_prefix(work)?
        .to_str()
        .ok_or_else(|| anyhow!("BAD_PATH"))?;
    let row = json!({"alias":a,"args":args,"cwd":if rel.is_empty(){"."}else{rel}});
    let raw = serde_json::to_vec(&row)?;
    ensure!(raw.len() <= MAX_ARGS, "BAD_REQUEST");
    let id = random(16);
    let pipe_name = format!("{id}.pipe");
    let req_name = format!("{id}.req");
    let tmp_name = format!("{id}.new");
    let pipe = name(&pipe_name)?;
    let tmp = name(&tmp_name)?;
    let req = name(&req_name)?;
    let fd = dir.as_raw_fd();
    ensure!(
        unsafe { libc::mkfifoat(fd, pipe.as_ptr(), 0o600) } == 0,
        "BAD_PIPE"
    );
    let result = (|| -> Result<i32> {
        let mut reader = open_child(&dir, &pipe_name, libc::O_RDONLY)?;
        let f = unsafe {
            libc::openat(
                fd,
                tmp.as_ptr(),
                libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600 as libc::c_int,
            )
        };
        ensure!(f >= 0, "BAD_REQUEST");
        // SAFETY: the successful openat returns an owned descriptor.
        unsafe { File::from_raw_fd(f) }.write_all(&raw)?;
        ensure!(
            unsafe { libc::renameat(fd, tmp.as_ptr(), fd, req.as_ptr()) } == 0,
            "BAD_REQUEST"
        );
        let end = Instant::now() + Duration::from_secs(7800);
        let mut bytes = Vec::new();
        let mut buf = [0u8; 65536];
        while Instant::now() < end && bytes.len() <= MAX_REPLY {
            match reader.read(&mut buf) {
                Ok(0) if !bytes.is_empty() => bail!("INCOMPLETE_REPLY"),
                Ok(0) => {}
                Ok(n) => {
                    ensure!(bytes.len() + n <= MAX_REPLY, "INCOMPLETE_REPLY");
                    bytes.extend_from_slice(&buf[..n]);
                    if bytes.ends_with(b"\n") {
                        return deliver(&crate::decode(&bytes)?);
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
            std::thread::sleep(Duration::from_millis(if bytes.is_empty() { 20 } else { 5 }));
        }
        bail!("INCOMPLETE_REPLY")
    })();
    for n in [&tmp_name, &req_name, &pipe_name] {
        clear_entry(&dir, n);
    }
    result
}
pub fn cli() -> i32 {
    let mut args = std::env::args_os().skip(2);
    let work = args.next().map(PathBuf::from);
    let a = args.next().and_then(|s| s.into_string().ok());
    let args = args
        .map(|arg| arg.into_string().ok())
        .collect::<Option<Vec<String>>>();
    if let (Some(work), Some(a), Some(argv)) = (work, a, args) {
        if let Ok(code) = client(&work, &a, &argv) {
            return code;
        }
    }
    emit(
        std::io::stderr().lock(),
        "Host CLI result unknown. Do not retry before checking existing state.\n",
    );
    125
}
