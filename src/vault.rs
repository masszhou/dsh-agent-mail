//! Host-only credentialed CLI transport. The worker trusts the operator-pinned
//! executable and its descendants. No executable, environment, secret or vault
//! selector is taken from a mailbox message or an agent's command line.
use crate::consent::{digest, random, uid};
use anyhow::{anyhow, bail, ensure, Result};
use base64::{
    engine::general_purpose::{STANDARD_NO_PAD, URL_SAFE_NO_PAD},
    Engine,
};
use regex::Regex;
use serde_json::{json, Value};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        io::AsRawFd,
        process::{CommandExt, ExitStatusExt},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::LazyLock,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod broker;
mod keychain;
pub use broker::{cli, Broker};
pub use keychain::{forget, keychain_cli, save};

const PATH: &str =
    "/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";
const MAX_TOKEN: usize = 8192;
const CLI_LIMIT: usize = 4 * 1024 * 1024;
const MAX_REPLY: usize = 32 * 1024 * 1024;
const MAX_ARGS: usize = 32768;
pub type Notify<'a> = dyn FnMut(&str) -> Result<()> + 'a;
type Secret = Zeroizing<String>;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern")
}
static UNSAFE_ENV: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"^(?:HOME$|USER$|PATH$|SHELL$|TMPDIR$|IFS$|ENV$|TERM$|CDPATH$|CI$|LANG$|LC_|",
        r"SSL_CERT_|HTTP_PROXY$|HTTPS_PROXY$|ALL_PROXY$|NO_PROXY$|DYLD_|LD_|",
        r"NODE_(?:OPTIONS|PATH|EXTRA_CA_CERTS|DEBUG|ICU_DATA|REPL_|V8_COVERAGE)|DENO_(?:DIR|CERT)|",
        r"BASH|ZDOTDIR|RUBY|PYTHON|PERL|GIT_(?:ASKPASS|CONFIG|DIR|EXEC|SSH|TRACE|WORK_TREE)|",
        r"NPM_CONFIG_|JAVA_|XDG_|OP_|CODEX_)"
    ))
});
static ANSI: LazyLock<Regex> = LazyLock::new(|| re(r"\x1b\[[0-?]*[ -/]*[@-~]"));
static LEAK: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r#"(?i)-----BEGIN |op://|://[^\s/:]+:[^\s@]+@|"#,
        r#"\b(?:token|secret|password|authorization|set-cookie|cookie|api[-_]?key|"#,
        r#"(?:[a-z0-9]+[_-])+(?:secret|token|key|password))['"]?\s*[:=]\s*\S|"#,
        r#"\b(?:bearer|basic)\s+\S+|(?:gh[pousr]_|github_pat_|sk[-_]|sbp_|eyJ)[\w.-]{6,}"#
    ))
});
static AUTH_REJECTION: LazyLock<Regex> = LazyLock::new(|| {
    re(concat!(
        r"(?i)\b(?:password authentication failed|invalid (?:login credentials|password|",
        r"access token|api key)|(?:access token|password|api key) (?:has |is )?expired)\b"
    ))
});
fn op_hint(diagnostic: &[u8]) -> &'static str {
    static ACCOUNT: LazyLock<Regex> = LazyLock::new(|| re(r"keychain|service[ _-]?account"));
    static UNLOCK: LazyLock<Regex> = LazyLock::new(|| {
        re(r"\blocked\b|sign ?in|not signed in|unlock|authorization (?:cancelled|denied)")
    });
    static FIELD: LazyLock<Regex> = LazyLock::new(|| {
        re(
            r"not (?:a |an )?(?:valid )?(?:item|field|vault)|not found|does not exist|could(?:n't| not) find|no such (?:item|field|vault)|isn't (?:a |an )?(?:item|field|vault)",
        )
    });
    let msg = Zeroizing::new(String::from_utf8_lossy(diagnostic).to_lowercase());
    if ACCOUNT.is_match(&msg) {
        "OP_ACCOUNT"
    } else if UNLOCK.is_match(&msg) {
        "OP_UNLOCK"
    } else if FIELD.is_match(&msg) {
        "OP_FIELD"
    } else {
        "OP_UNAVAILABLE"
    }
}

fn printable(v: &str) -> bool {
    !v.chars().any(|c|c.is_control() || (c.is_whitespace() && c!=' ') ||
        matches!(c,'\u{ad}'|'\u{200b}'..='\u{200f}'|'\u{202a}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'))
}
pub fn alias(v: &str) -> bool {
    (1..=48).contains(&v.len())
        && v.as_bytes()[0].is_ascii_lowercase()
        && v.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
}
pub fn valid_token(v: &str) -> bool {
    v.len() <= MAX_TOKEN && !v.trim().is_empty() && printable(v)
}
fn valid_ref(reference: &str) -> bool {
    let Some(path) = reference.strip_prefix("op://") else {
        return false;
    };
    let fields = path.split('/').collect::<Vec<_>>();
    reference.len() <= 1024
        && printable(reference)
        && !reference.contains(['?', '#', '%', '\\'])
        && (3..=4).contains(&fields.len())
        && fields
            .iter()
            .all(|v| v.trim() == *v && !matches!(*v, "" | "." | ".."))
}
fn program(v: &str) -> Result<PathBuf> {
    ensure!(
        printable(v) && Path::new(v).is_absolute(),
        "INVALID_BINDING"
    );
    let p = Path::new(v)
        .canonicalize()
        .map_err(|_| anyhow!("CLI_UNAVAILABLE"))?;
    let st = p.metadata().map_err(|_| anyhow!("CLI_UNAVAILABLE"))?;
    let js = matches!(
        p.extension().and_then(|e| e.to_str()),
        Some("js" | "cjs" | "mjs")
    );
    let c = std::ffi::CString::new(p.as_os_str().as_encoded_bytes())?;
    ensure!(
        st.is_file()
            && st.mode() & 0o022 == 0
            && (st.uid() == 0 || st.uid() == uid())
            && p.to_str().is_some_and(printable)
            && (unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0
                || js && unsafe { libc::access(c.as_ptr(), libc::R_OK) } == 0),
        "CLI_UNAVAILABLE"
    );
    Ok(p)
}
pub fn find(name: &str) -> Result<String> {
    ensure!(alias(name), "INVALID");
    for d in PATH.split(':') {
        let p = Path::new(d).join(name);
        if p.is_file() && p.metadata()?.mode() & 0o111 != 0 {
            return Ok(p.to_string_lossy().into_owned());
        }
    }
    bail!("CLI_NOT_FOUND")
}
fn same(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

fn owner_file(p: &Path, modes: &[u32]) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_file()
            && m.uid() == uid()
            && m.nlink() == 1
            && modes.contains(&(m.mode() & 0o7777))
            && p.canonicalize()? == p,
        "OP_CLI"
    );
    for dir in p.ancestors().skip(1) {
        let s = fs::symlink_metadata(dir)?;
        let sticky = s.uid() == 0 && s.mode() & 0o1000 != 0;
        ensure!(
            s.is_dir() && (s.uid() == 0 || s.uid() == uid()) && (s.mode() & 0o022 == 0 || sticky),
            "OP_CLI"
        );
    }
    Ok(m)
}

#[cfg(test)]
thread_local! {static TEST_HOME:std::cell::RefCell<Option<PathBuf>>=const{std::cell::RefCell::new(None)};}
fn home() -> Result<PathBuf> {
    #[cfg(test)]
    {
        if let Some(p) = TEST_HOME.with(|v| v.borrow().clone()) {
            return Ok(p);
        }
    }
    let p = PathBuf::from(std::env::var_os("HOME").ok_or_else(|| anyhow!("OP_CLI"))?);
    ensure!(p.is_absolute(), "OP_CLI");
    Ok(p)
}
fn configured_op() -> Result<Option<PathBuf>> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Op {
        executable: String,
    }
    let cfg = home()?.join(".config/dsh-agent-mail/op.json");
    match fs::symlink_metadata(&cfg) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        x => x?,
    };
    let m = owner_file(&cfg, &[0o400, 0o600])?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(&cfg)?;
    ensure!(
        same(&m, &f.metadata()?) && (1..=8192).contains(&m.len()),
        "OP_CLI"
    );
    let mut buf = vec![];
    f.take(8193).read_to_end(&mut buf)?;
    ensure!(m.len() == buf.len() as u64, "OP_CLI");
    let op: Op = serde_json::from_slice(&buf).map_err(|_| anyhow!("OP_CLI"))?;
    ensure!(
        printable(&op.executable)
            && Path::new(&op.executable).is_absolute()
            && !op.executable.split('/').any(|p| p == ".."),
        "OP_CLI"
    );
    Ok(Some(PathBuf::from(op.executable)))
}
fn op_program() -> Result<PathBuf> {
    if let Some(p) = configured_op()? {
        owner_file(&p, &[0o500, 0o700])?;
        return Ok(p);
    }
    #[cfg(test)]
    {
        bail!("OP_CLI");
    }
    #[cfg(not(test))]
    {
        program(&find("op")?)
    }
}

pub fn validate(v: &Value) -> Result<Value> {
    ensure!(
        crate::keys(
            v,
            &["alias", "executable", "source"],
            &["reference", "variable"]
        ),
        "INVALID_BINDING"
    );
    let field = |k: &str| -> Result<&str> {
        v.get(k).map_or(Ok(""), |x| {
            x.as_str().ok_or_else(|| anyhow!("INVALID_BINDING"))
        })
    };
    let (a, source, var, reference) = (
        field("alias")?,
        field("source")?,
        field("variable")?,
        field("reference")?,
    );
    ensure!(
        alias(a) && matches!(source, "op" | "keychain" | "login" | "once"),
        "INVALID_BINDING"
    );
    let executable = program(field("executable")?)?;
    let info = executable.metadata()?;
    let mut readers = PATH
        .split(':')
        .map(|dir| Path::new(dir).join("op"))
        .collect::<Vec<_>>();
    readers.push(PathBuf::from("/usr/bin/security"));
    readers.extend(configured_op().map_err(|_| anyhow!("OP_CLI"))?);
    for reader in readers {
        if let Ok(other) = reader.metadata() {
            ensure!(!same(&info, &other), "CREDENTIAL_MANAGER");
        }
    }
    if source == "login" {
        ensure!(var.is_empty(), "INVALID_BINDING");
    } else {
        ensure!(
            (1..=96).contains(&var.len())
                && var.as_bytes()[0].is_ascii_uppercase()
                && var
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
                && !UNSAFE_ENV.is_match(var),
            "INVALID_BINDING"
        );
    }
    ensure!(
        match source {
            "op" => valid_ref(reference),
            "keychain" => crate::hex_id(reference, 32),
            _ => reference.is_empty(),
        },
        "INVALID_BINDING"
    );
    Ok(
        json!({"alias":a,"executable":executable,"variable":var,"reference":reference,"source":source}),
    )
}

/// Bound subprocess output and wall time, on both streams, with process group
/// cancellation even when a descendant retains an inherited pipe. Only fixed
/// failure codes can escape, never process diagnostics or an environment dump.
struct Captured {
    code: i32,
    out: Zeroizing<Vec<u8>>,
    err: Zeroizing<Vec<u8>>,
}
struct ChildGroup(std::process::Child);
impl Drop for ChildGroup {
    fn drop(&mut self) {
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGKILL);
        }
        let _ = self.0.wait();
    }
}
fn nonblocking(f: &impl AsRawFd) -> Result<()> {
    let fd = f.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    ensure!(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == 0,
        "EXECUTION_UNKNOWN"
    );
    Ok(())
}
/// For ordinary tools the bound limits retained output, not how much output a
/// process may produce. Count bytes without logging raw contents or their hash.
/// A stopped or interrupted run can still leave useful partial metadata.
#[derive(Default)]
struct ToolCapture {
    launched: bool,
    stdout_bytes: u64,
    stderr_bytes: u64,
    omitted: bool,
    streams_complete: bool,
    observed_exit: Option<i32>,
    signal: Option<i32>,
}

enum Capture<'a> {
    // Credential readers must never accept a partial, oversized field.
    Strict(usize),
    Tool(
        usize,
        &'a mut ToolCapture,
        &'a mut dyn FnMut() -> Result<()>,
    ),
}

#[derive(PartialEq, Eq)]
enum Drain {
    Eof,
    Idle,
    More,
}

fn drain(
    pipe: &mut impl Read,
    raw: &mut Captured,
    stderr: bool,
    mode: &mut Capture<'_>,
) -> Result<Drain> {
    let mut buf = Zeroizing::new([0u8; 16384]);
    // Always return to the other stream, the deadline and the revocation
    // checks, even if a writer can fill this pipe faster than we can drain it.
    for pass in 0..4 {
        match pipe.read(&mut buf[..]) {
            Ok(0) => return Ok(Drain::Eof),
            Ok(n) => {
                let total = raw.out.len() + raw.err.len() + n;
                match mode {
                    Capture::Strict(limit) => ensure!(total <= *limit, "OUTPUT_LIMIT_UNKNOWN"),
                    Capture::Tool(limit, stats, _) => {
                        if stderr {
                            stats.stderr_bytes += n as u64;
                        } else {
                            stats.stdout_bytes += n as u64;
                        }
                        if stats.omitted {
                            continue;
                        }
                        if total > *limit {
                            // Never expose a prefix, tail or just the smaller stream.
                            // The secret filter requires both complete byte streams.
                            raw.out = Zeroizing::new(Vec::new());
                            raw.err = Zeroizing::new(Vec::new());
                            stats.omitted = true;
                            continue;
                        }
                    }
                }
                if stderr { &mut raw.err } else { &mut raw.out }.extend_from_slice(&buf[..n]);
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                return Ok(if pass == 0 { Drain::Idle } else { Drain::More })
            }
            Err(_) => bail!("EXECUTION_UNKNOWN"),
        }
    }
    Ok(Drain::More)
}
#[cfg(test)]
fn run(
    command: Command,
    limit: usize,
    seconds: u64,
    input: Option<&[u8]>,
    notify: &mut Notify<'_>,
) -> Result<Captured> {
    run_checked(command, limit, seconds, input, notify, &mut || Ok(None))
}
type BeforeSpawn<'a> = dyn FnMut() -> Result<Option<File>> + 'a;
fn run_checked(
    command: Command,
    limit: usize,
    seconds: u64,
    input: Option<&[u8]>,
    notify: &mut Notify<'_>,
    before: &mut BeforeSpawn<'_>,
) -> Result<Captured> {
    capture(
        command,
        Capture::Strict(limit),
        seconds,
        input,
        notify,
        before,
    )
}
fn run_cli_checked(
    command: Command,
    limit: usize,
    seconds: u64,
    notify: &mut Notify<'_>,
    before: &mut BeforeSpawn<'_>,
    active: &mut dyn FnMut() -> Result<()>,
    stats: &mut ToolCapture,
) -> Result<Captured> {
    capture(
        command,
        Capture::Tool(limit, stats, active),
        seconds,
        None,
        notify,
        before,
    )
}
fn recheck_tool(check: &mut dyn FnMut() -> Result<()>) -> Result<()> {
    // The command already started. Losing its authority is never a clean
    // pre-launch denial. Keep the uncertain result until separately verified.
    check().map_err(|e| match e.to_string().as_str() {
        "DENIED" => anyhow!("PERMIT_REVOKED_UNKNOWN"),
        "WINDOW_EXPIRED" => anyhow!("WINDOW_EXPIRED_UNKNOWN"),
        "CLI_CHANGED" => anyhow!("CLI_CHANGED_UNKNOWN"),
        "CANCELLED" => anyhow!("CANCELLED"),
        _ => anyhow!("EXECUTION_UNKNOWN"),
    })
}
fn capture(
    mut command: Command,
    mut mode: Capture<'_>,
    seconds: u64,
    input: Option<&[u8]>,
    notify: &mut Notify<'_>,
    before: &mut BeforeSpawn<'_>,
) -> Result<Captured> {
    let end = Instant::now() + Duration::from_secs(seconds);
    notify("").map_err(|_| anyhow!("CANCELLED"))?;
    let guard = before()?;
    let mut child = ChildGroup(
        command
            .process_group(0)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .spawn()
            .map_err(|_| anyhow!("CLI_UNAVAILABLE"))?,
    );
    drop(guard);
    drop(command);
    if let Capture::Tool(_, stats, _) = &mut mode {
        stats.launched = true;
    }
    let mut stdout = child
        .0
        .stdout
        .take()
        .ok_or_else(|| anyhow!("EXECUTION_UNKNOWN"))?;
    let mut stderr = child
        .0
        .stderr
        .take()
        .ok_or_else(|| anyhow!("EXECUTION_UNKNOWN"))?;
    let mut stdin = child.0.stdin.take();
    let mut pending = input.unwrap_or_default();
    let mut raw = Captured {
        code: 0,
        out: Zeroizing::new(vec![]),
        err: Zeroizing::new(vec![]),
    };
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    if let Some(pipe) = &stdin {
        nonblocking(pipe)?;
    }
    let mut heartbeat = Instant::now();
    let mut next_check = Instant::now() + Duration::from_millis(250);
    loop {
        let now = Instant::now();
        ensure!(now < end, "TIMEOUT_UNKNOWN");
        if now >= heartbeat {
            notify("").map_err(|_| anyhow!("CANCELLED"))?;
            heartbeat = now + Duration::from_millis(12);
        }
        if now >= next_check {
            if let Capture::Tool(_, _, active) = &mut mode {
                recheck_tool(*active)?;
            }
            next_check = Instant::now() + Duration::from_millis(250);
        }
        if let Some(pipe) = &mut stdin {
            match pipe.write(pending) {
                Ok(n) => pending = &pending[n..],
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock
                    ) => {}
                Err(_) => bail!("EXECUTION_UNKNOWN"),
            }
            if pending.is_empty() {
                stdin.take();
            }
        }
        let a = drain(&mut stdout, &mut raw, false, &mut mode)?;
        let b = drain(&mut stderr, &mut raw, true, &mut mode)?;
        if a == Drain::Eof && b == Drain::Eof {
            if let Capture::Tool(_, stats, _) = &mut mode {
                stats.streams_complete = true;
            }
            if let Some(exit) = child.0.try_wait()? {
                if let Capture::Tool(_, stats, active) = &mut mode {
                    stats.observed_exit = exit.code();
                    stats.signal = exit.signal();
                    ensure!(stats.observed_exit.is_some(), "SIGNAL_UNKNOWN");
                    recheck_tool(*active)?;
                }
                raw.code = exit.code().unwrap_or_else(|| -exit.signal().unwrap_or(1));
                return Ok(raw);
            }
        }
        if a != Drain::More && b != Drain::More {
            std::thread::sleep(Duration::from_millis(12));
        }
    }
}
fn read_op(reference: &str, notify: &mut Notify<'_>) -> Result<Secret> {
    read_op_checked(reference, notify, &mut || Ok(None))
}
fn read_op_checked(
    reference: &str,
    notify: &mut Notify<'_>,
    before: &mut BeforeSpawn<'_>,
) -> Result<Secret> {
    ensure!(valid_ref(reference), "OP_FIELD");
    let binary = op_program().map_err(|_| anyhow!("OP_CLI"))?;
    let mut cmd = Command::new(binary);
    cmd.current_dir("/")
        .env_clear()
        .env("PATH", PATH)
        .env("HOME", home()?)
        .env("LC_ALL", "en_US.UTF-8")
        .args(["read", "--no-newline", reference]);
    let raw = run_checked(cmd, 32768, 75, None, notify, before).map_err(|e| {
        match e.to_string().as_str() {
            "CANCELLED" | "DENIED" | "WINDOW_EXPIRED" => e,
            "TIMEOUT_UNKNOWN" => anyhow!("OP_TIMEOUT"),
            "CLI_UNAVAILABLE" => anyhow!("OP_CLI"),
            _ => anyhow!("OP_UNAVAILABLE"),
        }
    })?;
    if raw.code != 0 {
        if matches!(raw.code, 126 | 127) {
            bail!("OP_CLI");
        }
        bail!(op_hint(&raw.err));
    }
    let field = std::str::from_utf8(&raw.out).map_err(|_| anyhow!("OP_FIELD"))?;
    ensure!(valid_token(field), "OP_FIELD");
    Ok(Zeroizing::new(field.to_owned()))
}
pub(crate) fn probe_field(
    reference: &str,
    notify: &mut Notify<'_>,
    before: &mut BeforeSpawn<'_>,
) -> Result<()> {
    read_op_checked(reference, notify, before).map(drop)
}
pub fn check_op(reference: &str, expected: Option<&str>) -> bool {
    if expected.is_some_and(|x| !valid_token(x)) {
        return false;
    }
    let Ok(value) = read_op(reference, &mut |_| Ok(())) else {
        return false;
    };
    expected.is_none_or(|x| {
        x.len() == value.len()
            && x.bytes()
                .zip(value.bytes())
                .fold(0u8, |d, (a, b)| d | (a ^ b))
                == 0
    })
}

fn compact(s: &str) -> String {
    s.chars().filter(|c| !c.is_whitespace()).collect()
}
fn is_hex_digest(w: &str) -> bool {
    matches!(w.len(), 40 | 64)
        && (w
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || w.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'A'..=b'F')))
}
fn looks_like_secret_token(w: &str) -> bool {
    if w.len() < 40 || !w.bytes().any(|x| x.is_ascii_alphanumeric()) || is_hex_digest(w) {
        return false;
    }
    let has_upper = w.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = w.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = w.bytes().any(|b| b.is_ascii_digit());
    let has_b64_sym = w.bytes().any(|b| b == b'+' || b == b'=');
    let has_sep = w.bytes().any(|b| b == b'-' || b == b'_');
    // Catch high-entropy opaque tokens (mixed-case base64/API tokens, base64
    // symbols, or long unbroken random alphanumeric strings) while avoiding
    // false positives on Git SHAs, SHA-256 hashes, and lowercase kebab/snake IDs.
    (has_upper && has_lower)
        || has_b64_sym
        || (has_upper && has_digit && !has_sep)
        || (has_lower && has_digit && !has_sep)
}
/// Apply conservative whole-stream filtering before output reaches an agent.
fn safe(out: &[u8], err: &[u8], token: Option<&str>) -> Option<(String, String)> {
    let plain = |data: &[u8]| {
        ANSI.replace_all(&String::from_utf8_lossy(data), "")
            .into_owned()
    };
    let (a, b) = (plain(out), plain(err));
    let text = Zeroizing::new(format!("{a}{b}"));
    let looks_secret = text
        .split(|c: char| !(c.is_ascii_alphanumeric() || "_+=-".contains(c)))
        .any(|part| {
            // Split key=value pairs without losing trailing base64 '=' padding.
            if part.ends_with('=') {
                looks_like_secret_token(part)
            } else {
                part.split('=').any(looks_like_secret_token)
            }
        });
    let leak = token.is_some_and(|t| {
        use std::fmt::Write as _;
        let json = Zeroizing::new(json!(t).to_string());
        let escaped = &json[1..json.len() - 1];
        // A CLI can print JSON as ASCII, including non-BMP characters split
        // into a surrogate pair. Preserve the quoting already done by serde.
        let mut ascii = String::new();
        for unit in escaped.encode_utf16() {
            if unit < 128 {
                ascii.push(unit as u8 as char);
            } else {
                write!(ascii, "\\u{unit:04x}").expect("write to string");
            }
        }
        let data = Zeroizing::new(compact(&text));
        let encoded: String = url::form_urlencoded::byte_serialize(t.as_bytes()).collect();
        let component = encoded.replace('+', "%20");
        let uri = component.replace("%7E", "~").replace('*', "%2A");
        let vars = Zeroizing::new(vec![
            t.to_owned(),
            encoded,
            component,
            uri,
            hex::encode(t),
            hex::encode_upper(t),
            escaped.to_owned(),
            ascii,
            STANDARD_NO_PAD.encode(t),
            URL_SAFE_NO_PAD.encode(t),
        ]);
        vars.iter().any(|x| data.contains(&compact(x)))
    });
    if looks_secret || LEAK.is_match(&text) || leak {
        None
    } else {
        Some((a, b))
    }
}
#[cfg(test)]
pub(crate) fn set_test_home(p: Option<PathBuf>) {
    TEST_HOME.with(|v| *v.borrow_mut() = p);
}
#[cfg(test)]
mod tests;
