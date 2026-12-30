//! Wrangler invocation and bounded diagnostics. CLI output never crosses the driver boundary.
use super::*;
use mail::child::ChildGuard;
use std::io::Seek;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::LazyLock;

pub(super) struct Response(pub bool, pub String, pub String);

pub(super) fn interpret(response: Response, name: &str, action: &str) -> Result<Option<String>> {
    static ANSI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-9;]*m").unwrap());
    static AUTH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)\[code:\s*(?:10000|9109|9106|9103|10001)\]|authentication error|",
            r"not logged in|not authenticated|failed to authenticate|oauth error|",
            r"non-interactive.*(?:account|api.token)|cloudflare_api_token|",
            r"more than one account|token.*expired|failed to refresh"
        ))
        .unwrap()
    });
    let Response(success, out, err) = response;
    let out = ANSI.replace_all(&out, "");
    if success {
        return Ok(Some(out.into_owned()));
    }
    let msg = format!("{out}\n{}", ANSI.replace_all(&err, ""));
    ensure!(!AUTH.is_match(&msg), "AUTH");
    if action == "versions" {
        // Require an explicit error code and this exact name. A lookup
        // failure or a different resource cannot authorize a creation.
        let owner = Regex::new(&format!(r"(?-u:\b){name}(?:[^a-zA-Z0-9_-]|$)"))?;
        let compact = msg.split_whitespace().collect::<String>();
        ensure!(
            owner.is_match(&msg)
                && (compact.contains("[code:10007]") || compact.contains("[code:10090]")),
            "LOOKUP_FAILED"
        );
        return Ok(None);
    }
    if action == "delete" {
        bail!("DELETE_FAILED")
    }
    bail!("DEPLOY_FAILED")
}

pub(super) struct Cli {
    path: PathBuf,
}
impl Cli {
    pub(super) fn new(root: &Path) -> Self {
        Self {
            path: root.join("node_modules/wrangler/bin/wrangler.js"),
        }
    }
    pub(super) fn command(&self, work: &Path, home: &Path, args: &[&str]) -> Command {
        let mut cmd = Command::new(&self.path);
        cmd.current_dir(work)
            .args(args)
            .arg("--config")
            .arg(work.join("wrangler.json"))
            .env_clear()
            .env("HOME", home)
            .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            .env("TMPDIR", work)
            .env("LC_ALL", "C")
            .env("CI", "true")
            .env("NO_COLOR", "1")
            .env("WRANGLER_SEND_METRICS", "false")
            .env("WRANGLER_LOG_SANITIZE", "true")
            .env("WRANGLER_LOG_PATH", work.join("wrangler.log"))
            .env("CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV", "false")
            .stdin(Stdio::null())
            .process_group(0);
        cmd
    }
}
const MAX: u64 = 1024 * 1024;
impl Provider for Cli {
    fn invoke(&mut self, work: &Path, args: &[&str], until: Instant) -> Result<Response> {
        let meta = self.path.symlink_metadata().context("CLI_UNAVAILABLE")?;
        // SAFETY: getuid has no preconditions or failure return.
        ensure!(
            meta.is_file()
                && meta.uid() == unsafe { libc::getuid() }
                && meta.mode() & 0o122 == 0o100
                && self.path.canonicalize()? == self.path,
            "CLI_UNAVAILABLE"
        );
        let until = until.min(Instant::now() + Duration::from_secs(50));
        ensure!(
            until.saturating_duration_since(Instant::now()) > Duration::from_secs(1),
            "CLI_TIMEOUT"
        );
        let out = tempfile::tempfile_in(work)?;
        let err = tempfile::tempfile_in(work)?;
        let home = std::env::home_dir().context("LOCAL_STATE")?;
        let mut command = self.command(work, &home, args);
        let mut child = ChildGuard(
            command
                .stdout(out.try_clone()?)
                .stderr(err.try_clone()?)
                .spawn()
                .context("CLI_UNAVAILABLE")?,
        );
        let status = loop {
            ensure!(
                out.metadata()?.len() <= MAX && err.metadata()?.len() <= MAX,
                "CLI_OUTPUT_LIMIT"
            );
            if let Some(s) = child.0.try_wait()? {
                break s;
            }
            ensure!(Instant::now() < until, "CLI_TIMEOUT");
            std::thread::sleep(Duration::from_millis(40));
        };
        let collect = |mut file: fs::File| -> Result<String> {
            file.rewind()?;
            let mut bytes = Vec::new();
            file.take(MAX + 1).read_to_end(&mut bytes)?;
            ensure!(bytes.len() <= MAX as usize, "CLI_OUTPUT_LIMIT");
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        };
        Ok(Response(status.success(), collect(out)?, collect(err)?))
    }
}
