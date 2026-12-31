//! Construct Codex parameters exclusively from Host-selected policy.
use super::{
    field,
    process::{ReadEvent, Transport},
    settings,
};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const CODEX_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin";
const MINIMAL_FALLBACK_PATH: &str = "/bin:/usr/bin";
const DENIED_FS_ROOTS: &[&str] = &[
    "/private/tmp",
    "/private/var/folders",
    "/Users",
    "/Volumes",
    "/opt/homebrew",
    "/usr/local",
    "/Library/Developer/CommandLineTools",
];
const READONLY_SYSTEM_DIRS: &[&str] = &[
    "/System/Library/Frameworks",
    "/Library/Developer/CommandLineTools/usr/bin/git",
    "/Library/Developer/CommandLineTools/usr/libexec/git-core",
    "/Library/Developer/CommandLineTools/usr/share/git-core",
];
const OPS_ALLOWLIST: &[(&str, &[&str])] = &[
    ("sh", &["/bin/sh"]),
    ("zsh", &["/bin/zsh"]),
    ("bash", &["/bin/bash"]),
    (
        "git",
        &[
            "/Library/Developer/CommandLineTools/usr/bin/git",
            "/usr/bin/git",
        ],
    ),
    ("curl", &["/usr/bin/curl"]),
    ("openssl", &["/usr/bin/openssl"]),
    ("tar", &["/usr/bin/tar"]),
    ("gzip", &["/usr/bin/gzip"]),
    ("gunzip", &["/usr/bin/gunzip"]),
    ("ls", &["/bin/ls"]),
    ("cat", &["/bin/cat"]),
    ("cp", &["/bin/cp"]),
    ("mv", &["/bin/mv"]),
    ("rm", &["/bin/rm"]),
    ("mkdir", &["/bin/mkdir"]),
    ("rmdir", &["/bin/rmdir"]),
    ("ln", &["/bin/ln"]),
    ("chmod", &["/bin/chmod"]),
    ("touch", &["/usr/bin/touch"]),
    ("stat", &["/usr/bin/stat"]),
    ("readlink", &["/usr/bin/readlink"]),
    ("realpath", &["/bin/realpath", "/usr/bin/realpath"]),
    ("basename", &["/usr/bin/basename"]),
    ("dirname", &["/usr/bin/dirname"]),
    ("pwd", &["/bin/pwd"]),
    ("head", &["/usr/bin/head"]),
    ("tail", &["/usr/bin/tail"]),
    ("wc", &["/usr/bin/wc"]),
    ("sort", &["/usr/bin/sort"]),
    ("uniq", &["/usr/bin/uniq"]),
    ("tr", &["/usr/bin/tr"]),
    ("cut", &["/usr/bin/cut"]),
    ("paste", &["/usr/bin/paste"]),
    ("diff", &["/usr/bin/diff"]),
    ("cmp", &["/usr/bin/cmp"]),
    ("comm", &["/usr/bin/comm"]),
    ("grep", &["/usr/bin/grep"]),
    ("egrep", &["/usr/bin/egrep"]),
    ("fgrep", &["/usr/bin/fgrep"]),
    ("sed", &["/usr/bin/sed"]),
    ("awk", &["/usr/bin/awk"]),
    ("find", &["/usr/bin/find"]),
    ("xargs", &["/usr/bin/xargs"]),
    ("env", &["/usr/bin/env"]),
    ("mktemp", &["/usr/bin/mktemp"]),
    ("date", &["/bin/date"]),
    ("sleep", &["/bin/sleep"]),
    ("printf", &["/usr/bin/printf"]),
    ("echo", &["/bin/echo"]),
    ("test", &["/bin/test"]),
    ("[", &["/bin/["]),
    ("true", &["/usr/bin/true"]),
    ("false", &["/usr/bin/false"]),
    ("tee", &["/usr/bin/tee"]),
    ("id", &["/usr/bin/id"]),
    ("uname", &["/usr/bin/uname"]),
    ("which", &["/usr/bin/which"]),
    ("base64", &["/usr/bin/base64"]),
    ("xxd", &["/usr/bin/xxd"]),
    ("dd", &["/bin/dd"]),
    ("mkfifo", &["/usr/bin/mkfifo"]),
    ("kill", &["/bin/kill"]),
];
const DENIED_COMPILERS: &[&str] = &[
    "/usr/bin/clang",
    "/usr/bin/clang++",
    "/usr/bin/gcc",
    "/usr/bin/cc",
    "/usr/bin/c++",
    "/usr/bin/ld",
    "/usr/bin/make",
    "/usr/bin/swiftc",
    "/usr/bin/swift",
    "/usr/bin/xcodebuild",
    "/usr/bin/xcrun",
    "/opt/homebrew/bin/cmake",
    "/usr/local/bin/cmake",
    "/opt/homebrew/bin/cargo",
    "/opt/homebrew/bin/rustc",
    "/usr/local/bin/cargo",
    "/usr/local/bin/rustc",
];
const DENIED_PACKAGE_MANAGERS: &[&str] = &[
    "/opt/homebrew/bin/brew",
    "/usr/local/bin/brew",
    "/opt/homebrew/bin/pip",
    "/opt/homebrew/bin/pip3",
    "/usr/local/bin/pip",
    "/usr/local/bin/pip3",
    "/usr/bin/pip3",
];
const DENIED_JS_RUNTIMES: &[&str] = &[
    "/opt/homebrew/bin/node",
    "/opt/homebrew/bin/npm",
    "/opt/homebrew/bin/npx",
    "/opt/homebrew/bin/pnpm",
    "/opt/homebrew/bin/yarn",
    "/usr/local/bin/node",
    "/usr/local/bin/npm",
    "/usr/local/bin/npx",
    "/usr/local/bin/pnpm",
    "/usr/local/bin/yarn",
];
const DENIED_MODEL_RUNTIMES: &[&str] = &[
    "/usr/local/bin/ollama",
    "/opt/homebrew/bin/ollama",
    "/Applications/Ollama.app",
    "/usr/local/bin/llama-server",
    "/usr/local/bin/llama-cli",
    "/opt/homebrew/bin/llama-server",
    "/opt/homebrew/bin/llama-cli",
    "/usr/local/bin/lms",
    "/opt/homebrew/bin/lms",
    "/usr/local/bin/mlx_lm.generate",
    "/usr/local/bin/mlx_lm.server",
    "/opt/homebrew/bin/mlx_lm.generate",
    "/opt/homebrew/bin/mlx_lm.server",
    "/usr/local/bin/codex",
    "/opt/homebrew/bin/codex",
    "/usr/local/bin/claude",
    "/opt/homebrew/bin/claude",
    "/usr/local/bin/gemini",
    "/opt/homebrew/bin/gemini",
];
const PERMISSIONS: &str = "request_permissions_tool";
const COMMAND: &str = "exec_permission_approvals";
const SUPPRESS: &[&str] = &[
    "apps",
    "plugins",
    "memories",
    "multi_agent",
    "multi_agent_v2",
    "multi_agent_v2_dynamic_tools",
    "hooks",
    "shell_snapshot",
    "in_app_browser",
    "skill_search",
    "plugin_discovery_prefetch",
    "browser_use",
    "browser_use_external",
];

pub(super) fn temp() -> Result<TempDir> {
    let dir = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    Ok(tempfile::Builder::new()
        .prefix("agent-mail-codex-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(dir)?)
}

pub(super) struct Install {
    pub temp: TempDir,
    binary: PathBuf,
    work: PathBuf,
    codex_home: PathBuf,
}
impl Install {
    pub fn new(binary: &str, work: &Path) -> Result<Self> {
        let binary = PathBuf::from(binary);
        ensure!(binary.is_absolute() && binary.is_file(), "CODEX_NOT_FOUND");
        let home = PathBuf::from(std::env::var_os("HOME").context("HOME_MISSING")?);
        ensure!(home.is_absolute(), "HOME_MISSING");
        Ok(Self {
            temp: temp()?,
            binary,
            work: work.to_owned(),
            codex_home: home.join(".codex"),
        })
    }
    fn command(&self) -> Command {
        let mut cmd = Command::new(&self.binary);
        cmd.env_clear()
            .env("HOME", self.temp.path())
            .env("CODEX_HOME", &self.codex_home)
            .env("PATH", CODEX_PATH)
            .env("LANG", "en_US.UTF-8")
            .current_dir(&self.work);
        cmd
    }
    fn list(&self, which: &str, tick: &mut dyn FnMut() -> Result<()>) -> Result<BTreeSet<String>> {
        let mut cmd = self.command();
        cmd.args([which, "list", "--disable", "apps", "--disable", "plugins"]);
        let mut child = Transport::spawn(&mut cmd, 2 * 1024 * 1024)?;
        child.close_input();
        let end = Instant::now() + Duration::from_secs(15);
        let mut names = BTreeSet::new();
        loop {
            tick()?;
            ensure!(Instant::now() < end, "CODEX_DISPLAY_TIMEOUT");
            let line = match child.recv()? {
                ReadEvent::Wait => continue,
                ReadEvent::Eof => break,
                ReadEvent::Line(b) => b,
            };
            let text = std::str::from_utf8(&line).context("CODEX_DISPLAY_FORMAT")?;
            let fields = text.split_whitespace().collect::<Vec<_>>();
            let Some(name) = fields.first() else { continue };
            if which == "mcp" {
                if !fields.iter().rev().take(3).any(|x| *x == "enabled") {
                    continue;
                }
                ensure!(
                    name.len() <= 128
                        && name
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
                    "MCP_NAME_INVALID"
                );
            } else if fields.contains(&"removed") {
                continue;
            }
            names.insert(name.to_string());
        }
        ensure!(
            child.wait(end) && (which != "mcp" || names.len() <= 256),
            "DISPLAY_FAILED"
        );
        Ok(names)
    }
    pub fn capabilities(
        &self,
        mcp: bool,
        tick: &mut dyn FnMut() -> Result<()>,
    ) -> Result<Capabilities> {
        let features = self.list("features", tick)?;
        ensure!(features.contains("shell_tool"), "SHELL_UNAVAILABLE");
        let disable_mcp = if mcp {
            BTreeSet::new()
        } else {
            self.list("mcp", tick)?
        };
        Ok(Capabilities {
            features,
            disable_mcp,
        })
    }
    // The server restores historical settings on thread/resume, even when
    // app-server was launched with -c. Resolve local defaults again so removing
    // a project override actually returns the operator to the local choice.
    pub fn preferences(&self, mut desired: Value, resume: bool) -> Value {
        if resume {
            let local = settings::local_in(&self.codex_home);
            for k in ["model", "effort", "tier"] {
                if desired.get(k).is_none() && local[k].is_string() {
                    desired[k] = local[k].clone();
                }
            }
        }
        desired
    }
    pub fn launch(&self, args: &[String]) -> Result<Transport> {
        let mut cmd = self.command();
        cmd.args(["app-server", "--listen", "stdio://", "--strict-config"])
            .args(args);
        Transport::spawn(&mut cmd, 64 * 1024 * 1024)
    }
    pub fn install_ops_bin(&self) -> Result<PathBuf> {
        let dir = self.temp.path().join("ops-bin");
        std::fs::create_dir(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
        for (name, candidates) in OPS_ALLOWLIST {
            if let Some(target) = candidates
                .iter()
                .map(Path::new)
                .find(|p| p.is_file())
            {
                std::os::unix::fs::symlink(target, dir.join(name))?;
            }
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))?;
        Ok(dir)
    }
}

pub(super) struct Capabilities {
    features: BTreeSet<String>,
    disable_mcp: BTreeSet<String>,
}
impl Capabilities {
    pub fn fallback(&self) -> Option<&'static str> {
        match (
            self.features.contains(PERMISSIONS),
            self.features.contains(COMMAND),
        ) {
            (true, true) => None,
            (true, false) => Some("TURN_ONLY"),
            (false, true) => Some("COMMAND_ONLY"),
            (false, false) => Some("STANDARD_ONLY"),
        }
    }
}

fn table(name: &str, map: &BTreeMap<String, String>) -> String {
    let pairs = map
        .iter()
        .map(|(k, v)| format!("{}={}", json!(k), json!(v)))
        .collect::<Vec<_>>();
    format!("{name}={{{}}}", pairs.join(","))
}

fn directory(path: &Path) -> Result<&str> {
    ensure!(
        path.is_absolute() && path.is_dir() && path.canonicalize()? == path,
        "UNSAFE_TOOL_DIRECTORY"
    );
    let s = path.to_str().context("BAD_TOOL_DIRECTORY")?;
    ensure!(
        !s.contains([':', '\n', '\r']) && s != "/",
        "BAD_TOOL_DIRECTORY"
    );
    Ok(s)
}

pub(super) struct Profile {
    pub cwd: String,
    pub args: Vec<String>,
    pub instructions: String,
    pub policy: &'static str,
    pub reviewer: &'static str,
    pub mcp: bool,
    pub persist: bool,
    preferences: Value,
}

impl Profile {
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        req: &Value,
        work: &Path,
        settings: &Value,
        broker: Option<&Path>,
        ops_bin: Option<&Path>,
        cap: &Capabilities,
        mode: &str,
        mcp: bool,
    ) -> Result<Self> {
        let cfg = &req["config"];
        let direct = cfg["runtime"] == "host-cli" && req["inspection_only"] != true;
        let interactive = direct && cfg["desktop"].is_object();
        let policy = if interactive { "on-request" } else { "never" };
        let reviewer = match mode {
            "ask" => "user",
            "auto" if interactive => "auto_review",
            _ => bail!("INVALID_REVIEWER"),
        };
        let mcp = interactive && mcp;
        let cwd = directory(work)?.to_owned();
        let mut filesystem = BTreeMap::<String, String>::new();
        let mut shell = BTreeMap::<String, String>::new();
        filesystem.insert(":minimal".into(), "read".into());
        for path in DENIED_FS_ROOTS {
            filesystem.insert((*path).into(), "deny".into());
        }
        let production = direct && cfg["production"] == true;
        let mut instructions = if direct {
            let base = include_str!("host.txt");
            if production {
                base.replace("operate production, ", "")
            } else {
                base.to_owned()
            }
        } else {
            include_str!("inspect.txt").to_owned()
        };
        if direct {
            filesystem.insert(cwd.clone(), "write".into());
            for path in READONLY_SYSTEM_DIRS {
                if Path::new(path).symlink_metadata().is_ok() {
                    filesystem.insert((*path).into(), "read".into());
                }
            }
            // Hard-deny compilers, package managers, unbound JS runtimes, local model
            // runtimes, and unbound outer model CLIs unless explicitly bound for this grant.
            let mut bound_execs = BTreeSet::new();
            if let Some(list) = cfg["desktop"]["bindings"].as_array() {
                for b in list {
                    if let Some(exe) = b["executable"].as_str() {
                        bound_execs.insert(exe.to_owned());
                        if let Ok(canon) = std::fs::canonicalize(exe) {
                            if let Some(s) = canon.to_str() {
                                bound_execs.insert(s.to_owned());
                            }
                        }
                    }
                }
            }
            let mut candidates: Vec<String> = DENIED_MODEL_RUNTIMES
                .iter()
                .chain(DENIED_COMPILERS.iter())
                .chain(DENIED_PACKAGE_MANAGERS.iter())
                .chain(DENIED_JS_RUNTIMES.iter())
                .map(|s| (*s).to_owned())
                .collect();
            if let Some(bin) = req["binary"].as_str().filter(|s| s.starts_with('/')) {
                candidates.push(bin.to_owned());
            }
            for path in candidates {
                if bound_execs.contains(&path) {
                    continue;
                }
                let p = Path::new(&path);
                if p.symlink_metadata().is_ok() {
                    filesystem.insert(path.clone(), "deny".into());
                    if let Ok(canon) = std::fs::canonicalize(p) {
                        if let Some(s) = canon.to_str() {
                            if !bound_execs.contains(s) {
                                filesystem.insert(s.to_owned(), "deny".into());
                            }
                        }
                    }
                }
            }
            let mut path = vec![];
            for dir in broker.into_iter().chain(
                cfg["tools"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|v| Path::new(v.as_str().unwrap_or_default())),
            ) {
                let item = directory(dir)?;
                ensure!(
                    item != cwd
                        && !matches!(
                            item,
                            "/Users"
                                | "/private"
                                | "/var"
                                | "/private/tmp"
                                | "/private/var/folders"
                                | "/Volumes"
                        ),
                    "BAD_TOOL_DIRECTORY"
                );
                filesystem.insert(item.into(), "read".into());
                path.push(item);
            }
            if let Some(dir) = ops_bin {
                let item = directory(dir)?;
                filesystem.insert(item.into(), "read".into());
                path.push(item);
            } else {
                path.push(MINIMAL_FALLBACK_PATH);
            }
            shell.insert("PATH".into(), path.join(":"));
            for key in ["HOME", "ZDOTDIR"] {
                shell.insert(key.into(), cwd.clone());
            }
            shell.insert("TMPDIR".into(), format!("{cwd}/tmp"));
            for (key, value) in [
                ("LC_ALL", "en_US.UTF-8"),
                ("GIT_CONFIG_NOSYSTEM", "1"),
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_OPTIONAL_LOCKS", "0"),
                ("GIT_TERMINAL_PROMPT", "0"),
                ("NO_PROXY", "127.0.0.1,localhost"),
            ] {
                shell.insert(key.into(), value.into());
            }
            if let Some(home) = req["agent_home"].as_str() {
                let base = Path::new(home);
                crate::private(base)?;
                directory(base)?;
                // Never put self-maintained tools on the trusted Host's search path.
                for (key, suffix) in [
                    ("MAIL_TOOLS", "tools"),
                    ("MAIL_SKILLS", "skills"),
                    ("MAIL_EXPERIENCE", "experience"),
                ] {
                    let p = base.join(suffix);
                    crate::private(&p)?;
                    let s = directory(&p)?;
                    ensure!(
                        !work.starts_with(&p) && !p.starts_with(work),
                        "STORAGE_OVERLAP"
                    );
                    filesystem.insert(s.into(), "write".into());
                    shell.insert(key.into(), s.into());
                }
            }
            if production {
                let p = Path::new(field(req, "backup_dir")?);
                crate::private(p)?;
                let dir = directory(p)?;
                ensure!(
                    !work.starts_with(p) && !p.starts_with(work),
                    "STORAGE_OVERLAP"
                );
                filesystem.insert(dir.into(), "write".into());
                shell.insert("MAIL_BACKUPS".into(), dir.into());
                instructions.push('\n');
                instructions.push_str(include_str!("production.txt"));
            }
            if req["window"].is_object() {
                let p = Path::new(field(&req["window"], "recovery_path")?);
                crate::private(p)?;
                let dir = directory(p)?;
                filesystem.insert(dir.into(), "write".into());
                shell.insert("MAIL_RECOVERY".into(), dir.into());
                instructions.push_str(include_str!("window.txt"));
            } else if cfg["preview_driver"].is_string() {
                instructions.push_str(include_str!("managed.txt"));
            } else if cfg["preview_domain"].is_string() {
                instructions.push_str(include_str!("remote.txt"));
            } else if cfg["staging"] == true {
                instructions.push_str(include_str!("staging.txt"));
            }
            if cfg["staging"] == true && req["window"]["action"] != "close" {
                instructions.push_str("\nObserve both witness.json and witness-failure.json. An unsuccessful HTTPS observation yields witness-failure.json containing the attempt, reason and HTTP status if available. The Host never automatically repeats that request. Diagnose the recorded error first, resolve the cause and only then, if justified, write a new ready.json with the path and an integer attempt one higher than the failure. Ignore only the failure record for a prior attempt. Record each failure in the report.\n");
            }
        } else {
            ensure!(broker.is_none() && !mcp, "READ_ONLY_TOOL");
            for path in [":root", "/private/var/root", "/opt", "/usr/local"] {
                filesystem.insert(path.into(), "deny".into());
            }
            // Some macOS system commands have a Perl shebang. Its loader
            // reads libperl from disk outside the dyld shared cache. Denial
            // aborts the process before the tool can report an error.
            if cfg["runtime"] == "macos" {
                filesystem.insert("/System/Library/Perl".into(), "read".into());
            }
            filesystem.insert(cwd.clone(), "read".into());
            let scratch = format!("{cwd}/scratch");
            filesystem.insert(scratch.clone(), "write".into());
            if req["data"]["intent"] == "deliver" {
                filesystem.insert(format!("{cwd}/output"), "write".into());
            }
            for key in ["HOME", "TMPDIR", "ZDOTDIR"] {
                shell.insert(key.into(), scratch.clone());
            }
            shell.insert("PATH".into(), "/usr/bin:/bin".into());
            shell.insert("LC_ALL".into(), "C".into());
        }
        // zsh uses TMPPREFIX, not TMPDIR, when it materializes a here-document.
        // /tmp is outside this grant, so use the same private task scratch space.
        shell.insert("TMPPREFIX".into(), format!("{}/zsh", shell["TMPDIR"]));
        let mut args = vec![];
        for name in SUPPRESS.iter().filter(|n| cap.features.contains(**n)) {
            // The installed CLI may supply collaboration independently of
            // these flags. Preserve user preferences on the native operator
            // and enforce lineage and effective scope on the actual stream.
            if direct && name.starts_with("multi_agent") {
                continue;
            }
            args.extend(["--disable".to_owned(), name.to_string()]);
        }
        for name in ["skip_host_skill_discovery", "omit_skill_descriptions"] {
            if cap.features.contains(name) {
                args.extend(["--enable".into(), name.into()]);
            }
        }
        for name in [PERMISSIONS, COMMAND] {
            if cap.features.contains(name) {
                args.extend([
                    if interactive { "--enable" } else { "--disable" }.into(),
                    name.into(),
                ]);
            }
        }
        let mut values = vec![
            "default_permissions=\"mail\"".to_owned(),
            table("permissions.mail.filesystem", &filesystem),
            format!("permissions.mail.network.enabled={direct}"),
            format!("approval_policy={}", json!(policy)),
            format!("approvals_reviewer={}", json!(reviewer)),
            "allow_login_shell=false".into(),
            "shell_environment_policy.inherit=\"none\"".into(),
            table("shell_environment_policy.set", &shell),
            "web_search=\"disabled\"".into(),
            "project_root_markers=[]".into(),
            "project_doc_max_bytes=0".into(),
            "project_doc_fallback_filenames=[]".into(),
            "skills.include_instructions=false".into(),
        ];
        values.extend(settings::overrides(settings));
        for n in &cap.disable_mcp {
            values.push(format!("mcp_servers.{n}.enabled=false"));
        }
        for value in values {
            args.extend(["-c".into(), value]);
        }
        if interactive {
            instructions.push_str("\nUse only permission tools available within the Host grant. Prefer the approved CLI aliases in the current request. The Host can pause an invocation for additional permission. Never retry denied actions or substitute another mechanism to bypass a decision.\n");
            if cap.features.contains(COMMAND) {
                instructions.push_str("Use sandbox_permissions=with_additional_permissions and request only the required scoped access.\n");
            }
            if cap.features.contains(PERMISSIONS) {
                instructions.push_str("For several commands you can use request_permissions with a precise scope for the turn.\n");
            }
        }
        if direct {
            instructions.push_str("Work in this Host thread. If Codex uses a child agent, only use a fresh child in this same workspace with the same permissions. Keep native children local, wait for their completion and independently verify the result here after their work ends. Do not contact other sessions or reuse agents from previous turns. A child cannot act as the Cell. ");
        } else {
            instructions.push_str("Do not start subagents. ");
        }
        instructions.push_str("Use the native shell in this Host thread. For work in a different environment, return needs_cell. A grant does not prove execution. Verify the actual result. Never modify a Cell from the Host. No GUI or apply_patch. Use the shell to make actions verifiable. Use needs_cell to request help by mail. Never copy secrets, session tokens or raw private content into this thread.\n");
        Ok(Self {
            cwd,
            args,
            instructions,
            policy,
            reviewer,
            mcp,
            persist: true,
            preferences: settings.clone(),
        })
    }

    pub fn handshake(&self, result: &Value) -> Result<String> {
        let thread = field(&result["thread"], "id")?;
        ensure!(
            !thread.is_empty()
                && thread.len() <= 128
                && result["thread"]["ephemeral"] == !self.persist
                && result["approvalPolicy"] == self.policy
                && result["approvalsReviewer"] == self.reviewer
                && result["activePermissionProfile"]["id"] == "mail"
                && result["sandbox"]["type"] == "workspaceWrite"
                && result["cwd"] == self.cwd,
            "POLICY_MISMATCH"
        );
        Ok(thread.to_owned())
    }
    pub fn turn(&self, mut params: Value) -> Value {
        for (source, key) in [
            ("model", "model"),
            ("effort", "effort"),
            ("tier", "serviceTier"),
        ] {
            if let Some(value) = self.preferences[source].as_str() {
                params[key] = json!(value);
            }
        }
        params
    }
    pub fn thread(&self, id: u64, resume: Option<&str>) -> Value {
        let mut params = json!({"cwd":self.cwd,"approvalPolicy":self.policy,"approvalsReviewer":self.reviewer,
            "permissions":"mail","developerInstructions":self.instructions});
        let method = if let Some(thread) = resume {
            params["threadId"] = json!(thread);
            params["excludeTurns"] = json!(true);
            if let Some(model) = self.preferences["model"].as_str() {
                params["model"] = json!(model);
            }
            if let Some(tier) = self.preferences["tier"].as_str() {
                params["serviceTier"] = json!(tier);
            }
            if let Some(effort) = self.preferences["effort"].as_str() {
                params["config"] = json!({"model_reasoning_effort":effort});
            }
            "thread/resume"
        } else {
            params["ephemeral"] = json!(!self.persist);
            params["threadSource"] = json!("agent-mail");
            "thread/start"
        };
        json!({"method":method,"id":id,"params":params})
    }
}

pub fn models(binary: &str) -> Result<Value> {
    let work = temp()?;
    let install = Install::new(binary, work.path())?;
    catalog(&install)
}

pub(crate) fn policy_summary(
    root: &Path,
    route: &Value,
    records: &Value,
    grants: &[Value],
) -> Result<Value> {
    let cfg = settings::load(root).unwrap_or_else(|_| json!({"global":{},"projects":{}}));
    let local = settings::local();
    let exec_model = cfg["global"]["model"]
        .as_str()
        .or_else(|| local["model"].as_str())
        .unwrap_or("default");
    let exec_effort = cfg["global"]["effort"]
        .as_str()
        .or_else(|| local["effort"].as_str())
        .unwrap_or("default");
    let explain_model = cfg["global"]["explain_model"]
        .as_str()
        .unwrap_or(exec_model);
    let explain_effort = cfg["global"]["explain_effort"].as_str().unwrap_or("low");
    let codex_binary = route["binary"].as_str().unwrap_or("");

    let mut readonly_grants = vec![];
    if let Some(obj) = records.as_object() {
        for (target, rec) in obj {
            let paths: Vec<String> = rec["config"]["tools"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect();
            if !paths.is_empty() {
                readonly_grants.push(json!({
                    "target": target,
                    "project": rec["config"]["project"].as_str().unwrap_or(""),
                    "paths": paths
                }));
            }
        }
    }

    let mut bound_clis = vec![];
    for g in grants {
        let target = g["target"].as_str().unwrap_or("");
        let project = g["project"].as_str().unwrap_or("");
        let production = g["production"] == true;
        for b in g["bindings"].as_array().into_iter().flatten() {
            bound_clis.push(json!({
                "target": target,
                "project": project,
                "production": production,
                "alias": b["alias"].as_str().unwrap_or(""),
                "executable": b["executable"].as_str().unwrap_or(""),
                "source": b["source"].as_str().unwrap_or(""),
                "variable": b["variable"].as_str().unwrap_or(""),
                "trusted": b["trusted"] == true,
                "window_tool": b["window_tool"] == true,
            }));
        }
    }

    let mut denied_bins = vec![];
    let mut seen = BTreeSet::new();
    for p in DENIED_MODEL_RUNTIMES
        .iter()
        .copied()
        .chain(std::iter::once(codex_binary).filter(|s| !s.is_empty()))
    {
        if seen.insert(p) {
            let present = Path::new(p).symlink_metadata().is_ok();
            denied_bins.push(json!({"path": p, "present": present}));
        }
    }

    let ops_allowlist: Vec<&str> = OPS_ALLOWLIST.iter().map(|(name, _)| *name).collect();
    let shell_path = vec![
        "<broker bound CLIs (per-grant)>",
        "<grant readonly tool dirs>",
        "<curated ops-bin (minimal POSIX allowlist only)>",
    ];
    Ok(json!({
        "codex_binary": codex_binary,
        "execution_model": exec_model,
        "execution_effort": exec_effort,
        "explain_model": explain_model,
        "explain_effort": explain_effort,
        "network_enabled": true,
        "model_guard_active": true,
        "strict_allowlist_active": true,
        "ops_allowlist": ops_allowlist,
        "shell_path": shell_path,
        "filesystem": {
            "writable": [
                "/private/tmp/agent-mail-codex-* (disposable task workspace)",
                "MAIL_TOOLS / MAIL_SKILLS / MAIL_EXPERIENCE (project-private storage)",
                "$MAIL_BACKUPS (production grants only)"
            ],
            "readonly_system": READONLY_SYSTEM_DIRS,
            "readonly_grants": readonly_grants,
            "denied": DENIED_FS_ROOTS
        },
        "denied_model_runtimes": denied_bins,
        "denied_compilers": [
            "cmake",
            "make",
            "clang / clang++ / gcc / cc / c++ / ld",
            "swiftc / swift / xcodebuild / xcrun",
            "cargo / rustc"
        ],
        "denied_package_managers": [
            "brew",
            "pip / pip3"
        ],
        "denied_js_runtimes": [
            "node",
            "npm",
            "npx",
            "pnpm",
            "yarn"
        ],
        "denied_patterns": [
            "ollama",
            "llama-server / llama-cli / llama.cpp",
            ".gguf / .safetensors / registry.ollama.ai",
            "mlx_lm / vllm / lms",
            "unbound codex / claude / gemini CLI"
        ],
        "bound_clis": bound_clis
    }))
}

pub(super) fn catalog(install: &Install) -> Result<Value> {
    let mut child = install.launch(&[
        "--disable".into(),
        "apps".into(),
        "--disable".into(),
        "plugins".into(),
    ])?;
    child.initialize()?;
    let mut rows = vec![];
    let mut pages = 0;
    let end = Instant::now() + Duration::from_secs(15);
    let mut cursor = Value::Null;
    loop {
        ensure!(Instant::now() < end && pages < 128, "CATALOG_TIMEOUT");
        let line = match child.recv()? {
            ReadEvent::Line(b) => b,
            ReadEvent::Wait => continue,
            ReadEvent::Eof => bail!("STREAM_CLOSED"),
        };
        let row = crate::decode(&line)?;
        ensure!(row.get("error").is_none(), "CATALOG_UNAVAILABLE");
        match row["id"].as_u64() {
            Some(1) if pages == 0 => child.initialized()?,
            Some(2) => {
                for item in row["result"]["data"].as_array().context("CATALOG_FORMAT")? {
                    if !item["id"].as_str().is_some_and(settings::name) {
                        continue;
                    }
                    let options = |k: &str, field: &str| {
                        item[k]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(|v| v[field].as_str().filter(|s| settings::name(s)))
                            .collect::<Vec<_>>()
                    };
                    rows.push(json!({"id":item["id"],"efforts":options("supportedReasoningEfforts","reasoningEffort"),"tiers":options("serviceTiers","id")}));
                }
                cursor = row["result"]["nextCursor"].clone();
                if cursor.is_null() {
                    return Ok(Value::Array(rows));
                }
                ensure!(cursor.is_string(), "CATALOG_CURSOR");
            }
            _ => continue,
        }
        child.send(&json!({"id":2,"method":"model/list","params":{"cursor":cursor}}))?;
        pages += 1;
    }
}

#[cfg(test)]
impl Install {
    pub(super) fn fixture_home(&mut self, dir: &Path) {
        self.codex_home = dir.to_owned();
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn caps() -> Capabilities {
        Capabilities {
            features: [
                "shell_tool",
                COMMAND,
                PERMISSIONS,
                "plugins",
                "multi_agent",
                "multi_agent_v2",
                "code_mode",
                "code_mode_host",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
            disable_mcp: BTreeSet::from(["example".into()]),
        }
    }
    fn request() -> Value {
        json!({"config":{"desktop":{},"runtime":"host-cli"},"data":{"intent":"inspect"}})
    }
    #[test]
    fn named_scope_and_strict_response_binding() {
        let d = temp().unwrap();
        let p = Profile::build(
            &request(),
            d.path(),
            &json!({"model":"sample"}),
            None,
            None,
            &caps(),
            "ask",
            false,
        )
        .unwrap();
        for arg in [
            "mcp_servers.example.enabled=false",
            "model=\"sample\"",
            "permissions.mail.network.enabled=true",
            "shell_environment_policy.inherit=\"none\"",
            "default_permissions=\"mail\"",
            "exec_permission_approvals",
            "request_permissions_tool",
        ] {
            assert!(p.args.iter().any(|a| a == arg));
        }
        let env = p
            .args
            .iter()
            .find(|s| s.starts_with("shell_environment_policy.set="))
            .unwrap();
        assert!(env.contains(&format!("\"TMPPREFIX\"=\"{}/tmp/zsh\"", p.cwd)));
        assert!(!p
            .args
            .windows(2)
            .any(|args| args[0] == "--disable" && args[1].starts_with("code_mode")));
        for f in ["multi_agent", "multi_agent_v2"] {
            assert!(!p
                .args
                .windows(2)
                .any(|args| args[0] == "--disable" && args[1] == f));
        }
        let start = p.thread(2, None);
        assert_eq!(start["params"]["ephemeral"], false);
        let resume = p.thread(2, Some("existing"));
        assert_eq!(resume["params"]["permissions"], "mail");
        assert_eq!(resume["params"]["excludeTurns"], true);
        assert!(resume["params"].get("ephemeral").is_none());
        let hello = json!({"thread":{"id":"ok","ephemeral":false},"approvalPolicy":"on-request","approvalsReviewer":"user",
            "activePermissionProfile":{"id":"mail"},"sandbox":{"type":"workspaceWrite"},"cwd":d.path()});
        assert_eq!(p.handshake(&hello).unwrap(), "ok");
        for (k, v) in [
            ("thread", json!({"id":"ok","ephemeral":true})),
            ("sandbox", json!({"type":"dangerFullAccess"})),
            ("approvalPolicy", json!("never")),
            ("approvalsReviewer", json!("auto_review")),
            ("cwd", json!("/other")),
        ] {
            let mut bad = hello.clone();
            bad[k] = v;
            assert!(p.handshake(&bad).is_err());
        }
    }
    #[test]
    fn macos_system_loader_access_is_read_only_and_offline() {
        let d = temp().unwrap();
        let wanted = json!({"config":{"runtime":"macos"},"data":{"intent":"inspect"}});
        let p = Profile::build(&wanted, d.path(), &json!({}), None, None, &caps(), "ask", false).unwrap();
        let arg = p
            .args
            .iter()
            .find(|a| a.starts_with("permissions.mail.filesystem="))
            .unwrap();
        let table = toml::from_str::<toml::Value>(arg).unwrap();
        let fs = &table["permissions"]["mail"]["filesystem"];
        assert_eq!(
            fs.get("/System/Library/Perl").and_then(toml::Value::as_str),
            Some("read")
        );
        assert_eq!(fs["/Users"].as_str(), Some("deny"));
        assert_eq!(fs["/Volumes"].as_str(), Some("deny"));
        assert_eq!(fs[":root"].as_str(), Some("deny"));
        assert_eq!(fs[p.cwd.as_str()].as_str(), Some("read"));
        assert!(fs.get("/System/Library/Frameworks").is_none());
        let writable = fs
            .as_table()
            .unwrap()
            .iter()
            .filter_map(|(k, v)| (v.as_str() == Some("write")).then_some(k.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(writable, [format!("{}/scratch", p.cwd)]);
        assert!(p
            .args
            .iter()
            .any(|a| a == "permissions.mail.network.enabled=false"));
        assert!(p
            .args
            .iter()
            .any(|a| a == "shell_environment_policy.inherit=\"none\""));
        assert_eq!(p.policy, "never");
        assert!(!p.mcp);
        assert!(p.instructions.contains("/usr/bin/openssl dgst -sha256"));
    }

    #[test]
    fn local_reconciliation_excludes_stored_tools() {
        let d = temp().unwrap();
        let mut req = request();
        req["inspection_only"] = json!(true);
        req["agent_home"] = json!("/nonexistent-private-home");
        let p = Profile::build(&req, d.path(), &json!({}), None, None, &caps(), "ask", false).unwrap();
        let text = p.args.join("\n");
        assert!(!text.contains("MAIL_TOOLS"));
        assert!(text.contains("permissions.mail.network.enabled=false"));
        assert!(p
            .args
            .windows(2)
            .any(|args| args == ["--disable", "multi_agent"]));
        assert_eq!(p.policy, "never");
        assert!(Profile::build(
            &req,
            d.path(),
            &json!({}),
            Some(d.path()),
            None,
            &caps(),
            "ask",
            false
        )
        .is_err());
    }
    #[test]
    fn storage_is_explicit_not_on_path() {
        let d = temp().unwrap();
        let private = temp().unwrap();
        for sub in ["skills", "tools", "experience"] {
            crate::mkdir(&private.path().join(sub)).unwrap();
        }
        let mut req = request();
        req["agent_home"] = json!(private.path());
        let p = Profile::build(&req, d.path(), &json!({}), None, None, &caps(), "ask", false).unwrap();
        let env = p
            .args
            .iter()
            .find(|s| s.starts_with("shell_environment_policy.set="))
            .unwrap();
        for key in ["MAIL_SKILLS", "MAIL_TOOLS", "MAIL_EXPERIENCE"] {
            assert!(env.contains(key));
        }
        assert!(env.contains(&format!("\"PATH\"=\"{MINIMAL_FALLBACK_PATH}\"")));
    }
    #[test]
    fn minimal_ops_allowlist_excludes_compilers_package_managers_and_js_runtimes() {
        let d = temp().unwrap();
        let install = Install::new("/bin/sh", d.path()).unwrap();
        let ops_bin = install.install_ops_bin().unwrap();
        assert!(ops_bin.join("sh").symlink_metadata().is_ok());
        assert!(ops_bin.join("git").symlink_metadata().is_ok());
        assert!(ops_bin.join("openssl").symlink_metadata().is_ok());
        for excluded in [
            "node", "npm", "npx", "pnpm", "yarn", "cmake", "make", "clang", "gcc", "brew",
            "pip3", "ollama", "codex",
        ] {
            assert!(
                ops_bin.join(excluded).symlink_metadata().is_err(),
                "excluded binary appeared in ops-bin: {excluded}"
            );
        }
        let p = Profile::build(
            &request(),
            d.path(),
            &json!({}),
            None,
            Some(&ops_bin),
            &caps(),
            "ask",
            false,
        )
        .unwrap();
        let env = p
            .args
            .iter()
            .find(|s| s.starts_with("shell_environment_policy.set="))
            .unwrap();
        assert!(!env.contains("/opt/homebrew"));
        assert!(!env.contains("/usr/local"));
        assert!(env.contains(&ops_bin.canonicalize().unwrap().to_string_lossy().to_string()));
        let fs_arg = p
            .args
            .iter()
            .find(|s| s.starts_with("permissions.mail.filesystem="))
            .unwrap();
        let table = toml::from_str::<toml::Value>(fs_arg).unwrap();
        let fs = &table["permissions"]["mail"]["filesystem"];
        for denied in ["/opt/homebrew", "/usr/local", "/Library/Developer/CommandLineTools", "/Users"] {
            assert_eq!(fs.get(denied).and_then(toml::Value::as_str), Some("deny"));
        }
    }
    #[test]
    fn production_profile_mounts_backups_and_isolates_instructions() {
        let d = temp().unwrap();
        let backups = temp().unwrap();
        let non_prod =
            Profile::build(&request(), d.path(), &json!({}), None, None, &caps(), "ask", false).unwrap();
        assert!(non_prod.instructions.contains("operate production"));
        assert!(!non_prod.instructions.contains("$MAIL_BACKUPS"));

        let mut req = request();
        req["config"]["production"] = json!(true);
        req["backup_dir"] = json!(backups.path());
        let prod = Profile::build(&req, d.path(), &json!({}), None, None, &caps(), "ask", false).unwrap();
        assert!(!prod.instructions.contains("operate production"));
        assert!(prod.instructions.contains("$MAIL_BACKUPS"));
        let env = prod
            .args
            .iter()
            .find(|s| s.starts_with("shell_environment_policy.set="))
            .unwrap();
        assert!(env.contains("MAIL_BACKUPS"));
        let fs = prod
            .args
            .iter()
            .find(|s| s.starts_with("permissions.mail.filesystem="))
            .unwrap();
        assert!(fs.contains(&backups.path().canonicalize().unwrap().to_string_lossy().to_string()));
    }
}
