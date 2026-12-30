//! User-invoked updates follow the same public index and exact commit as DSH.
//! Neither a letter nor a project repository supplies a Host code source.
use super::*;

const INDEX: &str = "https://github.com/masszhou/dsh-plugin-index.git";
const SOURCE: &str = "https://github.com/masszhou/dsh-agent-mail.git";
const BUILD_PATH: &str = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin";

fn git(dir: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("/usr/bin/git")
        .current_dir(dir)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", dir)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("LC_ALL", "C")
        .args([
            "-c",
            "credential.helper=",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "protocol.allow=never",
            "-c",
            "protocol.https.allow=always",
            "-c",
            "http.followRedirects=false",
            "-c",
            "http.lowSpeedLimit=128",
            "-c",
            "http.lowSpeedTime=45",
            "-c",
            "fetch.fsckObjects=true",
        ])
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    ensure!(
        output.status.success() && output.stdout.len() <= 16 * 1024 * 1024,
        "Release fetch failed. Current installation unchanged."
    );
    Ok(output.stdout)
}

fn indexed(index: &Value) -> Result<(&str, &str)> {
    ensure!(index["format"] == 1, "Unknown index format");
    let mut entries = index["plugins"]
        .as_array()
        .context("Missing plugins")?
        .iter()
        .filter(|item| item["name"] == "dsh-agent-mail");
    let item = entries.next().context("No indexed release")?;
    ensure!(entries.next().is_none(), "Ambiguous release pin");
    let list = item["versions"].as_array().context("Missing versions")?;
    ensure!(list.len() == 1, "Expected a single release pin");
    let version = crate::string(&list[0], "version")?;
    let source = &list[0]["source"];
    let pin = crate::string(source, "commit")?;
    ensure!(
        crate::hex_id(pin, 40) && *source == json!({"type":"git","url":SOURCE,"commit":pin}),
        "Unknown release origin"
    );
    ensure!(
        install::version_tuple(version)? >= install::version_tuple(VERSION)?,
        "Index version is older than installed Host"
    );
    Ok((version, pin))
}

fn safe_tree(raw: &[u8]) -> Result<()> {
    let mut size = 0u64;
    let mut paths = BTreeSet::new();
    for row in std::str::from_utf8(raw)?.split_terminator('\0') {
        let (meta, path) = row.split_once('\t').context("Invalid source tree")?;
        let parts = meta.split_whitespace().collect::<Vec<_>>();
        ensure!(
            matches!(parts.as_slice(), ["100644" | "100755", "blob", _, _])
                && crate::hex_id(parts[2], 40),
            "Only regular files are accepted in a Host source release"
        );
        let bytes = parts[3].parse::<u64>()?;
        size = size.checked_add(bytes).context("Source size overflow")?;
        ensure!(
            paths.len() < 4096
                && size <= 64 * 1024 * 1024
                && bytes <= 16 * 1024 * 1024
                && path.len() <= 512,
            "Release too large"
        );
        ensure!(
            !path.chars().any(|c| c.is_control())
                && !path.contains('\\')
                && path
                    .split('/')
                    .all(|c| !matches!(c, "" | "." | "..") && !c.eq_ignore_ascii_case(".git"))
                && paths.insert(path.to_lowercase()),
            "Non-canonical source path"
        );
    }
    for p in [
        "cargo.toml",
        "cargo.lock",
        "macos/build.sh",
        "src/main.rs",
        "package.json",
    ] {
        ensure!(paths.contains(p), "Incomplete source release")
    }
    Ok(())
}

pub(super) fn run(root: &Path) -> Result<()> {
    inspect(root)?;
    install::verify_installed(root)?;
    let installed = install::installed_info(root)?;
    let scratch = crate::scratch()?;
    let dir = scratch.path();
    git(dir, &["init", "--quiet"])?;
    git(
        dir,
        &[
            "fetch",
            "--quiet",
            "--depth=1",
            "--no-tags",
            INDEX,
            "refs/heads/main",
        ],
    )?;
    let index = crate::decode(&git(dir, &["show", "FETCH_HEAD:index.json"])?)?;
    let (version, pin) = indexed(&index)?;
    if version == VERSION {
        ensure!(
            installed["commit"].is_null() || installed["commit"] == pin,
            "Index changed an existing version pin"
        );
        println!("Agent Mail {VERSION} is up to date. No restart needed.");
        return Ok(());
    }
    println!("Building Agent Mail {version} from the configured public index.");
    git(
        dir,
        &["fetch", "--quiet", "--depth=1", "--no-tags", SOURCE, pin],
    )?;
    ensure!(
        String::from_utf8(git(dir, &["rev-parse", "FETCH_HEAD"])?)?.trim() == pin,
        "Release pin mismatch"
    );
    safe_tree(&git(dir, &["ls-tree", "-r", "-l", "-z", pin])?)?;
    let pkg = crate::decode(&git(dir, &["show", &format!("{pin}:package.json")])?)?;
    ensure!(
        pkg["name"] == "dsh-agent-mail" && pkg["version"] == version,
        "Indexed package mismatch"
    );
    git(dir, &["checkout", "--quiet", "--detach", pin])?;
    // The operator trusts this release source. No op tokens, proxy credentials,
    // shell startup scripts, profile config, or Git credentials enter the build.
    let mut build = Command::new("/bin/bash");
    let destination = dir.join("dist");
    build
        .current_dir(dir)
        .arg("macos/build.sh")
        .arg(&destination)
        .env_clear()
        .env("HOME", dir)
        .env("TMPDIR", dir)
        .env("PATH", BUILD_PATH)
        .env("LANG", "en_US.UTF-8")
        .env("AGENT_MAIL_COMMIT", pin)
        .stdin(Stdio::null());
    if let Some(identity) = std::env::var_os("AGENT_MAIL_SIGN_IDENTITY") {
        build.env("AGENT_MAIL_SIGN_IDENTITY", identity);
    }
    ensure!(
        build.status()?.success(),
        "Build failed. Running installation unchanged."
    );
    let app = destination.join("Agent Mail.app");
    install::check_app(&app, version)?;
    ensure!(
        install::bundle_info(&app, "AgentMailCommit")? == pin,
        "Release lost the indexed source pin"
    );
    let helper = app.join("Contents/Helpers/agent-mail");
    let outcome = Command::new(helper)
        .arg("--root")
        .arg(root)
        .arg("upgrade")
        .arg("--app")
        .arg(&app)
        .stdin(Stdio::null())
        .status()?;
    ensure!(
        outcome.success(),
        "Upgrade did not complete. Review the installer report."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_inconsistent_release_pins() -> Result<()> {
        let mut i = json!({"format":1,"plugins":[{"name":"dsh-agent-mail","versions":[
            {"version":VERSION,"source":{"type":"git","url":SOURCE,"commit":"a".repeat(40)}}]}]});
        assert_eq!(indexed(&i)?.0, VERSION);
        i["plugins"][0]["versions"][0]["source"]["url"] = json!("file:///untrusted");
        assert!(indexed(&i).is_err());
        i["plugins"][0]["versions"][0]["source"]["url"] = json!(SOURCE);
        i["plugins"][0]["versions"][0]["version"] = json!("0.0.0");
        assert!(indexed(&i).is_err());
        i["plugins"][0]["versions"][0]["version"] = json!(VERSION);
        i["plugins"][0]["versions"][0]["source"]["commit"] = json!("main");
        assert!(indexed(&i).is_err());
        Ok(())
    }
    #[test]
    fn accepts_only_bounded_regular_source_files() -> Result<()> {
        let entry = |path: &str| format!("100644 blob {}  100\t{path}\0", "1".repeat(40));
        let tree = [
            "Cargo.toml",
            "Cargo.lock",
            "macos/build.sh",
            "src/main.rs",
            "package.json",
        ]
        .map(entry)
        .join("");
        safe_tree(tree.as_bytes())?;
        for name in [
            "../escape",
            "x/../../a",
            "a/.Git/config",
            "CARGO.toml",
            "other\nfile",
            "/tmp/path",
        ] {
            assert!(safe_tree(format!("{tree}{}", entry(name)).as_bytes()).is_err())
        }
        assert!(safe_tree(tree.replace("100644", "120000").as_bytes()).is_err());
        Ok(())
    }
}
