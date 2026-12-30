//! Obtain the exact committed tree without checkout filters, project hooks or user config.
//! Re-hash raw Git objects; write only that commit's reachable tree into the temporary checkout.
use crate::*;
use flate2::{write::ZlibEncoder, Compression};
use grants::Files;
use serde_json::json;
use sha1::Sha1;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::Command;
const M: usize = 1024 * 1024;
static REMOTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:https://github\.com/|git@github\.com:)[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}\.git$").unwrap()
});
pub fn validate(c: &Value) -> Result<()> {
    let repo = string(c, "repository")?;
    let refname = string(c, "ref")?;
    ensure!(repo.len() <= 1024 && !repo.chars().any(char::is_control));
    if REMOTE.is_match(repo) {
        ensure!(!repo.contains("..") && !repo.ends_with("/.git") && c.get("tracking").is_none());
    } else {
        ensure!(
            repo.starts_with('/')
                && repo.len() > 1
                && !repo[1..].split('/').any(|p| matches!(p, "" | "." | ".."))
                && c.get("tracking").is_none_or(|v| v == "origin")
        );
    }
    ensure!(
        Regex::new(r"^refs/heads/[A-Za-z0-9_][A-Za-z0-9._/-]{0,199}$")?.is_match(refname)
            && !refname.contains("..")
            && refname.split('/').all(|s| !s.is_empty()
                && !s.starts_with('.')
                && !s.ends_with('.')
                && !s.ends_with(".lock"))
    );
    Ok(())
}
pub fn check_blob(name: &str, data: &[u8]) -> Result<()> {
    use regex::bytes::Regex as Re;
    static KEY: LazyLock<Re> = LazyLock::new(|| {
        Re::new(r"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY-----[ \t]*(?:\r?\n|\\n|$)|\b(?:gh[pousr]_|github_pat_|sk-|glpat-|xox[baprs]-|npm_|pypi-)[A-Za-z0-9_-]{16,}|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}").unwrap()
    });
    static ASSIGN: LazyLock<Re> = LazyLock::new(|| {
        Re::new(r#"(?im)(?:^|[ \t{,;])["']?(?:password|api[_-]?key|(?:access|refresh)[_-]?token|client[_-]?secret|_authToken)["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9._~+/-]+)|\bbearer[ \t]+([A-Za-z0-9._~+/-]{16,})"#).unwrap()
    });
    static AUTH: LazyLock<Re> = LazyLock::new(|| {
        Re::new(r"://[^/\s:]{0,128}:([^/\s@]{1,512})@(\[[a-fA-F0-9:]+\]|[A-Za-z0-9.-]{1,253})")
            .unwrap()
    });
    ensure!(
        !data.starts_with(b"version https://git-lfs.github.com/spec/v1") && !KEY.is_match(data),
        "UNSUITABLE_BLOB"
    );
    let opaque = |b: &[u8]| {
        b.len() >= 20
            && ((b.len() >= 24 && b.iter().all(u8::is_ascii_hexdigit))
                || (b.iter().any(u8::is_ascii_uppercase)
                    && b.iter().any(u8::is_ascii_lowercase)
                    && b.iter().any(u8::is_ascii_digit)))
    };
    let name = name.to_lowercase();
    let cfg = name
        .rsplit('/')
        .next()
        .is_some_and(|s| s.starts_with(".env."))
        || [
            ".json",
            ".ini",
            ".toml",
            ".yml",
            ".yaml",
            ".cfg",
            ".conf",
            ".properties",
        ]
        .iter()
        .any(|e| name.ends_with(e));
    for cap in ASSIGN.captures_iter(data) {
        ensure!(
            !cfg && !opaque(cap.get(1).or_else(|| cap.get(2)).unwrap().as_bytes()),
            "SENSITIVE_BLOB"
        );
    }
    for cap in AUTH.captures_iter(data) {
        let h = std::str::from_utf8(&cap[2])?.to_ascii_lowercase();
        let local = h
            .trim_matches(['[', ']'])
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or_else(|_| {
                h == "[::1]"
                    || !h.contains('.')
                    || [
                        "localhost",
                        "invalid",
                        "example",
                        "test",
                        "example.org",
                        "example.net",
                        "example.com",
                    ]
                    .iter()
                    .any(|s| h == *s || h.ends_with(&format!(".{s}")))
            });
        ensure!(local && !opaque(&cap[1]), "SENSITIVE_URL");
    }
    Ok(())
}
pub(crate) fn path_ok(s: &str) -> bool {
    if s.len() > 512
        || s.split('/').count() > 32
        || s.contains(['\\', ':'])
        || !valid_text(s)
        || !grants::printable(s)
        || s.chars().any(char::is_control)
    {
        return false;
    }
    for n in s.split('/') {
        let l = n.to_lowercase();
        if n.is_empty()
            || n.len() > 255
            || n != n.trim()
            || n.ends_with('.')
            || matches!(
                l.as_str(),
                ".git"
                    | ".netrc"
                    | ".git-credentials"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
                    | ".codex"
                    | "id_rsa"
                    | "id_ed25519"
                    | "auth.json"
                    | "credentials.json"
                    | "credentials"
            )
            || [".key", ".p12", ".pfx", ".jks"]
                .iter()
                .any(|s| l.ends_with(s))
        {
            return false;
        }
        if (l == ".env" || l.starts_with(".env."))
            && ![".example", ".sample", ".template", ".dist"]
                .iter()
                .any(|s| l.ends_with(s))
        {
            return false;
        }
    }
    true
}
fn owned(p: &Path, dir: bool) -> Result<()> {
    let m = p.symlink_metadata()?;
    ensure!(
        m.uid() == unsafe { libc::getuid() }
            && m.mode() & 0o022 == 0
            && if dir { m.is_dir() } else { m.is_file() },
        "UNTRUSTED_GIT_PATH"
    );
    Ok(())
}
fn init_repo(view: &Path) -> Result<()> {
    mkdir(view)?;
    mkdir(&view.join("objects/pack"))?;
    mkdir(&view.join("refs/heads"))?;
    put(&view.join("HEAD"), b"ref: refs/heads/unused\n")?;
    Ok(())
}
fn local(
    view: &Path,
    source: &Path,
    r: &str,
    poll: &mut dyn FnMut() -> Result<()>,
) -> Result<String> {
    ensure!(source.canonicalize()? == source);
    owned(source, true)?;
    let root = if source.join(".git").symlink_metadata().is_ok() {
        source.join(".git")
    } else {
        source.to_owned()
    };
    owned(&root, true)?;
    let objects = root.join("objects");
    owned(&objects, true)?;
    for item in [
        "commondir",
        "objects/info/alternates",
        "objects/info/http-alternates",
    ] {
        ensure!(
            root.join(item).symlink_metadata().is_err(),
            "LINKED_REPOSITORY"
        );
    }
    let packed = Regex::new(r"^pack-[0-9a-f]{40}\.(?:idx|pack)$")?;
    for d in fs::read_dir(&objects)? {
        let d = d?;
        let name = d.file_name().to_string_lossy().to_string();
        let path = d.path();
        poll()?;
        if hex_id(&name, 2) {
            owned(&path, true)?;
            for entry in fs::read_dir(&path)? {
                let entry = entry?;
                if hex_id(&entry.file_name().to_string_lossy(), 38) {
                    owned(&entry.path(), false)?;
                }
            }
            std::os::unix::fs::symlink(&path, view.join("objects").join(&name))?;
        } else if name == "pack" {
            owned(&path, true)?;
            for entry in fs::read_dir(path)? {
                let e = entry?;
                if packed.is_match(&e.file_name().to_string_lossy()) {
                    owned(&e.path(), false)?;
                    std::os::unix::fs::symlink(
                        e.path(),
                        view.join("objects/pack").join(e.file_name()),
                    )?;
                }
            }
        }
    }
    let file = root.join(r);
    if file.try_exists()? {
        ensure!(file.canonicalize()? == file);
        owned(&file, false)?;
        return Ok(std::str::from_utf8(&read_file(&file, 64)?)?
            .trim_end_matches('\n')
            .to_string());
    }
    let file = root.join("packed-refs");
    owned(&file, false)?;
    let bytes = read_file(&file, 4 * M)?;
    let mut tips = std::str::from_utf8(&bytes)?
        .lines()
        .filter_map(|line| line.split_once(' '))
        .filter_map(|(id, name)| (name == r).then_some(id));
    let id = tips.next().context("MISSING_REF")?;
    ensure!(tips.next().is_none());
    Ok(id.to_string())
}
fn git(
    view: &Path,
    args: &[&str],
    input: &[u8],
    limit: usize,
    remote: Option<&str>,
    poll: &mut dyn FnMut() -> Result<()>,
) -> Result<Vec<u8>> {
    let mut cmd = git_command(
        view,
        args,
        remote,
        std::env::var("SSH_AUTH_SOCK").ok().as_deref(),
    )?;
    let (code, data) = child::capture(&mut cmd, input, limit, 120, &mut || {
        poll()?;
        if remote.is_some() {
            let mut sum = 0u64;
            for f in fs::read_dir(view.join("objects/pack"))? {
                if let Ok(m) = f?.metadata() {
                    sum = sum.saturating_add(m.len());
                    ensure!(sum <= 512 * 1024 * 1024, "PACK_LIMIT");
                }
            }
        }
        Ok(())
    })?;
    ensure!(code == 0, "GIT_COMMAND_FAILED");
    Ok(data)
}
fn git_command(
    view: &Path,
    args: &[&str],
    remote: Option<&str>,
    ssh_socket: Option<&str>,
) -> Result<Command> {
    let mut cmd = Command::new("/usr/bin/git");
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", view)
        .env("XDG_CONFIG_HOME", view)
        .env("TMPDIR", view)
        .env("LC_ALL", "C")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/usr/bin/false")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_ALLOW_PROTOCOL", "")
        .current_dir(view)
        .arg(format!("--git-dir={}", view.display()))
        .args([
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "credential.helper=",
            "-c",
            "http.followRedirects=false",
            "-c",
            "gc.auto=0",
            "-c",
            "fetch.fsckObjects=true",
            "-c",
            "core.precomposeUnicode=false",
        ])
        .args(args);
    if let Some(repo) = remote {
        ensure!(args.first() == Some(&"fetch") && REMOTE.is_match(repo));
        if repo.starts_with("git@") {
            let sock = ssh_socket.context("SSH_UNAVAILABLE")?;
            ensure!(Path::new(sock).is_absolute());
            cmd.env("GIT_ALLOW_PROTOCOL","ssh").env("GIT_SSH_VARIANT","ssh").env("SSH_AUTH_SOCK",sock).env("SSH_ASKPASS_REQUIRE","never")
   .env("GIT_SSH_COMMAND","/usr/bin/ssh -F /dev/null -oBatchMode=yes -oStrictHostKeyChecking=yes -oUpdateHostKeys=no -oClearAllForwardings=yes -oConnectTimeout=12 -oIdentityFile=none -oForwardAgent=no -oForwardX11=no -oPreferredAuthentications=publickey -oRequestTTY=no");
        } else {
            cmd.env("GIT_ALLOW_PROTOCOL", "https");
        }
    }
    Ok(cmd)
}
fn object(git: &Path, oid: &str, kind: &str, b: &[u8]) -> Result<()> {
    let h = format!("{kind} {}\0", b.len());
    let mut digest = Sha1::new();
    digest.update(h.as_bytes());
    digest.update(b);
    ensure!(hex::encode(digest.finalize()) == oid, "OBJECT_MISMATCH");
    let dir = git.join("objects").join(&oid[..2]);
    mkdir(&dir)?;
    let p = dir.join(&oid[2..]);
    if !p.try_exists()? {
        let mut writer = ZlibEncoder::new(
            OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(p)?,
            Compression::fast(),
        );
        writer.write_all(h.as_bytes())?;
        writer.write_all(b)?;
        writer.finish()?;
    }
    Ok(())
}
fn tree(
    view: &Path,
    dest: &Path,
    commit: &str,
    branch: &str,
    poll: &mut dyn FnMut() -> Result<()>,
) -> Result<(Files, Value)> {
    ensure!(
        hex_id(commit, 40)
            && matches!(dest.symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "CHECKOUT_EXISTS"
    );
    let published = dest;
    let parent = published.parent().context("CHECKOUT_PARENT")?;
    private(parent)?;
    let stage = tempfile::Builder::new().tempdir_in(parent)?;
    let path = stage.path().join("tree");
    let dest = &path;
    mkdir(dest)?;
    let target = dest.join(".git");
    init_repo(&target)?;
    let body = git(
        view,
        &["cat-file", "commit", commit],
        &[],
        4 * M,
        None,
        poll,
    )?;
    let id = std::str::from_utf8(body.split(|&v| v == b'\n').next().context("COMMIT")?)?
        .strip_prefix("tree ")
        .context("TREE")?;
    ensure!(hex_id(id, 40));
    check_blob("commit", &body)?;
    object(&target, commit, "commit", &body)?;
    let entries = git(
        view,
        &["ls-tree", "-r", "-t", "-l", "-z", id],
        &[],
        16 * M,
        None,
        poll,
    )?;
    let mut trees = BTreeMap::new();
    trees.insert(String::new(), (id.to_string(), Vec::<u8>::new()));
    let mut names = BTreeSet::new();
    let mut modes = vec![];
    let mut blobs = vec![];
    let mut size = 0usize;
    let mut input = vec![];
    for line in entries.split(|&b| b == 0).filter(|e| !e.is_empty()) {
        let (header, name) = std::str::from_utf8(line)?
            .split_once('\t')
            .context("TREE_LINE")?;
        ensure!(
            path_ok(name) && names.insert(grants::path_key(name)) && names.len() <= 20_000,
            "UNSUITABLE_PATH"
        );
        let h: Vec<_> = header.split_whitespace().collect();
        ensure!(h.len() == 4 && hex_id(h[2], 40));
        let (parent, filename) = name.rsplit_once('/').unwrap_or(("", name));
        let (_, bytes) = trees.get_mut(parent).context("TREE_PARENT")?;
        bytes
            .extend_from_slice(format!("{} {filename}\0", h[0].trim_start_matches('0')).as_bytes());
        bytes.extend(hex::decode(h[2])?);
        if h[0] == "040000" && h[1] == "tree" {
            trees.insert(name.to_owned(), (h[2].to_owned(), vec![]));
            continue;
        }
        ensure!(
            h[1] == "blob" && matches!(h[0], "100644" | "100755"),
            "UNSUPPORTED_FILE_TYPE"
        );
        let n = h[3].parse::<usize>()?;
        ensure!(n <= 16 * M);
        size += n;
        ensure!(size <= 100 * M);
        if h[0] == "100755" {
            modes.push(name.to_owned())
        }
        blobs.push((name.to_owned(), h[2].to_owned(), n));
        input.extend_from_slice(h[2].as_bytes());
        input.push(b'\n');
    }
    for (oid, raw) in trees.values() {
        ensure!(!raw.is_empty(), "INCOMPLETE_TREE");
        object(&target, oid, "tree", raw)?;
    }
    let raw = git(
        view,
        &["cat-file", "--batch"],
        &input,
        size + blobs.len() * 100,
        None,
        poll,
    )?;
    let mut rest = raw.as_slice();
    let mut files = Files::new();
    for (i, (name, oid, n)) in blobs.into_iter().enumerate() {
        if i % 64 == 0 {
            poll()?
        }
        let header = format!("{oid} blob {n}\n");
        rest = rest
            .strip_prefix(header.as_bytes())
            .context("OBJECT_HEADER")?;
        ensure!(rest.len() > n && rest[n] == b'\n', "TRUNCATED_BLOB");
        let bytes = &rest[..n];
        check_blob(&name, bytes)?;
        object(&target, &oid, "blob", bytes)?;
        files.insert(name, bytes.to_owned());
        rest = &rest[n + 1..];
    }
    ensure!(rest.is_empty());
    put(&target.join("HEAD"), format!("{commit}\n").as_bytes())?;
    // A detached checkout contains precisely this tree. Stop traversals at its commit.
    if body
        .split(|&v| v == b'\n')
        .take_while(|line| !line.is_empty())
        .any(|line| line.starts_with(b"parent "))
    {
        put(&target.join("shallow"), format!("{commit}\n").as_bytes())?;
    }
    git(
        &target,
        &["--work-tree=..", "read-tree", "HEAD"],
        &[],
        4096,
        None,
        poll,
    )?;
    let meta = json!({"revision":commit,"tree":id,"ref":branch,"files":files.len(),"bytes":size,"executable":modes});
    grants::stage(dest, &files, &meta)?;
    poll()?;
    ensure!(
        matches!(published.symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
        "CHECKOUT_EXISTS"
    );
    fs::rename(dest, published)?;
    Ok((files, meta))
}
pub fn acquire(
    c: &Value,
    pin: Option<&str>,
    dest: &Path,
    cache: Option<&Path>,
    poll: &mut dyn FnMut() -> Result<()>,
) -> Result<(Files, Value)> {
    validate(c)?;
    let repo = string(c, "repository")?;
    let branch = string(c, "ref")?;
    if let Some(rev) = pin {
        ensure!(hex_id(rev, 40));
    }
    if let Some(path) = cache.filter(|p| p.exists()) {
        private(path)?;
        return tree(path, dest, pin.context("MISSING_PIN")?, branch, poll);
    }
    let temp = scratch()?;
    let view = temp.path();
    init_repo(view)?;
    let tip = if REMOTE.is_match(repo) {
        let refspec = format!("{branch}:refs/heads/source");
        let mut args = vec![
            "fetch",
            "--quiet",
            "--no-tags",
            "--no-recurse-submodules",
            "--no-auto-maintenance",
            "--no-write-fetch-head",
        ];
        if pin.is_none() {
            args.push("--depth=1");
        }
        args.extend([repo, &refspec]);
        git(view, &args, &[], 8192, Some(repo), poll)?;
        String::from_utf8(git(
            view,
            &["rev-parse", "--verify", "refs/heads/source"],
            &[],
            128,
            None,
            poll,
        )?)?
        .trim()
        .to_owned()
    } else {
        let localref = if c.get("tracking").is_some() {
            branch.replacen("refs/heads/", "refs/remotes/origin/", 1)
        } else {
            branch.to_owned()
        };
        local(view, Path::new(repo), &localref, poll)?
    };
    ensure!(hex_id(&tip, 40), "BAD_TIP");
    let rev = pin.unwrap_or(&tip);
    if rev != tip {
        git(
            view,
            &["merge-base", "--is-ancestor", rev, &tip],
            &[],
            128,
            None,
            poll,
        )?;
    }
    let out = tree(view, dest, rev, branch, poll)?;
    if let Some(path) = cache {
        let parent = path.parent().context("CACHE_PARENT")?;
        private(parent)?;
        let t = tempfile::Builder::new().tempdir_in(parent)?;
        clone_cache(&dest.join(".git"), &t.path().join("source"))?;
        fs::rename(t.path().join("source"), path)?;
    }
    Ok(out)
}
fn clone_cache(src: &Path, dst: &Path) -> Result<()> {
    mkdir(dst)?;
    for e in fs::read_dir(src)? {
        let f = e?;
        let p = f.path();
        let target: PathBuf = dst.join(f.file_name());
        let ft = f.file_type()?;
        if ft.is_dir() {
            clone_cache(&p, &target)?;
        } else {
            ensure!(ft.is_file());
            fs::copy(p, target)?;
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    mod cases;
    #[test]
    fn complete_tree_and_cached_pin() -> Result<()> {
        let tmp = scratch()?;
        let project = tmp.path().join("source");
        mkdir(&project)?;
        let cmd = |args: &[&str]| -> Result<String> {
            let output = Command::new("/usr/bin/git")
                .current_dir(&project)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", tmp.path())
                .args([
                    "-c",
                    "user.name=Test",
                    "-c",
                    "user.email=test@example.invalid",
                    "-c",
                    "core.hooksPath=/dev/null",
                ])
                .args(args)
                .output()?;
            ensure!(output.status.success());
            Ok(String::from_utf8(output.stdout)?.trim().to_owned())
        };
        cmd(&["init", "-b", "main"])?;
        mkdir(&project.join("nested"))?;
        put(&project.join("nested/原文"), b"\0\xff")?;
        put(&project.join(".hidden"), b"")?;
        cmd(&["add", "."])?;
        cmd(&["commit", "-m", "fixture"])?;
        let rev = cmd(&["rev-parse", "HEAD"])?;
        let id = cmd(&["rev-parse", "HEAD^{tree}"])?;
        let config = json!({"repository":project,"ref":"refs/heads/main"});
        let cache = tmp.path().join("cache");
        let (files, m) = acquire(
            &config,
            Some(&rev),
            &tmp.path().join("copy"),
            Some(&cache),
            &mut || Ok(()),
        )?;
        assert_eq!(files.len(), 2);
        assert_eq!(m["tree"], id);
        assert_eq!(files["nested/原文"], b"\0\xff");
        assert_eq!(files[".hidden"].len(), 0);
        fs::rename(project, tmp.path().join("unavailable"))?;
        assert_eq!(
            files,
            acquire(
                &config,
                Some(&rev),
                &tmp.path().join("resume"),
                Some(&cache),
                &mut || Ok(())
            )?
            .0
        );
        Ok(())
    }
    #[test]
    fn no_silent_omissions() {
        for n in [
            ".git/config",
            ".env",
            "x/id_ed25519",
            "../x",
            "a\\b",
            "x/./a",
        ] {
            assert!(!path_ok(n));
        }
        assert!(check_blob("app.ts", b"version https://git-lfs.github.com/spec/v1\n").is_err());
        assert!(check_blob("config.ini", b"password=test").is_err());
    }
}
