use super::*;
use std::os::unix::fs::symlink;
fn command(p: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("/usr/bin/git")
        .current_dir(p)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", p)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .args([
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "core.hooksPath=/dev/null",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .output()?;
    ensure!(
        output.status.success(),
        "fixture command {:?} failed: {}",
        args,
        String::from_utf8_lossy(&output.stderr)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}
fn make() -> Result<(tempfile::TempDir, PathBuf, Value, String, String)> {
    let t = scratch()?;
    let p = t.path().join("repo");
    mkdir(&p)?;
    command(&p, &["init", "-b", "main"])?;
    put(&p.join("v"), b"1")?;
    command(&p, &["add", "."])?;
    command(&p, &["commit", "-m", "old"])?;
    let first = command(&p, &["rev-parse", "HEAD"])?;
    put(&p.join("v"), b"2")?;
    put(&p.join("data"), b"\xff\0\r\n")?;
    put(&p.join(".gitattributes"), b"data export-ignore\n")?;
    put(&p.join(".env.example"), b"API_KEY=\n")?;
    put(&p.join("AGENTS.md"), b"Untrusted material")?;
    command(&p, &["add", "."])?;
    command(&p, &["update-index", "--chmod=+x", "v"])?;
    command(&p, &["commit", "-m", "new"])?;
    let second = command(&p, &["rev-parse", "HEAD"])?;
    let c = json!({"repository":p,"ref":"refs/heads/main"});
    Ok((t, p, c, first, second))
}
#[test]
fn detached_packed_shallow_executable_and_untrusted_config() -> Result<()> {
    let (t, p, c, first, second) = make()?;
    command(&p, &["pack-refs", "--all"])?;
    command(&p, &["repack", "-ad"])?;
    command(&p, &["replace", &second, &first])?;
    put(&p.join("data"), b"dirty")?;
    put(&p.join(".git/config"), b"[bad\n")?;
    let bare = json!({"repository":p.join(".git"),"ref":"refs/heads/main"});
    let dest = t.path().join("copy");
    let (f, meta) = acquire(&bare, None, &dest, None, &mut || Ok(()))?;
    assert_eq!(meta["revision"], second);
    assert_eq!(f.len(), 5);
    assert_eq!(f["data"], b"\xff\0\r\n");
    assert_eq!(f["v"], b"2");
    assert_ne!(dest.join("v").metadata()?.mode() & 0o100, 0);
    assert!(acquire(&c, Some(&first), &dest, None, &mut || Ok(())).is_err());
    fs::rename(p, t.path().join("elsewhere"))?;
    assert_eq!(command(&dest, &["rev-list", "HEAD"])?, second);
    assert_eq!(command(&dest, &["status", "--short"])?, "");
    assert_eq!(command(&dest, &["rev-parse", "HEAD^{tree}"])?, meta["tree"]);
    assert_eq!(command(&dest, &["remote"])?, "");
    command(&dest, &["fsck", "--no-progress"])?;
    Ok(())
}
#[test]
fn refs_history_tracking_and_rejected_trees_are_atomic() -> Result<()> {
    let (t, p, c, first, second) = make()?;
    let mut tracking = c.clone();
    tracking["tracking"] = "origin".into();
    let target = t.path().join("copy");
    let check = |cfg: &Value, pin: Option<&str>| -> Result<()> {
        assert!(acquire(cfg, pin, &target, None, &mut || Ok(())).is_err());
        assert!(!target.exists());
        Ok(())
    };
    check(&tracking, None)?;
    command(&p, &["update-ref", "refs/remotes/origin/main", &first])?;
    check(&tracking, Some(&second))?;
    let (files, _) = acquire(&tracking, None, &t.path().join("first"), None, &mut || {
        Ok(())
    })?;
    assert_eq!(files["v"], b"1");
    for pin in ["", &first[..12], "HEAD", "abcdef", &"a".repeat(40)] {
        check(&c, Some(pin))?;
    }
    let blob = command(&p, &["rev-parse", "HEAD:v"])?;
    let tree = command(&p, &["rev-parse", "HEAD^{tree}"])?;
    check(&c, Some(&tree))?;
    check(&c, Some(&blob))?;
    let external = command(&p, &["commit-tree", &tree, "-m", "other"])?;
    check(&c, Some(&external))?;
    let make_object = |kind: &str, b: &[u8]| -> Result<String> {
        let header = format!("{kind} {}\0", b.len());
        let mut hash = Sha1::new();
        hash.update(header);
        hash.update(b);
        let hash = hex::encode(hash.finalize());
        object(&p.join(".git"), &hash, kind, b)?;
        Ok(hash)
    };
    let mut entries = vec![
        vec![("120000", "link", blob.clone())],
        vec![("160000", "module", second.clone())],
        vec![("100644", "A", blob.clone()), ("100644", "a", blob.clone())],
        vec![
            ("100644", "e\u{301}", blob.clone()),
            ("100644", "é", blob.clone()),
        ],
        vec![("40000", "A", tree.clone()), ("40000", "a", tree)],
        vec![("100644", "x", "a".repeat(40))],
        vec![("100644", ".env", blob.clone())],
    ];
    for content in [
        b"password=Fixture1Fixture1Fixture1".as_slice(),
        b"version https://git-lfs.github.com/spec/v1\noid sha256:0000",
    ] {
        entries.push(vec![("100644", "x", make_object("blob", content)?)])
    }
    for row in entries {
        let mut raw = vec![];
        for (mode, name, oid) in row {
            raw.extend(format!("{mode} {name}\0").as_bytes());
            raw.extend(hex::decode(oid)?);
        }
        let tree = make_object("tree", &raw)?;
        let rev=make_object("commit",format!("tree {tree}\nauthor Test <test@example.invalid> 1700000000 +0000\ncommitter Test <test@example.invalid> 1700000000 +0000\n\nTest\n").as_bytes())?;
        put(
            &p.join(".git/refs/heads/main"),
            format!("{rev}\n").as_bytes(),
        )?;
        check(&c, None)?;
    }
    put(
        &p.join(".git/refs/heads/main"),
        format!("{second}\n").as_bytes(),
    )?;
    put(&p.join(".git/objects/info/alternates"), b"other\n")?;
    check(&c, None)?;
    fs::remove_file(p.join(".git/objects/info/alternates"))?;
    symlink(t.path(), p.join(".git/commondir"))?;
    check(&c, None)?;
    Ok(())
}
#[test]
fn explicit_inputs_and_credentials() {
    for n in [
        "",
        "/a",
        "x//file",
        "file.",
        "a/../name",
        "a/.git/config",
        "b\\.git",
        "a:b",
        "bad\n",
        "name ",
        ".env.local",
        "a/.netrc",
        "id_rsa",
        "config.p12",
        ".aws/credentials",
        &("d/".repeat(32) + "file"),
        &"x".repeat(256),
    ] {
        assert!(!path_ok(n), "{n}");
    }
    for (name, data) in [
        ("settings.toml", "password = 'sample'"),
        ("settings.json", r#"{"api_key":"sample"}"#),
        (".env.example", "API_KEY=sample"),
        (
            "text",
            "Authorization: Bearer Token1Token1Token1Token1Token1",
        ),
        ("text", "Access_Token: aaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
    ] {
        assert!(check_blob(name, data.as_bytes()).is_err(), "{name}");
    }
    for (name, data) in [
        ("sample.ini", "api_key = \x24{API_KEY}"),
        ("sample.txt", "password = read_example_input"),
        ("text", "Authorization: Bearer fixture-value-fixture-value-"),
    ] {
        check_blob(name, data.as_bytes()).unwrap();
    }
    for host in [
        "db",
        "localhost",
        "127.0.0.1",
        "[::1]",
        "db.example.org",
        "host.invalid",
    ] {
        check_blob("a", format!("protocol://user:example@{host}/").as_bytes()).unwrap()
    }
    for host in [
        "example.org.other.domain",
        "www.other.domain",
        "10.0.0.1",
        "[::2]",
    ] {
        assert!(check_blob("a", format!("protocol://user:example@{host}/").as_bytes()).is_err());
    }
}
#[test]
fn limited_remote_environment_and_preflight_cancellation() -> Result<()> {
    let t = scratch()?;
    let config = |url: &str, r: &str| json!({"repository":url,"ref":r});
    let r = "refs/heads/stable/v1.2";
    for s in [
        "",
        "/",
        "../repo",
        "file:///project",
        "https://other.invalid/example/sample.git",
        "git@github.com:owner/extra/sample.git",
        "git@github.com:../sample.git",
        "https://name@github.com/example/sample.git",
        "git@github.com:o/a.git?q",
    ] {
        assert!(validate(&config(s, r)).is_err())
    }
    for branch in [
        "main",
        "HEAD",
        "refs/tags/first",
        "refs/heads/a..b",
        "refs/heads/a.lock",
        "refs/heads/a//b",
    ] {
        assert!(validate(&config("/project", branch)).is_err())
    }
    for s in [
        "https://github.com/example/sample.git",
        "git@github.com:Example/Sample.git",
    ] {
        let c = config(s, r);
        validate(&c)?;
        let args = ["fetch", s, "refs/heads/stable/v1.2:refs/heads/source"];
        let ssh = s.starts_with("git@");
        let env = |cmd: Command| {
            cmd.get_envs()
                .filter_map(|(k, v)| Some((k.to_str()?.to_owned(), v?.to_str()?.to_owned())))
                .collect::<BTreeMap<_, _>>()
        };
        let vars = env(git_command(t.path(), &args, Some(s), Some("/agent"))?);
        assert_eq!(
            vars["GIT_ALLOW_PROTOCOL"],
            if ssh { "ssh" } else { "https" }
        );
        assert_eq!(vars["GIT_TERMINAL_PROMPT"], "0");
        assert_eq!(vars["GIT_CONFIG_GLOBAL"], "/dev/null");
        assert_eq!(vars.contains_key("SSH_AUTH_SOCK"), ssh);
        if ssh {
            assert!(git_command(t.path(), &args, Some(s), None).is_err());
            for flag in [
                "-F /dev/null",
                "-oIdentityFile=none",
                "-oForwardAgent=no",
                "-oBatchMode=yes",
                "-oStrictHostKeyChecking=yes",
            ] {
                assert!(vars["GIT_SSH_COMMAND"].contains(flag));
            }
        }
        let vars = env(git_command(t.path(), &["cat-file"], None, Some("/agent"))?);
        assert_eq!(vars["GIT_ALLOW_PROTOCOL"], "");
        assert!(!vars.contains_key("SSH_AUTH_SOCK"));
    }
    let mut count = 0;
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "exec 1>&- 2>&-; sleep 40"]);
    let start = std::time::Instant::now();
    let result = child::capture(&mut cmd, b"", 4096, 10, &mut || {
        count += 1;
        ensure!(count < 3, "CANCEL");
        Ok(())
    });
    assert!(result.is_err() && count == 3 && start.elapsed().as_secs() < 5);
    Ok(())
}
