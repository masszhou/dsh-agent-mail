//! Standing authorities and inert UTF-8 exports. Only the Host can issue or revoke.
use crate::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use unicode_normalization::UnicodeNormalization;
mod previews;
mod stage;
pub use previews::recover_previews;
pub use stage::stage;
#[cfg(test)]
mod tests;
pub type Files = BTreeMap<String, Vec<u8>>;
pub fn locked(root: &Path) -> Result<File> {
    lock_file(&root.join("private/plans.lock"), true)
}
pub fn trusted_json(p: &Path, limit: usize) -> Result<Value> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(p)?;
    let m = file.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::getuid() }
            && m.mode() & 0o077 == 0
            && m.len() <= limit as u64,
        "INSECURE_CONFIG"
    );
    let mut raw = Vec::new();
    (&file).take(limit as u64 + 1).read_to_end(&mut raw)?;
    let after = file.metadata()?;
    ensure!(
        raw.len() as u64 == m.len()
            && m.modified()? == after.modified()?
            && m.ctime() == after.ctime()
            && m.ctime_nsec() == after.ctime_nsec(),
        "CHANGED_CONFIG"
    );
    decode(&raw)
}
pub fn validate(c: &Value, route: &Value) -> Result<()> {
    let target_id = string(c, "target")?;
    let runtime = string(c, "runtime")?;
    let brief = string(c, "brief")?;
    ensure!(
        target(target_id)
            && target(string(c, "project")?)
            && route["targets"].get(target_id).is_none()
    );
    let production = c.get("production").is_some();
    ensure!(
        matches!(string(c, "scope")?, "inspect" | "deliver")
            && valid_text(brief)
            && brief.len() <= if production { 2048 } else { 1024 }
            && !sensitive(brief)
            && (!production || !consent::sensitive(brief))
    );
    let mut opt = Vec::new();
    match runtime {
        "macos" => {}
        "isolated-linux" => {
            opt.push("image");
            ensure!(hex_id(string(c, "image")?, 64));
        }
        "host-cli" => {
            ensure!(c["input"] == "git" && c["report"] == true);
            if let Some(desktop) = c.get("desktop") {
                opt.push("desktop");
                consent::check_options(desktop)?;
            }
            if c.get("production").is_some() {
                opt.push("production");
                ensure!(
                    c["production"] == true
                        && c.get("desktop").is_some()
                        && c.get("staging").is_none()
                        && c.get("preview_domain").is_none()
                        && c.get("window").is_none()
                        && c.get("preview_driver").is_none()
                );
            }
            if let Some(dom) = c.get("preview_domain") {
                opt.push("preview_domain");
                let d = dom.as_str().context("BAD_DOMAIN")?;
                let label = Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")?;
                ensure!(
                    c["staging"] == true
                        && d.len() <= 220
                        && d.contains('.')
                        && d.split('.').all(|s| label.is_match(s))
                        && !d
                            .rsplit('.')
                            .next()
                            .unwrap()
                            .bytes()
                            .all(|b| b.is_ascii_digit())
                );
                if let Some(w) = c.get("window") {
                    opt.push("window");
                    ensure!(
                        c.get("desktop").is_some()
                            && c.get("preview_driver").is_none()
                            && keys(w, &["minutes", "max_minutes"], &[])
                    );
                    let max = w["max_minutes"].as_i64().context("WINDOW_LIMIT")?;
                    ensure!(
                        (1..=1440).contains(&max)
                            && w["minutes"]
                                .as_i64()
                                .is_some_and(|x| (1..=max).contains(&x))
                    );
                    if c.get("window_brief").is_some() {
                        opt.push("window_brief");
                        let text = string(c, "window_brief")?;
                        ensure!(
                            valid_text(text)
                                && !sensitive(text)
                                && !consent::sensitive(text)
                                && text.len() <= 2048
                        );
                        let mut names = BTreeMap::new();
                        for b in c["desktop"]["bindings"].as_array().context("BINDINGS")? {
                            names.insert(string(b, "alias")?, string(b, "source")?);
                        }
                        let tools = c
                            .get("window_tools")
                            .or(c.get("window_only"))
                            .and_then(Value::as_array);
                        for k in [
                            "window_only",
                            "window_tools",
                            "window_checks",
                            "window_witnesses",
                        ] {
                            if let Some(items) = c.get(k) {
                                let lst = items.as_array().context("WINDOW_TOOL")?;
                                opt.push(k);
                                let mut unique = BTreeSet::new();
                                ensure!(!lst.is_empty() || k == "window_tools");
                                for a in lst {
                                    let alias = a.as_str().context("BAD_ALIAS")?;
                                    ensure!(unique.insert(alias) && names.contains_key(alias));
                                    if matches!(k, "window_checks" | "window_witnesses") {
                                        ensure!(tools.is_some_and(|l| l.contains(a)));
                                    }
                                    if k == "window_checks" {
                                        ensure!(names[alias] == "login");
                                    }
                                }
                            }
                        }
                    }
                }
                if c.get("preview_driver").is_some() {
                    // Keep old records readable for the local migration view. Only native
                    // preview executables participate in discovery, dispatch and recovery.
                    opt.push("preview_driver");
                    let driver = string(c, "preview_driver")?;
                    ensure!(
                        tool_path(driver)
                            && Path::new(driver).extension().is_none_or(|v| v == "py")
                            && string(c, "repository")?.starts_with("https://github.com/")
                    );
                    if let Some(v) = c.get("preview_recovery") {
                        opt.push("preview_recovery");
                        ensure!(v == true);
                    }
                }
            }
            if let Some(v) = c.get("tools") {
                opt.push("tools");
                let list = v.as_array().context("BAD_TOOLS")?;
                ensure!(
                    (1..=12).contains(&list.len())
                        && list.iter().all(|p| p.as_str().is_some_and(tool_path))
                );
            }
        }
        _ => bail!("INVALID_RUNTIME"),
    }
    if let Some(share) = c.get("share") {
        opt.push("share");
        ensure!(share == "cell" && c["scope"] == "deliver");
    }
    if c.get("report").is_some() {
        opt.push("report");
        ensure!(c["report"] == true && runtime != "macos");
    }
    if c.get("staging").is_some() {
        opt.push("staging");
        ensure!(c["staging"] == true && c["report"] == true);
        if c.get("connection").is_some() {
            opt.push("connection");
            ensure!(
                runtime == "isolated-linux"
                    && Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$")?
                        .is_match(string(c, "connection")?)
            );
        }
    }
    if let Some(input) = c.get("input") {
        opt.push("input");
        if input == "git" {
            ensure!(
                c["report"] == true && printable(string(c, "repository")?),
                "GIT_SOURCE_POLICY"
            );
            opt.extend(["repository", "ref", "tracking"]);
            crate::source::validate(c)?;
        } else {
            ensure!(input == "cell");
        }
    }
    ensure!(
        keys(c, &["target", "project", "scope", "runtime", "brief"], &opt),
        "UNKNOWN_GRANT_FIELDS"
    );
    Ok(())
}
pub(crate) fn printable(s: &str) -> bool {
    static HIDDEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\p{C}\p{Z}&&[^ ]]").unwrap());
    !HIDDEN.is_match(s)
}
fn tool_path(s: &str) -> bool {
    s.starts_with('/')
        && Path::new(s).components().count() >= 4
        && !s.split('/').any(|p| p == "..")
        && !s.contains(':')
        && printable(s)
        && valid_text(s)
}
pub fn public(r: &Value) -> Value {
    let mut v = json!({"id":digest(r)});
    let c = &r["config"];
    for k in [
        "target",
        "project",
        "scope",
        "runtime",
        "input",
        "share",
        "ref",
        "report",
        "staging",
        "production",
    ] {
        if let Some(value) = c.get(k) {
            v[k] = value.clone()
        }
    }
    if c.get("preview_domain").is_some() {
        v["remote"] = true.into()
    }
    v
}
fn read_grant(root: &Path, route: &Value, t: &str, path: &Path) -> Result<Value> {
    ensure!(target(t), "GRANT_FORMAT");
    let r = trusted_json(path, 8192).map_err(|e| {
        if e.downcast_ref::<serde_json::Error>().is_some() {
            anyhow::anyhow!("GRANT_FORMAT")
        } else {
            anyhow::anyhow!("GRANT_FILE")
        }
    })?;
    ensure!(
        keys(&r, &["generation", "config"], &[])
            && r["generation"].as_str().is_some_and(|s| hex_id(s, 64)),
        "GRANT_FORMAT"
    );
    let c = &r["config"];
    ensure!(
        c["target"] == t
            && route["targets"].get(t).is_none()
            && !occupied(&root.join("private/plans").join(format!("{t}.json")))?,
        "GRANT_CONFLICT"
    );
    validate(c, route).context("GRANT_POLICY")?;
    Ok(r)
}

/// One malformed file never invalidates another project's ongoing work. The
/// private App receives only a validated target and a stable reason, never a
/// path, a credential reference or a parser's diagnostic.
fn inventory(root: &Path, route: &Value) -> Result<(Value, Vec<Value>)> {
    let mut issues = vec![];
    let mut rows = json!({});
    let dir = root.join("private/grants");
    if !dir.try_exists()? {
        return Ok((rows, issues));
    }
    private(&dir)?;
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().is_none_or(|s| s != "json") {
            continue;
        }
        let t = path
            .file_stem()
            .and_then(|v| v.to_str())
            .filter(|v| target(v))
            .unwrap_or("?");
        match read_grant(root, route, t, &path) {
            Ok(r) => rows[t] = r,
            Err(e) => {
                let reason = e.to_string();
                let code = match reason.as_str() {
                    "GRANT_FORMAT" | "GRANT_CONFLICT" | "GRANT_POLICY" => reason.as_str(),
                    _ => "GRANT_FILE",
                };
                issues.push(json!({"target":t,"code":code}));
            }
        }
    }
    let count = rows.as_object().unwrap().len();
    ensure!(count <= 16 && count + route["targets"].as_object().map_or(0, Map::len) <= 128);
    issues.sort_by(|a, b| a["target"].as_str().cmp(&b["target"].as_str()));
    Ok((rows, issues))
}
pub fn records(root: &Path, route: &Value) -> Result<Value> {
    Ok(inventory(root, route)?.0)
}
pub fn diagnostics(root: &Path, route: &Value) -> Result<Vec<Value>> {
    Ok(inventory(root, route)?.1)
}
fn enabled(mut r: Value) -> Value {
    r.as_object_mut().unwrap().retain(|_, v| {
        v["config"]["preview_driver"]
            .as_str()
            .is_none_or(|p| !p.ends_with(".py"))
    });
    r
}
pub fn active(root: &Path, route: &Value) -> Result<Value> {
    Ok(enabled(records(root, route)?))
}
pub(crate) fn snapshot_records(root: &Path, route: &Value) -> Result<(Value, Value, Vec<Value>)> {
    let (all, issues) = inventory(root, route)?;
    let current = enabled(all.clone());
    Ok((all, current, issues))
}
pub fn project(root: &Path, name: &str) -> Result<PathBuf> {
    ensure!(target(name));
    let dir = root.join("private/projects");
    private(&dir)?;
    let path = dir.join(name);
    private(&path)?;
    Ok(path)
}
pub(crate) fn occupied(p: &Path) -> Result<bool> {
    match p.symlink_metadata() {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
pub(crate) fn slots(root: &Path, kind: &str) -> Result<usize> {
    let dir = root.join("private").join(kind);
    if !occupied(&dir)? {
        return Ok(0);
    }
    private(&dir)?;
    let mut count = 0;
    for f in fs::read_dir(dir)? {
        count += usize::from(f?.path().extension().is_some_and(|s| s == "json"));
    }
    Ok(count)
}
pub fn issue(root: &Path, route: &Value, name: &str) -> Result<Value> {
    ensure!(target(name));
    let intake = root.join("private/approvals");
    private(&intake)?;
    let c = trusted_json(&intake.join(format!("{name}.json")), 8192)?;
    validate(&c, route)?;
    ensure!(
        c["preview_driver"]
            .as_str()
            .is_none_or(|v| !v.ends_with(".py")),
        "TOOL_MIGRATION"
    );
    if c.get("input").is_none() {
        snapshot(&project(root, string(&c, "project")?)?, false)?;
    }
    let _lock = locked(root)?;
    let path = root.join("private/grants");
    mkdir(&path)?;
    let current = records(root, route)?;
    let t = string(&c, "target")?.to_owned();
    if let Some(v) = current.get(&t) {
        ensure!(v["config"] == c, "REVOKE_BEFORE_REPLACING");
        return Ok(public(v));
    }
    let count = slots(root, "grants")?;
    ensure!(
        count < 16
            && count
                + slots(root, "plans")?
                + route["targets"].as_object().context("BAD_ROUTE")?.len()
                < 128,
        "TARGET_LIMIT"
    );
    ensure!(
        !occupied(&path.join(format!("{t}.json")))?
            && !occupied(&root.join("private/plans").join(format!("{t}.json")))?,
        "TARGET_IN_USE"
    );
    if let Some(p) = c["preview_driver"].as_str() {
        let dir = Path::new(p).parent().context("DRIVER_PATH")?;
        for row in current.as_object().unwrap().values() {
            let old = &row["config"];
            if let Some(other) = old["preview_driver"].as_str() {
                if old["preview_recovery"] == true || c["preview_recovery"] == true {
                    let prior = Path::new(other).parent().context("DRIVER_PATH")?;
                    ensure!(
                        prior != dir
                            && !matches!((dir.metadata(),prior.metadata()),(Ok(a),Ok(b))if (a.dev(),a.ino())==(b.dev(),b.ino())),
                        "SHARED_DRIVER"
                    );
                }
            }
        }
    }
    let rec = json!({"config":c,"generation":hex::encode(rand::random::<[u8;32]>())});
    ensure!(rec.to_string().len() <= 8192);
    write_json(&path.join(format!("{t}.json")), &rec)?;
    Ok(public(&rec))
}
pub fn revoke(root: &Path, t: &str, key: &str) -> Result<()> {
    ensure!(target(t) && hex_id(key, 64));
    let _lock = locked(root)?;
    let dir = root.join("private/grants");
    private(&dir)?;
    let path = dir.join(format!("{t}.json"));
    let rec = trusted_json(&path, 8192)?;
    ensure!(
        digest(&rec) == key && rec["config"]["target"] == t,
        "STALE_GRANT"
    );
    if rec["config"]["window"].is_object() {
        let db = db::connect(root)?;
        ensure!(
            windows::outstanding(&db)?.iter().all(|w| w["target"] != t),
            "WINDOW_NOT_CLOSED"
        );
    }
    let mut cleanup = false;
    for b in rec["config"]["desktop"]["bindings"]
        .as_array()
        .into_iter()
        .flatten()
    {
        if b["source"] == "keychain" {
            consent::queue_delete(root, string(b, "reference")?)?;
            cleanup = true;
        }
    }
    let mut cfg = runtime::settings::load(root)?;
    if cfg["projects"]
        .as_object_mut()
        .context("BAD_SETTINGS")?
        .remove(t)
        .is_some()
    {
        runtime::settings::save(root, &cfg)?;
    }
    fs::remove_file(path)?;
    File::open(dir)?.sync_all()?;
    if cleanup && consent::cleanup_keys(root, &json!({"targets":{}})).is_err() {
        eprintln!("Keychain cleanup pending. Open Agent Mail to check.");
    }
    Ok(())
}
pub(crate) fn path_key(name: &str) -> String {
    // Normalize directory prefixes as well as file names. Lowercasing alone
    // misses long s, final sigma, ligatures and multi-code-point equivalents.
    let mut key = String::with_capacity(name.len());
    for c in name.nfd() {
        match c {
            'ı' => key.push(c),
            'ẞ' => key.push_str("ss"),
            _ => key.extend(c.to_uppercase().flat_map(char::to_lowercase)),
        }
    }
    key
}
fn valid_part(part: &str) -> bool {
    static SECRET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:credential|secret|password|\.pem$|\.key$|\.p12$|\.env(?:\.|$)|^id_rsa|^auth\.json$)").unwrap()
    });
    !part.is_empty()
        && !part.starts_with(['.', ' '])
        && !part.ends_with(['.', ' '])
        && printable(part)
        && !part.contains(['\\', ':'])
        && !matches!(
            path_key(part).as_str(),
            "agents.md" | "agents.override.md" | "node_modules"
        )
        && !SECRET.is_match(part)
        && !sensitive(part)
}
fn path_check(name: &str, file: bool, seen: &mut BTreeMap<String, (String, bool)>) -> Result<()> {
    ensure!(
        valid_text(name) && name.len() <= 240 && !sensitive(name) && name.split('/').count() <= 16
    );
    let mut path = String::new();
    for (i, p) in name.split('/').enumerate() {
        ensure!(valid_part(p));
        if i > 0 {
            path.push('/')
        }
        path.push_str(p);
        let normalized = path_key(&path);
        let entry = (path.clone(), file && path == name);
        ensure!(
            seen.entry(normalized).or_insert_with(|| entry.clone()) == &entry,
            "ALIAS_COLLISION"
        );
    }
    Ok(())
}
// A CR is legal only as part of CRLF in an input file. This check never
// changes the bytes used by sensitive(), the manifest, staging or rechecks.
fn valid_file_text(data: &str, output: bool) -> bool {
    if !output && data.contains('\r') {
        return valid_text(&data.replace("\r\n", "\n"));
    }
    valid_text(data)
}
pub fn snapshot(dir: &Path, output: bool) -> Result<Files> {
    // Curated exports must not carry a local profile path or embedded account
    // even in source files; code merely mentioning field names remains valid.
    static PRIVATE_TEXT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
    r"(?i)-----BEGIN [A-Z0-9 -]*PRIVATE KEY|\b(?:sk-|gh[pousr]_|github_pat_)[a-z0-9_-]{16,}|://[^/\s]+:[^/\s]+@|/Users/").unwrap()
    });
    private(dir)?;
    ensure!(dir.canonicalize()? == dir);
    let mut remaining = if output { 2 } else { 32 } * 1024 * 1024;
    let mut seen = BTreeMap::new();
    let mut files = BTreeMap::new();
    let mut dirs = vec![dir.to_owned()];
    while let Some(d) = dirs.pop() {
        for entry in fs::read_dir(d)? {
            let path = entry?.path();
            let meta = path.symlink_metadata()?;
            let rel = path.strip_prefix(dir)?.to_str().context("PATH")?;
            ensure!(
                meta.uid() == unsafe { libc::getuid() } && path.canonicalize()? == path,
                "UNSAFE_FILE"
            );
            path_check(rel, !meta.is_dir(), &mut seen)?;
            ensure!(
                seen.len() <= if output { 32 } else { 3000 },
                "TOO_MANY_FILES"
            );
            if meta.is_dir() {
                dirs.push(path);
                continue;
            }
            ensure!(meta.is_file() && meta.len() > 0);
            let bytes = readonly::read_approved(dir, rel, remaining.min(4 * 1024 * 1024))?;
            remaining -= bytes.len();
            let data = std::str::from_utf8(&bytes)?;
            ensure!(
                valid_file_text(data, output) && !PRIVATE_TEXT.is_match(data),
                "PRIVATE_CONTENT"
            );
            let ext = path
                .extension()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            if output {
                ensure!(
                    meta.mode() & 0o111 == 0
                        && !data.trim_start().starts_with("#!")
                        && matches!(
                            ext.as_str(),
                            "md" | "txt" | "json" | "csv" | "tsv" | "log" | "diff" | "patch"
                        ),
                    "UNSAFE_OUTPUT"
                );
            }
            if output
                || matches!(
                    ext.as_str(),
                    "txt" | "ini" | "cfg" | "conf" | "toml" | "json" | "csv" | "tsv"
                )
            {
                ensure!(!sensitive(data), "SENSITIVE_OUTPUT");
            }
            crate::source::check_blob(rel, &bytes)?;
            files.insert(rel.to_owned(), bytes);
        }
    }
    ensure!(!output || !files.is_empty(), "EMPTY_OUTPUT");
    Ok(files)
}
pub fn candidate(root: &Path, c: &Value, bundle: Option<&str>) -> Result<Files> {
    if c.get("input").is_none() {
        ensure!(bundle.is_none());
        return snapshot(&project(root, string(c, "project")?)?, false);
    }
    ensure!(c["input"] == "cell");
    let key = bundle.context("BUNDLE")?;
    ensure!(hex_id(key, 64));
    let raw = readonly::read_approved(
        &root.join("out"),
        &format!("bundle-{key}.json"),
        4 * 1024 * 1024,
    )?;
    ensure!(sha(&raw) == key, "BUNDLE_DIGEST");
    let v = decode(&raw)?;
    let obj = v.as_object().context("BUNDLE")?;
    ensure!((1..=1000).contains(&obj.len()));
    let mut files = Files::new();
    let mut seen = BTreeMap::new();
    for (p, value) in obj {
        path_check(p, true, &mut seen)?;
        ensure!(seen.len() <= 3000);
        let data = value.as_str().context("TEXT")?;
        ensure!(valid_file_text(data, false), "INVALID_INPUT_TEXT");
        ensure!(!sensitive(data), "SENSITIVE_INPUT");
        files.insert(p.clone(), data.as_bytes().to_owned());
    }
    Ok(files)
}
pub fn fingerprint(files: &Files) -> String {
    digest(&Value::Object(
        files
            .iter()
            .map(|(n, b)| (n.clone(), sha(b).into()))
            .collect(),
    ))
}
pub fn manifest(files: &Files, meta: &Value) -> Value {
    let exec: BTreeSet<_> = meta["executable"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    Value::Array(files.iter().map(|(path,b)|json!({"path":path,"size":b.len(),"sha256":sha(b),"mode":if exec.contains(path.as_str()){"100755"}else{"100644"}})).collect())
}
pub fn artifact(files: &Files) -> Result<Value> {
    let mut obj = json!({});
    for (p, b) in files {
        obj[p] = std::str::from_utf8(b)?.into();
    }
    ensure!(obj.to_string().len() <= 4 * 1024 * 1024);
    Ok(obj)
}
pub fn save(root: &Path, job: &str, files: &Files, partial: bool) -> Result<()> {
    ensure!(uid(job));
    let folder = root.join(if partial {
        "private/observations"
    } else {
        "private/deliveries"
    });
    mkdir(&folder)?;
    let dest = folder.join(job);
    ensure!(!dest.try_exists()?);
    let scratch = tempfile::Builder::new().tempdir_in(&folder)?;
    let dir = scratch.path().join("output");
    stage(&dir, files, &Value::Null)?;
    ensure!(snapshot(&dir, true)? == *files, "OUTPUT_MISMATCH");
    fs::rename(&dir, &dest)?;
    File::open(folder)?.sync_all()?;
    Ok(())
}
#[cfg(test)]
mod smoke {
    use super::*;
    #[test]
    fn untrusted_inputs() -> Result<()> {
        let tmp = scratch()?;
        let root = tmp.path();
        init(root)?;
        let check = |v: Value| {
            let bytes = v.to_string();
            let key = sha(&bytes);
            put(
                &root.join(format!("out/bundle-{key}.json")),
                bytes.as_bytes(),
            )?;
            candidate(root, &json!({"input":"cell"}), Some(&key))
        };
        for v in [
            json!({"../x":"a"}),
            json!({"a":"1","A":"2"}),
            json!({"a/b":"1","a":"2"}),
            json!({"AGENTS.md":"fake"}),
            json!({"a":"api_key=sample"}),
            json!({"x/é":"a","x/e\u{301}":"b"}),
        ] {
            assert!(check(v).is_err());
        }
        let f = check(json!({"result.txt":"ok"}))?;
        let job = new_id();
        save(root, &job, &f, true)?;
        assert_eq!(
            snapshot(&root.join("private/observations").join(job), true)?,
            f
        );
        Ok(())
    }
}
