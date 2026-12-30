//! Local-only settings and credential management. No entry point from the mailbox.
use super::*;

pub fn queue_delete(root: &Path, entry: &str) -> Result<()> {
    require(hexid(entry, 32))?;
    put(
        &home(root)?.join(format!("delete-{entry}.json")),
        &json!({"key":entry}),
    )
}
pub fn cleanup_keys(root: &Path, route: &Value) -> Result<()> {
    let (records, _, issues) = crate::grants::snapshot_records(root, route)?;
    // A malformed grant could still reference a queued Keychain entry.
    // Leave deletion pending until we can account for every reference.
    ensure!(issues.is_empty(), "KEYCHAIN_CLEANUP");
    let mut used = BTreeSet::new();
    for record in obj(&records)?.values() {
        for b in entries(&record["config"]["desktop"]["bindings"]) {
            if b["source"] == "keychain" {
                used.insert(s(&b["reference"])?);
            }
        }
    }
    for ent in fs::read_dir(home(root)?)? {
        let path = ent?.path();
        let Some(k) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("delete-"))
            .and_then(|n| n.strip_suffix(".json"))
        else {
            continue;
        };
        require(hexid(k, 32) && read(&path)?["key"] == k)?;
        if !used.contains(k) {
            vault::forget(k).map_err(|_| anyhow!("KEYCHAIN_CLEANUP"))?;
        }
        unlink(&path)?;
    }
    Ok(())
}
fn set_window(c: &mut Value, r: &Value) -> Result<()> {
    if let Some(window) = r.get("window") {
        require(r["confirm"] == true)?;
        if window.is_null() {
            remove(c, "window");
        } else {
            c["window"] = window.clone();
        }
    }
    Ok(())
}
fn ensure_new(root: &Path, records: &Value, route: &Value, name: &str) -> Result<()> {
    let count = crate::grants::slots(root, "plans")?;
    let projects = crate::grants::slots(root, "grants")?;
    ensure!(
        target(name)
            && records.get(name).is_none()
            && !exists(&root.join(format!("private/grants/{name}.json")))?
            && !exists(&root.join(format!("private/plans/{name}.json")))?,
        "DUPLICATE"
    );
    require(projects < 16 && projects + obj(&route["targets"])?.len() + count < 128)
}
fn register(root: &Path, r: &Value, route: &Value) -> Result<()> {
    let name = s(&r["name"])?;
    let level = s(&r["level"])?;
    require(
        r["confirm"] == true
            && target(name)
            && matches!(level, "local" | "build" | "remote" | "production"),
    )?;
    let mut cfg = json!({"target":name,"project":r["project"],"runtime":"host-cli","input":"git","report":true,
        "repository":r["repository"],"ref":r["ref"],"scope":r["scope"],"brief":r["brief"],
        "desktop":{"review":r["review"],"mcp":false,"bindings":[]}});
    if r["tracking"] == true {
        cfg["tracking"] = json!("origin");
    }
    if r["share"] == true {
        cfg["share"] = json!("cell");
    }
    if level == "production" {
        cfg["production"] = json!(true);
        require(r.get("window").is_none() || r["window"].is_null())?;
    } else {
        if level != "build" {
            cfg["staging"] = json!(true);
        }
        if level == "remote" {
            cfg["preview_domain"] = r["domain"].clone();
        }
        set_window(&mut cfg, r)?;
    }
    crate::grants::validate(&cfg, route)?;
    let _lock = locked(root)?;
    let records = crate::grants::records(root, route)?;
    let dir = root.join("private/grants");
    private_dir(&dir, true)?;
    ensure_new(root, &records, route, name)?;
    home(root)?;
    let row = json!({"config":cfg,"generation":random(32)});
    require(serde_json::to_vec(&row)?.len() <= 8192)?;
    put(&dir.join(format!("{name}.json")), &row)
}

fn window_permit(root: &Path, r: &Value, route: &Value) -> Result<()> {
    require(
        exact(
            r,
            &[
                "action", "target", "grant", "id", "latest", "revision", "confirm", "task", "tools",
            ],
        ) && r["confirm"] == true,
    )?;
    let t = s(&r["target"])?;
    let token = s(&r["grant"])?;
    let uid = s(&r["latest"])?;
    let rev = s(&r["revision"])?;
    let task = r["task"].as_bool().ok_or_else(|| anyhow!("INVALID"))?;
    let tools = names(&r["tools"])?;
    require(
        target(t)
            && key(token)
            && job(uid)
            && job(s(&r["id"])?)
            && hexid(rev, 40)
            && (task || !tools.is_empty())
            && tools.len() == arr(&r["tools"])?.len()
            && tools.iter().all(|a| vault::alias(a)),
    )?;
    let _lock = locked(root)?;
    let records = crate::grants::records(root, route)?;
    let cfg = &records[t]["config"];
    fresh(digest(&records[t]) == token && cfg.get("window").is_some())?;
    require(tools.iter().all(|a| {
        entries(&cfg["desktop"]["bindings"])
            .iter()
            .any(|b| b["alias"] == a.as_str())
    }))?;
    let db = db_at(root, false)?;
    let tx = db.unchecked_transaction()?;
    let w = lookup(&tx, uid)?.ok_or_else(|| anyhow!("STALE"))?;
    fresh(
        ["target", "grant", "id", "latest", "revision"]
            .iter()
            .all(|&k| r[k] == w[k]),
    )?;
    require(
        elevated(&tx, &w)? == Some(true) || tools.is_disjoint(&string_set(&cfg["window_only"])),
    )?;
    let state:Option<String>=tx.query_row("SELECT j.state FROM jobs j LEFT JOIN cancel c ON j.id=c.job WHERE j.id=? AND c.job IS NULL",[uid],|row|row.get(0)).optional()?;
    fresh(matches!(
        (w["state"].as_str(), state.as_deref()),
        (
            Some("preparing" | "working"),
            Some("running" | "dispatching")
        ) | (Some("ready"), Some("completed"))
    ))?;
    fresh(
        (w["expires_at"].is_null() && w["state"] == "preparing") || valid_until(&w["expires_at"]),
    )?;
    ensure!(
        !pending_all(root)?.iter().any(|i| i["job"] == uid
            && (i["kind"] == "task" || i["alias"].as_str().is_some_and(|a| tools.contains(a)))),
        "BUSY"
    );
    permit(root, &w, task, arr(&r["tools"])?, "WINDOW_PERMIT")?;
    tx.commit()?;
    Ok(())
}

pub fn command(root: &Path, r: &Value, route: &Value) -> Result<Value> {
    let action = s(&r["action"])?;
    require(
        action == "answer" || !has(r, &["activate_window", "authorize_production", "recovery_digest"]),
    )?;
    require(
        action == "configure"
            || !has(
                r,
                &[
                    "window_only",
                    "window_brief",
                    "window_tools",
                    "window_checks",
                    "window_witnesses",
                ],
            ),
    )?;
    require(matches!(action, "answer" | "window_permit") || r.get("tools").is_none())?;
    match action {
        "locate" => return Ok(json!({"path":vault::find(s(&r["name"])?)?})),
        "check_op" => {
            require(r["confirm"] == true)?;
            let expected = r.get("expected").map(s).transpose()?;
            ensure!(vault::check_op(s(&r["reference"])?, expected), "OP_FAILED");
        }
        "release_unverified" => release_unverified(root, r, route)?,
        "answer" => return answer(root, r, route),
        "window_permit" => window_permit(root, r, route)?,
        "register" => register(root, r, route)?,
        "stage_tool" | "discard_tool" => replacement::manage(root, r, route)?,
        "cleanup_keys" => {
            let _lock = locked(root)?;
            cleanup_keys(root, route)?;
        }
        "configure" | "attach" | "detach" | "forget" | "create" | "retire" | "replace_tool" => {
            edit(root, r, route, action)?
        }
        _ => bail!("INVALID"),
    }
    Ok(json!({}))
}

fn busy_or_windows(root: &Path, action: &str, t: &str, token: &str) -> Result<Vec<String>> {
    let mut keys = vec![token.to_owned()];
    if !exists(&root.join("private/mail-v2.sqlite"))? {
        return Ok(keys);
    }
    let db = db_at(root, false)?;
    if has_table(&db, "test_windows")? {
        let mut stmt=db.prepare("SELECT id FROM test_windows WHERE target=? AND state NOT IN ('closed','released_unverified')")?;
        for id in stmt.query_map([t], |row| row.get::<_, String>(0))? {
            ensure!(action == "forget", "WINDOW_ACTIVE");
            keys.push(window_key(token, &json!({"id":id?})));
        }
    }
    if action != "forget" {
        let mut q=db.prepare("SELECT request FROM jobs WHERE state IN ('accepted','dispatching','running','needs_decision') OR code IN ('CELL_INPUT_REQUIRED','CELL_CHECK_REQUIRED')")?;
        for raw in q.query_map([], |row| row.get::<_, String>(0))? {
            ensure!(crate::decode(raw?.as_bytes())?["target"] != t, "BUSY");
        }
    }
    Ok(keys)
}

fn forget_project(root: &Path, token: &str, keys: &[String], settings: &Value) -> Result<()> {
    let dir = home(root)?;
    for item in pending_all(root)? {
        if item["grant"] != token || !matches!(item["kind"].as_str(), Some("task" | "tool")) {
            continue;
        }
        let k = s(&item["id"])?;
        let reply = dir.join(format!("reply-{k}.json"));
        if exists(&reply)? && matches!(read(&reply)?["choice"].as_str(), Some("project" | "window"))
        {
            clear(root, k)?;
        }
    }
    for key in keys {
        remember(root, key, "task", Some(false))?;
        for b in arr(&settings["bindings"])? {
            remember(root, key, &format!("cli-{}", s(&b["alias"])?), Some(false))?;
        }
    }
    Ok(())
}
fn configure(cfg: &mut Value, settings: &mut Value, r: &Value) -> Result<()> {
    if r["review"] == "legacy" {
        require(cfg["production"] != true && arr(&settings["bindings"])?.is_empty())?;
        for field in [
            "desktop",
            "window",
            "window_brief",
            "window_only",
            "window_tools",
            "window_checks",
            "window_witnesses",
        ] {
            remove(cfg, field);
        }
        return Ok(());
    }
    settings["review"] = r["review"].clone();
    settings["mcp"] = r.get("mcp").cloned().unwrap_or(json!(false));
    cfg["desktop"] = settings.clone();
    if let Some(brief) = r.get("brief") {
        require(r["confirm"] == true)?;
        cfg["brief"] = brief.clone();
    }
    if cfg["production"] == true {
        require(r.get("window").is_none() || r["window"].is_null())?;
        return Ok(());
    }
    set_window(cfg, r)?;
    if cfg.get("window").is_none() || r["window_brief"] == "" {
        require(entries(&cfg["window_only"]).is_empty())?;
        for field in [
            "window_brief",
            "window_tools",
            "window_checks",
            "window_witnesses",
        ] {
            remove(cfg, field);
        }
    }
    for (field, empty) in [
        ("window_brief", json!("")),
        ("window_only", json!([])),
        ("window_tools", Value::Null),
        ("window_checks", json!([])),
        ("window_witnesses", json!([])),
    ] {
        if let Some(value) = r.get(field) {
            require(r["confirm"] == true)?;
            if *value == empty {
                remove(cfg, field);
            } else {
                cfg[field] = value.clone();
            }
        }
    }
    Ok(())
}
fn edit(root: &Path, r: &Value, route: &Value, action: &str) -> Result<()> {
    let mut t = s(&r["target"])?;
    let token = s(&r["grant"])?;
    require(target(t))?;
    let _lock = locked(root)?;
    home(root)?;
    let records = crate::grants::records(root, route)?;
    fresh(records.get(t).is_some() && digest(&records[t]) == token)?;
    let mut cfg = records[t]["config"].clone();
    require(cfg["runtime"] == "host-cli")?;
    let folder = root.join("private/grants");
    private_dir(&folder, false)?;
    let mut settings = cfg
        .get("desktop")
        .cloned()
        .unwrap_or(json!({"review":"ask","mcp":false,"bindings":[]}));
    check_options(&settings)?;
    let keys = busy_or_windows(root, action, t, token)?;
    let mut old_key = None;
    let mut save_key = false;
    match action {
        "forget" => return forget_project(root, token, &keys, &settings),
        "retire" => {
            require(cfg.get("desktop").is_some() && arr(&settings["bindings"])?.is_empty())?;
            let path = root.join("private/codex-settings.json");
            if exists(&path)? {
                let mut opts = read(&path)?;
                if opts["projects"].get(t).is_some() {
                    remove(&mut opts["projects"], t);
                    put(&path, &opts)?;
                }
            }
            fs::remove_file(folder.join(format!("{t}.json")))?;
            return sync(&folder);
        }
        "configure" => configure(&mut cfg, &mut settings, r)?,
        "replace_tool" => replacement::apply(root, &mut cfg, r)?,
        "create" => {
            t = s(&r["name"])?;
            ensure_new(root, &records, route, t)?;
            for k in [
                "preview_driver",
                "preview_recovery",
                "preview_domain",
                "production",
                "staging",
                "tools",
                "window",
                "window_brief",
                "window_only",
                "window_tools",
                "window_checks",
                "window_witnesses",
            ] {
                remove(&mut cfg, k);
            }
            cfg["target"] = json!(t);
            cfg["brief"] = r["brief"].clone();
            cfg["staging"] = json!(true);
            cfg["preview_domain"] = r["domain"].clone();
            cfg["desktop"] = json!({"review":r["review"],"mcp":false,"bindings":[]});
            set_window(&mut cfg, r)?;
        }
        "attach" => {
            require(cfg.get("desktop").is_some() && r["confirm"] == true)?;
            let mut item = r["binding"].clone();
            if item["source"] == "keychain" {
                require(item.get("reference").is_none() || item["reference"] == "")?;
                item["reference"] = json!("0".repeat(32));
                save_key = true;
            }
            let mut binding = vault::validate(&item).map_err(|_| anyhow!("INVALID_BINDING"))?;
            require(
                !arr(&settings["bindings"])?
                    .iter()
                    .any(|b| b["alias"] == binding["alias"]),
            )?;
            binding["identity"] = json!(identity(s(&binding["executable"])?)?);
            cfg["desktop"]["bindings"]
                .as_array_mut()
                .ok_or_else(|| anyhow!("INVALID"))?
                .push(binding);
        }
        "detach" => {
            let alias = s(&r["alias"])?;
            let b = arr(&settings["bindings"])?
                .iter()
                .find(|b| b["alias"] == alias)
                .ok_or_else(|| anyhow!("INVALID"))?;
            if b["source"] == "keychain" {
                old_key = Some(s(&b["reference"])?.to_owned());
            }
            require(
                !entries(&cfg["window_checks"]).contains(&r["alias"])
                    && !entries(&cfg["window_witnesses"]).contains(&r["alias"]),
            )?;
            cfg["desktop"]["bindings"]
                .as_array_mut()
                .ok_or_else(|| anyhow!("INVALID"))?
                .retain(|b| b["alias"] != alias);
            for k in ["window_only", "window_tools"] {
                if let Some(values) = cfg.get_mut(k).and_then(|v| v.as_array_mut()) {
                    values.retain(|v| v != alias);
                }
            }
            if entries(&cfg["window_only"]).is_empty() {
                remove(&mut cfg, "window_only");
            }
        }
        _ => bail!("INVALID"),
    }
    crate::grants::validate(&cfg, route)?;
    let mut row = json!({"generation":random(32),"config":cfg});
    require(serde_json::to_vec(&row)?.len() <= 8192)?;
    let mut new_key = None;
    if save_key {
        let binding = row["config"]["desktop"]["bindings"]
            .as_array_mut()
            .and_then(|b| b.last_mut())
            .ok_or_else(|| anyhow!("INVALID"))?;
        let key = vault::save(s(&r["token"])?).map_err(|_| anyhow!("KEYCHAIN"))?;
        binding["reference"] = json!(key);
        new_key = Some(key);
    }
    if let Some(k) = old_key.as_deref() {
        queue_delete(root, k)?;
    }
    let path = folder.join(format!("{t}.json"));
    if let Err(e) = put(&path, &row) {
        if let Some(k) = new_key {
            // A directory sync can fail after rename. Never delete a key still
            // referenced by the installed generation in that case.
            if read(&path).ok().is_none_or(|installed| installed != row)
                && vault::forget(&k).is_err()
            {
                queue_delete(root, &k)?;
                bail!("KEYCHAIN_CLEANUP");
            }
        }
        return Err(e);
    }
    if old_key.is_some() {
        cleanup_keys(root, route)?;
    }
    Ok(())
}
