//! One local proposal per grant. A proposal grants no permission, executes
//! nothing, and is never placed in Cell-visible directories. The App submits
//! only a proposal ID when accepting a replacement, never an executable path.
use super::*;

fn path(root: &Path, token: &str) -> Result<PathBuf> {
    require(key(token))?;
    Ok(home(root)?.join(format!("program-{token}.json")))
}

fn binding<'a>(cfg: &'a Value, alias: &str) -> Result<&'a Value> {
    ensure!(
        cfg["runtime"] == "host-cli" && cfg.get("preview_driver").is_none() && vault::alias(alias),
        "TOOL_BINDING_REQUIRED"
    );
    entries(&cfg["desktop"]["bindings"])
        .iter()
        .find(|b| b["alias"] == alias)
        .ok_or_else(|| anyhow!("TOOL_BINDING_REQUIRED"))
}

// Preserve every non-program field from the Host grant, including a private
// Keychain reference that is deliberately absent from the App's snapshot.
fn measure(root: &Path, original: &Value, path: &str) -> Result<Value> {
    let mut raw = unpin(original);
    raw["executable"] = json!(path);
    let next = vault::validate(&raw).map_err(|_| anyhow!("INVALID_BINDING"))?;
    let program = s(&next["executable"])?;
    let p = Path::new(program);
    let root = root.canonicalize()?;
    ensure!(
        !["out", "in", "evidence"]
            .iter()
            .any(|d| p.starts_with(root.join(d)) || Path::new(path).starts_with(root.join(d))),
        "INVALID_BINDING"
    );
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(p)?;
    let initial = file.metadata()?;
    ensure!(initial.is_file(), "INVALID_BINDING");
    let pin = identity(program)?;
    let mut hash = Sha256::new();
    let size = std::io::copy(
        &mut (&file).take(initial.len().saturating_add(1)),
        &mut hash,
    )?;
    let after = fs::metadata(program)?;
    ensure!(
        size == initial.len()
            && initial.dev() == after.dev()
            && initial.ino() == after.ino()
            && initial.ctime() == after.ctime()
            && initial.ctime_nsec() == after.ctime_nsec()
            && identity(program)? == pin,
        "CLI_CHANGED"
    );
    ensure!(original["identity"] != pin, "INVALID_BINDING");
    Ok(json!({"executable":program,"identity":pin,"sha256":hex::encode(hash.finalize())}))
}

pub(crate) fn pending(root: &Path, token: &str, cfg: &Value) -> Result<Option<Value>> {
    let p = path(root, token)?;
    if !exists(&p)? {
        return Ok(None);
    }
    let packet = read(&p)?;
    require(
        exact(&packet, &["alias", "grant", "nonce", "original", "program"])
            && packet["grant"] == token
            && key(s(&packet["nonce"])?)
            && exact(&packet["program"], &["executable", "identity", "sha256"]),
    )?;
    let old = binding(cfg, s(&packet["alias"])?)?;
    let program = &packet["program"];
    let executable = s(&program["executable"])?;
    require(
        old["identity"] == packet["original"]
            && key(s(&program["identity"])?)
            && key(s(&program["sha256"])?)
            && Path::new(executable).is_absolute()
            && !sensitive(executable),
    )?;
    Ok(Some(
        json!({"id":digest(&packet),"alias":packet["alias"],"original":packet["original"],
            "executable":executable,"identity":program["identity"],"sha256":program["sha256"]}),
    ))
}

fn choice(root: &Path, cfg: &Value, r: &Value) -> Result<Value> {
    let candidate = pending(root, s(&r["grant"])?, cfg)?.ok_or_else(|| anyhow!("STALE"))?;
    fresh(candidate["id"] == r["candidate"] && candidate["alias"] == r["alias"])?;
    Ok(candidate)
}

pub(super) fn manage(root: &Path, r: &Value, route: &Value) -> Result<()> {
    let _lock = locked(root)?;
    let target = s(&r["target"])?;
    let token = s(&r["grant"])?;
    let grant = grant_record(root, target, token)?;
    let cfg = &grant["config"];
    crate::grants::validate(cfg, route)?;
    let file = path(root, token)?;
    if r["action"] == "discard_tool" {
        require(exact(
            r,
            &["action", "target", "grant", "alias", "candidate"],
        ))?;
        choice(root, cfg, r)?;
        unlink(&file)?;
        return sync(&home(root)?);
    }
    require(exact(
        r,
        &["action", "target", "grant", "alias", "executable"],
    ))?;
    let old = binding(cfg, s(&r["alias"])?)?;
    ensure!(!exists(&file)?, "CANDIDATE_EXISTS");
    let program = measure(root, old, s(&r["executable"])?)?;
    ensure!(!sensitive(s(&program["executable"])?), "INVALID_BINDING");
    put(
        &file,
        &json!({"alias":r["alias"],"grant":token,"nonce":random(32),"original":old["identity"],"program":program}),
    )
}

/// Called inside command::edit's grant lock, after checking the exact old
/// grant and the outstanding jobs and windows. Recheck the file at approval.
/// The write of the entire new generation remains atomic with the binding.
pub(super) fn apply(root: &Path, cfg: &mut Value, r: &Value) -> Result<()> {
    require(
        exact(
            r,
            &["action", "target", "grant", "alias", "candidate", "confirm"],
        ) && r["confirm"] == true,
    )?;
    let selected = choice(root, cfg, r)?;
    let alias = s(&r["alias"])?;
    let old = binding(cfg, alias)?;
    let measured =
        measure(root, old, s(&selected["executable"])?).map_err(|_| anyhow!("CLI_CHANGED"))?;
    ensure!(
        ["executable", "identity", "sha256"]
            .iter()
            .all(|k| measured[*k] == selected[*k]),
        "CLI_CHANGED"
    );
    let next = cfg["desktop"]["bindings"]
        .as_array_mut()
        .and_then(|b| b.iter_mut().find(|b| b["alias"] == alias))
        .ok_or_else(|| anyhow!("STALE"))?;
    next["executable"] = selected["executable"].clone();
    next["identity"] = selected["identity"].clone();
    check_binding(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::fixture::{script, Fixture};
    fn stage(f: &Fixture, p: &Path) -> Value {
        json!({"action":"stage_tool","target":"ops","alias":"reader","grant":f.token,"executable":p})
    }
    fn request(f: &Fixture) -> Result<Value> {
        let c = pending(&f.root, &f.token, &f.cfg)?.unwrap();
        Ok(
            json!({"action":"replace_tool","target":"ops","grant":f.token,"alias":"reader","candidate":c["id"],"confirm":true}),
        )
    }
    fn current(f: &Fixture) -> Result<Value> {
        Ok(crate::grants::active(&f.root, &f.route)?["ops"].clone())
    }
    #[test]
    fn replace_between_windows_changes_only_program_and_generation() -> Result<()> {
        let mut f = Fixture::new(true)?;
        let old = f.add_tool("reader", "op", "exit 42")?;
        f.add_tool("sender", "login", "exit 62")?;
        f.scope(&["reader", "sender"], &["sender"], &["reader"])?;
        remember(&f.root, &f.token, "task", Some(true))?;
        let prog = f.root.join("replacement tool");
        script(
            &prog,
            &format!(
                "touch '{}'; exit 101",
                f.root.join("unexpected-call").display()
            ),
        )?;
        let grant = current(&f)?;
        let permit = grant["config"]["desktop"]["bindings"][0].clone();
        assert_eq!(permit, old);
        let id = f.create("open")?;
        f.cmd(&stage(&f, &prog))?;
        let accept = request(&f)?;
        let pending = pending(&f.root, &f.token, &f.cfg)?.unwrap();
        assert_eq!(pending["sha256"], crate::sha(fs::read(&prog)?));
        assert_eq!(pending["original"], old["identity"]);
        assert_eq!(pending["identity"], identity(prog.to_str().unwrap())?);
        assert!(f.cmd(&stage(&f, &prog)).is_err());
        for state in [
            "preparing",
            "working",
            "ready",
            "closing",
            "failed",
            "unknown",
        ] {
            f.status(state)?;
            assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "WINDOW_ACTIVE");
            assert_eq!(current(&f)?, grant);
        }
        f.status("closed")?;
        for (state, code) in [
            ("accepted", "ACCEPTED"),
            ("running", "OPERATOR_STARTED"),
            ("needs_decision", "BUDGET_REQUIRED"),
            ("blocked", "CELL_INPUT_REQUIRED"),
            ("blocked", "CELL_CHECK_REQUIRED"),
        ] {
            f.db.execute(
                "UPDATE jobs SET state=?, code=? WHERE id=?",
                [state, code, &id],
            )?;
            assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "BUSY");
        }
        f.status("closed")?;
        f.cmd(&accept)?;
        let after = current(&f)?;
        let mut expected = grant["config"].clone();
        expected["desktop"]["bindings"][0]["identity"] = pending["identity"].clone();
        expected["desktop"]["bindings"][0]["executable"] = json!(prog);
        assert_eq!(after["config"], expected);
        assert_ne!(after["generation"], grant["generation"]);
        assert_ne!(digest(&after), f.token);
        assert!(!remember(&f.root, &digest(&after), "task", None)?);
        assert!(remember(&f.root, &f.token, "task", None)?);
        assert_eq!(identity(s(&old["executable"])?)?, old["identity"]);
        assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "STALE");
        assert_eq!(
            crate::db::text(&f.db, "SELECT grant_id FROM agent_runs WHERE job=?", [&id])?,
            Some(f.token.clone())
        );
        assert!(!f.root.join("unexpected-call").exists());
        f.no_secrets(&["op://Fixture/", "DEMO_ACCESS"])?;
        Ok(())
    }
    #[test]
    fn proposal_cannot_be_substituted_replayed_or_taken_from_the_cell() -> Result<()> {
        let mut f = Fixture::new(false)?;
        f.add_tool("reader", "login", "exit 2")?;
        let old = current(&f)?;
        let p = f.root.join("private/replacement");
        script(&p, "exit 0")?;
        for dir in ["in", "out", "evidence"] {
            let path = f.root.join(dir).join("replacement");
            script(&path, "exit 0")?;
            assert_eq!(
                safe_code(&f.cmd(&stage(&f, &path)).unwrap_err()),
                "INVALID_BINDING"
            );
            fs::remove_file(&path)?;
            std::os::unix::fs::symlink(&p, &path)?;
            assert_eq!(
                safe_code(&f.cmd(&stage(&f, &path)).unwrap_err()),
                "INVALID_BINDING"
            );
            let link = f.root.join(format!("mailbox-{dir}"));
            std::os::unix::fs::symlink(f.root.join(dir), &link)?;
            script(&link.join("other"), "exit 0")?;
            assert_eq!(
                safe_code(&f.cmd(&stage(&f, &link.join("other"))).unwrap_err()),
                "INVALID_BINDING"
            );
        }
        let mut invalid = stage(&f, &p);
        invalid["confirm"] = json!(true);
        assert!(f.cmd(&invalid).is_err());
        f.cmd(&stage(&f, &p))?;
        let accept = request(&f)?;
        for (k, v) in [
            ("candidate", json!("f".repeat(64))),
            ("confirm", json!(false)),
            ("alias", json!("other")),
            ("source", json!("once")),
            ("variable", json!("OTHER")),
            ("token", json!("unused")),
            ("reference", json!("op://Fixture/Sample/field")),
            ("executable", json!("/usr/bin/true")),
        ] {
            let mut r = accept.clone();
            r[k] = v;
            assert!(f.cmd(&r).is_err(), "{k}");
            assert_eq!(current(&f)?, old);
        }
        let times = fs::metadata(&p)?.modified()?;
        let mut file = OpenOptions::new().write(true).truncate(true).open(&p)?;
        file.write_all(b"#!/bin/sh\nexit 1\n")?;
        file.set_modified(times)?;
        assert_eq!(
            identity(p.to_str().unwrap())?,
            pending(&f.root, &f.token, &f.cfg)?.unwrap()["identity"]
        );
        assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "CLI_CHANGED");
        let mut reject = accept.clone();
        reject["action"] = json!("discard_tool");
        remove(&mut reject, "confirm");
        f.cmd(&reject)?;
        assert!(pending(&f.root, &f.token, &f.cfg)?.is_none());
        assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "STALE");
        f.cmd(&stage(&f, &p))?;
        assert_ne!(request(&f)?["candidate"], accept["candidate"]);
        assert_eq!(safe_code(&f.cmd(&accept).unwrap_err()), "STALE");
        assert_eq!(current(&f)?, old);
        Ok(())
    }
}
