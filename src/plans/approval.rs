//! Host-only manifest installation. The name is relative to private/approvals,
//! never a directory, URL, source revision, or mailbox path.
use super::*;

fn separate(a: &Path, b: &Path) -> Result<()> {
    let target = b.metadata()?;
    for p in a.ancestors() {
        let m = p.metadata()?;
        ensure!(
            (target.dev(), target.ino()) != (m.dev(), m.ino()),
            "OVERLAPPING_DIRS"
        );
    }
    Ok(())
}

pub(super) fn authorize(
    root: &Path,
    route: &Value,
    name: &str,
    predecessor: Option<&str>,
) -> Result<Value> {
    ensure!(target(name), "INVALID_APPROVAL_NAME");
    let intake = root.join("private/approvals");
    private(&intake)?;
    let m = grants::trusted_json(&intake.join(format!("{name}.json")), 24576)?;
    validate(root, &m).context("BAD_MANIFEST")?;
    let t = string(&m, "target")?;
    ensure!(route["targets"].get(t).is_none(), "TARGET_IN_USE");
    let until = timestamp(string(&m, "expires_at")?)?;
    ensure!(
        (1..=7 * 86400).contains(&(until - timestamp(&now())?)),
        "EXPIRY_REQUIRED"
    );
    let source = Path::new(string(&m, "source")?);
    private(source)?;
    ensure!(source.canonicalize()? == source, "SOURCE_ALIAS");
    separate(source, root)?;
    separate(root, source)?;
    snapshot(&m).context("SNAPSHOT_MISMATCH")?;
    if !m["promotion"].is_null() {
        let dest = promotion::validate(&m["promotion"])?;
        private(dest)?;
        ensure!(dest.canonicalize()? == dest, "DESTINATION_ALIAS");
        for p in [source, root] {
            separate(p, dest)?;
            separate(dest, p)?;
        }
    }

    // Serialize replacement/revocation with the final pointer change, never with a turn.
    let _lock = grants::locked(root)?;
    let dir = root.join("private/plans");
    mkdir(&dir)?;
    let existing = records(root, route, None)?;
    let projects = grants::records(root, route)?;
    ensure!(
        projects.get(t).is_none()
            && !grants::occupied(&root.join(format!("private/grants/{t}.json")))?,
        "TARGET_IN_USE"
    );
    let mut record = json!({"generation":hex::encode(rand::random::<[u8;32]>()),"manifest":m});
    if let Some(prior_id) = predecessor {
        ensure!(hex_id(prior_id, 64), "INVALID_PREDECESSOR");
        let previous = existing.get(t).context("NO_PREDECESSOR")?;
        let prior = &previous["manifest"];
        let db = db::read(root)?;
        if prior == &m {
            // A replay of a successful advance is an idempotent lookup. Never rearm it.
            ensure!(previous["predecessor"] == prior_id, "STALE_PREDECESSOR");
            return Ok(public(previous));
        }
        ensure!(digest(previous) == prior_id, "STALE_PREDECESSOR");
        ensure!(
            prior["project"] == m["project"] && mode(prior) == mode(&m),
            "CHANNEL_CHANGED"
        );
        ensure!(db::exists(&db,"SELECT 1 FROM plan_runs r JOIN jobs j ON j.id=COALESCE(r.continuation,r.origin)
                WHERE r.plan=? AND j.state='completed' AND j.code IN ('HOST_VERIFIED','PROMOTED','ALREADY_PROMOTED')",[prior_id])?,"PRIOR_NOT_COMPLETE");
        ensure!(revision(prior) != revision(&m), "SAME_REVISION");
        if !m["promotion"].is_null() {
            ensure!(
                m["promotion"]["directory"] == prior["promotion"]["directory"]
                    && m["promotion"]["previous"] == prior_id,
                "CHANNEL_CHANGED"
            );
        }
        record["predecessor"] = prior_id.into();
    } else {
        let count = existing.as_object().unwrap().len();
        ensure!(existing.get(t).is_none(), "TARGET_IN_USE");
        ensure!(
            count < ACTIVE
                && count
                    + route["targets"].as_object().context("BAD_ROUTE")?.len()
                    + grants::slots(root, "grants")?
                    < 128,
            "TARGET_LIMIT"
        );
    }
    ensure!(until > timestamp(&now())?, "PLAN_EXPIRED");
    put(
        &dir.join(format!("{t}.json")),
        record.to_string().as_bytes(),
    )?;
    Ok(public(&record))
}

pub(super) fn revoke(root: &Path, t: &str, id: &str) -> Result<()> {
    ensure!(target(t) && hex_id(id, 64), "INVALID_PLAN");
    let _lock = grants::locked(root)?;
    let dir = root.join("private/plans");
    private(&dir)?;
    let path = dir.join(format!("{t}.json"));
    ensure!(
        digest(&grants::trusted_json(&path, 32768)?) == id,
        "PLAN_MISMATCH"
    );
    fs::remove_file(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub fn cli(root: &Path, args: &[String]) -> Result<()> {
    private(root)?;
    private(&root.join("private"))?;
    let route = route(root)?;
    match args {
        [cmd] if cmd == "plans" => {
            let db = if root.join("private/mail-v2.sqlite").try_exists()?
                || root.join("private/store.json").try_exists()?
            {
                Some(db::read(root)?)
            } else {
                None
            };
            let now = now();
            for record in records(root, &route, None)?.as_object().unwrap().values() {
                let mut entry = public(record);
                entry["phase"] = phase(db.as_ref(), record, &now)?.into();
                entry["mode"] = mode(&record["manifest"]).into();
                println!("{entry}");
            }
        }
        [cmd, name] if cmd == "authorize" => println!("{}", authorize(root, &route, name, None)?),
        [cmd, name, id] if cmd == "advance" => {
            println!("{}", authorize(root, &route, name, Some(id))?)
        }
        [cmd, t, id] if cmd == "revoke" => {
            revoke(root, t, id)?;
            println!("Plan revoked.")
        }
        _ => bail!("INVALID_PLAN_ARGS"),
    }
    Ok(())
}
