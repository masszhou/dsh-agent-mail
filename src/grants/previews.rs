//! Compatibility with the optional, Host-provided public preview driver.
//! Ordinary operations, including Test Window cleanup, never use this path.
use super::*;
use crate::mail::Host;

fn exclusive_directory(
    host: &Host,
    roots: &[PathBuf],
    target: &str,
    record: &Value,
    path: &Path,
) -> Result<()> {
    let dir = path.parent().context("DRIVER_PATH")?;
    let owner = dir.metadata()?;
    ensure!(dir.canonicalize()? == dir && owner.is_dir(), "DRIVER_PATH");
    let mut matched = false;
    // Other mailboxes can be active in the same process. Directory identity,
    // not the textual filename, owns the private recovery journal.
    let mut visited = BTreeSet::new();
    for root in std::iter::once(&host.root).chain(roots) {
        let canonical = root.canonicalize()?;
        if !visited.insert(canonical.clone()) {
            continue;
        }
        let local = canonical == host.root;
        let policy = if local {
            host.route.clone()
        } else {
            route(&canonical)?
        };
        let set = records(&canonical, &policy)?;
        for (t, row) in set.as_object().context("BAD_GRANTS")? {
            let Some(driver) = row["config"]["preview_driver"].as_str() else {
                continue;
            };
            if local && t == target && row == record {
                matched = true;
                continue;
            }
            let other = Path::new(driver).parent().context("DRIVER_PATH")?;
            ensure!(other != dir, "SHARED_DRIVER");
            match other.metadata() {
                Ok(m) => ensure!(
                    (m.dev(), m.ino()) != (owner.dev(), owner.ino()),
                    "SHARED_DRIVER"
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    ensure!(matched, "GRANT_UNAVAILABLE");
    Ok(())
}

/// Called only by the publication worker between turns. The scheduler owns
/// the five-minute cadence. Recheck authority before starting each driver.
/// Recovery finishes independently of subsequent revocation or service stop.
pub fn recover_previews(host: &Host, roots: &[PathBuf]) -> Result<()> {
    if host.cleanup_only || host.stopped() {
        return Ok(());
    }
    let mut drivers = 0u64;
    let mut removed = 0u64;
    let mut pending = 0u64;
    let mut errors = 0u64;
    let rows = active(&host.root, &host.route)?;
    for (t, row) in rows.as_object().context("BAD_GRANTS")? {
        if host.stopped() {
            break;
        }
        if row["config"]["preview_recovery"] != true {
            continue;
        }
        let Some(driver) = row["config"]["preview_driver"].as_str() else {
            continue;
        };
        if active(&host.root, &host.route)?[t] != *row {
            continue;
        }
        drivers += 1;
        let path = Path::new(driver);
        let result = exclusive_directory(host, roots, t, row, path).and_then(|_| {
            ensure!(
                !host.stopped() && active(&host.root, &host.route)?[t] == *row,
                "GRANT_UNAVAILABLE"
            );
            runtime::recover_preview(path, &mut |_| {
                // Failed background discovery must not interrupt a cleanup.
                let _ = host.scan(true);
                Ok(())
            })
        });
        match result {
            Ok(data) => {
                removed = removed.saturating_add(data["removed"].as_u64().unwrap_or_default());
                pending = pending.saturating_add(data["pending"].as_u64().unwrap_or_default());
            }
            Err(_) => errors += 1,
        }
    }
    if drivers > 0 {
        let summary = json!({"checked_at":chrono::Utc::now().timestamp(),"drivers":drivers,"removed":removed,"pending":pending,"errors":errors});
        write_json(&host.root.join("private/preview-recovery.json"), &summary)?;
    }
    Ok(())
}
