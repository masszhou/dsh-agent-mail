use crate::*;
use rusqlite::Connection;
use serde_json::json;
use std::collections::BTreeMap;
/// Capability discovery never discloses a private tool path or a credential.
pub fn hello(
    root: &Path,
    db: &Connection,
    r: &Value,
    req: &Value,
    id: &str,
    busy: bool,
) -> Result<Value> {
    ensure!(
        uid(id)
            && req["id"] == id
            && req["hello"] == 1
            && keys(req, &["hello", "id", "versions", "created_at"], &[])
    );
    let clock = now();
    ensure!(timestamp(&clock)?.abs_diff(timestamp(string(req, "created_at")?)?) < 60);
    let versions = req["versions"].as_array().context("VERSIONS")?;
    ensure!(
        (1..=8).contains(&versions.len())
            && versions
                .iter()
                .all(|v| v.as_i64().is_some_and(|n| (1..=255).contains(&n)))
    );
    let v = if versions.iter().any(|x| x == 2) {
        versions
            .iter()
            .filter_map(Value::as_i64)
            .filter(|n| (2..=6).contains(n))
            .max()
            .unwrap_or(0)
    } else {
        0
    };
    let busy = busy
        || db::exists(
            db,
            "SELECT 1 FROM jobs WHERE state IN ('dispatching','running') LIMIT 1",
            [],
        )?;
    let mut reply = json!({"hello":1,"id":id,"selected":v,"busy":busy});
    if v == 0 {
        return Ok(reply);
    }
    let mut aliases = BTreeMap::<String, String>::new();
    for (k, c) in r["targets"].as_object().context("TARGETS")? {
        let m = string(c, "handler")?;
        aliases.insert(
            k.to_owned(),
            if m == "forum-review" {
                "evidence-only"
            } else {
                m
            }
            .to_owned(),
        );
    }
    if v >= 3 {
        let active = plans::active(root, r, &clock)?;
        let offers = plans::offers(db, &active)?;
        for p in &offers {
            let k = string(p, "target")?;
            let m = if active[k]["manifest"]["promotion"].is_null() {
                "host-verify"
            } else {
                "host-release"
            };
            aliases.insert(k.to_owned(), m.to_owned());
        }
        if !offers.is_empty() {
            reply["plans"] = offers.into();
        }
    }
    if v >= 4 {
        let mut records = grants::active(root, r)?;
        let active = records.as_object_mut().context("GRANTS")?;
        active.retain(|_, r| v >= 5 || r["config"]["report"] != true);
        for k in active.keys() {
            aliases.insert(k.to_owned(), "host-agent".to_owned());
        }
        reply["grants"] = Value::Array(active.values().map(grants::public).collect());
        if v >= 5 {
            windows::offers(db, &records, &mut reply)?;
        }
    }
    if v >= 6 {
        reply["work"] = json!({"version":1,"bidirectional":true,"default_budget_seconds":workflow::DEFAULT_BUDGET,"ownership":"epoch"});
    }
    ensure!(aliases.len() <= 128);
    reply["targets"] = json!(aliases.keys().collect::<Vec<_>>());
    reply["access"] = json!(aliases.values().collect::<Vec<_>>());
    reply["max_request_bytes"] = 4096.into();
    reply["max_result_bytes"] = 2048.into();
    reply["ttl_seconds"] = 3600.into();
    Ok(reply)
}
pub fn poll(root: &Path, db: &Connection, r: &Value, busy: bool) -> Result<()> {
    let inbox = root.join("in");
    let out = root.join("out");
    let mut live = 0;
    for entry in fs::read_dir(&inbox)? {
        let e = entry?;
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name
            .strip_prefix("hello-")
            .and_then(|n| n.strip_suffix(".json"))
            .is_some_and(uid)
        {
            continue;
        }
        if !out.join(name).try_exists()?
            || e.metadata()?
                .modified()?
                .elapsed()
                .is_ok_and(|d| d.as_secs() >= 60)
        {
            fs::remove_file(e.path())?;
        } else {
            live += 1;
        }
    }
    if live >= 32 {
        return Ok(());
    }
    for entry in fs::read_dir(&out)? {
        let e = entry?;
        let name = e.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(id) = name
            .strip_prefix("hello-")
            .and_then(|s| s.strip_suffix(".json"))
            .filter(|s| uid(s))
        else {
            continue;
        };
        if inbox.join(name).try_exists()? {
            continue;
        }
        let Ok(req) = read_json(&e.path(), 512) else {
            continue;
        };
        if let Ok(resp) = hello(root, db, r, &req, id, busy) {
            write_json(&inbox.join(name), &resp)?;
            live += 1;
            if live >= 32 {
                break;
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn background_cleanup_is_busy() -> Result<()> {
        let dir = scratch()?;
        let root = dir.path();
        let db = db::connect(root)?;
        let id = new_id();
        db.execute(
            "INSERT INTO jobs(id,state,source) VALUES(?,'dispatching','host')",
            [new_id()],
        )?;
        let req = json!({"hello":1,"id":id,"versions":[2,6],"created_at":now()});
        let route = json!({"targets":{"plain":{"handler":"text-only"}}});
        assert_eq!(hello(root, &db, &route, &req, &id, false)?["busy"], true);
        db.execute("UPDATE jobs SET state='completed'", [])?;
        assert_eq!(hello(root, &db, &route, &req, &id, false)?["busy"], false);
        Ok(())
    }
    #[test]
    fn opt_in_only() -> Result<()> {
        let f = scratch()?;
        let root = f.path();
        let db = db::connect(root)?;
        let id = new_id();
        let r = json!({"targets":{"plain":{"handler":"text-only"}}});
        let req = json!({"hello":1,"id":id,"versions":[2,5,6],"created_at":now()});
        let o = hello(root, &db, &r, &req, &id, true)?;
        assert_eq!(o["selected"], 6);
        assert_eq!(o["work"]["bidirectional"], true);
        let mut req = req;
        req["versions"] = json!([2, 5]);
        let o = hello(root, &db, &r, &req, &id, false)?;
        assert_eq!(o["selected"], 5);
        assert!(o.get("work").is_none());
        req["created_at"] = after(&now(), -61)?.into();
        assert!(hello(root, &db, &r, &req, &id, false).is_err());
        Ok(())
    }
}
