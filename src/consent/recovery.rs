//! Historical recovery entries retain failure evidence even if the owner elects
//! to release a reservation. They never authorize a new deployment.
use super::*;

pub(super) fn recovery_offer(
    root: &Path,
    cfg: &Value,
    token: &str,
    id: &str,
) -> Result<Option<Value>> {
    let dir = root.join("private/recovery-tools");
    if !exists(&dir)? {
        return Ok(None);
    }
    private_dir(&dir, false)?;
    let t = s(&cfg["target"])?;
    require(target(t))?;
    let path = dir.join(format!("{t}.json"));
    if !exists(&path)? {
        return Ok(None);
    }
    let row = read(&path)?;
    fresh(exact(&row, &["grant", "window", "note", "bindings"]))?;
    if row["grant"] != token || row["window"] != id {
        return Ok(None);
    }
    let note = s(&row["note"])?;
    fresh(!note.trim().is_empty() && note.len() <= 2048 && !sensitive(note))?;
    let mut settings = cfg["desktop"].clone();
    settings["bindings"] = row["bindings"].clone();
    check_options(&settings)?;
    let bs = arr(&row["bindings"])?;
    fresh(!bs.is_empty())?;
    for b in bs {
        let original = entries(&cfg["desktop"]["bindings"])
            .iter()
            .find(|old| old["alias"] == b["alias"])
            .ok_or_else(|| anyhow!("STALE"))?;
        fresh(
            required_tools(cfg).contains(&b["alias"])
                && b["source"] == "login"
                && original["source"] == "login"
                && b["variable"] == ""
                && b["reference"] == "",
        )?;
        check_binding(b)?;
    }
    Ok(Some(row))
}
pub(super) fn recovery_review(offer: &Value) -> Value {
    let readers = entries(&offer["bindings"])
        .iter()
        .filter_map(|b| Some((b["alias"].as_str()?.to_owned(), b["executable"].clone())))
        .collect::<BTreeMap<_, _>>();
    json!({"digest":digest(offer),"note":offer["note"],"readers":readers})
}
fn release_rows(db: &Connection, w: &Value) -> Result<Vec<Value>> {
    let mut q=db.prepare("SELECT t.job,t.action,t.old_state,t.evidence,t.proposed,j.state,j.code,j.result,a.grant_id,s.revision
            FROM window_turns t LEFT JOIN jobs j ON j.id=t.job LEFT JOIN agent_runs a ON a.job=t.job
            LEFT JOIN source_pins s ON s.job=t.job WHERE t.root=? ORDER BY t.rowid")?;
    let rows = q.query_map([s(&w["id"])?], |row| {
        Ok(Value::Array(
            (0..10)
                .map(|i| sql_json(row.get_ref(i)?))
                .collect::<rusqlite::Result<Vec<_>>>()?,
        ))
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
fn review_interrupted(
    root: &Path,
    db: &Connection,
    w: &Value,
    cfg: &Value,
    rows: &[Value],
) -> Result<String> {
    let checks = names(&cfg["window_checks"])?;
    let witnesses = names(&cfg["window_witnesses"])?;
    fresh(
        !checks.is_empty()
            && !witnesses.is_empty()
            && rows.first().is_some_and(|row| row[6] == "RECONCILED")
            && rows.last().is_some_and(|row| row[6] == "AGENT_INCOMPLETE"),
    )?;
    let mut audits = vec![];
    let mut last = BTreeMap::new();
    let mut observed = BTreeSet::new();
    for row in rows {
        let id = s(&row[0])?;
        let events = audit_rows(root, id)?;
        let calls = events.iter().filter(|e| {
            e["code"]
                .as_str()
                .is_some_and(|code| code.starts_with("CLI "))
        });
        if row[6] == "RECONCILED" {
            fresh(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM events WHERE job=? AND state='unknown')",
                [id],
                |r| r.get(0),
            )?)?;
            for e in calls {
                fresh(e["result"] == "CANCELLED" && e["exit"].is_null())?;
            }
            last.clear();
            observed.clear();
        } else {
            for e in calls {
                fresh(matches!(s(&e["result"])?, "OK" | "CLI_FAILED") && e["exit"].is_i64())?;
                let alias = s(&e["alias"])?.to_owned();
                if e["output_omitted"] == true {
                    observed.remove(&alias);
                } else if matches!(s(&e["result"])?, "OK" | "CLI_FAILED") && e["exit"].is_i64() {
                    observed.insert(alias.clone());
                }
                last.insert(alias, e.clone());
            }
        }
        audits.push(events);
    }
    let activations = audits[0]
        .iter()
        .filter(|e| e["code"] == "WINDOW_SCOPE_ENABLED")
        .collect::<Vec<_>>();
    fresh(
        activations.len() == 1
            && ["grant", "revision"]
                .iter()
                .all(|&k| activations[0][k] == w[k])
            && activations[0]["window"] == w["id"],
    )?;
    fresh(witnesses.is_subset(&observed))?;
    for alias in checks {
        let e = last.get(&alias).ok_or_else(|| anyhow!("STALE"))?;
        fresh(
            e["output_omitted"] != true
                && e["status_check"] == true
                && e["verified"] == true
                && e["exit"] == 0
                && e["result"] == "OK",
        )?;
    }
    Ok(digest(&json!(["interrupted", w, rows, audits])))
}
fn review_inner(root: &Path, db: &Connection, w: &Value, record: &Value) -> Result<String> {
    fresh(
        w["grant"] == digest(record)
            && w["state"] == "failed"
            && w["cleanup_due"] == 0
            && w["action"] == "close"
            && w["launched"] == 1
            && ["expires_at", "hard_end", "proof"]
                .iter()
                .all(|&k| w[k].is_null())
            && has_table(db, "window_releases")?,
    )?;
    let elevated = elevated(db, w)?.ok_or_else(|| anyhow!("STALE"))?;
    let latest = s(&w["latest"])?;
    fresh(elevated || recovery_choice(db, w, latest)?)?;
    let rows = release_rows(db, w)?;
    fresh(
        rows.first().is_some_and(|row| row[0] == w["id"])
            && rows.last().is_some_and(|row| row[0] == latest),
    )?;
    for row in &rows {
        let id = s(&row[0])?;
        fresh(
            job(id)
                && row[1] == if row[0] == w["id"] { "open" } else { "close" }
                && (row[2].is_null() || row[2] == "unknown" || row[2] == "failed")
                && row[3].is_null()
                && row[4].is_null()
                && row[8] == w["grant"]
                && row[9] == w["revision"],
        )?;
        if elevated && row[5] == "cancelled" && row[6] == "RECONCILED" && row[7].is_null() {
            continue;
        }
        fresh(row[5] == "blocked" && row[6] == "AGENT_INCOMPLETE")?;
        let report = raw(
            &root.join(format!("in/report-{id}.json")),
            8 * 1024 * 1024,
            false,
        )?;
        fresh(crate::sha(&report) == crate::decode(s(&row[7])?.as_bytes())?["report"])?;
        let doc = crate::decode(&report)?;
        fresh(
            doc["job"] == id
                && doc["revision"] == row[9]
                && doc["grant"] == row[8]
                && doc["partial"] == true
                && (doc["deployment"].is_null() || doc["deployment"] == json!({})),
        )?;
        if let Some(expected) = doc.get("partial_returned") {
            let body = raw(
                &root.join(format!("in/delivery-{id}.json")),
                4 * 1024 * 1024,
                false,
            )?;
            fresh(crate::sha(&body) == *expected)?;
        }
    }
    let cfg = &record["config"];
    if elevated {
        return review_interrupted(root, db, w, cfg, &rows);
    }
    let opening = audit_rows(root, s(&w["id"])?)?;
    fresh(
        opening.len() == 2
            && opening[0]["code"] == "WINDOW_SCOPE_DEFAULT"
            && opening[1]["code"] == "TASK_WINDOW"
            && opening[0]["window"] == w["id"]
            && opening.iter().all(|x| x["grant"] == w["grant"]),
    )?;
    let events = audit_rows(root, latest)?;
    let approvals = events
        .iter()
        .filter(|e| e["code"] == "WINDOW_RECOVERY_APPROVED")
        .collect::<Vec<_>>();
    fresh(
        approvals.len() == 1
            && approvals[0]["window"] == w["id"]
            && approvals[0]["grant"] == w["grant"]
            && approvals[0]["revision"] == w["revision"],
    )?;
    let mut checks = string_set(&cfg["window_checks"]);
    if let Some(pin) = approvals[0]["recovery_digest"].as_str() {
        let actual: String = db.query_row(
            "SELECT digest FROM window_recovery_pins WHERE job=?",
            [latest],
            |r| r.get(0),
        )?;
        let offer = recovery_offer(root, cfg, s(&w["grant"])?, s(&w["id"])?)?
            .ok_or_else(|| anyhow!("STALE"))?;
        fresh(pin == actual && pin == digest(&offer))?;
        for b in arr(&offer["bindings"])? {
            checks.insert(s(&b["alias"])?.to_owned());
        }
    }
    fresh(!checks.is_empty())?;
    for a in &checks {
        let last = events
            .iter()
            .rev()
            .find(|e| {
                e["code"].as_str().is_some_and(|v| v.starts_with("CLI "))
                    && e["alias"] == a.as_str()
            })
            .ok_or_else(|| anyhow!("STALE"))?;
        fresh(
            last["output_omitted"] != true
                && last["status_check"] == true
                && last["verified"] == true
                && last["result"] == "OK"
                && last["exit"] == 0,
        )?;
    }
    Ok(digest(&json!([w, rows, opening, events])))
}
pub fn release_review(root: &Path, db: &Connection, w: &Value, record: &Value) -> Option<String> {
    let actual = lookup(db, w["latest"].as_str()?).ok()??;
    if ["id", "latest", "target", "revision", "grant"]
        .iter()
        .any(|&k| actual[k] != w[k])
    {
        return None;
    }
    review_inner(root, db, &actual, record).ok()
}
pub(super) fn release_unverified(root: &Path, r: &Value, route: &Value) -> Result<()> {
    fresh(
        exact(
            r,
            &[
                "action", "id", "latest", "target", "revision", "grant", "review", "confirm",
            ],
        ) && r["confirm"] == true
            && r["action"] == "release_unverified"
            && job(s(&r["latest"])?)
            && key(s(&r["review"])?),
    )?;
    let _lock = locked(root)?;
    let mut db = db_at(root, true)?;
    let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let w = lookup(&tx, s(&r["latest"])?)?.ok_or_else(|| anyhow!("STALE"))?;
    fresh(
        ["id", "latest", "target", "revision", "grant"]
            .iter()
            .all(|&k| r[k] == w[k]),
    )?;
    let records = crate::grants::records(root, route)?;
    fresh(review_inner(root, &tx, &w, &records[s(&w["target"])?])? == r["review"])?;
    tx.execute(
        "INSERT INTO window_releases VALUES(?,?,?,?,?,?,?)",
        params![
            s(&w["id"])?,
            s(&w["latest"])?,
            s(&w["grant"])?,
            s(&w["revision"])?,
            s(&w["target"])?,
            s(&r["review"])?,
            stamp()
        ],
    )?;
    fresh(tx.execute("UPDATE test_windows SET state='released_unverified' WHERE id=? AND latest=? AND state='failed' AND cleanup_due=0",params![s(&w["id"])?,s(&w["latest"])?])?==1)?;
    tx.commit()?;
    Ok(())
}
