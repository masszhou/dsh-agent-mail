//! Public failure boundaries. Omit raw output, private notes, command arguments,
//! approval contents, program paths and identifiers from providers.
use crate::*;
use rusqlite::Connection;
use serde_json::json;

fn label(v: &Value) -> Option<&str> {
    v.as_str().filter(|s| {
        !s.is_empty()
            && s.len() <= 64
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !sensitive(s)
    })
}
pub fn summary(db: &Connection, id: &str) -> Result<Value> {
    ensure!(uid(id), "INVALID_ID");
    let step = db::one(
        db,
        "SELECT count(*) AS total,
    coalesce(sum(exit<>0),0) AS nonzero,
    (SELECT exit FROM agent_checks WHERE job=?1 ORDER BY seq DESC LIMIT 1) AS last_exit
    FROM agent_checks WHERE job=?1",
        [id],
    )?
    .context("MISSING_JOB")?;
    let mut latest = db::one(
        db,
        "SELECT phase,reason FROM phase_faults WHERE job=? ORDER BY seq DESC LIMIT 1",
        [id],
    )?
    .unwrap_or_default();
    let runtime = if db::exists(
        db,
        "SELECT 1 FROM sqlite_master WHERE name='runtime_faults' AND type='table'",
        [],
    )? {
        db::one(
            db,
            "SELECT reason FROM runtime_faults WHERE job=? ORDER BY seq DESC LIMIT 1",
            [id],
        )?
    } else {
        None
    };
    // An untrusted command may print a plausible error itself. Only report
    // this as a hint, never a provider attribution or authorization signal.
    if latest.is_null() && runtime.is_none() {
        if let Ok(Some(hint)) = runtime::output_hint(db, id) {
            latest = json!({"phase":"output_hint","reason":hint});
        }
    }
    let ledger = runtime::attempt(db, id).unwrap_or_default();
    let phase = match ledger["phase"].as_str() {
        Some("not_sent")
            if !db::exists(
                db,
                "SELECT 1 FROM events WHERE job=? AND code IN ('DISPATCHING','OPERATOR_STARTED')",
                [id],
            )? =>
        {
            "not_dispatched"
        }
        Some("settled") if ledger["reconciliation_required"] == false => "recorded",
        _ => "unconfirmed",
    };
    Ok(
        json!({"boundary":phase,"phase":label(&latest["phase"]),"reason":label(&latest["reason"]),
   "runtime":runtime.as_ref().and_then(|v|label(&v["reason"])),
   "commands":step["total"],"nonzero":step["nonzero"],"last_exit":step["last_exit"]}),
    )
}
