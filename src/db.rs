//! The host database remains authoritative when file projections are interrupted.
use crate::*;
use rusqlite::{Connection, OpenFlags, OptionalExtension, Params};
use serde_json::json;
use std::time::Duration;

pub fn rows(db: &Connection, sql: &str, p: impl Params) -> Result<Vec<Value>> {
    let mut stmt = db.prepare(sql)?;
    let names: Vec<_> = stmt.column_names().into_iter().map(str::to_owned).collect();
    let mut rows = stmt.query(p)?;
    let mut out = vec![];
    while let Some(row) = rows.next()? {
        let mut obj = Map::new();
        for (i, key) in names.iter().enumerate() {
            use rusqlite::types::ValueRef as V;
            let v = match row.get_ref(i)? {
                V::Null => Value::Null,
                V::Integer(n) => n.into(),
                V::Real(n) => n.into(),
                V::Text(b) => std::str::from_utf8(b)?.into(),
                V::Blob(_) => bail!("BLOB_FIELD"),
            };
            obj.insert(key.clone(), v);
        }
        out.push(Value::Object(obj));
    }
    Ok(out)
}
pub fn one(db: &Connection, sql: &str, p: impl Params) -> Result<Option<Value>> {
    let mut res = rows(db, sql, p)?;
    ensure!(res.len() <= 1, "NON_UNIQUE");
    Ok(res.pop())
}
pub fn exists(db: &Connection, sql: &str, p: impl Params) -> Result<bool> {
    Ok(db.query_row(sql, p, |_| Ok(())).optional()?.is_some())
}
pub fn text(db: &Connection, sql: &str, p: impl Params) -> Result<Option<String>> {
    Ok(db.query_row(sql, p, |r| r.get(0)).optional()?)
}
fn open(root: &Path, read_only: bool) -> Result<Connection> {
    private(&root.join("private"))?;
    let marker = root.join("private/store.json");
    let file = root.canonicalize()?.join("private/mail-v2.sqlite");
    let m = match marker.symlink_metadata() {
        Ok(_) => Some(read_json(&marker, 512).context("HISTORY_MARKER")?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    match file.symlink_metadata() {
        Ok(s) => ensure!(
            s.is_file() && s.nlink() == 1 && s.uid() == unsafe { libc::getuid() },
            "HISTORY_FILE"
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ensure!(m.is_none() && !read_only, "HISTORY_MISSING")
        }
        Err(e) => return Err(e.into()),
    };
    let flags = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else if m.is_some() {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    };
    let db = Connection::open_with_flags(&file, flags | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
    db.busy_timeout(Duration::from_secs(5))?;
    db.execute_batch("PRAGMA foreign_keys=ON;PRAGMA trusted_schema=OFF;")?;
    if let Some(obj) = m {
        let id = string(&obj, "store")?;
        ensure!(
            keys(&obj, &["store", "dispatch"], &[]) && uid(id),
            "HISTORY_MARKER"
        );
        ensure!(exists(&db,"SELECT 1 FROM mailbox_identity WHERE id=? AND (SELECT count(*) FROM mailbox_identity)=1",[id])?,"HISTORY_MISMATCH");
        if !obj["dispatch"].is_null() {
            let job = string(&obj, "dispatch")?;
            ensure!(uid(job)&&exists(&db,"SELECT 1 FROM events e JOIN jobs j ON e.job=j.id JOIN deliveries d ON d.id=j.id AND d.job=j.id WHERE e.job=? AND e.state='dispatching'",[job])?,"HISTORY_ROLLBACK");
        }
    } else {
        for entry in fs::read_dir(root.join("in"))? {
            if let Some(id) = entry?
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
                .filter(|id| uid(id))
            {
                ensure!(
                    exists(&db, "SELECT 1 FROM deliveries WHERE id=?", [id])
                        .context("HISTORY_ORPHANS")?,
                    "HISTORY_ORPHANS"
                );
            }
        }
    }
    Ok(db)
}
pub fn read(root: &Path) -> Result<Connection> {
    open(root, true)
}
/// Acquire the write reservation before any reads. Concurrent readers upgrading
/// deferred transactions otherwise get SQLITE_BUSY without waiting for the timeout.
pub fn write(db: &Connection) -> Result<rusqlite::Transaction<'_>> {
    Ok(rusqlite::Transaction::new_unchecked(
        db,
        rusqlite::TransactionBehavior::Immediate,
    )?)
}
pub fn connect(root: &Path) -> Result<Connection> {
    init(root)?;
    let db = open(root, false)?;
    db.execute_batch("PRAGMA synchronous=FULL;")?;
    if db.pragma_query_value(None, "user_version", |r| r.get::<_, i64>(0))? == 0
        && !exists(
            &db,
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='work_items'",
            [],
        )?
    {
        let tx = write(&db)?;
        tx.execute_batch(include_str!("schema.sql"))?;
        if text(
            &tx,
            "SELECT sql FROM sqlite_master WHERE name='one_window'",
            [],
        )?
        .is_some_and(|s| !s.contains("released_unverified"))
        {
            tx.execute("DROP INDEX one_window", [])?;
        }
        tx.execute_batch("CREATE UNIQUE INDEX IF NOT EXISTS one_window ON test_windows(target) WHERE state NOT IN ('closed','released_unverified');")?;
        tx.commit()?;
    }
    // Dispatch receipts and per-job production approvals are strictly additive across upgrades.
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS dispatch_records(
   job TEXT PRIMARY KEY,epoch INTEGER NOT NULL,kind TEXT NOT NULL,heartbeat INTEGER NOT NULL,
   completion TEXT,digest TEXT);
   CREATE TABLE IF NOT EXISTS production_approvals(
   job TEXT PRIMARY KEY,grant_id TEXT NOT NULL,revision TEXT NOT NULL,
   tools TEXT NOT NULL,stamp TEXT NOT NULL);",
    )?;
    Ok(db)
}
pub fn enroll(root: &Path, db: &Connection) -> Result<()> {
    let tx = write(db)?;
    if !exists(&tx, "SELECT id FROM mailbox_identity", [])? {
        tx.execute("INSERT INTO mailbox_identity VALUES(?)", [new_id()])?;
    }
    for entry in fs::read_dir(root.join("in"))? {
        let path = entry?.path();
        if let Some(id) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_suffix(".reject"))
            .filter(|id| uid(id))
        {
            if exists(&tx, "SELECT 1 FROM rejected WHERE id=?", [id])? {
                continue;
            }
            let denial = read_json(&path, 512)?;
            let code = string(&denial, "code")?;
            ensure!(
                keys(&denial, &["code", "id"], &[])
                    && denial["id"] == id
                    && matches!(
                        code,
                        "ID_CONFLICT" | "SENSITIVE_INPUT" | "BAD_PREVIOUS" | "SOURCE_UNCONFIRMED"
                    ),
                "HISTORY_DENIAL"
            );
            tx.execute("INSERT INTO rejected VALUES (?,?)", [id, code])?;
        }
    }
    let last = text(
        &tx,
        "SELECT job FROM events WHERE state='dispatching' ORDER BY rowid DESC LIMIT 1",
        [],
    )?;
    tx.commit()?;
    checkpoint(root, db, last.as_deref())
}
pub fn checkpoint(root: &Path, db: &Connection, job: Option<&str>) -> Result<()> {
    let id = text(
        db,
        "SELECT id FROM mailbox_identity WHERE (SELECT COUNT(*) FROM mailbox_identity)=1",
        [],
    )?
    .context("HISTORY_MISMATCH")?;
    ensure!(uid(&id), "HISTORY_MISMATCH");
    write_json(
        &root.join("private/store.json"),
        &json!({"store":id,"dispatch":job}),
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rollback_and_marker() -> Result<()> {
        let r = crate::scratch()?;
        let root = r.path();
        let db = connect(root)?;
        enroll(root, &db)?;
        assert!(read(root).is_ok());
        checkpoint(root, &db, Some(&new_id()))?;
        assert!(read(root)
            .unwrap_err()
            .to_string()
            .contains("HISTORY_ROLLBACK"));
        drop(db);
        fs::remove_file(root.join("private/mail-v2.sqlite"))?;
        assert!(connect(root)
            .unwrap_err()
            .to_string()
            .contains("HISTORY_MISSING"));
        Ok(())
    }
    #[test]
    fn orphan_receipt() -> Result<()> {
        let tmp = crate::scratch()?;
        let p = tmp.path();
        init(p)?;
        put(&p.join(format!("in/{}.json", new_id())), b"{}")?;
        assert!(connect(p)
            .unwrap_err()
            .to_string()
            .contains("HISTORY_ORPHANS"));
        Ok(())
    }
}
