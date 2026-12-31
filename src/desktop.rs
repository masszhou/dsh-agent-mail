//! Operator commands and the local, one-request Swift bridge.
//! The mailbox has no way to invoke these commands.
use crate::{private as private_dir, read_file as read, sha, uid as is_id};
use anyhow::{anyhow, bail, ensure, Context, Result};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

mod bridge;
mod explain;
mod install;
mod monitor;
mod service;
mod update;

#[cfg(test)]
mod tests;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const PRIVATE_DB: &str = "private/mail-v2.sqlite";

fn home() -> PathBuf {
    std::env::home_dir().expect("Home directory unavailable")
}

pub fn default_root() -> PathBuf {
    home().join("Library/Application Support/AgentMailbox")
}

fn uid() -> u32 {
    // SAFETY: getuid has no preconditions or failure return.
    unsafe { libc::getuid() }
}

fn inspect(root: &Path) -> Result<()> {
    ensure!(
        root.is_absolute() && root.canonicalize()? == root,
        "FOLDERS_INVALID"
    );
    let mut ids = BTreeSet::new();
    for dir in ["", "private", "in", "out", "evidence"] {
        let p = root.join(dir);
        private_dir(&p)?;
        let m = p.symlink_metadata()?;
        ensure!(ids.insert((m.dev(), m.ino())), "FOLDERS_INVALID");
    }
    Ok(())
}

fn table(db: &Connection, name: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [name],
        |r| r.get(0),
    )?)
}

fn query<T>(
    db: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
    row: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>> {
    let mut stmt = db.prepare(sql)?;
    let rows = stmt.query_map(params, row)?;
    Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
}

// A read must never initialize an unused mailbox or recover an absent database.
fn history(root: &Path) -> Result<Option<Connection>> {
    match root.join(PRIVATE_DB).symlink_metadata() {
        Ok(meta) => ensure!(
            meta.is_file() && meta.nlink() == 1 && meta.uid() == uid(),
            "HISTORY_FILE"
        ),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            ensure!(
                !root.join("private/store.json").try_exists()?,
                "HISTORY_MISSING"
            );
            return Ok(None);
        }
        Err(e) => return Err(e.into()),
    }
    let db = crate::db::read(root)?;
    db.execute_batch("PRAGMA query_only=ON; BEGIN")?;
    Ok(Some(db))
}

mod errors;
use errors::diagnostic;
pub use errors::explain;

pub fn run(root: &Path, args: &[String]) -> Result<()> {
    operator(root, args).map_err(diagnostic)
}

fn operator(root: &Path, args: &[String]) -> Result<()> {
    let (cmd, rest) = args.split_first().context("Missing operator command")?;
    match cmd.as_str() {
        "bridge" if rest.is_empty() => bridge::stdio(root),
        "status" => monitor::status(root, rest),
        "check" if rest.is_empty() => service::check(root),
        "decide" if rest.is_empty() => service::decide(root),
        "doctor" if rest.is_empty() => monitor::doctor(root),
        "start" | "stop" if rest.is_empty() => {
            service::launch(root, cmd)?;
            println!("{}", service::status(root)?);
            Ok(())
        }
        "install" | "upgrade" | "rollback" => install::run(root, cmd, rest),
        "update" if rest.is_empty() => update::run(root),
        "stage-tool" if rest.len() == 3 => {
            inspect(root)?;
            ensure!(
                !root.join("private/host-switch.json").try_exists()?,
                "ALREADY_RUNNING"
            );
            let route = crate::route(root)?;
            let record = crate::grants::records(root, &route)?;
            let original = record.get(&rest[0]).context("TOOL_BINDING_REQUIRED")?;
            let req = json!({"action":"stage_tool","target":rest[0],"grant":crate::digest(original),
                "alias":rest[1],"executable":rest[2]});
            crate::consent::command(root, &req, &route)?;
            println!(
                "Candidate staged for review in Agent Mail. No permission or binding changed."
            );
            Ok(())
        }
        _ => bail!("Invalid operator command or arguments"),
    }
}

#[cfg(test)]
mod flows;
