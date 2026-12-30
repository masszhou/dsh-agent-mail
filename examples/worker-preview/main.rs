//! Optional, explicit Host grant for static, already-public material.
//! The default Host and the DSH plugin never install or authorize this driver.
use agent_mail as mail;
use anyhow::{anyhow, bail, ensure, Context, Result};
use regex::Regex;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[cfg(test)]
mod tests;
mod wrangler;

const LIMIT: usize = 1024 * 1024;
const LEASE: i64 = 45 * 60;
const DEADLINE: u64 = 135;

fn name_ok(name: &str) -> bool {
    name.strip_prefix("am-")
        .is_some_and(|s| mail::hex_id(s, 20))
}
fn mime(path: &str) -> &'static str {
    match Path::new(path)
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "json" | "map" => "application/json",
        "html" | "htm" => "text/html",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "tsv" => "text/tab-separated-values",
        "xml" => "application/xml",
        "css" => "text/css",
        "js" | "mjs" => "text/javascript",
        "svg" => "image/svg+xml",
        "webmanifest" => "application/manifest+json",
        "jsonl" => "application/x-ndjson",
        _ => "text/plain",
    }
}
fn source(files: Option<&Value>) -> Result<String> {
    let worker = include_str!("worker.mjs");
    let Some(files) = files else {
        return Ok(format!("const files=null;\n{worker}"));
    };
    let files = files.as_object().context("INVALID")?;
    ensure!((1..=1024).contains(&files.len()), "INVALID");
    let mut total = 0usize;
    let mut table = vec![];
    for (path, text) in files {
        ensure!(
            path.len() <= 512
                && path.starts_with('/')
                && path
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"._~/-".contains(&c))
                && (path == "/"
                    || path[1..]
                        .split('/')
                        .all(|segment| !segment.is_empty() && !segment.starts_with('.'))),
            "INVALID"
        );
        let text = text.as_str().context("INVALID")?;
        total += text.len();
        ensure!(total <= LIMIT, "TOO_LARGE");
        table.push(json!([path, [mime(path), text]]));
    }
    // Never compile submitted text as a program or infer a route from it.
    let literal = serde_json::to_string(&table)?
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    Ok(format!("const files=new Map({literal});\n{worker}"))
}

trait Provider {
    fn invoke(&mut self, work: &Path, args: &[&str], until: Instant) -> Result<wrangler::Response>;
    fn now(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
    fn pause(&self, seconds: u64) {
        std::thread::sleep(Duration::from_secs(seconds));
    }
}

fn tags(row: &Value) -> Result<[String; 2]> {
    let nonce = mail::string(row, "owner")?;
    Ok([format!("am-{nonce}-live"), format!("am-{nonce}-gone")])
}
fn ownership<'a>(entries: &'a [Value], row: &Value) -> Result<&'a str> {
    ensure!((1..10).contains(&entries.len()), "OWNER_UNVERIFIED");
    let allowed = tags(row)?;
    let mut latest = "";
    for entry in entries {
        latest = entry["annotations"]["workers/tag"]
            .as_str()
            .context("OWNER_UNVERIFIED")?;
        ensure!(allowed.iter().any(|tag| tag == latest), "OWNER_UNVERIFIED");
    }
    Ok(latest)
}

fn configure(work: &Path, name: &str) -> Result<()> {
    mail::write_json(
        &work.join("wrangler.json"),
        &json!({"name":name,"main":"worker.mjs",
        "compatibility_date":"2025-01-01","workers_dev":true,"preview_urls":false,
        "send_metrics":false,"observability":{"enabled":false}}),
    )
}

struct Driver<P> {
    records: PathBuf,
    provider: P,
    deadline: Instant,
}
impl<P: Provider> Driver<P> {
    fn new(root: &Path, provider: P) -> Result<Self> {
        mail::private(root).context("LOCAL_STATE")?;
        let records = root.join(".ownership");
        mail::mkdir(&records).context("LOCAL_STATE")?;
        Ok(Self {
            records,
            provider,
            deadline: Instant::now() + Duration::from_secs(DEADLINE),
        })
    }
    fn save(&self, row: &Value) -> Result<()> {
        let name = mail::string(row, "name")?;
        ensure!(name_ok(name), "LOCAL_STATE");
        mail::write_json(&self.records.join(format!("{name}.json")), row)
    }
    fn read(&self, name: &str) -> Result<Option<Value>> {
        let path = self.records.join(format!("{name}.json"));
        let m = match path.symlink_metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        // SAFETY: getuid has no preconditions or failure return.
        ensure!(
            m.is_file()
                && m.uid() == unsafe { libc::getuid() }
                && m.mode() & 0o077 == 0
                && m.nlink() == 1,
            "LOCAL_STATE"
        );
        let mut row = mail::read_json(&path, 1024).context("LOCAL_STATE")?;
        ensure!(
            row["name"] == name
                && row["owner"].as_str().is_some_and(|v| mail::hex_id(v, 20))
                && matches!(
                    row["phase"].as_str(),
                    Some(
                        "publishing"
                            | "live"
                            | "withdrawing"
                            | "withdrawn"
                            | "deleting"
                            | "deleted"
                    )
                ),
            "LOCAL_STATE"
        );
        // Preserve the lease of pre-Rust ownership records.
        if row.get("lease_until").is_none() {
            row["lease_until"] = json!(m.mtime() + LEASE);
        }
        ensure!(
            row["lease_until"].as_i64().is_some_and(|n| n > 0)
                && row.get("last_check").is_none_or(|n| n.as_i64().is_some())
                && row.get("recheck").is_none_or(Value::is_boolean),
            "LOCAL_STATE"
        );
        Ok(Some(row))
    }
    fn execute(&mut self, work: &Path, name: &str, args: &[&str]) -> Result<Option<String>> {
        let response = self.provider.invoke(work, args, self.deadline)?;
        wrangler::interpret(response, name, args[0])
    }
    fn versions(&mut self, work: &Path, name: &str) -> Result<Option<Vec<Value>>> {
        let Some(text) =
            self.execute(work, name, &["versions", "list", "--name", name, "--json"])?
        else {
            return Ok(None);
        };
        let Value::Array(entries) = mail::decode(text.as_bytes()).context("LOOKUP_INVALID")? else {
            bail!("LOOKUP_INVALID")
        };
        Ok(Some(entries))
    }
    fn deploy(
        &mut self,
        work: &Path,
        name: &str,
        row: &mut Value,
        script: &str,
        withdraw: bool,
    ) -> Result<Value> {
        let tag = &tags(row)?[withdraw as usize];
        mail::put(&work.join("worker.mjs"), script.as_bytes())?;
        let stdout = self
            .execute(
                work,
                name,
                &["deploy", "--name", name, "--no-bundle", "--tag", tag],
            )?
            .context("DEPLOY_FAILED")?;
        let re = Regex::new(&format!(
            r"https://({name}\.[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])?\.workers\.dev)(?:[/\s]|$)"
        ))?;
        let hosts = re
            .captures_iter(&stdout)
            .map(|p| p[1].to_owned())
            .collect::<BTreeSet<_>>();
        ensure!(hosts.len() == 1, "HOST_UNVERIFIED");
        let host = hosts.first().unwrap();
        ensure!(row.get("host").is_none_or(|h| h == host), "HOST_CHANGED");
        for delay in 0..=2 {
            self.provider.pause(delay);
            let Some(entries) = self.versions(work, name)? else {
                continue;
            };
            if entries.is_empty() || ownership(&entries, row)? != tag {
                continue;
            }
            row["phase"] = json!(if withdraw { "withdrawn" } else { "live" });
            row["host"] = json!(host);
            row["withdrawn"] = json!(withdraw);
            row["lease_until"] = json!(self.provider.now() + LEASE);
            self.save(row)?;
            return Ok(if withdraw {
                json!({"state":"withdrawn"})
            } else {
                json!({"state":"live","host":host})
            });
        }
        bail!("DEPLOY_UNCONFIRMED")
    }
    fn remove(&mut self, work: &Path, name: &str, row: &mut Value, recovery: bool) -> Result<bool> {
        let entries = self.versions(work, name)?;
        let recheck = row["recheck"].as_bool().unwrap_or(matches!(
            row["phase"].as_str(),
            Some("publishing" | "withdrawing" | "deleting" | "deleted")
        ));
        if row["phase"] == "deleted" && !recheck {
            ensure!(entries.is_none(), "NAME_REUSED");
            return Ok(false);
        }
        let existed = entries.is_some();
        if let Some(versions) = entries {
            ownership(&versions, row)?;
            row["phase"] = json!("deleting");
            row["recheck"] = json!(recheck);
            self.save(row)?;
            self.execute(work, name, &["delete", name])?;
        }
        // A successful CLI exit is not proof of withdrawal.
        for delay in 0..=2 {
            self.provider.pause(delay);
            if let Some(remaining) = self.versions(work, name)? {
                ownership(&remaining, row)?;
                continue;
            }
            row["phase"] = json!("deleted");
            row["recheck"] = json!(recheck && !recovery);
            self.save(row)?;
            return Ok(existed);
        }
        bail!("DELETE_UNCONFIRMED")
    }

    fn recover(&mut self, work: &Path) -> Result<Value> {
        let now = self.provider.now();
        let mut pending = 0;
        let mut removed = 0;
        let mut due = vec![];
        // Enumerate only privately recorded names. No account listing.
        for item in fs::read_dir(&self.records)? {
            let path = item?.path();
            let Some(name) = path
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".json"))
                .filter(|v| name_ok(v))
            else {
                continue;
            };
            let Ok(Some(row)) = self.read(name) else {
                pending += 1;
                continue;
            };
            if row["phase"] == "deleted" && row["recheck"] == false {
                continue;
            }
            let expiry = row["lease_until"].as_i64().context("LOCAL_STATE")?;
            if expiry <= now {
                due.push((
                    row["last_check"].as_i64().unwrap_or(0),
                    expiry,
                    name.to_owned(),
                    row,
                ));
            }
        }
        due.sort_by(|x, y| (&x.0, &x.1, &x.2).cmp(&(&y.0, &y.1, &y.2)));
        let total = due.len();
        for (i, (_, _, name, mut row)) in due.into_iter().enumerate() {
            if i >= 5
                || self
                    .deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs()
                    < 5
            {
                pending += total - i;
                break;
            }
            let result = (|| -> Result<bool> {
                row["last_check"] = json!(self.provider.now());
                self.save(&row)?;
                let dir = work.join(&name);
                mail::mkdir(&dir)?;
                configure(&dir, &name)?;
                self.remove(&dir, &name, &mut row, true)
            })();
            match result {
                Ok(true) => removed += 1,
                Ok(false) => {}
                Err(e) if e.to_string() == "AUTH" => bail!("AUTH_REQUIRED_CLEANUP"),
                Err(_) => pending += 1,
            }
        }
        Ok(json!({"state":"recovered","removed":removed,"pending":pending}))
    }
    fn operate(&mut self, work: &Path, action: &str, name: &str, script: &str) -> Result<Value> {
        configure(work, name)?;
        let row = self.read(name)?;
        if action == "publish" {
            ensure!(row.is_none(), "ALREADY_RESERVED");
            ensure!(self.versions(work, name)?.is_none(), "NAME_EXISTS");
            let nonce = hex::encode(rand::random::<[u8; 10]>());
            let mut row = json!({"name":name,"owner":nonce,"phase":"publishing","withdrawn":false,
                "lease_until":self.provider.now()+LEASE});
            // Persist the ownership nonce before the call that can create a resource.
            self.save(&row)?;
            return self.deploy(work, name, &mut row, script, false);
        }
        let mut row = row.context("NOT_OWNED")?;
        if action == "delete" {
            self.remove(work, name, &mut row, false)?;
            return Ok(json!({"state":"deleted"}));
        }
        ensure!(
            row["phase"] != "deleted" && row["phase"] != "deleting",
            "DELETE_PENDING"
        );
        let entries = self.versions(work, name)?.context("ALREADY_ABSENT")?;
        if ownership(&entries, &row)? == tags(&row)?[1] && row["phase"] == "withdrawn" {
            return Ok(json!({"state":"withdrawn"}));
        }
        row["phase"] = json!("withdrawing");
        row["lease_until"] = json!(self.provider.now() + LEASE);
        self.save(&row)?;
        self.deploy(work, name, &mut row, script, true)
    }
    fn handle(&mut self, request: &Value) -> Result<Value> {
        let action = request["action"].as_str().context("INVALID")?;
        let _lock = mail::lock_file(&self.records.join("lock"), false).map_err(|e| {
            if e.to_string() == "ALREADY_RUNNING" {
                anyhow!("BUSY")
            } else {
                anyhow!("LOCAL_STATE")
            }
        })?;
        let tmp = mail::scratch()?;
        if action == "recover" {
            ensure!(mail::keys(request, &["action"], &[]), "INVALID");
            return self.recover(tmp.path());
        }
        let name = request["name"]
            .as_str()
            .filter(|s| name_ok(s))
            .context("INVALID")?;
        let keys: &[&str] = match action {
            "publish" => &["action", "name", "files"],
            "withdraw" | "delete" => &["action", "name"],
            _ => bail!("INVALID"),
        };
        ensure!(mail::keys(request, keys, &[]), "INVALID");
        let script = source(request.get("files"))?;
        match self.operate(tmp.path(), action, name, &script) {
            Err(e) if e.to_string() == "AUTH" && self.read(name)?.is_some() => {
                bail!("AUTH_REQUIRED_CLEANUP")
            }
            result => result,
        }
    }
}

fn reply(result: Result<Value>) -> Value {
    let Err(err) = result else {
        return result.unwrap();
    };
    let msg = err.to_string();
    let code = match msg.as_str() {
        "AUTH" => return json!({"state":"auth"}),
        "INVALID"
        | "BUSY"
        | "TOO_LARGE"
        | "LOCAL_STATE"
        | "LOOKUP_INVALID"
        | "OWNER_UNVERIFIED"
        | "HOST_UNVERIFIED"
        | "HOST_CHANGED"
        | "DEPLOY_UNCONFIRMED"
        | "NAME_REUSED"
        | "DELETE_UNCONFIRMED"
        | "AUTH_REQUIRED_CLEANUP"
        | "ALREADY_RESERVED"
        | "NAME_EXISTS"
        | "NOT_OWNED"
        | "DELETE_PENDING"
        | "ALREADY_ABSENT"
        | "CLI_TIMEOUT"
        | "CLI_UNAVAILABLE"
        | "CLI_OUTPUT_LIMIT"
        | "LOOKUP_FAILED"
        | "DELETE_FAILED"
        | "DEPLOY_FAILED" => msg.as_str(),
        _ => "LOCAL_FAILURE",
    };
    json!({"state":"error","code":code})
}
fn parse(input: impl Read) -> Result<Value> {
    let mut buf = vec![];
    input.take((8 * LIMIT + 1) as u64).read_to_end(&mut buf)?;
    ensure!(buf.len() <= 8 * LIMIT, "TOO_LARGE");
    mail::decode(&buf).context("INVALID")
}
fn cli() -> Result<Value> {
    ensure!(std::env::args_os().len() == 1, "INVALID");
    let request = parse(io::stdin().lock())?;
    let executable = std::env::current_exe()?.canonicalize()?;
    let root = executable.parent().context("LOCAL_STATE")?;
    Driver::new(root, wrangler::Cli::new(root))?.handle(&request)
}
fn main() {
    // SAFETY: no other threads or library calls have been started yet.
    unsafe {
        libc::umask(0o077);
    }
    println!("{}", reply(cli()));
}
