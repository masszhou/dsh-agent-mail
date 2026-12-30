use agent_mail as mail;
use agent_mail::{db, mail::Host};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

pub fn source() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}
pub fn node(name: &str, home: &Path) -> Command {
    let mut cmd = Command::new("node");
    cmd.arg(source().join("test").join(name))
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .current_dir(home);
    cmd
}
pub fn setup(root: &Path, target: &str, limit: i64) -> Result<()> {
    mail::init(root)?;
    mail::write_json(
        &root.join("route.json"),
        &json!({"binary":"/usr/bin/false","targets":{target:{"handler":"text-only"}},"hourly_limit":limit}),
    )
}
pub fn open(root: &Path) -> Result<Host> {
    Host::open(root, Default::default(), true)
}
pub fn request(target: &str) -> Value {
    let id = mail::new_id();
    let now = mail::now();
    json!({"v":2,"id":id,"task":id,"target":target,"context":[],"created_at":now,
        "expires_at":mail::after(&now,3600).unwrap()})
}
pub fn send(root: &Path, r: &Value) -> Result<()> {
    let id = mail::string(r, "id")?;
    ensure!(mail::uid(id));
    mail::write_json(&root.join(format!("out/{id}.json")), r)
}
pub fn get(root: &Path, id: &str) -> Result<Value> {
    ensure!(mail::uid(id));
    mail::read_json(&root.join(format!("in/{id}.json")), 8192)
}
pub fn count(h: &Host, sql: &str) -> Result<usize> {
    Ok(h.db.query_row(sql, [], |r| r.get(0))?)
}
pub fn integrity(h: &Host) -> Result<()> {
    ensure!(db::text(&h.db, "PRAGMA integrity_check", [])?.as_deref() == Some("ok"));
    Ok(())
}
pub fn next(h: &Host) -> Result<Option<Value>> {
    db::text(
        &h.db,
        "SELECT request FROM jobs WHERE state='accepted' ORDER BY rowid LIMIT 1",
        [],
    )?
    .map(|s| mail::decode(s.as_bytes()))
    .transpose()
}
pub fn echo(h: &Host, r: &Value, result: &str) -> Result<()> {
    let job = mail::string(r, "id")?;
    h.fence(job, "text-only")?;
    h.change(job, "running", "RUNNING", "host", None)?;
    h.change(job, "completed", "ANSWER", "none", Some(result))
}

pub struct Peer {
    child: mail::child::ChildGuard,
    stdout: Receiver<std::io::Result<String>>,
}
impl Peer {
    pub fn spawn(cmd: &mut Command) -> Result<Self> {
        use std::os::unix::process::CommandExt;
        let mut child = cmd
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .process_group(0)
            .spawn()?;
        let output = child.stdout.take().context("STDOUT")?;
        let (sender, stdout) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(output).lines() {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            child: mail::child::ChildGuard(child),
            stdout,
        })
    }
    pub fn send(&mut self, line: &str) -> Result<()> {
        let input = self.child.0.stdin.as_mut().context("STDIN")?;
        writeln!(input, "{line}")?;
        input.flush()?;
        Ok(())
    }
    pub fn line(&self, seconds: u64, mut poll: impl FnMut() -> Result<()>) -> Result<String> {
        let until = Instant::now() + Duration::from_secs(seconds);
        loop {
            match self.stdout.recv_timeout(Duration::from_millis(20)) {
                Ok(line) => return Ok(line?),
                Err(RecvTimeoutError::Disconnected) => bail!("PEER_CLOSED"),
                Err(RecvTimeoutError::Timeout) => {}
            }
            ensure!(Instant::now() < until, "PEER_TIMEOUT");
            poll()?;
        }
    }
    pub fn next_line(&self) -> Result<Option<String>> {
        Ok(self.stdout.try_recv().ok().transpose()?)
    }
    pub fn done(&mut self) -> Result<bool> {
        if let Some(code) = self.child.0.try_wait()? {
            ensure!(code.success(), "PEER_EXIT {code}");
            return Ok(true);
        }
        Ok(false)
    }
    pub fn finish(mut self, seconds: u64) -> Result<()> {
        drop(self.child.0.stdin.take());
        let until = Instant::now() + Duration::from_secs(seconds);
        while !self.done()? {
            ensure!(Instant::now() < until, "PEER_TIMEOUT");
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

pub fn receipt_files(root: &Path) -> Result<Vec<PathBuf>> {
    let mut paths = Vec::new();
    for entry in fs::read_dir(root.join("out"))? {
        let path = entry?.path();
        if path
            .file_stem()
            .and_then(|n| n.to_str())
            .is_some_and(mail::uid)
        {
            paths.push(path)
        }
    }
    Ok(paths)
}

/// A deterministic replacement for the *model process only*. The actual Host
/// must parse events, verify the nonce and account for its own limits.
pub fn text_model(dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    let node = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join("node"))
        .find(|p| p.is_file())
        .context("NODE_REQUIRED")?;
    let path = dir.join("fixture.cjs");
    let mut script = format!("#!{}\n", node.display());
    script.push_str(
        r#"
const fs=require("node:fs"), assert=require("node:assert/strict")
const prompt=fs.readFileSync(0,"utf8")
const parsed=JSON.parse(prompt.slice(prompt.indexOf("{")))
assert.equal(process.argv[2],"exec")
assert(process.argv.includes("--ephemeral"))
assert(process.argv.includes("read-only"))
const {nonce,input}=parsed
assert.match(nonce,/^[a-f0-9]{32}$/)
const result=input.check_exit!=null?"Synthetic review":input.context[0]??"sample"
const response=JSON.stringify({nonce,status:"answered",result})
for (const event of [{type:"thread.started"},{type:"turn.started"},
    {type:"item.completed",item:{type:"agent_message",text:response}},
    {type:"turn.completed",usage:{input_tokens:30,output_tokens:5}}]){
    console.log(JSON.stringify(event))
}
"#,
    );
    mail::put(&path, script.as_bytes())?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    Ok(path)
}
