//! Offline compatibility backend. Only freshly allocated, pinned lab objects
//! are eligible for execution or cleanup. No mail-supplied container selector.
use super::*;
use crate::{decode, hex_id, keys, sensitive, sha, valid_text};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const MAX_TURNS: usize = 40;
const GUIDE: &str = include_str!("lab.txt");
const STAGING: &str = include_str!("lab-stage.txt");
const PACK: &str = include_str!("lab-pack.sh");
const UNPACK: &str = include_str!("lab-unpack.cjs");
const GATEWAY: &str = include_str!("lab-gateway.cjs");
const CLOSED: &str = include_str!("lab-closed.cjs");
const PROBE: &str = include_str!("lab-probe.cjs");
const WRAP: &str = r#"/bin/sh -eu -s 2>&1; rc=$?; if [ "$rc" -ge 125 ]; then echo "Shell exit $rc"; exit 124; fi; exit "$rc""#;
const COLLECT: &str = r#"cd /work/output
for file in * .[!.]* ..?*; do
  if [ ! -e "$file" ] && [ ! -L "$file" ]; then continue; fi
  case "$file" in .*|*[!a-zA-Z0-9._-]*) exit 1 ;; esac
  test -f "$file" && test ! -x "$file" && test ! -L "$file" || exit 1
  printf '%s ' "$file"
  base64 <"$file" | tr -d '\n'
  echo
done
"#;
type Response = (i32, Vec<u8>);

fn validate_package(raw: &[u8]) -> Result<usize> {
    let value = decode(raw)?;
    let files = value.as_array().context("LAB_PACKAGE")?;
    ensure!((1..=5000).contains(&files.len()), "LAB_PACKAGE_COUNT");
    let (mut seen, mut parents) = (BTreeSet::new(), BTreeSet::new());
    let mut total = 0;
    for item in files {
        let tuple = item.as_array().context("LAB_ENTRY")?;
        ensure!(
            tuple.len() == 3 && matches!(tuple[1].as_u64(), Some(0 | 1)),
            "LAB_ENTRY"
        );
        let p = tuple[0].as_str().context("LAB_NAME")?;
        ensure!(
            p.len() <= 512
                && !p.contains('\\')
                && !p.chars().any(|c| c.is_control())
                && !parents.contains(p)
                && seen.insert(p),
            "LAB_NAME"
        );
        let parts: Vec<_> = p.split('/').collect();
        ensure!(
            parts.len() <= 32
                && parts
                    .iter()
                    .all(|n| !matches!(*n, "" | "." | ".." | ".git") && n.len() <= 255),
            "LAB_NAME"
        );
        for i in 1..parts.len() {
            let prefix = parts[..i].join("/");
            ensure!(!seen.contains(prefix.as_str()), "LAB_NAME");
            parents.insert(prefix);
        }
        total += STANDARD
            .decode(tuple[2].as_str().context("LAB_PAYLOAD")?)?
            .len();
        ensure!(total <= 32 * 1024 * 1024, "LAB_PACKAGE_LIMIT");
    }
    Ok(files.len())
}

fn output(files: &mut BTreeMap<String, Vec<u8>>, data: &[u8]) -> Result<()> {
    let mut total: usize = files.values().map(Vec::len).sum();
    for line in std::str::from_utf8(data)?.lines() {
        let (name, encoded) = line.split_once(' ').context("LAB_OUTPUT")?;
        ensure!(
            (1..=181).contains(&name.len())
                && name.as_bytes()[0].is_ascii_alphanumeric()
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c)),
            "LAB_OUTPUT_PATH"
        );
        let ext = name
            .rsplit_once('.')
            .context("LAB_OUTPUT_EXT")?
            .1
            .to_ascii_lowercase();
        ensure!(
            matches!(
                ext.as_str(),
                "txt" | "md" | "json" | "csv" | "tsv" | "log" | "patch" | "diff"
            ),
            "LAB_OUTPUT_EXT"
        );
        let bytes = STANDARD.decode(encoded)?;
        total += bytes.len();
        let body = std::str::from_utf8(&bytes)?;
        ensure!(
            total <= 2 * 1024 * 1024
                && files.len() < 32
                && valid_text(body)
                && !sensitive(body)
                && !body.trim_start().starts_with("#!")
                && !files.contains_key(name),
            "LAB_OUTPUT_INVALID"
        );
        files.insert(name.into(), bytes);
    }
    Ok(())
}

fn observed(item: &Value) -> bool {
    keys(item, &["status", "bytes", "response_sha256"], &[])
        && item["status"]
            .as_u64()
            .is_some_and(|s| (100..=599).contains(&s))
        && item["bytes"].as_u64().is_some_and(|n| n < (1 << 53))
        && item["response_sha256"]
            .as_str()
            .is_some_and(|s| hex_id(s, 64))
}

fn safe_summary(s: &str) -> bool {
    s.len() <= 1100
        && valid_text(s)
        && !sensitive(s)
        && ![
            "/private/",
            "/var/",
            "/etc/",
            "/tmp/",
            "/Library/",
            "/Volumes/",
            "op://",
        ]
        .iter()
        .any(|v| s.contains(v))
}

fn launch_args(
    image: &str,
    timeout: u64,
    project: Option<&Path>,
    gateway: bool,
    peer: Option<&str>,
) -> Result<Vec<String>> {
    ensure!(hex_id(image, 64) && timeout > 0, "LAB_SCOPE");
    if let Some(id) = peer {
        ensure!(
            hex_id(id, 64) && project.is_none() && !gateway,
            "LAB_NETWORK"
        );
    }
    let mut args="run --detach --rm --pull=never --http-proxy=false --read-only --image-volume=ignore --no-healthcheck --log-driver=none --cap-drop=ALL --security-opt=no-new-privileges --user=65534:65534 --pids-limit=128 --cpus=2 --workdir=/work --env=HOME=/work"
        .split_whitespace().map(str::to_owned).collect::<Vec<_>>();
    args.push(peer.map_or_else(
        || "--network=none".into(),
        |cid| format!("--network=container:{cid}"),
    ));
    args.push(format!("--timeout={timeout}"));
    if let Some(p) = project {
        let source = p.to_str().context("LAB_SOURCE")?;
        ensure!(
            p.canonicalize()? == p
                && !source.contains(':')
                && p.file_name().is_some_and(|s| s == "project"),
            "LAB_SOURCE"
        );
        args.extend([
            "--memory=2g".into(),
            "--tmpfs=/work:rw,nosuid,nodev,size=768M,mode=1777".into(),
            "--volume".into(),
            format!("{source}:/project:ro"),
        ]);
    } else {
        args.extend([
            "--memory=1g".into(),
            "--tmpfs=/work:rw,nosuid,nodev,size=512M,mode=1777".into(),
        ]);
    }
    if gateway {
        args.extend([
            "--entrypoint=node".into(),
            image.into(),
            "-e".into(),
            GATEWAY.into(),
        ]);
    } else {
        args.extend([
            "--entrypoint=/bin/sleep".into(),
            image.into(),
            timeout.to_string(),
        ]);
    }
    Ok(args)
}

trait Engine {
    fn execute(
        &self,
        args: &[&str],
        data: &[u8],
        seconds: u64,
        max: usize,
        poll: &mut Notify<'_>,
    ) -> Result<Response>;
}
struct Podman(&'static str);
impl Engine for Podman {
    fn execute(
        &self,
        args: &[&str],
        data: &[u8],
        seconds: u64,
        max: usize,
        poll: &mut Notify<'_>,
    ) -> Result<Response> {
        let mut cmd = Command::new(self.0);
        cmd.current_dir("/")
            .env_clear()
            .env("PATH", "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
            .env("HOME", std::env::var_os("HOME").context("HOME_MISSING")?)
            .args(args);
        crate::child::capture(&mut cmd, data, max, seconds, &mut || poll(""))
    }
}
struct Lab {
    engine: Box<dyn Engine>,
    image: String,
    connection: Option<String>,
    builder: Option<String>,
    names: Vec<String>,
    staging: bool,
    timeout: u64,
    attempts: u64,
    evidence: Value,
}
impl Lab {
    fn new(cfg: &Value, seconds: u64) -> Result<Self> {
        let engine = ["/opt/homebrew/bin/podman", "/usr/local/bin/podman"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .context("LAB_ENGINE_UNAVAILABLE")?;
        let image = field(cfg, "image")?.to_owned();
        ensure!(hex_id(&image, 64), "LAB_IMAGE");
        let connection = cfg["connection"].as_str().map(str::to_owned);
        if let Some(n) = &connection {
            ensure!(
                (1..=63).contains(&n.len())
                    && n.as_bytes()[0].is_ascii_alphanumeric()
                    && n.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)),
                "LAB_CONNECTION"
            );
        }
        Ok(Self {
            engine: Box::new(Podman(engine)),
            image,
            connection,
            builder: None,
            names: vec![],
            staging: cfg["staging"] == true,
            timeout: seconds,
            attempts: 0,
            evidence: Value::Null,
        })
    }

    fn call(
        &self,
        args: &[&str],
        data: &[u8],
        seconds: u64,
        max: usize,
        stage: bool,
        poll: &mut Notify<'_>,
    ) -> Result<Response> {
        let mut argv = Vec::new();
        if let Some(c) = self.connection.as_deref().filter(|_| stage) {
            argv.extend(["--connection", c]);
        }
        argv.extend_from_slice(args);
        self.engine.execute(&argv, data, seconds, max, poll)
    }
    fn start(
        &mut self,
        source: Option<&Path>,
        peer: Option<&str>,
        gateway: bool,
        poll: &mut Notify<'_>,
    ) -> Result<String> {
        poll("")?;
        let stage = source.is_none();
        if let Some(cid) = peer {
            ensure!(self.names.first().is_some_and(|n| n == cid), "LAB_NETWORK");
        }
        let args = launch_args(&self.image, self.timeout, source, gateway, peer)?;
        // An in-flight allocation must return its CID even if interrupted.
        let (code, raw) = self.call(
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            &[],
            35,
            1024,
            stage,
            &mut |v| {
                let _ = poll(v);
                Ok(())
            },
        )?;
        let cid = std::str::from_utf8(&raw)?.trim().to_owned();
        ensure!(
            code == 0
                && hex_id(&cid, 64)
                && !self.names.contains(&cid)
                && self.builder.as_ref() != Some(&cid),
            "LAB_ID_MISSING"
        );
        if stage {
            self.names.push(cid.clone());
        } else {
            self.builder = Some(cid.clone())
        }
        poll("")?;
        Ok(cid)
    }
    fn command(
        &self,
        client: bool,
        script: &[u8],
        max: usize,
        poll: &mut Notify<'_>,
    ) -> Result<Response> {
        let mut args = vec!["exec", "-i"];
        if client {
            args.extend([
                "--env=BASE_URL=https://127.0.0.1:8443",
                "--env=NODE_EXTRA_CA_CERTS=/work/tls.crt",
                "--env=SSL_CERT_FILE=/work/tls.crt",
                self.names.get(2).context("LAB_CLIENT_MISSING")?.as_str(),
            ]);
        } else {
            args.push(self.builder.as_deref().context("LAB_BUILDER_MISSING")?);
        }
        args.extend(["/bin/sh", "-c", WRAP]);
        self.call(&args, script, 125, max, client, poll)
    }

    fn retire(&self, cid: &str, stage: bool, poll: &mut Notify<'_>) -> Result<()> {
        ensure!(
            hex_id(cid, 64)
                && if stage {
                    self.names.iter().any(|s| s == cid)
                } else {
                    self.builder.as_deref() == Some(cid)
                },
            "LAB_NOT_OWNED"
        );
        let remove = self.call(
            &["rm", "--force", "--time=1", "--ignore", cid],
            &[],
            25,
            4096,
            stage,
            poll,
        );
        let absent = self.call(&["container", "exists", cid], &[], 10, 4096, stage, poll);
        ensure!(remove?.0 == 0 && absent?.0 == 1, "LAB_CLEANUP_UNVERIFIED");
        Ok(())
    }
    fn close_stage(&mut self, notify: &mut Notify<'_>) -> Result<()> {
        if self.names.is_empty() {
            return Ok(());
        }
        let mut ok = true;
        let mut observe = |code: &str| {
            let _ = notify(code);
            Ok(())
        };
        for id in self.names.iter().rev() {
            if self.evidence.is_object() && Some(id) == self.names.first() {
                let result = self.call(
                    &["exec", id, "node", "-e", CLOSED],
                    &[],
                    35,
                    4096,
                    true,
                    &mut observe,
                );
                ok &= result.is_ok_and(|(code, raw)| {
                    let mut lines = raw
                        .split(|b| *b == 10)
                        .filter(|b| !b.is_empty())
                        .collect::<Vec<_>>();
                    lines.sort();
                    code == 0 && lines == [b"8080", b"8443"]
                });
            }
            ok &= self.retire(id, true, &mut observe).is_ok();
        }
        let count = self.names.len();
        self.names.clear();
        ensure!(ok, "STAGE_CLEANUP_UNVERIFIED");
        if self.evidence.is_object() {
            self.evidence["removed"] = json!(true);
            self.evidence["ports_closed"] = json!(true);
            self.evidence["containers_removed"] = json!(count);
        }
        notify("STAGE_REMOVED")
    }
    fn close(&mut self, notify: &mut Notify<'_>) -> Result<()> {
        let stage = self.close_stage(notify);
        if let Some(id) = self.builder.as_ref() {
            self.retire(id, false, &mut |c| {
                let _ = notify(c);
                Ok(())
            })?;
            self.builder = None;
            notify("LAB_REMOVED")?;
        }
        stage
    }

    fn deploy(&mut self, script: &str, poll: &mut Notify<'_>) -> Result<Response> {
        if self.attempts >= 3 {
            return Ok((1, b"No deployment attempts remaining.".to_vec()));
        }
        self.close_stage(poll)?;
        self.evidence = Value::Null;
        self.attempts += 1;
        poll("STAGE_PACKING")?;
        let (code, raw) = self.command(false, PACK.as_bytes(), 50 * 1024 * 1024, poll)?;
        let Some(count) = (code == 0).then(|| validate_package(&raw).ok()).flatten() else {
            return Ok((
                1,
                b"Check regular release files, names, size, mode, links and package data.".to_vec(),
            ));
        };
        let bundle = sha(&raw);
        let path = script
            .lines()
            .next()
            .and_then(|s| s.strip_prefix("# GET "))
            .filter(|p| super::witness::allowed_path(p))
            .unwrap_or("/");
        poll("STAGE_PROVISIONING")?;
        let gateway = self.start(None, None, true, poll)?;
        let app = self.start(None, Some(&gateway), false, poll)?;
        let (code, installed) = self.call(
            &["exec", "-i", &app, "node", "-e", UNPACK],
            &raw,
            90,
            4096,
            true,
            poll,
        )?;
        ensure!(
            code == 0 && std::str::from_utf8(&installed)?.trim() == bundle,
            "LAB_INSTALL"
        );
        poll("STAGE_DEPLOYING")?;
        ensure!(
            self.call(
                &[
                    "exec",
                    "-i",
                    &app,
                    "/bin/sh",
                    "-eu",
                    "-c",
                    "cat > /work/launch.sh"
                ],
                script.as_bytes(),
                35,
                4096,
                true,
                poll
            )?
            .0 == 0,
            "LAB_START"
        );
        ensure!(
            self.call(
                &[
                    "exec",
                    "--detach",
                    &app,
                    "/bin/sh",
                    "-c",
                    "cd release && PORT=8080 /bin/sh -eu ../launch.sh >../launch.log 2>&1"
                ],
                &[],
                35,
                4096,
                true,
                poll
            )?
            .0 == 0,
            "LAB_START"
        );
        poll("STAGE_PROBING")?;
        let (code, raw) = self.call(
            &["exec", "-i", &gateway, "node", "-e", PROBE],
            path.as_bytes(),
            50,
            65536,
            true,
            poll,
        )?;
        if code != 0 {
            let (_, tail) = self.call(
                &["exec", &app, "tail", "-c", "1200", "launch.log"],
                &[],
                35,
                4096,
                true,
                poll,
            )?;
            let mut message = b"No verified 2xx/3xx HTTPS response at readiness path. ".to_vec();
            message.extend(tail);
            return Ok((1, message));
        }
        let mut check = decode(&raw)?;
        ensure!(
            observed(&check)
                && check["status"]
                    .as_u64()
                    .is_some_and(|s| (200..400).contains(&s))
                && check["bytes"]
                    .as_u64()
                    .is_some_and(|n| n <= 32 * 1024 * 1024),
            "LAB_PROBE"
        );
        let (code, cert) = self.call(
            &["exec", &gateway, "cat", "tls.crt"],
            &[],
            35,
            32768,
            true,
            poll,
        )?;
        ensure!(
            code == 0
                && cert.starts_with(b"-----BEGIN CERTIFICATE-----")
                && !cert.windows(11).any(|s| s == b"PRIVATE KEY"),
            "LAB_CERT"
        );
        let client = self.start(None, Some(&gateway), false, poll)?;
        ensure!(
            self.call(
                &[
                    "exec",
                    "-i",
                    &client,
                    "/bin/sh",
                    "-c",
                    "mkdir output && cat > tls.crt"
                ],
                &cert,
                35,
                65536,
                true,
                poll
            )?
            .0 == 0,
            "LAB_CERT"
        );
        let result=format!("Deployed {count} files. Verified HTTPS GET {path} status {}, {} bytes. Use verify in separate client.",check["status"],check["bytes"]);
        check.as_object_mut().unwrap().extend(json!({"kind":"podman","remote":self.connection.is_some(),"image":self.image,
            "bundle":bundle,"tls_verified":true,"path":path,"client_requests":0,"client_responses":[],"files":count,
            "attempts":self.attempts,"removed":false}).as_object().unwrap().clone());
        self.evidence = check;
        poll("STAGE_READY")?;
        Ok((0, result.into_bytes()))
    }

    fn observed(&self, poll: &mut Notify<'_>) -> Result<Vec<Value>> {
        let (code, raw) = self.call(
            &["exec", &self.names[0], "cat", "observed"],
            &[],
            35,
            1024 * 1024,
            true,
            poll,
        )?;
        ensure!(code == 0, "LAB_OBSERVER");
        let mut responses = Vec::new();
        for row in raw.split(|b| *b == 10).filter(|s| !s.is_empty()) {
            let data = decode(row)?;
            ensure!(observed(&data), "LAB_OBSERVER");
            responses.push(data);
        }
        Ok(responses)
    }
    fn verify(&mut self, script: &str, poll: &mut Notify<'_>) -> Result<Response> {
        if self.evidence["removed"] != false {
            return Ok((1, b"Deploy the prepared release first.".to_vec()));
        }
        poll("STAGE_VERIFYING")?;
        let start = self.observed(poll)?;
        let (code, result) = self.command(true, format!("{script}\n").as_bytes(), 262144, poll)?;
        let end = self.observed(poll)?;
        ensure!(end.starts_with(&start), "LAB_OBSERVER_CHANGED");
        let fresh = &end[start.len()..];
        self.evidence["client_requests"] = json!(
            self.evidence["client_requests"]
                .as_u64()
                .unwrap_or_default()
                + fresh.len() as u64
        );
        let rows = self.evidence["client_responses"]
            .as_array_mut()
            .context("LAB_OBSERVER")?;
        rows.extend(
            fresh
                .iter()
                .take(128usize.saturating_sub(rows.len()))
                .cloned(),
        );
        if code == 0 && fresh.is_empty() {
            return Ok((1, b"No new client HTTPS response. Check BASE_URL.".to_vec()));
        }
        Ok((code, result))
    }

    fn collect(&self, path: &Path, poll: &mut Notify<'_>) -> Result<()> {
        let mut files = BTreeMap::new();
        for client in [false, true] {
            if client && !self.staging {
                continue;
            }
            let (code, raw) = self.command(client, COLLECT.as_bytes(), 3 * 1024 * 1024, poll)?;
            ensure!(code == 0, "LAB_OUTPUT");
            output(&mut files, &raw)?;
        }
        ensure!(!files.is_empty(), "LAB_OUTPUT_EMPTY");
        for (name, data) in files {
            let mut f = File::create_new(path.join(name))?;
            f.write_all(&data)?;
        }
        Ok(())
    }
}

fn action_schema(stage: bool) -> Value {
    let mut actions = vec![
        "run",
        "verify",
        "done",
        "blocked",
        "needs_auth",
        "needs_decision",
        "needs_cell",
    ];
    if stage {
        actions.push("deploy");
    }
    json!({"type":"object","additionalProperties":false,"required":["nonce","action","script","summary"],
        "properties":{"nonce":{"type":"string"},"action":{"type":"string","enum":actions},
            "script":{"type":"string"},"summary":{"type":"string","maxLength":330}}})
}
const LAB_BOUNDARY: &str = "isolated_environment_removed";

fn between_steps() -> Value {
    json!({"outcome":"needs_budget","summary":"Paused between lab steps. Resume with a fresh isolated workspace.",
        "pause":{"boundary":LAB_BOUNDARY,"between_steps":true}})
}

// This runs only after all known containers have been removed, their absence
// independently checked, and the original source directory made private again.
fn confirm_lab_pause(
    value: &mut Value,
    lab: &Lab,
    stop: impl FnOnce() -> Result<()>,
) -> Result<()> {
    if value["outcome"] != "needs_budget" {
        return Ok(());
    }
    let p = &value["pause"];
    ensure!(
        p["boundary"] == LAB_BOUNDARY
            && (p["between_steps"] == true
                || p["interrupt_ack"] == true && p["turn_interrupted"] == true)
            && lab.builder.is_none()
            && lab.names.is_empty()
            && (!lab.evidence.is_object()
                || lab.evidence["removed"] == true && lab.evidence["ports_closed"] == true),
        "BUDGET_INTERRUPTION_UNVERIFIED"
    );
    stop().context("BUDGET_INTERRUPTION_UNVERIFIED")?;
    value["pause"]["server_stopped"] = json!(true);
    value["pause"]["containers_removed"] = json!(true);
    value["pause"]["stopped_at"] = json!(crate::now());
    value["pause"]["confirmed"] = json!(true);
    Ok(())
}

fn decision(
    child: &mut Transport,
    ctl: &mut Controls<'_, '_>,
    profile: &Profile,
    thread: &str,
    facts: &Value,
    n: usize,
    usage: &mut Usage,
) -> Result<Value> {
    let id = n as u64 + 10;
    let nonce = random::<16>();
    let mut body = facts.clone();
    body["nonce"] = json!(nonce);
    let stage = ctl.request["config"]["staging"] == true;
    child.send(
        &json!({"id":id,"method":"turn/start","params":profile.turn(json!({"threadId":thread,
        "input":[{"type":"text","text":body.to_string()}],"outputSchema":action_schema(stage)}))}),
    )?;
    let reply = read_response(child, ctl, id, profile)?;
    let turn = field(&reply["result"]["turn"], "id")?;
    let mut started = false;
    let mut interruption: Option<protocol::Interrupt> = None;
    let mut answer = None;
    let end = Instant::now() + Duration::from_secs(180);
    loop {
        ctl.check()?;
        ensure!(Instant::now() < end, "LAB_MODEL_TIMEOUT");
        if ctl.expiring() && started && answer.is_none() && interruption.is_none() {
            let pause = protocol::Interrupt::new(LAB_BOUNDARY);
            child
                .send(&pause.request(thread, turn))
                .context("BUDGET_INTERRUPTION_UNVERIFIED")?;
            interruption = Some(pause);
        }
        let raw = match child.recv()? {
            ReadEvent::Wait => continue,
            ReadEvent::Line(data) => data,
            ReadEvent::Eof => bail!("STREAM_CLOSED"),
        };
        let row = decode(&raw)?;
        let p = &row["params"];
        if row.get("id").is_some() {
            let pause = interruption.as_mut().context("LAB_MODEL_INVALID")?;
            if let Event::End(v) = pause.acknowledge(&row)? {
                return Ok(v);
            }
            continue;
        }
        ensure!(row.get("error").is_none(), "LAB_MODEL_INVALID");
        match field(&row, "method")? {
            "turn/started" => {
                ensure!(
                    !started && p["threadId"] == thread && p["turn"]["id"] == turn,
                    "WRONG_TURN"
                );
                started = true;
                if n == 0 {
                    ctl.signal("OPERATOR_STARTED")?;
                }
            }
            "thread/tokenUsage/updated" if p["threadId"] == thread && p["turnId"] == turn => {
                usage.update(ctl.db, field(ctl.request, "id")?, &p["tokenUsage"]["total"])?;
            }
            "item/started" | "item/completed" => {
                ensure!(
                    started && p["threadId"] == thread && p["turnId"] == turn,
                    "WRONG_TURN"
                );
                match field(&p["item"], "type")? {
                    "reasoning" | "userMessage" | "plan" | "contextCompaction" => (),
                    "agentMessage" => {
                        if row["method"] == "item/completed" && p["item"]["phase"] != "commentary" {
                            let s = field(&p["item"], "text")?;
                            if s.trim_start().starts_with('{') {
                                ensure!(answer.is_none(), "LAB_MODEL_DUPLICATE");
                                answer = Some(decode(s.as_bytes())?);
                            }
                        }
                    }
                    _ => bail!("LAB_MODEL_TOOL_REJECTED"),
                }
            }
            "turn/completed" => {
                ensure!(
                    started
                        && p["threadId"] == thread
                        && p["turn"]["id"] == turn
                        && p["turn"]["error"].is_null(),
                    "TURN_FAILED"
                );
                if let Some(pause) = interruption.as_mut() {
                    ensure!(
                        p["turn"]["status"] == "interrupted",
                        "BUDGET_INTERRUPTION_UNVERIFIED"
                    );
                    if let Event::End(v) = pause.stopped()? {
                        return Ok(v);
                    }
                    continue;
                }
                ensure!(p["turn"]["status"] == "completed", "TURN_FAILED");
                let action = answer.context("MISSING_ANSWER")?;
                ensure!(
                    keys(&action, &["nonce", "action", "script", "summary"], &[])
                        && action["nonce"] == nonce,
                    "ANSWER_INVALID"
                );
                return Ok(action);
            }
            "mcpServer/startupStatus/updated"
                if matches!(p["status"].as_str(), Some("starting" | "ready")) =>
            {
                bail!("UNAUTHORIZED_MCP")
            }
            "error" if p["willRetry"] != true => bail!("TURN_ERROR"),
            _ => (),
        }
    }
}

fn projection(output: &[u8]) -> (String, bool) {
    let out = String::from_utf8_lossy(output);
    let mut readable = false;
    let lines = out
        .lines()
        .map(|line| {
            if sensitive(line) || line.len() > 1800 {
                "[withheld]"
            } else {
                readable |= !line.trim().is_empty();
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    if lines.len() <= 8000 {
        return (lines, readable);
    }
    let start = lines.chars().take(3500).collect::<String>();
    let end = lines.chars().rev().take(4500).collect::<Vec<_>>();
    (
        format!(
            "{start}\n[truncated]\n{}",
            end.into_iter().rev().collect::<String>()
        ),
        readable,
    )
}

#[allow(clippy::too_many_arguments)]
fn operate(
    child: &mut Transport,
    ctl: &mut Controls<'_, '_>,
    profile: &Profile,
    thread: &str,
    facts: &mut Value,
    usage: &mut Usage,
    lab: &mut Lab,
    audit: &mut Audit,
    work: &Path,
) -> Result<Value> {
    let mut verified = false;
    let mut summary_rewrite = false;
    for n in 0..MAX_TURNS {
        ctl.check()?;
        if n > 0 && ctl.expiring() {
            return Ok(between_steps());
        }
        facts["remaining_turns"] = json!(MAX_TURNS - n);
        let action = decision(child, ctl, profile, thread, facts, n, usage)?;
        if action["outcome"] == "needs_budget" {
            return Ok(action);
        }
        let verb = field(&action, "action")?;
        let script = field(&action, "script")?;
        let summary = field(&action, "summary")?;
        ctl.check()?;
        if matches!(verb, "run" | "verify") || lab.staging && verb == "deploy" {
            if ctl.expiring() {
                return Ok(between_steps());
            }
            ensure!(
                !summary_rewrite && valid_text(script) && script.len() <= 32768,
                "LAB_SCRIPT"
            );
            ctl.signal(if verb == "verify" {
                "LAB_VERIFYING"
            } else {
                "LAB_WORKING"
            })?;
            let start = Instant::now();
            let mut tick = |s: &str| {
                ctl.check()?;
                ctl.signal(s)
            };
            let (code, raw) = match verb {
                "deploy" => lab.deploy(script, &mut tick)?,
                "verify" if lab.staging => lab.verify(script, &mut tick)?,
                _ => lab.command(false, format!("{script}\n").as_bytes(), 262144, &mut tick)?,
            };
            ensure!((0..125).contains(&code), "LAB_ENGINE_ERROR");
            let (output, readable) = projection(&raw);
            verified = verb == "verify" && code == 0 && readable;
            audit.record_raw(
                ctl.db,
                script,
                &raw,
                verb,
                code as u8,
                verified,
                start.elapsed().as_millis() as u64,
            )?;
            // The thread retains input history, so send only the newest observation.
            facts["observation"] =
                json!({"action":verb,"exit":code,"output":output,"verified":verified});
            continue;
        }
        ensure!(
            matches!(
                verb,
                "done" | "blocked" | "needs_auth" | "needs_decision" | "needs_cell"
            ) && script.is_empty(),
            "LAB_REPLY"
        );
        if !safe_summary(summary) {
            if verified && verb == "done" && !summary_rewrite && n + 1 < MAX_TURNS {
                summary_rewrite = true;
                ctl.signal("LAB_SUMMARIZING")?;
                facts["host"]["summary_request"]=json!("Return only a short safe summary, no commands. Do not include hostnames, raw values, credentials or paths.");
                continue;
            }
            return Ok(
                json!({"outcome":"blocked","summary":"The operator could not return a safe summary."}),
            );
        }
        if verb == "done" {
            if !verified {
                return Ok(
                    json!({"outcome":"blocked","summary":"No successful independent verification with output."}),
                );
            }
            if ctl.request["data"]["intent"] == "deliver"
                && lab
                    .collect(&work.join("output"), &mut |code| {
                        ctl.check()?;
                        ctl.signal(code)
                    })
                    .is_err()
            {
                return Ok(
                    json!({"outcome":"blocked","summary":"No usable deliverable was collected."}),
                );
            }
        }
        return Ok(json!({"outcome":verb,"summary":summary}));
    }
    Ok(
        json!({"outcome":"blocked","summary":"The environment reached its turn limit before completion."}),
    )
}

fn source_permissions(work: &Path, req: &Value, open: bool) -> Result<()> {
    let source = work.join("project");
    if !open {
        std::fs::set_permissions(&source, Permissions::from_mode(0o700))?;
        return Ok(());
    }
    let mut dirs = BTreeSet::new();
    dirs.insert(source.clone());
    for item in req["manifest"].as_array().context("LAB_SOURCE")? {
        let path = source.join(field(item, "path")?);
        ensure!(
            path.starts_with(&source) && path.canonicalize()? == path && path.is_file(),
            "LAB_SOURCE"
        );
        let mode = if item["mode"] == "100755" {
            0o755
        } else {
            0o644
        };
        std::fs::set_permissions(&path, Permissions::from_mode(mode))?;
        for dir in path
            .ancestors()
            .skip(1)
            .take_while(|d| d.starts_with(&source))
        {
            dirs.insert(dir.to_owned());
        }
    }
    for dir in dirs {
        std::fs::set_permissions(dir, Permissions::from_mode(0o755))?;
    }
    Ok(())
}

pub(super) fn run(
    root: &Path,
    db: &Connection,
    work: &Path,
    req: &Value,
    notify: &mut Notify<'_>,
) -> Result<Value> {
    let cfg = &req["config"];
    let job = field(req, "id")?;
    let settings = config(root, req)?;
    let per_turn = settings["minutes"].as_u64().unwrap_or(120) * 60;
    let seconds = req["remaining_seconds"]
        .as_u64()
        .unwrap_or(per_turn)
        .min(per_turn);
    ensure!(seconds > 0, "TIME_BUDGET_EXHAUSTED");
    let mut ctl = Controls {
        db,
        session: None,
        broker: None,
        request: req,
        notify,
        deadline: Instant::now() + Duration::from_secs(seconds),
        last_tick: None,
        paused: None,
    };
    let mut lab = Lab::new(cfg, seconds)?;
    crate::mkdir(&work.join("scratch"))?;
    let install = Install::new(field(req, "binary")?, work)?;
    ctl.check()?;
    let mut ledger = Ledger::load(db, req, false, "offline")?;
    let settings = install.preferences(settings, ledger.thread.is_some());
    let caps = install.capabilities(false, &mut || ctl.check())?;
    let mut profile = Profile::build(req, work, &settings, None, None, &caps, "ask", false)?;
    profile
        .args
        .extend(["--disable".to_string(), "shell_tool".to_string()]);
    profile.instructions = GUIDE.to_owned();
    if lab.staging {
        profile.instructions.push_str(STAGING);
    }
    ctl.check()?;
    let mut child = install.launch(&profile.args)?;
    child.initialize()?;
    ensure!(
        read_response(&mut child, &mut ctl, 1, &profile)?["result"].is_object(),
        "STARTUP_FAILED"
    );
    child.initialized()?;
    child.send(&profile.thread(2, ledger.thread.as_deref()))?;
    let mut reply = read_response(&mut child, &mut ctl, 2, &profile)?;
    if ledger.thread.is_some() && thread_missing(&reply) {
        ledger.missing()?;
        child.send(&profile.thread(4, None))?;
        reply = read_response(&mut child, &mut ctl, 4, &profile)?;
    }
    let thread = profile.handshake(&reply["result"])?;
    let mut usage = Usage::new(ledger.previous_usage.clone());
    usage.handshake(db, job, &settings, &reply["result"])?;
    let mut audit = Audit::new(db, work, req)?;
    let mut facts = envelope(req, "", "", None, None)?;
    let map = facts.as_object_mut().unwrap();
    map.remove("nonce");
    let cell = map.remove("untrusted_cell").context("LAB_GOAL")?;
    map.insert("cell".into(), cell);
    facts["host"]["continuity"] = ledger.context();
    ensure!(!ctl.expiring(), "TIME_BUDGET_EXHAUSTED");
    ledger.arm(&thread)?;
    let result = (|| -> Result<Value> {
        source_permissions(work, req, true)?;
        lab.start(Some(&work.join("project")), None, false, &mut |code| {
            ctl.check()?;
            ctl.signal(code)
        })?;
        let (rc, _) = lab.command(
            false,
            b"mkdir project output; cp -R /project/. project/; chmod -R u+w project\n",
            4096,
            &mut |code| {
                ctl.check()?;
                ctl.signal(code)
            },
        )?;
        ensure!(rc == 0, "LAB_PREPARATION");
        operate(
            &mut child, &mut ctl, &profile, &thread, &mut facts, &mut usage, &mut lab, &mut audit,
            work,
        )
    })();
    let commands = audit.steps.len();
    let cleanup = lab.close(ctl.notify);
    let permissions = source_permissions(work, req, false);
    let result = (|| -> Result<Value> {
        cleanup?;
        permissions?;
        let mut v = result?;
        confirm_lab_pause(&mut v, &lab, || child.confirmed_stop())?;
        if lab.evidence.is_object() {
            v["deployment"] = lab.evidence;
        }
        if lab.staging && v["outcome"] == "done" {
            let d = &v["deployment"];
            ensure!(
                d["removed"] == true
                    && d["tls_verified"] == true
                    && d["ports_closed"] == true
                    && d["containers_removed"] == 3
                    && d["client_requests"].as_u64().is_some_and(|n| n > 0),
                "LAB_DEPLOYMENT_UNVERIFIED"
            );
        }
        audit.finish(&mut v);
        ledger.settle(&v, &usage.total)?;
        Ok(v)
    })();
    match result {
        Ok(v) if v["outcome"] == "needs_budget" => bail!("TIME_BUDGET_EXHAUSTED"),
        Ok(v) => Ok(v),
        Err(e) => {
            let reason = safe_reason(&e);
            let _ = super::faults::record(db, job, "lab", &Value::Null, &e, commands);
            ledger.uncertain(reason)?;
            if reason == "TIME_BUDGET_EXHAUSTED" {
                bail!("BUDGET_INTERRUPTION_UNVERIFIED")
            }
            Err(e)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};
    #[derive(Default)]
    struct State {
        started: Vec<String>,
        removed: Vec<String>,
        requests: usize,
        fail_alloc: usize,
        linger: bool,
        no_request: bool,
    }
    struct Fake(Rc<RefCell<State>>);
    impl Engine for Fake {
        fn execute(
            &self,
            argv: &[&str],
            data: &[u8],
            _: u64,
            _: usize,
            poll: &mut Notify<'_>,
        ) -> Result<Response> {
            poll("")?;
            let args = argv
                .strip_prefix(&["--connection", "remote"])
                .unwrap_or(argv);
            let mut state = self.0.borrow_mut();
            let proof = json!({"status":200,"response_sha256":sha("ok"),"bytes":2}).to_string();
            match args.first().copied() {
                Some("run") => {
                    assert!(args.contains(&"--pull=never"));
                    assert!(args.contains(&"--user=65534:65534"));
                    if state.started.len() + 1 == state.fail_alloc {
                        return Ok((0, b"existing-user-container".to_vec()));
                    }
                    let cid = format!("{:064x}", state.started.len() + 1);
                    state.started.push(cid.clone());
                    Ok((0, cid.into_bytes()))
                }
                Some("rm") => {
                    let id = args.last().unwrap().to_string();
                    assert!(state.started.contains(&id));
                    state.removed.push(id);
                    Ok((0, vec![]))
                }
                Some("container") => Ok((if state.linger { 0 } else { 1 }, vec![])),
                Some("exec") if data == PACK.as_bytes() => {
                    Ok((0, br#"[["file.json",0,"e30="]]"#.to_vec()))
                }
                Some("exec") if args.contains(&UNPACK) => Ok((0, sha(data).into_bytes())),
                Some("exec") if args.contains(&PROBE) => Ok((0, proof.into_bytes())),
                Some("exec") if args.contains(&CLOSED) => Ok((0, b"8443\n8080\n".to_vec())),
                Some("exec") if args.contains(&"cat") && args.contains(&"tls.crt") => {
                    Ok((0, b"-----BEGIN CERTIFICATE-----\n".to_vec()))
                }
                Some("exec") if args.contains(&"observed") => {
                    Ok((0, format!("{proof}\n").repeat(state.requests).into_bytes()))
                }
                Some("exec") if args.contains(&WRAP) => {
                    if data == COLLECT.as_bytes() {
                        let name = if args.contains(&"--env=BASE_URL=https://127.0.0.1:8443") {
                            "client"
                        } else {
                            "builder"
                        };
                        return Ok((0, format!("{name}.txt b2s=\n").into_bytes()));
                    }
                    if !state.no_request {
                        state.requests += 1;
                    }
                    Ok((0, b"verified".to_vec()))
                }
                Some("exec") => Ok((0, vec![])),
                _ => panic!("unrecognized operation"),
            }
        }
    }
    fn fixture() -> (Lab, Rc<RefCell<State>>) {
        let s = Rc::new(RefCell::new(State::default()));
        (
            Lab {
                engine: Box::new(Fake(s.clone())),
                image: "a".repeat(64),
                connection: Some("remote".into()),
                builder: None,
                names: vec![],
                staging: true,
                timeout: 30,
                attempts: 0,
                evidence: Value::Null,
            },
            s,
        )
    }

    #[test]
    fn budget_pause_needs_confirmed_cleanup_and_stopped_server() {
        let (mut lab, _guard) = fixture();
        lab.start(None, None, false, &mut |_| Ok(())).unwrap();
        let mut v = between_steps();
        assert!(confirm_lab_pause(&mut v, &lab, || Ok(())).is_err());
        assert_ne!(v["pause"]["confirmed"], true);
        lab.close(&mut |_| Ok(())).unwrap();
        assert!(confirm_lab_pause(&mut v, &lab, || bail!("SERVER_ALIVE")).is_err());
        assert_ne!(v["pause"]["confirmed"], true);
        confirm_lab_pause(&mut v, &lab, || Ok(())).unwrap();
        assert_eq!(v["pause"]["confirmed"], true);
        assert_eq!(v["pause"]["containers_removed"], true);
        let mut pending = between_steps();
        pending["pause"]["between_steps"] = json!(false);
        pending["pause"]["interrupt_ack"] = json!(true);
        assert!(confirm_lab_pause(&mut pending, &lab, || Ok(())).is_err());
        pending["pause"]["turn_interrupted"] = json!(true);
        confirm_lab_pause(&mut pending, &lab, || Ok(())).unwrap();
        assert_eq!(pending["pause"]["confirmed"], true);
    }
    #[test]
    fn no_live_engine_and_only_pinned_mount() {
        let d = profile::temp().unwrap();
        let p = d.path().join("project");
        crate::mkdir(&p).unwrap();
        let image = "a".repeat(64);
        let args = launch_args(&image, 40, Some(&p), false, None).unwrap();
        assert_eq!(args.iter().filter(|s| s.as_str() == "--volume").count(), 1);
        assert!(args.iter().any(|a| a.ends_with(":/project:ro")));
        for arg in [
            "--network=none",
            "--pull=never",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges",
            "--timeout=40",
        ] {
            assert!(args.iter().any(|v| v == arg));
        }
        assert!(launch_args("latest", 20, Some(&p), false, None).is_err());
        assert!(launch_args(&image, 30, None, false, Some("existing-user-container")).is_err());
        let (mut lab, _) = fixture();
        assert!(lab
            .start(None, Some(&"b".repeat(64)), false, &mut |_| Ok(()))
            .is_err());
        assert!(lab.retire(&"c".repeat(64), false, &mut |_| Ok(())).is_err());
    }
    #[test]
    fn invalid_packages_stop_before_launch() {
        for value in [
            json!([]),
            json!([["file", true, ""]]),
            json!([["file", 2, ""]]),
            json!([["file", 1, "!"]]),
            json!([["/absolute", 1, ""]]),
            json!([["a/../b", 1, ""]]),
            json!([["a/.git/x", 1, ""]]),
            json!([["same", 1, ""], ["same", 1, ""]]),
            json!([["a", 0, ""], ["a/b", 1, ""]]),
            json!([["a/b", 1, ""], ["a", 0, ""]]),
        ] {
            assert!(validate_package(value.to_string().as_bytes()).is_err());
        }
        assert_eq!(
            validate_package(br#"[["entry",1,"b2s="],["nested/file",0,""]]"#).unwrap(),
            2
        );
        let giant = vec![json!(["entry", 1, ""]); 5001];
        assert!(validate_package(json!(giant).to_string().as_bytes()).is_err());
    }
    #[test]
    fn atomic_output_bounded_names_and_content() {
        for invalid in [
            "./x.json b2s=",
            ".file.txt b2s=",
            "bad.exe b2s=",
            "text.json not-base64",
            "script.txt IyE=",
            "sample.txt b2s=\nsample.txt b2s=",
        ] {
            assert!(output(&mut BTreeMap::new(), invalid.as_bytes()).is_err());
        }
        let mut files = BTreeMap::new();
        output(&mut files, b"ok.txt b2s=").unwrap();
        assert_eq!(files["ok.txt"], b"ok");
    }
    #[test]
    fn fresh_https_verification_before_delivery_and_verified_reclamation() {
        let (mut lab, state) = fixture();
        let d = profile::temp().unwrap();
        let p = d.path().join("project");
        crate::mkdir(&p).unwrap();
        let mut poll = |_: &str| Ok(());
        lab.start(Some(&p), None, false, &mut poll).unwrap();
        assert_eq!(lab.verify("test", &mut poll).unwrap().0, 1);
        assert_eq!(lab.deploy("# GET /check\nserve", &mut poll).unwrap().0, 0);
        state.borrow_mut().no_request = true;
        assert_eq!(lab.verify("test", &mut poll).unwrap().0, 1);
        state.borrow_mut().no_request = false;
        assert_eq!(lab.verify("test", &mut poll).unwrap().0, 0);
        assert_eq!(lab.evidence["client_requests"], 1);
        assert_eq!(lab.evidence["path"], "/check");
        lab.collect(d.path(), &mut poll).unwrap();
        assert!(d.path().join("client.txt").is_file() && d.path().join("builder.txt").is_file());
        lab.close(&mut poll).unwrap();
        let st = state.borrow();
        assert_eq!(st.started.len(), 4);
        assert_eq!(
            st.started,
            st.removed.iter().rev().cloned().collect::<Vec<_>>()
        );
        assert_eq!(lab.evidence["removed"], true);
        assert_eq!(lab.evidence["containers_removed"], 3);
    }
    #[test]
    fn failure_during_allocation_never_removes_an_unknown_id() {
        let d = profile::temp().unwrap();
        let p = d.path().join("project");
        crate::mkdir(&p).unwrap();
        for n in 2..=4 {
            let (mut lab, state) = fixture();
            state.borrow_mut().fail_alloc = n;
            let mut poll = |_: &str| Ok(());
            lab.start(Some(&p), None, false, &mut poll).unwrap();
            assert!(lab.deploy("serve", &mut poll).is_err());
            lab.close(&mut poll).unwrap();
            assert_eq!(state.borrow().removed.len(), n - 1);
        }
    }
    #[test]
    fn uncertain_cleanup_attempts_all_owned_ids_and_cannot_pass() {
        let d = profile::temp().unwrap();
        let p = d.path().join("project");
        crate::mkdir(&p).unwrap();
        let (mut lab, state) = fixture();
        let mut poll = |_: &str| Ok(());
        lab.start(Some(&p), None, false, &mut poll).unwrap();
        lab.deploy("serve", &mut poll).unwrap();
        state.borrow_mut().linger = true;
        assert!(lab.close(&mut poll).is_err());
        assert_eq!(state.borrow().removed.len(), 4);
        assert_eq!(lab.evidence["removed"], false);
    }
    #[test]
    fn projection_does_not_count_withheld_lines_as_proof() {
        assert_eq!(
            projection(b"password=example"),
            ("[withheld]".into(), false)
        );
        assert!(projection(b"ok\npassword=example").1);
        assert!(!projection(&vec![b'a'; 9000]).1);
        assert!(!action_schema(false).to_string().contains("deploy"));
        assert!(action_schema(true).to_string().contains("deploy"));
    }
}
