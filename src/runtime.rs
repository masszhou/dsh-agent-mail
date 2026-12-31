//! Independent, resumable Host operator. The mailbox supplies goals only.
//! Each invocation launches a private App Server, checks its resolved settings,
//! and resumes only a Host-owned thread whose effective authority still matches.
use crate::{
    consent::Session, digest, put as atomic, read_file as read_regular, string as field,
    vault::Broker,
};
use anyhow::{bail, ensure, Context, Result};
use evidence::Audit;
use ledger::Ledger;
pub use ledger::{attempt, budget_ready};
use process::{ReadEvent, Transport};
use profile::{Install, Profile};
use protocol::{Event, Turn};
use rand::Rng;
use rusqlite::Connection;
use serde_json::{json, Value};
use settings::Usage;
use std::path::Path;
use std::time::{Duration, Instant};
use witness::Witness;

mod diagnostic;
mod evidence;
mod faults;
pub use diagnostic::self_test;
use faults::safe_reason;
mod lab;
mod ledger;
pub mod process;
mod profile;
pub(crate) use profile::policy_summary;
mod protocol;
mod receipt;
pub mod settings;
mod sources;
mod team;
mod trace;
mod witness;
pub(crate) use evidence::output_hint;
pub use evidence::{inspect, publish, restore};
pub use profile::models;
pub use witness::recover_preview;
#[cfg(test)]
pub use witness::with_test_witness;

pub type Notify<'a> = dyn FnMut(&str) -> Result<()> + 'a;

fn random<const N: usize>() -> String
where
    rand::distributions::Standard: rand::distributions::Distribution<[u8; N]>,
{
    hex::encode(rand::thread_rng().gen::<[u8; N]>())
}

fn config(root: &Path, request: &Value) -> Result<Value> {
    let settings = if request["settings"].is_object() {
        let mut settings = settings::defaults();
        settings
            .as_object_mut()
            .unwrap()
            .extend(request["settings"].as_object().unwrap().clone());
        settings
    } else {
        settings::resolve(&settings::load(root)?, field(request, "target")?)
    };
    settings::clean(&settings, false)?;
    Ok(settings)
}

fn envelope(
    req: &Value,
    nonce: &str,
    marker: &str,
    session: Option<&Session>,
    broker: Option<&Broker>,
) -> Result<Value> {
    let cfg = &req["config"];
    let data = &req["data"];
    let window = &req["window"];
    let elevated = session.is_some_and(|s| s.elevated);
    let intent = field(data, "intent")?;
    ensure!(
        intent == "inspect" || intent == "deliver" && cfg["scope"] == "deliver",
        "INTENT_MISMATCH"
    );
    let brief = if elevated && cfg["window_brief"].is_string() {
        &cfg["window_brief"]
    } else {
        &cfg["brief"]
    };
    ensure!(
        brief
            .as_str()
            .is_some_and(|s| crate::valid_text(s) && s.len() <= 2048 && !crate::sensitive(s)),
        "INVALID_BRIEF"
    );
    let mut host = json!({"project":cfg["project"],"scope":cfg["scope"],"brief":brief,
        "intent":intent,"verification_marker":marker,"allowed_operation":intent,
        "agent_storage":req["agent_home"].is_string()&&req["inspection_only"]!=true&&cfg["runtime"]=="host-cli"});
    if req["inspection_only"] == true {
        host["scope"] = json!("inspect");
        host["brief"]=json!("Local read-only diagnosis only. No external actions, credential or account access, network operations or changes. Report the evidence still required.");
    } else {
        if cfg["tools"].is_array() {
            host["tool_directories"] = cfg["tools"].clone();
        }
        if let Some(b) = broker {
            host["approved_clis"] = json!(b.instructions());
        }
        if cfg["production"] == true {
            host["production"] = json!(true);
            if req["backup_dir"].is_string() {
                host["backup_directory"] = req["backup_dir"].clone();
            }
        }
    }
    for k in ["resolved", "product_choice", "source"] {
        if data.get(k).is_some() {
            host[k] = data[k].clone();
        }
    }
    let mut cell = json!({});
    for k in [
        "task",
        "context",
        "cell_reply",
        "prior_reply",
        "questions",
        "prior_turns",
    ] {
        if let Some(v) = data.get(k) {
            cell[k] = v.clone();
        }
    }
    ensure!(
        cell["task"].as_str().is_some_and(crate::valid_text) && cell["context"].is_array(),
        "INVALID_GOAL"
    );
    if window.is_object() && req["inspection_only"] != true {
        let session = session.context("WINDOW_UNREVIEWED")?;
        ensure!(
            window["grant"] == req["grant"]
                && window["target"] == req["target"]
                && window["latest"] == req["id"],
            "WINDOW_MISMATCH"
        );
        let mut w = json!({"id":window["id"],"action":window["action"],"minutes":window["minutes"],
            "max_minutes":window["max_minutes"],"current_deadline":window["expires_at"],"maximum_deadline":window["hard_end"],
            "recovery_directory":window["recovery_path"],"resumed":window["launched"]==true||window["launched"]==1});
        if window["action"] == "close" {
            w["recovery_only"] = json!(true);
            w["prior_attempts"] = window["prior_attempts"].clone();
            if window["opened_with_base_scope"] == true {
                w["opened_with_base_scope"] = json!(true);
                w["unavailable_at_open"] = json!(session.window_only);
            }
            if !session.checks.is_empty() {
                w["cleanup_checks"] = json!(session.checks);
            }
            if !session.witnesses.is_empty() {
                w["cleanup_witnesses"] = json!(session.witnesses);
            }
            if !session.readers.is_empty() {
                w["status_only"] = json!(session.readers);
                w["recovery_note"] = json!(session.recovery_note);
                w["reader_instructions"]=json!("Invoke replacement status tools with exactly one argument, status. Do not use any other action or arguments.");
            }
        }
        cell["prior_turns"] = window["notes"].clone();
        host["window"] = w;
    }
    Ok(json!({"nonce":nonce,"host":host,"untrusted_cell":cell}))
}

fn actor(mode: &str, id: &str) -> bool {
    !id.is_empty() && matches!(mode, "ask" | "auto")
}

struct Controls<'a, 'b> {
    db: &'a Connection,
    session: Option<Session>,
    broker: Option<Broker>,
    request: &'a Value,
    notify: &'a mut Notify<'b>,
    deadline: Instant,
    last_tick: Option<Instant>,
    paused: Option<Instant>,
}

impl Controls<'_, '_> {
    fn signal(&mut self, code: &str) -> Result<()> {
        if code.is_empty()
            && self
                .last_tick
                .is_some_and(|t| t.elapsed() < Duration::from_millis(100))
        {
            return Ok(());
        }
        self.last_tick = Some(Instant::now());
        (self.notify)(code)
    }
    fn check(&mut self) -> Result<()> {
        ensure!(
            self.paused.is_some() || Instant::now() < self.deadline,
            "TIME_BUDGET_EXHAUSTED"
        );
        self.signal("")
    }
    fn expiring(&self) -> bool {
        self.request["window"]["action"] != "close"
            && self.paused.is_none()
            && self.deadline.saturating_duration_since(Instant::now())
                <= Duration::from_millis(1000)
    }
    fn observed(&mut self, method: &str, params: &Value) -> Result<()> {
        if let Some(s) = self.session.as_mut() {
            s.observed(method, params)?;
        }
        Ok(())
    }
    fn broker_poll(&mut self) -> Result<()> {
        if let (Some(b), Some(s)) = (self.broker.as_mut(), self.session.as_mut()) {
            let deadline = &mut self.deadline;
            let paused = &mut self.paused;
            let notify = &mut self.notify;
            b.poll(s, &mut |code| track_pause(deadline, paused, *notify, code))?;
        }
        Ok(())
    }
    fn observe(&mut self, turn: &mut Turn, row: &Value) -> Result<Event> {
        let deadline = &mut self.deadline;
        let paused = &mut self.paused;
        let notify = &mut self.notify;
        turn.read(row, self.session.as_mut(), &mut |code| {
            track_pause(deadline, paused, *notify, code)
        })
    }
}
fn track_pause(
    deadline: &mut Instant,
    paused: &mut Option<Instant>,
    notify: &mut Notify<'_>,
    code: &str,
) -> Result<()> {
    if matches!(code, "WAITING_TOKEN" | "WAITING_CODEX" | "WAITING_TOOL") {
        if paused.is_none() {
            let now = Instant::now();
            ensure!(now < *deadline, "TIME_BUDGET_EXHAUSTED");
            *paused = Some(now);
        }
    } else if code == "HOST_CONTINUING" {
        if let Some(start) = paused.take() {
            *deadline += start.elapsed();
        }
    }
    ensure!(
        paused.is_some() || Instant::now() < *deadline,
        "TIME_BUDGET_EXHAUSTED"
    );
    notify(code)
}

// Keep multi-query diagnostics on one snapshot. Never upgrade this read
// transaction to write, and respect an enclosing scheduler transaction.
fn read_snapshot(db: &Connection) -> Result<Option<rusqlite::Transaction<'_>>> {
    if db.is_autocommit() {
        Ok(Some(rusqlite::Transaction::new_unchecked(
            db,
            rusqlite::TransactionBehavior::Deferred,
        )?))
    } else {
        Ok(None)
    }
}

fn thread_missing(row: &Value) -> bool {
    let Some(s) = row["error"]["message"].as_str() else {
        return false;
    };
    let msg = s.to_lowercase();
    [
        "no rollout found",
        "thread not found",
        "could not find thread",
        "unknown thread",
    ]
    .iter()
    .any(|term| msg.contains(term))
}

fn read_response(
    child: &mut Transport,
    ctl: &mut Controls<'_, '_>,
    id: u64,
    profile: &Profile,
) -> Result<Value> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        ctl.check()?;
        ensure!(Instant::now() < end, "STARTUP_FAILED");
        let line = match child.recv()? {
            ReadEvent::Wait => continue,
            ReadEvent::Eof => bail!("STREAM_CLOSED"),
            ReadEvent::Line(b) => b,
        };
        let row = crate::decode(&line).context("STREAM_INVALID")?;
        if row.get("id").is_some() {
            if row["method"].is_string() {
                child.send(&json!({"id":row["id"],"error":{"code":-32601,"message":"Unsupported Host request"}}))?;
                continue;
            }
            ensure!(row["id"] == id && row.is_object(), "STREAM_INVALID");
            return Ok(row);
        }
        if row["method"] == "mcpServer/startupStatus/updated" {
            ensure!(
                profile.mcp
                    || !matches!(row["params"]["status"].as_str(), Some("starting" | "ready")),
                "UNAUTHORIZED_MCP"
            );
        }
        ensure!(
            !matches!(
                row["method"].as_str(),
                Some("item/started" | "item/completed" | "turn/started" | "turn/completed")
            ),
            "STREAM_INVALID"
        );
    }
}

struct Invocation<'a> {
    ledger: Ledger<'a>,
    usage: Usage,
    audit: Audit,
    witness: Witness,
    envelope: Value,
    mode: String,
}

impl Invocation<'_> {
    fn perform(
        &mut self,
        install: &Install,
        profile: &Profile,
        ctl: &mut Controls<'_, '_>,
    ) -> Result<Value> {
        ctl.check()?;
        let mut child = install.launch(&profile.args)?;
        child.initialize()?;
        let init = read_response(&mut child, ctl, 1, profile)?;
        ensure!(
            init["result"].is_object() && init.get("error").is_none(),
            "STARTUP_FAILED"
        );
        child.initialized()?;
        child.send(&profile.thread(2, self.ledger.thread.as_deref()))?;
        let mut reply = read_response(&mut child, ctl, 2, profile)?;
        if self.ledger.thread.is_some() && reply.get("error").is_some() {
            // Recover only before a turn has even been requested, and only on
            // an unambiguous missing-thread response. Never replay a failed turn.
            ensure!(thread_missing(&reply), "THREAD_RESUME_FAILED");
            self.ledger.missing()?;
            self.usage = Usage::new(json!({}));
            child.send(&profile.thread(4, None))?;
            reply = read_response(&mut child, ctl, 4, profile)?;
        }
        ensure!(
            reply["result"].is_object() && reply.get("error").is_none(),
            "STARTUP_FAILED"
        );
        let result = &reply["result"];
        let thread = profile.handshake(result)?;
        let req = ctl.request;
        let job = field(req, "id")?;
        let settings = &self.envelope["settings"];
        self.usage.handshake(ctl.db, job, settings, result)?;
        let mut payload = self.envelope.clone();
        payload.as_object_mut().unwrap().remove("settings");
        payload["host"]["continuity"] = self.ledger.context();
        let body = payload.to_string();
        ensure!(body.len() <= 512 * 1024, "REQUEST_TOO_LARGE");
        ctl.check()?;
        ensure!(!ctl.expiring(), "TIME_BUDGET_EXHAUSTED");
        self.ledger.arm(&thread)?;
        child.send(&json!({"id":3,"method":"turn/start","params":profile.turn(json!({
            "threadId":thread,"input":[{"type":"text","text":body}],"outputSchema":protocol::schema()}))}))?;
        let reply = read_response(&mut child, ctl, 3, profile).context("TURN_START_FAILED")?;
        let turn_id = field(&reply["result"]["turn"], "id").context("TURN_START_FAILED")?;
        ensure!(
            reply.get("error").is_none() && actor(&self.mode, turn_id),
            "TURN_START_FAILED"
        );
        let mut turn = Turn::new(
            thread,
            turn_id.into(),
            field(&payload, "nonce")?.into(),
            field(&payload["host"], "verification_marker")?.into(),
            profile.mcp,
            &self.mode,
        );
        let allowed_aliases = req["config"]["desktop"]["bindings"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["alias"].as_str().map(|s| s.to_ascii_lowercase()))
            .collect();
        turn.allow_aliases(allowed_aliases);
        let mut team = team::Team::new(turn, result);
        let mut poll_at = Instant::now();
        loop {
            ctl.check()?;
            if ctl.expiring() && team.can_interrupt() && !team.root.stopping() {
                if let Some(message) = team.root.interrupt(self.witness.can_pause_verified(req)) {
                    child
                        .send(&message)
                        .context("BUDGET_INTERRUPTION_UNVERIFIED")?;
                }
            }
            if !team.root.stopping() && Instant::now() >= poll_at {
                ctl.broker_poll()?;
                self.witness.poll(ctl.db, req, ctl.notify)?;
                poll_at = Instant::now() + Duration::from_millis(50);
            }
            let bytes = match team.recv(&mut child)? {
                ReadEvent::Wait => continue,
                ReadEvent::Eof => bail!("STREAM_CLOSED"),
                ReadEvent::Line(b) => b,
            };
            let row = crate::decode(&bytes).context("STREAM_INVALID")?;
            ensure!(
                row.is_object() && row.get("error").is_none(),
                "STREAM_INVALID"
            );
            let event = team.observe(ctl, &mut child, &row).map_err(|error| {
                if faults::record(
                    ctl.db,
                    job,
                    "app_server",
                    &row,
                    &error,
                    self.audit.steps.len(),
                )
                .is_ok()
                {
                    error.context(faults::Recorded)
                } else {
                    error
                }
            })?;
            match event {
                Event::None => (),
                Event::Reply(v) => child.send(&v)?,
                Event::Observed(method, value) => {
                    if method == "item/completed" && value["item"]["status"] == "declined" {
                        if let Some(item_id) = value["item"]["id"].as_str() {
                            self.audit.record_live_declined(ctl.db, item_id);
                        }
                    }
                    ctl.observed(&method, &value)?;
                }
                Event::Started => ctl.signal("OPERATOR_STARTED")?,
                Event::Usage(v) => self.usage.update(ctl.db, job, &v)?,
                Event::CommandStart { item_id, command } => {
                    self.audit.record_live_start(ctl.db, &item_id, &command);
                }
                Event::Command(step) => {
                    let direct = req["config"]["runtime"] == "host-cli";
                    let code = match (direct, step.verified) {
                        (true, true) => "HOST_CLI_VERIFIED",
                        (true, false) => "HOST_CLI_WORKING",
                        (false, true) => "MAC_VERIFIED",
                        (false, false) => "MAC_WORKING",
                    };
                    ctl.signal(code)?;
                    self.audit.executor = team.executor;
                    self.audit.record_live_finish(
                        ctl.db,
                        &step.item_id,
                        &step.command,
                        step.code,
                        &step.output,
                        step.verified,
                        step.elapsed_ms,
                    );
                    self.audit.record(
                        ctl.db,
                        &step.command,
                        step.code,
                        &step.output,
                        step.verified,
                        step.elapsed_ms,
                    )?;
                    ensure!(
                        !matches!(step.code, 132 | 133 | 134 | 135 | 136 | 138 | 139),
                        "OPERATOR_CRASH"
                    );
                }
                Event::End(mut v) => {
                    if v["outcome"] == "needs_budget" {
                        child
                            .confirmed_stop()
                            .context("BUDGET_INTERRUPTION_UNVERIFIED")?;
                        v["pause"]["server_stopped"] = json!(true);
                        v["pause"]["stopped_at"] = json!(crate::now());
                    } else if team.multiple() {
                        child.confirmed_stop().context("SUBAGENT_INCOMPLETE")?;
                    }
                    return Ok(v);
                }
            }
        }
    }
}

/// All keys outside request.data belong to the Host router. The caller must pin
/// the grant and input snapshot and re-check them on every heartbeat.
pub fn run(
    root: &Path,
    db: &Connection,
    work: &Path,
    request: &Value,
    notify: &mut Notify<'_>,
) -> Result<Value> {
    run_with(root, db, work, request, notify, Install::new)
}
fn run_with(
    root: &Path,
    db: &Connection,
    work: &Path,
    request: &Value,
    notify: &mut Notify<'_>,
    obtain: impl FnOnce(&str, &Path) -> Result<Install>,
) -> Result<Value> {
    let id = field(request, "id")?;
    let token = field(request, "grant")?;
    let cfg = &request["config"];
    ensure!(
        cfg["target"] == request["target"] && crate::uid(id) && crate::hex_id(token, 64),
        "INVALID_SCOPE"
    );
    ensure!(
        matches!(
            cfg["runtime"].as_str(),
            Some("host-cli" | "macos" | "isolated-linux")
        ),
        "UNSUPPORTED_RUNTIME"
    );
    crate::private(work)?;
    ensure!(
        work.canonicalize()? == work
            && work.join("project").symlink_metadata()?.is_dir()
            && work.join("output").symlink_metadata()?.is_dir()
            && work.join("output").read_dir()?.next().is_none(),
        "WORKSPACE_INVALID"
    );
    if cfg["runtime"] == "isolated-linux" && request["inspection_only"] != true {
        return lab::run(root, db, work, request, notify);
    }
    let native = cfg["runtime"] == "host-cli" && request["inspection_only"] != true;
    if request["inspection_only"] == true {
        ensure!(request["data"]["intent"] == "inspect", "READ_ONLY_SCOPE");
    }
    crate::mkdir(&work.join(if native { "tmp" } else { "scratch" }))?;
    let settings = config(root, request)?;
    let per_turn = settings["minutes"].as_u64().unwrap_or(120) * 60;
    let budget = request["remaining_seconds"]
        .as_u64()
        .unwrap_or(per_turn)
        .min(per_turn);
    ensure!(budget > 0, "TIME_BUDGET_EXHAUSTED");
    let deadline = Instant::now() + Duration::from_secs(budget);
    let install = obtain(field(request, "binary")?, work)?;
    let mut session = if native && cfg.get("desktop").is_some() {
        Some(Session::new(root, id, token, cfg)?)
    } else {
        None
    };
    let mode = session
        .as_ref()
        .map_or_else(|| "ask".to_string(), |s| s.mode.clone());
    let mcp = session.as_ref().is_some_and(|s| s.mcp);
    let elevated = session.as_ref().is_some_and(|s| s.elevated);
    let ledger = Ledger::load(db, request, elevated, &mode)?;
    let settings = install.preferences(settings, ledger.thread.is_some());
    let mut commands = None;
    let broker = if let Some(s) = session.as_mut().filter(|s| s.has_bindings()) {
        let b = s.broker(work)?;
        let dir = install.temp.path().join("commands");
        b.install_commands(&dir)?;
        commands = Some(dir);
        Some(b)
    } else {
        None
    };
    let mut payload = envelope(
        request,
        &random::<16>(),
        &format!("verified_{}", random::<10>()),
        session.as_ref(),
        broker.as_ref(),
    )?;
    payload["settings"] = settings.clone();
    let witness = Witness::new(work, request, &mut payload["host"])?;
    let mut ctl = Controls {
        db,
        session,
        broker,
        request,
        notify,
        deadline,
        last_tick: None,
        paused: None,
    };
    ctl.check()?;
    let caps = install.capabilities(mcp, &mut || ctl.check())?;
    if let Some(reason) = caps.fallback() {
        ctl.observed("agentMail/runtimeFallback", &json!({"reason":reason}))?;
    }
    let ops_bin = if native {
        Some(install.install_ops_bin()?)
    } else {
        None
    };
    let profile = Profile::build(
        request,
        work,
        &settings,
        commands.as_deref(),
        ops_bin.as_deref(),
        &caps,
        &mode,
        mcp,
    )?;
    let audit = Audit::new(db, work, request)?;
    let usage = Usage::new(ledger.previous_usage.clone());
    let mut invocation = Invocation {
        ledger,
        usage,
        audit,
        witness,
        envelope: payload,
        mode,
    };
    let verdict = invocation.perform(&install, &profile, &mut ctl);
    let progress = invocation.audit.steps.len();
    let mut phase = "app_server";
    // Always settle a managed publication, even after a broken stream.
    let cleanup = invocation.witness.cleanup(ctl.notify);
    let result = (|| -> Result<Value> {
        if cleanup.is_err() {
            phase = "compensation";
        }
        cleanup?;
        let mut v = verdict?;
        let model_outcome = v["outcome"].as_str().map(str::to_owned);
        let mut overridden_by: Option<&'static str> = None;
        let pausing = v["outcome"] == "needs_budget";
        phase = "reconcile";
        if pausing {
            ctl.signal("")?
        } else {
            ctl.check()?
        }
        if let Some(s) = ctl.session.as_ref() {
            let before = v["outcome"].clone();
            s.reconcile(&mut v)?;
            if v["outcome"] != before {
                overridden_by = Some("reconcile");
            }
        }
        phase = "https_witness";
        if pausing {
            ensure!(
                v["outcome"] == "needs_budget" && v["pause"]["server_stopped"] == true,
                "BUDGET_INTERRUPTION_UNVERIFIED"
            );
            invocation
                .witness
                .confirm_pause(db, request, &mut v, ctl.notify)?;
            v["pause"]["confirmed"] = json!(true);
        } else {
            let before = v["outcome"].clone();
            invocation.witness.finish(db, request, &mut v, ctl.notify)?;
            if v["outcome"] != before {
                overridden_by = Some("https_witness");
            }
        }
        if !native && v["outcome"] == "done" {
            let output = work.join("output").read_dir()?.next().is_some();
            if output != (request["data"]["intent"] == "deliver") {
                v["outcome"] = json!("blocked");
                v["summary"] = json!("Artifact requirement not met.");
                overridden_by = Some("artifact");
            }
        }
        if let Some(raw) = model_outcome {
            v["model_outcome"] = json!(raw);
        }
        if let Some(by) = overridden_by {
            v["overridden_by"] = json!(by);
        }
        phase = "settlement";
        invocation.audit.finish(&mut v);
        invocation.ledger.settle(&v, &invocation.usage.total)?;
        Ok(v)
    })();
    match result {
        Ok(v) if v["outcome"] == "needs_budget" => bail!("TIME_BUDGET_EXHAUSTED"),
        Ok(v) => Ok(v),
        Err(e) => {
            let reason = safe_reason(&e);
            if phase != "app_server" || !e.is::<faults::Recorded>() {
                let _ = faults::record(db, id, phase, &Value::Null, &e, progress);
            }
            let unconfirmed = invocation.ledger.armed && reason == "TIME_BUDGET_EXHAUSTED";
            invocation.ledger.uncertain(reason)?;
            if unconfirmed {
                bail!("BUDGET_INTERRUPTION_UNVERIFIED")
            }
            let _ = ctl.observed("agentMail/runtimeUnavailable", &json!({"reason":reason}));
            bail!(reason)
        }
    }
}

#[cfg(test)]
mod integration;
