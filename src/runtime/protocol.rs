//! Validate all App Server notifications against the active thread and turn.
//! A granted approval is never counted as a command result.
use super::{field, Notify};
use crate::{consent::Session, decode, keys, sensitive, valid_text};
use anyhow::{bail, ensure, Context, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

const COMMAND: &str = "item/commandExecution/requestApproval";
const FILE: &str = "item/fileChange/requestApproval";
const PERMISSIONS: &str = "item/permissions/requestApproval";
const AUTO_START: &str = "item/autoApprovalReview/started";
const AUTO_DONE: &str = "item/autoApprovalReview/completed";
const OUTCOMES: [&str; 5] = [
    "done",
    "blocked",
    "needs_auth",
    "needs_decision",
    "needs_cell",
];

pub(super) fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,
    "required":["nonce","outcome","summary"],"properties":{
        "nonce":{"type":"string"},"outcome":{"type":"string","enum":OUTCOMES},
        "summary":{"type":"string","minLength":1,"maxLength":330}}})
}

fn subset(actual: &Value, requested: &Value) -> bool {
    match (actual, requested) {
        (Value::Object(a), Value::Object(r)) => a
            .iter()
            .all(|(k, v)| r.get(k).is_some_and(|x| subset(v, x))),
        (Value::Array(a), Value::Array(r)) => a.iter().all(|v| r.contains(v)),
        _ => actual == requested,
    }
}

fn decision(method: &str, params: &Value, answer: &Value) -> Value {
    if method == PERMISSIONS {
        if answer["permissions"].is_object()
            && subset(&answer["permissions"], &params["permissions"])
        {
            // Deliberately never promote a transient permission to the resumed thread.
            return json!({"permissions":answer["permissions"],"scope":"turn"});
        }
        return json!({"permissions":{},"scope":"turn"});
    }
    let choice = answer["decision"].as_str().unwrap_or_default();
    let allowed = params
        .get("availableDecisions")
        .is_none_or(|a| a.is_null() || a.as_array().is_some_and(|v| v.contains(&json!(choice))));
    if allowed && matches!(choice, "accept" | "acceptForSession" | "decline" | "cancel") {
        json!({"decision":choice})
    } else {
        json!({"decision":"decline"})
    }
}

struct Pending {
    program: String,
    start: Instant,
    standalone: bool,
}
pub(super) struct Completed {
    pub item_id: String,
    pub command: String,
    pub output: String,
    pub code: u8,
    pub verified: bool,
    pub elapsed_ms: u64,
}

pub(super) enum Event {
    None,
    Started,
    Reply(Value),
    Observed(String, Value),
    CommandStart { item_id: String, command: String },
    Command(Completed),
    Usage(Value),
    End(Value),
}

pub(super) fn unauthorized_model_command(
    program: &str,
    allowed_aliases: &BTreeSet<String>,
) -> Option<&'static str> {
    use regex::Regex;
    use std::sync::LazyLock;
    static LOCAL_ENGINE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|[^a-z0-9_.-])(ollama|llama-server|llama-cli|llama-run|mlx_lm(?:\.[a-z_]+)?|vllm)(?:$|[^a-z0-9_.-])").unwrap()
    });
    static LOCAL_WEIGHTS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:llama\.cpp|registry\.ollama\.ai|\.gguf\b|\.safetensors\b|(?:^|\s)--(?:local-provider|oss)(?:\s|=|$))").unwrap()
    });
    static OUTER_MODEL_CLI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(?:^|[;&|(\s/"'=/])(codex|claude|gemini)\s+(?:exec|chat|run|prompt|features|mcp|--[a-z])"#).unwrap()
    });
    if let Some(caps) = LOCAL_ENGINE.captures(program) {
        let name = caps[1].to_ascii_lowercase();
        let base = name.split('.').next().unwrap_or(&name);
        if !allowed_aliases.contains(&name) && !allowed_aliases.contains(base) {
            return Some("local_model_runtime");
        }
    }
    if LOCAL_WEIGHTS.is_match(program)
        && !allowed_aliases.contains("ollama")
        && !allowed_aliases.contains("llama-server")
        && !allowed_aliases.contains("llama-cli")
    {
        return Some("local_model_weights");
    }
    if let Some(caps) = OUTER_MODEL_CLI.captures(program) {
        let cli = caps[1].to_ascii_lowercase();
        if !allowed_aliases.contains(&cli) {
            return Some("unbound_model_cli");
        }
    }
    None
}

pub(super) struct Interrupt {
    boundary: &'static str,
    acknowledged: bool,
    stopped: bool,
}
impl Interrupt {
    pub fn new(boundary: &'static str) -> Self {
        Self {
            boundary,
            acknowledged: false,
            stopped: false,
        }
    }
    pub fn request(&self, thread: &str, turn: &str) -> Value {
        json!({"id":INTERRUPT_ID,"method":"turn/interrupt","params":{"threadId":thread,"turnId":turn}})
    }
    pub fn acknowledge(&mut self, row: &Value) -> Result<Event> {
        ensure!(
            !self.acknowledged
                && row.get("method").is_none()
                && row["id"] == INTERRUPT_ID
                && row["result"].is_object()
                && row.get("error").is_none(),
            "BUDGET_INTERRUPTION_UNVERIFIED"
        );
        self.acknowledged = true;
        Ok(self.event())
    }
    pub fn stopped(&mut self) -> Result<Event> {
        ensure!(!self.stopped, "BUDGET_INTERRUPTION_UNVERIFIED");
        self.stopped = true;
        Ok(self.event())
    }
    fn event(&self) -> Event {
        if self.acknowledged && self.stopped {
            Event::End(
                json!({"outcome":"needs_budget","summary":"Operator stopped at the execution budget boundary.",
                "pause":{"boundary":self.boundary,"interrupt_ack":true,"turn_interrupted":true}}),
            )
        } else {
            Event::None
        }
    }
}
const INTERRUPT_ID: u64 = 5;

pub(super) struct Turn {
    pub thread: String,
    turn: String,
    nonce: String,
    marker: String,
    mcp: bool,
    mode: String,
    pub started: bool,
    subordinate: bool,
    verified: bool,
    interrupt: Option<Interrupt>,
    touched: bool,
    commands: BTreeSet<String>,
    pending: BTreeMap<String, Pending>,
    approvals: BTreeSet<String>,
    reviews: BTreeSet<String>,
    tools: BTreeMap<String, Value>,
    allowed_aliases: BTreeSet<String>,
    answer: Option<Value>,
}

impl Turn {
    pub fn new(
        thread: String,
        turn: String,
        nonce: String,
        marker: String,
        mcp: bool,
        mode: &str,
    ) -> Self {
        Self {
            thread,
            turn,
            nonce,
            marker,
            mcp,
            mode: mode.into(),
            started: false,
            subordinate: false,
            verified: false,
            interrupt: None,
            touched: false,
            commands: BTreeSet::new(),
            pending: BTreeMap::new(),
            approvals: BTreeSet::new(),
            reviews: BTreeSet::new(),
            tools: BTreeMap::new(),
            allowed_aliases: BTreeSet::new(),
            answer: None,
        }
    }

    pub fn allow_aliases(&mut self, aliases: BTreeSet<String>) {
        self.allowed_aliases = aliases;
    }

    pub fn child(&self, thread: String, turn: String) -> Self {
        let mut actor = Self::new(
            thread,
            turn,
            String::new(),
            String::new(),
            self.mcp,
            &self.mode,
        );
        actor.subordinate = true;
        actor.allowed_aliases = self.allowed_aliases.clone();
        actor
    }
    pub fn parallel(&mut self) -> Result<()> {
        ensure!(!self.stopping(), "BUDGET_INTERRUPTION_UNVERIFIED");
        ensure!(self.answer.is_none(), "LATE_TOOL");
        self.touched = true;
        self.verified = false;
        for pending in self.pending.values_mut() {
            pending.standalone = false;
        }
        Ok(())
    }
    pub fn stopping(&self) -> bool {
        self.interrupt.is_some()
    }
    pub fn interrupt(&mut self, verification_sufficient: bool) -> Option<Value> {
        if self.interrupt.is_some() || self.answer.is_some() || !self.started || !self.idle() {
            return None;
        }
        let boundary = if !self.touched {
            "before_first_operation"
        } else if self.verified && verification_sufficient {
            "verified_operation"
        } else {
            return None;
        };
        let interrupt = Interrupt::new(boundary);
        let row = interrupt.request(&self.thread, &self.turn);
        self.interrupt = Some(interrupt);
        Some(row)
    }
    fn idle(&self) -> bool {
        self.pending.is_empty() && self.tools.is_empty() && self.reviews.is_empty()
    }
    pub fn active(&self, params: &Value) -> Result<()> {
        ensure!(
            self.started && params["threadId"] == self.thread && params["turnId"] == self.turn,
            "WRONG_TURN"
        );
        Ok(())
    }

    fn approval(
        &mut self,
        method: &str,
        id: &Value,
        params: &Value,
        review: Option<&mut Session>,
        notify: &mut Notify<'_>,
    ) -> Result<Event> {
        self.touched = true;
        self.verified = false;
        ensure!(!self.stopping(), "BUDGET_INTERRUPTION_UNVERIFIED");
        ensure!(
            (id.is_i64() || id.is_string())
                && self.approvals.len() < 1000
                && self.approvals.insert(id.to_string()),
            "DUPLICATE_REVIEW"
        );
        if !matches!(method, COMMAND | FILE | PERMISSIONS) {
            return Ok(Event::Reply(
                json!({"id":id,"error":{"code":-32601,"message":"Unsupported Host request"}}),
            ));
        }
        self.active(params)?;
        ensure!(self.answer.is_none(), "LATE_REVIEW");
        let key = field(params, "itemId")?;
        ensure!(!key.is_empty(), "REVIEW_SCOPE");
        let mut p = params.clone();
        if method == FILE {
            if let Some(tool) = self.tools.get(key) {
                ensure!(tool["type"] == "fileChange", "REVIEW_SCOPE");
                p["changes"] = tool["changes"].clone();
            }
        }
        if method == COMMAND && !params["networkApprovalContext"].is_object() {
            ensure!(
                self.pending
                    .get(key)
                    .is_some_and(|entry| params["command"] == entry.program),
                "REVIEW_MISMATCH"
            );
        }
        if method == PERMISSIONS {
            ensure!(
                params["permissions"]
                    .as_object()
                    .is_some_and(|o| !o.is_empty()),
                "REVIEW_SCOPE"
            );
        }
        let reply = match review {
            Some(session) if self.mode == "ask" => session.review(method, &p, notify)?,
            Some(session) => {
                session.observed("agentMail/approvalDeclined", &json!({"method":method}))?;
                Value::Null
            }
            None => Value::Null,
        };
        self.verified = false;
        Ok(Event::Reply(
            json!({"id":id,"result":decision(method,&p,&reply)}),
        ))
    }

    fn command(&mut self, begin: bool, item: &Value) -> Result<Event> {
        let id = field(item, "id")?;
        let program = field(item, "command")?;
        ensure!(
            !id.is_empty() && !program.trim().is_empty(),
            "COMMAND_FORMAT"
        );
        if begin {
            ensure!(
                unauthorized_model_command(program, &self.allowed_aliases).is_none(),
                "UNAUTHORIZED_MODEL_RUNTIME"
            );
            ensure!(
                self.commands.len() < 10000
                    && self.pending.len() < 64
                    && item["status"] == "inProgress"
                    && self.commands.insert(id.to_owned()),
                "COMMAND_START"
            );
            let standalone =
                self.pending.is_empty() && self.reviews.is_empty() && self.tools.is_empty();
            for entry in self.pending.values_mut() {
                entry.standalone = false
            }
            self.pending.insert(
                id.into(),
                Pending {
                    program: program.to_owned(),
                    start: Instant::now(),
                    standalone,
                },
            );
            self.verified = false;
            return Ok(Event::CommandStart {
                item_id: id.to_owned(),
                command: program.to_owned(),
            });
        }
        let start = self.pending.remove(id).context("UNMATCHED_COMPLETION")?;
        ensure!(start.program == program, "COMMAND_CHANGED");
        if item["status"] == "declined" {
            self.verified = false;
            return Ok(Event::Observed(
                "item/completed".into(),
                json!({"item":item}),
            ));
        }
        ensure!(
            matches!(item["status"].as_str(), Some("completed" | "failed")),
            "COMMAND_STATUS"
        );
        ensure!(!item["exitCode"].is_null(), "COMMAND_EXIT_MISSING");
        let code = item["exitCode"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .context("COMMAND_EXIT_INVALID")?;
        let output = if item["aggregatedOutput"].is_null() {
            ""
        } else {
            field(item, "aggregatedOutput")?
        };
        self.verified = !self.subordinate
            && start.standalone
            && self.idle()
            && code == 0
            && item["status"] == "completed"
            && program
                .rsplit_once("&&")
                .is_some_and(|(check, end)| !check.trim().is_empty() && end.contains(&self.marker))
            && output.lines().next_back() == Some(self.marker.as_str());
        Ok(Event::Command(Completed {
            item_id: id.to_owned(),
            command: start.program,
            output: output.into(),
            code,
            verified: self.verified,
            elapsed_ms: item["durationMs"]
                .as_u64()
                .unwrap_or(start.start.elapsed().as_millis() as u64),
        }))
    }

    fn item(&mut self, method: &str, p: &Value) -> Result<Event> {
        self.active(p)?;
        let item = &p["item"];
        let begin = method == "item/started";
        let kind = field(item, "type")?;
        if !matches!(
            kind,
            "reasoning" | "userMessage" | "plan" | "agentMessage" | "contextCompaction"
        ) {
            self.touched = true;
            ensure!(!self.stopping(), "BUDGET_INTERRUPTION_UNVERIFIED");
        }
        if self.answer.is_some() && !matches!(kind, "reasoning" | "contextCompaction") {
            bail!("LATE_TOOL")
        }
        match kind {
            "commandExecution" => self.command(begin, item),
            "agentMessage" => {
                if !self.subordinate && !begin && item["phase"] != "commentary" {
                    let text = field(item, "text")?;
                    if text.trim_start().starts_with('{') {
                        ensure!(self.idle(), "PENDING_COMMAND");
                        let mut answer = decode(text.as_bytes()).context("ANSWER_INVALID")?;
                        ensure!(
                            keys(&answer, &["nonce", "outcome", "summary"], &[])
                                && answer["nonce"] == self.nonce
                                && OUTCOMES.contains(&field(&answer, "outcome")?),
                            "ANSWER_INVALID"
                        );
                        let summary = field(&answer, "summary")?;
                        ensure!(
                            valid_text(summary) && summary.len() <= 1100,
                            "ANSWER_FORMAT"
                        );
                        if sensitive(summary)
                            || summary.contains(&self.nonce)
                            || summary.contains(&self.marker)
                            || [
                                "/var/",
                                "/private/",
                                "/Library/",
                                "/etc/",
                                "/Volumes/",
                                "op://",
                            ]
                            .iter()
                            .any(|v| summary.contains(v))
                        {
                            answer =
                                json!({"outcome":"blocked","summary":"Operator summary withheld."});
                        } else if answer["outcome"] == "done" && !self.verified {
                            answer = json!({"outcome":"blocked","summary":"No successful standalone final verification command."});
                        }
                        answer.as_object_mut().unwrap().remove("nonce");
                        self.answer = Some(answer);
                    }
                }
                Ok(Event::None)
            }
            "fileChange" | "mcpToolCall" => {
                ensure!(kind == "fileChange" || self.mcp, "UNAUTHORIZED_MCP");
                let key = field(item, "id")?;
                self.verified = false;
                for pending in self.pending.values_mut() {
                    pending.standalone = false;
                }
                if begin {
                    ensure!(
                        self.tools.insert(key.into(), item.clone()).is_none(),
                        "DUPLICATE_TOOL"
                    );
                    Ok(Event::None)
                } else {
                    ensure!(
                        self.tools.remove(key).is_some_and(|x| x["type"] == kind),
                        "UNMATCHED_TOOL"
                    );
                    Ok(Event::Observed(method.into(), p.clone()))
                }
            }
            "reasoning" | "userMessage" | "plan" | "contextCompaction" => Ok(Event::None),
            "subAgentActivity" | "collabAgentToolCall" => bail!("UNTRACKED_SUBAGENT"),
            "webSearch" => bail!("UNTRACKED_WEB_SEARCH"),
            "dynamicToolCall" | "functionCallOutput" | "imageView" | "imageGeneration" => {
                bail!("UNTRACKED_TOOL")
            }
            _ => bail!("UNKNOWN_ITEM"),
        }
    }

    pub fn read(
        &mut self,
        row: &Value,
        session: Option<&mut Session>,
        notify: &mut Notify<'_>,
    ) -> Result<Event> {
        if row.get("method").is_none() && row["id"] == INTERRUPT_ID {
            let stop = self.interrupt.as_mut().context("STREAM_INVALID")?;
            return stop.acknowledge(row);
        }
        let method = field(row, "method")?;
        let p = &row["params"];
        if let Some(id) = row.get("id") {
            return self.approval(method, id, p, session, notify);
        }
        match method {
            "turn/started" => {
                ensure!(
                    !self.started && p["threadId"] == self.thread && p["turn"]["id"] == self.turn,
                    "WRONG_TURN"
                );
                self.started = true;
                Ok(Event::Started)
            }
            "thread/tokenUsage/updated" => {
                if self.started && p["threadId"] == self.thread && p["turnId"] == self.turn {
                    return Ok(Event::Usage(p["tokenUsage"]["total"].clone()));
                }
                Ok(Event::None)
            }
            AUTO_START | AUTO_DONE => {
                self.touched = true;
                ensure!(!self.stopping(), "BUDGET_INTERRUPTION_UNVERIFIED");
                self.active(p)?;
                ensure!(self.answer.is_none(), "LATE_REVIEW");
                let key = field(p, "reviewId")?;
                self.verified = false;
                if method == AUTO_START {
                    ensure!(self.reviews.insert(key.into()), "DUPLICATE_REVIEW");
                } else {
                    ensure!(self.reviews.remove(key), "UNMATCHED_REVIEW");
                }
                Ok(Event::Observed(method.into(), p.clone()))
            }
            "item/started" | "item/completed" => self.item(method, p),
            "turn/completed" => {
                ensure!(
                    self.started && p["threadId"] == self.thread && p["turn"]["id"] == self.turn,
                    "WRONG_TURN"
                );
                if p["turn"]["status"] == "interrupted" {
                    ensure!(
                        self.idle() && p["turn"]["error"].is_null(),
                        "BUDGET_INTERRUPTION_UNVERIFIED"
                    );
                    let stop = self.interrupt.as_mut().context("TURN_FAILED")?;
                    return stop.stopped();
                }
                ensure!(
                    p["turn"]["status"] == "completed" && p["turn"]["error"].is_null(),
                    "TURN_FAILED"
                );
                ensure!(self.idle(), "PENDING_COMMAND");
                if self.subordinate {
                    return Ok(Event::End(Value::Null));
                }
                Ok(Event::End(self.answer.take().context("MISSING_ANSWER")?))
            }
            "mcpServer/startupStatus/updated" => {
                ensure!(
                    self.mcp || !matches!(p["status"].as_str(), Some("starting" | "ready")),
                    "UNAUTHORIZED_MCP"
                );
                Ok(Event::None)
            }
            "error" if p["willRetry"] != true => bail!("TURN_ERROR"),
            _ => Ok(Event::None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(method: &str, item: Value) -> Value {
        json!({"method":method,"params":{"threadId":"t","turnId":"r","item":item}})
    }
    fn begin(id: &str) -> Value {
        row(
            "item/started",
            json!({"id":id,"type":"commandExecution","status":"inProgress","command":"test -s unit && echo verify"}),
        )
    }
    fn done(id: &str, code: Value) -> Value {
        row(
            "item/completed",
            json!({"id":id,"type":"commandExecution","status":"completed","command":"test -s unit && echo verify","exitCode":code,"aggregatedOutput":"verify\n"}),
        )
    }
    fn start() -> Turn {
        let mut turn = Turn::new(
            "t".into(),
            "r".into(),
            "nonce".into(),
            "verify".into(),
            false,
            "ask",
        );
        turn.started = true;
        turn
    }
    fn send(t: &mut Turn, msg: &Value) -> Result<Event> {
        t.read(msg, None, &mut |_| Ok(()))
    }
    fn answer(outcome: &str) -> Value {
        row(
            "item/completed",
            json!({"type":"agentMessage","phase":"final_answer","text":json!({"outcome":outcome,"nonce":"nonce","summary":"sample"}).to_string()}),
        )
    }
    fn finish(t: &mut Turn) -> Value {
        let end = json!({"method":"turn/completed","params":{"threadId":"t","turn":{"id":"r","status":"completed"}}});
        match send(t, &end).unwrap() {
            Event::End(v) => v,
            _ => panic!(),
        }
    }
    #[test]
    fn unexpected_subagent_and_tool_types_are_diagnostic_failures() {
        let mut t = start();
        for (kind, reason) in [
            ("subAgentActivity", "UNTRACKED_SUBAGENT"),
            ("collabAgentToolCall", "UNTRACKED_SUBAGENT"),
            ("dynamicToolCall", "UNTRACKED_TOOL"),
            ("webSearch", "UNTRACKED_WEB_SEARCH"),
            ("future", "UNKNOWN_ITEM"),
        ] {
            let record = row("item/started", json!({"type":kind,"id":"x"}));
            assert_eq!(send(&mut t, &record).err().unwrap().to_string(), reason);
        }
    }
    #[test]
    fn pause_needs_both_ack_and_matching_turn_stop() {
        let confirm = json!({"id":INTERRUPT_ID,"result":{}});
        let stopped = json!({"method":"turn/completed","params":{"threadId":"t","turn":{"id":"r","status":"interrupted"}}});
        for (one, two) in [(&confirm, &stopped), (&stopped, &confirm)] {
            let mut t = start();
            assert_eq!(t.interrupt(false).unwrap()["params"]["turnId"], "r");
            assert!(matches!(send(&mut t, one).unwrap(), Event::None));
            let Event::End(v) = send(&mut t, two).unwrap() else {
                panic!()
            };
            assert_eq!(v["outcome"], "needs_budget");
            assert_eq!(v["pause"]["boundary"], "before_first_operation");
            assert!(v["pause"]["confirmed"].is_null());
        }
        let mut t = start();
        assert!(send(&mut t, &stopped).is_err());
        let mut t = start();
        t.interrupt(false);
        assert!(send(&mut t, &begin("late")).is_err());
        let mut t = start();
        t.interrupt(false);
        let mut wrong = stopped.clone();
        wrong["params"]["threadId"] = json!("foreign");
        assert!(send(&mut t, &wrong).is_err());
    }
    #[test]
    fn unverified_operation_cannot_be_a_restart_boundary() {
        let mut t = start();
        send(&mut t, &begin("a")).unwrap();
        assert!(t.interrupt(true).is_none());
        send(&mut t, &done("a", json!(1))).unwrap();
        assert!(t.interrupt(true).is_none());
        send(&mut t, &begin("b")).unwrap();
        send(&mut t, &done("b", json!(0))).unwrap();
        assert!(t.interrupt(false).is_none());
        assert_eq!(t.interrupt(true).unwrap()["method"], "turn/interrupt");
    }
    #[test]
    fn standalone_or_concurrent_verification() {
        for concurrent in [true, false] {
            let mut t = start();
            send(&mut t, &begin("a")).unwrap();
            if concurrent {
                send(&mut t, &begin("b")).unwrap();
            }
            let Event::Command(first) = send(&mut t, &done("a", json!(0))).unwrap() else {
                panic!()
            };
            assert_eq!(first.verified, !concurrent);
            if concurrent {
                send(&mut t, &done("b", json!(0))).unwrap();
            }
            send(&mut t, &answer("done")).unwrap();
            assert_eq!(
                finish(&mut t)["outcome"],
                if concurrent { "blocked" } else { "done" }
            );
        }
    }
    #[test]
    fn valid_delegation_can_follow_a_failed_command() {
        let mut t = start();
        send(&mut t, &begin("a")).unwrap();
        send(&mut t, &done("a", json!(1))).unwrap();
        send(&mut t, &answer("needs_cell")).unwrap();
        assert_eq!(finish(&mut t)["outcome"], "needs_cell");
    }
    #[test]
    fn approval_is_not_a_command() {
        let mut t = start();
        send(&mut t, &begin("a")).unwrap();
        let mut request = json!({"id":1,"method":COMMAND,"params":{"threadId":"t","turnId":"r","itemId":"a","command":"different"}});
        assert!(send(&mut t, &request).is_err());
        request["id"] = json!(2);
        request["params"]["command"] = begin("a")["params"]["item"]["command"].clone();
        let Event::Reply(v) = send(&mut t, &request).unwrap() else {
            panic!()
        };
        assert_eq!(v["result"]["decision"], "decline");
        let mut declined = done("a", Value::Null);
        declined["params"]["item"]["status"] = json!("declined");
        send(&mut t, &declined).unwrap();
        send(&mut t, &answer("done")).unwrap();
        assert_eq!(finish(&mut t)["outcome"], "blocked");
    }
    #[test]
    fn command_exit_diagnostics_and_turn_scope() {
        for code in [
            json!(-1),
            json!(256),
            json!(false),
            Value::Null,
            json!("1"),
            json!(1.5),
        ] {
            let mut t = start();
            send(&mut t, &begin("a")).unwrap();
            assert!(send(&mut t, &done("a", code)).is_err());
        }
        let mut t = start();
        let mut row = begin("a");
        row["params"]["threadId"] = json!("other");
        assert!(send(&mut t, &row).is_err());
        assert!(send(&mut t, &answer("unknown")).is_err());
    }
    #[test]
    fn client_grant_cannot_expand_server_request() {
        let p = json!({"permissions":{"fileSystem":{"read":["a","b"]}}});
        for denied in [
            json!({"fileSystem":{"read":["c"]}}),
            json!({"network":true}),
        ] {
            assert_eq!(
                decision(PERMISSIONS, &p, &json!({"permissions":denied}))["permissions"],
                json!({})
            );
        }
        let result = decision(
            PERMISSIONS,
            &p,
            &json!({"permissions":{"fileSystem":{"read":["b"]}},"scope":"session"}),
        );
        assert_eq!(result["scope"], "turn");
        assert_eq!(result["permissions"], json!({"fileSystem":{"read":["b"]}}));
    }
    #[test]
    fn unauthorized_model_runtime_gate_blocks_local_engines_and_unbound_clis() {
        let none = BTreeSet::new();
        for blocked in [
            "ollama pull demo:1b",
            "/usr/local/bin/ollama serve",
            "git clone https://example.invalid/org/llama.cpp",
            "curl -O https://registry.ollama.ai/v2/demo/manifests/latest",
            "ls weights/model.gguf",
            "llama-server -m model.bin",
            "codex exec --ephemeral -",
            "codex --model other",
            "claude --print hello",
            "gemini --model fast",
            "tool --local-provider local",
        ] {
            assert!(
                unauthorized_model_command(blocked, &none).is_some(),
                "expected blocked: {blocked}"
            );
        }
        for allowed in [
            "git status --porcelain",
            "psql -c 'SELECT 1'",
            "grep -rn codex src/",
            "node scripts/check.mjs",
            "deploy-cli versions list",
        ] {
            assert!(
                unauthorized_model_command(allowed, &none).is_none(),
                "false positive on: {allowed}"
            );
        }
        let mut with_codex = BTreeSet::new();
        with_codex.insert("codex".into());
        assert!(unauthorized_model_command("codex exec --ephemeral -", &with_codex).is_none());

        let mut t = start();
        let bad = row(
            "item/started",
            json!({"type":"commandExecution","id":"bad1","command":"ollama pull demo:1b","status":"inProgress"}),
        );
        assert_eq!(
            send(&mut t, &bad).err().unwrap().to_string(),
            "UNAUTHORIZED_MODEL_RUNTIME"
        );
        let ok = begin("ok1");
        assert!(matches!(
            send(&mut t, &ok).unwrap(),
            Event::CommandStart { .. }
        ));
    }
}
