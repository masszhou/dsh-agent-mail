//! Per-run authority. Retain neither secrets nor task-only permits in a
//! resumed Codex thread. Recheck Host state immediately before privileged work.
use super::*;
use std::time::{Duration, Instant};
use vault::Notify;
use zeroize::Zeroizing;

#[cfg(test)]
mod binding_tests;

fn remedy(code: &str) -> Option<&'static str> {
    Some(match code{
        "OP_CLI"=>"Host 无法启动 op。请检查 1Password CLI 和指定启动器的路径及文件权限。",
        "OP_ACCOUNT"=>"请检查 Mac 钥匙串是否解锁、服务账号令牌是否有效，以及它能否访问下方保险库。无需修改业务密码。",
        "OP_UNLOCK"=>"请打开并解锁 1Password，确认已登录并允许 CLI 访问。",
        "OP_FIELD"=>"指定字段不可用。请在 1Password 中检查保险库、条目名称和字段，补齐或更新有效内容。",
        "OP_TIMEOUT"=>"1Password CLI 读取超时。请检查 Mac 是否有系统访问提示，核对来源及 1Password 连接后继续。超时不能说明密码有误。",
        "OP_UNAVAILABLE"=>"暂时无法读取字段。请核对 1Password 的 CLI 集成、访问权限和连接。",
        "OP_REJECTED"=>"工具返回了凭证拒绝信息。请核对下方条目的账号与目标是否匹配，必要时在 1Password 中更新字段。",
        _=>return None,
    })
}
struct Pending<'a> {
    root: &'a Path,
    key: String,
}
impl Drop for Pending<'_> {
    fn drop(&mut self) {
        let _ = clear(self.root, &self.key);
    }
}
type Answer = (String, Option<Zeroizing<String>>);
fn deny() -> Answer {
    ("deny".to_owned(), None)
}
fn clip_summary(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    if max_bytes <= 3 {
        return ".".repeat(max_bytes);
    }
    let mut cut = max_bytes - 3;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}...", &s[..cut])
}
fn format_tool_map(map: &BTreeMap<String, BTreeSet<String>>) -> String {
    map.iter()
        .map(|(alias, codes)| {
            let list = codes.iter().cloned().collect::<Vec<_>>().join("/");
            format!("{alias}({list})")
        })
        .collect::<Vec<_>>()
        .join(", ")
}
fn merge_summary(prefix: &str, existing: Option<&str>) -> String {
    const MAX_SUMMARY: usize = 1100;
    let existing = existing
        .map(str::trim)
        .filter(|s| !s.is_empty() && crate::valid_text(s) && !crate::sensitive(s));
    let Some(agent) = existing else {
        return clip_summary(prefix, MAX_SUMMARY);
    };
    let label = " Agent summary: ";
    let prefix_cap = MAX_SUMMARY.saturating_sub(label.len() + 256);
    let head = clip_summary(prefix, prefix_cap);
    let remaining = MAX_SUMMARY.saturating_sub(head.len() + label.len());
    format!("{head}{label}{}", clip_summary(agent, remaining))
}
fn reader_pin(db: &Connection, id: &str) -> Result<Option<String>> {
    Ok(db
        .query_row(
            "SELECT digest FROM window_recovery_pins WHERE job=?",
            [id],
            |row| row.get(0),
        )
        .optional()?)
}

pub struct Session {
    root: PathBuf,
    id: String,
    token: String,
    config: Value,
    settings: Value,
    scope: Value,
    pub mode: String,
    pub mcp: bool,
    pub elevated: bool,
    pub window_only: BTreeSet<String>,
    pub checks: BTreeSet<String>,
    pub witnesses: BTreeSet<String>,
    pub readers: BTreeSet<String>,
    pub recovery_note: Option<String>,
    approval: i64,
    production: bool,
    recovery: bool,
    recovery_pin: Option<String>,
    restricted: BTreeSet<String>,
    granted: BTreeSet<String>,
    declined: BTreeSet<String>,
    observed_tools: BTreeSet<String>,
    observed_exits: BTreeMap<String, i64>,
    verified: BTreeSet<String>,
    omitted_tools: BTreeSet<String>,
    failures: BTreeSet<String>,
    uncertain_tools: BTreeMap<String, BTreeSet<String>>,
    auth_tools: BTreeSet<String>,
    denied_tools: BTreeMap<String, BTreeSet<String>>,
    tool_request: Option<(String, String)>,
    // A one-shot answer or per-task approval is independent of remembered permits.
    // For saved approvals, remember the exact permit used for this invocation.
    tool_permit: Option<(String, String)>,
}
impl Session {
    pub fn new(root: &Path, id: &str, token: &str, cfg: &Value) -> Result<Self> {
        let target = s(&cfg["target"])?;
        require(job(id) && key(token))?;
        let mut settings = cfg["desktop"].clone();
        check_options(&settings)?;
        fresh(grant_record(root, target, token)?["config"] == *cfg)?;
        let mut scope = Value::Null;
        let mut activated = false;
        let mut recovery = false;
        let mut recovery_pin = None;
        let mut readers = BTreeSet::new();
        let mut recovery_note = None;
        if cfg.get("window").is_some() {
            let db = db_at(root, false)?;
            scope = window_scope(&db, id, target, token)?;
            if cfg.get("window_brief").is_some() && !scope.is_null() {
                let w = lookup(&db, id)?.ok_or_else(|| anyhow!("STALE"))?;
                recovery = recovery_choice(&db, &w, id)?;
                activated = recovery || elevated(&db, &w)? == Some(true);
                if recovery {
                    // A missing pin must never turn a one-off status reader
                    // back into the original, more capable binding.
                    recovery_pin = reader_pin(&db, id)?;
                    let audits = audit_rows(root, id)?;
                    let mut reviews = audits
                        .iter()
                        .filter(|e| e["code"] == "WINDOW_RECOVERY_APPROVED");
                    let review = reviews.next().ok_or_else(|| anyhow!("STALE"))?;
                    fresh(
                        reviews.next().is_none()
                            && review["window"] == w["id"]
                            && review["grant"] == token
                            && review["revision"] == w["revision"]
                            && review["recovery_digest"] == json!(recovery_pin),
                    )?;
                    if let Some(pin) = &recovery_pin {
                        let offer = recovery_offer(root, cfg, token, s(&scope["id"])?)?
                            .ok_or_else(|| anyhow!("STALE"))?;
                        fresh(digest(&offer) == *pin)?;
                        recovery_note = Some(s(&offer["note"])?.to_owned());
                        for replacement in arr(&offer["bindings"])? {
                            let name = s(&replacement["alias"])?;
                            readers.insert(name.to_owned());
                            let original = settings["bindings"]
                                .as_array_mut()
                                .and_then(|list| list.iter_mut().find(|b| b["alias"] == name))
                                .ok_or_else(|| anyhow!("STALE"))?;
                            *original = replacement.clone();
                        }
                    }
                }
            }
        }
        let window_only = string_set(&cfg["window_only"]);
        let restricted = if activated {
            BTreeSet::new()
        } else {
            window_only.clone()
        };
        let mut checks = if activated {
            string_set(&cfg["window_checks"])
        } else {
            BTreeSet::new()
        };
        checks.extend(readers.clone());
        let witnesses = if activated {
            string_set(&cfg["window_witnesses"])
        } else {
            BTreeSet::new()
        };
        let production = cfg["production"] == true;
        let granted = if production {
            let db = db_at(root, false)?;
            fresh(has_table(&db, "production_approvals")?)?;
            let approved_tools: String = db
                .query_row(
                    "SELECT tools FROM production_approvals WHERE job=? AND grant_id=?",
                    params![id, token],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or_else(|| anyhow!("STALE"))?;
            let parsed = crate::decode(approved_tools.as_bytes())?;
            let expected = json!(production_tools(cfg));
            fresh(names(&parsed)? == names(&expected)?)?;
            names(&expected)?
        } else if recovery {
            names(&json!(required_tools(cfg)))?
        } else {
            BTreeSet::new()
        };
        let preferences = root.join("private/codex-settings.json");
        let approval = if exists(&preferences)? {
            read(&preferences)?["global"]["approval"]
                .as_i64()
                .unwrap_or(15)
                .clamp(1, 60)
        } else {
            15
        };
        Ok(Self {
            root: root.to_path_buf(),
            id: id.to_owned(),
            token: token.to_owned(),
            config: cfg.clone(),
            scope,
            mode: s(&settings["review"])?.to_owned(),
            mcp: settings["mcp"] == true,
            settings,
            elevated: activated,
            window_only,
            checks,
            witnesses,
            readers,
            recovery_note,
            approval,
            production,
            recovery,
            recovery_pin,
            declined: restricted.clone(),
            restricted,
            granted,
            observed_tools: BTreeSet::new(),
            observed_exits: BTreeMap::new(),
            verified: BTreeSet::new(),
            omitted_tools: BTreeSet::new(),
            failures: BTreeSet::new(),
            uncertain_tools: BTreeMap::new(),
            auth_tools: BTreeSet::new(),
            denied_tools: BTreeMap::new(),
            tool_request: None,
            tool_permit: None,
        })
    }
    pub fn has_bindings(&self) -> bool {
        !entries(&self.settings["bindings"]).is_empty()
    }
    pub(crate) fn current(&self) -> bool {
        fn check(session: &Session) -> Result<bool> {
            let t = s(&session.config["target"])?;
            grant_record(&session.root, t, &session.token)?;
            let db = db_at(&session.root, false)?;
            let live=db.query_row("SELECT EXISTS(SELECT 1 FROM jobs j WHERE id=? AND state IN ('accepted','dispatching','running')
                    AND NOT EXISTS (SELECT 1 FROM cancel c WHERE c.job=j.id))",[&session.id],|r|r.get::<_,bool>(0))?;
            if !live {
                return Ok(false);
            }
            if session.scope.is_null() {
                return Ok(true);
            }
            if window_scope(&db, &session.id, t, &session.token)? != session.scope {
                return Ok(false);
            }
            if session.elevated {
                let w = lookup(&db, &session.id)?.ok_or_else(|| anyhow!("STALE"))?;
                if session.recovery {
                    fresh(
                        recovery_choice(&db, &w, &session.id)?
                            && reader_pin(&db, &session.id)? == session.recovery_pin,
                    )?;
                    if let Some(expected) = &session.recovery_pin {
                        let offer = recovery_offer(
                            &session.root,
                            &session.config,
                            &session.token,
                            s(&session.scope["id"])?,
                        )?
                        .ok_or_else(|| anyhow!("STALE"))?;
                        fresh(digest(&offer) == *expected)?;
                    }
                    return Ok(true);
                }
                return Ok(elevated(&db, &w)? == Some(true));
            }
            Ok(true)
        }
        check(self).unwrap_or(false)
    }
    fn audit(&self, code: &str, fields: Value) -> Result<()> {
        audit(&self.root, &self.id, code, fields)
    }
    pub fn reconcile(&self, result: &mut Value) -> Result<()> {
        require(result.is_object())?;
        let model_outcome = result["outcome"].as_str().unwrap_or("").to_owned();
        let agent_summary = result["summary"].as_str().map(str::to_owned);
        let closing = self.elevated && self.scope["action"] == "close";
        let mut notes = Vec::new();
        if closing && result["outcome"] == "done" {
            let missing = self
                .checks
                .difference(&self.verified)
                .chain(self.witnesses.difference(&self.observed_tools))
                .collect::<BTreeSet<_>>();
            if !missing.is_empty()
                || (!required_tools(&self.config).is_empty() && self.observed_tools.is_empty())
            {
                self.audit("WINDOW_EVIDENCE_MISSING", json!({"missing":missing}))?;
                result["outcome"] = json!("blocked");
                let mut note = String::from("Cleanup is unverified (missing Host CLI evidence");
                if !missing.is_empty() {
                    let names = missing
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    note.push_str(&format!(": {names}"));
                }
                if !self.omitted_tools.is_empty() {
                    let omitted = self
                        .omitted_tools
                        .iter()
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    note.push_str(&format!("; output withheld/omitted: {omitted}"));
                }
                note.push_str(
                    "). Keep the recovery record and verify each resource before closing.",
                );
                notes.push(note);
            } else {
                self.audit(
                    "WINDOW_CLI_EVIDENCE",
                    json!({
                        "verified": self.verified,
                        "observed": self.observed_tools,
                        "observed_exits": self.observed_exits,
                    }),
                )?;
            }
        }
        if !self.failures.is_empty() {
            let authority_ended = self.failures.iter().any(|e| {
                matches!(
                    e.as_str(),
                    "CANCELLED"
                        | "WINDOW_EXPIRED"
                        | "WINDOW_EXPIRED_UNKNOWN"
                        | "PERMIT_REVOKED_UNKNOWN"
                )
            });
            // Pausing for budget must never be rewritten into blocked.
            // Non-completion communication (needs_cell / needs_decision / needs_auth)
            // stays open across both open/continue and normal close turns unless
            // authority itself ended or this is a one-off job-pinned recovery session,
            // while still disclosing prior CLI uncertainty/denials in the summary.
            let keep_outcome = model_outcome == "needs_budget"
                || (!self.recovery
                    && !authority_ended
                    && matches!(
                        model_outcome.as_str(),
                        "needs_cell" | "needs_decision" | "needs_auth"
                    ));
            if self
                .failures
                .iter()
                .any(|e| e.ends_with("_UNKNOWN") || e == "CANCELLED")
            {
                if !keep_outcome {
                    result["outcome"] = json!("blocked");
                }
                let mut note = if self.uncertain_tools.is_empty() {
                    let codes = self
                        .failures
                        .iter()
                        .filter(|e| e.ends_with("_UNKNOWN") || e.as_str() == "CANCELLED")
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!("CLI result uncertain ({codes}). Check resources before any retry.")
                } else {
                    format!(
                        "CLI result uncertain: {}. Effects may already have occurred; check resources before any retry.",
                        format_tool_map(&self.uncertain_tools)
                    )
                };
                let mut facts = Vec::new();
                if !self.verified.is_empty() {
                    facts.push(format!(
                        "verified={}",
                        self.verified.iter().cloned().collect::<Vec<_>>().join(",")
                    ));
                }
                if !self.observed_tools.is_empty() {
                    facts.push(format!(
                        "observed={}",
                        self.observed_tools
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
                if !self.omitted_tools.is_empty() {
                    facts.push(format!(
                        "omitted={}",
                        self.omitted_tools
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(",")
                    ));
                }
                if !facts.is_empty() {
                    note.push_str(&format!(" Host CLI evidence: {}.", facts.join("; ")));
                }
                notes.push(note);
            } else if self
                .failures
                .iter()
                .all(|e| matches!(e.as_str(), "AUTH_REQUIRED" | "KEYCHAIN_UNAVAILABLE"))
            {
                if !keep_outcome {
                    result["outcome"] = json!("needs_auth");
                }
                let mut note = String::from("A Host CLI sign-in or credential was unavailable");
                if !self.auth_tools.is_empty() {
                    note.push_str(&format!(
                        " ({})",
                        self.auth_tools
                            .iter()
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                note.push('.');
                notes.push(note);
            } else if result["outcome"] != "blocked" {
                if !keep_outcome {
                    result["outcome"] = json!("blocked");
                }
                let mut note = String::from("A required action was denied or unavailable");
                if !self.denied_tools.is_empty() {
                    note.push_str(&format!(" ({})", format_tool_map(&self.denied_tools)));
                }
                note.push_str(". Check the Host approvals.");
                notes.push(note);
            }
        }
        let final_outcome = result["outcome"].as_str().unwrap_or("").to_owned();
        if !notes.is_empty() {
            let prefix = notes.join(" ");
            result["summary"] = json!(merge_summary(&prefix, agent_summary.as_deref()));
            let code = if final_outcome != model_outcome {
                "RECONCILE_OVERRIDE"
            } else {
                "RECONCILE_NOTE"
            };
            self.audit(
                code,
                json!({
                    "model_outcome": model_outcome,
                    "final_outcome": final_outcome,
                    "failures": self.failures,
                    "uncertain_tools": self.uncertain_tools,
                    "verified": self.verified,
                    "observed": self.observed_tools,
                    "omitted": self.omitted_tools,
                }),
            )?;
        }
        Ok(())
    }
    fn request(
        &self,
        kind: &str,
        title: &str,
        body: &str,
        choices: &[&str],
        alias: &str,
        notify: &mut Notify<'_>,
    ) -> Result<Answer> {
        if body.len() > 65536 || sensitive(body) || !self.current() {
            self.audit("UNSAFE_OR_CANCELLED_REQUEST", json!({}))?;
            return Ok(deny());
        }
        let due = Instant::now() + Duration::from_secs((self.approval as u64) * 60);
        let expires = expiry(&self.scope, &future(self.approval));
        let mut item = packet(
            &self.id,
            &self.token,
            s(&self.config["target"])?,
            kind,
            title,
            body,
            &expires,
            choices,
            alias,
        )?;
        if !self.scope.is_null() {
            item["window"] = self.scope.clone();
        }
        let dir = home(&self.root)?;
        let k = s(&item["id"])?.to_owned();
        let _pending = Pending {
            root: &self.root,
            key: k.clone(),
        };
        let mut input = None;
        if kind == "token" {
            let fifo = dir.join(format!("input-{k}"));
            let c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes())?;
            require(unsafe { libc::mkfifo(c.as_ptr(), 0o600) } == 0)?;
            let f = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                .open(fifo)?;
            let m = f.metadata()?;
            item["pipe"] = json!([m.dev(), m.ino()]);
            input = Some(f);
        }
        let phase = match kind {
            "credential" | "token" => "WAITING_TOKEN",
            "tool" => "WAITING_TOOL",
            _ => "WAITING_CODEX",
        };
        notify(phase)?;
        let path = dir.join(format!("pending-{k}.json"));
        let answer = (|| -> Result<Answer> {
            put(&path, &item)?;
            self.audit(
                &format!("{}_REVIEW", kind.to_ascii_uppercase()),
                json!({"digest":digest(&item)}),
            )?;
            while Instant::now() < due && valid_until(&item["expires"]) && self.current() {
                notify("")?;
                let answer = {
                    let _lock = locked(&self.root)?;
                    if !exists(&path)? {
                        self.audit(&format!("{}_REVOKED", kind.to_ascii_uppercase()), json!({}))?;
                        return Ok(deny());
                    }
                    fresh(read(&path)? == item)?;
                    let answer = response(&self.root, &item, &Value::Null)?;
                    if let Some((choice, _)) = &answer {
                        fresh(self.current() && valid_until(&item["expires"]))?;
                        if kind == "tool" && matches!(choice.as_str(), "window" | "project") {
                            let key = if choice == "project" {
                                self.token.clone()
                            } else {
                                window_key(&self.token, &self.scope)
                            };
                            remember(&self.root, &key, &format!("cli-{alias}"), Some(true))?;
                        }
                        clear(&self.root, &k)?;
                    }
                    answer
                };
                if let Some((choice, _)) = answer {
                    let mut secret = None;
                    if let Some(f) = &mut input {
                        if choice != "deny" {
                            let mut bytes = Zeroizing::new(vec![0u8; 8193]);
                            let n = f.read(&mut bytes)?;
                            let text =
                                std::str::from_utf8(&bytes[..n]).map_err(|_| anyhow!("INVALID"))?;
                            require(vault::valid_token(text))?;
                            secret = Some(Zeroizing::new(text.to_owned()));
                        }
                    }
                    self.audit(
                        &format!(
                            "{}_{}",
                            kind.to_ascii_uppercase(),
                            choice.to_ascii_uppercase()
                        ),
                        json!({"digest":digest(&item)}),
                    )?;
                    return Ok((choice, secret));
                }
                std::thread::sleep(Duration::from_millis(150));
            }
            self.audit(&format!("{}_TIMEOUT", kind.to_ascii_uppercase()), json!({}))?;
            Ok(deny())
        })();
        notify("HOST_CONTINUING")?;
        answer
    }
    pub fn review(
        &mut self,
        method: &str,
        params: &Value,
        notify: &mut Notify<'_>,
    ) -> Result<Value> {
        let answer = self.review_inner(method, params, notify)?;
        if answer["decision"] == "decline" || answer["permissions"] == json!({}) {
            self.failures.insert("DENIED".to_owned());
        }
        Ok(answer)
    }
    fn review_inner(&self, method: &str, params: &Value, notify: &mut Notify<'_>) -> Result<Value> {
        let permissions = method == "item/permissions/requestApproval";
        let decline = if permissions {
            json!({"permissions":{},"scope":"turn"})
        } else {
            json!({"decision":"decline"})
        };
        if self.mode != "ask" || !params.is_object() {
            return Ok(decline);
        }
        let title = match method {
            "item/permissions/requestApproval"
                if params["permissions"]
                    .as_object()
                    .is_some_and(|o| !o.is_empty()) =>
            {
                "Codex 请求额外权限"
            }
            "item/commandExecution/requestApproval"
                if params["networkApprovalContext"].is_object() =>
            {
                "Codex 请求网络访问"
            }
            "item/commandExecution/requestApproval"
                if params["command"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty()) =>
            {
                "Codex 请求执行命令"
            }
            "item/fileChange/requestApproval"
                if params["grantRoot"].as_str().is_some_and(|s| !s.is_empty())
                    || params["changes"].as_object().is_some_and(|m| !m.is_empty()) =>
            {
                "Codex 请求修改文件"
            }
            _ => return Ok(decline),
        };
        let offered = entries(&params["availableDecisions"]);
        let mut choices = vec!["deny", "once"];
        if permissions || offered.is_empty() || offered.contains(&json!("acceptForSession")) {
            choices.push("session");
        }
        let mut display = params.clone();
        if let Some(values) = display.as_object_mut() {
            values.retain(|k, v| {
                !v.is_null()
                    && !matches!(
                        k.as_str(),
                        "itemId"
                            | "threadId"
                            | "turnId"
                            | "approvalId"
                            | "availableDecisions"
                            | "proposedExecpolicyAmendment"
                            | "proposedNetworkPolicyAmendments"
                    )
            });
        }
        let kind = if permissions { "permissions" } else { "codex" };
        let (choice, _) = self.request(
            kind,
            title,
            &serde_json::to_string_pretty(&display)?,
            &choices,
            "",
            notify,
        )?;
        if choice == "deny" {
            return Ok(decline);
        }
        if permissions {
            return Ok(
                json!({"permissions":params["permissions"],"scope":if choice=="session"{"session"}else{"turn"}}),
            );
        }
        let decision = if choice == "session" {
            "acceptForSession"
        } else {
            "accept"
        };
        if !offered.is_empty() && !offered.contains(&json!(decision)) {
            return Ok(decline);
        }
        Ok(json!({"decision":decision}))
    }
    pub fn observed(&mut self, method: &str, params: &Value) -> Result<()> {
        fn label(v: &str) -> &str {
            if (1..=48).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            {
                v
            } else {
                "UNKNOWN"
            }
        }
        match method {
            "agentMail/approvalDeclined" => {
                self.failures.insert("DENIED".into());
                self.audit("AUTO_REVIEW_DECLINED", json!({}))?;
            }
            "agentMail/runtimeFallback" | "agentMail/runtimeUnavailable" => {
                let reason = label(params["reason"].as_str().unwrap_or(""));
                self.audit(&format!("RUNTIME_{reason}"), json!({}))?;
            }
            "item/autoApprovalReview/completed" => {
                let status = params["review"]["status"]
                    .as_str()
                    .unwrap_or("UNKNOWN")
                    .to_ascii_uppercase();
                if status != "APPROVED" {
                    self.failures.insert("DENIED".into());
                }
                self.audit(&format!("AUTO_REVIEW_{}", label(&status)), json!({}))?;
            }
            "item/completed" => {
                if params["item"]["status"] == "declined" {
                    self.failures.insert("DENIED".into());
                }
                if let Some(t @ ("fileChange" | "mcpToolCall")) = params["item"]["type"].as_str() {
                    self.audit(&format!("CODEX_{}", t.to_ascii_uppercase()), json!({}))?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    pub(crate) fn authorize(
        &mut self,
        b: &Value,
        row: &Value,
        notify: &mut Notify<'_>,
    ) -> Result<bool> {
        self.tool_request = None;
        self.tool_permit = None;
        let a = s(&b["alias"])?;
        if self.readers.contains(a) && row["args"] != json!(["status"]) {
            self.audit("RECOVERY_STATUS_ONLY", json!({"alias":a}))?;
            return Ok(false);
        }
        if self.declined.contains(a) || !self.current() {
            return Ok(false);
        }
        let details = json!({"tool":a,"executable":b["executable"],"credential":b["source"],"cwd":row["cwd"],"args":row["args"]});
        let body = serde_json::to_string_pretty(&details)?;
        if sensitive(&body) {
            return Ok(false);
        }
        self.tool_request = Some((a.to_owned(), body.clone()));
        let mut choices = vec!["deny", "once", "task"];
        let key = format!("cli-{a}");
        {
            let _lock = locked(&self.root)?;
            let task_only = self.granted.contains(a);
            if task_only
                || (!self.production
                    && !self.window_only.contains(a)
                    && remember(&self.root, &self.token, &key, None)?)
            {
                if !task_only {
                    self.tool_permit = Some((self.token.clone(), key));
                }
                self.audit(
                    &format!("TOOL_ALLOWED {a}"),
                    json!({"digest":digest(&details)}),
                )?;
                return Ok(true);
            }
            if !self.scope.is_null() && !self.recovery && !self.production {
                if remember(
                    &self.root,
                    &window_key(&self.token, &self.scope),
                    &key,
                    None,
                )? {
                    self.tool_permit = Some((window_key(&self.token, &self.scope), key));
                    self.audit(
                        &format!("TOOL_WINDOW_ALLOWED {a}"),
                        json!({"digest":digest(&details)}),
                    )?;
                    return Ok(true);
                }
                choices.push("window");
            }
            if !self.window_only.contains(a) && !self.recovery && !self.production {
                choices.push("project");
            }
        }
        let (choice, _) = self.request(
            "tool",
            &format!("授权工具 · {a}"),
            &body,
            &choices,
            a,
            notify,
        )?;
        match choice.as_str() {
            "project" => self.tool_permit = Some((self.token.clone(), key)),
            "window" => self.tool_permit = Some((window_key(&self.token, &self.scope), key)),
            "task" => {
                self.granted.insert(a.to_owned());
            }
            "deny" => {
                self.declined.insert(a.to_owned());
            }
            _ => {}
        }
        Ok(choice != "deny")
    }
    // Serialize the final permission check with App revocation only through spawn.
    // Never hold the lock during credential prompts, network IO or tool execution.
    fn launch_guard(&self, permit: Option<(&str, &str)>) -> Result<Option<File>> {
        let lock = locked(&self.root)?;
        ensure!(self.current(), "WINDOW_EXPIRED");
        if let Some((id, key)) = permit {
            ensure!(remember(&self.root, id, key, None)?, "DENIED");
        }
        Ok(Some(lock))
    }
    pub(crate) fn tool_launch_guard(&self) -> Result<Option<File>> {
        self.launch_guard(
            self.tool_permit
                .as_ref()
                .map(|(id, key)| (id.as_str(), key.as_str())),
        )
    }
    // The command is already running. A read-only check must not wait on
    // the launch lock or create a missing permit directory while draining.
    pub(crate) fn tool_active(&self) -> Result<()> {
        ensure!(self.current(), "WINDOW_EXPIRED");
        if let Some((id, key)) = &self.tool_permit {
            let dir = self.root.join("private/desktop");
            private_dir(&dir, false)?;
            let path = dir.join(format!("permit-{id}-{key}.json"));
            ensure!(permit_at(&path, id, key)?, "DENIED");
        }
        Ok(())
    }
    pub(crate) fn once(
        &mut self,
        alias: &str,
        notify: &mut Notify<'_>,
    ) -> Result<Option<Zeroizing<String>>> {
        let mut body = "此处只接收当前工具单次调用的令牌。".to_owned();
        if let Some((a, e)) = self.tool_request.take() {
            if a == alias {
                body.push('\n');
                body.push_str(&e);
            }
        }
        let (choice, token) = self.request(
            "token",
            &format!("一次性令牌 · {alias}"),
            &body,
            &["deny", "once"],
            alias,
            notify,
        )?;
        if choice == "deny" {
            self.failures.insert("DENIED".into());
        }
        Ok(token)
    }
    pub fn check_open_credentials(&mut self, stop: &dyn Fn() -> bool) -> Result<bool> {
        self.check_open_credentials_with(&mut |_| {
            ensure!(!stop(), "CANCELLED");
            Ok(())
        })
    }
    pub fn check_open_credentials_with(&mut self, notify: &mut Notify<'_>) -> Result<bool> {
        let window_open = self.scope["action"] == "open" && self.elevated;
        if !window_open && !self.production {
            return Ok(true);
        }
        let mut seen = BTreeSet::new();
        let k = window_open.then(|| window_key(&self.token, &self.scope));
        let names_list: Vec<Value> = if self.production {
            production_tools(&self.config)
        } else {
            required_tools(&self.config).to_vec()
        };
        for name in &names_list {
            let a = s(name)?;
            let binding = arr(&self.settings["bindings"])?
                .iter()
                .find(|b| b["alias"] == a)
                .ok_or_else(|| anyhow!("STALE"))?;
            if binding["source"] != "op" {
                continue;
            }
            let reference = s(&binding["reference"])?;
            if !seen.insert(reference) {
                continue;
            }
            let resource = format!("cli-{a}");
            loop {
                notify("")?;
                if !self.current()
                    || k.as_deref()
                        .is_some_and(|wk| !remember(&self.root, wk, &resource, None).unwrap_or(false))
                {
                    return Ok(false);
                }
                // A broken op launcher config is also detected while validating
                // the binding. Route it through the same recoverable App request.
                let probe = self.check_program(binding).and_then(|_| {
                    vault::probe_field(reference, notify, &mut || {
                        self.launch_guard(k.as_deref().map(|wk| (wk, resource.as_str())))
                    })
                });
                match probe {
                    Ok(()) => {
                        if !self.current()
                            || k.as_deref().is_some_and(|wk| {
                                !remember(&self.root, wk, &resource, None).unwrap_or(false)
                            })
                        {
                            return Ok(false);
                        }
                        self.audit("OP_FIELD_READY", json!({"alias":a}))?;
                        break;
                    }
                    Err(e) => {
                        let code = e.to_string();
                        if matches!(code.as_str(), "DENIED" | "WINDOW_EXPIRED") {
                            return Ok(false);
                        }
                        let Some(message) = remedy(&code) else {
                            return Err(e);
                        };
                        self.audit(&code, json!({"alias":a}))?;
                        let prefix = if self.production {
                            "生产变更前检查。尚未启动 Codex 或执行变更。继续后会在原任务中重新检查。"
                        } else {
                            "开窗前检查。尚未启动 Codex 或执行部署。继续后会在原任务中重新检查。"
                        };
                        let hint = format!("{message}\n{prefix}");
                        let (choice, _) = self.request(
                            "credential",
                            &format!("请检查 1Password · {a}"),
                            &hint,
                            &["deny", "once"],
                            a,
                            notify,
                        )?;
                        if choice != "once" {
                            return Ok(false);
                        }
                    }
                }
            }
        }
        Ok(true)
    }
    pub(crate) fn recover(
        &mut self,
        a: &str,
        reason: &str,
        notify: &mut Notify<'_>,
    ) -> Result<bool> {
        let Some(mut hint) = remedy(reason) else {
            return Ok(false);
        };
        let check = self.checks.contains(a);
        if self
            .tool_request
            .as_ref()
            .is_none_or(|(alias, _)| alias != a)
            || !(check
                || entries(&self.settings["bindings"])
                    .iter()
                    .any(|b| b["alias"] == a && b["source"] == "op"))
        {
            return Ok(false);
        }
        if check {
            hint="请检查此工具的 1Password CLI、Mac 钥匙串及服务账号的保险库访问权限。无需更改业务密码。";
        }
        let note = if check || reason == "OP_REJECTED" {
            "工具已运行一次。继续后，Codex 会收到原退出结果，Host 不会自动重放该命令。"
        } else {
            "工具尚未运行。继续后将重新读取同一字段，再执行已批准的命令。"
        };
        self.audit(reason, json!({"alias":a}))?;
        let (choice, _) = self.request(
            "credential",
            &format!("请检查 1Password · {a}"),
            &format!("{hint}\n{note}"),
            &["deny", "once"],
            a,
            notify,
        )?;
        if choice != "once" {
            self.declined.insert(a.to_owned());
            self.failures.insert("DENIED".to_owned());
            return Ok(false);
        }
        Ok(true)
    }
    pub(crate) fn record(&mut self, event: Value) -> Result<()> {
        let a = s(&event["alias"])?;
        let status = s(&event["result"])?;
        let omitted = event["output_omitted"] == true;
        if omitted {
            // A known process exit with withheld/omitted output never proves state.
            self.observed_tools.remove(a);
            self.observed_exits.remove(a);
            self.omitted_tools.insert(a.to_owned());
        } else if matches!(status, "OK" | "CLI_FAILED") {
            if let Some(exit) = event["exit"].as_i64() {
                // Witness CLIs commonly exit non-zero when confirming a deleted
                // resource is absent. Record the exact observed exit code rather
                // than conflating exit 0 with operational absence proof.
                self.observed_tools.insert(a.to_owned());
                self.observed_exits.insert(a.to_owned(), exit);
                self.omitted_tools.remove(a);
            }
        }
        if self.checks.contains(a) {
            if !omitted && event["verified"] == true {
                self.verified.insert(a.to_owned());
            } else {
                self.verified.remove(a);
            }
        }
        if !matches!(status, "OK" | "CLI_FAILED") {
            self.failures.insert(status.to_owned());
            if status.ends_with("_UNKNOWN") || status == "CANCELLED" {
                self.uncertain_tools
                    .entry(a.to_owned())
                    .or_default()
                    .insert(status.to_owned());
            } else if matches!(status, "AUTH_REQUIRED" | "KEYCHAIN_UNAVAILABLE") {
                self.auth_tools.insert(a.to_owned());
            } else {
                self.denied_tools
                    .entry(a.to_owned())
                    .or_default()
                    .insert(status.to_owned());
            }
        }
        if event["client_lost_before_start"] == true {
            self.audit("CLI_CLIENT_LOST_BEFORE_START", json!({"alias":a}))?;
        }
        let mut code = format!("CLI {a} · {status}");
        if let Some(exit) = event["exit"].as_i64() {
            code.push_str(&format!(" · exit {exit}"));
        }
        if omitted {
            let tag = match event["omission_reason"].as_str() {
                Some("sensitive") => "OUTPUT_WITHHELD",
                _ => "OUTPUT_OMITTED",
            };
            code.push_str(&format!(" · {tag}"));
        }
        self.audit(&code, event)
    }
    fn check_program(&self, binding: &Value) -> Result<()> {
        if let Err(error) = check_binding(binding) {
            let alias = s(&binding["alias"])?;
            let cause = safe_code(&error);
            // A broken op configuration belongs to the credential repair
            // flow. Do not instruct the owner to replace a working CLI.
            let code = if cause == "OP_CLI" {
                cause
            } else {
                "CLI_CHANGED"
            };
            self.audit(
                &format!("{code} {alias}"),
                json!({"alias":alias,"cause":cause}),
            )?;
            bail!(code);
        }
        Ok(())
    }

    fn enabled_bindings(&self) -> Result<(Vec<Value>, BTreeSet<String>)> {
        let mut selected = vec![];
        let mut disabled = BTreeSet::new();
        let closing = self.scope["action"] == "close";
        for b in arr(&self.settings["bindings"])? {
            let alias = s(&b["alias"])?;
            if self.restricted.contains(alias) {
                continue;
            }
            if closing {
                if check_binding(b).is_err() {
                    disabled.insert(alias.to_owned());
                    continue;
                }
            } else {
                self.check_program(b)?;
            }
            selected.push(b.clone());
        }
        if !disabled.is_empty() && selected.is_empty() {
            for alias in disabled {
                self.audit(&format!("CLI_CHANGED {alias}"), json!({"alias":alias}))?;
            }
            bail!("CLI_CHANGED");
        }
        Ok((selected, disabled))
    }

    /// Catch stale bindings while the job is still reversible. A recovery
    /// retains any surviving tools. Do not transfer a preflight result into
    /// the broker: the files may change after the dispatch fence.
    pub(crate) fn check_before_dispatch(&mut self, notify: &mut Notify<'_>) -> Result<bool> {
        if !self.check_open_credentials_with(notify)? {
            return Ok(false);
        }
        self.enabled_bindings()?;
        Ok(true)
    }
    pub fn broker(&mut self, work: &Path) -> Result<vault::Broker> {
        let (selected, disabled) = self.enabled_bindings()?;
        for alias in &disabled {
            self.declined.insert(alias.to_owned());
            self.audit(&format!("CLI_CHANGED {alias}"), json!({"alias":alias}))?;
        }
        vault::Broker::new(work, selected, disabled, self.restricted.clone())
    }
}
