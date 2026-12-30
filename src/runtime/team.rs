//! Observe Codex-generated child work without accepting a thread ID from mail.
//! An activity announced on the active turn establishes lineage. Joining an
//! existing child must show the exact same effective policy. Every child command
//! goes through the normal approval and audit path. Re-read the completed turn
//! from App Server and compare it with the event stream before accepting proof.
use super::{
    digest, field, settings, Connection, Controls, Event, ReadEvent, Result, Transport, Turn, Value,
};
use anyhow::{bail, ensure, Context};
use rusqlite::params;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    time::{Duration, Instant},
};

fn policy(config: &Value) -> Value {
    json!([
        config["cwd"],
        config["approvalPolicy"],
        config["approvalsReviewer"],
        config["activePermissionProfile"],
        config["sandbox"],
        config["runtimeWorkspaceRoots"]
    ])
}

fn identity(root: &Value, reply: &Value, id: &str, parent: &str) -> Result<()> {
    let t = &reply["thread"];
    ensure!(
        t["id"] == id && t["parentThreadId"] == parent && id != parent,
        "SUBAGENT_LINEAGE"
    );
    ensure!(
        t["cwd"] == root[0] && policy(reply) == *root,
        "SUBAGENT_SCOPE"
    );
    Ok(())
}

fn proof(item: &Value) -> Result<Option<String>> {
    let record = match field(item, "type")? {
        "commandExecution" => json!([
            item["type"],
            item["id"],
            item["command"],
            item["status"],
            item["exitCode"],
            item["aggregatedOutput"]
        ]),
        "mcpToolCall" | "fileChange" => json!([item["type"], item["id"], item["status"]]),
        "collabAgentToolCall" => json!([
            item["type"],
            item["id"],
            item["tool"],
            item["status"],
            item["receiverThreadIds"]
        ]),
        "subAgentActivity" => json!([
            item["type"],
            item["id"],
            item["agentThreadId"],
            item["kind"]
        ]),
        "reasoning" | "userMessage" | "agentMessage" | "contextCompaction" | "plan" => {
            return Ok(None)
        }
        _ => bail!("SUBAGENT_HISTORY"),
    };
    Ok(Some(digest(&record)))
}

type Turns = BTreeMap<String, BTreeSet<String>>;

fn compare_history(
    view: &Value,
    id: &str,
    parent: &str,
    cwd: &Value,
    expected: &Turns,
) -> Result<()> {
    ensure!(
        view["id"] == id && view["parentThreadId"] == parent && view["cwd"] == *cwd,
        "SUBAGENT_LINEAGE"
    );
    ensure!(view["status"]["type"] == "idle", "SUBAGENT_INCOMPLETE");
    let turns = view["turns"].as_array().context("SUBAGENT_HISTORY")?;
    ensure!(
        !turns.is_empty() && turns.len() == expected.len(),
        "SUBAGENT_HISTORY"
    );
    let mut matched = BTreeSet::new();
    for t in turns {
        let key = field(t, "id")?;
        ensure!(
            matched.insert(key) && t["status"] == "completed" && t["error"].is_null(),
            "SUBAGENT_HISTORY"
        );
        let mut events = BTreeSet::new();
        for item in t["items"].as_array().context("SUBAGENT_HISTORY")? {
            if let Some(h) = proof(item)? {
                ensure!(events.insert(h), "SUBAGENT_HISTORY");
            }
        }
        ensure!(expected.get(key) == Some(&events), "SUBAGENT_MISMATCH");
    }
    Ok(())
}

struct Branch {
    parent: String,
    ordinal: usize,
    actor: Option<Turn>,
    history: Turns,
    commands: usize,
    completed: bool,
    checked: bool,
    entries: BTreeSet<(String, String)>,
}

impl Branch {
    fn ready(&self) -> bool {
        self.completed && self.actor.is_none() && self.checked && self.entries.is_empty()
    }
    fn begin_activity(&mut self, entry: (String, String), kind: &str) -> Result<()> {
        match kind {
            "started" => (),
            "interacted" => {
                self.completed = false;
                self.checked = false;
            }
            // CLI emits the same event for stopping live work and retiring an
            // already idle, checked agent. Only the latter is resumable.
            "interrupted" => ensure!(
                self.ready() && !self.history.is_empty(),
                "SUBAGENT_INTERRUPTED"
            ),
            "completed" => self.completed = true,
            _ => bail!("SUBAGENT_ACTIVITY"),
        }
        ensure!(self.entries.insert(entry), "SUBAGENT_ACTIVITY");
        Ok(())
    }
    fn log(&self, ctl: &Controls<'_, '_>, event: &str, kind: &str) -> Result<()> {
        // Event and kind are closed labels, never actor names, paths or prompts.
        let kind = match kind {
            "started" | "completed" | "interrupted" | "interacted" | "turn" => kind,
            _ => "other",
        };
        ctl.db.execute("INSERT INTO runtime_executor_events
            SELECT ?1,coalesce(max(seq),0)+1,?2,?3,?4,?5,?6,?7,?8,?9 FROM runtime_executor_events WHERE job=?1",
            params![field(ctl.request,"id")?,self.ordinal,event,kind,self.actor.is_some(),self.checked,
                self.entries.len(),self.commands,crate::now()])?;
        Ok(())
    }
    fn remember(&mut self, params: &Value) -> Result<()> {
        if let Some(sig) = proof(&params["item"])? {
            let proof = self
                .history
                .get_mut(field(params, "turnId")?)
                .context("SUBAGENT_HISTORY")?;
            ensure!(proof.insert(sig), "SUBAGENT_HISTORY");
        }
        Ok(())
    }
}

pub(super) struct Team {
    pub root: Turn,
    policy: Value,
    members: BTreeMap<String, Branch>,
    collaboration: BTreeSet<(String, String, String)>,
    queue: VecDeque<Vec<u8>>,
    serial: u64,
    pub executor: Option<usize>,
}
impl Team {
    pub fn new(root: Turn, reply: &Value) -> Self {
        Self {
            root,
            policy: policy(reply),
            members: BTreeMap::new(),
            collaboration: BTreeSet::new(),
            queue: VecDeque::new(),
            serial: 100,
            executor: None,
        }
    }
    pub fn recv(&mut self, child: &mut Transport) -> Result<ReadEvent> {
        if let Some(bytes) = self.queue.pop_front() {
            return Ok(ReadEvent::Line(bytes));
        }
        child.recv()
    }
    pub fn can_interrupt(&self) -> bool {
        self.queue.is_empty() && self.idle()
    }
    pub fn multiple(&self) -> bool {
        !self.members.is_empty()
    }
    fn idle(&self) -> bool {
        self.collaboration.is_empty() && self.members.values().all(Branch::ready)
    }
    fn actor(&mut self, id: &str) -> Result<&mut Turn> {
        if self.root.thread == id {
            return Ok(&mut self.root);
        }
        self.members
            .get_mut(id)
            .and_then(|b| b.actor.as_mut())
            .context("SUBAGENT_LINEAGE")
    }

    // Child notifications can arrive before the auxiliary RPC response.
    // Preserve their order and process them only after checking the scope.
    fn query(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        method: &str,
        params: Value,
    ) -> Result<Value> {
        self.serial += 1;
        let id = self.serial;
        let end = Instant::now() + Duration::from_secs(10);
        let mut buffered: usize = self.queue.iter().map(Vec::len).sum();
        child.send(&json!({"id":id,"method":method,"params":params}))?;
        loop {
            ctl.check()?;
            ensure!(Instant::now() < end, "SUBAGENT_TIMEOUT");
            let bytes = match child.recv()? {
                ReadEvent::Wait => continue,
                ReadEvent::Eof => bail!("STREAM_CLOSED"),
                ReadEvent::Line(b) => b,
            };
            let mut row = crate::decode(&bytes)?;
            if row["id"] == id && row.get("method").is_none() {
                ensure!(
                    row.get("error").is_none() && row["result"].is_object(),
                    if method == "thread/resume" {
                        "SUBAGENT_JOIN"
                    } else {
                        "SUBAGENT_READ"
                    }
                );
                return Ok(row["result"].take());
            }
            buffered += bytes.len();
            ensure!(
                self.queue.len() < 4096 && buffered <= 16 * 1024 * 1024,
                "SUBAGENT_LIMIT"
            );
            self.queue.push_back(bytes);
        }
    }

    fn join(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        parent: &str,
        id: &str,
    ) -> Result<()> {
        ensure!(self.members.len() < 128, "SUBAGENT_LIMIT");
        ensure!(
            uuid::Uuid::try_parse(id).is_ok_and(|v| v.to_string() == id)
                && !self.members.contains_key(id)
                && self.root.thread != id,
            "SUBAGENT_LINEAGE"
        );
        let parent_ordinal = self.members.get(parent).map_or(0, |b| b.ordinal);
        let joined = self.query(ctl, child, "thread/resume", json!({"threadId":id}))?;
        identity(&self.policy, &joined, id, parent)?;
        let ordinal = register(ctl.db, field(ctl.request, "id")?, parent_ordinal, &joined)?;
        self.members.insert(
            id.to_owned(),
            Branch {
                parent: parent.to_owned(),
                ordinal,
                actor: None,
                history: BTreeMap::new(),
                commands: 0,
                completed: false,
                checked: false,
                entries: BTreeSet::new(),
            },
        );
        Ok(())
    }

    fn observe_collaboration(&mut self, row: &Value) -> Result<Event> {
        let p = &row["params"];
        let parent = field(p, "threadId")?;
        let owner = self.actor(parent)?;
        owner.active(p)?;
        owner.parallel()?;
        self.root.parallel()?;
        let item = &p["item"];
        let tool = field(item, "tool")?;
        let ids = item["receiverThreadIds"]
            .as_array()
            .context("SUBAGENT_LINEAGE")?;
        ensure!(
            item["senderThreadId"] == parent
                && ids
                    .iter()
                    .all(|i| i.as_str().is_some_and(|s| self.members.contains_key(s))),
            "SUBAGENT_LINEAGE"
        );
        ensure!(
            matches!(tool, "wait" | "listAgents" | "sendMessage" | "followupTask"),
            "UNTRACKED_SUBAGENT"
        );
        let key = (
            parent.to_owned(),
            field(item, "id")?.to_owned(),
            tool.to_owned(),
        );
        if row["method"] == "item/started" {
            ensure!(
                item["status"] == "inProgress" && self.collaboration.insert(key),
                "SUBAGENT_ACTIVITY"
            );
        } else {
            ensure!(
                item["status"] == "completed" && self.collaboration.remove(&key),
                "SUBAGENT_ACTIVITY"
            );
            if let Some(owner) = self.members.get_mut(parent) {
                owner.remember(p)?;
            }
        }
        Ok(Event::None)
    }

    fn activity(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        row: &Value,
    ) -> Result<Event> {
        let p = &row["params"];
        let parent = field(p, "threadId")?;
        let owner = self.actor(parent)?;
        owner.active(p)?;
        owner.parallel()?;
        self.root.parallel()?;
        let item = &p["item"];
        let id = field(item, "agentThreadId")?;
        let kind = field(item, "kind")?;
        let start = row["method"] == "item/started";
        let key = (field(item, "id")?.to_owned(), kind.to_owned());
        if kind == "started" && start {
            self.join(ctl, child, parent, id)?;
        }
        let branch = self.members.get_mut(id).context("UNTRACKED_SUBAGENT")?;
        ensure!(branch.parent == parent, "SUBAGENT_LINEAGE");
        branch.log(
            ctl,
            if start {
                "item_started"
            } else {
                "item_completed"
            },
            kind,
        )?;
        if start {
            branch.begin_activity(key, kind)?;
        } else {
            ensure!(branch.entries.remove(&key), "SUBAGENT_ACTIVITY");
            if kind == "interrupted" {
                ensure!(branch.ready(), "SUBAGENT_INTERRUPTED");
                let reply = self.query(
                    ctl,
                    child,
                    "thread/read",
                    json!({"threadId":id,"includeTurns":true}),
                )?;
                let branch = self.members.get(id).context("SUBAGENT_LINEAGE")?;
                compare_history(
                    &reply["thread"],
                    id,
                    &branch.parent,
                    &self.policy[0],
                    &branch.history,
                )?;
                branch.log(ctl, "retirement_checked", kind)?;
            }
            if let Some(owner) = self.members.get_mut(parent) {
                owner.remember(p)?;
            }
        }
        Ok(Event::None)
    }

    fn finish(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        id: &str,
    ) -> Result<()> {
        let answer = self.query(
            ctl,
            child,
            "thread/read",
            json!({"threadId":id,"includeTurns":true}),
        )?;
        let actor = self.members.get_mut(id).context("SUBAGENT_LINEAGE")?;
        compare_history(
            &answer["thread"],
            id,
            &actor.parent,
            &self.policy[0],
            &actor.history,
        )?;
        actor.checked = true;
        actor.actor = None;
        actor.log(ctl, "history_checked", "turn")?;
        ctl.db.execute("UPDATE runtime_executors SET phase='history_checked',turns=?,commands=?,stamp=? WHERE job=? AND ordinal=?",
            params![actor.history.len(),actor.commands,crate::now(),field(ctl.request,"id")?,actor.ordinal])?;
        Ok(())
    }

    fn branch(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        id: &str,
        row: &Value,
    ) -> Result<Event> {
        let p = &row["params"];
        let method = row["method"].as_str().unwrap_or_default();
        let branch = self.members.get_mut(id).context("SUBAGENT_LINEAGE")?;
        if method == "turn/started" {
            self.root.parallel()?;
            let key = field(&p["turn"], "id")?;
            ensure!(
                branch.actor.is_none()
                    && !key.is_empty()
                    && branch
                        .history
                        .insert(key.to_owned(), BTreeSet::new())
                        .is_none(),
                "SUBAGENT_ACTIVITY"
            );
            branch.checked = false;
            branch.actor = Some(self.root.child(id.to_owned(), key.to_owned()));
            branch.log(ctl, "turn_started", "turn")?;
        }
        let Some(actor) = branch.actor.as_mut() else {
            ensure!(
                row.get("id").is_none()
                    && !matches!(
                        method,
                        "item/started" | "item/completed" | "turn/completed" | "error"
                    ),
                "SUBAGENT_INCOMPLETE"
            );
            return Ok(Event::None);
        };
        let event = ctl.observe(actor, row)?;
        if method == "item/completed" {
            branch.remember(p)?;
        }
        match event {
            Event::Started => Ok(Event::None),
            Event::End(_) => {
                self.finish(ctl, child, id)?;
                Ok(Event::None)
            }
            Event::Usage(v) => {
                if let Some(count) = v["totalTokens"].as_i64().filter(|n| *n >= 0) {
                    ctl.db.execute(
                        "UPDATE runtime_executors SET token_total=? WHERE job=? AND ordinal=?",
                        params![count, field(ctl.request, "id")?, branch.ordinal],
                    )?;
                }
                Ok(Event::None)
            }
            Event::Command(step) => {
                ensure!(!step.verified, "SUBAGENT_COMMAND");
                self.root.parallel()?;
                self.executor = Some(branch.ordinal);
                branch.commands += 1;
                Ok(Event::Command(step))
            }
            event => Ok(event),
        }
    }

    pub fn observe(
        &mut self,
        ctl: &mut Controls<'_, '_>,
        child: &mut Transport,
        row: &Value,
    ) -> Result<Event> {
        self.executor = None;
        let p = &row["params"];
        let method = row["method"].as_str().unwrap_or_default();
        if matches!(method, "item/started" | "item/completed")
            && p["item"]["type"] == "collabAgentToolCall"
        {
            return self.observe_collaboration(row);
        }
        if matches!(method, "item/started" | "item/completed")
            && p["item"]["type"] == "subAgentActivity"
        {
            return self.activity(ctl, child, row);
        }
        if method == "mcpServer/startupStatus/updated" {
            return ctl.observe(&mut self.root, row);
        }
        if let Some(id) = p["threadId"]
            .as_str()
            .filter(|id| self.members.contains_key(*id))
        {
            return self.branch(ctl, child, id, row);
        }
        if !self.idle() {
            ensure!(method != "turn/completed", "SUBAGENT_PENDING");
            if matches!(method, "item/started" | "item/completed")
                && p["item"]["type"] == "commandExecution"
            {
                self.root.parallel()?;
            }
        }
        ctl.observe(&mut self.root, row)
    }
}

fn register(db: &Connection, job: &str, parent: usize, reply: &Value) -> Result<usize> {
    db.execute_batch("CREATE TABLE IF NOT EXISTS runtime_executors(
        job TEXT NOT NULL, ordinal INTEGER NOT NULL,parent INTEGER NOT NULL,model TEXT,effort TEXT,
        phase TEXT NOT NULL, turns INTEGER NOT NULL,commands INTEGER NOT NULL,token_total INTEGER,
        stamp TEXT NOT NULL, PRIMARY KEY(job,ordinal));
        CREATE TABLE IF NOT EXISTS runtime_executor_events(
        job TEXT NOT NULL,seq INTEGER NOT NULL,ordinal INTEGER NOT NULL,event TEXT NOT NULL,kind TEXT NOT NULL,
        running INTEGER NOT NULL,checked INTEGER NOT NULL,pending INTEGER NOT NULL,commands INTEGER NOT NULL,
        stamp TEXT NOT NULL,PRIMARY KEY(job,seq));")?;
    let safe = |s: &str| settings::name(s) && !crate::sensitive(s);
    let model = reply["model"].as_str().filter(|s| safe(s));
    let effort = reply["reasoningEffort"].as_str().filter(|s| safe(s));
    let index=db.query_row("INSERT INTO runtime_executors
        SELECT ?1,coalesce(max(ordinal),0)+1,?2,?3,?4,'joined',0,0,null,?5 FROM runtime_executors WHERE job=?1
        RETURNING ordinal",params![job,parent,model,effort,crate::now()],|r|r.get(0))?;
    Ok(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn child() -> Value {
        json!({"cwd":"/work","approvalPolicy":"on-request","approvalsReviewer":"user",
            "activePermissionProfile":{"id":"mail"},
            "sandbox":{"type":"workspaceWrite","writableRoots":["/work"]},"runtimeWorkspaceRoots":["/work"],
            "thread":{"id":"child","parentThreadId":"root","cwd":"/work"}})
    }
    #[test]
    fn interruption_requires_idle_verified_child_and_no_pending_event() {
        let mut branch = Branch {
            parent: "root".into(),
            ordinal: 1,
            actor: None,
            history: BTreeMap::new(),
            commands: 0,
            completed: false,
            checked: false,
            entries: BTreeSet::new(),
        };
        let interrupt =
            |b: &mut Branch| b.begin_activity(("x".into(), "interrupted".into()), "interrupted");
        assert!(interrupt(&mut branch).is_err());
        branch.completed = true;
        branch.history.insert("turn".into(), BTreeSet::new());
        assert!(interrupt(&mut branch).is_err());
        branch.checked = true;
        branch.actor = Some(Turn::new(
            "child".into(),
            "turn".into(),
            "a".into(),
            "b".into(),
            false,
            "ask",
        ));
        assert!(interrupt(&mut branch).is_err());
        branch.actor = None;
        branch.entries.insert(("other".into(), "interacted".into()));
        assert!(interrupt(&mut branch).is_err());
        branch.entries.clear();
        interrupt(&mut branch).unwrap();
        assert!(!branch.ready());
    }
    #[test]
    fn authority_and_lineage_are_both_required() {
        let joined = child();
        let authority = policy(&joined);
        identity(&authority, &joined, "child", "root").unwrap();
        for (k, v) in [
            ("approvalPolicy", json!("never")),
            ("approvalsReviewer", json!("auto_review")),
            ("activePermissionProfile", json!({"id":"default"})),
            ("runtimeWorkspaceRoots", json!(["/"])),
            (
                "sandbox",
                json!({"type":"workspaceWrite","writableRoots":["/other"]}),
            ),
            ("cwd", json!("/other")),
        ] {
            let mut changed = joined.clone();
            changed[k] = v;
            assert_eq!(
                identity(&authority, &changed, "child", "root")
                    .unwrap_err()
                    .to_string(),
                "SUBAGENT_SCOPE"
            );
        }
        for (id, parent) in [("other", "root"), ("child", "other"), ("root", "root")] {
            assert!(identity(&authority, &joined, id, parent).is_err());
        }
    }

    #[test]
    fn child_history_must_prove_the_same_commands_and_no_hidden_turns() {
        let command = json!({"id":"one","type":"commandExecution","command":"echo 1",
            "aggregatedOutput":"1\n","status":"completed","exitCode":0});
        let mut history = Turns::new();
        history.insert(
            "turn".into(),
            BTreeSet::from([proof(&command).unwrap().unwrap()]),
        );
        let view = json!({"id":"child","parentThreadId":"root","status":{"type":"idle"},"cwd":"/work",
            "turns":[{"id":"turn","status":"completed","items":[command,{"type":"agentMessage","text":"ok"}]}]});
        let accepted =
            |v: &Value| compare_history(v, "child", "root", &json!("/work"), &history).is_ok();
        assert!(accepted(&view));
        for (k, v) in [
            ("command", json!("echo 2")),
            ("id", json!("two")),
            ("status", json!("failed")),
            ("exitCode", json!(1)),
            ("aggregatedOutput", json!("2\n")),
        ] {
            let mut bad = view.clone();
            bad["turns"][0]["items"][0][k] = v;
            assert!(!accepted(&bad));
        }
        let mut active = view.clone();
        active["status"]["type"] = json!("active");
        assert!(!accepted(&active));
        let mut duplicated = view.clone();
        duplicated["turns"]
            .as_array_mut()
            .unwrap()
            .push(view["turns"][0].clone());
        assert!(!accepted(&duplicated));
        let mut extra = view.clone();
        extra["turns"][0]["items"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"fileChange"}));
        assert!(!accepted(&extra));
    }

    #[test]
    fn child_does_not_replace_parent_final_verification_or_approve_unknown_peers() {
        let mut root = Turn::new(
            "root".into(),
            "rt".into(),
            "nonce".into(),
            "marker".into(),
            false,
            "ask",
        );
        root.started = true;
        let mut branch = root.child("child".into(), "ct".into());
        branch.started = true;
        let mut row = json!({"method":"item/started","params":{"threadId":"child","turnId":"ct","item":{
            "id":"a","type":"commandExecution","command":"test -f probe && echo marker","status":"inProgress"}}});
        branch.read(&row, None, &mut |_| Ok(())).unwrap();
        row["method"] = json!("item/completed");
        row["params"]["item"]["status"] = json!("completed");
        row["params"]["item"]["exitCode"] = json!(0);
        row["params"]["item"]["aggregatedOutput"] = json!("marker\n");
        let Event::Command(step) = branch.read(&row, None, &mut |_| Ok(())).unwrap() else {
            panic!("missing step")
        };
        assert!(!step.verified);
        let mut team = Team::new(root, &child());
        let collaboration = json!({"method":"item/started","params":{"threadId":"root","turnId":"rt","item":{
            "id":"wait","type":"collabAgentToolCall","tool":"sendMessage","receiverThreadIds":["unknown"],
            "senderThreadId":"root","status":"inProgress"}}});
        assert!(team.observe_collaboration(&collaboration).is_err());
    }
}
