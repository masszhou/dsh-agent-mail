//! Durable App packets. The reply is bound to the exact prompt, nonce and proposed
//! tool set; approving an old version after a grant change never confers authority.

use super::*;
use std::os::unix::fs::FileTypeExt;

fn task_key(id: &str) -> String {
    hex::encode(Sha256::digest(format!("task:{id}").as_bytes()))
}
#[allow(clippy::too_many_arguments)]
pub(super) fn packet(
    id: &str,
    grant: &str,
    t: &str,
    kind: &str,
    title: &str,
    body: &str,
    expires: &str,
    choices: &[&str],
    alias: &str,
) -> Result<Value> {
    require(job(id) && key(grant) && target(t))?;
    let k = if kind == "task" {
        task_key(id)
    } else {
        random(32)
    };
    Ok(
        json!({"id":k,"job":id,"grant":grant,"target":t,"kind":kind,"title":title,"body":body,
        "expires":expires,"choices":choices,"nonce":random(24),"alias":alias}),
    )
}

pub(super) fn pending_all(root: &Path) -> Result<Vec<Value>> {
    let mut list = vec![];
    for ent in fs::read_dir(home(root)?)? {
        let path = ent?.path();
        let Some(k) = path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("pending-"))
            .and_then(|n| n.strip_suffix(".json"))
        else {
            continue;
        };
        if !key(k) {
            continue;
        }
        let Ok(p) = read(&path) else {
            continue;
        };
        let choices = entries(&p["choices"]);
        if p["id"] == k
            && p["job"].as_str().is_some_and(job)
            && p["grant"].as_str().is_some_and(key)
            && [
                "nonce", "target", "title", "body", "kind", "expires", "alias",
            ]
            .iter()
            .all(|&field| p[field].is_string())
            && choices.len() >= 2
            && choices.iter().all(|c| {
                matches!(
                    c.as_str(),
                    Some("deny" | "once" | "session" | "task" | "window" | "project")
                )
            })
        {
            list.push(p);
        }
    }
    Ok(list)
}
pub fn pending(root: &Path) -> Result<Vec<Value>> {
    let folder = home(root)?;
    let mut items = Vec::new();
    for p in pending_all(root)? {
        if valid_until(&p["expires"])
            && !exists(&folder.join(format!("reply-{}.json", s(&p["id"])?)))?
        {
            items.push(p);
        }
    }
    items.sort_by(|a, b| a["expires"].as_str().cmp(&b["expires"].as_str()));
    Ok(items)
}
pub(super) fn clear(root: &Path, k: &str) -> Result<()> {
    require(key(k))?;
    let dir = home(root)?;
    for item in [
        format!("pending-{k}.json"),
        format!("reply-{k}.json"),
        format!("explain-{k}.json"),
        format!("input-{k}"),
    ] {
        unlink(&dir.join(item))?;
    }
    Ok(())
}
pub fn discard(root: &Path, id: &str) -> Result<()> {
    require(job(id))?;
    if !exists(&root.join("private/desktop"))? {
        return Ok(());
    }
    clear(root, &task_key(id))?;
    for p in pending_all(root)? {
        if p["job"] == id {
            clear(root, s(&p["id"])?)?;
        }
    }
    Ok(())
}
pub fn ready(root: &Path, id: &str) -> bool {
    fn check(root: &Path, id: &str) -> Result<bool> {
        require(job(id))?;
        let k = task_key(id);
        let folder = home(root)?;
        if exists(&folder.join(format!("reply-{k}.json")))? {
            return Ok(true);
        }
        let p = read(&folder.join(format!("pending-{k}.json")))?;
        let db = db_at(root, false)?;
        let request: String = db.query_row(
            "SELECT request FROM jobs j WHERE id=? AND code='AWAITING_APPROVAL'
            AND NOT EXISTS (SELECT 1 FROM cancel c WHERE c.job=j.id)",
            [id],
            |row| row.get(0),
        )?;
        let req: Value = serde_json::from_str(&request)?;
        grant_record(root, s(&p["target"])?, s(&p["grant"])?)?;
        Ok(p["job"] != id
            || p["id"] != k
            || !valid_until(&req["expires_at"])
            || !valid_until(&p["expires"]))
    }
    check(root, id).unwrap_or(true)
}

fn selection(item: &Value, reply: &Value, cfg: &Value) -> Result<Value> {
    let scope = &item["window"];
    let review = &item["scope_review"];
    let extra = &item["recovery_review"];
    let uid = s(&item["job"])?;
    if !extra.is_null() {
        fresh(review == "recovery" && extra["digest"].as_str().is_some_and(key))?;
    }
    if reply.get("recovery_digest").is_some() {
        fresh(!extra.is_null() && reply["choice"] == "window")?;
    }
    let mut selection = json!({});
    if review == "production" || (cfg["production"] == true && item["kind"] == "task") {
        let required = production_tools(cfg);
        fresh(
            cfg["production"] == true
                && scope.is_null()
                && extra.is_null()
                && review == "production"
                && item["choices"] == json!(["deny", "task"])
                && item["kind"] == "task"
                && item["alias"] == ""
                && item["allow_tools"] == true
                && item["id"] == task_key(uid)
                && item["required_tools"] == json!(required),
        )?;
        fresh(reply.get("activate_window").is_none() && reply.get("recovery_digest").is_none())?;
        if reply["choice"] == "deny" {
            fresh(!has(reply, &["authorize_production", "tools", "confirm"]))?;
            return Ok(selection);
        }
        let tools = reply.get("tools").cloned().unwrap_or(json!([]));
        fresh(
            reply["choice"] == "task"
                && reply["confirm"] == true
                && reply["authorize_production"] == true
                && arr(&tools)?.len() == required.len()
                && names(&tools)? == names(&item["required_tools"])?,
        )?;
        selection = json!({"confirm":true,"authorize_production":true});
        if reply.get("tools").is_some() {
            selection["tools"] = tools;
        }
        return Ok(selection);
    }
    fresh(reply.get("authorize_production").is_none())?;
    if !review.is_null() || (cfg.get("window_brief").is_some() && item["allow_tools"] == true) {
        fresh(
            cfg.get("window_brief").is_some()
                && cfg.get("window").is_some()
                && scope.is_object()
                && item["choices"] == json!(["deny", "window"])
                && item["kind"] == "task"
                && item["alias"] == ""
                && item["allow_tools"] == true
                && item["id"] == task_key(uid)
                && ((review == "open" && scope["action"] == "open" && scope["id"] == uid)
                    || (review == "recovery" && scope["action"] == "close" && scope["id"] != uid))
                && item["required_tools"] == json!(required_tools(cfg)),
        )?;
        if reply["choice"] == "deny" {
            fresh(!has(reply, &["activate_window", "tools", "confirm"]))?;
            return Ok(selection);
        }
        let tools = reply.get("tools").cloned().unwrap_or(json!([]));
        fresh(
            reply["choice"] == "window"
                && reply["confirm"] == true
                && reply["activate_window"] == true
                && arr(&tools)?.len() == required_tools(cfg).len()
                && names(&tools)? == names(&item["required_tools"])?,
        )?;
        selection = json!({"confirm":true,"activate_window":true});
        if !extra.is_null() {
            fresh(reply["recovery_digest"] == extra["digest"])?;
            selection["recovery_digest"] = extra["digest"].clone();
        }
        if reply.get("tools").is_some() {
            selection["tools"] = tools;
        }
        return Ok(selection);
    }
    fresh(reply.get("activate_window").is_none())?;
    if reply.get("tools").is_none() {
        fresh(reply.get("confirm").is_none())?;
        return Ok(selection);
    }
    fresh(
        reply["confirm"] == true
            && reply["choice"] == "window"
            && item["allow_tools"] == true
            && item["kind"] == "task"
            && item["alias"] == ""
            && scope["action"] == "open"
            && scope["id"] == uid
            && item["id"] == task_key(uid)
            && cfg.get("window").is_some(),
    )?;
    let selected = names(&reply["tools"])?;
    let aliases: BTreeSet<_> = arr(&cfg["desktop"]["bindings"])?
        .iter()
        .filter_map(|b| b["alias"].as_str())
        .collect();
    require(
        !selected.is_empty()
            && selected.len() == arr(&reply["tools"])?.len()
            && selected.iter().all(|a| aliases.contains(a.as_str()))
            && selected.is_disjoint(&string_set(&cfg["window_only"])),
    )?;
    Ok(json!({"confirm":true,"tools":reply["tools"]}))
}
fn bound(item: &Value, choice: &Value, selection: &Value) -> String {
    if selection == &json!({}) {
        digest(&json!([item, choice]))
    } else {
        digest(&json!([item, choice, selection]))
    }
}
pub(super) fn response(root: &Path, item: &Value, cfg: &Value) -> Result<Option<(String, Value)>> {
    let k = s(&item["id"])?;
    require(key(k))?;
    let path = home(root)?.join(format!("reply-{k}.json"));
    if !exists(&path)? {
        return Ok(None);
    }
    let result = read(&path)?;
    fresh(result.is_object() && result["nonce"] == item["nonce"])?;
    let select = selection(item, &result, cfg)?;
    let choice = &result["choice"];
    fresh(
        obj(&result)?.len() == 3 + obj(&select)?.len()
            && result["bound"] == bound(item, choice, &select)
            && arr(&item["choices"])?.contains(choice),
    )?;
    Ok(Some((s(choice)?.to_string(), select)))
}
pub(super) fn alive(db: &Connection, item: &Value) -> Result<bool> {
    let uid = s(&item["job"])?;
    let row=db.query_row("SELECT j.state,j.code FROM jobs j LEFT JOIN cancel c ON j.id=c.job WHERE j.id=? AND c.job IS NULL",[uid],
        |r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?))).optional()?;
    if item.get("window").is_some() || arr(&item["choices"])?.contains(&json!("window")) {
        let scope = window_scope(db, uid, s(&item["target"])?, s(&item["grant"])?)?;
        fresh(!scope.is_null() && scope == item["window"])?;
    }
    let Some((state, code)) = row else {
        return Ok(false);
    };
    if item["kind"] == "task" {
        return Ok(state == "accepted" && code == "AWAITING_APPROVAL");
    }
    Ok(matches!(state.as_str(), "dispatching" | "running")
        || (item["kind"] == "credential"
            && state == "accepted"
            && matches!(code.as_str(), "WAITING_TOKEN" | "AWAITING_APPROVAL")))
}

pub(super) fn answer(root: &Path, request: &Value, route: &Value) -> Result<Value> {
    let k = s(&request["id"])?;
    require(key(k))?;
    let dir = home(root)?;
    let _lock = locked(root)?;
    let path = dir.join(format!("pending-{k}.json"));
    let reply = dir.join(format!("reply-{k}.json"));
    fresh(exists(&path)? && !exists(&reply)?)?;
    let item = read(&path)?;
    let choice = &request["choice"];
    fresh(
        item["id"] == k
            && item["nonce"] == request["nonce"]
            && item["nonce"].is_string()
            && valid_until(&item["expires"])
            && arr(&item["choices"])?.contains(choice)
            && alive(&db_at(root, false)?, &item)?,
    )?;
    let records = crate::grants::records(root, route)?;
    let record = &records[s(&item["target"])?];
    fresh(record.is_object() && digest(record) == item["grant"])?;
    let cfg = &record["config"];
    if choice != "deny" && !item["recovery_review"].is_null() {
        let offer = recovery_offer(root, cfg, s(&item["grant"])?, s(&item["window"]["id"])?)?
            .ok_or_else(|| anyhow!("STALE"))?;
        fresh(recovery_review(&offer) == item["recovery_review"])?;
    }
    let select = selection(&item, request, cfg)?;
    let token_entry = item["kind"] == "token" && choice != "deny";
    require(
        obj(request)?.len() == 4 + obj(&select)?.len() + usize::from(token_entry)
            && request["action"] == "answer",
    )?;
    if token_entry {
        let token = s(&request["token"])?;
        require(vault::valid_token(token))?;
        let mut f = OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
            .open(dir.join(format!("input-{k}")))?;
        let m = f.metadata()?;
        require(
            m.file_type().is_fifo()
                && m.uid() == uid()
                && m.mode() & 0o077 == 0
                && m.nlink() == 1
                && item["pipe"] == json!([m.dev(), m.ino()]),
        )?;
        require(f.write(token.as_bytes())? == token.len())?;
    }
    let mut response =
        json!({"choice":choice,"nonce":item["nonce"],"bound":bound(&item,choice,&select)});
    for (field, val) in obj(&select)? {
        response[field] = val.clone();
    }
    put(&reply, &response)?;
    Ok(json!({}))
}

fn description(cfg: &Value, data: &Value, meta: &Value) -> Result<String> {
    let mut text = format!(
        "Git {}\n{} · {}\n\n{}",
        s(&meta["revision"])?,
        s(&cfg["ref"])?,
        s(&data["intent"])?,
        s(&data["task"])?
    );
    for v in entries(&data["context"]) {
        text.push_str("\n\n");
        text.push_str(s(v)?);
    }
    if let Some(q) = data.get("questions") {
        text.push_str("\n\nHost 提问\n");
        text.push_str(
            &arr(q)?
                .iter()
                .map(s)
                .collect::<Result<Vec<_>>>()?
                .join("\n"),
        );
    }
    for (name, title) in [
        ("prior_reply", "此前的 DSH 补充"),
        ("cell_reply", "本次 DSH 补充"),
        ("resolved", "Host 暂停原因"),
        ("product_choice", "本机产品决策"),
    ] {
        if let Some(val) = data.get(name) {
            text.push_str(&format!("\n\n{title}\n{}", s(val)?));
        }
    }
    Ok(text)
}

/// Returns None while the owner has not made a decision. Serialized with forget
/// so a durable old answer cannot restore a revoked project/window permit.
pub fn preflight(
    root: &Path,
    db: &Connection,
    req: &Value,
    token: &str,
    cfg: &Value,
    data: &Value,
    meta: &Value,
) -> Result<Option<bool>> {
    let _lock = locked(root)?;
    let uid = s(&req["id"])?;
    let t = s(&req["target"])?;
    require(job(uid) && target(t) && key(token))?;
    fresh(grant_record(root, t, token)?["config"] == *cfg)?;
    let k = task_key(uid);
    let path = home(root)?.join(format!("pending-{k}.json"));
    let scope = if cfg.get("window").is_some() {
        window_scope(db, uid, t, token)?
    } else {
        Value::Null
    };
    let mut choices = if !scope.is_null() {
        vec!["deny", "task", "window", "project"]
    } else {
        vec!["deny", "task", "project"]
    };
    let expires = expiry(&scope, s(&req["expires_at"])?);
    let mut body = description(cfg, data, meta)?;
    let mut binding = json!({"request":req,"grant":token,"data":data,"meta":meta});
    let window = lookup(db, uid)?.unwrap_or(Value::Null);
    if !scope.is_null() {
        fresh(window["revision"] == meta["revision"])?;
    }
    let production = cfg["production"] == true;
    let can_select = !production && scope["action"] == "open" && window["launched"] == 0;
    let mut review = None;
    let mut extra = Value::Null;
    if production {
        review = Some("production");
        let last_unknown: Option<String> = db
            .query_row(
                "SELECT j.id FROM jobs j JOIN agent_runs a ON a.job=j.id
                 WHERE j.id<>?1 AND json_extract(j.request,'$.target')=?2
                 ORDER BY j.rowid DESC LIMIT 1",
                params![uid, t],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .filter(|prev_id| {
                db.query_row(
                    "SELECT state='unknown' FROM jobs WHERE id=?",
                    [prev_id],
                    |r| r.get::<_, bool>(0),
                )
                .unwrap_or(false)
            });
        if let Some(prev_id) = last_unknown {
            let short = &prev_id[..8.min(prev_id.len())];
            body.insert_str(
                0,
                &format!(
                    "警告：此生产目标上一笔委托（{short}）执行结果不明（unknown）。请先核对线上现状与本机备份，再决定是否批准本次变更。\n\n"
                ),
            );
        }
    } else if cfg.get("window_brief").is_some() {
        if can_select {
            review = Some("open");
        } else if scope["action"] == "close" {
            // A status-only replacement belongs to one recovery attempt. If
            // that attempt was interrupted, a later close must not silently
            // revert to a broader saved permit. Check the entire window since
            // an intervening refusal may have become the latest turn.
            let prior_reader = window["launched"] == 0 && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM window_recovery_pins p
                 JOIN window_turns t ON t.job=p.job WHERE t.root=? AND t.action='close' AND t.job<>?)",
                params![s(&scope["id"])?,uid], |r|r.get::<_,bool>(0))?;
            if window["launched"] == 0 && (window["old_state"] == "failed" || prior_reader) {
                if let Some(offer) = recovery_offer(root, cfg, token, s(&scope["id"])?)? {
                    extra = recovery_review(&offer);
                    binding["recovery_review"] = extra.clone();
                } else if prior_reader {
                    body.insert_str(0,"此前回收使用过仅可查询的替代工具。本次将使用原程序，可能具有写入权限。请核对工具和回收范围后重新决定。\n\n");
                }
            }
            if prior_reader
                || !extra.is_null()
                || !(elevated(db, &window)? == Some(true) || recovery_choice(db, &window, uid)?)
            {
                review = Some("recovery");
            }
        }
    }
    if let Some(kind) = review {
        if kind == "production" {
            choices = vec!["deny", "task"];
            binding["scope_review"] = json!(kind);
            binding["required_tools"] = json!(production_tools(cfg));
            binding["allow_tools"] = json!(true);
        } else {
            choices = vec!["deny", "window"];
            binding["scope_review"] = json!(kind);
            binding["required_tools"] = json!(required_tools(cfg));
            binding["window"] = scope.clone();
            binding["allow_tools"] = json!(true);
        }
    } else if can_select {
        choices.retain(|c| *c != "project");
    }
    let title = if review == Some("production") {
        "审阅生产变更委托"
    } else {
        "审阅本次委托"
    };
    let mut expected = packet(uid, token, t, "task", title, &body, &expires, &choices, "")?;
    if !scope.is_null() {
        expected["window"] = scope.clone();
    }
    if let Some(kind) = review {
        expected["scope_review"] = json!(kind);
        expected["required_tools"] = binding["required_tools"].clone();
        if !extra.is_null() {
            expected["recovery_review"] = extra.clone();
        }
    }
    if exists(&path)? {
        let item = read(&path)?;
        if item.get("allow_tools").is_some() || review.is_some() {
            fresh(can_select || review.is_some())?;
            binding["allow_tools"] = json!(true);
            expected["allow_tools"] = json!(true);
        }
        expected["binding"] = json!(digest(&binding));
        expected["nonce"] = item["nonce"].clone();
        fresh(
            item == expected
                && item["nonce"].as_str().is_some_and(|x| hexid(x, 48))
                && valid_until(&item["expires"]),
        )?;
        let Some((choice, select)) = response(root, &item, cfg)? else {
            return Ok(None);
        };
        let tools = entries(&select["tools"]);
        let revision = s(&meta["revision"])?;
        fresh(alive(db, &item)? && valid_until(&item["expires"]))?;
        if choice == "deny" {
            audit(
                root,
                uid,
                "TASK_DENY",
                json!({"grant":token,"revision":revision}),
            )?;
            clear(root, &k)?;
            return Ok(Some(false));
        }
        if review == Some("open") {
            db.execute(
                "INSERT OR IGNORE INTO window_access VALUES(?,?,1)",
                params![uid, token],
            )?;
            fresh(elevated(db, &window)? == Some(true))?;
            audit(
                root,
                uid,
                "WINDOW_SCOPE_ENABLED",
                json!({"grant":token,"window":uid,"revision":revision}),
            )?;
        }
        if review == Some("production") {
            let approved_tools = json!(production_tools(cfg));
            db.execute(
                "INSERT OR REPLACE INTO production_approvals VALUES(?,?,?,?,?)",
                params![uid, token, revision, approved_tools.to_string(), stamp()],
            )?;
            let resources = tools
                .iter()
                .map(|t| Ok(format!("cli-{}", s(t)?)))
                .collect::<Result<Vec<_>>>()?;
            audit(
                root,
                uid,
                "PRODUCTION_CHANGE_APPROVED",
                json!({"grant":token,"revision":revision,"resources":resources}),
            )?;
        } else if review == Some("recovery") {
            db.execute(
                "INSERT INTO window_recovery_access VALUES(?,?,?)",
                params![uid, s(&scope["id"])?, token],
            )?;
            if !extra.is_null() {
                db.execute(
                    "INSERT INTO window_recovery_pins VALUES(?,?)",
                    params![uid, s(&extra["digest"])?],
                )?;
            }
            let resources = tools
                .iter()
                .map(|t| Ok(format!("cli-{}", s(t)?)))
                .collect::<Result<Vec<_>>>()?;
            audit(
                root,
                uid,
                "WINDOW_RECOVERY_APPROVED",
                json!({"grant":token,"window":scope["id"],"revision":revision,
                "resources":resources,"recovery_digest":extra["digest"]}),
            )?;
        } else if !tools.is_empty() {
            permit(root, &window, true, tools, "TASK_WINDOW_TOOLS")?;
        } else {
            if choice == "project" {
                remember(root, token, "task", Some(true))?;
            }
            if choice == "window" {
                remember(root, &window_key(token, &scope), "task", Some(true))?;
            }
            audit(
                root,
                uid,
                &format!("TASK_{}", choice.to_ascii_uppercase()),
                json!({"grant":token,"revision":revision}),
            )?;
        }
        clear(root, &k)?;
        return Ok(Some(matches!(
            choice.as_str(),
            "window" | "task" | "project"
        )));
    }
    if review.is_none() && !can_select {
        for (offered, source) in [
            (
                !scope.is_null() && remember(root, &window_key(token, &scope), "task", None)?,
                "TASK_WINDOW_ALLOWED",
            ),
            (remember(root, token, "task", None)?, "TASK_PROJECT_ALLOWED"),
        ] {
            if offered {
                audit(
                    root,
                    uid,
                    source,
                    json!({"grant":token,"revision":meta["revision"]}),
                )?;
                return Ok(Some(true));
            }
        }
    }
    fresh(valid_until(&expected["expires"]))?;
    if can_select || review.is_some() {
        expected["allow_tools"] = json!(true);
        binding["allow_tools"] = json!(true);
    }
    expected["binding"] = json!(digest(&binding));
    put(&path, &expected)?;
    if let Some(kind) = review {
        if kind == "production" {
            audit(
                root,
                uid,
                "PRODUCTION_REVIEW_OFFERED",
                json!({"grant":token,"revision":meta["revision"],"review":kind,
                "tools":expected["required_tools"],"digest":digest(&expected)}),
            )?;
        } else {
            audit(
                root,
                uid,
                "WINDOW_REVIEW_OFFERED",
                json!({"grant":token,"window":scope["id"],"revision":meta["revision"],
                "review":kind,"tools":expected["required_tools"],"digest":digest(&expected)}),
            )?;
        }
    }
    Ok(None)
}
