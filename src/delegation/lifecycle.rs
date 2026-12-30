//! End-to-end state transitions without an LLM. No active mailbox is opened.
use super::*;

struct Trial {
    dir: tempfile::TempDir,
    grant: String,
    config: Value,
    letter: Value,
    bundle: PathBuf,
}
impl Trial {
    fn new() -> Result<(Self, Host)> {
        let dir = scratch()?;
        let root = dir.path();
        let route = json!({"binary":"/usr/bin/false","targets":{},"hourly_limit":24});
        write_json(&root.join("route.json"), &route)?;
        let h = Host::open(root, Default::default(), true)?;
        let config = json!({"scope":"deliver","share":"cell","project":"app","target":"operator","runtime":"macos","input":"cell","brief":"Offline analysis only"});
        mkdir(&root.join("private/approvals"))?;
        write_json(&root.join("private/approvals/app.json"), &config)?;
        let g = grants::issue(root, &route, "app")?;
        let grant = string(&g, "id")?.to_owned();
        let candidate = json!({"example.log":"line\n"});
        let pin = digest(&candidate);
        let bundle = root.join(format!("out/bundle-{pin}.json"));
        write_json(&bundle, &candidate)?;
        let letter = json!({"v":2,"id":new_id(),"task":format!("delegate:{grant}:inspect:{pin}"),"context":["Count lines","evidence required"],"created_at":now(),"expires_at":after(&now(),3600)?,"target":"operator","owner":sha("recipient")});
        h.accept(&letter, "cell")?;
        Ok((
            Self {
                dir,
                grant,
                config,
                letter,
                bundle,
            },
            h,
        ))
    }
    fn bind(&self, h: &Host, r: &Value) -> Result<Value> {
        bind(h, r, &parse(string(r, "task")?)?, &self.config)
    }
    fn ask(&self, h: &Host, r: &Value) -> Result<Value> {
        let id = string(r, "id")?;
        self.bind(h, r)?;
        let snapshot = sha("example");
        h.db.execute(
            "UPDATE agent_runs SET snapshot=? WHERE job=?",
            [snapshot.as_str(), id],
        )?;
        make_question(
            h,
            id,
            "Which metric?",
            &mut json!({"summary":"Which metric?"}),
        )?;
        Ok(
            json!({"v":2,"id":new_id(),"target":"operator","task":format!("respond:{}:{id}",self.grant),
  "context":["Independently count nonempty lines"],"created_at":now(),"expires_at":after(&now(),3600)?,
  "owner":r["owner"],"work":self.letter["id"],"epoch":1,"parent":id}),
        )
    }
    fn read(&self, id: &Value) -> Result<Value> {
        read_json(
            &self
                .dir
                .path()
                .join(format!("in/{}.json", id.as_str().unwrap())),
            16384,
        )
    }
    fn restart(&self, h: Host) -> Result<Host> {
        drop(h);
        Host::open(self.dir.path(), Default::default(), true)
    }
}
#[test]
fn expiration_and_cancellation_settle_only_the_right_question() -> Result<()> {
    for cancel in [false, true] {
        let (f, h) = Trial::new()?;
        let mut answer = f.ask(&h, &f.letter)?;
        let mut expired = answer.clone();
        expired["created_at"] = after(&now(), -5000)?.into();
        expired["expires_at"] = after(&now(), -4500)?.into();
        for (field, val) in [
            ("target", json!("other")),
            ("context", json!(["bad", "shape"])),
            ("epoch", json!(9)),
            ("owner", json!(sha("old"))),
        ] {
            let mut wrong = expired.clone();
            wrong[field] = val;
            wrong["id"] = new_id().into();
            wrong["context"][0] = field.into();
            h.accept(&wrong, "cell")?;
            assert_eq!(f.read(&f.letter["id"])?["code"], "CELL_INPUT_REQUIRED");
        }
        if !cancel {
            answer = expired;
        }
        h.accept(&answer, "cell")?;
        if cancel {
            h.db.execute("INSERT INTO cancel VALUES(?)", [string(&answer, "id")?])?;
        }
        let h = f.restart(h)?;
        h.tick()?;
        assert_eq!(
            f.read(&answer["id"])?["state"],
            if cancel { "cancelled" } else { "expired" }
        );
        assert_eq!(
            f.read(&f.letter["id"])?["code"],
            if cancel {
                "RESPONSE_CANCELLED"
            } else {
                "RESPONSE_EXPIRED"
            }
        );
        assert!(f.bind(&h, &answer).is_err());
    }
    Ok(())
}

#[test]
fn reply_chain_retains_identity_across_restart_and_refuses_duplicate_children() -> Result<()> {
    let (f, mut h) = Trial::new()?;
    let mut prior = f.letter.clone();
    for n in 1..=4 {
        let answer = f.ask(&h, &prior)?;
        h.accept(&answer, "cell")?;
        let row = f.bind(&h, &answer)?;
        assert_eq!(row["depth"], n);
        let (data, pin) = input(&h.db, &row, &answer, &f.config)?;
        assert_eq!(data["task"], "Count lines");
        assert_eq!(data["questions"].as_array().unwrap().len(), n);
        assert_eq!(data["cell_reply"], answer["context"][0]);
        assert_eq!(
            pin.unwrap(),
            f.letter["task"]
                .as_str()
                .unwrap()
                .split(':')
                .next_back()
                .unwrap()
        );
        assert_eq!(f.read(&prior["id"])?["code"], "CELL_RESPONDED");
        assert_eq!(f.read(&f.letter["id"])?["work"]["latest"], answer["id"]);
        let mut other = answer.clone();
        other["id"] = new_id().into();
        other["context"][0] = "another".into();
        h.accept(&other, "cell")?;
        assert!(f.bind(&h, &other).is_err());
        h = f.restart(h)?;
        assert_eq!(f.bind(&h, &answer)?["depth"], n);
        prior = answer
    }
    put(&f.bundle, b"{}")?;
    assert!(dispatch(&h, &prior).is_err());
    assert!(!db::exists(
        &h.db,
        "SELECT 1 FROM events WHERE state='dispatching'",
        []
    )?);
    Ok(())
}
#[test]
fn time_extension_once_before_any_execution_and_distinct_app_choices() -> Result<()> {
    let (f, h) = Trial::new()?;
    let id = string(&f.letter, "id")?;
    h.db.execute("UPDATE work_items SET spent=budget WHERE latest=?", [id])?;
    assert!(h.tick()?);
    let receipt = f.read(&f.letter["id"])?;
    assert_eq!(receipt["code"], "BUDGET_REQUIRED");
    assert_eq!(receipt["work"]["remaining_seconds"], 0);
    let seq = receipt["seq"].as_i64().unwrap();
    assert!(workflow::resolve(&h.db, id, seq, Some("59")).is_err());
    workflow::resolve(&h.db, id, seq, Some("600"))?;
    let h = f.restart(h)?;
    assert!(workflow::resolve(&h.db, id, seq, Some("600")).is_err());
    h.followups()?;
    let receipt = f.read(&f.letter["id"])?;
    assert_eq!(receipt["work"]["remaining_seconds"], 600);
    assert_eq!(receipt["code"], "HOST_RESUMED");
    assert_eq!(receipt["work"]["budget_seconds"], 7800);
    let row = f.bind(&h, &f.letter)?;
    let mut h = h;
    for choice in ["alpha", "beta"] {
        h.change(id, "needs_decision", "ROADMAP_REQUIRED", "host", None)?;
        let seq = f.read(&f.letter["id"])?["seq"].as_i64().unwrap();
        workflow::resolve(&h.db, id, seq, Some(choice))?;
        h = f.restart(h)?;
        h.followups()?;
        let (data, _) = input(&h.db, &row, &f.letter, &f.config)?;
        assert_eq!(data["resolved"], "ROADMAP_REQUIRED");
        assert_eq!(data["product_choice"], choice);
    }
    h.change(id, "needs_decision", "HOST_AUTH_REQUIRED", "host", None)?;
    let seq = f.read(&f.letter["id"])?["seq"].as_i64().unwrap();
    assert!(workflow::resolve(&h.db, id, seq, Some("anything")).is_err());
    workflow::resolve(&h.db, id, seq, None)?;
    h.followups()?;
    assert_eq!(
        input(&h.db, &row, &f.letter, &f.config)?.0["resolved"],
        "HOST_AUTH_REQUIRED"
    );
    assert!(!db::exists(
        &h.db,
        "SELECT 1 FROM events WHERE state='dispatching'",
        []
    )?);
    Ok(())
}
#[test]
fn no_duplicate_side_effect_after_scope_or_input_change() -> Result<()> {
    let (f, h) = Trial::new()?;
    let mut r = f.letter.clone();
    r["id"] = new_id().into();
    assert_eq!(h.accept(&r, "cell")?, "LINKED");
    let id = string(&f.letter, "id")?;
    f.bind(&h, &f.letter)?;
    h.change(id, "needs_decision", "HOST_AUTH_REQUIRED", "host", None)?;
    grants::revoke(&h.root, "operator", &f.grant)?;
    h.followups()?;
    assert_eq!(f.read(&r["id"])?["code"], "GRANT_UNAVAILABLE");
    assert!(!db::exists(
        &h.db,
        "SELECT 1 FROM events WHERE state='dispatching'",
        []
    )?);
    Ok(())
}
