//! Test-owned synthetic Host with no access to real providers or user files.
use super::*;
use std::os::unix::fs::PermissionsExt;

pub(crate) struct Fixture {
    pub root: PathBuf,
    pub db: Connection,
    pub route: Value,
    pub token: String,
    pub cfg: Value,
    pub req: Value,
    pub data: Value,
    pub meta: Value,
    _tmp: tempfile::TempDir,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        vault::set_test_home(None);
    }
}
pub(crate) fn script(p: &Path, body: &str) -> Result<()> {
    crate::put(p, format!("#!/bin/sh\n{body}\n").as_bytes())?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    Ok(())
}
pub(crate) fn answer_for(item: &Value, choice: &str) -> Value {
    json!({"action":"answer","id":item["id"],"nonce":item["nonce"],"choice":choice})
}
pub(crate) fn approve_window(item: &Value) -> Value {
    let mut r = answer_for(item, "window");
    r["activate_window"] = json!(true);
    r["confirm"] = json!(true);
    if !entries(&item["required_tools"]).is_empty() {
        r["tools"] = item["required_tools"].clone();
    }
    if let Some(extra) = item.get("recovery_review") {
        r["recovery_digest"] = extra["digest"].clone();
    }
    r
}
impl Fixture {
    pub fn new(window: bool) -> Result<Self> {
        let tmp = crate::scratch()?;
        let root = tmp.path().to_path_buf();
        vault::set_test_home(Some(root.clone()));
        let db = crate::db::connect(&root)?;
        crate::db::enroll(&root, &db)?;
        let route = json!({"binary":"/usr/bin/true","targets":{},"hourly_limit":15});
        let mut r = json!({"action":"register","confirm":true,"level":if window{"remote"}else{"build"},
            "name":"ops","project":"sample","repository":"/local/fixture","ref":"refs/heads/main",
            "scope":"inspect","review":"ask","brief":"Review a synthetic sample."});
        if window {
            r["domain"] = json!("preview.example.invalid");
            r["window"] = json!({"minutes":60,"max_minutes":120});
        }
        command(&root, &r, &route)?;
        let record = crate::grants::records(&root, &route)?["ops"].clone();
        let data = json!({"task":"Investigate a synthetic test","intent":"inspect","context":["Sample evidence"]});
        let meta = json!({"revision":"1".repeat(40),"tree":"a".repeat(40),"files":1,"bytes":3,"executable":[],"ref":"refs/heads/main"});
        Ok(Self {
            root,
            db,
            route,
            token: digest(&record),
            cfg: record["config"].clone(),
            req: Value::Null,
            data,
            meta,
            _tmp: tmp,
        })
    }
    pub fn set_provider(&self, body: &str) -> Result<PathBuf> {
        let dir = self.root.join(".config/dsh-agent-mail");
        crate::mkdir(&dir)?;
        let path = self.root.join("fake-reader");
        script(&path, body)?;
        put(&dir.join("op.json"), &json!({"executable":path}))?;
        Ok(path)
    }
    pub fn add_tool(&mut self, alias: &str, source: &str, body: &str) -> Result<Value> {
        let tool = self.root.join(format!("stub-{alias}"));
        script(&tool, body)?;
        let mut binding = json!({"alias":alias,"source":source,"executable":tool});
        if source != "login" {
            binding["variable"] = json!("DEMO_ACCESS");
        }
        if source == "op" {
            binding["reference"] = json!("op://Fixture/Sample/field");
        }
        self.edit(json!({"action":"attach","confirm":true,"binding":binding}))?;
        Ok(self.cfg["desktop"]["bindings"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()
            .clone())
    }
    pub fn edit(&mut self, mut req: Value) -> Result<()> {
        req["target"] = json!("ops");
        req["grant"] = json!(self.token);
        self.cmd(&req)?;
        let record = crate::grants::records(&self.root, &self.route)?["ops"].clone();
        self.token = digest(&record);
        self.cfg = record["config"].clone();
        Ok(())
    }
    pub fn scope(&mut self, tools: &[&str], checks: &[&str], witnesses: &[&str]) -> Result<()> {
        let aliases: Vec<_> = entries(&self.cfg["desktop"]["bindings"])
            .iter()
            .map(|b| b["alias"].clone())
            .collect();
        self.edit(json!({"action":"configure","review":"ask","confirm":true,
            "window_brief":"Temporary access only in a dedicated testing window.",
            "window_tools":tools,"window_only":aliases,"window_checks":checks,"window_witnesses":witnesses}))
    }
    pub fn cmd(&self, r: &Value) -> Result<Value> {
        command(&self.root, r, &self.route)
    }
    pub fn create(&mut self, action: &str) -> Result<String> {
        let id = crate::new_id();
        let previous = self.req["id"].as_str();
        let req = json!({"id":id,"target":"ops","task":"delegate","expires_at":future(10),"context":["example"]});
        self.db.execute(
            "INSERT INTO jobs(id,state,code,request) VALUES(?,'accepted','AWAITING_APPROVAL',?)",
            params![id, req.to_string()],
        )?;
        self.db.execute(
            "INSERT INTO agent_runs(job,grant_id,depth,intent) VALUES(?,?,0,'inspect')",
            params![id, self.token],
        )?;
        let rev = s(&self.meta["revision"])?;
        self.db
            .execute("INSERT INTO source_pins VALUES(?,?)", params![id, rev])?;
        if !action.is_empty() {
            crate::windows::claim(
                &self.db,
                crate::windows::Claim {
                    job: &id,
                    config: &self.cfg,
                    token: &self.token,
                    revision: rev,
                    action,
                    parent: if action == "open" { None } else { previous },
                },
            )?;
        }
        self.req = req;
        Ok(id)
    }
    pub fn id(&self) -> &str {
        self.req["id"].as_str().unwrap()
    }
    pub fn verify(&self) -> Result<Option<bool>> {
        preflight(
            &self.root,
            &self.db,
            &self.req,
            &self.token,
            &self.cfg,
            &self.data,
            &self.meta,
        )
    }
    pub fn ask(&mut self, action: &str) -> Result<Value> {
        self.create(action)?;
        assert_eq!(self.verify()?, None);
        self.prompt()
    }
    pub fn prompt(&self) -> Result<Value> {
        pending(&self.root)?
            .into_iter()
            .find(|p| p["job"] == self.id())
            .ok_or_else(|| anyhow!("expected prompt"))
    }
    pub fn run(&self) -> Result<()> {
        self.db.execute(
            "UPDATE jobs SET state='running',code='OPERATOR_STARTED' WHERE id=?",
            [self.id()],
        )?;
        self.db.execute(
            "UPDATE window_turns SET launched=1 WHERE job=?",
            [self.id()],
        )?;
        Ok(())
    }
    pub fn session(&self) -> Result<Session> {
        Session::new(&self.root, self.id(), &self.token, &self.cfg)
    }
    pub fn status(&self, state: &str) -> Result<()> {
        self.db.execute(
            "UPDATE test_windows SET state=?,expires_at=?,hard_end=? WHERE latest=?",
            params![state, future(60), future(120), self.id()],
        )?;
        self.db.execute(
            "UPDATE jobs SET state='completed',code='AGENT_EXECUTED' WHERE id=?",
            [self.id()],
        )?;
        Ok(())
    }
    pub fn traces(&self) -> Result<Vec<String>> {
        history(&self.root, self.id())?
            .iter()
            .map(|r| Ok(s(&r["code"])?.to_owned()))
            .collect()
    }
    pub fn no_secrets(&self, forbidden: &[&str]) -> Result<()> {
        for folder in [home(&self.root)?, self.root.join("in")] {
            for p in fs::read_dir(folder)? {
                let p = p?.path();
                if p.symlink_metadata()?.is_file() {
                    let body = fs::read_to_string(&p)?;
                    for marker in forbidden {
                        assert!(
                            !body.contains(marker),
                            "sensitive data in private audit or outgoing mail"
                        );
                    }
                }
            }
        }
        Ok(())
    }
    pub fn choose<'a>(
        &'a self,
        kind: &'a str,
        choice: &'a str,
    ) -> impl FnMut(&str) -> Result<()> + 'a {
        let mut count = 0;
        move |code| {
            if !code.is_empty() {
                return Ok(());
            }
            count += 1;
            ensure!(count < 500, "fixture deadline");
            if let Some(p) = pending(&self.root)?.first() {
                assert_eq!(p["kind"], kind);
                self.cmd(&answer_for(p, choice))?;
            }
            Ok(())
        }
    }
}
