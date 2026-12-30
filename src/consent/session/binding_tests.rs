//! A disposable mailbox, an inert local commit and a changed executable.
//! No Codex session, credential reader, provider or user repository.
use crate::consent::{fixture::*, *};
use crate::{db, mail::Host, windows};
use std::sync::{atomic::AtomicBool, Arc};

fn cached_revision(root: &Path, id: &str) -> Result<String> {
    use flate2::{write::ZlibEncoder, Compression};
    use sha1::Sha1;
    let git = windows::base(root, &json!({"id":id}))?.join("source");
    crate::mkdir(&git.join("refs/heads"))?;
    let object = |kind: &str, data: &[u8]| -> Result<String> {
        let mut bytes = format!("{kind} {}\0", data.len()).into_bytes();
        bytes.extend(data);
        let oid = hex::encode(Sha1::digest(&bytes));
        let dir = git.join("objects").join(&oid[..2]);
        crate::mkdir(&dir)?;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(&bytes)?;
        crate::put(&dir.join(&oid[2..]), &encoder.finish()?)?;
        Ok(oid)
    };
    let mut name = b"100644 note.txt\0".to_vec();
    name.extend(hex::decode(object("blob", b"fixture\n")?)?);
    let tree = object("tree", &name)?;
    let author = "Test <fixture@example.invalid> 1700000000 +0000";
    let revision = object(
        "commit",
        format!("tree {tree}\nauthor {author}\ncommitter {author}\n\nsynthetic\n").as_bytes(),
    )?;
    crate::put(&git.join("HEAD"), format!("{revision}\n").as_bytes())?;
    Ok(revision)
}

#[test]
fn changed_login_after_approval_cannot_launch_a_window() -> Result<()> {
    let mut f = Fixture::new(true)?;
    let tool = f.add_tool("checker", "login", "exit 42")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let id = crate::new_id();
    let rev = cached_revision(&f.root, &id)?;
    put(&f.root.join("route.json"), &f.route)?;
    let h = Host::open(&f.root, Arc::new(AtomicBool::new(false)), true)?;
    f.req = json!({"v":2,"id":id,"target":"ops",
        "task":format!("delegate:{}:inspect:{rev}:open", f.token),
        "created_at":stamp(),"expires_at":future(10),"context":["Review synthetic sample"]});
    assert_eq!(h.accept(&f.req, "cell")?, "NEW");
    h.tick()?;
    let packet = f.prompt()?;
    assert_eq!(packet["scope_review"], "open");
    f.cmd(&approve_window(&packet))?;
    script(Path::new(s(&tool["executable"])?), "exit 123")?;
    h.tick()?;
    let window = lookup(&f.db, &id)?.unwrap();
    let job = db::one(&f.db, "SELECT state,code FROM jobs WHERE id=?", [&id])?.unwrap();
    assert_eq!(window["launched"], 0, "job={job} window={window}");
    assert_eq!(window["state"], "closed");
    assert_eq!(window["cleanup_due"], 0);
    assert_eq!(job, json!({"state":"blocked","code":"CLI_CHANGED"}));
    let incident = crate::incident::summary(&f.db, &id)?;
    assert_eq!(incident["boundary"], "not_dispatched");
    assert_eq!(incident["phase"], "tool_bindings");
    assert_eq!(incident["reason"], "CLI_CHANGED");
    assert_eq!(incident["commands"], 0);
    assert!(!db::exists(
        &f.db,
        "SELECT 1 FROM events WHERE job=? AND state IN ('dispatching','running')",
        [&id]
    )?);
    assert!(f
        .traces()?
        .iter()
        .any(|entry| entry == "CLI_CHANGED checker"));
    assert!(windows::outstanding(&f.db)?.is_empty());
    h.followups()?;
    assert!(!db::exists(
        &f.db,
        "SELECT 1 FROM jobs WHERE source='host'",
        []
    )?);
    f.no_secrets(&[s(&tool["executable"])?])?;
    Ok(())
}

#[test]
fn ordinary_task_skips_restricted_bindings_without_exposing_them() -> Result<()> {
    let mut f = Fixture::new(true)?;
    let hidden = f.add_tool("checker", "login", "exit 42")?;
    f.scope(&["checker"], &["checker"], &[])?;
    f.add_tool("reader", "login", "exit 42")?;
    let packet = f.ask("")?;
    f.cmd(&answer_for(&packet, "task"))?;
    assert_eq!(f.verify()?, Some(true));
    fs::remove_file(s(&hidden["executable"])?)?;
    let mut session = f.session()?;
    assert!(!session.elevated);
    assert!(session.check_before_dispatch(&mut |_| panic!("Unexpected approval"))?);
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let broker = session.broker(&work)?;
    assert!(broker.instructions().contains("aliases: reader."));
    assert!(!f
        .traces()?
        .iter()
        .any(|entry| entry.starts_with("CLI_CHANGED")));
    Ok(())
}

#[test]
fn initial_check_does_not_replace_the_check_when_starting_broker() -> Result<()> {
    let mut f = Fixture::new(true)?;
    let tool = f.add_tool("checker", "login", "exit 42")?;
    f.scope(&["checker"], &["checker"], &[])?;
    let packet = f.ask("open")?;
    f.cmd(&approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    let mut session = f.session()?;
    assert!(session.check_before_dispatch(&mut |_| panic!("Unexpected approval"))?);
    f.run()?;
    script(Path::new(s(&tool["executable"])?), "exit 123")?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    assert_eq!(
        safe_code(&session.broker(&work).err().unwrap()),
        "CLI_CHANGED"
    );
    assert!(f
        .traces()?
        .iter()
        .any(|entry| entry == "CLI_CHANGED checker"));
    Ok(())
}

#[test]
fn credentialed_tool_change_is_not_a_credential_repair() -> Result<()> {
    let mut f = Fixture::new(true)?;
    f.set_provider("echo read >> \"$HOME/reads\"; printf fixture-token")?;
    let tool = f.add_tool("reader", "op", "exit 42")?;
    f.scope(&["reader"], &[], &["reader"])?;
    let packet = f.ask("open")?;
    f.cmd(&approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    fs::remove_file(s(&tool["executable"])?)?;
    let error = f
        .session()?
        .check_before_dispatch(&mut |code| {
            assert!(code.is_empty(), "Unexpected credential prompt");
            Ok(())
        })
        .unwrap_err();
    assert_eq!(safe_code(&error), "CLI_CHANGED");
    assert!(!f.root.join("reads").exists());
    assert!(f
        .traces()?
        .iter()
        .any(|entry| entry == "CLI_CHANGED reader"));
    f.no_secrets(&[s(&tool["executable"])?, "op://", "fixture-token"])?;
    Ok(())
}

#[test]
fn expired_tool_does_not_prevent_independent_recovery_tools_running() -> Result<()> {
    let mut f = Fixture::new(true)?;
    let tool = f.add_tool("checker", "login", "exit 42")?;
    f.add_tool("reader", "login", "exit 42")?;
    f.scope(&["checker", "reader"], &["checker"], &["reader"])?;
    let packet = f.ask("open")?;
    f.cmd(&approve_window(&packet))?;
    assert_eq!(f.verify()?, Some(true));
    f.run()?;
    f.status("ready")?;
    f.create("close")?;
    assert_eq!(f.verify()?, Some(true));
    fs::remove_file(s(&tool["executable"])?)?;
    let mut session = f.session()?;
    assert!(session.check_before_dispatch(&mut |_| panic!("Unexpected approval"))?);
    f.run()?;
    let work = f.root.join("work");
    crate::mkdir(&work)?;
    let broker = session.broker(&work)?;
    assert!(broker.instructions().contains("aliases: reader."));
    assert!(broker.instructions().contains("unavailable: checker."));
    let mut verdict = json!({"outcome":"done"});
    session.reconcile(&mut verdict)?;
    assert_eq!(verdict["outcome"], "blocked");
    Ok(())
}
