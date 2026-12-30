//! Only the model process is scripted. Run the actual daemon, v6 mailbox and
//! Rust ledger in a private scratch root, without a provider or a real login.
use agent_mail as mail;
use anyhow::{ensure, Context, Result};
use mail::mail::Host;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::process::Command;

fn run_until(stop: &str) -> Result<tempfile::TempDir> {
    let dir = mail::scratch()?;
    let root = dir.path();
    mail::init(root)?;
    let path = std::env::var_os("PATH").context("PATH")?;
    let node = std::env::split_paths(&path)
        .map(|dir| dir.join("node"))
        .find(|p| p.is_absolute() && p.is_file())
        .context("node")?
        .canonicalize()?;
    let name = node.to_str().context("node path")?;
    ensure!(!name.contains([' ', '\n']));
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("test/offline-review.mjs");
    let cli = root.join("model.cjs");
    mail::put(
        &cli,
        format!("#!{name}\nimport({})\n", json!(fixture)).as_bytes(),
    )?;
    std::fs::set_permissions(&cli, std::fs::Permissions::from_mode(0o700))?;
    let route = json!({"binary":cli,"targets":{},"hourly_limit":8});
    mail::write_json(&root.join("route.json"), &route)?;
    mail::mkdir(&root.join("private/approvals"))?;
    mail::write_json(
        &root.join("private/approvals/sample.json"),
        &json!({"target":"worker","project":"sample","runtime":"macos","input":"cell",
            "scope":"inspect","brief":"Check the offline text supplied by the Cell."}),
    )?;
    mail::grants::issue(root, &route, "sample")?;
    let status = Command::new(node)
        .arg(fixture)
        .arg(env!("CARGO_BIN_EXE_agent-mail"))
        .arg(root)
        .arg(stop)
        .env_clear()
        .env("HOME", root)
        .env("PATH", path)
        .current_dir(root)
        .status()?;
    ensure!(status.success(), "mailbox assertions failed");

    Ok(dir)
}

#[test]
fn recorded_offline_block_can_be_revised_but_never_accepted() -> Result<()> {
    let dir = run_until("accepted")?;
    let db = mail::db::read(dir.path())?;
    let turns = mail::db::rows(
        &db,
        "SELECT a.job,a.work_id,r.snapshot,r.trace,j.result,j.code FROM runtime_attempts a
           JOIN agent_runs r ON r.job=a.job JOIN jobs j ON j.id=a.job ORDER BY a.generation",
        [],
    )?;
    assert_eq!(turns.len(), 2);
    assert_eq!(turns[0]["work_id"], turns[1]["work_id"]);
    assert_eq!(turns[0]["snapshot"], turns[1]["snapshot"]);
    assert_ne!(turns[0]["trace"], turns[1]["trace"]);
    for (n, row) in turns.iter().enumerate() {
        let turn = mail::runtime::attempt(&db, mail::string(row, "job")?)?;
        assert_eq!(turn["phase"], "settled");
        assert_eq!(turn["reconciliation_required"], false);
        assert_eq!(turn["generation"], n + 1);
        let receipt = &turn["checkpoint"];
        assert_eq!(receipt["outcome"], ["blocked", "done"][n]);
        assert_eq!(receipt["commands"], 1);
        assert_eq!(receipt["snapshot"], row["snapshot"]);
        assert_eq!(receipt["trace"], row["trace"]);
        assert_eq!(row["code"], ["AGENT_BLOCKED", "AGENT_EXECUTED"][n]);
        if n == 0 {
            assert_eq!(receipt["summary"], row["result"]);
        }
    }
    Ok(())
}

fn initial(host: &Host) -> Result<(String, Value)> {
    let job = mail::db::text(
        &host.db,
        "SELECT id FROM jobs WHERE code='AGENT_BLOCKED'",
        [],
    )?
    .context("missing initial block")?;
    let work = mail::workflow::metadata(&host.db, &job)?.context("missing work")?;
    Ok((job, work))
}

fn read_offer(host: &Host, job: &str) -> Result<Option<Value>> {
    host.publish(job)?;
    let path = host.root.join(format!("in/{job}.json"));
    let receipt = mail::read_json(&path, 8192)?;
    assert_eq!(receipt["code"], "AGENT_BLOCKED");
    Ok(receipt.get("rework").cloned())
}

#[test]
fn malformed_offers_and_rotated_grants_do_not_authorize_changes() -> Result<()> {
    // Includes cache/forgery checks against the real JS reader, on a separate copy.
    let dir = run_until("blocked")?;
    let root = dir.path();
    let host = Host::open(root, Default::default(), true)?;
    let (job, work) = initial(&host)?;
    let offer = read_offer(&host, &job)?.context("missing initial offer")?;

    // Check each side of the stored evidence join independently. Restore each
    // change before checking the next one so an earlier failure cannot mask it.
    for sql in [
        "UPDATE agent_runs SET calls=calls+1",
        "UPDATE agent_runs SET snapshot=trace",
        "UPDATE agent_runs SET trace=snapshot",
        "UPDATE jobs SET result='Another summary.'",
        "UPDATE runtime_attempts SET phase='uncertain'",
    ] {
        let tx = mail::db::write(&host.db)?;
        assert_eq!(tx.execute(sql, [])?, 1);
        assert!(read_offer(&host, &job)?.is_none(), "{sql}");
        tx.rollback()?;
        assert_eq!(read_offer(&host, &job)?.as_ref(), Some(&offer));
    }

    // Same target and scope, fresh grant. Submit a raw control directly to the
    // daemon so the JS reader cannot be the only check preventing acceptance.
    mail::grants::revoke(root, "worker", mail::string(&offer, "grant")?)?;
    let fresh = mail::grants::issue(root, &host.route, "sample")?;
    assert_ne!(fresh["id"], offer["grant"]);
    let name = mail::new_id();
    let control = json!({"id":name,"work":work["id"],"latest":job,"epoch":work["epoch"],
        "owner":work["owner"],"action":"changes","note":"Use the prior check."});
    mail::write_json(&root.join(format!("out/control-{name}.json")), &control)?;
    host.scan(false)?;
    let answer = mail::read_json(&root.join(format!("in/control-{name}.json")), 4096)?;
    assert_eq!(answer["ok"], false);
    assert_eq!(answer["current"]["status"], "blocked");
    assert!(read_offer(&host, &job)?.is_none());
    Ok(())
}

#[test]
fn damaged_evidence_after_review_blocks_direct_resume_before_dispatch() -> Result<()> {
    let dir = run_until("changes")?;
    let root = dir.path();
    let host = Host::open(root, Default::default(), true)?;
    let (job, work) = initial(&host)?;
    assert_eq!(work["status"], "changes_requested");
    assert!(read_offer(&host, &job)?.is_some());

    // A once valid review cannot authorize a dispatch after the checkpoint
    // loses integrity, even when bypassing all client-side validations.
    assert_eq!(
        host.db.execute(
            "UPDATE runtime_receipts SET receipt_digest=?1",
            [mail::sha("other receipt")]
        )?,
        1
    );
    let attempt = mail::runtime::attempt(&host.db, &job)?;
    assert_eq!(attempt["reconciliation_required"], true);
    assert!(read_offer(&host, &job)?.is_none());
    let mut follow = mail::read_json(&root.join(format!("out/{job}.json")), 4096)?;
    let id = mail::new_id();
    follow["id"] = json!(id);
    follow["work"] = work["id"].clone();
    follow["epoch"] = work["epoch"].clone();
    follow["parent"] = json!(job);
    follow["context"] = json!(["Complete the second check."]);
    mail::write_json(&root.join(format!("out/{id}.json")), &follow)?;
    assert!(host.tick()?);
    let reply = mail::read_json(&root.join(format!("in/{id}.json")), 8192)?;
    assert_eq!(reply["code"], "NOT_CONTINUABLE");
    assert_eq!(
        mail::workflow::metadata(&host.db, &job)?.unwrap()["latest"],
        job
    );
    assert!(!mail::db::exists(
        &host.db,
        "SELECT 1 FROM runtime_attempts WHERE job=?1",
        [&id]
    )?);
    Ok(())
}
