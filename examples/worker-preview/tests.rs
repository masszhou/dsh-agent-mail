//! Local transcript only. No Cloudflare login, remote account or HTTP call.
use super::*;
use std::os::unix::fs::PermissionsExt;
use wrangler::Response;

const NAME: &str = "am-aaaaaaaaaaaaaaaaaaaa";
const HOST: &str = "am-aaaaaaaaaaaaaaaaaaaa.example.workers.dev";
fn publish() -> Value {
    json!({"action":"publish","name":NAME,
     "files":{"/data.json":"{\"value\":\"offline\"}","/text.txt":"quote \" slash \\ newline \n中文\u{2028}"}})
}
fn withdraw() -> Value {
    json!({"action":"withdraw","name":NAME})
}
fn delete() -> Value {
    json!({"action":"delete","name":NAME})
}
fn recover() -> Value {
    json!({"action":"recover"})
}
fn fail(message: &str) -> Response {
    Response(false, String::new(), message.to_owned())
}
fn ok(message: &str) -> Response {
    Response(true, message.to_owned(), String::new())
}

#[derive(Default)]
struct Transcript {
    now: i64,
    calls: Vec<String>,
    names: BTreeSet<String>,
    versions: Option<Vec<Value>>,
    fault: &'static str,
}

impl Provider for Transcript {
    fn now(&self) -> i64 {
        self.now
    }
    fn pause(&self, _: u64) {}
    fn invoke(&mut self, work: &Path, args: &[&str], _: Instant) -> Result<Response> {
        let cfg = mail::read_json(&work.join("wrangler.json"), 4096)?;
        let name = mail::string(&cfg, "name")?;
        assert!(cfg["workers_dev"] == true && cfg["preview_urls"] == false);
        assert!(cfg.get("route").is_none() && cfg.get("routes").is_none());
        self.names.insert(name.to_string());
        self.calls.push(args[0].to_owned());
        match args[0] {
            "versions" => {
                assert_eq!(args, ["versions", "list", "--name", name, "--json"]);
                Ok(match self.fault {
                    "auth" => fail("Authentication error, provider diagnostic"),
                    "lookup" => fail("Temporary lookup failure"),
                    "wrong-name" => fail(&format!("Other script {name}-other [code: 10007]")),
                    "invalid" => ok("{\"versions\":[]}"),
                    _ => match &self.versions {
                        None => fail(&format!("Worker {name} not found [code: 10007]")),
                        Some(list) => ok(&serde_json::to_string(list)?),
                    },
                })
            }
            "deploy" => {
                assert_eq!(&args[1..5], ["--name", name, "--no-bundle", "--tag"]);
                assert!(work.join("worker.mjs").is_file());
                self.versions
                    .get_or_insert_default()
                    .push(json!({"annotations":{"workers/tag":args[5]}}));
                Ok(match self.fault {
                    "interrupt" => fail("Connection interrupted after upload"),
                    "late-auth" => fail("OAuth error"),
                    "wrong-host" => ok("https://unrelated.invalid"),
                    "changed-host" => ok(&format!("https://{name}.other.workers.dev")),
                    _ => ok(&format!("https://{HOST}\n")),
                })
            }
            "delete" => {
                assert_eq!(args, ["delete", name]);
                if self.fault != "silent" {
                    self.versions = None;
                }
                Ok(if self.fault == "interrupt" {
                    fail("Network error")
                } else {
                    ok("Deleted")
                })
            }
            _ => panic!("Unexpected operation"),
        }
    }
}

fn setup() -> Result<(tempfile::TempDir, Driver<Transcript>)> {
    let t = mail::scratch()?;
    let driver = Driver::new(
        t.path(),
        Transcript {
            now: 1_000_000,
            ..Default::default()
        },
    )?;
    Ok((t, driver))
}
impl Driver<Transcript> {
    fn count(&self, op: &str) -> usize {
        self.provider.calls.iter().filter(|v| *v == op).count()
    }
    fn row(&self) -> Value {
        self.read(NAME).unwrap().unwrap()
    }
    fn file(&self) -> PathBuf {
        self.records.join(format!("{NAME}.json"))
    }
    fn error(&mut self, input: Value, code: &str) {
        assert_eq!(self.handle(&input).unwrap_err().to_string(), code);
    }
    fn recovery(&mut self, now: i64, removed: u32, pending: u32) {
        self.provider.now = now;
        assert_eq!(
            self.handle(&recover()).unwrap(),
            json!({"state":"recovered","removed":removed,"pending":pending})
        );
    }
}

#[test]
fn live_withdraw_delete_replay_and_normal_expiry() -> Result<()> {
    let (_tmp, mut d) = setup()?;
    assert_eq!(d.handle(&publish())?, json!({"state":"live","host":HOST}));
    d.error(publish(), "ALREADY_RESERVED");
    for _ in 0..2 {
        assert_eq!(d.handle(&withdraw())?, json!({"state":"withdrawn"}));
    }
    assert_eq!(d.row()["withdrawn"], true);
    for _ in 0..2 {
        assert_eq!(d.handle(&delete())?, json!({"state":"deleted"}));
    }
    assert_eq!(d.count("delete"), 1);
    assert_eq!(d.count("deploy"), 2);
    assert_eq!(d.file().metadata()?.mode() & 0o077, 0);
    d.provider.calls.clear();
    d.recovery(2_000_000, 0, 0);
    assert!(d.provider.calls.is_empty());
    d.provider.versions = Some(vec![]);
    d.error(delete(), "NAME_REUSED");
    Ok(())
}

#[test]
fn failure_before_proven_absence_cannot_authorize_creation() -> Result<()> {
    let (_t, mut d) = setup()?;
    for fault in ["lookup", "wrong-name"] {
        d.provider.fault = fault;
        d.error(publish(), "LOOKUP_FAILED");
    }
    d.provider.fault = "invalid";
    d.error(publish(), "LOOKUP_INVALID");
    d.provider.fault = "";
    for entries in [vec![], vec![json!({})]] {
        d.provider.versions = Some(entries);
        d.error(publish(), "NAME_EXISTS");
    }
    d.error(delete(), "NOT_OWNED");
    d.error(withdraw(), "NOT_OWNED");
    assert!(d.provider.calls.iter().all(|c| c == "versions"));
    Ok(())
}

#[test]
fn foreign_tags_block_even_when_latest_is_ours() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.handle(&publish())?;
    d.provider
        .versions
        .as_mut()
        .unwrap()
        .insert(0, json!({"annotations":{"workers/tag":"foreign"}}));
    d.error(delete(), "OWNER_UNVERIFIED");
    d.error(withdraw(), "OWNER_UNVERIFIED");
    assert_eq!(d.count("deploy"), 1);
    assert_eq!(d.count("delete"), 0);
    Ok(())
}

#[test]
fn cleanup_after_ambiguous_creation_and_deletion() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.provider.fault = "interrupt";
    d.error(publish(), "DEPLOY_FAILED");
    for (fault, code) in [
        ("auth", "AUTH_REQUIRED_CLEANUP"),
        ("silent", "DELETE_UNCONFIRMED"),
        ("interrupt", "DELETE_FAILED"),
    ] {
        d.provider.fault = fault;
        d.error(delete(), code);
    }
    d.provider.fault = "";
    assert_eq!(d.handle(&delete())?, json!({"state":"deleted"}));
    assert_eq!(d.row()["withdrawn"], false);
    Ok(())
}

#[test]
fn rejects_wrong_or_changed_hostname_but_preserves_cleanup_authority() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.provider.fault = "wrong-host";
    d.error(publish(), "HOST_UNVERIFIED");
    d.handle(&delete())?;
    let (_t, mut d) = setup()?;
    d.handle(&publish())?;
    d.provider.fault = "changed-host";
    d.error(withdraw(), "HOST_CHANGED");
    d.handle(&delete())?;
    Ok(())
}

#[test]
fn auth_before_creation_vs_cleanup_and_sanitized_errors() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.provider.fault = "auth";
    assert_eq!(reply(d.handle(&publish())), json!({"state":"auth"}));
    d.provider.fault = "late-auth";
    assert_eq!(
        reply(d.handle(&publish())),
        json!({"state":"error","code":"AUTH_REQUIRED_CLEANUP"})
    );
    assert_eq!(
        reply(parse(br#"{"action":"x","action":"y"}"#.as_slice()))["code"],
        "INVALID"
    );
    assert_eq!(
        reply(Err(anyhow!("example private value")))["code"],
        "LOCAL_FAILURE"
    );
    assert_eq!(
        reply(
            wrangler::interpret(fail("\x1b[31m[code: 10000]\x1b[0m"), NAME, "versions")
                .map(Value::from)
        )["state"],
        "auth"
    );
    Ok(())
}

#[test]
fn malformed_input_rejected_before_provider_calls() -> Result<()> {
    let (_t, mut d) = setup()?;
    for change in [
        json!({"name":"other"}),
        json!({"name":NAME.to_uppercase()}),
        json!({"route":"invalid"}),
        json!({"files":null}),
        json!({"files":{}}),
        json!({"action":"delete"}),
        json!({"files":{"/.private":"hidden"}}),
        json!({"files":{"/a/../b":"bad"}}),
        json!({"files":{"relative":"bad"}}),
        json!({"files":{"/a":{}}}),
    ] {
        let mut req = publish();
        req.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        d.error(req, "INVALID");
    }
    d.error(
        json!({"action":"publish","name":NAME,"files":{"/a":"é".repeat(LIMIT/2+1)}}),
        "TOO_LARGE",
    );
    let _guard = mail::lock_file(&d.records.join("lock"), false)?;
    d.error(publish(), "BUSY");
    assert!(d.provider.calls.is_empty());
    Ok(())
}

#[test]
fn expired_crash_recovers_without_touching_live_jobs() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.handle(&publish())?;
    let expiry = d.row()["lease_until"].as_i64().unwrap();
    assert_eq!(expiry - d.provider.now, LEASE);
    d.provider.calls.clear();
    d.recovery(expiry - 1, 0, 0);
    assert!(d.provider.calls.is_empty());
    d.recovery(expiry + 1, 1, 0);
    assert_eq!(d.provider.calls, ["versions", "delete", "versions"]);
    d.provider.calls.clear();
    d.recovery(expiry + 100, 0, 0);
    assert!(d.provider.calls.is_empty());
    Ok(())
}

#[test]
fn late_commit_after_initial_absence_has_one_recheck() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.provider.fault = "interrupt";
    d.error(publish(), "DEPLOY_FAILED");
    let versions = d.provider.versions.take();
    d.provider.fault = "";
    d.handle(&delete())?;
    assert_eq!(d.row()["recheck"], true);
    let expiry = d.row()["lease_until"].as_i64().unwrap();
    d.provider.versions = versions;
    d.recovery(expiry - 1, 0, 0);
    assert_eq!(d.count("delete"), 0);
    d.recovery(expiry + 1, 1, 0);
    assert_eq!(d.row()["recheck"], false);
    assert!(d.provider.versions.is_none());
    Ok(())
}

#[test]
fn legacy_deleted_record_gets_one_delayed_check() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.handle(&publish())?;
    let mut row = d.row();
    row.as_object_mut().unwrap().remove("lease_until");
    row["phase"] = json!("deleted");
    d.save(&row)?;
    let expiry = d.file().metadata()?.mtime() + LEASE;
    d.provider.calls.clear();
    d.recovery(expiry - 1, 0, 0);
    assert!(d.provider.calls.is_empty());
    d.recovery(expiry + 1, 1, 0);
    d.recovery(expiry + 1000, 0, 0);
    assert_eq!(d.count("delete"), 1);
    Ok(())
}

#[test]
fn recovery_verifies_all_tags_and_does_not_hide_unconfirmed_deletes() -> Result<()> {
    let (_t, mut d) = setup()?;
    d.handle(&publish())?;
    let expiry = d.row()["lease_until"].as_i64().unwrap();
    d.provider
        .versions
        .as_mut()
        .unwrap()
        .push(json!({"annotations":{"workers/tag":"foreign"}}));
    d.recovery(expiry, 0, 1);
    assert_eq!(d.count("delete"), 0);
    d.provider.versions.as_mut().unwrap().pop();
    d.provider.fault = "silent";
    d.recovery(expiry + 1, 0, 1);
    d.provider.fault = "auth";
    d.error(recover(), "AUTH_REQUIRED_CLEANUP");
    d.provider.fault = "";
    d.recovery(expiry + 3, 1, 0);
    Ok(())
}

#[test]
fn no_lookup_without_local_ownership() -> Result<()> {
    let (_t, mut d) = setup()?;
    for req in [
        json!({"action":"recover","name":NAME}),
        json!({"action":"recover","preview_recovery":true}),
        json!({"action":"recover","files":{}}),
    ] {
        d.error(req, "INVALID");
    }
    d.recovery(1, 0, 0);
    mail::put(&d.file(), b"{}")?;
    d.recovery(10_000_000_000, 0, 1);
    fs::remove_file(d.file())?;
    std::os::unix::fs::symlink(d.records.join("missing"), d.file())?;
    d.recovery(10_000_000_000, 0, 1);
    assert!(d.provider.calls.is_empty());
    Ok(())
}

#[test]
fn bounded_recovery_rotates_retries() -> Result<()> {
    let (_t, mut d) = setup()?;
    for n in 0..7 {
        d.save(&json!({"name":format!("am-{n:020x}"),"owner":"a".repeat(20),"phase":"live","lease_until":1}))?;
    }
    d.recovery(100, 0, 2);
    assert_eq!(d.provider.names.len(), 5);
    d.recovery(200, 0, 0);
    assert_eq!(d.provider.names.len(), 7);
    Ok(())
}

#[test]
fn synthetic_cli_receives_no_agent_credentials_or_unrelated_variables() -> Result<()> {
    let t = mail::scratch()?;
    let work = t.path().join("work");
    mail::mkdir(&work)?;
    let bin = t.path().join("node_modules/wrangler/bin");
    mail::mkdir(&bin)?;
    let script = bin.join("wrangler.js");
    mail::put(&script,br#"#!/bin/sh
set -eu
[ "$1" = versions ] && [ "$2" = list ] && [ "$3" = --config ] && [ "$4" = "$PWD/wrangler.json" ] || exit 2
[ -z "${CLOUDFLARE_API_TOKEN-}${CF_ACCOUNT_ID-}${SSH_AUTH_SOCK-}${NODE_OPTIONS-}${HTTP_PROXY-}" ] || exit 3
[ "$CI" = true ] && [ "$WRANGLER_SEND_METRICS" = false ] || exit 4
echo '[]'
"#)?;
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))?;
    let mut cli = wrangler::Cli::new(t.path());
    let cmd = cli.command(&work, t.path(), &["versions", "list"]);
    assert_eq!(cmd.get_current_dir(), Some(work.as_path()));
    assert_eq!(cmd.get_program(), script.as_os_str());
    assert_eq!(cmd.get_envs().count(), 10);
    let Response(success, out, err) = cli.invoke(
        &work,
        &["versions", "list"],
        Instant::now() + Duration::from_secs(5),
    )?;
    assert!(success && err.is_empty());
    assert_eq!(out.trim(), "[]");
    Ok(())
}

#[test]
fn generated_worker_handles_http_without_network() -> Result<()> {
    let t = mail::scratch()?;
    let Some(node) = std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .filter(|p| p.is_absolute())
        .map(|p| p.join("node"))
        .find(|p| p.is_file())
    else {
        eprintln!("Node is unavailable. Skipping the offline Worker response check.");
        return Ok(());
    };
    for files in [Some(&publish()["files"]), None] {
        let mut code = source(files)?.replace("export default {", "const worker={");
        code.push_str(
            r#"
import assert from "node:assert/strict";
for (const method of ["GET","HEAD","POST"]) {
  const response=worker.fetch({method,url:"https://example.invalid/data.json"});
  assert.equal(response.status,files===null?410:method==="POST"?405:200);
  assert.equal(response.headers.get("cache-control"),"no-store");
  assert.match(response.headers.get("x-robots-tag"),/noindex/);
  if (method==="HEAD") assert.equal(await response.text(),"");
  if (files && method==="GET") {
    assert.match(response.headers.get("content-type"),/^application\/json/);
    assert.deepEqual(await response.json(),{value:"offline"});
    const missing=worker.fetch({method,url:"https://example.invalid/missing"});
    assert.equal(missing.status,404);
  }
}
"#,
        );
        let mut cmd = std::process::Command::new(&node);
        cmd.env_clear()
            .env("HOME", t.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(t.path())
            .args(["--input-type=module", "-"]);
        assert_eq!(
            mail::child::capture(&mut cmd, code.as_bytes(), 4096, 10, &mut || Ok(()))?.0,
            0
        );
    }
    Ok(())
}
