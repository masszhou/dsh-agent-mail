//! Compatibility for pre-existing one-use plans. The standing-grant suite
//! intentionally neither issues nor relies on a plan.
use super::{cells, mail, native, release, support::*};
use anyhow::{ensure, Context, Result};
use mail::{db, mail::Host};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn check_archive(path: &Path) -> Result<()> {
    let tar = |args: &[&str]| -> Result<Vec<u8>> {
        let out = Command::new("/usr/bin/tar")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .args(args)
            .output()?;
        ensure!(out.status.success(), "ARCHIVE_LIST");
        Ok(out.stdout)
    };
    let archive = path.to_str().context("ARCHIVE_PATH")?;
    ensure!(fs::metadata(path)?.len() < 4 * 1024 * 1024);
    let mut names = cells::PACKAGE
        .iter()
        .copied()
        .chain(["LICENSE", "README.md"])
        .collect::<BTreeSet<_>>();
    let verbose = String::from_utf8(tar(&["-tvzf", archive])?)?;
    ensure!(
        verbose.lines().count() == names.len() && verbose.lines().all(|l| l.starts_with('-')),
        "ARCHIVE_TYPE"
    );
    for member in String::from_utf8(tar(&["-tzf", archive])?)?.lines() {
        let name = member.strip_prefix("package/").context("ARCHIVE_PREFIX")?;
        ensure!(
            names.remove(name)
                && tar(&["-xOzf", archive, member])? == fs::read(source().join(name))?,
            "ARCHIVE_MEMBER"
        );
    }
    ensure!(names.is_empty());
    Ok(())
}
fn archive(root: &Path, m: &mut Value, archive: &Path) -> Result<()> {
    check_archive(archive)?;
    let dir = Path::new(mail::string(m, "source")?).to_owned();
    for file in release::FILES {
        fs::remove_file(dir.join(file.0))?;
    }
    let files=[
        ("package.tgz",fs::read(archive)?),
        ("verify.sh",b"test \"$(uname -s)\" = Darwin\n/usr/bin/tar -tzf package.tgz | /usr/bin/grep -qx package/index.mjs\n".to_vec()),
        ("operator.sh",b"test \"$(uname -s)\" = Darwin\n/usr/bin/grep -q dsh-agent-mail package.json\n".to_vec()),
        ("package.json",fs::read(source().join("package.json"))?)
    ];
    m["project"] = json!("mail-package");
    m["target"] = json!("mac-package");
    m["artifacts"] = json!(["package.tgz"]);
    m["opaque"] = m["artifacts"].clone();
    m["goal"]=json!("Run /bin/sh -eu ./operator.sh once to check the Mac package metadata. Return ready only on exit 0.");
    m["files"] = json!({});
    for (name, data) in files {
        mail::put(&dir.join(name), &data)?;
        m["files"][name] = json!(mail::sha(data));
    }
    mail::plans::validate(root, m)?;
    mail::write_json(&root.join("private/approvals/sample.json"), m)
}
pub struct Export {
    pub host: Host,
    pub offer: Value,
    pub artifact: String,
    pub archive: Option<PathBuf>,
    original: PathBuf,
    target: PathBuf,
}
impl Export {
    pub fn new(base: &Path, release: bool, real: Option<&Path>) -> Result<Self> {
        let mail = base.join("mail");
        mail::init(&mail)?;
        let binary = match real {
            Some(p) => p.to_owned(),
            None => native::binary(&mail)?,
        };
        mail::write_json(
            &mail.join("route.json"),
            &json!({"binary":binary,
            "hourly_limit":4,"targets":{"host-codex":{"handler":"text-only"}}}),
        )?;
        let mut m = release::stage(base, release, release.then_some("linux-export"))?;
        let mut candidate = None;
        if release {
            if let Some(path) = std::env::var_os("AM_TEST_ARCHIVE") {
                archive(&mail, &mut m, &Path::new(&path).canonicalize()?)?;
                candidate = Some(base.join("input/package.tgz"));
            }
        }
        let name = m["artifacts"][0].as_str().context("ARTIFACT")?;
        let artifact = mail::digest(&json!({name:m["files"][name]}));
        let original = base.join("input").join(name);
        let target = base.join("published/current").join(name);
        if real.is_none() {
            let op = if candidate.is_some() {
                "operator.sh"
            } else {
                "verify.sh"
            };
            let decisions = if release {
                json!(["ready"])
            } else {
                json!(["needs_auth", "needs_decision", "ready"])
            };
            mail::write_json(
                &mail.join("operator.json"),
                &json!({"script":op,"digest":m["files"][op],"decisions":decisions}),
            )?;
        }
        mail::plans::cli(&mail, &["authorize".into(), "sample".into()])?;
        let host = open(&mail)?;
        let mut offers = mail::plans::offers(
            &host.db,
            &mail::plans::active(&mail, &host.route, &mail::now())?,
        )?;
        ensure!(offers.len() == 1);
        let offer = offers.pop().unwrap();
        Ok(Self {
            host,
            offer,
            artifact,
            archive: candidate,
            original,
            target,
        })
    }
    fn request(&self) -> Result<Value> {
        let mut r = request(mail::string(&self.offer, "target")?);
        r["task"] = json!(format!("run:{}", mail::string(&self.offer, "id")?));
        send(&self.host.root, &r)?;
        self.host.tick()?;
        Ok(r)
    }
    pub fn cell(&self, live: bool) -> Result<Peer> {
        let mut args = vec![
            mail::string(&self.offer, "revision")?,
            &self.artifact,
            if live { "live" } else { "fixture" },
        ];
        if self.archive.is_some() {
            args.push("package")
        }
        Peer::spawn(&mut cells::candidate_command(
            &self.host.root,
            &cells::image()?,
            "flow.mjs",
            &args,
            None,
            self.archive.as_deref(),
        )?)
    }
    pub fn verify(&self) -> Result<()> {
        let events = db::rows(&self.host.db, "SELECT code FROM events ORDER BY rowid", [])?;
        let actual = events
            .iter()
            .map(|r| r["code"].as_str().unwrap())
            .collect::<Vec<_>>();
        let expected = [
            "ACCEPTED",
            "CELL_CHECK_REQUIRED",
            "ACCEPTED",
            "CELL_REPORTED",
            "DISPATCHING",
            "OPERATOR_STARTED",
            "HOST_CHECK_STARTED",
            "HOST_CHECK_PASSED",
            "PROMOTING",
            "PROMOTED",
        ];
        assert_eq!(actual, expected);
        assert_eq!(count(&self.host, "SELECT count(*) FROM deliveries")?, 2);
        assert_eq!(fs::read(&self.original)?, fs::read(&self.target)?);
        integrity(&self.host)
    }
    fn resolve(&self, expected: &str) -> Result<()> {
        let rows = db::rows(&self.host.db, "SELECT id,seq,state,code FROM jobs", [])?;
        ensure!(rows.len() == 1);
        let row = &rows[0];
        assert_eq!(row["state"], "needs_decision", "{row}");
        assert_eq!(row["code"], expected);
        assert_eq!(
            count(
                &self.host,
                "SELECT count(*) FROM events WHERE code='HOST_CHECK_STARTED'"
            )?,
            0
        );
        mail::workflow::resolve(
            &self.host.db,
            mail::string(row, "id")?,
            row["seq"].as_i64().unwrap(),
            None,
        )?;
        self.host.tick()?;
        Ok(())
    }
    fn done(&self) -> Result<()> {
        assert_eq!(
            mail::read_json(&self.host.root.join("operator.json"), 1024)?["decisions"],
            json!([])
        );
        assert_eq!(receipt_files(&self.host.root)?.len(), 1);
        assert_eq!(
            count(
                &self.host,
                "SELECT count(*) FROM events WHERE code='HOST_CHECK_PASSED'"
            )?,
            1
        );
        assert_eq!(
            count(
                &self.host,
                "SELECT count(*) FROM jobs WHERE code='HOST_VERIFIED'"
            )?,
            1
        );
        integrity(&self.host)
    }
}
#[test]
fn operator_emits_two_real_pauses_before_gate() -> Result<()> {
    native::isolated(operator_emits_two_real_pauses_before_gate_fixture)
}
fn operator_emits_two_real_pauses_before_gate_fixture() -> Result<()> {
    let t = mail::scratch()?;
    let e = Export::new(t.path(), false, None)?;
    let r = e.request()?;
    e.resolve("HOST_AUTH_REQUIRED")?;
    let row = get(&e.host.root, mail::string(&r, "id")?)?;
    assert_eq!(row["state"], "needs_decision", "{row}");
    assert_eq!(row["code"], "ROADMAP_REQUIRED");
    assert_eq!(
        count(
            &e.host,
            "SELECT count(*) FROM events WHERE code='HOST_CHECK_STARTED'"
        )?,
        0
    );
    Ok(())
}
#[test]
#[ignore = "Requires macOS sandbox-exec child"]
fn real_gate_after_pause_and_independent_local_promotion() -> Result<()> {
    native::isolated(real_gate_after_pause_and_independent_local_promotion_fixture)
}
fn real_gate_after_pause_and_independent_local_promotion_fixture() -> Result<()> {
    for release in [false, true] {
        let t = mail::scratch()?;
        let e = Export::new(t.path(), release, None)?;
        let r = e.request()?;
        if release {
            let mut answer = request(mail::string(&e.offer, "target")?);
            answer["task"] = json!(format!(
                "report:{}:{}:passed",
                mail::string(&r, "id")?,
                mail::string(&e.offer, "id")?
            ));
            send(&e.host.root, &answer)?;
            e.host.tick()?;
            e.verify()?;
        } else {
            e.resolve("HOST_AUTH_REQUIRED")?;
            e.resolve("ROADMAP_REQUIRED")?;
            e.done()?;
        }
    }
    Ok(())
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell, macOS gate"]
fn pause_native_restore_roadmap_hot_reload_and_gate() -> Result<()> {
    let t = mail::scratch()?;
    let e = Export::new(t.path(), false, None)?;
    let cell = cells::spawn(&e.host, "pause.mjs", &[])?;
    for expected in ["HOST_AUTH_REQUIRED", "ROADMAP_REQUIRED"] {
        assert_eq!(
            cell.line(20, || {
                e.host.tick()?;
                Ok(())
            })?,
            expected
        );
        e.resolve(expected)?;
    }
    cell.finish(20)?;
    e.done()
}
#[test]
#[ignore = "AM_TEST_IMAGE, disconnected disposable Cell, macOS gate"]
fn flow_linux_check_host_gate_and_local_promotion() -> Result<()> {
    let t = mail::scratch()?;
    let e = Export::new(t.path(), true, None)?;
    cells::drive(e.cell(false)?, 60, || {
        e.host.tick()?;
        Ok(())
    })?;
    e.verify()
}
