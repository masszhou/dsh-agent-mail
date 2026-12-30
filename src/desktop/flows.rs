//! Cold cross-language integration with real Host scheduling, Git source,
//! desktop approval, command verification and cleanup receipts. Only the
//! model and HTTPS replies are fixtures. No account or network is required.
use super::*;
use crate as mail;
use crate::mail::Host;
use std::process::Child;
#[path = "../../tests/runners/native.rs"]
mod native;

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn repo(t: &Path) -> Result<(PathBuf, String)> {
    let dir = t.join("repository");
    crate::mkdir(&dir)?;
    let git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .env_clear()
            .env("HOME", t)
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .current_dir(&dir)
            .args(args)
            .output()?;
        ensure!(
            out.status.success(),
            "git fixture error {}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(String::from_utf8(out.stdout)?.trim().to_owned())
    };
    git(&["init", "--initial-branch", "main"])?;
    crate::put(&dir.join("sample.txt"), b"fixture\n")?;
    git(&["add", "sample.txt"])?;
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "commit",
        "-m",
        "fixture",
    ])?;
    let tip = git(&["rev-parse", "HEAD"])?;
    Ok((dir, tip))
}

fn states(h: &Host) -> Result<Vec<Value>> {
    crate::db::rows(&h.db, "SELECT state,code FROM jobs ORDER BY rowid", [])
}

#[test]
fn cold_window_requester_and_host_through_recovery() -> Result<()> {
    native::isolated(cold_window_requester_and_host_through_recovery_fixture)
}
fn cold_window_requester_and_host_through_recovery_fixture() -> Result<()> {
    let temp = crate::scratch()?;
    let t = temp.path();
    let (dir, tip) = repo(t)?;
    let root = t.join("mail");
    native::setup(
        &root,
        &json!({"target":"worker","project":"sample","scope":"deliver","runtime":"host-cli",
      "input":"git","repository":dir,"ref":"refs/heads/main","brief":"Check the synthetic sample.",
      "report":true,"share":"cell","desktop":{"review":"ask","bindings":[],"mcp":false},
      "window":{"minutes":60,"max_minutes":120},"staging":true,"preview_domain":"preview.invalid"}),
    )?;
    let mut origin = None;
    for (n, action) in ["open", "continue", "extend", "close"]
        .into_iter()
        .enumerate()
    {
        let h = Host::open(&root, Default::default(), true)?;
        let mut peer = Process(
            Command::new("node")
                .env_clear()
                .env("HOME", t)
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .current_dir(t)
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("test/window_interop.mjs"))
                .arg(&root)
                .arg(action)
                .arg(&tip)
                .stdin(Stdio::null())
                .spawn()?,
        );
        let deadline = Instant::now() + Duration::from_secs(22);
        loop {
            h.scan(false)?;
            let s = states(&h)?;
            if s.len() == n + 1 {
                ensure!(s[n]["state"] == "accepted", "{action} {s:?}");
                break;
            }
            ensure!(
                peer.0.try_wait()?.is_none() && Instant::now() < deadline,
                "{action} before submit {s:?}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        if n == 0 {
            h.tick()?;
            let s = states(&h)?;
            ensure!(s[n]["code"] == "AWAITING_APPROVAL", "{action} {s:?}");
            let pending = crate::consent::pending(&root)?;
            ensure!(pending.len() == 1);
            let answer = crate::consent::fixture::answer_for(&pending[0], "window");
            bridge::wire(&root, answer.to_string().as_bytes())?;
        }
        let windows = crate::windows::outstanding(&h.db)?;
        ensure!(windows.len() == 1);
        let url = crate::string(&windows[0], "origin")?;
        assert_eq!(origin.get_or_insert_with(|| url.to_owned()), url);
        let checks = if action == "close" {
            vec![(url, "/ready", 404)]
        } else {
            vec![(url, "/ready", 200); 2]
        };
        crate::runtime::with_test_witness(checks, || -> Result<()> {
            for _ in 0..4 {
                h.tick()?;
                if states(&h)?[n]["state"] == "completed" {
                    return Ok(());
                }
                if states(&h)?[n]["state"] != "accepted" {
                    break;
                }
            }
            panic!(
                "window {action} failed {:?} {:?}",
                states(&h)?,
                crate::db::rows(&h.db, "SELECT * FROM phase_faults", [])?
            );
        })?;
        loop {
            h.scan(false)?;
            if let Some(status) = peer.0.try_wait()? {
                ensure!(status.success(), "{action} receipt, {status}");
                break;
            }
            ensure!(Instant::now() < deadline, "{action} timeout");
            std::thread::sleep(Duration::from_millis(25));
        }
        ensure!(crate::consent::pending(&root)?.is_empty());
        ensure!(crate::windows::outstanding(&h.db)?.is_empty() == (action == "close"));
    }
    Ok(())
}
