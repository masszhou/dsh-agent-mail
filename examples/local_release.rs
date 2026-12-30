//! Generate a disposable, unapproved local plan. Never touches a live service.
#[path = "support/release.rs"]
mod release;
use anyhow::{ensure, Result};
use release::stage;
use std::path::Path;
fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    ensure!(args.len() == 1, "Usage: local_release PRIVATE_DIRECTORY");
    stage(Path::new(&args.next().unwrap()), true, Some("linux-export"))?;
    println!("Sample prepared. No active grant until the Host authorizes sample.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agent_mail as mail;
    use release::FILES;
    use serde_json::json;
    use std::fs;
    #[test]
    fn sample_is_pinned_private_and_not_active() -> Result<()> {
        for release in [true, false] {
            let t = mail::scratch()?;
            let root = t.path().join("mail");
            mail::init(&root)?;
            mail::write_json(
                &root.join("route.json"),
                &json!({"binary":"/usr/bin/true","targets":{},"hourly_limit":1}),
            )?;
            let manifest = stage(t.path(), release, None)?;
            assert_eq!(manifest["promotion"].is_object(), release);
            assert_eq!(
                mail::read_json(&root.join("private/approvals/sample.json"), 32768)?,
                manifest
            );
            for (file, _) in FILES {
                assert_eq!(
                    manifest["files"][file],
                    mail::sha(fs::read(t.path().join("input").join(file))?)
                );
            }
            assert_eq!(
                mail::plans::active(&root, &mail::route(&root)?, &mail::now())?,
                json!({})
            );
            assert!(stage(t.path(), release, None).is_err());
        }
        Ok(())
    }
}
