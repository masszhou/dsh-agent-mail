use agent_mail as mail;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

pub const FILES: [(&str, &str); 2] = [
    ("report.csv", "item,count\napples,3\npears,4\n"),
    (
        "verify.sh",
        r#"test "$(uname -s)" = Darwin
test "$(cat report.csv)" = "$(printf 'item,count\napples,3\npears,4')"
"#,
    ),
];

pub fn stage(base: &Path, release: bool, cell_check: Option<&str>) -> Result<Value> {
    let base = base.canonicalize()?;
    mail::private(&base)?;
    let root = base.join("mail");
    mail::private(&root)?;
    mail::private(&root.join("private"))?;
    ensure!(
        fs::read_dir(&base)?.count() == 1 && root.join("route.json").is_file(),
        "Use a new private example directory containing only an initialized mail root."
    );
    let input = base.join("input");
    let dst = base.join("published");
    for folder in [&input, &dst] {
        fs::DirBuilder::new().mode(0o700).create(folder)?;
    }
    let mut files = json!({});
    for (name, raw) in FILES {
        mail::put(&input.join(name), raw.as_bytes())?;
        files[name] = json!(mail::sha(raw));
    }
    let manifest = json!({
        "target":"mac-export","project":"sample-export","source":input,"files":files,
        "goal":"Run /bin/sh -eu ./verify.sh once. Return ready only if the Mac test exits 0.",
        "gate":"verify.sh","artifacts":["report.csv"],"cell_check":cell_check,
        "expires_at":mail::after(&mail::now(),7200)?,
        "promotion":if release {json!({"directory":dst,"previous":null})}else{Value::Null}
    });
    mail::plans::validate(&root, &manifest)?;
    let approvals = root.join("private/approvals");
    mail::mkdir(&approvals)?;
    let mut file = tempfile::NamedTempFile::new_in(&approvals)?;
    file.write_all(&serde_json::to_vec(&manifest)?)?;
    file.as_file().sync_all()?;
    file.persist_noclobber(approvals.join("sample.json"))?;
    Ok(manifest)
}
