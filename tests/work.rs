use agent_mail::{scratch, write_json};
use serde_json::json;
#[test]
fn sender_controls_survive_process_exit() {
    let root = scratch().unwrap();
    agent_mail::init(root.path()).unwrap();
    write_json(
        &root.path().join("route.json"),
        &json!({"targets":{},"binary":"/usr/bin/false","hourly_limit":1}),
    )
    .unwrap();
    let result = std::process::Command::new("node")
        .args(["test/work.mjs", env!("CARGO_BIN_EXE_agent-mail")])
        .arg(root.path())
        .status()
        .unwrap();
    assert!(result.success());
}
