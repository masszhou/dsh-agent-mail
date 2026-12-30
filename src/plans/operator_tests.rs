use super::*;

fn opened() -> Result<Stream> {
    let mut stream = Stream::default();
    for kind in ["thread.started", "turn.started"] {
        stream.event(&json!({"type":kind}), "sample")?
    }
    Ok(stream)
}
fn result(outcome: &str) -> Value {
    json!({"type":"item.completed","item":{"type":"agent_message","text":json!({"nonce":"sample","outcome":outcome}).to_string()}})
}
fn start(id: &str) -> Value {
    json!({"type":"item.started","item":{"id":id,"type":"command_execution","status":"in_progress"}})
}
fn end(id: &str, exit: Value) -> Value {
    json!({"type":"item.completed","item":{"id":id,"type":"command_execution","status":"completed","exit_code":exit,"aggregated_output":"private"}})
}
fn outcome(events: &[Value]) -> Result<String> {
    let mut stream = opened()?;
    for event in events {
        stream.event(event, "sample")?;
    }
    stream.event(&json!({"type":"turn.completed"}), "sample")?;
    stream.finish()
}

#[test]
fn ready_requires_a_completed_observed_command() -> Result<()> {
    assert_eq!(outcome(&[result("ready")])?, "blocked");
    for value in ["blocked", "needs_auth", "needs_decision"] {
        assert_eq!(outcome(&[result(value)])?, value);
    }
    let progress = json!({"type":"item.completed","item":{"type":"agent_message","text":"running local test"}});
    assert_eq!(
        outcome(&[
            progress,
            start("a"),
            start("b"),
            end("b", json!(0)),
            end("a", json!(0)),
            result("ready")
        ])?,
        "ready"
    );
    Ok(())
}
#[test]
fn concurrent_command_failures_are_sticky() -> Result<()> {
    for bad in [Value::Bool(false), json!(1), Value::Null, json!("0")] {
        let failed = end("a", bad);
        for seq in [
            vec![
                start("a"),
                start("b"),
                end("b", json!(0)),
                failed.clone(),
                result("ready"),
            ],
            vec![
                start("b"),
                start("a"),
                failed.clone(),
                end("b", json!(0)),
                result("ready"),
            ],
            vec![
                start("a"),
                failed.clone(),
                start("b"),
                end("b", json!(0)),
                result("ready"),
            ],
        ] {
            assert_eq!(outcome(&seq)?, "blocked");
        }
        assert_eq!(
            outcome(&[start("a"), failed, result("needs_auth")])?,
            "needs_auth"
        );
    }
    Ok(())
}

#[test]
fn incomplete_reused_or_unexpected_actions_cannot_pass() {
    for sequence in [
        vec![start("a")],
        vec![end("a", json!(0))],
        vec![start("a"), start("a")],
        vec![start("a"), end("a", json!(0)), end("a", json!(0))],
        vec![start("a"), end("a", json!(0)), start("a")],
        vec![start("a"), result("ready"), end("a", json!(0))],
        vec![result("ready"), start("a"), end("a", json!(0))],
        vec![result("blocked"), result("blocked")],
        vec![json!({"type":"turn.failed"})],
        vec![json!({"type":"item.completed","item":{"type":"mcp_tool_call"}})],
        vec![json!({"type":"item.completed","item":{"type":"error","message":"failure"}})],
        vec![
            json!({"type":"item.completed","item":{"type":"agent_message","text":r#"{"nonce":"wrong","outcome":"ready"}"#}}),
        ],
        vec![
            json!({"type":"item.completed","item":{"type":"agent_message","text":r#"{"nonce":"sample","outcome":"ready","text":"leak"}"#}}),
        ],
        vec![result("pending")],
    ] {
        let events = sequence
            .into_iter()
            .chain([result("ready")])
            .collect::<Vec<_>>();
        assert!(outcome(&events).is_err());
    }
}
#[test]
fn shell_access_is_confined_to_the_staged_copy() -> Result<()> {
    let cmd = command(
        Path::new("/fixture"),
        Path::new("/private/tmp/work"),
        Path::new("/private/tmp/home"),
        Path::new("/fixture-schema"),
        &json!({"model":"fixture","effort":"high"}),
    )?;
    let options = cmd
        .get_args()
        .map(|x| x.to_str().unwrap())
        .collect::<Vec<_>>();
    for key in [
        "--ephemeral",
        "--ignore-user-config",
        "--strict-config",
        r#"default_permissions="mail""#,
        r#"approval_policy="never""#,
        "permissions.mail.network.enabled=false",
        "mcp_servers={}",
        r#"shell_environment_policy.inherit="none""#,
        "allow_login_shell=false",
        r#"web_search="disabled""#,
        "project_doc_max_bytes=0",
        "project_root_markers=[]",
        "project_doc_fallback_filenames=[]",
        "skills.include_instructions=false",
        r#"model="fixture""#,
        r#"model_reasoning_effort="high""#,
    ] {
        assert!(options.contains(&key));
    }
    let rule = options
        .iter()
        .find(|arg| arg.starts_with("permissions.mail.filesystem="))
        .unwrap();
    assert!(rule.contains(r#""/private/tmp"="deny""#));
    assert!(rule.contains(r#""/private/tmp/work"="write""#));
    assert_eq!(rule.matches(r#"="write""#).count(), 1);
    assert!(!options.contains(&"--sandbox"));
    for key in [
        "hooks",
        "memories",
        "multi_agent",
        "apps",
        "plugins",
        "skill_search",
    ] {
        assert!(options.windows(2).any(|pair| pair == ["--disable", key]));
    }
    assert!(!options.contains(&"shell_tool"));
    Ok(())
}
#[test]
#[cfg(target_os = "macos")]
fn independent_gate_reads_original_bytes_and_prevents_writes() -> Result<()> {
    let mut files = Files::new();
    files.insert("input".into(), b"expected\n".to_vec());
    files.insert(
        "check.sh".into(),
        br#"test "$(cat input)" = expected
if (echo changed > input) 2>/dev/null; then exit 41; fi
if (echo unexpected > new) 2>/dev/null; then exit 42; fi
exit 13
"#
        .to_vec(),
    );
    assert_eq!(gate(&files, "check.sh", &mut || Ok(()))?, Some(13));
    Ok(())
}
#[test]
fn stop_prevents_execution() -> Result<()> {
    let mut files = Files::new();
    files.insert("check.sh".into(), b"exit 0".to_vec());
    let err = gate(&files, "check.sh", &mut || bail!("CANCELLED")).unwrap_err();
    assert_eq!(err.to_string(), "CANCELLED");
    Ok(())
}
