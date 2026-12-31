//! Offline compatibility probes. Explicit opt-in; point to a local Codex
//! binary. A temporary CODEX_HOME prevents all use of daily sessions or secrets.
use super::*;

fn isolated(shell: &Path) -> Result<(Install, tempfile::TempDir)> {
    let binary = std::env::var("AGENT_MAIL_TEST_CODEX").context("provide AGENT_MAIL_TEST_CODEX")?;
    let home = profile::temp()?;
    let mut install = Install::new(&binary, shell)?;
    install.fixture_home(home.path());
    Ok((install, home))
}

fn offline_config(home: &Path, port: u16) -> Result<()> {
    std::fs::write(
        home.join("config.toml"),
        format!(
            r#"
model="gpt-5"
model_provider="fixture"
model_reasoning_effort="high"
check_for_update_on_startup=false
[model_providers.fixture]
name="Fixture"
base_url="http://127.0.0.1:{port}/v1"
wire_api="responses"
supports_websockets=false
request_max_retries=0
stream_max_retries=0
[analytics]
enabled=false
[feedback]
enabled=false
"#
        ),
    )?;
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX; launches a local App Server but never a model turn."]
fn installed_cli_start() -> Result<()> {
    let work = profile::temp()?;
    let (install, home) = isolated(work.path())?;
    offline_config(home.path(), 9)?;
    let capabilities = install.capabilities(false, &mut || Ok(()))?;
    let req = json!({"config":{"desktop":{},"runtime":"host-cli"},"data":{"intent":"inspect"}});
    let profile = Profile::build(
        &req,
        work.path(),
        &settings::defaults(),
        None,
        None,
        &capabilities,
        "ask",
        false,
    )?;
    let db = Connection::open_in_memory()?;
    let mut notify = |_: &str| Ok(());
    let mut controls = Controls {
        db: &db,
        session: None,
        broker: None,
        request: &req,
        notify: &mut notify,
        deadline: Instant::now() + Duration::from_secs(30),
        last_tick: None,
        paused: None,
    };
    let mut child = install.launch(&profile.args)?;
    child.initialize()?;
    let init = read_response(&mut child, &mut controls, 1, &profile)?;
    ensure!(init["result"].is_object(), "invalid initialize");
    child.initialized()?;
    child.send(&profile.thread(2, None))?;
    let row = read_response(&mut child, &mut controls, 2, &profile)?;
    let result = &row["result"];
    // Only the synthetic fixture has diagnostics at this boundary.
    if !row["error"].is_null() {
        bail!("isolated server: {}", row["error"])
    }
    if profile.handshake(result).is_err() {
        bail!(
            "isolated policy: {}, {}, {}, {}, {}, cwd_matches={}",
            result["thread"]["ephemeral"],
            result["approvalPolicy"],
            result["approvalsReviewer"],
            result["activePermissionProfile"]["id"],
            result["sandbox"]["type"],
            result["cwd"] == profile.cwd
        )
    }
    ensure!(
        result["model"] == "gpt-5" && result["reasoningEffort"] == "high",
        "effective settings mismatch"
    );
    Ok(())
}

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

fn incoming(
    listener: &TcpListener,
    end: Instant,
    n: usize,
) -> Result<(std::net::TcpStream, Value)> {
    let socket = loop {
        ensure!(
            Instant::now() < end,
            "Local fixture did not receive request {n}"
        );
        match listener.accept() {
            Ok((c, _)) => break c,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e.into()),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut incoming = BufReader::new(&socket);
    let mut bytes = 0;
    let mut first = true;
    loop {
        let mut line = String::new();
        incoming.read_line(&mut line)?;
        if first {
            ensure!(
                line.starts_with("POST /v1/responses "),
                "Fixture received non-model request"
            );
            first = false;
        }
        if line.trim().is_empty() {
            break;
        }
        if let Some(size) = line.to_lowercase().strip_prefix("content-length:") {
            bytes = size.trim().parse::<usize>()?;
        }
        ensure!(
            !line.to_lowercase().starts_with("authorization:"),
            "Offline config requested auth"
        );
    }
    ensure!(
        (1..=4 * 1024 * 1024).contains(&bytes),
        "Fixture size {bytes}"
    );
    let mut data = vec![0; bytes];
    incoming.read_exact(&mut data)?;
    Ok((socket, crate::decode(&data)?))
}

fn host_goal(request: &Value) -> Result<Value> {
    request["input"]
        .as_array()
        .context("missing input")?
        .iter()
        .rev()
        .filter(|i| i["role"] == "user")
        .flat_map(|i| i["content"].as_array().into_iter().flatten())
        .filter_map(|p| crate::decode(p["text"].as_str()?.as_bytes()).ok())
        .find(|v| v["nonce"].is_string() && v["host"]["verification_marker"].is_string())
        .context("missing Host turn")
}

fn response(
    listener: &TcpListener,
    end: Instant,
    item: Value,
    n: usize,
    mode: Mode,
    ultra_model: &str,
) -> Result<()> {
    let (mut socket, request) = incoming(listener, end, n)?;
    let item = if mode == Mode::Budget {
        if n == 2 {
            // A model turn is still thinking after its prior verified command.
            // Wait for turn/interrupt to cancel this exact HTTP request.
            let mut trailer = [0; 1];
            ensure!(socket.read(&mut trailer)? == 0, "Uncancelled model request");
            return Ok(());
        }
        let goal = host_goal(&request)?;
        let marker = field(&goal["host"], "verification_marker")?;
        if n == 1 || n == 3 {
            let script = if n == 1 {
                format!(
                    r#"set -eu
test ! -e "$MAIL_TOOLS/probe.sh"
printf 'echo ready\n' > "$MAIL_TOOLS/probe.sh"
mkdir "$MAIL_SKILLS/sample"
printf 'sample' > "$MAIL_SKILLS/sample/SKILL.md"
test "$(sh "$MAIL_TOOLS/probe.sh")" = ready && printf verified > "$MAIL_EXPERIENCE/check.txt"
test -s "$MAIL_EXPERIENCE/check.txt" && echo {marker}"#
                )
            } else {
                let prior = &goal["host"]["continuity"]["prior_receipt"];
                ensure!(
                    goal["host"]["resolved"] == "BUDGET_REQUIRED"
                        && prior["pause"]["confirmed"] == true
                        && prior["pause"]["boundary"] == "verified_operation"
                        && prior["commands"] == 1,
                    "missing prior checkpoint"
                );
                format!(
                    r#"test "$(cat "$MAIL_EXPERIENCE/check.txt")" = verified && test -s "$MAIL_SKILLS/sample/SKILL.md" && test "$(sh "$MAIL_TOOLS/probe.sh")" = ready && echo {marker}"#
                )
            };
            json!({"id":format!("fc_{n}"),"type":"function_call","call_id":format!("call_{n}"),
                "name":"exec_command","arguments":json!({"cmd":script}).to_string()})
        } else {
            ensure!(n == 4);
            let answer =
                json!({"nonce":goal["nonce"],"outcome":"done","summary":"Verified prior work."});
            json!({"id":"msg_done","type":"message","role":"assistant","content":[{"type":"output_text","text":answer.to_string()}]})
        }
    } else {
        item
    };
    if matches!(
        mode,
        Mode::Inherit | Mode::Effort | Mode::Child | Mode::Retire
    ) {
        let expected = match (mode, n) {
            (Mode::Effort | Mode::Child | Mode::Retire, 2..) => "ultra",
            (Mode::Inherit, 1) => "medium",
            _ => "high",
        };
        let model = match mode {
            Mode::Inherit if n == 1 => "gpt-5-mini",
            Mode::Effort | Mode::Child | Mode::Retire => ultra_model,
            _ => "gpt-5",
        };
        ensure!(
            request["model"] == model,
            "Unexpected effective model {}",
            request["model"]
        );
        // This CLI serializes Ultra as xhigh, with proactive collaboration.
        let expected = if expected == "ultra" {
            "xhigh"
        } else {
            expected
        };
        ensure!(
            request["reasoning"]["effort"] == expected,
            "Unexpected wire effort {}",
            request["reasoning"]["effort"]
        );
    }
    let names = request["tools"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|tool| tool["name"].as_str())
        .collect::<Vec<_>>();
    if item["type"] == "custom_tool_call" && !names.is_empty() {
        ensure!(names.contains(&"exec"), "Missing code adapter");
    }
    if let Some(reply) = request["input"]
        .as_array()
        .and_then(|v| v.last())
        .filter(|v| v["type"] == "custom_tool_call_output")
    {
        let output = reply["output"].to_string();
        ensure!(
            !output.contains("code-mode host is disabled"),
            "Fixture backend requires code_mode_host"
        );
        ensure!(
            output.contains("fixture-marker"),
            "Shell tool wrapper unavailable"
        );
    }
    respond(socket, item, n)
}

fn respond(mut socket: std::net::TcpStream, item: Value, n: usize) -> Result<()> {
    let id = format!("resp_{n}");
    let events = [
        json!({"type":"response.created","response":{"id":id}}),
        json!({"type":"response.output_item.done","item":item}),
        json!({"type":"response.completed","response":{"id":id,"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}}),
    ];
    let body = events
        .iter()
        .map(|event| format!("data: {event}\n\n"))
        .collect::<String>();
    write!(socket,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body)?;
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Real isolated CLI, simulated local model, no login."]
fn installed_cli_resume() -> Result<()> {
    two_turns(Mode::Resume)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Executes a synthetic local shell test."]
fn installed_cli_command() -> Result<()> {
    two_turns(Mode::Command)
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Hashes synthetic data in the offline Mac profile without invoking Perl."]
fn installed_cli_macos_digest() -> Result<()> {
    two_turns(Mode::MacData)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Missing thread reconstruction from verified receipt."]
fn installed_cli_loss() -> Result<()> {
    two_turns(Mode::Loss)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Native zsh writes a here-document with Host-only tool profile."]
fn installed_cli_operators() -> Result<()> {
    two_turns(Mode::Heredoc)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Backend using custom_tool_call exec wrapper."]
fn installed_cli_wrapped() -> Result<()> {
    two_turns(Mode::Wrapped)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Resumed config change on a temporary Codex profile."]
fn installed_cli_effort() -> Result<()> {
    two_turns(Mode::Effort)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Resumed config reset follows the local Codex profile."]
fn installed_cli_inherit() -> Result<()> {
    two_turns(Mode::Inherit)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Isolation checks do not contact any provider."]
fn installed_cli_child() -> Result<()> {
    two_turns(Mode::Child)
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Closing a completed child must preserve verified work."]
fn installed_cli_child_retirement() -> Result<()> {
    two_turns(Mode::Retire)
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum Mode {
    Resume,
    Command,
    MacData,
    Loss,
    Heredoc,
    Wrapped,
    Effort,
    Inherit,
    Child,
    Retire,
    Budget,
}
impl Mode {
    fn child(self) -> bool {
        matches!(self, Mode::Child | Mode::Retire)
    }
}

fn supported_ultra() -> Result<String> {
    let dir = profile::temp()?;
    let (install, home) = isolated(dir.path())?;
    offline_config(home.path(), 9)?;
    let list = profile::catalog(&install)?;
    let item = list
        .as_array()
        .unwrap()
        .iter()
        .find(|row| {
            row["efforts"].as_array().is_some_and(|values| {
                values.contains(&json!("high")) && values.contains(&json!("ultra"))
            })
        })
        .context("No supported model")?;
    Ok(field(item, "id")?.to_owned())
}

fn two_turns(mode: Mode) -> Result<()> {
    let command = mode != Mode::Resume;
    let loss = mode == Mode::Loss;
    let operators = matches!(mode, Mode::Heredoc | Mode::Wrapped | Mode::Effort);
    let wrapped = matches!(mode, Mode::Wrapped | Mode::Effort);
    let ultra_model = if matches!(mode, Mode::Effort | Mode::Child | Mode::Retire) {
        supported_ultra()?
    } else {
        "gpt-5".to_string()
    };
    let selected = ultra_model.clone();
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(35);
    let fixture = std::thread::spawn(move || -> Result<()> {
        for n in 1..=2 {
            let execute = command && n == if loss { 1 } else { 2 };
            if mode.child() && n == 2 {
                exercise_child(&listener, deadline)?;
            }
            if execute {
                let script = if mode == Mode::MacData {
                    // Verify the actual system loader file is readable without
                    // ever launching an interpreter or reproducing its crash.
                    r#"set -eu
for lib in /System/Library/Perl/*/darwin-thread-multi-2level/CORE/libperl.dylib
do
  test -r "$lib" || exit 11
done
digest=$(/usr/bin/openssl dgst -sha256 < project/check.txt)
test "${digest##* }" = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08 && echo fixture-marker"#
                } else if operators {
                    "set -e\ncat <<'STOP' > tmp/check.txt\nexample\nSTOP\ntest -s tmp/check.txt && echo fixture-marker"
                } else {
                    "test -f project/check.txt && echo fixture-marker"
                };
                let params = json!({"cmd":script});
                let command = if wrapped {
                    json!({"id":"fc_test","type":"custom_tool_call","call_id":"call_shell","name":"exec",
                        "input":format!("text(await tools.exec_command({params}))")})
                } else {
                    json!({"id":"fc_test","type":"function_call","call_id":"call_shell",
                    "name":"exec_command","arguments":params.to_string()})
                };
                if mode.child() {
                    let (socket, request) = incoming(&listener, deadline, 6)?;
                    ensure!(
                        request["input"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .any(|i| i["type"] == "function_call_output"
                                && i["call_id"] == "call_wait"),
                        "Parent wait missing"
                    );
                    if mode == Mode::Retire {
                        let action = json!({"id":"fc_retire","type":"function_call","call_id":"call_retire",
                            "namespace":"collaboration","name":"interrupt_agent",
                            "arguments":json!({"target":"fixture"}).to_string()});
                        respond(socket, action, 6)?;
                        let (socket, request) = incoming(&listener, deadline, 7)?;
                        ensure!(
                            request["input"]
                                .as_array()
                                .into_iter()
                                .flatten()
                                .any(|i| i["type"] == "function_call_output"
                                    && i["call_id"] == "call_retire"),
                            "No confirmation of child retirement"
                        );
                        respond(socket, command, 7)?;
                    } else {
                        respond(socket, command, 6)?;
                    }
                } else {
                    response(&listener, deadline, command, n, mode, &selected)?;
                }
            }
            let answer = json!({"nonce":format!("nonce-{n}"),"outcome":if execute{"done"}else{"needs_cell"},"summary":"Review the evidence from the development agent."});
            let item = json!({"id":format!("msg_{n}"),"type":"message","role":"assistant","content":[{"type":"output_text","text":answer.to_string()}]});
            response(
                &listener,
                deadline,
                item,
                if execute && mode.child() {
                    7 + usize::from(mode == Mode::Retire)
                } else {
                    n + usize::from(execute)
                },
                mode,
                &selected,
            )?;
        }
        Ok(())
    });
    let mut home = profile::temp()?;
    offline_config(home.path(), port)?;
    if operators {
        let config = home.path().join("config.toml");
        std::fs::OpenOptions::new().append(true).open(config)?
            .write_all(format!("\n[features]\nmulti_agent=true\nmulti_agent_v2=true\ncode_mode={wrapped}\ncode_mode_host=true\n").as_bytes())?;
    }
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER);")?;
    let mut ids = Vec::new();
    let mut stages = Vec::<String>::new();
    for n in 1..=2 {
        let work = profile::temp()?;
        crate::mkdir(&work.path().join("project"))?;
        crate::mkdir(&work.path().join(if mode == Mode::MacData {
            "scratch"
        } else {
            "tmp"
        }))?;
        std::fs::write(work.path().join("project/check.txt"), "test")?;
        let binary = std::env::var("AGENT_MAIL_TEST_CODEX")?;
        let mut install = Install::new(&binary, work.path())?;
        install.fixture_home(home.path());
        let caps = install.capabilities(false, &mut || Ok(()))?;
        let config = if mode == Mode::MacData {
            json!({"runtime":"macos","scope":"inspect","project":"sample","brief":"Offline data check"})
        } else {
            json!({"runtime":"host-cli","desktop":{},"scope":"inspect","project":"sample","brief":"Offline test"})
        };
        let req = json!({"id":crate::new_id(),"target":"sample","work_id":"work","grant":crate::sha("test"),
            "config":config,
            "data":{"task":"Ask Cell for one missing detail","context":[],"intent":"inspect"}});
        db.execute(
            "INSERT INTO jobs(id,seq) VALUES(?1,1)",
            [field(&req, "id")?],
        )?;
        let mut preferences = settings::defaults();
        if matches!(mode, Mode::Effort | Mode::Child | Mode::Retire) {
            preferences["model"] = json!(ultra_model);
        }
        if matches!(mode, Mode::Effort | Mode::Child | Mode::Retire) && n == 2 {
            preferences["effort"] = json!("ultra");
        }
        if mode == Mode::Inherit && n == 1 {
            preferences["effort"] = json!("medium");
            preferences["model"] = json!("gpt-5-mini");
        }
        let preferences = install.preferences(preferences, n == 2);
        let profile = Profile::build(&req, work.path(), &preferences, None, None, &caps, "ask", false)?;
        let mut payload = envelope(&req, &format!("nonce-{n}"), "fixture-marker", None, None)?;
        payload["settings"] = preferences;
        let ledger = Ledger::load(&db, &req, false, "ask")?;
        let witness = Witness::new(work.path(), &req, &mut payload["host"])?;
        let audit = Audit::new(&db, work.path(), &req)?;
        let usage = Usage::new(ledger.previous_usage.clone());
        let mut inv = Invocation {
            ledger,
            usage,
            audit,
            witness,
            envelope: payload,
            mode: "ask".to_string(),
        };
        let mut notify = |s: &str| {
            if !s.is_empty() {
                stages.push(s.to_string());
                db.execute(
                    "UPDATE jobs SET seq=seq+1 WHERE id=?1",
                    [field(&req, "id")?],
                )?;
            }
            Ok(())
        };
        let mut ctl = Controls {
            db: &db,
            session: None,
            broker: None,
            request: &req,
            notify: &mut notify,
            deadline,
            last_tick: None,
            paused: None,
        };
        let result = inv.perform(&install, &profile, &mut ctl);
        if result.is_err() && mode.child() {
            let observed = crate::db::rows(
                &db,
                "SELECT method,item,status,reason FROM runtime_faults",
                [],
            )?;
            eprintln!("Synthetic child observation: {observed:?}");
            let lifecycle=crate::db::rows(&db,"SELECT EVENT,kind,running,checked,pending,commands FROM runtime_executor_events ORDER BY seq",[])?;
            for e in lifecycle {
                eprintln!("event={e}");
            }
        }
        if result.is_err() && matches!(mode, Mode::Effort | Mode::Inherit) {
            let raw = crate::db::text(
                &db,
                "SELECT facts FROM codex_usage WHERE job=?",
                [field(&req, "id")?],
            )?
            .unwrap_or_default();
            eprintln!("Synthetic settings conflict: {raw}");
        }
        if let Err(e) = result {
            if fixture.is_finished() {
                fixture.join().unwrap()?;
            }
            return Err(e);
        }
        let mut verdict = result?;
        inv.audit.finish(&mut verdict);
        if mode == Mode::Effort {
            let raw = crate::db::text(
                &db,
                "SELECT facts FROM codex_usage WHERE job=?",
                [field(&req, "id")?],
            )?
            .unwrap();
            let usage = crate::decode(raw.as_bytes())?;
            ensure!(
                usage["effort"] == if n == 2 { "ultra" } else { "high" },
                "Override was not effective"
            );
            eprintln!("Observed effort: {}", usage["effort"]);
        }
        if command && n == if loss { 1 } else { 2 } {
            let count = if mode.child() { 2 } else { 1 };
            if mode.child() {
                let job = field(&req, "id")?;
                let frames = crate::db::rows(
                    &db,
                    "SELECT frame FROM trace_frames WHERE job=? ORDER BY seq",
                    [job],
                )?;
                let members=crate::db::rows(&db,"SELECT ordinal,parent,model,effort,phase,turns,commands FROM runtime_executors WHERE job=?",[job])?;
                ensure!(
                    members.len() == 1
                        && members[0]["ordinal"] == 1
                        && members[0]["parent"] == 0
                        && members[0]["phase"] == "history_checked"
                        && members[0]["commands"] == 1,
                    "Unverified child execution"
                );
                ensure!(
                    frames.len() == 2
                        && crate::decode(field(&frames[0], "frame")?.as_bytes())?["executor"] == 1
                        && crate::decode(field(&frames[1], "frame")?.as_bytes())?["executor"]
                            .is_null(),
                    "Missing executor metadata"
                );
                ensure!(
                    verdict["steps"][0]["verified"] == false,
                    "Child must not replace the parent verification"
                );
                let retired=crate::db::exists(&db,"SELECT 1 FROM runtime_executor_events WHERE job=? AND event='retirement_checked' AND running=0 AND pending=0 AND checked=1",[job])?;
                ensure!(
                    retired == (mode == Mode::Retire),
                    "Unverified child retirement"
                );
            }
            ensure!(
                verdict["outcome"] == "done"
                    && verdict["commands"] == count
                    && verdict["steps"][count - 1]["verified"] == true,
                "synthetic command evidence unavailable; commands={}, status={}, exit={}",
                verdict["commands"],
                verdict["outcome"],
                verdict["steps"][0]["exit"]
            );
        } else {
            ensure!(verdict["outcome"] == "needs_cell", "wrong verdict");
        }
        inv.ledger.settle(&verdict, &inv.usage.total)?;
        let state = attempt(&db, field(&req, "id")?)?;
        ensure!(
            state["phase"] == "settled"
                && state["reconciliation_required"] == false
                && state["checkpoint"]["commands"] == verdict["commands"],
            "invalid checkpoint {state}"
        );
        if loss && n == 1 {
            home = profile::temp()?;
            offline_config(home.path(), port)?;
        }
        if loss && n == 2 {
            let history = inv.ledger.context();
            ensure!(
                history["verified_history"] == true
                    && history["reconstructed"] == true
                    && history["prior_receipt"]["commands"] == 1
                    && history["prior_receipt"]["verified"] == true,
                "Missing reconstruction evidence"
            );
        }
        ids.push(inv.ledger.thread.unwrap());
    }
    fixture.join().unwrap()?;
    ensure!((ids[0] != ids[1]) == loss, "unexpected thread continuity");
    if loss {
        assert_eq!(
            stages,
            ["OPERATOR_STARTED", "HOST_CLI_VERIFIED", "OPERATOR_STARTED"]
        );
    } else if mode.child() {
        assert_eq!(
            stages,
            [
                "OPERATOR_STARTED",
                "OPERATOR_STARTED",
                "HOST_CLI_WORKING",
                "HOST_CLI_VERIFIED"
            ]
        );
    } else if mode == Mode::MacData {
        assert_eq!(
            stages,
            ["OPERATOR_STARTED", "OPERATOR_STARTED", "MAC_VERIFIED"]
        );
    } else if command {
        assert_eq!(
            stages,
            ["OPERATOR_STARTED", "OPERATOR_STARTED", "HOST_CLI_VERIFIED"]
        );
    } else {
        assert_eq!(stages, ["OPERATOR_STARTED", "OPERATOR_STARTED"]);
    }
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX. Check a fresh high-to-Ultra override handshake without a turn."]
fn installed_cli_effort_start() -> Result<()> {
    let work = profile::temp()?;
    let (install, home) = isolated(work.path())?;
    offline_config(home.path(), 9)?;
    let capabilities = install.capabilities(false, &mut || Ok(()))?;
    let req = json!({"config":{"desktop":{},"runtime":"host-cli"},"data":{"intent":"inspect"}});
    let settings = json!({"effort":"ultra"});
    let profile = Profile::build(
        &req,
        work.path(),
        &settings,
        None,
        None,
        &capabilities,
        "ask",
        false,
    )?;
    let db = Connection::open_in_memory()?;
    let mut notify = |_: &str| Ok(());
    let mut controls = Controls {
        db: &db,
        session: None,
        broker: None,
        request: &req,
        notify: &mut notify,
        deadline: Instant::now() + Duration::from_secs(30),
        last_tick: None,
        paused: None,
    };
    let mut child = install.launch(&profile.args)?;
    child.initialize()?;
    read_response(&mut child, &mut controls, 1, &profile)?;
    child.initialized()?;
    child.send(&profile.thread(2, None))?;
    let row = read_response(&mut child, &mut controls, 2, &profile)?;
    let result = &row["result"];
    profile.handshake(result)?;
    ensure!(result["reasoningEffort"] == "ultra", "unsupported override");
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX. Local temporary profile and synthetic missing thread; no turn."]
fn installed_cli_missing() -> Result<()> {
    let work = profile::temp()?;
    let (install, home) = isolated(work.path())?;
    offline_config(home.path(), 9)?;
    let capabilities = install.capabilities(false, &mut || Ok(()))?;
    let req = json!({"config":{"desktop":{},"runtime":"host-cli"},"data":{"intent":"inspect"}});
    let profile = Profile::build(
        &req,
        work.path(),
        &settings::defaults(),
        None,
        None,
        &capabilities,
        "ask",
        false,
    )?;
    let db = Connection::open_in_memory()?;
    let mut notify = |_: &str| Ok(());
    let mut controls = Controls {
        db: &db,
        session: None,
        broker: None,
        request: &req,
        notify: &mut notify,
        deadline: Instant::now() + Duration::from_secs(30),
        last_tick: None,
        paused: None,
    };
    let mut child = install.launch(&profile.args)?;
    child.initialize()?;
    read_response(&mut child, &mut controls, 1, &profile)?;
    child.initialized()?;
    child.send(&profile.thread(2, Some("11111111-1111-4111-8111-111111111111")))?;
    let row = read_response(&mut child, &mut controls, 2, &profile)?;
    ensure!(
        thread_missing(&row),
        "Unexpected isolated error shape {}",
        row["error"]
    );
    child.send(&profile.thread(4, None))?;
    let reply = read_response(&mut child, &mut controls, 4, &profile)?;
    profile.handshake(&reply["result"])?;
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Interrupt and resume a real isolated CLI on a verified boundary."]
fn installed_cli_budget() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(30);
    let fixture = std::thread::spawn(move || -> Result<()> {
        for n in 1..=4 {
            response(&listener, deadline, Value::Null, n, Mode::Budget, "")?;
        }
        Ok(())
    });
    let home = profile::temp()?;
    offline_config(home.path(), port)?;
    let root = profile::temp()?;
    crate::init(root.path())?;
    let storage = profile::temp()?;
    for name in ["tools", "skills", "experience"] {
        crate::mkdir(&storage.path().join(name))?;
    }
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER)")?;
    let job = crate::new_id();
    db.execute("INSERT INTO jobs(id,seq) VALUES(?1,1)", [&job])?;
    let cfg = json!({"target":"sample","runtime":"host-cli","scope":"inspect","project":"sample","brief":"Offline fixture"});
    let mut req = json!({"id":job,"work_id":job,"target":"sample","config":cfg,"grant":crate::sha("fixture"),
        "binary":std::env::var("AGENT_MAIL_TEST_CODEX")?,"settings":settings::defaults(),"remaining_seconds":4,
        "snapshot":crate::sha("sample"),"agent_home":storage.path(),
        "data":{"task":"Perform the local check.","context":[],"intent":"inspect"}});
    let launch = |request: &Value| -> Result<Value> {
        let dir = profile::temp()?;
        for name in ["project", "output"] {
            crate::mkdir(&dir.path().join(name))?;
        }
        let mut notify = |s: &str| {
            if !s.is_empty() {
                db.execute("UPDATE jobs SET seq=seq+1", [])?;
            }
            Ok(())
        };
        run_with(
            root.path(),
            &db,
            dir.path(),
            request,
            &mut notify,
            |binary, work| {
                let mut install = Install::new(binary, work)?;
                install.fixture_home(home.path());
                Ok(install)
            },
        )
    };
    let err = launch(&req).expect_err("expected a confirmed pause");
    if fixture.is_finished() {
        fixture.join().unwrap()?;
        bail!("unexpected provider termination")
    }
    let state = attempt(&db, &job)?;
    let recorded = crate::db::rows(&db, "SELECT seq,action,exit,verified FROM agent_checks", [])?;
    ensure!(
        err.to_string() == "TIME_BUDGET_EXHAUSTED" && budget_ready(&db, &job)?,
        "Pause not confirmed, err={err}, state={state}, observed={recorded:?}"
    );
    assert_eq!(state["phase"], "settled");
    assert_eq!(
        state["checkpoint"]["pause"]["boundary"],
        "verified_operation"
    );
    let thread = crate::db::text(
        &db,
        "SELECT thread_id FROM runtime_threads WHERE job=?",
        [&job],
    )?;
    assert_eq!(recorded.len(), 1);
    req["data"]["resolved"] = json!("BUDGET_REQUIRED");
    req["remaining_seconds"] = json!(30);
    let result = launch(&req);
    if result.is_err() && fixture.is_finished() {
        fixture.join().unwrap()?;
        return result.map(|_| ());
    }
    let verdict = result?;
    fixture.join().unwrap()?;
    assert_eq!(verdict["outcome"], "done");
    assert_eq!(verdict["commands"], 1);
    assert_eq!(attempt(&db, &job)?["generation"], 2);
    assert_eq!(
        crate::db::text(
            &db,
            "SELECT thread_id FROM runtime_threads WHERE job=?",
            [&job]
        )?,
        thread
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(DISTINCT program_digest) FROM agent_checks WHERE verified=1",
            [],
            |r| r.get::<_, usize>(0)
        )?,
        2
    );
    assert!(!budget_ready(&db, &job)?);
    Ok(())
}

fn exercise_child(listener: &TcpListener, end: Instant) -> Result<()> {
    let (socket, _) = incoming(listener, end, 2)?;
    let spawn = json!({"id":"fc_spawn","type":"function_call","call_id":"call_spawn",
        "namespace":"collaboration","name":"spawn_agent",
        "arguments":json!({"task_name":"fixture","message":"CHILD_FIXTURE_HELLO. Print one line."}).to_string()});
    respond(socket, spawn, 2)?;
    let mut sent = false;
    let mut waiting = false;
    let mut output = false;
    for n in 3..=5 {
        let (socket, request) = incoming(listener, end, n)?;
        let items = request["input"].as_array().context("missing input")?;
        let last = items.last().context("missing item")?;
        let item = if last["type"] == "function_call_output" && last["call_id"] == "call_spawn" {
            ensure!(!waiting);
            waiting = true;
            json!({"id":"fc_wait","type":"function_call","call_id":"call_wait",
                "namespace":"collaboration","name":"wait_agent",
                "arguments":json!({"timeout_ms":10000}).to_string()})
        } else if last["type"] == "function_call_output" && last["call_id"] == "call_probe" {
            ensure!(sent && !output && last["output"].to_string().contains("child-marker"));
            output = true;
            json!({"id":"msg_done","type":"message","role":"assistant",
                "content":[{"type":"output_text","text":"Local observation finished."}]})
        } else {
            ensure!(
                !sent
                    && items.iter().any(|i| i["type"] == "agent_message"
                        && i.to_string().contains("CHILD_FIXTURE_HELLO")),
                "Expected new child"
            );
            sent = true;
            json!({"id":"fc_probe","type":"function_call","name":"exec_command","call_id":"call_probe",
                "arguments":json!({"cmd":"echo child-marker"}).to_string()})
        };
        respond(socket, item, n)?;
    }
    ensure!(
        sent && waiting && output,
        "One child command and parent wait required"
    );
    Ok(())
}

#[test]
fn active_budget_excludes_only_approval_waits_and_keeps_wall_clock_checks() -> Result<()> {
    for wait in ["WAITING_TOKEN", "WAITING_TOOL", "WAITING_CODEX"] {
        let now = Instant::now();
        let mut deadline = now + Duration::from_secs(10);
        let mut pauses = None;
        let mut calls = vec![];
        let mut signal = |event: &str| {
            calls.push(event.to_owned());
            Ok(())
        };
        track_pause(&mut deadline, &mut pauses, &mut signal, wait)?;
        pauses = Some(now - Duration::from_secs(30));
        track_pause(&mut deadline, &mut pauses, &mut signal, "")?;
        assert_eq!(deadline, now + Duration::from_secs(10));
        track_pause(&mut deadline, &mut pauses, &mut signal, "HOST_CONTINUING")?;
        assert!(deadline >= now + Duration::from_secs(40) && pauses.is_none());
        let resumed = deadline;
        track_pause(&mut deadline, &mut pauses, &mut signal, "HOST_CONTINUING")?;
        assert_eq!(resumed, deadline);
        assert_eq!(calls, [wait, "", "HOST_CONTINUING", "HOST_CONTINUING"]);
        deadline = now - Duration::from_secs(1);
        assert_eq!(
            track_pause(&mut deadline, &mut pauses, &mut |_| Ok(()), "")
                .unwrap_err()
                .to_string(),
            "TIME_BUDGET_EXHAUSTED"
        );
        let mut suspended = Some(now);
        assert_eq!(
            track_pause(
                &mut deadline,
                &mut suspended,
                &mut |_| bail!("WINDOW_EXPIRED"),
                ""
            )
            .unwrap_err()
            .to_string(),
            "WINDOW_EXPIRED"
        );
    }
    Ok(())
}

#[test]
#[ignore = "Requires AGENT_MAIL_TEST_CODEX and loopback. Installs an isolated local script, teaches a skill and verifies both from a different work ID."]
fn installed_cli_reuses_project_tools() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let end = Instant::now() + Duration::from_secs(30);
    let server = std::thread::spawn(move || -> Result<()> {
        for work_number in 0..2 {
            let n = work_number * 2 + 1;
            let (socket, request) = incoming(&listener, end, n)?;
            let goal = host_goal(&request)?;
            ensure!(
                goal["host"]["agent_storage"] == true
                    && goal["host"]["continuity"]["continuity"] == "new",
                "Project storage must be available to a fresh thread"
            );
            let marker = field(&goal["host"], "verification_marker")?;
            let prepare = if work_number == 0 {
                r#"
test ! -e "$MAIL_TOOLS/proof-tool" || exit 11
printf '%s\n' '#!/bin/sh' 'echo verified-probe' > tmp/tool
/usr/bin/install -m 700 tmp/tool "$MAIL_TOOLS/proof-tool" || exit 12
test "$("$MAIL_TOOLS/proof-tool")" = verified-probe || exit 13
mkdir "$MAIL_SKILLS/proof-tool" || exit 14
printf '%s\n' '---' 'name: proof-tool' 'description: Check the project tool output.' '---' '' 'Verify the saved SHA first. The expected output is verified-probe.' > "$MAIL_SKILLS/proof-tool/SKILL.md"
/usr/bin/openssl dgst -sha256 < "$MAIL_TOOLS/proof-tool" > "$MAIL_EXPERIENCE/tool-digest.txt" || exit 15
"#
            } else {
                r#"
test ! -e tmp/tool || exit 21
test "$(grep '^name:' "$MAIL_SKILLS/proof-tool/SKILL.md")" = 'name: proof-tool' || exit 22
grep -q verified-probe "$MAIL_SKILLS/proof-tool/SKILL.md" || exit 23
"#
            };
            let script = format!(
                r#"set -eu
{prepare}
test -x "$MAIL_TOOLS/proof-tool" || exit 31
test "$(cat "$MAIL_EXPERIENCE/tool-digest.txt")" = "$(/usr/bin/openssl dgst -sha256 < "$MAIL_TOOLS/proof-tool")" || exit 32
test "$("$MAIL_TOOLS/proof-tool")" = verified-probe && echo {marker}"#
            );
            let item = json!({"id":format!("fc_{n}"),"type":"function_call","call_id":format!("call_{n}"),
                "name":"exec_command","arguments":json!({"cmd":script}).to_string()});
            respond(socket, item, n)?;
            let (socket, request) = incoming(&listener, end, n + 1)?;
            let last = request["input"]
                .as_array()
                .and_then(|v| v.last())
                .context("missing output")?;
            if !last["output"].to_string().contains(marker) {
                let raw = last["output"].to_string();
                let category = if raw.contains("Operation not permitted") {
                    "denied"
                } else if raw.contains("not found") {
                    "missing-tool"
                } else {
                    "check"
                };
                eprintln!("Isolated script phase {work_number}: {category}");
            }
            let answer = json!({"nonce":goal["nonce"],"outcome":"done","summary":"Verified isolated tool and skill."});
            let item = json!({"id":format!("msg_{n}"),"type":"message","role":"assistant",
                "content":[{"type":"output_text","text":answer.to_string()}]});
            respond(socket, item, n + 1)?;
        }
        Ok(())
    });
    let home = profile::temp()?;
    offline_config(home.path(), port)?;
    let root = profile::temp()?;
    crate::init(root.path())?;
    let storage = profile::temp()?;
    for name in ["tools", "skills", "experience"] {
        crate::mkdir(&storage.path().join(name))?;
    }
    let db = Connection::open_in_memory()?;
    db.execute_batch("CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER)")?;
    for _ in 0..2 {
        let dir = profile::temp()?;
        for name in ["project", "output"] {
            crate::mkdir(&dir.path().join(name))?;
        }
        let job = crate::new_id();
        db.execute("INSERT INTO jobs(id,seq) VALUES(?1,1)", [&job])?;
        let req = json!({"id":job,"work_id":job,"target":"sample",
            "config":{"target":"sample","runtime":"host-cli","scope":"inspect","project":"sample","brief":"Offline fixture"},
            "grant":crate::sha("fixture"),"binary":std::env::var("AGENT_MAIL_TEST_CODEX")?,"settings":settings::defaults(),
            "remaining_seconds":30,"snapshot":crate::sha("sample"),"agent_home":storage.path(),
            "data":{"task":"Perform the local check.","context":[],"intent":"inspect"}});
        let mut notify = |s: &str| {
            if !s.is_empty() {
                db.execute("UPDATE jobs SET seq=seq+1 WHERE id=?1", [&job])?;
            }
            Ok(())
        };
        let result = run_with(
            root.path(),
            &db,
            dir.path(),
            &req,
            &mut notify,
            |binary, work| {
                let mut install = Install::new(binary, work)?;
                install.fixture_home(home.path());
                Ok(install)
            },
        );
        if result.is_err() && server.is_finished() {
            server.join().unwrap()?;
            return result.map(|_| ());
        }
        let verdict = result?;
        ensure!(
            verdict["outcome"] == "done"
                && verdict["commands"] == 1
                && verdict["steps"][0]["verified"] == true,
            "Tool verification failed, observed {} commands, exit {}",
            verdict["commands"],
            verdict["steps"][0]["exit"]
        );
        dir.close()?;
    }
    server.join().unwrap()?;
    assert_eq!(
        db.query_row(
            "SELECT COUNT(DISTINCT thread_id) FROM runtime_threads WHERE phase='settled'",
            [],
            |r| r.get::<_, usize>(0)
        )?,
        2
    );
    Ok(())
}

// An independent connection holds the write lock until SQLite reports actual
// contention on our connection. A deferred read then write deadlocks and fails
// before invoking the busy handler. An immediate reservation can wait safely.
thread_local! {
    static RELEASE: std::cell::RefCell<Option<std::sync::mpsc::Sender<()>>> =
        const { std::cell::RefCell::new(None) };
}

fn contention(attempt: i32) -> bool {
    RELEASE.with_borrow_mut(|release| {
        if let Some(tx) = release.take() {
            let _ = tx.send(());
        }
    });
    std::thread::sleep(Duration::from_millis(5));
    attempt < 300
}

fn while_locked(path: &Path, op: impl FnOnce() -> Result<()>) -> Result<()> {
    let writer = Connection::open(path)?;
    writer.execute_batch("BEGIN IMMEDIATE; INSERT INTO sync_probe DEFAULT VALUES;")?;
    let (release, done) = std::sync::mpsc::channel();
    RELEASE.with_borrow_mut(|tx| *tx = Some(release));
    let blocked = std::thread::spawn(move || -> Result<()> {
        let observed = done.recv_timeout(Duration::from_secs(3)).is_ok();
        writer.execute_batch("COMMIT")?;
        ensure!(observed, "No SQLite busy callback while write lock held");
        Ok(())
    });
    let outcome = op();
    RELEASE.with_borrow_mut(|tx| *tx = None);
    let waited = blocked.join().unwrap();
    outcome?;
    waited
}

#[test]
fn contention_never_loses_arm_evidence_or_settlement() -> Result<()> {
    let d = profile::temp()?;
    let path = d.path().join("history.sqlite");
    let db = Connection::open(&path)?;
    db.busy_handler(Some(contention))?;
    db.execute_batch(
        "CREATE TABLE sync_probe(id INTEGER PRIMARY KEY);
        CREATE TABLE jobs(id TEXT PRIMARY KEY,seq INTEGER);INSERT INTO jobs VALUES('synthetic',1);",
    )?;
    let request = json!({"id":"synthetic","work_id":"sample","target":"sample",
        "grant":crate::sha("scope"),"snapshot":crate::sha("project"),
        "config":{"runtime":"host-cli","scope":"inspect","project":"sample"}});
    let mut ledger = Ledger::load(&db, &request, false, "ask")?;
    let mut audit = Audit::new(&db, d.path(), &request)?;
    while_locked(&path, || ledger.arm("thread")).context("arm")?;
    while_locked(&path, || audit.record(&db, "test -s file", 0, "", true, 1)).context("command")?;
    let mut v = json!({"outcome":"done","summary":"verified"});
    audit.finish(&mut v);
    while_locked(&path, || ledger.settle(&v, &json!({}))).context("settlement")?;
    let state = attempt(&db, "synthetic")?;
    ensure!(
        state["phase"] == "settled"
            && state["reconciliation_required"] == false
            && state["checkpoint"]["commands"] == 1
            && state["checkpoint"]["verified"] == true
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM sync_probe", [], |r| r
            .get::<_, usize>(0))?,
        3
    );
    Ok(())
}
