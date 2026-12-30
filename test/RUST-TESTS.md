# Regression entry points

`test/verify.sh` runs offline with cached Cargo dependencies, Node 22.13 or later and Git. It uses private, disposable mailboxes. Fixture identities, Git histories and CLI processes belong to those mailboxes. No deployed service, existing session, login or cloud account is used. Cargo still reports intentionally ignored tests individually.

* `test/verify.sh --mac-native` adds the real macOS gate, sandboxed text CLI and detached SwiftUI approval buttons. It needs a graphical login and permission to launch sandbox-exec. It does not open or modify the installed app.
* `test/verify.sh --image LOCAL_DSH_IMAGE` adds disconnected Podman containers and a macOS gate. Use a trusted local image with the matching DSH build. The suite cannot pull images and never attaches to an existing container. Set `MAIL_TEST_PACKAGE` to an installed plugin directory to compare its release files byte for byte and mount only those files. Set `AM_TEST_ARCHIVE` to a matching npm pack archive for the promotion scenario.
* `AM_TEST_IMAGE=LOCAL_DSH_IMAGE cargo test --offline --locked --test runners expire_after_real_hour -- --ignored --exact` exercises actual one-hour expiry with no worker or synthetic clock.
* `AM_SAMPLES=5 cargo test --offline --locked --test runners reliability::benchmark_idle_scan_audit_and_delivery -- --ignored --exact --nocapture` measures idle, audit, survey and submission latency at four history sizes. Results apply only to that build and device.

## Coverage by scenario

| Earlier runner | Current checks |
| --- | --- |
| verify | `test/verify.sh` selects fixture-only suites |
| recovery | `tests/runners/reliability.rs` terminates child processes at eight points and verifies exactly-once limits with and without capacity pressure |
| endurance, benchmark | Same module, real Node sender, duplicate and missing receipts, restart and integrity checks. Optional timing controls include `AM_SOAK_SECONDS` and `AM_SOAK_INTERVAL_MS` |
| window_interop | `src/desktop/flows.rs` uses a cold Host and Node requester for open, continue, extend and close with Git, one local approval and real command receipts. HTTPS observations and the model are synthetic |
| standing | `tests/runners/standing.rs` checks distinct goals, a question, a reply and actual delivered bytes. The disposable Cell variant also requires owner wake and a second process |
| cross_language, python_peer | The independent sender is now `examples/mailbox_peer.rs`. `tests/runners/peer.rs` checks Rust and Node duplicate resolution, retry, Unicode normalization and denial. Local tests use a test-only writable mount exception. To check the actual read-only mount with `--image`, set `AM_LINUX_PEER` to an absolute path to the executable built for that Linux image |
| interop, provider, checks, offline, resume, two_cells | `tests/runners/cells.rs` drives native disposable DSH tools with no provider call. Two separate roots have independent capacity and busy indicators |
| pause, flow | `tests/runners/export.rs` uses the real operator event protocol, local decisions, independent gate and staged bytes. Only this compatibility path uses a one-use plan |
| replay, blind, flow with live model | `tests/runners/live.rs` is separate from all fixture commands |

Capacity pressure now retains the existing delivery in `WAITING_CAPACITY`. It must have no dispatch until admitted. The legacy sender validates its v2 receipt projection. The current Node sender also checks v6 work identity when present.

## Optional model probes

These opt-in tests can consume a model allowance. Run one exact test at a time. Never use an unfiltered `--ignored`. Supply `AM_LIVE_CODEX` as the absolute path to the authorized CLI executable and `AM_TEST_IMAGE` as a trusted local DSH image. No credential value belongs in a test argument. The separate model adapter reads structured tool output as untrusted data and cannot run shell tools. No failed inference automatically resubmits a delivery.

* `AM_REPLAY=text cargo test --locked --offline --test runners live::replay -- --ignored --exact` accepts `text`, `files`, `check`, `blocked` or `scope`. Set `AM_REPLAY_API` to `openai-completions` or `openai-responses`.
* `cargo test --locked --offline --test runners live::live_flow -- --ignored --exact` runs the disposable Mac and Linux promotion with two model roles.
* `cargo test --locked --offline --test runners live::blind -- --ignored --exact` also requires `AM_BLIND_INPUT` pointing to an explicit local JSON file. The required fields `export` and `evidence` are absolute paths to a non-sensitive project export and a new private evidence directory. Optional fields are `project`, `model`, `goal` (absolute file path), `cell_input`, `runtime_image` (pinned local ID), `repository`, `ref`, `tracking`, `native`, `tools`, `preview_driver` and `preview_domain`. For staging, supply a goal and a separate authorized Git source. Choose a pinned isolated runtime or native execution. A public preview additionally needs a matching explicitly approved driver and domain for an already public tree. Never use a production project.

Blind runs save private before and after records, receipt hashes and action digests. Inputs generated by a Cell must be independently reproduced before acceptance. A fixture result does not certify external deployment, credentials, login or human acceptance.

## DSH 注册表

设置 `DSH_CHECKOUT` 指向已构建、包含开发依赖的 DSH 工作区，运行 `node test/registry.mjs`。它在本机用真实原生、PTC 注册表和临时内存会话，检查新建、接续与热重载时的工具可见性。会话、作业计数和模型输入是合成的，不连接运行中的 Cell。
