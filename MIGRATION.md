# 0.15 → 0.16 迁移核对

按[安装与维护](SETUP.md)先预检。0.16 使用同一份 Rust 程序提供后台、授权通道、命令行、安装与 SwiftUI 本地桥接。DSH 的工具注册和收件仍由 JavaScript 完成。切换前确认没有在执行的工作。首次启动在原库建表，保留原始投递、回执、授权、窗口及清理责任。版本切换不构成对历史结果的签收。

原始 0.15 代码只用于验证历史安装和明确回退。若回退至旧版，旧运行环境要求随之恢复。项目自行绑定的工具须单独检查执行身份。在旧窗口仍有未结责任时不得用新工具悄悄替换原绑定。可在[本机 App](macos/README.md)提交更换提案，确认前核对文件摘要和权限，确认后重新授权。旧版独立预览驱动须单独移植，原授权记录仍保留。

## 文件对应

下面按 0.15.0 的模块名查找新位置。旧名省略 `.py`，Rust 模块以 `src/` 为基准，子目录和同名模块一起查看。

| 原入口 | 实现位置 | 验证重点 |
| --- | --- | --- |
| host/mail, router, scanner, history, service | main.rs, mail.rs, scheduler.rs, db.rs, schema.sql, desktop/service.rs | 进程锁、收发、去重、历史识别、发现和恢复 |
| host/discovery, workflow, windows | discovery.rs, workflow.rs, windows.rs, recovery.rs | v2–6、所有者、时钟、留窗和失败清理 |
| host/grants, policy, git_source | grants.rs, grants/, lib.rs, source.rs | 文件边界、绑定、不可变源码与 Git 树 |
| host/delegation, autonomous_cli, native | delegation.rs, runtime.rs, runtime/profile.rs, runtime/process.rs, child.rs | 项目上下文、工具、审批、命令和取消 |
| host/appserver, codex_settings | runtime/protocol.rs, runtime/ledger.rs, runtime/settings.rs, runtime/team.rs | 配置握手、线程接续、子线程历史及中断 |
| host/lab, staging, preview | runtime/lab.rs, runtime/witness.rs, grants/previews.rs, windows.rs | 工作区销毁、独立见证、退出证据 |
| host/consent, vault | consent.rs, consent/, vault.rs, vault/ | 范围、批准、取用、失败指引、撤销 |
| host/evidence, diagnostics, trace_check, trace_events, trace_log, trace_sources | runtime/evidence.rs, runtime/diagnostic.rs, runtime/trace.rs, runtime/sources.rs, runtime/faults.rs, incident.rs | 步骤与来源、脱敏、可复查失败和部分证据 |
| host/isolated, check, forum | readonly.rs, compat.rs, examples/legacy-review.json | 既有只读任务及数据规则兼容。通用委托不依赖这些规则 |
| host/plans, gate, operator_cli, promotion | plans.rs, plans/ | 历史一次性计划、核验、发布和对账 |
| macos/bridge, upgrade | desktop.rs, desktop/bridge.rs, desktop/install.rs, desktop/update.rs | 快照、安装、完整性、失败恢复、回退 |
| examples/local_release, mailbox_peer, worker-preview/driver | examples/local_release.rs, examples/mailbox_peer.rs, examples/worker-preview/ | 计划生成、独立发件端、可选演示驱动 |

## 测试对应

按场景迁移，使用参数化拒绝用例和跨进程测试。下表是覆盖位置索引，不能从数量推断旧断言全部等价或某个实际供应商已经验收。独立运行器的入口、环境和选择条件见[运行器说明](test/RUST-TESTS.md)。

| 原 test/test_* 模块 | 对照位置 |
| --- | --- |
| appserver, appserver_diagnostics, autonomous_cli, native, codex_settings | src/runtime/ 的 integration、protocol、ledger、profile、team、settings、faults 和 src/desktop/tests.rs |
| bundles, delegation, git_source | tests/host_grants.rs, src/grants/tests.rs, src/source/tests/cases.rs, src/delegation/lifecycle.rs |
| discovery, protocol, history, router, recovery_readers | src/discovery.rs, tests/transport.rs, src/recovery.rs, tests/runners/reliability.rs, test/mail.test.mjs |
| desktop_bridge, doctor, recovery_upgrade, release, service | src/desktop/tests.rs, src/desktop/flows.rs, tests/desktop_lifecycle.rs, test/window_review.swift |
| consent, vault, window_credentials, window_recovery, window_release, window_scope | src/consent/tests.rs, src/consent/window_tests.rs, src/vault/tests.rs, tests/host_credentials.rs, src/desktop/tests.rs |
| windows, workflow | src/windows.rs, src/workflow.rs, src/scheduler.rs, tests/work.rs, test/work.mjs, src/desktop/flows.rs |
| evidence, trace_events, trace_log, trace_sources | src/runtime/ 的 evidence、diagnostic、trace、sources 和 test/mail.test.mjs |
| lab, staging, preview, worker_preview | src/runtime/lab.rs, src/runtime/witness.rs, src/grants/previews.rs, examples/worker-preview/tests.rs |
| operator_cli, promotion | src/plans/ 的 operator_tests、promotion_tests、tests 和 tests/host_plans.rs |

## 需要分别签收的变化

* 源码、签名、已安装二进制、实际运行版本和 Cell 探测各自核实。构建成功不能代表升级生效。
* 启动后先问候和只读核对旧历史，再做独立测试。工作编号与每次投递编号分别保留。接手工作不能继承其他工作授权。
* 恢复时已发送但结果不确定的命令保持未知。先查独立证据和资源，再决定是否继续。回退不移除数据库或替代资源核销。
* 服务端仍可接收旧版投递。双向请求、换会话接手与同一工作内返工需要握手版本 6。给未升级的客户端展示旧回执时按其协议解释。
