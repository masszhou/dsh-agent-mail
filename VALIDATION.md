# Agent Mail 0.16 验证

每次先写下目标、触发证据、期望结果与数据边界。以下步骤可按故障所在层单独运行。默认不访问实际信箱、用户会话或云端账号。真实验收单独记录。

## 构建和离线回归

在仓库根目录执行。首次准备依赖需要注册表访问权限。完整选择说明见[测试入口](test/RUST-TESTS.md)，0.15 各模块对应见[迁移核对](MIGRATION.md)。

```sh
cargo fetch --locked
cargo fmt --all -- --check
cargo clippy --locked --offline --all-targets -- -D warnings
bash test/verify.sh --mac-native
```

最后一行需要已登录的 macOS 图形会话。省略 `--mac-native` 可只跑基础用例。名称中带 ignored 的项目未执行。不要全选忽略用例，某些测试会调用真实模型或创建容器。

| 要回答的问题 | 最小命令 |
| --- | --- |
| 变化是否影响了收件、合包与通知 | `node --test test/*.test.mjs` |
| 独立发件、接手和重复回复能否跨重启工作 | `cargo test --locked --offline --test work` |
| 离线失败能在同一工作内复核、接管并续办吗 | `cargo test --locked --offline --test offline_review` |
| 已发出但未确认的动作会自动重做吗 | `cargo test --locked --offline --lib recovery::tests` |
| 预算耗尽、另有任务时能处理到期窗口吗 | `cargo test --locked --offline --lib cleanup_survives_another` |
| 已有安装、版本切换及失败怎样恢复 | `cargo test --locked --offline --test desktop_lifecycle` |
| 读源能否核实版本和大小写、路径、文件模式 | `cargo test --locked --offline --lib source::` |
| 可以独立复核部分失败的阶段和来源吗 | `cargo run --locked --offline -- diagnose --self-test --json` |

本机已有 Codex CLI 时，可选择其真实 App Server 接口与本机回环应答器交互。运行前核对 `src/runtime/integration.rs` 中各测试的先决条件。实装 CLI、合成模型的结果只证明协议处理，不代表线上模型已完成业务目标。

```sh
AGENT_MAIL_TEST_CODEX="$(command -v codex)" cargo test --offline --locked --lib runtime::integration::installed_cli_ -- --ignored --test-threads=1
```

## 真实交付验收

1. 核对构建来源、签名、插件和后台版本。询问当前能力，确认握手为 6、`work.bidirectional` 为真。记录历史、未核实的清理、待审事项。发现旧责任先处理，禁止按时间推断关窗成功。
2. 在新 DSH 会话只给一个需要跨环境核对的自然语言目标，让它选择题目和数据。避免在 Host 预注册答案、步骤或业务类型。DSH 自主查能力、提交、等待通知、取回原始附件，从独立计算核对文件和哈希，再给出复核结论。分别记录唤醒次数、轮询和人工参与。
3. 单独用一个已同意接收任务的会话监听来信。从 Mac 按[双向协作](PROTOCOL.md#双向协作)发起独立问题并核对答复。让 Host 补问一次只有 Cell 能确认的事实。在独立实例更换会话、重启后台，验证旧观察者不再通知，版本、负责人、线程、预算、授权和证据对应。新工作再次使用已验证的工具或经验。
4. 将一次已查明的失败和原始证据交给接手者。仅针对已核对的原因修复。用修改后的版本或条件续办，确认原始失败保留，复核新工作结果并签收。对中断工作独立核对服务端状态。未确认结果须显示未知，不能依赖最后一个成功步骤自动再发。
5. 对于实际部署，指定独立非生产项目、成本限额、版本、资源与回收要求。只有本机用户能批准开窗。按现场证据核对完整源码、权限、可恢复备份、准备、部署、动态接口、真实登录及授权交换。独立检查公网入口及证书。入口就绪后告诉用户操作步骤与期限，直接在 DSH 收集反馈。未经本人确认不得代填人测结果。
6. 到期或明确申请后，按同一窗口核对入口、路由、临时计算资源、数据、权限和临时身份。分别记录每个资源的基线、动作、采集时间、核验来源和结果。超时、离线或公网入口失效均不能证明所有资源已回收。

## 证据判读

使用 `status`、`work` 和 `diagnose` 区分收件、执行、复核及回收。成功需要任务条件逐项有据。把 Host 观察、DSH 自验、合成验证、真实云端、真人操作分开记录。示例命令见[故障追溯](SETUP.md#故障追溯)。

- 记录投递与工作编号、源码提交、树和清单哈希、命令数、最后核验、附件哈希、授权及超时边界。传递给公共仓库的记录只用合成数据。
- `AGENT_INCOMPLETE` 可以有有效的部分文件和报告。在 `recorded` 且无窗口的情况下，核对副作用和实际差异后可给出负面复核。签收仍需完成的结果。
- `unknown` 保留未知。先用审计账、目标系统和独立观测确定影响范围。缺必要证据时先提高可观测性。禁止通过清库、重置授权或重新部署掩盖原故障。
- CLI 子线程须有独立命令记录、历史回读和主线程最终核验。已关闭空闲子线程与打断运行中任务要分别测试。
