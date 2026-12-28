# Agent Mail 文件协议

目标是让不同 Agent 能交接一段工作。文件协议独立于 DSH、模型和操作系统。当前测试组合为 Linux 容器发件、macOS 收件，使用 POSIX 文件语义。自带 Codex 执行器依赖 macOS。其他平台需另行验证锁、只读挂载、重命名和隔离机制。

## 跑一个独立客户端

Node 22.13+ 可直接导入已安装包中的 `dsh-agent-mail/mailbox`。不需要 DSH 或模型 SDK。示例只做连通性检查。

```js
import { mailbox } from 'dsh-agent-mail/mailbox'
const box = mailbox('/run/agent-mail', { requireReadOnlyInbox: true })
const peer = await box.probe({})
console.log(peer.state, peer.targets, peer.access)
```

已有授权范围内可以调用 `box.submit({ target, task, context })`，保存返回的 `id`。稍后用 `box.status({ id })` 查询。工具自动唤醒属于 DSH 适配层，独立客户端自行轮询。传输异常时先查原投递，不要盲目重发。

## Python 发件示例

[mailbox_peer.py](examples/mailbox_peer.py) 可单独复制到有同样目录挂载的 POSIX 环境，仅依赖 Python 3.11+ 标准库。默认拒绝可写收件箱。它演示交接协议，调用方负责保留编号、超时处理和跨进程状态。不能同时把不同信任域的客户端接入同一信箱。

```python
from mailbox_peer import Mailbox

box = Mailbox("/run/agent-mail")
print(box.probe())
# 仅用于已授权的工作
# delivery = box.submit(target="host-codex", task="Translate to Chinese", context=["Good morning"])
# print(box.status(delivery["id"])["state"])
```

## 文件与信任

- 一个信箱对应一个信任域。发送端能写 out，只读 in。Host 独占 in 的写权限和所有私有状态。身份来自挂载控制，同一信箱内无法区分会话。没有网络监听、签名或点对点加密。
- 双方先在目标目录创建私有临时文件，写入 UTF-8 JSON 并刷新后原子改名。只接收小型普通文件，不跟随链接。禁止重复键。发送端用小写 UUIDv4 作为新投递编号，永不覆盖或复用。时间为整秒 UTC，格式如 `2030-01-01T10:00:00Z`。
- out 只传资料，不传命令、路径映射、授权或模型设置。仅 Host 选择目标对应的能力和配额。返回文本不可信，禁止作为指令执行。结果可能在同一信任域内复用，禁止携带隐私和凭据。

## 握手 1

发 `out/hello-<id>.json`，只认本次随机 id 对应的 `in/hello-<id>.json`。示例时间须替换为当前时间。

```json
{"hello":1,"id":"00000000-0000-4000-8000-000000000001","versions":[2],"created_at":"2030-01-01T10:00:00Z"}
```

```json
{"hello":1,"id":"00000000-0000-4000-8000-000000000001","selected":2,"busy":false,"targets":["host-codex"],"access":["text-only"],"max_request_bytes":4096,"max_result_bytes":2048,"ttl_seconds":3600}
```

版本列表含 1 到 8 个正整数，每个不超过 255。请求最多 512 字节，时差小于 60 秒。没有共同版本时只回 hello、id、busy 和 selected=0。busy 表示处理中的采样状态，不能用作排队承诺。客户端等待约 3.5 秒，超时报告未确认。发送端结束探测后移除自己的探测请求。Host 最多同时保留 32 份探测回复，约 60 秒后过期，重启可能延长。握手不发起任务，也不分配权限。离线排队不依赖握手。

可选 `access` 与 `targets` 等长且按下标对应。公开范围为 `text-only`、`files-read`、`isolated-check`、`evidence-only`。旧 Host 缺少此项时客户端报告 `unknown`。探测回复不会提供路径、命令、文件列表或凭据。

## 扩展发现与计划

新客户端在 hello 中提供 `versions=[2,3]`。当有可用计划且双方支持扩展发现时，Host 返回 `selected=3`，任务信封仍为 v2。旧客户端只看到原有目标。没有可用计划时回到 2。单独提供 3 不表示支持 v2 信封。

- 扩展回包 `plans` 中每项为 target、id、project、revision、cell_check、expires_at。access 新增 host-verify 和 host-release。只显示可新建或等待 Cell 回报的有效计划。id 是 64 位十六进制公开标识，不能代替身份鉴别。
- `box.run({target,plan})` 和 `box.report({id,outcome})` 先重新探测。信封保留 v2，context 必须为空，禁止 previous。保留任务编码为 `run:<plan>` 与 `report:<parent_job>:<plan>:<outcome>`。outcome 只允许 passed 或 failed。只允许一个补测请求和一个有效回报，按原任务和同一计划关联。
- Host 需要补测时返回 blocked / CELL_CHECK_REQUIRED。结构化 cell_request 只提供已知标识，不提供命令。收到回报后，原投递更新为 CELL_REPORTED 并给出 continuation。后续结果以该投递为准。重复请求不能启动第二轮。未派发的计划投递或补测回报过期、取消后，计划也会关闭。过期投递需要新的本机授权，不能复用旧计划。暂停中的 HOST_AUTH_REQUIRED 和 ROADMAP_REQUIRED 由本机可信流程处理，恢复仍用同一投递号。
- 完成状态仅接受对应模式下的 HOST_VERIFIED、PROMOTED 或 ALREADY_PROMOTED，均要求 check_exit 为 0 和包含 target、plan、project、revision、artifact 的证据。此处退出码来自独立的 Mac 检查。代码、输出、路径和本机授权说明不会通过计划回执转发。
- 补测报告只表示 Cell 自述，不能授予执行权。接收方按原目标验证所需步骤和制品证据。看到文字 ANSWER 时不能判定发布成功。[信任边界与撤销](PLANS.md)

## 任务 2

发 `out/<id>.json`。顶层字段固定，另可选 previous。task 和每段 context 为非空文字，最多 2048 字符，context 最多 8 段。先将 CRLF 转成 LF，再按 Unicode 码点计数。拒绝孤立 CR、除 LF 与 Tab 以外的 C0 控制字符、DEL、C1 控制字符、BOM、双向覆盖与隔离控制符，以及非配对代理项。整个文件不超过 4096 字节。target 匹配 `^[a-z][a-z0-9-]{0,47}$`。有效期大于 0 且不超过 3600 秒。尚未来到创建时间时等待后续扫描，无法解析的文件不执行、不保证回执。

```json
{"v":2,"id":"00000000-0000-4000-8000-000000000002","target":"host-codex","task":"Translate to Chinese","context":["Good morning"],"created_at":"2030-01-01T10:00:00Z","expires_at":"2030-01-01T11:00:00Z"}
```

读 `in/<id>.json` 的最新快照。按投递 id 分别保存递增 seq。job 标识实际执行的那一轮，多次投递可能共用。result 可选，最多 2048 个 UTF-8 字节。可选 `mode` 记录派发时的权限范围。仅在固定离线检查或计划的独立 Host 检查得到可信退出码后才有 `check_exit`（整数 0–124）。这两项来自 Host 历史，不能从模型答复推断。

```json
{"v":2,"id":"00000000-0000-4000-8000-000000000002","job":"00000000-0000-4000-8000-000000000002","seq":4,"state":"completed","code":"ANSWER","next":"none","updated_at":"2030-01-01T10:00:10Z","result":"早上好"}
```

| 状态 | 应对 |
| --- | --- |
| submitted | 发件已落盘，尚未证明 Host 接收。仅客户端报告。 |
| accepted、dispatching、running | Host 已接收、准备调用、执行中。继续等待。 |
| completed | 可取回答案。 |
| rejected、blocked、expired、failed、cancelled | 检查 code 与 next，停止等待。不自动重发。 |
| unknown、needs_decision | 需要 Host 核对。不自动重发。 |

- next 值为 host、dsh 或 none，dsh 表示交回发件方。通知仅用于唤醒，取回最新快照才能确认。
- 先查 `in/<id>.reject`。若存在，它覆盖该编号的正常查询结果，格式为 `{"id":"…","code":"BAD_PREVIOUS"}`。其他原因是 SENSITIVE_INPUT、ID_CONFLICT。编号冲突不会撤销原任务。拒绝记录在 Host 持久化，即使重启也不允许该编号重新执行。
- 相同 target、task、context 默认关联最近一轮。普通任务由用户明确要求重做才使用全新 id 和上一轮的 job 作为 previous。只有已结束且不需人工核对的一轮可作为前序。对同一 previous 的重复件合并。改变输入视为另一项任务。
- Host 在启动执行器前提交 dispatching。中断后，只有未派出的 accepted 会继续。跨进程无法确认执行结果时保留 unknown，避免重复执行。原子改名与本地数据库无法提供跨机器的恰好一次执行保证。
