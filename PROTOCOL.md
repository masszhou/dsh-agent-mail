# Agent Mail 文件协议

0.8.0 使用 **v4 发现能力，v2 投递任务和回执**。Cell 可以在 Host 已授权的项目内用自然语言委托不同任务。Host 选择项目副本、运行环境和权限。协议只依赖共享目录，当前组合是 Linux Cell 和 macOS Host。

## 客户端

Node 22.13+ 可直接导入 `dsh-agent-mail/mailbox`。下例只探测，不投递任务或调用模型。

```js
import { mailbox } from 'dsh-agent-mail/mailbox'
const box = mailbox('/run/agent-mail', { requireReadOnlyInbox: true })
const peer = await box.probe({})
console.log(peer.state, peer.protocol, peer.access, peer.grants)
```

| 用途 | DSH 工具 | Node 客户端 |
| --- | --- | --- |
| 查能力 | `handoff_probe` | `box.probe({})` |
| 委托项目内的工作 | `handoff_delegate` | `box.delegate({target, grant, intent, task, context})` |
| 补充 Host 所需事实 | `handoff_respond` | `box.respond({id, reply})` |
| 收取结果 | `handoff_status` | `box.status({id})` |
| 触发可选的单次计划 | `handoff_run` | `box.run({target, plan})` |
| 回报计划要求的补测 | `handoff_report` | `box.report({id, outcome})` |
| 使用普通路由 | `handoff_submit` | `box.submit({target, task, context})` |
| 明确重做普通任务 | `handoff_retry` | `box.retry({id})` |

DSH 适配器使用 jobs 通知原会话。独立客户端自行保存投递编号、轮询和处理超时。[Python 示例](examples/mailbox_peer.py) 仅演示 v2 普通路由，需要 Python 3.11+。项目委托使用 0.8.0 的 Node 客户端或 DSH 插件。

## 文件与信任

- Cell 写 `out/`，只读 `in/`。Host 独占 `in/` 的写权限及私有数据库、项目、授权和产物。任何可写发件箱的进程都能触发该信箱开放的能力。不同信任域必须分开信箱。协议不提供会话鉴权、签名或点对点加密。
- 在目标目录创建私有临时文件，写入 UTF-8 JSON 并刷新后原子改名。仅使用普通文件，禁止链接或重复键。每次新投递生成全新的小写 UUIDv4。时间用整秒 UTC。
- 任务说明、项目内容、工具输出和回执摘要均按不可信数据处理。不得传送秘密、凭据、个人资料或要求提权的操作指令。模型和同信箱的其他进程可能看到提交的内容。

## 握手

发 `out/hello-<id>.json`，只认本次随机 id 对应的 `in/hello-<id>.json`。示例时间须换为当前时间。

```json
{"hello":1,"id":"00000000-0000-4000-8000-000000000001","versions":[2,3,4],"created_at":"2030-01-01T10:00:00Z"}
```

```json
{"hello":1,"id":"00000000-0000-4000-8000-000000000001","selected":4,"busy":false,"targets":["host-codex"],"access":["text-only"],"grants":[],"max_request_bytes":4096,"max_result_bytes":2048,"ttl_seconds":3600}
```

版本列表含 1–8 个 1–255 的整数，必须包含 2 以声明支持任务信封。0.8.0 Host 选择双方支持的最高发现版本。无共同版本时只回 `hello`、`id`、`busy` 和 `selected=0`。Node 客户端把 `selected` 显示为 `protocol`。

| 版本 | 能发现的能力 |
| --- | --- |
| 2 | 普通目标。已知模式有 `text-only`、`files-read`、`isolated-check`、`evidence-only`。旧 Host 未声明权限时客户端标记为 `unknown` |
| 3 | 增加单次计划 `plans` 和模式 `host-verify`、`host-release`。0.7 Host 没有可用计划时可能选择 2 |
| 4 | 增加持久项目授权 `grants` 和模式 `host-agent`。0.8 Host 即使尚未授权也返回 4 和空数组 |

`access` 与 `targets` 按下标对应。探测不公开路径、文件列表、命令、授权说明、镜像 ID 或凭据。`busy` 仅反映采样时状态。`reachable` 只证明信箱双向可达，无法判断模型登录、镜像或项目是否可用。

探测请求最多 512 字节，时差小于 60 秒。Node 客户端默认等约 3.5 秒，结束时移除请求。Host 最多同时保留 32 份回复，约 60 秒后过期，重启可能延长。

## 项目委托

每项授权公开 `target`、`id`、`project`、`scope`、`runtime`，可选 `input=cell` 和 `share=cell` 分别表示接收 Cell 候选和允许文件回传。授权 ID 是 64 个小写十六进制字符，用来核对当前授权，不能鉴别发送者。一个授权可接受不同目标，无需逐题登记。撤销或更换授权后，旧 ID 不能启动新执行。

- 匹配项目和运行环境 `macos` 或 `isolated-linux`。意图 `inspect` 只需要检查结果。`deliver` 还要求 Host 保存本地数据文件，只允许使用 `scope=deliver` 的授权。该授权也能执行 `inspect`。[授权边界](GRANTS.md)
- 客户端委托和补充时均重新探测。未找到符合条件的授权时不投递，不改用文字路由冒充实际执行。
- 初次信封的 `task` 编码为 `delegate:<grant>:<intent>`。自然语言目标放在 `context[0]`，随后是至多 7 段补充资料。调用工具时直接填写自然语言 `task` 和 `context`，无补充资料时填 `[]`。
- 对 `input=cell`，用 UTF-8 JSON 对象将脱敏的相对文件名映射到文件文本，原子写入 `out/bundle-<hash>.json`。原始字节的 SHA-256 小写十六进制摘要就是 `hash`，工具里传 `bundle`。初次信封改为 `delegate:<grant>:<intent>:<hash>`，相关补问和完成证据都含原 `bundle`。保留文件至全部复核结束。其他授权省略 `bundle`，严格模式可传空字符串。
- Host 需要 Cell 补充事实时返回 `blocked / CELL_INPUT_REQUIRED`。读取 `cell_request`，只对原目标提供实际证据。工具参数 `id` 是当前投递编号，客户端把它转换为 `respond:<grant>:<parent_job>`，信封 `context` 仅含一段回复。每次提问只接受一次有效回复，最多两轮。沿用原意图、授权及快照，项目变化时停止。
- 原投递更新为 `CELL_RESPONDED`，`continuation` 指向后续投递。查看后续结果，不再回复同一提问。若原会话缺少观察任务，可用 `handoff_status({id: continuation, watch: true})`。
- 完成码 `AGENT_EXECUTED` 对应检查，`AGENT_DELIVERED` 对应本地交付。客户端将结构化结果解析为 `evidence`，包含 `target`、`grant`、`project`、`intent`、`runtime`、`snapshot`、`commands`、`trace`、`summary`。交付另有 `artifact` 摘要。补充请求使用同样的基本字段。摘要文字最多 1100 个 UTF-8 字节。
- 隔离 Linux 的成功与追问证据含 `cleanup=removed`，由 Host 核实容器销毁后写入。仅允许回传的交付带有 `returned`，对应 `in/delivery-<job>.json` 的原始字节 SHA-256。Node 客户端读回并复核后给出 `returned_path`。文件缺失或不一致返回 `RETURN_UNVERIFIED`，禁止重发。收件方必须把文件内容当作不可信文本。
- `commands` 记录命令数量，`trace` 是执行记录摘要。完成时 `check_exit=0` 表示执行器观察到最后的验证成功。Host 自主选择检查，早期尝试可能失败。发件方仍须核对范围、项目快照和未覆盖的验收条件。文件本体留在 Host。

## 可选的单次计划

计划用于已固定版本的独立验收或本地发布。[单次计划说明](PLANS.md) 包含适用范围和恢复方法。

- `plans` 只列出可触发或等待 Cell 回报的有效计划。字段为 `target`、`id`、`project`、`revision`、`cell_check`、`expires_at`。
- 客户端重新探测后发送 `run:<plan>` 或 `report:<parent_job>:<plan>:<outcome>`，信封 `context` 为空。`outcome` 只允许 `passed` 或 `failed`。
- `CELL_CHECK_REQUIRED` 要求 Cell 按已知别名补测一次。回报后，原投递更新为 `CELL_REPORTED`，跟随 `continuation`。Cell 的报告不能代替 Host 检查。
- `HOST_VERIFIED`、`PROMOTED`、`ALREADY_PROMOTED` 要求独立检查 `check_exit=0`，并返回 `target`、`plan`、`project`、`revision`、`artifact`。计划不接受第二轮执行。

## v2 任务与回执

发 `out/<id>.json`。下例为普通文字路由。顶层字段固定，只有普通任务重做时可额外携带 `previous`。

```json
{"v":2,"id":"00000000-0000-4000-8000-000000000002","target":"host-codex","task":"Translate to Chinese","context":["Good morning"],"created_at":"2030-01-01T10:00:00Z","expires_at":"2030-01-01T11:00:00Z"}
```

`target` 匹配 `^[a-z][a-z0-9-]{0,47}$`。信封内 `task` 和每段 `context` 是非空文字，最多 2048 个 Unicode 码点。`context` 最多 8 段。先将 CRLF 转成 LF，拒绝孤立 CR、除 LF 与 Tab 以外的 C0 控制字符、DEL、C1 控制字符、BOM、双向覆盖与隔离控制符及未配对代理项。整个请求最多 4096 字节，有效期大于 0 且不超过 3600 秒。尚未来到创建时间时等待后续扫描，无法解析的文件不保证回执。

先查 `in/<id>.reject`。它优先于普通回执，格式为 `{"id":"…","code":"BAD_PREVIOUS"}`。其他原因有 `SENSITIVE_INPUT` 和 `ID_CONFLICT`。拒绝记录持久化。编号冲突不会撤销原任务。

再读 `in/<id>.json` 的最新快照，按投递编号保存递增的 `seq`。`job` 标识实际执行的轮次，多次投递可能共用。`next` 为 `host`、`dsh` 或 `none`。可选的 `result` 最多 2048 个 UTF-8 字节。`mode` 与 `check_exit` 来自 Host 历史，不能从摘要推断。退出码范围为 0–124。

```json
{"v":2,"id":"00000000-0000-4000-8000-000000000002","job":"00000000-0000-4000-8000-000000000002","seq":4,"state":"completed","code":"ANSWER","next":"none","updated_at":"2030-01-01T10:00:10Z","result":"早上好"}
```

| 状态 | 处理 |
| --- | --- |
| `submitted` | 客户端已落盘，尚未证明 Host 接收 |
| `accepted`、`dispatching`、`running` | 已接收、准备调用、执行中。继续等待 |
| `completed` | 核对模式、完成码和证据。`ANSWER` 只表示收到答复 |
| `blocked` | 按上文处理提问或跟随后续投递。其余情况核对原因，停止等待 |
| `needs_decision` | `HOST_AUTH_REQUIRED` 或 `ROADMAP_REQUIRED` 由 Host 本地处理，保留原投递 |
| `unknown` | 可能已经执行。Host 核实前禁止重发 |
| `rejected`、`expired`、`failed`、`cancelled` | 核对 `code` 和 `next`，不自动重发 |

## 去重与恢复

1. 同一投递编号只能对应一份信封。新编号且 `target`、信封 `task`、`context` 相同，通常关联最近一轮。改变输入视为另一项任务。请勿修改文字绕过去重。
2. 已完成的初次项目委托只有在授权仍匹配且当前项目快照与上次一致时才复用。项目内容变化后，新投递需要重新执行。此规则不重跑补充回复、已中断或结果未知的任务。Host 沿已回答的补充链核对最新终态。若首次仅因输入缺失而未派发，输入恢复后可提交新编号。重复的初次投递若收到 `CELL_RESPONDED`，应跟随后续投递。
3. 单次计划、项目委托及其后续回复都禁止 `previous`。普通路由即使源文件改变也默认复用。只有明确要求重做已结束且无需核对的普通任务时，才用新编号并将上一轮 `job` 作为 `previous`。同一 `previous` 的重复投递合并。
4. Host 先持久化 `dispatching` 再启动执行器。中断后继续处理未派发的 `accepted`，已进入执行阶段的任务须有独立证据才能确认结果。不要因观察超时、服务重启或回执暂缺而重新委托。跨机器传输无法保证恰好执行一次。
