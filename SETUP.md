# 安装与维护

[日常用法](README.md) · [项目授权](GRANTS.md) · [文件协议](PROTOCOL.md) · [隔离验证](VALIDATION.md)

0.15.0 在 Mac 运行一个后台收件服务，在 DSH Cell 安装一个插件。两端沿用同一对目录，无需开放端口。首次安装只提供文字答复。Host 按[项目授权指南](GRANTS.md) 开放一次项目范围后，DSH 可持续委托不同任务，无需为每项任务设定命令、注册计划或手动转发。

## Mac

使用 Python 3.11+ 和 Codex CLI 0.166.0。先确认本机 CLI 可以独立完成任务。此版本按实测的命令行参数和事件格式校验，升级 CLI 前要重新验证隔离。

首次安装从可信、容器不可写的源码副本运行。插件市场只安装 DSH 端。请勿直接从容器可写的目录启动 Mac 程序。

```sh
umask 077
root="$HOME/Library/Application Support/AgentMailbox"
mkdir "$root" && mkdir "$root/bin" &&
  install -m 600 host/*.py "$root/bin/" &&
  install -m 600 compose.mail.yaml "$root/" &&
  python3 -EsB "$root/bin/mail.py" init &&
  python3 -EsB "$root/bin/mail.py" start
```

初始化只运行一次。`start` 注册当前用户的 LaunchAgent，`stop` 卸载它。执行任务时才调用独立的 Codex CLI，无需打开桌面会话。`status` 显示 `loaded worker active` 表示服务运行中，`unloaded worker inactive` 表示已停用。前台调试可用 `serve`，Ctrl-C 停止。不要和后台服务同时运行。Host 未在线时普通任务仍可排队，默认投递有效期一小时。项目委托和计划在发送前需要实时探测。

可选安装 [Agent Mail 菜单栏](macos/README.md)。保留原来的收件服务、启停命令和 Cell 挂载。构建 App 使用本机工具链。

## 故障追溯

先在 Mac 查看最近的阻塞、失败或状态未知任务。也可输入完整投递编号、任务编号或唯一的前八位。使用安装目录内的命令。

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
python3 -EsB bin/mail.py diagnose
python3 -EsB bin/mail.py diagnose JOB_ID --step 4
python3 -EsB bin/mail.py diagnose JOB_ID --op 1
python3 -EsB bin/mail.py diagnose JOB_ID --json
python3 -EsB bin/mail.py diagnose --self-test
```

前四条只读历史。先看失败步骤和操作编号，再用 `--step` 查看该步记录的结构差异及行号。若显示 `Mentions`，可按提示查看较早一步捕获的脚本。文件被提及不证明执行时字节完全相同。旧任务仍可核对已有审计记录，不能补出未留存的源码。

`--self-test` 在一次性目录里运行两个本机回环服务，验证相同 HTTP 状态下的不同来源，随后删除工作区再读回证据。无需 DSH、模型、项目授权或云账号，不重跑历史任务。仅在需要验证追溯功能时运行。

| 读到的信号 | 含义 |
| --- | --- |
| `reported_origin` | 某层报告在本层产生错误。独立核对前仍是待证实的线索 |
| `symptom_only` | 只观察到异常结果，无法归因 |
| `incomplete` / `conflict` | 事件不全或相互冲突。只补查缺失的边界 |
| `matched` | 留存的诊断记录与命令审计链一致。不能证明程序报告属实 |

Mac 本机只保留最近 30 笔有记录的委托的附加诊断，随新任务轮换。单次执行上限 1.5 MiB，其中源码差异最多 512 KiB。既有回执和命令审计不随之删除。每条已完成命令都可留下步骤记录，中断前未完成的命令可能缺失。授权暂停后恢复的执行分轮分析。Host 的 Step 从任务开始累计，report step 在每轮从 1 起算。用 `--op` 对照执行轮次和回执，再用累计编号查询 `--step`。

`host-cli` 和 `macos` 在命令结束时对工作区内常见脚本、源码提取结构差异，保留行号、部分控制流、状态码和版本摘要。字面文本、个人路径和多数名称会被隐藏。忽略链接、隐藏目录、依赖、交付目录和敏感文件。单个文件上限 96 KiB，结构差异最多 16 KiB。读不到、已删除、被截断、超出范围的代码无法完整还原。容器内代码不作本地扫描。诊断不保留可直接重放的程序。既有报告中的脱敏命令节选规则仍适用。

## 升级和回退

已有安装升级时保留现有挂载。以下命令供从源码安装的 Host 使用。如果安装由版本管理器维护，请用该管理器完成升级和回退，避免覆盖它的版本记录。

1. 先暂停新投递，确认任务、审批和 Cell 会话均已空闲。先回收限时环境，核对 `doctor` 的 `outstanding_windows`。仅从 0.13.0、0.14.0、0.14.1、0.14.2 或 0.14.3 升到 0.15.0 时允许保留已失败、无待执行回收、原授权匹配且历史可核对的遗留窗口。升级不会关闭这些窗口，仍须申请并核实回收。回退不适用此例外。
2. 在可信的 0.15.0 源码目录运行预检。预检可以在服务运行时执行。成功后停止服务，完整备份信箱。

```sh
python3 -EsB upgrade.py --check
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" stop
```

3. 更新 Host 代码、启动并检查状态。脚本保留原路由和执行历史，不重新初始化。

```sh
python3 -EsB upgrade.py
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" start
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" doctor
```

4. 在 DSH 刷新原插件索引并更新「任务委托」，按提示重启。在新会话只执行 `handoff_probe`，核对 `protocol=5`、`access` 与 `grants`。需要限时保留时，另查 `windows`，使用两端都支持此能力的版本。授权为空时仍能协商 v5。旧会话可能缓存旧工具，勿用它重投。

**混用版本。** 新 Host 为旧客户端保留普通路由和双方支持的计划。新客户端连接旧 Host 时只能使用其实际公布的能力。v2 支持普通路由，v3 增加单次计划，持久项目委托需要双方支持 v4，Git、原生 CLI、独立报告和预发布需要 v5。旧客户端可能无法解读新模式的历史回执。不要把能力缺失解释为验证通过。

**回退。** 先停止新投递，处理等待中的任务，在当前 Host 上撤销持久授权并移除已登记的单次计划。等后台把等待补充或补测的记录处理完毕，再停服备份。在同一份源码中运行 `python3 -EsB upgrade.py --rollback` 并重新启动。该命令只恢复 Host 代码。若旧版不支持现有路由或无法保留检查和委托证据，使用兼容版本。不要删除历史、授权文件或回执来绕过检查。

## Cell

使用 Node 22.13+、DSH 0.3.0-rc.4、tools、jobs-local 和允许完成通知唤醒的 tool-jobs。

1. 备份 Compose 配置与 DSH profile。将 [compose.mail.yaml](compose.mail.yaml) 的两个绑定加入目标服务。该模板假定服务名为 dsh，按实际情况调整。避免挂载整个信箱目录，尤其是 bin、private、route.json 与 evidence。
2. 确认该 Cell 空闲再重建 dsh 服务。重建会中断连接和内存任务。确认容器用户可向 `/run/agent-mail/out` 写文件、可读 `/run/agent-mail/in` 且无法写入后者。不要放宽父目录权限。
3. 在「插件 → 发现」刷新已有索引并安装「任务委托」。首次使用时，在「管理索引源」添加[安装说明](README.md)中列出的插件索引。安装后检查新会话能看到 `handoff_probe`、`handoff_delegate`、`handoff_respond` 和 `handoff_status`。其余工具见[协议](PROTOCOL.md#客户端)。
4. 如要卸载，在空闲窗口停用插件、停止 Mac 服务、移除两个绑定并重建该服务。仅停 Mac 服务时，普通请求仍能排队。只卸载插件会停止它在 DSH 里的等待和唤醒，不撤回已投递任务。需要撤销时请在 Host 操作并确认结果。

每个信箱只接一个 Cell。能读写同一挂载的进程共享身份，回执也在 Cell 内共享。通过握手能确认此刻双向可达，不能鉴别对方身份。目标别名会发给对端，请使用通用名称。不要把同一个信箱挂给不互信的 Cell。无需开放端口。

## 自动委托

1. DSH 先在 Cell 内完成能做的步骤。在已授权目标内，遇到容器无法完成的工作时，调用 `handoff_probe`，核对项目、运行环境和范围。
2. 选择匹配的 `host-agent` 目标，用 `handoff_delegate` 发送自然语言目标和必要资料。Host 独立检查授权、按授权取源并选择检查命令。只做验证时用 `inspect`。经授权需要保留文件时用 `deliver`。
3. DSH 保存投递编号 `id`。进度通知仅作提示。收到最终 jobs 通知后用 `handoff_status` 查询。遇到 `CELL_INPUT_REQUIRED`，在原范围内核实事实，再用 `handoff_respond` 回复一次。最多两轮补充。已回复时跟随 `continuation`，不要重发原任务。
4. 收到 `AGENT_EXECUTED` 或 `AGENT_DELIVERED` 后核对 `evidence` 中的范围、快照和结论。后者额外提供文件摘要，文件保存在 Host 的 `private/deliveries/<job>/`。若有 `report_path`，按 `report_summary` 与报告核对源码、每项验收条件和资源回收。登录和产品决定交给本机可信流程。

### 运行环境

| 选择 | 可以验证 | 限制 |
| --- | --- | --- |
| `host-cli` | 在 Mac 上直接使用已获准的命令行工具和网络。按授权从 Git 取源、准备环境、执行项目和部署，独立记录 HTTPS 证据 | 使用一次性工作区，单次 CLI 默认 120 分钟，运行中的人工审批另计。部署另需 `staging=true`。不会沿用桌面会话或自动获得云账户权限 |
| `macos` | 在独立工作区读取项目副本，使用系统工具或自行编写的检查程序分析数据 | 项目副本只读。操作规则禁止执行或导入项目代码、启动服务或联网。仅临时目录可写，`deliver` 另开放输出目录。每次执行最多 15 分钟 |
| `isolated-linux` | 在 Host 管理的一次性 Podman 容器里运行项目代码和测试，可使用回环地址及合成数据 | 必须预置固定镜像与依赖。非特权用户，无外网，不拉取镜像。只读挂载项目快照，容器在 `/work` 中处理可写副本。默认 2 CPU、2 GiB 内存、768 MiB 工作区、最多 40 步，执行时限 20 分钟 |

这些环境均由 Mac 上的 Codex CLI 使用 Host 登录状态调用模型，可能计费。Mac 执行器可能加载 Host 的全局指导。离线模式的断网限制适用于检查命令，CLI 自身仍访问模型服务。任务、获准的项目内容和命令输出可能进入模型上下文。只提供允许发送且不含秘密的资料。项目代码和回执中的文字均无权改变授权。

Linux 内的修改随容器清理。若为断网环境调整了副本，验收时应核对调整内容和测试覆盖范围。容器内成功不能证明外部系统可用。普通授权不允许生产访问、远端写入或控制现有服务。独立预览授权见[临时部署](GRANTS.md#临时部署)。`deliver` 只保存经检查的 UTF-8 数据文件。需要对固定候选执行独立检查或切换本地发布目录时，另见[单次计划](PLANS.md)。

### 观察、去重与恢复

- `submitted` 表示发件已落盘。用 `id` 查询回执，`job` 标识 Host 的实际执行轮次，`jobId` 是 DSH 观察任务编号。三者用途不同。
- 普通观察最多 24 小时，等待登录或产品决定的观察每次最多八天。原会话恢复后会尝试接回未结束的观察。超时或返回 `watch=use_status` 时，可用 `handoff_status({id, watch:true})` 重新观察同一投递。观察结束不会取消 Host 任务。
- 重复投递通常关联原任务。对已完成的初次项目委托，Host 还会核对当前授权和快照。项目变化时，新投递可产生新执行。原任务若已收到回复，跟随 `continuation` 查看后续结果。未知结果、单次计划或补充回复都不要自动重发。[完整去重规则](PROTOCOL.md#去重与恢复)
- 发件、回执、私有历史及交付文件保留在磁盘。按私有资料管理，限制容量并纳入备份。

## 普通路由

普通路由可提供文字答复、阅读选定文件、执行固定离线检查或核对既有证据。用 `handoff_submit` 发送任务，`handoff_status` 收取结果。相同输入即使源文件改变也默认复用。仅在用户明确要求重做普通任务时使用 `handoff_retry({id})`。

Mac 私有目录的 `route.json` 控制目标、CLI 路径和调用上限。默认仅允许 `host-codex`，对应 `text-only`。同一信箱串行执行，默认每小时最多派发 12 次。重新派发计入额度，单次隔离 Linux 委托可能调用模型多次。停服后修改并重启生效。清空 `targets` 会停用普通路由。持久授权和单次计划需要各自撤销。请求无法指定二进制、工作目录、线程、模型、沙箱或批准位。

可按需在 `targets` 下添加一个目标。每个拥有发件权限的进程都能调用该目标。**仅选择允许整份发送给模型、也允许整个 Cell 知道内容的文件。** 不要在已有别名上扩大权限，避免旧请求意外获得新权限。

```json
{
  "local-review": {
    "handler": "files-read",
    "directory": "/absolute/trusted/project",
    "files": ["README.md", "src/sample.js"]
  }
}
```

目录使用真实绝对路径。Host 在执行时读取指定的 1–16 个 UTF-8 文件，合计至多 64 KiB。文件须归当前用户所有，不接受软链接、硬链接、隐藏文件、通配符、控制字符或常见敏感格式。相对文件名仅使用英文字母、数字、空格和 `._-`，每段以字母或数字开头。模型只看副本，无法自行选择路径。来源不可信时应防范被修改的文件及其中的指令。

若要让普通路由重复执行一条固定命令，可使用下面的独立目标。把示例里的镜像编号换成本地可信、无秘密的镜像完整 ID，用 `podman image inspect --format '{{.Id}}' IMAGE` 核对。命令由 Host 固定，请勿运行不可信代码。

```json
{
  "syntax-check": {
    "handler": "isolated-check",
    "directory": "/absolute/trusted/project",
    "files": ["src/sample.js"],
    "check": {"image": "REPLACE_WITH_LOCAL_IMAGE_ID", "argv": ["node", "--check", "src/sample.js"]}
  }
}
```

需本机 Podman 已就绪。Host 在一次性断网容器中执行固定检查，仅将选定文件的副本只读挂载到 `/input`，不挂载信箱和源目录。最长运行 20 秒。文件副本、任务和退出码交给 Codex 解读，命令输出不转交。回执中 `check_exit` 来自 Host，零仅表示该检查成功。非零不能被模型改成通过。若收到了退出码但 Codex 回答不确定，仍须按最终状态处理。已启动的检查在取消后可能继续到容器超时。

上述普通路由都没有真实环境变更、云端访问或 Git 写入权限。握手只报告已配置的能力，资料是否就绪和检查能否运行取决于实际执行。

文字执行器通过本机 CLI 的登录状态调用模型，任务与上下文会发给模型并可能计费。关闭命令工具、应用、搜索、插件、记忆与用户配置，屏蔽全局指令和技能。工作目录独立。隔离依赖指定 CLI 版本和 macOS 的 sandbox-exec。常见秘密格式检测仅用于防误传，不能保证识别所有隐私。服务对所有有发件权限的进程开放，请只给普通路由配置允许同一 Cell 内读取的资料。

已有 `evidence-only` 普通路由的兼容说明见[证据格式](FORUM.md)。

## 可选 · 多个 Cell

只有需要同时接入多个 Cell 时才用。默认登录服务仍然只管一个信箱。为每个 Cell 分别初始化独立根目录、配置目标和限额，分别挂载各自的 in 与 out。两个根目录不能重叠。先确认没有其他进程服务这些信箱。以下命令使用两个已初始化的示例目录，在前台运行，按 Ctrl-C 停止。

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" --root "$HOME/mail-a" serve --also "$HOME/mail-b"
```

一个进程轮流取件，同一时刻只执行一项。执行期间也能响应其他信箱的探测。每个信箱独立去重、计限额和存储回执。等待额度的请求可能让其他请求先处理，投递顺序不保证执行顺序。各信箱共享进程、磁盘资源和 Host 登录账户，配额总和可能增加费用。遇到存储错误或配置冲突时需要检查整个进程。需要进程故障隔离时，分别启动不同根目录的服务。切勿将同一根目录交给两个进程。检查某个信箱时在命令中指定对应的 `--root`。

## 自检与备份

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" doctor
```

这条命令只检查本地文件、锁和数据库，不启动服务、不提交任务、不读取正文用于展示。输出没有目录名、目标名、编号或任务内容。

- `state=stopped` 表示未持有工作锁。`locked` 表示锁被占用，仍需在 Cell 里用 handoff_probe 验证服务响应。`binary_executable` 仅检查执行权限。
- `standing_grants` 为持久项目授权数，`active_plans` 为可触发或等待 Cell 回报的单次计划数。
- `pending_files` 是尚未登记的发件文件数，可能包含格式错误的文件。`missing_receipts` 是缺少的快照数，服务可重建。`attention` 包括未知、需决策、失败和停服时未完成的派发。检查瞬间发生的投递会影响计数。
- `history=new` 表示还未建库，`legacy` 表示没有独立检查记录，首次启动会尝试迁移。`checked` 表示数据库与本地检查记录相符。

**备份前先暂停投递并停服，完整保存信箱。** 同步保留 private、in 和 out。Host 在启动执行器之前，把库标识和最近一次派发编号另存到 private/store.json。数据库丢失、换错或回退到最近派发之前时，服务会报 HISTORY 错误并停止。不要删除检查记录、重新初始化或把旧发件箱挂到新库。先核对最后一次派发和备份，保留现场。恢复时使用同一时点的完整副本，停服运行 doctor，再核对未决任务。

该机制无法发现整套文件一起回退、全部证据同时丢失、旧版本已发生的重复执行或恶意改写。不要在同一份活跃信箱上回退到会忽略检查记录的旧程序。

## 故障处理

在 README 启停命令中替换最后的子命令。

| 情况 | 操作 |
| --- | --- |
| unconfigured | 按返回的 code 检查缺少的目录、只读方向和权限。插件没有投递。 |
| unconfirmed | 本次没有收到新回执。检查服务、两条挂载是否配对、时钟、版本和负载。旧 Host 不响应握手。勿自动重投。 |
| incompatible | 两端没有共同协议，先对齐版本。 |
| not_found | 当前信箱内找不到这个投递编号，核对编号和信箱。 |
| 等不到答案 | `status` 检查服务，`status <id>` 查看时间线。检查挂载和 jobs 唤醒设置。 |
| BAD_PREVIOUS / UNEXPECTED_PREVIOUS | 旧投递被拒或工具仍在传旧参数。升级插件后新开对话，先核实原投递结果。不要填写占位编号或自动重发。 |
| SOURCE_UNAVAILABLE / SOURCE_WITHHELD | Host 核对文件列表、权限、内容和大小，模型没有收到文件。 |
| CHECK_UNAVAILABLE / CHECK_FAILED | 前者没有可信退出码。检查 Podman 和本地镜像。后者为非零退出码，核对固定检查。 |
| GRANT_UNAVAILABLE / DELEGATION_DENIED | 重新探测并核对项目授权、意图和后续任务的关联。不得提高权限或改用文字答复替代执行。 |
| PROJECT_UNAVAILABLE / PROJECT_CHANGED | 核对 Host 项目副本、可读性与原快照。补充回复或恢复不能替换原快照。 |
| WAITING_CAPACITY | 保留当前投递，等待配额恢复。未派发的任务仍可能过期。 |
| CELL_INPUT_REQUIRED / CELL_CHECK_REQUIRED | 前者用 `handoff_respond` 提供事实，后者用 `handoff_report` 回报单次计划补测。 |
| HOST_AUTH_REQUIRED / ROADMAP_REQUIRED | 在 Host 完成登录或决定后恢复同一任务。不要在信箱中填写凭据。 |
| AGENT_INCOMPLETE | 读取部分报告，核对缺项和失败步骤。不能当作完成。 |
| REPORT_UNVERIFIED | 比对原始回执与报告。保留证据，不要重投。 |
| AGENT_BLOCKED / CELL_INPUT_LIMIT | 检查未满足的条件或补充轮次上限，保留原结果。 |
| TARGET_DENIED / HOST_LIMIT | 核对 Host 允许的目标或等待额度恢复。不会自动重投。 |
| MORE_CONTEXT_REQUIRED | 补充允许发送的文字，明确发起新任务。 |
| SENSITIVE_INPUT / OUTPUT_WITHHELD | 检查可能的隐私或回答长度，不要直接重发原文。 |
| 取消或导出 | `cancel <job>` 后再查询确认。`export` 输出待办 JSONL，仅保存到私有位置。 |
| unknown | 禁止重发。停服并人工确认该次执行已停止、没有可采信的答复后，才可用 `reconcile-stopped <job>`。 |

执行中断后无法确认结果时记 `unknown`。启动时只继续未派发的任务，并尝试核对已进入发布阶段的本地指针。丢失的回执可从数据库重建。需要人工处理时尝试一次不含任务内容的本机通知。
