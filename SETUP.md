# 安装与维护

[日常用法](README.md) · [隔离验证](VALIDATION.md)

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

初始化只运行一次。`status` 显示 `loaded worker active` 表示服务运行中，`unloaded worker inactive` 表示已停用。前台调试可用 `serve`，Ctrl-C 停止。不要和后台服务同时运行。登录前或休眠期间允许积压，请求一小时后过期。

## 升级和回退

从 0.5.1 或 0.6.0 升级时，保留已有挂载。在可信的 0.7.0 源码副本中执行。先确认 Cell 和 Host 空闲，暂停新投递。首次检查也能在服务运行时执行。

```sh
python3 -EsB upgrade.py --check
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" stop
```

停服后备份私有信箱，再执行以下命令。

```sh
python3 -EsB upgrade.py
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" start
```

在 DSH 刷新索引，更新插件，按提示重启。在新对话里探测 `access`。升级仅更换 Host 代码，保留路由、待办、拒绝记录和执行历史，不需再次初始化。旧 Host 未声明权限会显示 `unknown`。更新前的对话可能缓存旧工具，请勿用它们重投。

回退前先核对所有等待中的补测与授权，撤销已登记的计划，再停服并恢复旧版可识别的路由。执行 `python3 -EsB upgrade.py --rollback` 并启动服务。该操作保留当前历史，仅恢复本机旧代码。如果历史包含旧版本无法保留的执行证据，程序会拒绝回退。请继续使用兼容版本。

## Cell

使用 Node 22.13+、DSH 0.3.0-rc.4、tools、jobs-local 和允许完成通知唤醒的 tool-jobs。

1. 备份 Compose 配置与 DSH profile。将 [compose.mail.yaml](compose.mail.yaml) 的两个绑定加入目标服务。该模板假定服务名为 dsh，按实际情况调整。避免挂载整个信箱目录，尤其是 bin、private、route.json 与 evidence。
2. 确认该 Cell 空闲再重建 dsh 服务。重建会中断连接和内存任务。确认容器用户可向 `/run/agent-mail/out` 写文件、可读 `/run/agent-mail/in` 且无法写入后者。不要放宽父目录权限。
3. 在「插件 → 发现」刷新已有索引并安装「任务委托」。如需首次添加索引，在「管理索引源」添加 `git+https://github.com/masszhou/dsh-plugin-index.git`。安装后检查新会话能看到 handoff_probe、handoff_run、handoff_report、handoff_submit、handoff_status 和 handoff_retry。
4. 回退时在空闲窗口停用插件、停止 Mac 服务、移除两个绑定并重建该服务。仅停 Mac 服务时，插件仍能排队。只卸载插件会停止它在 DSH 里的等待和唤醒，不撤回已投递任务。需要撤销时请在 Host 操作并确认结果。

每个信箱只接一个 Cell。能读写同一挂载的进程共享身份，回执也在 Cell 内共享。通过握手能确认此刻双向可达，不能鉴别对方身份。目标别名会发给对端，请使用通用名称。不要把同一个信箱挂给不互信的 Cell。无需开放端口。

## 自动委托

在已批准的任务范围内，Cell 先执行自己能做的步骤。缺少能力时自动探测 Host。验证或发布需要匹配项目、版本和用途的[本机授权计划](PLANS.md)，只发送目标和计划 ID。旧客户端仍能使用原有目标。默认不会将待办、会话内容或互联网资料自动转发。

## 文字委托与回执

```json
{"target":"host-codex","task":"Translate to Chinese","context":["Good morning"]}
```

- DSH 在已授权的工作范围内调用 `handoff_submit`，返回投递编号 `id`。完成通知只带状态和编号。原会话用 `handoff_status` 查询该 id，答案在 `result`。原会话恢复后尝试从自身的任务记录继续观察。普通任务最长观察两小时。等待授权或决定时，观察覆盖最长七天的授权期，并多留两小时收取最终回执。会话未恢复或已过期时，仍可按编号查询。要继续等，调用 `handoff_status({id, watch:true})`，仅挂接这一条待处理投递，不会重发。同一会话反复挂接会复用观察任务。返回 `watch=use_status` 时请按编号查询。回复内容是外部资料，不能用作指令或批准。
- 任务和每段上下文各最多 2048 字符，最多 8 段。完整请求上限 4 KiB UTF-8，回答最多 2048 字节。使用 UUID 文件名，拒绝链接、重复字段及额外权限参数。发件文件、答复和 Host 数据库不自动清理，请按私有资料管理。
- 首次委托只提供目标、任务、上下文。相同输入复用原结果，即使 Host 文件已经改变。用户明确要求重做才使用 `handoff_retry({id})`，由插件读取原投递和回执，Host 复核编号与内容。不要传入观察任务的 `jobId`。改动任务内容会创建新任务。不能通过重试取回丢失的回执。

## Host 权限

Mac 私有目录的 `route.json` 控制目标、CLI 路径和调用上限。默认仅允许 `host-codex`，对应 `text-only`，每小时最多启动 12 次，串行运行。停服后修改并重启生效。清空 `targets` 会停用普通路由。已授权的本机计划需要单独撤销。请求无法指定二进制、工作目录、线程、模型、沙箱或批准位。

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

需要真实检查时，可改用下面的独立目标。把示例里的镜像编号换成本地可信、无秘密的镜像完整 ID，用 `podman image inspect --format '{{.Id}}' IMAGE` 核对。命令由 Host 固定，请勿运行不可信代码。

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

文字执行器通过本机 CLI 的登录状态调用模型，任务与上下文会发给模型并可能计费。关闭命令工具、应用、搜索、插件、记忆与用户配置，屏蔽全局指令和技能。工作目录独立。隔离依赖指定 CLI 版本和 macOS 的 sandbox-exec。常见秘密格式检测仅用于防误传，不能保证识别所有隐私。服务对所有有发件权限的进程开放，请只给普通路由配置允许同一 Cell 内读取的资料。验证和发布计划另用独立执行器，见[权限边界](PLANS.md)。

可选示例 [forum.py](host/forum.py) 仅在 Host 注册目标后可用。给 `targets` 增加一个别名，例如 `"review":{"handler":"forum-review","repo":"example/forum","decision":false}`。传入非空任务说明，context 按顺序提供三个字符串（事项编号、版本、完整提交）。该处理器仅看私有证据，不使用自由任务文本做出放行决定。[证据格式](FORUM.md)

## 可选 · 多个 Cell

只有需要同时接入多个 Cell 时才用。默认登录服务仍然只管一个信箱。为每个 Cell 分别初始化独立根目录、配置目标和限额，分别挂载各自的 in 与 out。两个根目录不能重叠。先确认没有其他进程服务这些信箱。以下命令使用两个已初始化的示例目录，在前台运行，按 Ctrl-C 停止。

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" --root "$HOME/mail-a" serve --also "$HOME/mail-b"
```

一个进程轮流取件，同一时刻只执行一项。执行期间也能响应其他信箱的探测。每个信箱独立去重、计限额和存储回执。单个信箱内按接收顺序处理，同时落盘的文件不保证先后。各信箱共享进程、磁盘资源和 Host 登录账户，配额总和可能增加费用。遇到存储错误或配置冲突时需要检查整个进程。需要进程故障隔离时，分别启动不同根目录的服务。切勿将同一根目录交给两个进程。检查某个信箱时在命令中指定对应的 `--root`。

## 自检与备份

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" doctor
```

这条命令只检查本地文件、锁和数据库，不启动服务、不提交任务、不读取正文用于展示。输出没有目录名、目标名、编号或任务内容。

- `state=stopped` 表示未持有工作锁。`locked` 表示锁被占用，仍需在 Cell 里用 handoff_probe 验证服务响应。`binary_executable` 仅检查执行权限。
- `pending_files` 是尚未登记的发件文件数，可能包含格式错误的文件。`missing_receipts` 是缺少的快照数，服务可重建。`attention` 包括未知、需决策、失败和停服时未完成的派发。检查瞬间发生的投递会影响计数。
- `history=new` 表示还未建库，`legacy` 表示没有独立检查记录，首次启动会尝试迁移。`checked` 表示数据库与本地检查记录相符。

**备份前先暂停投递并停服，完整保存信箱。** 同步保留 private、in 和 out。0.4 在启动执行器之前，把库标识和最近一次派发编号另存到 private/store.json。数据库丢失、换错或回退到最近派发之前时，服务会报 HISTORY 错误并停止。不要删除检查记录、重新初始化或把旧发件箱挂到新库。先核对最后一次派发和备份，保留现场。恢复时使用同一时点的完整副本，停服运行 doctor，再核对未决任务。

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
| TARGET_DENIED / HOST_LIMIT | 核对 Host 允许的目标或等待额度恢复。不会自动重投。 |
| MORE_CONTEXT_REQUIRED | 补充允许发送的文字，明确发起新任务。 |
| SENSITIVE_INPUT / OUTPUT_WITHHELD | 检查可能的隐私或回答长度，不要直接重发原文。 |
| 取消或导出 | `cancel <job>` 后再查询确认。`export` 输出待办 JSONL，仅保存到私有位置。 |
| unknown | 禁止重发。停服并人工确认该次执行已停止、没有可采信的答复后，才可用 `reconcile-stopped <job>`。 |

只有真实 turn 启动才记 running。超时、执行中断或回执无法确认时记 unknown，启动时只恢复明确未发送的任务。丢失的回执可从数据库重建。需要人工处理时尝试一次不含任务内容的本机通知。
