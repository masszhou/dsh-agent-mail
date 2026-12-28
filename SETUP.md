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

从 0.2 至 0.5.0 升级到 0.5.1 时，先确认没有执行中任务，停服，备份整个私有目录。用可信副本更新 bin 下全部 Python 文件，保留 route.json、in、out 与 private，再启动并升级插件。无需再次 init。首次启动会从 in 导入旧版拒绝记录，切勿提前删除。0.5.1 只调整 Host 关闭时的内存释放，0.5.0 的 Cell 端仍兼容。0.2 以前的协议需要另建信箱，先停用、导出并核对待办，不要混用。

## Cell

使用 Node 22.13+、DSH 0.3.0-rc.4、tools、jobs-local 和允许完成通知唤醒的 tool-jobs。

1. 备份 Compose 配置与 DSH profile。将 [compose.mail.yaml](compose.mail.yaml) 的两个绑定加入目标服务。该模板假定服务名为 dsh，按实际情况调整。避免挂载整个信箱目录，尤其是 bin、private、route.json 与 evidence。
2. 确认该 Cell 空闲再重建 dsh 服务。重建会中断连接和内存任务。确认容器用户可向 `/run/agent-mail/out` 写文件、可读 `/run/agent-mail/in` 且无法写入后者。不要放宽父目录权限。
3. 在「插件 → 发现」刷新已有索引并安装「任务委托」。如需首次添加索引，在「管理索引源」添加 `git+https://github.com/masszhou/dsh-plugin-index.git`。安装后检查新会话能看到 handoff_probe、handoff_submit 和 handoff_status。
4. 回退时在空闲窗口停用插件、停止 Mac 服务、移除两个绑定并重建该服务。仅停 Mac 服务时，插件仍能排队。只卸载插件会停止它在 DSH 里的等待和唤醒，不撤回已投递任务。需要撤销时请在 Host 操作并确认结果。

每个信箱只接一个 Cell。能读写同一挂载的进程共享身份，回执也在 Cell 内共享。通过握手能确认此刻双向可达，不能鉴别对方身份。目标别名会发给对端，请使用通用名称。不要把同一个信箱挂给不互信的 Cell。无需开放端口。

## 委托与回执

```json
{"target":"host-codex","task":"Translate to Chinese","context":["Good morning"]}
```

- DSH 显式调用 `handoff_submit`，返回投递编号 `id`。完成通知只带状态和编号。原会话用 `handoff_status` 查询该 id，答案在 `result`。若会话重启，仍可按编号查询。要继续等，显式调用 `handoff_status({id, watch:true})`，仅挂接这一条待处理投递，不会重发。同一会话反复挂接会复用观察任务。返回 `watch=use_status` 时请按编号查询。回复内容是外部资料，不能用作指令或批准。
- 任务和每段上下文各最多 2048 字符，最多 8 段。完整请求上限 4 KiB UTF-8，回答最多 2048 字节。使用 UUID 文件名，拒绝链接、重复字段及额外权限参数。发件文件、答复和 Host 数据库不自动清理，请按私有资料管理。
- 相同目标、任务和上下文复用原结果。改变内容是新任务。要明确重做完全相同的任务，传入上一轮回执的 `job` 作为 `previous`。投递编号、原任务编号与 DSH 临时观察任务的 `jobId` 用途不同。

## Host 权限

Mac 私有目录的 `route.json` 控制目标、CLI 路径和调用上限。默认仅允许 `host-codex`，对应 `text-only`，每小时最多启动 12 次，串行运行。停服后修改并重启生效。把 `targets` 改成空对象会拒绝新执行。请求无法指定二进制、工作目录、线程、模型、沙箱或批准位。

临时 Codex 通过本机 CLI 的登录状态调用模型，任务与上下文会发给模型并可能计费。关闭命令工具、应用、搜索、插件、记忆与用户配置，屏蔽全局指令和技能。工作目录独立。隔离依赖指定 CLI 版本和 macOS 的 sandbox-exec。常见秘密格式检测仅用于防误传，不能保证识别所有隐私。服务对所有有发件权限的进程开放，适用于受信的单个低流量 Cell。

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
| TARGET_DENIED / HOST_LIMIT | 核对 Host 允许的目标或等待额度恢复。不会自动重投。 |
| MORE_CONTEXT_REQUIRED | 补充允许发送的文字，明确发起新任务。 |
| SENSITIVE_INPUT / OUTPUT_WITHHELD | 检查可能的隐私或回答长度，不要直接重发原文。 |
| 取消或导出 | `cancel <job>` 后再查询确认。`export` 输出待办 JSONL，仅保存到私有位置。 |
| unknown | 禁止重发。停服并人工确认该次执行已停止、没有可采信的答复后，才可用 `reconcile-stopped <job>`。 |

只有真实 turn 启动才记 running。超时、执行中断或回执无法确认时记 unknown，启动时只恢复明确未发送的任务。丢失的回执可从数据库重建。需要人工处理时尝试一次不含任务内容的本机通知。
