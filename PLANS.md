# 可选的单次计划

日常工作使用[持久项目授权](GRANTS.md)。DSH 用 `handoff_delegate` 提交自然语言目标，Mac 上的 `host-cli` 可以直接运行授权工具、获取 Git 副本、执行测试和准备临时部署。需要保留文本制品时选已授权的 `deliver`。这些任务都不需要单次计划。

## 何时使用单次计划

当可信构建流程已经选定文件、版本和独立检查，并要求按原始字节验收或切换本地发布目录时，使用单次计划。计划有独立的 Mac 执行器。项目授权中的 `runtime`、Git 输入、`report`、`staging` 和 `remote` 不能用作计划字段。临时部署已经回收、`steps-v1` 校验通过或返回了文件，都不会触发发布。带 `partial=true` 的报告不能用于放行。

Host 决定哪些候选可以触发。每份计划绑定一个版本、一个动作和一组确定的文件。**任何能写发件箱的进程都可能触发已开放的计划。** 不要向 Cell 挂载 Host 控制目录、授权入口、制品源、发布目录、容器控制套接字或凭据。不同信任域要分开信箱。

- `host-verify` 运行本地检查，不切换发布目录。
- `host-release` 通过检查后，发布原先批准的文件到本机专用目录。只支持这一种发布动作。没有远程部署、服务重启、任意 Shell 或生产密钥接口。
- `cell_check` 可要求 Cell 先完成指定的本地检查。Cell 报告失败会终止流程，报告成功只表示 Cell 自述通过。Host 仍须独立检查所有放行条件。需要可信的跨平台证明时，必须由可信构建系统提供独立证据。

## 发现和执行

0.11.0 客户端通过 v5 同时发现项目授权和单次计划。v3、v4 客户端仍可使用单次计划，v2 客户端仅发现普通目标。任务和回执均使用 v2 信封。[协议详情](PROTOCOL.md#可选的单次计划)

1. 在 `handoff_probe` 返回的 `plans` 中匹配项目、版本和用途。若只需检查，不能选择 `host-release`。没有合适的计划时保留原目标，说明缺少的条件。
2. `handoff_run` 只发送对应的目标和计划 ID。需要 Cell 补测时，`handoff_status` 返回 `CELL_CHECK_REQUIRED`。核对测试别名并实际检查后，用 `handoff_report` 回报一次 `passed` 或 `failed`。项目委托中的 `handoff_respond` 不适用于这里。
3. 原任务变为 `CELL_REPORTED` 后，跟随 `continuation` 获取后续结果。重复投递可能关联原任务，不能触发第二轮。未派发的计划或补测回报过期、取消后，须由 Host 重新核对授权。不要调用 `handoff_retry`。
4. 核对 `HOST_VERIFIED`、`PROMOTED` 或 `ALREADY_PROMOTED`，以及版本、制品摘要和独立检查的 `check_exit=0`。收到 `ANSWER` 或 `AGENT_DELIVERED` 不能证明已切换发布目录。

## 用临时目录演练

在可信源码副本运行。下列命令只初始化演练环境和授权，最后一行启动前台服务。不要给正式 Cell 更换挂载。需要自动演练时，直接使用[验证命令](VALIDATION.md#自动分工与本地发布)。

```sh
umask 077
demo=$(mktemp -d /private/tmp/mail-example.XXXXXXXX)
python3 -EsB host/mail.py --root "$demo/mail" init
python3 -EsB examples/local_release.py "$demo"
python3 -EsB host/mail.py --root "$demo/mail" authorize sample
python3 -EsB host/mail.py --root "$demo/mail" plans
python3 -EsB host/mail.py --root "$demo/mail" serve
```

演练脚本生成一份 CSV 和一个 Mac 检查脚本。使用独立客户端或测试 Cell 连接演练信箱，按上述流程检查。结束后按 Ctrl-C 停止前台服务。

## 由可信构建流程登记候选

可信的 Host 发布控制程序在信箱的 `private/approvals/NAME.json` 写入独立审查过的清单。目录权限 0700，文件权限 0600。NAME 用小写字母开头，可含数字和连字符。禁止从 Cell 或项目目录自动复制清单、指令或检查脚本。授权文件格式可参考 [local_release.py](examples/local_release.py)。业务逻辑留在 Host。

| 字段 | 约束 |
|---|---|
| target、project | 公开的目标和项目别名，不能含本机信息。目标不可与普通路由或持久项目授权重名 |
| revision | 可选，由可信构建方绑定的完整 40 或 64 位小写十六进制版本号。省略时使用文件摘要清单的 SHA-256。Host 按文件摘要验证字节，不访问 Git 服务证明提交来源 |
| source、files | Host 私有来源目录的真实绝对路径，以及相对文件名到 SHA-256 的映射。禁止链接、隐藏文件和项目指令文件。1–16 个文件，总计最多 16 MiB，文本最多 1 MiB |
| artifacts、opaque | artifacts 列出核验或发布的文件。可选 opaque 列出其中不交给 CLI 的文件，例如二进制压缩包。它们只进入独立检查和制品目录 |
| goal、gate | Host 写给 Codex 的检查目标，以及 files 中的固定 .sh 检查文件。gate 不可作为发布制品 |
| cell_check | 不需要 Cell 配合时为 null，否则使用公开的测试别名。不能填命令 |
| expires_at | UTC 整秒，授权后最多七天。撤销或过期后不能开始新的发布 |
| hold | 可选。对象包含 kind 和 note。kind 为 auth 或 roadmap。note 为本机可见的非敏感提示。发布前必须由独立的本地身份授权或产品决策流程解除等待 |
| promotion | 只验证时为 null。发布时填 directory 和 previous，分别为预先创建的 0700 专用目录及其当前计划 ID。首次必须为空目录且 previous 为 null |

由 Host 可信构建程序调用下列命令，正常任务无需人手动派单。首次构建用 `authorize`，保存返回的计划 ID。后续构建在自己的私有目录准备好新文件、摘要和授权清单后，调用 `advance` 并传入前一份计划 ID。更新授权不必重启后台。

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
python3 -EsB bin/mail.py authorize NAME
python3 -EsB bin/mail.py advance NAME PREVIOUS_PLAN_ID
python3 -EsB bin/mail.py plans
python3 -EsB bin/mail.py status JOB_ID
python3 -EsB bin/mail.py resolve JOB_ID SEQ
python3 -EsB bin/mail.py cancel JOB_ID
python3 -EsB bin/mail.py revoke TARGET PLAN_ID
```

`advance` 仅接受同一项目、同一目标和同一操作的不同版本。上一计划必须已成功，发布目录也必须相同，清单中的 previous 必须指向上一计划。重复处理相同构建事件会返回原 ID，不会再次授权。旧事件、执行中或结果不明时拒绝切换。构建流程仍须独立确认每个候选，信箱与仓库都不能自行签发授权。

单次计划的 `resolve` 是 Host 本地的确认信号，只接受当前暂停的任务号和状态序号。用户在独立流程完成登录或决定后，Host 复核原授权并重新运行隔离检查。不要在信箱中填写密码或令牌。只有项目委托的产品选择使用 `--decision-stdin`。不同意时使用 `cancel`。需要更改范围时撤销原计划，重新由 Host 授权。撤销不撤回已完成的发布。切换与撤销互斥。

## 执行与恢复

单次计划的 Codex CLI 使用 Host 自己的登录状态和可信全局指令。审批策略禁止临时提权，关闭项目指令发现、搜索、插件、MCP 和 Shell 联网。CLI 自身仍需访问模型服务，可能计费。只交给它经批准的无秘密文本副本。只有独立沙箱中的检查命令能看到全部原始制品，输出不送回模型。敏感字符串检测只防常见误操作。

临时工作区和模型修改不会进入发布目录。CLI 必须实际执行命令，且所有命令成功。Host 在第二份原始快照上用 macOS 沙箱执行 `/bin/sh -eu` 和已固定的 gate，禁止网络和文件写入。CLI 上限 15 分钟，检查上限 60 秒。沙箱依赖本机系统接口和指定 CLI 版本，升级后须复验。

检查通过会记录制品摘要。摘要为按文件名排序的紧凑 JSON 对象的 SHA-256，对象的值是各文件的 SHA-256 小写十六进制摘要。发布时锁定目标目录，核对 previous，将新版本写入 `releases/PLAN_ID`，原子切换相对链接 `current`，读回并验证文件。验证失败会尝试恢复原指针。读者通过 `current/` 获取制品。历史版本保留。业务回退需 Host 对旧制品重新授权，并绑定当前发布版本。

重启后，未派出的任务可以继续。中途断电时，Host 按私有日志和实际指针核对发布结果。无法证明的结果保留为 unknown，禁止自动重发。确认执行器已停止后，可在停服状态运行 `python3 -EsB bin/mail.py reconcile-stopped JOB_ID`。发布日志与磁盘不一致时拒绝强行结案。不要手动删除日志或替换 current。
