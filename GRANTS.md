# Host 长期授权

授权记录的是哪些项目、在哪种环境、能保留什么产物。工作目标和验收要求在每次委托时才出现。不要把预设任务、命令、凭据或个人资料放入授权。每个写得进同一信箱的进程都能触发授权。只有专用信箱适合无人值守。

## 选择运行边界

| `runtime` | Host 能做什么 | 不能据此声称完成的事 |
| --- | --- | --- |
| `macos` | 在独立工作区用系统命令、隔离 Python 和自己编写的检查处理只读数据 | 运行项目程序、图形界面、浏览器、外部服务 |
| `isolated-linux` | 用已固定的本地 Podman 镜像启动临时机器，可在临时副本运行项目、修改文件、启动回环服务和合成测试环境 | 访问宿主服务、真实账号、生产、公网或外部客户端 |

`inspect` 只交回检查证据。`deliver` 还允许 Host 在 `private/deliveries/<job>` 留存文本制品。只有授权含 `"share":"cell"` 才把核验后的文件副本发回整个 Cell。两类授权都不允许改动原项目、提交代码、替换生产制品或扩大权限。是否登录、产品方向由人决定。

## 开通一个项目

以下示例允许 Cell 自主提交脱敏候选，Host 用 macOS 自带命令处理。示例别名可改为实际项目名。在[已安装的 Host](SETUP.md#mac) 上执行。首次创建的授权文件须为当前用户私有。

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
umask 077
mkdir -p private/approvals
cat > private/approvals/sample.json <<'JSON'
{
  "target": "mac-work",
  "project": "sample",
  "runtime": "macos",
  "scope": "deliver",
  "input": "cell",
  "share": "cell",
  "brief": "Offline engineering and quality checks for this project. Synthetic data only."
}
JSON
python3 -EsB bin/mail.py grant sample
python3 -EsB bin/mail.py grants
```

- **输入由 Cell 提供**　`input` 设为 `cell`。DSH 用已有文件工具将所需的脱敏文本文件打包，按探测返回的 `bundle_instructions` 投递。Host 独立检查字节摘要、路径、内容和大小，绝不与私有项目混合。无需新挂载。
- **输入由 Host 提供**　省略 `input`。先建立 `private/projects/sample/`，由可信流程放入已审查的干净文本副本。只交付必要文件。Host 每次执行时读取当前快照，交付前再确认内容未变。不要挂载私有目录或直接使用带有隐藏配置、依赖和凭据的工作树。
- **需要运行项目**　另选一个目标名，设置 `runtime` 为 `isolated-linux`，增加 `image` 字段。用 `podman image inspect --format '{{.Id}}' IMAGE` 核对本地镜像，填入去掉 `sha256:` 的 64 位小写十六进制 ID。仅使用已检查、无秘密、包含所需依赖及系统工具的本地镜像。镜像内需有 `/bin/sh`、`/bin/sleep`、`cp`、`chmod`、`mkdir`、`base64` 和 `tr`。Podman 必须已运行。命令在非特权临时容器内执行，只有回环网络，项目副本只读挂载，工作目录和服务随容器清理。引擎不向 Cell 或操作者模型开放。
- **需要撤销**　用 `python3 -EsB bin/mail.py ungrant TARGET GRANT_ID`，再核对 `grants`。同一别名更改边界前先撤销。重新授权生成新 ID。没有到期或用完自动消失的行为，跨重启保留。撤销不会删除过去的回执或已回传的文件。

## 需要本人处理时

DSH 可以自动补交测试证据。只有 Host 能恢复登录或产品方向暂停的任务。在可信应用完成登录后，用 `python3 -EsB bin/mail.py resolve JOB_ID SEQ` 确认。不要在信箱、命令行或决策栏输入密码和令牌。

遇到 `ROADMAP_REQUIRED`，先独立确认问题与原始目标有关。在 Mac 运行 `python3 -EsB bin/mail.py resolve JOB_ID SEQ --decision-stdin`，在下一行输入完整、非敏感的产品选择并按回车。最多 512 个 UTF-8 字节。Host 私有历史保存当前选择并交给执行模型，后续补充沿用最近一次选择。模型的工作结果可能体现该决定。决定只适用于当前这项工作，不改变项目、权限或输入快照。使用 `cancel JOB_ID` 可终止请求。

## 文件与执行限制

Cell 输入为 UTF-8 JSON 对象，键为相对路径，值为非空文件文本，最多 1000 个文件、连同目录最多 3000 项、原包最多 4 MiB。禁止隐藏路径、指令文件、链接、目录穿越、冲突名称和常见敏感格式。Host 自备输入上限 32 MiB、3000 项、单个文件 4 MiB。过滤不能识别所有秘密，发送方必须先脱敏。把源文件交给执行器意味着其中的内容可能进入模型上下文。

仅保留普通非可执行数据文件，允许 `.md .txt .json .csv .tsv .log .diff .patch`，合计至多 2 MiB、含目录最多 32 项。回传使用最多 4 MiB 的只读 JSON 文本映射。文件与摘要都是不可信数据，不自动执行或应用。检查 `returned_path` 所指文件的 SHA-256，独立核对内容。历史回执、输入包和输出会占用本机存储。

Linux 交付文件须直接放在输出目录。文件名用 ASCII 字母或数字开头，其余字符只允许 ASCII 字母、数字和 `._-`，全名不超过 181 字节。内容可用中文。

每个工作进程串行执行。每小时额度按派发轮次计算，补充和恢复也占额度。Mac 每轮最多 15 分钟。Linux 每轮最多 20 分钟、40 次模型决策和每条命令 125 秒。模型调用可能计费。不同阶段的退出码和摘要可在 `python3 -EsB bin/mail.py status DELIVERY_ID` 查看，默认不输出任务正文或原始命令。

检测到未知执行结果时，保留原任务并由 Host 先核实。SIGKILL、宿主关机等情况下不能保证立即清理。容器带有独立限时，仍须核对引擎状态。需要真实远端或生产权限时应明确停在边界，原始授权不会被文字请求改变。
