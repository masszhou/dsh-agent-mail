# Host 长期授权

Host 为项目配置一次授权。DSH 遇到本端无法完成的工作时，先用 `handoff_probe` 匹配能力，再用 `handoff_delegate` 自主给出目标和验收要求。Host 选择命令并返回证据，DSH 被唤醒后自行核对。无需逐题注册计划或请人转发消息。

**任何能写入同一发件箱的进程都可能触发授权。** 只向受信任的专用 Cell 开放。生产环境、用户会话和凭据不得放进工作区。应用代码、依赖、网络内容和模型输出都可能不可信。

## 选择运行边界

| `runtime` | Host 能做什么 | 不能据此声称完成的事 |
| --- | --- | --- |
| `host-cli` | Mac 的 Codex CLI 直接使用授权的本地工具和网络，在临时 Git 副本内构建、执行测试，按授权部署到测试环境。无需 Podman | 继承桌面会话、接管现有浏览器、写回原仓库或发布生产版本 |
| `macos` | 在独立工作区用系统命令、隔离 Python 和自己编写的检查处理只读数据 | 运行项目程序、图形界面、浏览器、外部服务 |
| `isolated-linux` | 可选 Podman 环境，离线运行项目、测试与回环服务，可另授权临时 HTTPS 部署 | 访问宿主服务、真实账号、生产、公网或外部客户端 |

`scope=inspect` 只交回检查证据。`scope=deliver` 兼容检查，还允许 Host 在 `private/deliveries/<job>` 留存文本制品。只有授权含 `"share":"cell"` 才把核验后的产物副本发回整个 Cell。执行报告和产物分开授权。即使没有 `share`，启用 `report` 也会公开文件名、摘要和经筛选的命令与输出，务必事先审查可共享范围。

## 开通一个项目

在 Mac 上可直接在 [Agent Mail 的项目授权](macos/README.md) 中添加 Git 来源、选择测试范围、审阅方式和 CLI。App 的绑定、密钥引用与决定记录保存在 Host 私有目录。更改授权后让 DSH 重新探测，旧的授权 ID 不再有效。

以下示例授权 Mac 原生 CLI 检查一个 Git 项目。两端使用 0.14.2。在[已安装的 Host](SETUP.md#mac) 的信箱根目录中准备文件。目录权限 0700，文件权限 0600。仓库路径、分支和目标名均为示例。

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
umask 077
mkdir -p private/approvals
```

将以下内容存入 `private/approvals/sample.json`，把 `repository` 换为可信仓库的真实绝对路径。不要从 Cell 接收授权配置。

```json
{
  "target": "sample-check",
  "project": "sample",
  "runtime": "host-cli",
  "scope": "inspect",
  "input": "git",
  "repository": "/srv/example/sample.git",
  "ref": "refs/heads/main",
  "report": true,
  "brief": "Build and test the approved project with synthetic data. No production access."
}
```

```sh
python3 -EsB bin/mail.py grant sample
python3 -EsB bin/mail.py grants
```

用 `handoff_probe` 核对 `protocol=5`、目标名与授权 ID。探测不拉取源码，也不验证登录。若要替换文件登记的授权，先确认相关工作已结束、窗口已回收，再运行 `python3 -EsB bin/mail.py ungrant TARGET GRANT_ID`，然后重新登记。授权跨重启保留，撤销不删除历史结果。重新登记会生成新 ID。

## 1Password 与操作许可

1. 在 App 的「项目授权 → 添加 CLI」选择受信任的可执行文件和别名。凭证来源选 1Password，填写该工具读取的环境变量名和[保险库、条目及字段的引用](macos/README.md#使用已授权的-cli)。引用保存在 Host 的项目配置里，调用时由 Host 用 `op` 读取对应字段。不要把密码或引用写进项目、委托、授权说明或回复。
2. 限时窗口按下方的开窗授权办理。其他任务可按次或按项目授权 CLI。工具许可允许在对应范围内用其他参数调用同一工具。Codex 的自动审阅设置不会替你批准这些请求。
3. 读取失败或工具明确报告凭证被拒时，在「待处理」核对保险库、条目和字段。按提示解锁、允许 CLI 访问或更新 1Password 中的内容，再点「已处理，继续」。工具尚未启动时 Host 重读同一字段。若命令已经执行，Host 将原退出结果交给 Codex 判断，避免重复执行。单个 HTTP 401 或 403 不能确定密码失效。

关闭窗口或「撤销记住的许可」都会保留 1Password 引用。撤销许可不撤回已启动的操作。删除绑定不会删除原始 1Password 条目。实际能访问的资源取决于 CLI、账号、配置和子进程，请使用仅覆盖授权范围的账号。

## Git 输入

`host-cli` 必须使用 `input=git` 和 `report=true`。`isolated-linux` 也能使用这组字段。Host 配置以下任一来源，Cell 只看公开别名和分支，不指定地址。

| `repository` 示例 | Host 如何读取 |
| --- | --- |
| `/srv/example/sample.git` | 读取本地分支。可加 `"tracking":"origin"` 改读本地的 `refs/remotes/origin/main`，配置里的 `ref` 仍填 `refs/heads/main`。Host 不更新本地跟踪分支 |
| `https://github.com/OWNER/REPOSITORY.git` | 无交互 HTTPS 读取，不调用凭据助手，适用于公开仓库 |
| `git@github.com:OWNER/REPOSITORY.git` | SSH 读取。运行后台的账号须已独立验证主机密钥，后台进程须能使用已授权的 SSH agent。仅可信抓取进程使用 `SSH_AUTH_SOCK`，不转发给 Cell 或项目程序 |

SSH 使用严格主机密钥检查、批处理和公钥认证，不加载个人 SSH 配置。不要在授权文件、URL 或消息中写密钥。终端能访问仓库不保证后台同样可用。检查 `PROJECT_UNAVAILABLE` 时核对后台环境、授权分支、指定版本和源码限制。

省略 `revision` 时取授权分支头，指定时仅接受可达的完整 40 位小写提交号。Host 不采集未提交修改。原生 CLI 得到临时、独立的单提交 Git 仓库，保留文件执行位，完工前检查跟踪文件的原始内容。若要补充工具链，可在授权中加 `tools`，值为 1–12 个受信任工具目录的真实绝对路径。目录只读并加入执行路径，不要授予包含凭据或个人资料的目录。

## 临时部署

使用独立目标，在上述授权中增加 `"staging":true`。只有原目标要求部署时才选它。部署授权要求实际部署，即使用 `inspect` 也一样。普通检查使用省略该字段的授权。

| 场景 | 配置和验收 |
| --- | --- |
| Mac 临时服务 | `host-cli` 只加 `staging`。原生 CLI 在临时回环端口部署。Host 独立核对 TLS、HTTPS GET 和停服后端口拒绝连接。要求 `remote=false`、`ports_closed=true` |
| 独立远程预览 | 原生授权另加 `"preview_domain":"preview.example.invalid"`，实际使用时换成专用非生产域名。探测显示 `remote=true`。普通部署每次分配新子域名，撤回后再次请求同一路径，要求 `withdrawn_status` 为 404 或 410 |
| 隔离 Linux | `isolated-linux` 加 `report=true` 与 `staging=true`。构建器、应用、TLS 网关与验证客户端分开。检查实际 HTTPS 请求、端口关闭、部署容器回收与构建器清理。可选 `connection` 是 Host 私有 Podman 连接别名，仅用于部署侧，不等同于公开远程预览 |

远程预览需要预先可用的专用工具、服务商权限、域名与 TLS 配置。预览可能公开并产生费用。配置字段不会创建账号或开通云资源。使用前确认目标环境允许创建、验证和删除一次性资源。无法确认清理时，先在服务商侧核对，禁止因超时重发。DNS 或 TLS 错误不能证明已经撤回。

普通部署完成后检查[执行报告](PROTOCOL.md#执行报告)里的 `deployment`。要求 `tls_verified=true`、`removed=true`，核对实际 `path`、HTTP 2xx/3xx、`bytes`、`response_sha256` 与目标。原生 CLI 自主选择 Shell 命令，步骤只有 `run` 和 `verify`。Linux 部署另有 `deploy` 步骤。HTTPS 探针只能证明被观测路径的响应，业务结果和资源清理仍要独立检查。

受管远程预览启动时，Host 连续三次读到首个文件的正确内容和 HTTP 200 才通知 Codex。此时 `published.json` 中的 `readiness_attempts` 是就绪检查总次数。Codex 仍须独立验证业务行为。回收时，Host 先确认撤回，再让驱动删除资源。删除后，Host 继续请求原 HTTPS 路径，收到连续三次 404 或 410 才交付完成回执。检查 `deployment.post_delete_statuses` 可以发现延迟生效的旧响应。其他网络节点可能有不同结果。

## 限时保留环境

两端至少升级到 0.12.0。在「项目授权」选择独立的云端 HTTPS 目标，打开「审阅设置」，核对测试范围并启用「允许 DSH 申请限时保留环境」。Host 必须使用 `host-cli`、Git 输入、执行报告、菜单栏审批和独立测试域名。带 `preview_driver` 的静态预览不支持保留。保存后重新探测，确认 `windows` 中的目标和授权 ID 匹配。

Host 配置中的 `"window":{"minutes":60,"max_minutes":120}` 表示就绪后保留 60 分钟，含延期最多 120 分钟。两项均为整数，满足 `1 ≤ minutes ≤ max_minutes ≤ 1440`。只有 DSH 明确申请保留才开启窗口。每个目标同时最多一个未关闭窗口。

**需要每次单独确认的操作**　在「审阅设置」填写「窗口专用授权」，列出准许的资源、操作、恢复要求及所有限制。此说明在启用时完整替代默认说明。再勾选只能用于这个范围的 CLI，例如仅限测试账号的管理工具。设置保存在 Mac，无需为每个任务编写计划。

- 每次开窗在「待处理」审阅一份完整请求，点「批准本窗口操作与回收」。拒绝或缺少必要字段时停止。普通项目未保存专用范围时显示「按项目范围开窗并回收」，仅按既有项目说明执行。两种开窗都需要本人确认，即使之前已批准项目任务。
- Host 根据项目的窗口配置列出第一批工具，Codex 自行决定实际命令和顺序。后续调用范围内的其他已绑定工具时，Host 在原任务暂停并请求补充许可。拒绝或超时会记录在回执中。工具许可不能扩大项目范围。
- 同一窗口的后续委托、延期和回收沿用开窗选择。回收只允许撤销和核验。关窗后恢复默认范围，保留审计记录。再次开窗时即使授权编号相同也会重新询问。

手工配置可用 `window_brief` 保存窗口范围（最多 2048 个 UTF-8 字节）。`window_only` 列出仅限已批准窗口的 CLI 别名。`window_tools` 是 Host 随开窗一并申请的已绑定工具，省略时采用 `window_only`，空数组代表按需申请。不要写入密钥。更新 Host 时同步更新 App。

回收可附加两类本机证据要求，均须在一并申请的工具内。缺少任何必需证据时即使入口已返回 404，也要保留记录并报告未完成。

- `window_witnesses` 要求每个指定工具在本次回收中至少一次调用成功。退出码只证明调用成功，Codex 仍须独立核实资源清单与恢复结果。
- `window_checks` 用于可信的本机核验工具（`source=login`）。该工具的最后一次调用必须为 `工具名 status`，正常退出并返回含 `"verified":true` 的 JSON 对象。这里只采信绑定程序的实际标准输出。需要核验的资源及断言由本机工具定义。
- 旧窗口若未启用操作范围且回收失败，DSH 可用最新回执申请关窗。App 提供「仅批准本次核验与回收」，只对本次回收生效，原授权和历史不变。
- 极少数旧任务在默认权限下就已中止，从未就绪，后续核验仍因历史证据不足而失败。若开窗记录无工具调用、各次失败报告可核对、最后一次已获准核验并取得必需的状态证明，Mac 用户可在「待处理」查看结果，选择「保留失败记录，解除占用」。请先逐项检查仍可能存在的资源。确认后保留失败报告和恢复文件，停止跟踪这条旧记录，不会清理外部资源，也不会把回收标为成功。新开窗仍须单独批准。
- 若旧工具无法核验遗留窗口，Host 管理员可在信箱的 `private/recovery-tools/<target>.json` 指定替代核验程序。该私有文件包含原授权摘要 `grant`、原窗口 ID `window`、核验说明 `note` 及带有可执行文件指纹的 `bindings`。仅可替换原清单内的 `login` 工具，不允许增加工具、令牌或变量。只在该失败窗口再次申请关窗时显示。用户核对程序路径并同意后，仅本次任务可通过对应别名调用 `status`，须取得上述核验证据。审批与文件摘要绑定，不能延用到新窗口。管理员应自行核对程序行为，只使用可信的只读核验工具。

| 阶段 | 处理 |
| --- | --- |
| 部署 | DSH 固定 Git 提交，Host 分配临时 HTTPS 地址并独立验证。DSH 核对业务预检和当前地址后，告诉你怎么试、截止时间和预期结果 |
| 人工测试 | 用自己的工具操作，直接回复 DSH。遇到问题由 DSH 排查或继续委托。后续委托沿用相同授权、Git 提交和地址，不自动延长时间。需要验证新提交时先回收旧窗口 |
| 延期 | 告诉 DSH 还需要时间。每次获准后从原截止时间增加一个初始时长，累计不超过上限。以新回执和最新探测为准 |
| 回收 | 测试结束直接告诉 DSH。Host 按委托回收服务和临时资源。DSH 复核撤回证据、测试数据和其他资源状态，分别说明业务结论和回收结果 |

**到期由 Mac 发起回收。** 这是 Host 调度的清理任务。离线、休眠、凭证失效、等待许可或服务商故障都可能延迟清理。若必须保证云端准时失效，先核实服务商是否另有过期机制。Host 恢复运行后会检查待回收窗口。回收失败或状态未知时，先核实实际资源，按[窗口协议](PROTOCOL.md#限时窗口)继续回收。不要凭截止时间、地址消失或单个 404 推断全部资源已删除。

窗口未关闭时不能替换目标授权或 CLI 绑定。若撤销已记住的许可，后续操作可能再次请求确认。等待人工反馈期间无需保持原 Codex 进程运行，Host 保留固定版本的 Git 元数据和私有恢复目录用于接续，回收成功后清理。

## 其他输入和运行环境

- 对 `macos` 或 `isolated-linux`，设置 `input=cell` 让 DSH 按 `bundle_instructions` 提供脱敏文本包。省略 `input` 时，先把可信文本副本放在私有的 `private/projects/sample/` 下。两种来源互斥，无需新挂载。
- `isolated-linux` 要求本地 Podman 运行且镜像已备齐工具与依赖。用 `podman image inspect --format '{{.Id}}' IMAGE` 核对镜像，把去掉 `sha256:` 的 64 位小写十六进制 ID 填入 `image`。临时部署还需要 Node 和 OpenSSL。引擎连接不向 Cell 或模型开放。

## 需要本人处理时

DSH 可以自动补交测试证据。只有 Host 能恢复登录或产品方向暂停的任务。在可信应用完成登录后，用 `python3 -EsB bin/mail.py resolve JOB_ID SEQ` 确认。不要在信箱、命令行或决策栏输入密码和令牌。

遇到 `ROADMAP_REQUIRED`，先独立确认问题与原始目标有关。在 Mac 运行 `python3 -EsB bin/mail.py resolve JOB_ID SEQ --decision-stdin`，在下一行输入完整、非敏感的产品选择并按回车。最多 512 个 UTF-8 字节。Host 私有历史保存当前选择并交给执行模型，后续补充沿用最近一次选择。模型的工作结果可能体现该决定。决定只适用于当前这项工作，不改变项目、权限或输入快照。使用 `cancel JOB_ID` 可终止请求。

## 文件与执行限制

Git 输入最多 20,000 个文件和目录、总计 100 MiB、单文件 16 MiB。支持二进制和空文件，拒绝链接、子模块、Git LFS 指针和不安全配置。Cell 文本输入为相对路径到非空文件内容的 UTF-8 JSON 对象，最多 1000 个文件、连同目录最多 3000 项、原包最多 4 MiB。Host 私有文本副本上限 32 MiB、3000 项、单个文件 4 MiB。文本输入禁用隐藏路径、指令文件和链接。过滤不能识别所有秘密，源代码和工具输出可能进入模型上下文。

仅保留普通非可执行数据文件，允许 `.md .txt .json .csv .tsv .log .diff .patch`，合计至多 2 MiB、含目录最多 32 项。回传使用最多 4 MiB 的只读 JSON 文本映射。文件与摘要都是不可信数据，不自动执行或应用。检查 `returned_path` 所指文件的 SHA-256，独立核对内容。历史回执、输入包和输出会占用本机存储。

Linux 交付文件须直接放在输出目录。文件名用 ASCII 字母或数字开头，其余字符只允许 ASCII 字母、数字和 `._-`，全名不超过 181 字节。内容可用中文。

每个工作进程串行执行。每小时额度按派发轮次计算，补充和恢复也占额度。原生 CLI 默认每轮 120 分钟，人工审批等待另计，受限 `macos` 为 15 分钟。Linux 默认每轮 20 分钟、最多 40 次模型决策，常规检查命令限制为 125 秒。模型调用可能计费。用 `python3 -EsB bin/mail.py status DELIVERY_ID --watch` 查看状态变化和命令摘要，默认不输出任务正文或原始命令。

检测到未知执行结果时，保留原任务并由 Host 先核实。强制终止进程或关机后无法保证立即清理，须独立核查临时进程、容器和预览资源。文字请求不能改变授权边界。

### Host 管理的预览驱动

[Cloudflare Worker 示例](examples/worker-preview/README.md)提供一个可独立安装的静态预览驱动。它运行在 Host，插件不内置任何业务任务或服务商凭据。

当服务商的登录只能留在 Host 时，可在 `preview_domain` 之外指定 `preview_driver`。它是 Host 私有、不可由 Cell 写入的 Python 脚本绝对路径。此模式只接受从 GitHub 匿名 HTTPS 取回的公开项目。可发布的是已核验提交中的原始 UTF-8 文件，最多 200 个、合计 1 MiB。模型只选相对路径，不能把任意命令、工作区改写的数据或云登录交给驱动。驱动作为可信后端独立运行。普通原生执行与 Mac 临时部署均不需要该脚本。

驱动从标准输入读一份 JSON，标准输出只写一份 JSON。单项操作带有 `action` 和随机 `name`（`am-` 后接 20 位小写十六进制数）。驱动负责核实名称可用、持久保存资源归属并限制所有操作范围。

| action | 输入及返回 |
| --- | --- |
| `publish` | 另有 `files` 对象，键为 URL 路径，值为文件内容。返回 `{"state":"live","host":"<name>.preview.example.invalid"}`。主机名必须在授权域下且首段为分配的名称。 |
| `withdraw` | 撤回内容并保留可响应的入口，返回 `{"state":"withdrawn"}`。Host 对同一路径独立验证 404 或 410。 |
| `delete` | 允许在任何阶段回收本次受管资源，必须确认删除后才返回 `{"state":"deleted"}`。重复删除应安全。 |
| `recover` | 仅在开启恢复时调用，输入只有 `{"action":"recover"}`。依照本地归属记录复核过期资源，返回形如 `{"state":"recovered","removed":1,"pending":0}` 的计数。 |

支持恢复的驱动可在 Host 私有授权中增加 `"preview_recovery":true`。每份授权独占一个私有驱动目录。后台启动后首次空闲及此后每隔至少五分钟空闲时运行一次。后台停机或授权撤销后不再启动新的恢复操作。已启动的操作仍须完成收尾。查看 `private/preview-recovery.json` 中最近一次检查时间和计数，`errors` 或 `pending` 非零时须核查驱动。未到期的记录不在待处理数中。

只有在尚未发生写入时才能返回 `{"state":"auth"}` 请求登录。其他失败返回 `{"state":"error"}`。Host 在命令异常退出时仍尝试回收。进程被强制终止或服务商不可用时，要根据驱动保存的归属记录核对遗留资源。暂停任务不能证明环境已删除。Host 独立检查发布内容和撤回状态，删除结果依赖驱动对服务商的核验。
