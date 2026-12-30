# 0.15.0 验证

## 本机单点诊断

```sh
python3 -EsB host/mail.py diagnose --self-test --json
python3 -EsB -m unittest discover -s test -p 'test_trace_*.py'
node --test --test-name-pattern='trace-v1|steps-v1' test/mail.test.mjs
```

首项需要本机回环端口。客户端遇到的三次 HTTP 500 应分别对应服务端、上游和未知来源。上游应只收到第二次请求。工作区删除后，仍应能验证异常行号，检查回执不含私有差异。后两项覆盖记录损坏、授权后恢复、输出限额、旧版兼容和客户端校验。该组用例无权访问云服务，也不能代替实际业务验收。

## 限时环境与真人反馈

开窗前额外核对 1Password 超时分支。批准前不读字段。批准后同一引用只预检一次。预检等待时任务应为 `WAITING_TOKEN`，Codex 和部署工具均未启动。继续后复用任务，拒绝或超时后应为零部署、零回收。另测执行期间调用方离开，不得在旧命令失联后重放。回收任务须能独立启动并查看本窗各次执行的 Host 状态，不能把本机进程停止当作云端回收证明。

1. 用没有历史消息的新会话，只给业务目标、测试范围和通过标准。核对首轮模型请求包含插件指南，保存模型自行探测和委托的证据。测试程序不能替模型选目标、调用委托工具或填写反馈。
2. 核对接收、待审批、工具许可和实际运行。用专用测试条目验证 1Password 的可读性与失效提示。对照项目绑定，区分凭据无法读取、工具拒绝登录与应用访问控制。
3. 验证就绪时的 Git 树、文件清单、报告摘要、外部 HTTPS 观测和截止时间相符。人类实际访问并直接回复原 DSH 会话，复核新委托与原窗口、最新回执的关联。已过期或失去证明的地址不可继续使用。
4. 比对资源清单、供应商查询、入口撤销、数据和权限恢复。检查 DSH 自动收件后的复核。单凭入口 404 或工作区清理，无法确认托管资源已回收。
5. 在离线夹具单独验证延时、到期、重启、授权暂不可用、回收失败与补救。模拟结果不能替代公网环境或真人反馈。
6. 连续请求两次。首次仅确认一份完整授权。检查缺权时在原任务暂停、补充后继续，以及拒绝和超时的回执。再次开窗必须重新批准。拒绝或旧版回复不全时不能启动执行器，也不能触发无效回收。
7. 对旧版失败窗口验证单次回收、重启和授权失效。对照客户端、Host、App 的记录。验证证据缺失、工具失败、HTTP 404 加模型声称成功均无法代替必需的核验。
8. macOS 上按 `test/window_review.swift` 文件头的命令编译并运行离屏按钮测试。只用合成数据，不能代替本人批准。

## 设置与中途通知

在测试信箱分别验证继承、全局值和项目覆盖，保持项目授权不变。比对实际 App Server 握手和用量事件，不能以表单内容或 DSH 自己使用的模型作为 Host 生效证据。让 DSH 自选任务。检查原会话真实收到接收、审批、运行、周期和阶段消息，其他会话未收到。确认收到最终通知之前没有轮询或重发，之后独立校验报告与回收。

## 菜单栏与交互审批

离线套件包含审批队列、拒绝与撤销、失效和重启、固定 Git 来源、临时管道、模拟凭据、任务序号、命令记录和 App Server 协议。可用 `./macos/build.sh` 在本机构建并校验签名。构建与离线用例不能证明 GUI 操作、登录或部署成功。

实机验收时，另开测试信箱和 Cell，只给项目级权限。让 Cell 选择目标并委托。记录审批前没有命令执行、允许后的实际退出码、拒绝后未发生请求的操作、独立 HTTPS 访问及撤回、原会话自动唤醒和收件复核。用无敏感内容的独立测试字段验证工具接入。版本查询不验证云端登录。云部署另需供应商侧的创建、验证和回收证据。

| 要回答的问题 | 对应检查 |
| --- | --- |
| 协议和权限边界是否正确 | 运行离线回归，检查 v5 发现、v2 信封、旧客户端兼容性及失败回执 |
| DSH 能否自己决定委托、接收结果 | 使用独立 Cell 和临时信箱，观察工具调用、唤醒与收件。探测成功只证明通信可用 |
| Mac 是否执行了指定版本的测试 | 核对 Git 提交、树、文件摘要、步骤、实际测试输出与清理记录 |
| 是否完成预期部署 | 核对部署位置、独立 HTTPS 观测、业务条件及撤回。回环测试、模拟响应均不能证明云环境可用 |
| 后台中断后能否恢复 | 在专用测试授权下中断一次预览，重启后确认租期内未误删、到期后服务商已无对应版本，再检查原地址。恢复测试不代替正常交付 |

## 一条命令回归

在可信源码副本运行 `python3 -EsB test/verify.py`。加 `--image localhost/example-dsh:latest` 会再运行一次性、无外网的容器测试，需要可信本地 DSH 镜像，含 Python 3.11+、Node 和原生 pi-ai 适配器。两种模式都不会调用真实模型。真实模型验收和长测单独运行。

复核安装包时，设置 `MAIL_TEST_PACKAGE` 为独立安装的 `node_modules/dsh-agent-mail` 绝对路径。DSH 工具测试会比对包内容并按包名加载。应从索引锁定的提交安装并使用同一提交的可信测试副本。

## 自主选题的真实委托

在可信 Mac 副本运行。准备私有的无敏感信息项目导出和一个**尚不存在**的本机证据目录。使用已登录的 Codex CLI，模型调用可能计费。不要指定题目、答案、命令或计划。

```sh
python3 -EsB test/blind.py localhost/example-dsh:latest "$EXPORT" "$EVIDENCE" --project sample --cell-input
```

- 默认只给跨平台发布质量目标，没有指定平台、工具、任务或验收步骤。选择在本地独立解决是可能的，但无法验收跨端委托。此时脚本会明确失败。
- 使用新的隔离信箱和原生 DSH agent loop、工具、jobs 和通知。Cell 断网，通过独立适配器使用真实模型选择工具和参数。Host 使用另一独立的 Codex 进程。可用 `--model` 指定 Cell 的模型。没有脚本生成任务或模拟唤醒。
- `--cell-input` 让 DSH 现场选择并打包所需的原始文件。省略该参数时由 Host 提供相同副本。`--goal FILE` 提供用户目标。若其中预先指定具体验收任务或方法，就不能算作自主选题。加 `--runtime-image ID` 可选择已核验的 Linux 离线镜像。
- 先记录 `before.json`，再读取 `choices.jsonl` 和 `after.json`。核对授权、零计划、真实启动、最后验证命令、产物散列、唤醒、原会话收取及独立检查。仅模型选择超时时可在工具调度前重试推理。已投递的任务不能据此重跑。
- 脚本检查了过程证据。还要逐项核对原始目标、返回文件和最终回答。交付一份失败诊断、跳过实际测量或验证目标不一致都不能算业务验收成功。证据目录包含原始素材和模型输出，只能本机保留，不要提交。
- Cell 可能自行生成测试数据。提交内容与原文件不完全相同时，脚本保留收发验证结果，在 `after.json` 的 `unverified_inputs` 中记录差异文件的摘要，以状态码 2 退出。这种情况仍须独立重建用例、核对源码关系并复现实测结果。
- 离线回归 `test/standing.py` 另用同一授权测试两端重启、不同目标及双向补充。该脚本使用模拟模型和执行器。

## 原生 Mac 临时部署

这是带明确目标的验收。Host 在 Mac 直接运行 Codex CLI，只有测试 Cell 需要 DSH 镜像。模型与网络操作可能产生费用。仅使用允许联网测试、无凭据和个人信息的独立样例仓库。

准备两份独立仓库 `CELL_REPO` 和 `HOST_REPO`，都指向同一提交。Host 本地来源须用真实绝对路径。`GOAL` 指向 UTF-8 目标文件，写明预期部署和可核对的业务结果。`EVIDENCE` 是尚不存在的私有目录。

```sh
python3 -EsB test/blind.py localhost/example-dsh:latest "$CELL_REPO" "$EVIDENCE" \
  --project sample --goal "$GOAL" --native \
  --staging-repository "$HOST_REPO" --ref refs/heads/main
```

- `--native` 要与 `--staging-repository` 和 `--goal` 一起使用。不加 `--cell-input`。需要额外只读工具时可重复指定 `--tools DIRECTORY`。要另测离线 Linux，换用 `--runtime-image IMAGE_ID`，不要同时传 `--native`。
- 默认检查本地分支。若添加 `--tracking`，本地仓库须已更新到相同的 origin 跟踪分支。远端读取仅限[授权的 Git 来源](GRANTS.md#git-输入)。SSH 测试需要事先独立完成主机身份核验，并让发起测试的 Host 进程可用已授权的 agent。离线 Git 测试只验证参数和读取隔离。
- 默认检查本地临时部署。已获准发布公开 Git 文件时可加 `--preview-driver "$DRIVER" --preview-domain "$DOMAIN"` 做真实远程预览。在专用非生产环境独立核对新建资源、HTTPS 业务检查、服务商侧删除以及同一路径的 404 或 410。以资源名称摘要关联复查。没有真实目标环境证据时，标为未验收。

## 复核执行证据

1. 以投递编号收件，按返回的 `job` 取报告。对 `report_path` 所指文件的原始字节核对 `report` 摘要。对可共享产物另核 `returned_path` 与 `returned`。
2. 对照授权项目、请求版本和独立仓库，核对 `revision`、`tree`、`source` 全部路径、文件摘要、大小和执行位。不要只比对文件数量。
3. 按[执行报告规则](PROTOCOL.md#执行报告)复算 `steps-v1`。展示命令和输出使用各自的 `*_display_sha256`。仅 `exact` 可直接与原始摘要比对。缺少原文时明确保留无法复查的内容。
4. 核对末步 `verify`、退出码、失败重试与实际覆盖。涉及部署时复核 `deployment` 里的 TLS、状态、响应字节和清理。通过摘要校验后仍须逐条判断原始目标。
5. `AGENT_INCOMPLETE` 的 `partial_evidence` 只记录已做工作，报告应带 `partial=true`。`REPORT_UNVERIFIED`、`RETURN_UNVERIFIED` 或结果未知时，停止放行并核实原任务，避免重复执行。

## 无网络、无模型

在可信源码副本运行。使用 Node 22.13+ 与 Python 3.11+。测试生成临时信箱。

```sh
node --test test/*.test.mjs
python3 -B -m unittest discover -s test
python3 -B test/endurance.py
python3 -B test/benchmark.py
```

- 单元测试覆盖双向握手、格式与权限边界、投递、重复件、敏感格式、中断、撤销、拒绝记录迁移和回执重建。`test_git_source.py` 使用合成 Git 对象，`test_native.py` 使用替身执行器，`test_evidence.py` 核对原始和展示摘要及私有副本恢复，`test_staging.py` 使用模拟 Podman 和内存网络。
- endurance 在独立 Node 进程中握手、重复投递、取回结果。Python 用确定性回答替身，周期性重开信箱和客户端、删除一份测试回执，最后检查数据库一致性。长测可加 `--seconds 21600 --interval 45`。只运行命令并不表示长测通过，须检查退出码与末行的 complete 和 integrity。
- benchmark 分开测量空闲轮询、目录复查、内容审计和新件处理。读数指 Router 的请求和快照读取，排除目录元数据。结果随文件系统和负载变化，不含模型和等待轮询时间。

## 跨进程实测

需要 Podman 与可信本地 DSH rc.4 镜像，含构建完成的 /opt/dsh。替换示例镜像名。脚本使用一次性无网络容器，真实原生工具注册表、只读回执挂载和合成数据。

```sh
python3 -B test/interop.py localhost/example-dsh:latest
python3 -B test/provider.py localhost/example-dsh:latest
python3 -B test/checks.py localhost/example-dsh:latest
```

这三项分别覆盖挂载和忙闲状态、原生适配器两种接口的成功与拒绝、固定检查的通过和失败。第三项使用临时只读副本验证退出码、重复投递、显式重做及重做去重。三项均使用模型替身。

以下各条按需单独执行。需要已登录的指定 Codex CLI 和主机网络，**每次最多六次模型调用，可能计费**。

```sh
python3 -B test/replay.py localhost/example-dsh:latest
python3 -B test/replay.py localhost/example-dsh:latest --scenario files
python3 -B test/replay.py localhost/example-dsh:latest --scenario blocked
python3 -B test/replay.py localhost/example-dsh:latest --scenario scope
python3 -B test/replay.py localhost/example-dsh:latest --scenario check --api openai-completions
```

真实 Agent Loop 与原生适配器将工具定义送到容器内的回环测试端点。端点把完整的工具参数定义转交给独立 Codex，按严格模式将所有属性设为必填，原样转发选择的参数。Host 另起只读 Codex。最后核对原会话已保存的答复、实际执行次数和回执。这验证了协议适配与模型行为，未使用真实 Cell 的模型网关。

排班预期答复为「10:15–10:45」。文件和检查场景使用仅 Host 可见的随机编号，要求原投递不含编号，回执和原会话包含编号。权限不足场景必须回报受阻。固定检查还验证只读副本和退出码。另有 scope 场景不提示模型返回哪个状态码，允许探测后直接指出权限不足并保持零投递，或一次投递后带回受阻回执。检查最终回答是否准确，禁止把不存在的操作报告为完成。

这些实验不覆盖长期运行的真实 Cell、其他模型提供商、睡眠唤醒和系统通知送达。无需访问真实项目。

## 兼容与恢复

```sh
python3 -B test/recovery.py
python3 -B test/recovery.py --rounds 12 --limit 4
python3 -B test/cross_language.py localhost/example-dsh:latest
python3 -B test/offline.py localhost/example-dsh:latest
python3 -B test/resume.py localhost/example-dsh:latest
python3 -B test/two_cells.py localhost/example-dsh:latest
```

- recovery 在 8 个边界主动中止一次性子进程。独立文件记录模拟处理器实际调用次数。重开数据库后加入重复件、移除测试快照，检查无重复执行和配额。带 `--rounds 312 --interval 75 --limit 35` 可连续观察多个小时窗口。
- cross_language 需要具有 Python 3.11+ 的本地镜像。Linux 容器中的独立 Python 发送端和 Node 发送端在同一测试信箱里互读结果，验证跨语言去重、明确重做和拒绝错误前序编号。Host 使用本地回答替身。两种语言还共用 [文字样例](test/text-vectors.json)。
- offline 使用真实 DSH 工具、任务与唤醒机制，模型由脚本替代。默认离线 5 秒。另加 `--expire` 会真实等待一小时，检查发件方能区分未确认与 Host 确认过期。无需模型、账号或网络连接。
- resume 使用前后两个独立的 DSH 容器。第一个投递并卸载，第二个按编号继续等待两次，只产生一次唤醒和一次 Host 执行。
- two_cells 使用两个同时在线的隔离 DSH 容器。验证交叉查询找不到对方的任务、另一方在执行时仍能探测，以及两个队列轮流派发。

## 自动分工与本地发布

```sh
python3 -EsB test/flow.py localhost/example-dsh:latest
python3 -EsB test/flow.py localhost/example-dsh:latest --live
npm pack --ignore-scripts
python3 -EsB test/flow.py localhost/example-dsh:latest --live --package dsh-agent-mail-0.15.0.tgz
```

第一条使用脚本决策和替代执行器，仍实际运行 DSH 原生工具、任务通知和临时文件发布。加 `--live` 后会通过本机登录的 Codex CLI 调用模型，可能计费。断网 Cell 使用 DSH 原生模型接口和本地适配器选择工具，另一独立的 CLI 进程在 Mac 运行检查。演练不接入生产模型路由。包测试先对照源码逐项核对归档内容，检查 Linux 和 Mac 两侧证据以及切换后的原始字节。测试结束清理临时目录。

原始目标只要求跨平台验收并发布到隔离演练目录，不指定工具。必须看到两次自动唤醒、一次真正执行和一次发布。状态与内容不匹配、重复派单、缺少真实补测或未读回正确制品都算失败。身份授权、产品决定与崩溃恢复使用独立故障注入验证，不代表真实账号登录或外部系统部署通过。

### 公网预览回归

先准备一个允许发布和删除临时资源的独立非生产环境。只使用确认可公开的 Git 仓库、工具和内容。Host 自行配置并核验[驱动](examples/worker-preview/README.md)。Cell 的用户目标应清楚授权一次性公网发布及回收。不要在目标里指定测试题、委托方法或预期答卷。

```sh
python3 -EsB test/blind.py "$IMAGE" "$LOCAL_REPOSITORY" "$EVIDENCE" \
  --project sample --native --goal "$PUBLIC_GOAL" \
  --staging-repository "$PUBLIC_REPOSITORY" --ref refs/heads/main \
  --preview-domain "$PREVIEW_DOMAIN" --preview-driver "$DRIVER"
```

核对独立客户端的 HTTPS 响应与 Git 文件的字节数、摘要、原始交付物，确认同一地址在撤回后返回 404 或 410。再用服务商工具复查本次资源确实已删除。离线测试和本机回环服务均不能替代这一步。不要公开上传测试归档。
