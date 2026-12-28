# 验证

## 一条命令回归

在可信源码副本运行 `python3 -B test/verify.py`。加 `--image localhost/example-dsh:latest` 会再运行十组一次性、无外网的容器测试，需要本地 DSH 镜像含 Python 3.11+、Node 和原生 pi-ai 适配器。两种模式都不会调用真实模型。真实模型验收和长测单独运行。

复核安装包时，设置 `MAIL_TEST_PACKAGE` 为独立安装的 `node_modules/dsh-agent-mail` 绝对路径。DSH 工具测试会比对包内容并按包名加载。应从索引锁定的提交安装并使用同一提交的可信测试副本。

## 自主选题的真实委托

在可信 Mac 副本运行。准备私有的无敏感信息项目导出和一个**尚不存在**的本机证据目录。使用已登录的 Codex CLI，模型调用可能计费。不要指定题目、答案、命令或计划。

```sh
python3 -EsB test/blind.py localhost/example-dsh:latest "$EXPORT" "$EVIDENCE" --project sample --cell-input
```

- 默认只给跨平台发布质量目标，没有指定平台、工具、任务或验收步骤。选择在本地独立解决是可能的，但无法验收跨端委托。此时脚本会明确失败。
- 使用新的隔离信箱和原生 DSH agent loop、工具、jobs 和通知。Cell 断网，通过独立适配器使用真实模型选择工具和参数。Host 使用另一独立的 Codex 进程。可用 `--model` 指定 Cell 的模型。没有脚本生成任务或模拟唤醒。
- `--cell-input` 让 DSH 现场选择并打包所需的原始文件。省略该参数时由 Host 提供相同副本。加 `--goal FILE` 可对照验收已知任务，此时不能算作盲测。加 `--runtime-image ID` 可选择已核验的 Linux 离线镜像。
- 先记录 `before.json`，再读取 `choices.jsonl` 和 `after.json`。核对授权、零计划、真实启动、最后验证命令、产物散列、唤醒、原会话收取及独立检查。仅模型选择超时时可在工具调度前重试推理。已投递的任务不能据此重跑。
- 脚本检查了过程证据。还要逐项核对原始目标、返回文件和最终回答。交付一份失败诊断、跳过实际测量或验证目标不一致都不能算业务验收成功。证据目录包含原始素材和模型输出，只能本机保留，不要提交。
- Cell 可能自行生成测试数据。提交内容与原文件不完全相同时，脚本保留收发验证结果，在 `after.json` 的 `unverified_inputs` 中记录差异文件的摘要，以状态码 2 退出。这种情况仍须独立重建用例、核对源码关系并复现实测结果。
- 离线回归 `test/standing.py` 另用同一授权测试两端重启、不同目标及双向补充。该脚本使用模拟模型和执行器。

## 无网络、无模型

在可信源码副本运行。使用 Node 22.13+ 与 Python 3.11+。测试生成临时信箱。

```sh
node --test test/*.test.mjs
python3 -B -m unittest discover -s test
python3 -B test/endurance.py
python3 -B test/benchmark.py
```

- 单元测试覆盖双向握手、格式与权限边界、投递、重复件、敏感格式、中断、撤销、拒绝记录迁移和回执重建。
- endurance 在独立 Node 进程中握手、重复投递、取回结果。Python 用确定性回答替身，周期性重开信箱和客户端、删除一份测试回执，最后检查数据库一致性。长测可加 `--seconds 21600 --interval 45`。只运行命令并不表示长测通过，须检查退出码与末行的 complete 和 integrity。
- benchmark 分开测量空闲轮询、目录复查、内容审计和新件处理。合成历史 5000 件、五轮中位数的一次本地实验中，0.2 每次空闲轮询读取 10000 份文件，约 307 毫秒。0.3 热轮询读取 0 份，约 0.01 毫秒。每五秒目录复查约 21 毫秒，每五分钟完整审计仍读取 10000 份，约 370 毫秒。新件连同替身回执约 29 毫秒。读数指 Router 的请求和快照读取，排除目录元数据。结果随文件系统和负载变化，不含模型和等待轮询时间。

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
python3 -EsB test/flow.py localhost/example-dsh:latest --live --package dsh-agent-mail-0.8.0.tgz
```

第一条使用脚本决策和替代执行器，仍实际运行 DSH 原生工具、任务通知和临时文件发布。加 `--live` 后会通过本机登录的 Codex CLI 调用模型，可能计费。断网 Cell 使用 DSH 原生模型接口和本地适配器选择工具，另一独立的 CLI 进程在 Mac 运行检查。演练不接入生产模型路由。包测试先对照源码逐项核对归档内容，检查 Linux 和 Mac 两侧证据以及切换后的原始字节。测试结束清理临时目录。

原始目标只要求跨平台验收并发布到隔离演练目录，不指定工具。必须看到两次自动唤醒、一次真正执行和一次发布。状态与内容不匹配、重复派单、缺少真实补测或未读回正确制品都算失败。身份授权、产品决定与崩溃恢复使用独立故障注入验证，不代表真实账号登录或外部系统部署通过。
