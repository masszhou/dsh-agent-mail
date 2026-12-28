# 验证

## 一条命令回归

在可信源码副本运行 `python3 -B test/verify.py`。加 `--image localhost/example-dsh:latest` 会再运行五组一次性、无网络的容器测试，需要本地 DSH 镜像含 Python 3.11+。两种模式都不会调用真实模型。真实模型验收和长测单独运行。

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
python3 -B test/replay.py localhost/example-dsh:latest
```

第一条无需模型，验证正常、忙碌、停服、挂错回执目录和带两个未完成观察任务的卸载。第二条只在配置好已登录的指定 Codex CLI 的 Mac 上按需执行，**成功路径共六次模型调用，可能计费**。DSH 使用真实 Agent Loop、jobs 完成唤醒和测试适配器。适配器在容器外调用独立模型决定每步动作。Host 另起一次只读 Codex 执行。模型调用需要主机网络。

验收样本为三人排班。模型先探测，再提交并结束本轮。DSH 收到完成通知后按同一编号查询并回答「10:15–10:45」。Host 记录一次 accepted、dispatching、running、completed，无重复执行或人工提醒。卸载后三个工具消失。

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
