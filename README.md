# DSH Agent Mail · 任务委托

DSH 在容器里开发。工作超过容器能力时，它可以自己把目标交给 Mac 上的 Codex。Host 在长期授权内选择办法、执行和复测。缺少容器端的证据时，Host 可以向原会话追问。DSH 自动醒来、核对结果，继续工作。你只需要处理登录授权和产品决策。

例如，你让 DSH 验收一个版本。它自己选择要测的行为，能在容器里做的先做。需要在 Mac 构建或部署时，它把目标和版本交给匹配的 Host。Mac 上的 Codex CLI 直接取 Git 源码、准备依赖、部署、验证和回收。DSH 收到通知后核对源码、命令结果与撤回证据，给你结论。项目授权可以重复使用，无需预先登记测试项。

## 接入一次

1. **Mac**　[安装并启动后台](SETUP.md#mac)，为允许的项目[开通执行权限](GRANTS.md)。新信箱默认只处理文字。需要已登录的 Codex CLI，无需打开桌面应用。
2. **Runtime Cell**　[挂载](SETUP.md#cell)可写的发件箱和只读的收件箱。已有挂载可沿用。在 DSH「插件 → 发现」刷新[插件索引](https://github.com/masszhou/dsh-plugin-index)，安装或更新「任务委托」，空闲时按提示重启。
3. **确认**　在新会话说「只用 handoff_probe 查看能力，不提交任务」。应看到协议 5 和匹配的项目授权 `grants`。`plans` 留给可选的单次操作，可以为空。

## 日常操作

**Mac 菜单栏**　[打开 Agent Mail](macos/README.md)，在「项目授权」接入已有的 Mac CLI 目标，或直接添加 Git 项目。DSH 提交后，点纸飞机查看待审请求和执行证据。可选手动或 Codex 自动审阅，支持已有 CLI 登录、1Password、单次粘贴和 Mac 钥匙串。已有授权不会因安装 App 自动扩大。

在「设置 → Host Codex」选择模型与推理强度，默认继承本机配置。「项目授权 → 项目设置」可单独覆盖。DSH 原会话会收到接收、待授权和执行进度。用「任务 → 概览」核对实际模型与 Token 用量。[详细说明](macos/README.md)

平时直接给 DSH 开发目标。要在 Mac 查看进度、启停后台，可使用以下命令。

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
python3 -EsB bin/mail.py start
python3 -EsB bin/mail.py status
python3 -EsB bin/mail.py status --watch
python3 -EsB bin/mail.py grants
python3 -EsB bin/mail.py stop
```

| 回执 | 能证明什么 |
| --- | --- |
| `ANSWER` | 收到文字回答 |
| `CELL_INPUT_REQUIRED` | Host 正等待 DSH 补充证据 |
| `AGENT_INCOMPLETE` | 只有部分证据，任务未完成 |
| `AGENT_EXECUTED` | Host 执行了命令并观察到验证成功 |
| `AGENT_DELIVERED` | Host 还保存了文件，获准的副本会回传 Cell |
| `PROMOTED` | 单次发布计划已切换本地制品并读回 |

看探测结果里的 `grants`。原生执行选 `runtime=host-cli`，完整源码看 `input=git`，报告看 `report=true`。部署还需要 `staging=true`，公网预览需要额外的 `remote=true` 和独立服务商授权。普通授权不包含生产。

执行结束后核对 `report_path` 指向的文件。它记录源码清单、命令与输出摘要、脱敏节选和实测结果。业务是否通过由 DSH 按原目标单独判断。

[授权范围](GRANTS.md) · [升级与故障处理](SETUP.md) · [单次计划](PLANS.md) · [协议](PROTOCOL.md) · [验证](VALIDATION.md)
