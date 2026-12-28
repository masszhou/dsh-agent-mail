# DSH Agent Mail · 任务委托

DSH 在容器里开发。工作超过容器能力时，它可以自己把目标交给 Mac 上的 Codex。Host 在长期授权内选择办法、执行和复测。缺少容器端的证据时，Host 可以向原会话追问。DSH 自动醒来、核对结果，继续工作。你无需转述消息或为每个任务写计划。

## 接入一次

1. **Mac**　[安装并启动后台](SETUP.md#mac)，为允许的项目[开通执行权限](GRANTS.md)。新信箱默认只处理文字。需要已登录的 Codex CLI，无需打开桌面应用。
2. **Runtime Cell**　[挂载](SETUP.md#cell)可写的发件箱和只读的收件箱。已有挂载可沿用。在 DSH「插件 → 发现」刷新[插件索引](https://github.com/masszhou/dsh-plugin-index)，安装或更新「任务委托」，空闲时按提示重启。
3. **确认**　在新会话说「只用 handoff_probe 查看能力，不提交任务」。应看到协议 4 和匹配的项目授权 `grants`。`plans` 留给可选的单次操作，可以为空。

## 日常操作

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
| `AGENT_EXECUTED` | Host 执行了命令并观察到验证成功 |
| `AGENT_DELIVERED` | Host 还保存了文件，获准的副本会回传 Cell |
| `PROMOTED` | 单次发布计划已切换本地制品并读回 |

仍要逐项核对业务验收条件。常驻执行权限限于本地隔离环境，不含生产、真实凭据或公网部署。

[授权范围](GRANTS.md) · [升级与故障处理](SETUP.md) · [单次计划](PLANS.md) · [协议](PROTOCOL.md) · [验证](VALIDATION.md)
