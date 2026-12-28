# DSH Agent Mail · 任务委托

在 DSH 对话里说一句，Host 代你开一次独立的 Codex 处理任务。结果回来时，DSH 唤醒原对话取回答案。中间不用你复制粘贴。

> 请交给 host-codex 算一下，甲 09:00–11:00、乙 10:15–12:00、丙 10:00–10:45 都有空，三个人能一起开会的时间有多长？

**默认只处理你发来的文字**，例如翻译、审阅代码片段、比较方案。它不能打开链接、运行命令、修改文件或操作账户。不要投递秘密、个人资料或未经允许发送给模型的内容。

## 首次接入

| 在哪里 | 做一次 |
| --- | --- |
| Mac | [安装并启动信箱服务](SETUP.md#mac)。需要已登录的 Codex CLI，无需打开 Codex 桌面应用。 |
| Runtime Cell | [加两个目录挂载](SETUP.md#cell)。发件箱可写，收件箱只读。在空闲时重建该服务一次。 |
| DSH 网页 | 在「插件 → 发现」刷新索引，安装并启用「任务委托」(`dsh-agent-mail`)，按提示重启。 |

在新对话中说 **「用 handoff_probe 测一下信箱，告诉我可以委托给谁，不发任务。」** 看到 `reachable` 和 `host-codex` 后，试上面的例子。预期答案为 10:15–10:45，共 30 分钟。探测本身不会启动 Host 模型。

如果 DSH 中途重启，告诉新对话 **「继续等投递号 …，别重新发」**。原任务已完成就直接取回答案，尚在处理就重新等待。请保留提交时的投递号。

## 日常启停

在 Mac 终端按需执行一行。启动后随用户登录运行，停用保留待办。

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" start
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" status
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" stop
```

[只读自检与备份](SETUP.md#自检与备份) · [安装与故障处理](SETUP.md) · [其他 Agent 接入](PROTOCOL.md) · [复现实验](VALIDATION.md) · [演进记录](ROADMAP.md)
