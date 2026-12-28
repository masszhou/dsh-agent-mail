# DSH Agent Mail · 任务委托

在 DSH 对话里交代任务。Host 收件后按本机权限处理，完成或受阻时通知 DSH 原对话取回结果。中间不用你复制粘贴。

> 请交给 host-codex 算一下，甲 09:00–11:00、乙 10:15–12:00、丙 10:00–10:45 都有空，三个人能一起开会的时间有多长？

**默认只处理你发来的文字**。Host 还可以单独[授权读取指定文件或运行一项固定的离线检查](SETUP.md#host-权限)。这些模式都不能访问线上账户、部署或修改原工作区。不要投递秘密、个人资料或未经允许发送给模型的内容。

## 首次接入

| 在哪里 | 做一次 |
| --- | --- |
| Mac | [安装并启动信箱服务](SETUP.md#mac)。需要已登录的 Codex CLI，无需打开 Codex 桌面应用。 |
| Runtime Cell | [加两个目录挂载](SETUP.md#cell)。发件箱可写，收件箱只读。在空闲时重建该服务一次。 |
| DSH 网页 | 在「插件 → 发现」刷新索引，安装并启用「任务委托」(`dsh-agent-mail`)，按提示重启。 |

在新对话中说 **「用 handoff_probe 检查每个目标的权限，不发任务。」** `reachable` 只表示信箱连通。查看 `access` 中各个目标的权限。用 `text-only` 试上面的例子，预期答案为 10:15–10:45，共 30 分钟。探测本身不会启动 Host 模型。

如果 DSH 中途重启，告诉新对话 **「继续等投递号 …，别重新发」**。原任务已完成就直接取回答案，尚在处理就重新等待。请保留提交时的投递号。

## 日常启停

在 Mac 终端按需执行一行。启动后随用户登录运行，停用保留待办。

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" start
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" status
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" status --watch
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" stop
```

`status` 显示受理前拒绝和任务进度。用 `status <id>` 查看时间线。用 Ctrl-C 退出观察，后台仍会工作。

[升级和回退](SETUP.md#升级和回退) · [安装与故障处理](SETUP.md) · [其他 Agent 接入](PROTOCOL.md) · [复现实验](VALIDATION.md) · [演进记录](ROADMAP.md)
