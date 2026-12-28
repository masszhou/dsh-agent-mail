# DSH Agent Mail

在 DSH 对话里把任务交给 Mac 上的 Codex，答案回到原对话。你不需要复制任务、打开另一个对话或转发回答。

> 请交给 host-codex 算一下，甲 09:00–11:00、乙 10:15–12:00、丙 10:00–10:45 都有空，三个人能一起开会的时间有多长？

Mac 收到委托后启动一次独立的 Codex。DSH 收到完成通知，查回答案「10:15–10:45，共 30 分钟」。

**默认只分析你提供的文字。** 可以委托翻译、审阅代码片段、比较方案。仅发链接时它不能打开网页，也不能运行命令、修改文件或操作账户。请勿投递秘密、个人资料或未经允许发送给模型的内容。

## 首次接入

| 在哪里 | 要做什么 |
| --- | --- |
| Mac | [安装并启动信箱服务](SETUP.md#mac)。Mac 需要已登录的 Codex CLI，无需打开 Codex 桌面应用。 |
| DSH 容器 | [添加两个目录](SETUP.md#cell)，发件箱可写，收件箱只读。在空闲时重建该服务一次。 |
| DSH 网页 | 在「插件 → 发现」中刷新索引，安装并启用「任务委托」(`dsh-agent-mail`)。按提示重启，在新对话中试上面的例子。 |

## 已安装后怎样启停

在 Mac 终端按需执行一行。启动后随用户登录运行，停用保留待办。

```sh
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" start
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" status
python3 -EsB "$HOME/Library/Application Support/AgentMailbox/bin/mail.py" stop
```

[权限与故障处理](SETUP.md) · [如何复现实验](VALIDATION.md)
