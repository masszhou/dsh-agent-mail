# DSH Agent Mail · 任务委托

DSH 在容器里开发和测试。遇到容器做不了的步骤，它可以自动查找 Host 已授权的工作，提交请求并等候原会话被唤醒。Host 也能要求 Cell 补测一次。无需人转发消息或轮询。

例如，跨平台发布要求 Linux 和 macOS 分别验收。Cell 跑 Linux 测试，Mac Codex 在独立工作区检查候选。Host 再用原始文件独立验证，通过后才允许把已批准的制品切换到指定的本地目录。DSH 收到证据后核对版本和结果。

**初始安装只提供文字处理。** 验证和发布需由可信的 Host 流程[单独授权](PLANS.md)。Cell 不能发送命令、目录、批准位或凭据来取得执行权限。同一信箱内所有写入者都能触发可用计划，请只开放可以由该信箱自动触发的动作。

## 接入

1. Mac [安装并启动后台](SETUP.md#mac)。需要已登录的 Codex CLI，无需打开桌面应用。
2. Runtime Cell [挂载两个目录](SETUP.md#cell)。发件箱可写，收件箱只读。已有挂载可沿用。
3. 在 DSH「插件 → 发现」安装或更新「任务委托」。安装源为 [DSH 插件索引](https://github.com/masszhou/dsh-plugin-index)。
4. 空闲时按 DSH 提示重启。在新会话说「只用 handoff_probe 查看能力，不提交任务」。核对目标、权限和可用计划。

## 日常操作

```sh
cd "$HOME/Library/Application Support/AgentMailbox"
python3 -EsB bin/mail.py start
python3 -EsB bin/mail.py status
python3 -EsB bin/mail.py status --watch
python3 -EsB bin/mail.py plans
python3 -EsB bin/mail.py stop
```

`ANSWER` 表示收到文字回答。核验需要 `HOST_VERIFIED` 和正确的制品摘要。`PROMOTED` 表示本地目录切换及读回成功。远程部署、登录和业务验收仍需各自的证据。

[权限、升级与故障处理](SETUP.md) · [授权与回退](PLANS.md) · [协议](PROTOCOL.md) · [验证](VALIDATION.md)
