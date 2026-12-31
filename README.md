# DSH Agent Mail · 任务委托

DSH 在容器里开发，遇到权限或环境限制时自主委托 Mac 上的 Codex。Host 在项目授权内选择工具并执行。DSH 收到回执后自动醒来、核验证据，继续工作。你在 App 处理许可和凭证，在 DSH 反馈测试结果和产品决定，无需转发消息。

**0.17.4 支持双向委托与受控生产运维。** 同一件工作可以跨会话、重启和多个提交接续。Host 按项目保存已验证的工具、Skill 和经验，DSH 收到结果后独立复核。Host 和安装工具使用 Rust，菜单栏使用 SwiftUI，Cell 插件使用 JavaScript。[验证方法](VALIDATION.md) · [升级对照](MIGRATION.md)

**每次开窗只需确认一次。** DSH 提出测试目标，Host 根据项目设置列出本次操作、工具、期限和回收责任。在 Mac「待处理」核对后批准。已批准的开窗工具如绑定 1Password，Host 会先检查字段能否读取。需要处理时，在「待处理」按提示操作后点「已处理，继续」。此时还没有启动部署命令。测试结果直接回复 DSH。关窗后恢复项目默认范围。

**真人测试直接回复 DSH。** Host Codex 获取源码、准备依赖、部署和预检。就绪后，DSH 给出地址、操作步骤、预期结果和截止时间。你用自己的浏览器测试，直接回复 DSH「这里报错了，请排查」「我还需要一点时间」或「测完了，请回收」。Mac 任务概览显示本次授权，时间线区分许可和实际调用。

## 接入一次

1. **Mac**　[安装并启动后台](SETUP.md#mac)，为允许的项目[开通执行权限](GRANTS.md)。新信箱默认只处理文字。需要已登录的 Codex CLI，无需打开桌面应用。
2. **Runtime Cell**　[挂载](SETUP.md#cell)可写的发件箱和只读的收件箱。已有挂载可沿用。在 DSH「插件 → 发现」刷新[插件索引](https://github.com/masszhou/dsh-plugin-index)，安装或更新「任务委托」，空闲时按提示重启。
3. **确认**　在新会话说「只用 handoff_probe 查看能力，不提交任务」。应看到协议 6、`work.bidirectional=true` 和匹配的项目授权 `grants`。人工测试还要有匹配的 `windows`。[如何开启限时保留](GRANTS.md#限时保留环境)。`plans` 留给可选的单次操作，可以为空。

插件会把[委托指南](PROTOCOL.md#新会话与接续)随工具加载到新会话。换会话后，DSH 可用 `handoff_history` 找回在途委托，用 `handoff_probe` 核对当前窗口，再决定是否接续。

**时限从环境就绪起算。** 默认 60 分钟，含延期最多 120 分钟。到期由 Mac 发起回收，离线、休眠或缺少许可可能导致延迟。请保持 Host 在线，等 DSH 核对回收结果后再停用。普通临时部署仍在当轮执行结束前撤回。

## 日常操作

**Mac 菜单栏**　[打开 Agent Mail](macos/README.md)，在「项目授权」接入已有的 Mac CLI 目标，或直接添加 Git 项目。DSH 提交后，点纸飞机查看待审请求和执行证据。可选手动或 Codex 自动审阅，支持已有 CLI 登录、1Password、单次粘贴和 Mac 钥匙串。已有授权不会因安装 App 自动扩大。

1Password 字段引用可长期保留。读取失败时，App 提示应检查的保险库、条目和字段。只在 1Password 中更新，不要把密码发给 DSH。

在「设置 → Host Codex」选择模型与推理强度，默认继承本机配置。「项目授权 → 项目设置」可单独覆盖。DSH 原会话会收到接收、待授权和执行进度。用「任务 → 概览」核对实际模型与 Token 用量。[详细说明](macos/README.md)

平时直接给 DSH 开发目标。要在 Mac 查看进度、启停后台，可使用以下命令。

```sh
cd "$HOME/runtime-services/agent-mail"
./start.command
./status.command
./watch.command
./plans.command grants
./stop.command
```

| 回执 | 能证明什么 |
| --- | --- |
| `ANSWER` | 收到文字回答 |
| `BUDGET_REQUIRED` | 等待本人追加时间，保留原工作编号 |
| `EXEC_UNCERTAIN` | 运行结果不明，先核实副作用，不能重投 |
| `CELL_INPUT_REQUIRED` | Host 正等待 DSH 补充证据 |
| `AGENT_INCOMPLETE` | 只有部分证据，任务未完成 |
| `AGENT_EXECUTED` | Host 执行了命令并观察到验证成功 |
| `AGENT_DELIVERED` | Host 还保存了文件，获准的副本会回传 Cell |
| `PROMOTED` | 单次发布计划已切换本地制品并读回 |

看探测结果里的 `grants`。原生执行选 `runtime=host-cli`，完整源码看 `input=git`，报告看 `report=true`。部署还需要 `staging=true`，公网预览需要额外的 `remote=true` 和独立服务商授权。普通授权不包含生产。

**跨会话协作。** DSH 在指定会话用 `handoff_inbox` 接收 Host 发来的独立问题。Host 在执行中也可请求技术补证。人只需处理权限、方向、预算和真人测试。按目标累计执行时间，默认两小时。切换会话或修改源码不会给同一事项重置计时。[如何接手](PROTOCOL.md#双向协作)

执行结束后核对 `report_path` 指向的文件。它记录源码清单、命令与输出摘要、脱敏节选和实测结果。业务是否通过由 DSH 按原目标单独判断。

[授权范围](GRANTS.md) · [升级与故障处理](SETUP.md) · [单次计划](PLANS.md) · [协议](PROTOCOL.md) · [验证](VALIDATION.md)
