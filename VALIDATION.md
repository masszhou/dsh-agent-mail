# 验证

## 无网络测试

```sh
node --test test/*.test.mjs
python3 -m unittest discover -s test
```

覆盖投递、状态、去重、链接和畸形输入拒绝、权限参数拒绝、目标限制、调用限额、敏感格式过滤、中断、超时、撤销、重启恢复及可选处理器。

## 跨进程实测

需要已安装的 Podman、可信本地 DSH 镜像（含构建完成的 /opt/dsh）和已登录的 Codex CLI。将示例镜像名替换为本地镜像。请从可信源码目录运行。

```sh
python3 test/replay.py localhost/example-dsh:latest
```

脚本创建私有临时信箱和无网络的临时 Cell。DSH 使用真实 Agent Loop、原生工具注册表、jobs 完成唤醒和一个测试模型适配器。适配器通过标准输入输出调用独立的 Codex 模型选择工具，不读取已有 Cell 的配置。Host 处理器另起一次 Codex 执行。成功路径共五次模型调用，可能计费。

验收样本为三人排班。模型自行选择提交工具，DSH 在收到完成通知后按同一编号查询，并回答「10:15–10:45，共 30 分钟」。Host 记录一次 accepted、dispatching、running、completed，无重复调用或人工提醒。回执挂载写入被拒绝，卸载后两个工具消失。

此实验不覆盖长期运行的 Cell、其他模型提供商、睡眠唤醒和系统通知送达。无需访问真实项目。
