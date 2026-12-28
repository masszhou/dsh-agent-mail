# Host 自主取源码

DSH 可以委托一次验收，只告诉 Host 要检查的目标和版本。仓库地址和分支由 Host 长期授权指定。Cell 无需挂载代码仓库，也无需复制源码或接触 Git 凭据。

## 开通

按[长期授权](GRANTS.md)创建私有授权文件。以下示例让 Host 原生 CLI 在每次委托时自行获取 GitHub 私有分支。只在 Host 填写实际的仓库和分支。

```json
{
  "target": "sample-check",
  "project": "sample",
  "runtime": "host-cli",
  "scope": "inspect",
  "report": true,
  "input": "git",
  "repository": "git@github.com:example/sample.git",
  "ref": "refs/heads/main",
  "brief": "Verify this project offline with synthetic test data."
}
```

如需 Linux 隔离环境，将 `runtime` 设为 `isolated-linux`，并按长期授权指南提供本地镜像的 `image`。GitHub SSH 授权只用于 Host 读取指定仓库。访问其他账号、生产系统或推送 Git 均需另行授权。

| Host 配置 | 取到的版本 |
| --- | --- |
| `git@github.com:example/sample.git`，省略 `tracking` | Host 借助已有 SSH 身份代理读取 GitHub 分支，适合私有仓库 |
| `https://github.com/example/sample.git`，省略 `tracking` | 临时匿名读取公开分支，拒绝重定向、其他域名和含认证信息的地址 |
| 本地绝对路径，如 `/srv/projects/sample`，省略 `tracking` | 本地 `refs/heads/main` |
| 本地路径，`"tracking": "origin"` | 本地已有的 `refs/remotes/origin/main`。Host 不联网更新它，缺失时直接阻止 |

**SSH 前提**　Host 后台进程必须继承有效的 `SSH_AUTH_SOCK`，身份代理中须已有获准读取仓库的身份，系统也须已信任 GitHub 的主机密钥。仅接受上表示例中的 SSH 格式。取源时使用系统 SSH，禁用身份文件、交互提示、配置加载、代理转发和已知主机写回。缺少登录或主机校验失败会阻止委托。不要把密钥、令牌、代理路径或 SSH 配置写进授权文件。Cell、模型和项目程序都不需要 SSH 代理。

**本地仓库**　支持普通克隆或裸库。授权前请确认仓库由 Host 用户拥有，且只有可信进程能写入。由可信流程独立更新本地分支。源码读取器不使用原仓库配置、工作树、暂存区、钩子、凭据助手或额外对象库。

## 版本与证据

未指定版本时读取所选分支的当前提交。也可指定能从该分支到达的完整 40 位小写提交 ID。**授权覆盖该分支可达的历史版本**，请先确认这些版本也适合交给执行模型。需要固定历史版本时，Host 可能从 GitHub 下载整条分支历史。补问和恢复沿用已确定的版本。

证据记录提交、树、分支、文件数和字节数。所有普通文件保持原始字节和执行位，包括安全隐藏文件、二进制和空文件。原生 CLI 的临时副本额外带有独立的单提交浅仓库，可用 `git rev-parse HEAD` 和 `git status --porcelain` 核对。它保留该提交原有作者和提交说明，不拷贝祖先对象、远端配置或钩子。

## 拒绝条件

源码总计最多 100 MiB、每文件最多 16 MiB、文件和目录合计最多 20,000 项。路径最多 512 个 UTF-8 字节、32 层。远端包大小检查上限 512 MiB。链接、子模块、Git LFS 指针、空目录、路径穿越、大小写或 Unicode 归一化冲突、不完整对象和命中的敏感内容都会阻止整次取源码，不会静默删文件后继续验收。

检测覆盖常见私钥、已知令牌形态、敏感路径和配置中的口令等，不能证明仓库没有秘密。普通测试文本和变量名可能通过。源码、提交信息及测试输出可能进入模型上下文。只能授权已审查、允许交给模型的仓库。含有真实凭据或未获准外发的历史记录时，应先准备独立的安全源码库。勿将 Host 的私有目录、工作树或凭据挂进 Cell。
