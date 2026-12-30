# 临时公开预览

可选的 Mac Host 驱动，只用于**自有非生产 Cloudflare 账号**。安装插件不会启用云端写入。未获明确授权时请保持停用。试运行会真的创建、更新、删除一个全新的 Worker，也可能产生费用。只有已经公开、允许再次发布的文件才适用。`no-store` 和 `noindex` 不能限制访问。

## 在 Host 单独安装

从仓库根目录执行。每份授权使用独立私有目录，不与其他授权共享 `.ownership`，不挂载给 Cell，也不放入项目工作区。需要 Rust、Cargo 和与 Wrangler 兼容的 Node.js 和 npm。

```sh
(
  set -eu
  umask 077
  dir="$HOME/agent-mail-worker-preview"
  mkdir -m 700 "$dir"
  cargo build --locked --release --example worker-preview
  install -m 700 "${CARGO_TARGET_DIR:-target}/release/examples/worker-preview" "$dir/worker-preview"
  codesign --force --sign - --timestamp=none --identifier app.agentmail.mac.worker-preview "$dir/worker-preview"
  codesign --verify --strict "$dir/worker-preview"
  cd "$dir"
  npm install --prefix "$dir" --save-exact --no-fund --no-audit wrangler@4.173.1
  ./node_modules/.bin/wrangler login
)
```

使用运行后台的同一用户，在可信浏览器完成 Wrangler 登录。选用只含测试资源的账号，确认它已启用 `workers.dev`，具备读取账号和 Worker 版本、创建、部署及删除测试 Worker 的权限。授权范围以服务商登录页为准。驱动使用 Wrangler 保存的登录，不接收令牌或账号参数。多个账号无法自动选择时会暂停。

## 启用与回收

按[长期授权](../../GRANTS.md)设置 `runtime=host-cli`、`input=git`、`report=true`、`staging=true`。指定获准的公开 GitHub HTTPS 仓库和分支，同时设置 `preview_driver` 为私有副本的绝对路径、`preview_domain` 为自己的 `<subdomain>.workers.dev`。这些字段只写入 Host 私有授权。授权期间，能写入该信箱的进程都可能触发真实发布。

Host 按提交原文选择最多 200 个 UTF-8 文件，合计不超过 1 MiB。驱动先确认随机名称不存在，再发布固定静态 Worker。Host 独立检查 HTTPS 内容，撤回后核对 410 或 404，最后删除并通过 CLI 复查资源已消失。

## 异常中断

在包含 `preview_driver` 的 Host 私有授权里加上 `"preview_recovery": true`，可允许后台定期回收。默认关闭。正常流程仍立即删除。

升级时保留同一账号、原私有目录和 `.ownership`。先核对现有资源和任务，无任务运行时再把上述 Rust 可执行文件安装到原目录，重新签名并验证。把 Host 的 `preview_driver` 改为该目录下 `worker-preview` 的绝对路径，重新核对并授权。旧的 Python 入口保持停用。仅更新 Cell 插件不会替换 Host 的工具。

只有授权仍然有效、后台正在运行且进入恢复周期，才会触发检查。驱动保留 **45 分钟**租期，旧记录按文件修改时间推算。到期后只逐个查询本机登记的名称，所有可见版本的标签都匹配才删除。每次最多处理五个，失败留待后续检查。超时上传后即使最初查询显示不存在，也会到期再核对一次。后台停机或授权撤销后不会触发新检查。租期到期本身不会让云端停止服务。

若需手工收尾，请先核对遗留记录和自有测试账号，只对该记录的名称重试回收。下列命令需要先将 `WORKER_NAME` 设为该名称。

```sh
cd "$HOME/agent-mail-worker-preview"
printf '{"action":"delete","name":"%s"}\n' "$WORKER_NAME" | ./worker-preview
```

单次删除返回 `state=deleted` 表示已核验当时资源不存在。恢复结果的 `removed` 为本次确认删除的资源数，`pending` 为仍需处理的过期或无效记录数，未到期的不计入。无法确认归属时停止操作，在服务商控制台人工核对。撤销长期授权不会清除已发布的资源。
