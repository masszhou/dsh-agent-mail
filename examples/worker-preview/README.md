# 临时公开预览

可选的 Mac Host 驱动，只用于**自有非生产 Cloudflare 账号**。安装插件不会启用云端写入。未获明确授权时请保持停用。试运行会真的创建、更新、删除一个全新的 Worker，也可能产生费用。只有已经公开、允许再次发布的文件才适用。`no-store` 和 `noindex` 不能限制访问。

## 在 Host 单独安装

从仓库根目录执行。使用新的私有目录，不挂载给 Cell，也不放入项目工作区。需要与 Wrangler 兼容的 Node.js 和 npm。

```sh
(
  set -eu
  umask 077
  dir="$HOME/agent-mail-worker-preview"
  mkdir -m 700 "$dir"
  install -m 600 examples/worker-preview/driver.py "$dir/driver.py"
  cd "$dir"
  npm install --prefix "$dir" --save-exact --no-fund --no-audit wrangler@4.173.1
  ./node_modules/.bin/wrangler login
)
```

使用运行后台的同一用户，在可信浏览器完成 Wrangler 登录。选用只含测试资源的账号，确认它已启用 `workers.dev`，具备读取账号和 Worker 版本、创建、部署及删除测试 Worker 的权限。授权范围以服务商登录页为准。驱动使用 Wrangler 保存的登录，不接收令牌或账号参数。多个账号无法自动选择时会暂停。

## 启用与回收

按[长期授权](../../GRANTS.md)设置 `runtime=host-cli`、`input=git`、`report=true`、`staging=true`。指定获准的公开 GitHub HTTPS 仓库和分支，同时设置 `preview_driver` 为私有副本的绝对路径、`preview_domain` 为自己的 `<subdomain>.workers.dev`。这些字段只写入 Host 私有授权。授权期间，能写入该信箱的进程都可能触发真实发布。

Host 按提交原文选择最多 200 个 UTF-8 文件，合计不超过 1 MiB。驱动先确认随机名称不存在，再发布固定静态 Worker。Host 独立检查 HTTPS 内容，撤回后核对 410 或 404，最后删除并通过 CLI 复查资源已消失。

若中断，保留私有目录及其中的 `.ownership`。核对遗留记录和自有测试账号，只对该记录的名称重试回收。下列命令需要先将 `WORKER_NAME` 设为该名称。

```sh
cd "$HOME/agent-mail-worker-preview"
printf '{"action":"delete","name":"%s"}\n' "$WORKER_NAME" | python3 -EsB driver.py
```

只有 `state=deleted` 表示已确认删除。无法确认归属时停止操作，在服务商控制台人工核对。撤销长期授权不会清除已发布的资源。
