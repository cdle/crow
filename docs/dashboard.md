# B 控制面板

B 内置控制面板，显示节点在线状态、UUID、名称、虚拟 IP、连接来源、首次加入、
最近状态变化、本次在线时长，以及正向和反向物理连接数。节点可按名称、UUID、IP 搜索，
按在线状态筛选。加入日志记录首次加入、再次加入、认证拒绝、上线和离线，最新记录在前，
可按类型筛选。节点还显示 A 的构建版本和运行平台，支持管理 SSH 策略及提交远程升级。页面每五秒自动刷新，也可手动刷新，所有资源均嵌入程序。

## 配置

在 B 的配置中增加：

```json
{
  "dashboard": {
    "listen": "127.0.0.1:18090",
    "credential_file": "/etc/crow/dashboard.credential",
    "state_file": "/var/lib/crow/dashboard.state.json"
  }
}
```

`listen` 必须是回环 IP 和端口，面板仅可在 B 开启。`credential_file` 存放 16 至 1024
字节的单行管理员密码，允许末尾一个换行；用户名固定为 `admin`。凭据文件由
`root:crow` 持有，权限 `0640`，面板密码应与节点加入密钥不同。配置检查会读取并验证
凭据文件，错误时拒绝启动。

`state_file` 是独立历史文件，不能与凭据文件或租约文件共用。省略时默认为 B 租约路径加
`.dashboard.json`。服务用户需要对父目录有写权限。历史文件通过异步合并写入和原子替换
保存，权限 `0600`；正常停止时刷新至磁盘，最近 500 条事件跨重启保留。损坏的历史文件
会导致启动失败，需要恢复有效备份或将损坏文件移走后重新创建。面板会显示后续保存错误。

## 外部访问

每个页面、脚本、样式和 API 均要求 HTTP Basic 认证。外部访问通过 Nginx 提供 HTTPS，
把请求代理到回环监听端口，并传递 `Authorization` 头。tlite 的部署入口使用
`https://derp.toolcalls.org:18443/`，回环上游为 `127.0.0.1:18090`。TLS 使用该域名的现有
证书，凭据文件保存在 `/etc/crow/dashboard.credential`，不包含在 A 下载包或源码仓库中。

Nginx 必须保留包含端口号的 `Host`，并允许保存多个公钥时的请求体大小：

```nginx
client_max_body_size 1m;
proxy_set_header Host $http_host;
proxy_set_header Authorization $http_authorization;
proxy_set_header X-Forwarded-Proto https;
```

使用 `$host` 会丢掉 `:18443`，使浏览器的同源写请求被拒绝。

`GET /api/status` 返回 `summary`、`nodes`、`events`。修改 SSH 策略使用
`PUT /api/nodes/{uuid}/ssh`，提交升级使用 `POST /api/nodes/{uuid}/upgrade`；其他方法返回 `405`。
接口不返回加入密钥、面板密码、TLS 私钥或 CA 私钥。部署后可用浏览器访问，按提示输入
`admin` 和面板密码。

## 状态含义

“在线”表示至少一个经过认证的正向或反向物理连接仍然存在，连接数按 carrier 计，
不是业务流数量。全部连接关闭后记录离线；断电或链路中断时，显示更新取决于传输层
检测断开的时间。重启时历史节点先显示离线，A 重连后恢复在线。

现有租约会作为离线节点导入；安装面板前的首次加入时间无法追溯，显示为空。日志从面板
启用后开始记录，不会根据旧租约编造历史。`最近记录` 表示加入或连接状态变化时间，
不是定时心跳。A 每次重新建立 carrier 会先重新认证，因此正常复用过程也可能产生
“再次加入”记录。

## SSH 与升级 API

写请求必须使用 `Content-Type: application/json` 和 `X-Crow-Request: 1`。浏览器的
`Origin` 必须与面板同源；`Sec-Fetch-Site` 只能为 `same-origin` 或 `none`。无这些
浏览器头的命令行客户端仍需认证和请求标记。服务拒绝跨站请求和 preflight，不提供 CORS。

`GET /api/status` 返回 `summary`、`nodes` 和 `events`。节点包含 `id`、`virtual_ip`、`online`、carrier 数、`build_version`、`goos`、`goarch`、`upgrade_supported`、`ssh`、`ssh_status`、`ssh_error`、`ssh_user`、`ssh_host_key_fingerprint` 以及 `upgrade`。`online` 只表示至少一个认证 carrier 存在，不表示目标业务端口健康。

SSH 设置使用：

```text
PUT /api/nodes/{uuid}/ssh
Content-Type: application/json
X-Crow-Request: 1

{"enabled":true,"port":2222,"authorized_keys":["ssh-ed25519 AAAA..."]}
```

内置 SSH 默认关闭。端口是 A 虚拟地址上的选择器，默认 22；A 不创建物理 SSH 监听端口。最多 64 把公钥，公钥必须是单行 `authorized_keys` 格式；证书、DSA 和带 options 的条目不接受。关闭 SSH 或修改端口/公钥会撤销现有会话。A 检测到控制流断开或超时时恢复关闭状态，重新连接后再应用 B 保存的策略。状态中的用户、主机指纹和应用结果只由认证控制通道报告，不能由 HTTP 请求伪造。

远程升级使用：

```text
POST /api/nodes/{uuid}/upgrade
Content-Type: application/json
X-Crow-Request: 1

{"version":"v1.2.3"}
```

空版本选择最新稳定发布；填写 `v*` 语义版本标签选择精确版本。响应为 `202` 后，可通过 `upgrade.status` 观察任务状态，包括 `resolving`、`pending`、`downloading`、`prepared`、`restarting`、`starting`、`applied`、`rolled_back` 或 `error`/`failed`。已报告升级能力和平台的节点离线时仍可排队；任务保存在 B 状态文件中，A 重连后下发。B 重启后会重新等待 A 报告能力，尚未支持升级的旧 A 需要先安装新版本。

升级只使用公开 `cdle/crow` GitHub Actions 发布资产和 `SHA256SUMS`。B 根据 A 报告的 `goos/goarch` 选择归档，A 下载后限制压缩包 64 MiB、展开内容 128 MiB，并执行版本和配置 smoke check。详细生命周期见 [远程升级](upgrades.md)。

`ssh_status` 为 `pending`、`applied`、`error`、`offline` 等应用状态，`applied` 表示已应用策略，策略本身可以是关闭。未提交过升级的节点状态为 `idle`。节点的 `upgrade` 还包含任务 `id`、目标 `version`、错误和请求/完成时间；每个节点同时只能存在一个执行中的任务。
