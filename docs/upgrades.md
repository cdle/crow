# 远程升级

B 通过已认证的反向 h2mux 控制流请求 A 升级。A 不接受任意 URL，也不需要 GitHub token。B 的 resolver 只读取公开 `cdle/crow` release API，要求平台归档和 `SHA256SUMS`，并验证 GitHub release/CDN 主机、版本标签和 SHA-256。

GitHub 元数据、校验清单和归档使用独立的 HTTP/1.1 HTTPS 客户端，避免部分网络路径在 HTTP/2 握手后等待响应超时；Crow 节点之间仍使用 h2mux。元数据解析最多 30 秒，A 下载归档最多 5 分钟，超时后保留当前版本并报告错误。

GitHub Actions 在推送 `vMAJOR.MINOR.PATCH` 标签或手动选择已有标签时，先运行全包 race 测试和 `go vet`，再构建 `linux/{amd64,arm64}`、`darwin/{amd64,arm64}` 和 `windows/amd64`。每个 `crow-<goos>-<goarch>.tar.gz` 只含一个根目录可执行文件，发布同时包含 `SHA256SUMS`。版本只有在工作流成功发布 release 及校验清单后才能被 B 解析。

B 面板可以提交空版本（最新稳定）或精确 `v*` 标签。B 根据 A 通过认证控制流报告的平台选择资产，将任务持久保存。已报告升级能力和平台的 A 离线时仍可排队，任务等待下一次控制连接；B 重启后需先等 A 重新报告运行信息，才能提交新任务。A 端处理流程如下：

1. 通过 HTTPS 下载并限制 64 MiB 压缩包，校验 SHA-256。
2. 解压时拒绝路径穿越、链接、额外文件和超过 128 MiB 的展开内容。
3. 对候选程序运行 `version`，并运行 `check -config <绝对配置路径>`。
4. 将候选保存在 `<state_file>.updates/updates/<版本>-<归档SHA256>/`，更新该目录上层的 `active.json` 选择清单和 `<state_file>.updates/transaction.json` 事务日志，然后由 `crow run` 启动器启动 worker。
5. worker 重新连接 B 后，B 发送匹配任务 ID 的确认。候选 worker 启动后 30 秒内没有确认、候选提前退出或完整性校验失败时，supervisor 选择上一版本并记录 `rolled_back`；下载、校验或烟测失败则记录 `failed`。

升级只替换 A 的选择清单，不覆盖原始安装程序；因此没有 root 权限也能运行。身份状态、配置文件和 `<state_file>.ssh_host_key` 不在归档中，升级不会重置它们；同一 B 网段内，UUID 对应的虚拟 IP 保持。要让旧 A 获得升级能力，先用普通部署包安装支持 supervisor 和控制协议的版本。
