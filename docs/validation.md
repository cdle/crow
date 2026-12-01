# 验证记录

本记录描述本次实际执行的验证，不代表 GitHub Actions 已经运行，也不是吞吐量基准。

## 2026-11-29：静态 peer 版本的历史验收

本节最初记录静态 peer 版本的验收，因此下方保留当时的 `10.203.0.2` 和逐 peer 主机路由结果。当前默认网段已改为 `10.253.240.0/24`，动态加入使用 B 的专用子网路由；后续变更应以相应回归记录为准。

构建和 Go 测试在 a1708（Intel macOS）执行。Linux 完整 CLI 测试在 NAS 的临时网络 namespace 中执行；NAS 没有编译代码，测试未修改其宿主路由。

该阶段代码在 Go 1.26.8 与 1.27.4 上的竞态测试均通过，`go vet` 通过。Linux amd64/arm64、macOS amd64/arm64、Windows amd64 制品均已构建到当时的 `dist/`，并以 `dist/SHA256SUMS` 实际校验；该阶段 Linux ARM64 制品重新执行完整 CLI 测试通过。这些结果不代替下方自动加入和持久化版本的回归记录。

已验证的功能：

- VLESS 请求固定字节序列、IPv4/IPv6/域名编码、截断输入和非法字段拒绝。
- UUID 错误拒绝；TLS 证书信任、主机名匹配及错误 CA 拒绝。
- 正向和反向各 24 个并发 TCP 子流，以及 UDP，复用计数确认为每个方向一条底层连接。
- SOCKS5 CONNECT、UDP ASSOCIATE、多个 UDP 目标、来源端口绑定、分片拒绝、控制连接关闭。
- SSH 类服务端先发数据、TCP 半关闭、远端连接失败反馈。
- 首个空 UDP 数据报；同一个 UDP association 交替访问虚拟 IP 和实际 IP 时，回包来源地址保持正确。
- 反向通道重连；客户端关闭后拒绝新连接；尚未使用的反向连接关闭后回收。
- Linux TUN 真实 TCP/UDP；只添加指定 peer 主机路由；取消后删除接口；路由冲突保留原有路由。

完整 CLI 测试使用 `tests/e2e_linux.py`。A 使用 UID/GID 65534，读取 `/proc/<pid>/status` 确认 `CapEff=0`。B 创建 `crow0`，系统路由查询确认 `10.203.0.2` 经过该网卡。

实际通过的 CLI 场景：

```text
A uid=65534, effective capabilities=0
B interface=crow0, virtual-IP route=crow0
B→A: 24 concurrent TCP streams, 65536 bytes each, payload verified
B→A: UDP, including an empty datagram
A→B: unauthenticated loopback SOCKS5 TCP and UDP
TLS certificate validation enabled
server-first TCP verified
SIGTERM removes B's interface and routes
```

这里的字节数是测试载荷大小，不是性能估算。

## 多客户端互访回归

`TestMultiplePeersTCPUDP` 已实际执行并通过竞态检测。测试同时连接两个具有不同 UUID 和虚拟 IP 的 A，在相同端口上提供不同的响应，验证：

- B 能根据虚拟 IP 选择 A1 或 A2。
- A1 经本机 SOCKS5、通过 B 中转访问 A2；A2 也能反向访问 A1。
- A1 的同一个 UDP association 可交替访问两个 peer，响应内容和来源虚拟 IP 不混淆。
- 两台 A 各使用一条正向载体和一条反向载体。

```sh
go test -tags with_gvisor -race -run '^TestMultiplePeersTCPUDP$' \
  -v ./internal/tunnel
```

该测试验证中心中转和服务互访，不表示 A 的操作系统已获得透明虚拟网卡或二层广播能力。

## 2026-11-29：自动加入、持久化和子网路由回归

当前自动加入和持久化代码在 a1708 上使用 Go 1.27.4 完成全部 Go 包的竞态测试和 `go vet`，均通过。Linux amd64/arm64、macOS amd64/arm64、Windows amd64 五个目标的交叉构建通过。交叉构建不等同于在这些系统上实际运行；本节完整 CLI 验收运行于 Linux amd64。

更新后的 `tests/e2e_linux.py` 使用 `join_key` 和 B 的 `network`，不再为 A 预填 UUID 或为 B 预填 peer。测试二进制在 a1708 本地交叉编译，实际 CLI 在本机 Colima 的一次性 Linux 容器内运行：开始测试前断开容器网络桥接，再进入独立网络 namespace。所需 `NET_ADMIN` / `SYS_ADMIN` 仅授予隔离测试运行器；A 以 UID 65534 运行，并读取 `/proc/<pid>/status` 确认其有效 capabilities 为零。测试结束后已清理容器、二进制和临时文件。

本次完整 CLI 验证通过：

- A 自动生成 UUIDv4，B 自动认证加入并分配租约；读取真实状态文件验证地址属于 B 的网段，且未使用保留地址。
- B 为 `10.253.240.0/24` 安装且仅安装一条经 `crow0` 的精确子网路由。
- B 使用默认状态文件路径，A 使用相对于配置目录的状态文件路径；状态文件权限为 `0600`，A 的身份文件归其运行用户所有。
- B→A 的 24 个并发 TCP 流，每条传输并校验 65,536 字节；TCP 服务端先发数据、反向 UDP 和空 UDP 数据报均通过。
- A 的免密回环 SOCKS5 正向 TCP/UDP 及 UDP 回包地址映射通过，TLS 证书校验保持启用。
- 停止并重启 A、B 后，读取状态确认 UUID 和虚拟 IP 未改变，再次验证正向/反向 TCP，以及含空数据报的反向 UDP。
- 首次运行和重启后的 `SIGTERM` 均删除 B 的 TUN 接口及对应子网路由。

实际 CLI 输出：

```json
{
  "result": "PASS",
  "a_uid": 65534,
  "a_cap_eff": "0",
  "b_interface": "crow0",
  "network_route": "10.253.240.0/24",
  "automatic_uuid": true,
  "automatic_enrollment": true,
  "state_mode": "0600",
  "restart_preserves_uuid_ip": true,
  "reverse_tcp_streams": 24,
  "payload_bytes_each": 65536,
  "reverse_udp": true,
  "forward_socks_tcp_udp": true,
  "tls": true,
  "server_first": true,
  "empty_udp": true,
  "sigterm_cleanup": true
}
```

状态存储单独通过竞态测试和 `go vet`，并交叉编译了 Windows amd64 和 Linux arm64 的测试二进制；状态测试实际运行于 a1708。覆盖并行首次创建身份、32 个并发独立租约、改变加入顺序后的地址保持、地址池耗尽、损坏或重复键 JSON 拒绝、进程间文件锁、写盘失败时保留已有内存状态，以及 IPv6 和固定地址。修改网段时，测试验证按确定顺序重新分配地址，并精确保留迁移前状态为 `.bak`；同网段内保留地址或固定绑定冲突会报错。

TUN 集成测试也在隔离 Linux namespace 中实际运行。动态子网模式不配置静态 peer，真实 TCP 可访问两个虚拟地址，UDP 可访问其中一个地址，并验证只有一条子网路由且关闭后删除。冲突测试确认已有主机路由、主路由表的较大前缀、策略路由表的较大前缀、网段内尚未分配地址的 `/32` 路由，以及没有连接路由的接口地址都能触发拒绝启动，原配置保持不变；默认路由不触发误报。

`examples/crow-server.service` 和 `examples/crow-client.service` 已在实际 Linux 主机上验证为普通 `crow` 用户运行：A 的 capability 集合为空，B 仅获得 `CAP_NET_ADMIN`。服务安装方式见[运行文档](operations.md#systemd-常驻服务)。这项服务验证不替代多主机业务连通性或持续运行性能测试。

## 可复现入口

```sh
make check
make race
```

Linux TUN 单独验证：

```sh
go test -tags with_gvisor -c -o /tmp/crow-tun.test ./internal/tun
sudo env CROW_TUN_TEST=1 /tmp/crow-tun.test \
  -test.run '^TestTUNIntegration$' -test.v
```

完整 CLI 验证：

```sh
make build
sudo python3 tests/e2e_linux.py --binary "$PWD/bin/crow"
```

两个 Linux 测试都会先进入新的网络 namespace。完整 CLI 测试生成临时证书、配置和状态文件，结束后删除；A 进程被降权，B 仅在该 namespace 中创建网卡。完整 CLI 测试包含自动注册和 A/B 重启后的状态保持检查。

## 已处理的依赖问题

并发测试在 Go 1.27.4 配合 `golang.org/x/net v0.57.0` 时触发了 HTTP/2 客户端状态回调锁重入。项目已升级并锁定 `x/net v0.63.0`，其中 `Reserve` 调用已移出该锁；重复并发与竞态测试通过。因此最低 Go 版本为 1.26。

最终持久化回归中，`sing-mux v0.3.9` 又触发了一次 `h2MuxServerSession.Close` 的 `close of closed channel`。检查上游后，固定到包含 `sync.Once`、HTTP/2 body 关闭和会话拨号修复的提交 `6c5b46f55eeb`，模块版本为 `v0.3.10-0.20261125130604-6c5b46f55eeb`。更新后 Go 1.26.8、1.27.4 全包 race、1.27.4 vet 和连续 15 轮 tunnel race 均通过。

同期修复了自动加入模式的 TUN 地址族校验，以及关闭 A 时取消尚在等待 B 注册回复的正向请求。回归还覆盖监听失败释放租约锁、同一身份 32 次并发注册只产生一个租约，以及 A 保持运行时 B 换网段后自动恢复。

最终 Linux amd64 制品的 SHA256 为 `8372634704cfa795403d38777643ace7b264fb033a5f842632948d7dec0cec8a`，已用该制品重新运行隔离 CLI E2E，自动注册、持久化、重启、24 路 TCP、UDP、TLS、无特权 A 和 TUN 清理全部通过。其他平台制品及哈希位于 `dist/`；交叉构建成功不等于已在所有系统运行。

## 验证范围

已在 tcloud、tlite、debian 完成真实公网/NAT 互访、重启和短时观测，详见[三机部署记录](deployment-2026-11-29.md)及其中的原始 JSON。该记录包含功能测试和约 60 秒连续服务检查，不是长期稳定性或吞吐量基准。

尚未声明与第三方 VLESS 客户端的端到端互操作认证。反向注册使用 Crow 自身扩展。当前真实虚拟网卡实现面向 Linux；macOS/Windows 构建可运行 A，不能创建此 Linux TUN。任意顺序的 TCP 双向半关闭尚未完整支持，具体边界见[协议说明](protocol.md#tcp-半关闭边界)。

## 2026-11-30：内置 SSH、真实 ping 和远程升级

a1708 上的全包 `go test -mod=readonly -tags with_gvisor -race -count=1 ./...` 和 `go vet -mod=readonly -tags with_gvisor ./...` 均通过。Linux amd64/arm64、macOS amd64/arm64、Windows amd64 五个平台交叉构建通过；交叉构建不代表已在全部目标系统运行。

`TestLiveSSHPolicyAndRealPeerEcho` 通过真实反向 h2mux 验证：SSH 默认关闭、B 实时修改开关和虚拟端口、多公钥登录、撤销公钥与现有会话、PTY/exec、主机身份持久化，以及控制连接中断后关闭 SSH。Linux SSH 测试也在 UID/GID 65534、无网络、零 capability 的容器中通过。服务模板显式设置 `SHELL=/bin/sh`，供 `nologin` 系统服务账户使用内置 shell。

升级 CLI 测试在 a1708 和 Debian Linux amd64（UID/GID 65534、零 capability、禁止外网）实际通过。测试使用临时 HTTPS release 服务和真实启动器/候选子进程，验证成功切换、候选启动失败回滚、错误 SHA-256 拒绝，以及启动器重启后仍选择已确认版本。UUID、虚拟 IP、配置及 SSH 主机密钥保持。另有回归覆盖首次事务日志写入失败后重试、取消后不再激活、候选完整性检查失败回滚，以及未获 B 确认时停止候选并回滚。

最终 Linux amd64 程序在断开外网的临时容器和独立网络 namespace 中重新执行 `tests/e2e_linux.py`。A 的 UID/GID 为 65534、有效 capability 为零；自动注册、持久 UUID/IP、TLS、24 路 TCP（每路 65,536 字节）、UDP/空数据报、SOCKS5、服务端先发和 SIGTERM 后接口/路由清理均通过。B 通过 raw ICMP socket 向真实 TUN 路由的 A 虚拟 IP 发包，在线和重启后收到内容匹配的 Echo Reply，A 停止后及未分配地址均无应答。

独立 Linux TUN 集成测试同时通过 IPv4/IPv6 Echo、等待真实 peer 回显、离线静默、路由冲突保护和取消清理。GitHub release 的构建脚本已在本地构建并在 Linux 执行归档内程序；实际 Actions 运行和公开发布应以 GitHub 对应运行记录为准。

## 2026-12-01：Web Shell

全包 `go test -mod=readonly -tags with_gvisor -race -count=1 ./...`、`go vet -mod=readonly -tags with_gvisor ./...`、格式检查，以及五个平台交叉构建均通过。Linux amd64 最终程序再次通过隔离 CLI E2E，A 使用 UID 65534、零 capability；自动注册、重启保持身份、24 路 TCP、UDP、SOCKS5、TLS、真实 ping 和停止清理均通过。

`TestBrowserShellRealTunnelPTYAndCleanup` 通过真实 HTTP 票据、WebSocket、反向 h2mux、固定主机指纹的 SSH 和 PTY 验证中文输入输出、初始尺寸、窗口调整、Ctrl+C、退出前最后一段输出、退出码、关闭浏览器连接及 A 断线清理。独立测试覆盖票据过期、重放、节点绑定、跨站拒绝、会话上限和二进制鼠标输入。Web Shell 与普通虚拟端口 SSH 使用独立授权；密钥轮换和控制连接中断会撤销会话。

独立审查发现 Bash 后台任务有独立进程组，原先仅终止登录 Shell 的进程组会漏掉这些任务。现已按 PTY 会话枚举并清理任务进程组；关闭、撤销授权和正常退出三种回归在 macOS 和 Linux 均通过。主动脱离终端会话的守护进程不属于这项清理保证。

前端 JavaScript 语法、24 项模拟协议与会话生命周期检查、HTML 资源引用和 vendor 校验和均通过。终端组件从本地嵌入资源加载，许可证随程序提供。CUA 浏览器服务不可用，因此本轮没有实际浏览器渲染截图或手机键盘交互验证；模拟检查不能替代真实浏览器测试。

## 2026-12-01：Web Shell 字体与背景回归

在 macOS 的 Chrome 158 中实际复现了终端字符间距过大及底部黑条：原字体栈回退到非等宽的 PingFang SC，14px 字号下八个 `i` 与八个 `W` 分别约为 28.67px 和 104.16px。改用包含 Menlo、Monaco 等字体的等宽字体栈后，两者均为 67.43px；相同 1440×756 浏览器视口中的终端由 81×19 恢复为 126×24。终端 viewport 显式沿用主题背景，覆盖 vendor 样式中的黑色默认值。

使用真实浏览器与嵌入资源，配合固定的终端输出及模拟 WebSocket，验证了 1440×756、1920×1080、390×844 和 390×460 视口。中文、ASCII、ANSI 反色正常显示，行列数适配容器，尺寸消息与终端一致，底部余量使用主题背景，辅助功能树仍存在。窄屏首次打开采用 13px 字号。这些检查覆盖浏览器渲染和布局，不替代前述真实隧道与 PTY 测试，也不代表已验证手机实体键盘或 IME。
