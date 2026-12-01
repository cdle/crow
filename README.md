# Crow

Crow 让多台没有 `NET_ADMIN` 权限、位于 NAT 后面的机器 A，通过中心节点 B 双向访问 TCP/UDP 服务。B 决定虚拟网段及每台设备的虚拟 IP，并承担设备之间的中转。

- **B → A：** B 通过 A 的虚拟 IP 访问服务，目标端口保持不变。A 不需要安装虚拟网卡。
- **A → B：** A 上的应用使用本机免密 SOCKS5，访问 B 或 B 能连接的目标。
- **A1 → A2：** A1 使用本机 SOCKS5 访问 A2 的虚拟 IP，流量经过 `A1 → B → A2`。
- **复用：** 使用 VLESS v0、TLS 和 SagerNet `h2mux`。两个方向分别使用复用会话，底层连接均由 A 主动建立。
- **诊断与运维：** B 可对已分配 VIP 发起真实 ICMP Echo 往返；A 还可在虚拟端口提供默认关闭的内置 SSH，并由 B 面板安全下发策略。
- **远程升级：** B 可从公开 GitHub release 选择版本，A 校验、烟测并在未获确认时自动回滚。
- **Web Shell：** B 面板可直接打开 Linux/macOS A 的交互终端，支持中文、窗口调整和 Ctrl+C；无需上传私钥，A 不新增监听端口。

反向注册是 Crow 的协议扩展。Crow 没有把 Xray Mux.Cool 当成 h2mux，也不宣称兼容 Xray 的反向代理。协议边界见 [协议说明](docs/protocol.md)。

```mermaid
flowchart LR
  appA["A1 上的应用"] --> socks["A1: 127.0.0.1:1080<br/>免密 SOCKS5"]
  socks -->|"VLESS + h2mux 正向会话"| server["B: Crow 中转"]
  server --> servicesB["B 的服务 / B 可达的目标"]
  appB["B 上的应用"] --> vip["A1 / A2 的虚拟 IP<br/>B 的 crow0"]
  vip --> server
  server -->|"A1 的反向会话"| client1["A1: target_host:原端口"]
  server -->|"A2 的反向会话"| client2["A2: target_host:原端口"]
```

## 运行条件

| 位置 | 条件 |
| --- | --- |
| A | 可以主动连接 B 的监听地址；普通用户即可运行 |
| B | 有 A 可达的入口；透明访问模式需要 Linux、TUN 和配置接口/路由的权限 |
| 网络 | 选用的虚拟 IP、TUN 地址不与已有网络冲突 |
| 服务 | A、B 的 `target_host` 能访问需要代理的服务 |

虚拟 IP 是 B 的路由和映射标识，不会配置到 A 的系统网卡上。默认 `target_host` 为 `127.0.0.1`，因此服务应监听回环地址或通配地址；服务只监听另一个地址时，应相应修改 `target_host`。A 主动访问其他节点时仍需应用使用 SOCKS5；当前没有客户端 TUN、二层广播或自动发现。

## 构建

安装 Go 1.26 或更新的工具链，最低版本以 `go.mod` 为准：

```sh
make build
./bin/crow version
```

也可以直接构建：

```sh
go build -tags with_gvisor -trimpath -o bin/crow ./cmd/crow
```

A 的客户端可在支持的 Go 平台运行；B 的 TUN 实现面向 Linux。默认 `make build` 包含真实虚拟网卡功能；直接调用 `go build` 时使用上面的 `with_gvisor` 标签。其他系统可用 B 的本机 SOCKS5 入口进行调试。

## 配置两端

配置文件使用 JSON。先生成一个加入密钥，把同一个值填入 B 和允许加入的 A 的 `join_key`：

```sh
./bin/crow keygen
```

[examples/client.json](examples/client.json)、[examples/client-a2.json](examples/client-a2.json) 和 [examples/server.json](examples/server.json) 演示两个客户端接入同一个 B。其中的加入密钥是公开示例，部署时必须换成生成的值。

每台 A 首次运行时生成随机 UUID 并写入自己的状态文件。B 验证加入密钥，为该 UUID 分配虚拟 IP，并持久化 UUID→IP 绑定。同一网段内重连、重启 A 或 B 都保留原 IP。A 不自行选择网段或地址，新设备加入不需要预先写入 B 的 `peers` 或重启 B。

虚拟网段只在 B 的 `network` 中配置，默认 `10.253.240.0/24`。地址状态应保存在各机器的持久磁盘上；两台 A 不应复制使用同一份身份状态文件。配置与恢复说明见[状态文件](docs/operations.md#状态文件和恢复)。

示例中的地址关系为：

| 地址 | 用途 |
| --- | --- |
| `10.253.240.0/24` | B 管理的虚拟网段 |
| `10.253.240.1` | A 通过 SOCKS5 使用的 B 服务别名 |
| `10.253.240.2` | 通常为首台加入设备的地址，以 B 实际分配结果为准 |
| `10.253.240.3` | 通常为第二台加入设备的地址，以 B 实际分配结果为准 |
| `10.253.240.254/32` | B 的 TUN 接口地址，与服务别名及 peer 地址分开 |

该默认值避开 Tailscale 常用的 `100.64.0.0/10` 和 EasyTier 默认 DHCP 网段 `10.126.126.0/24`。其他软件可自定义地址，任何固定默认值都不能保证对所有网络无冲突。B 在创建 TUN 前检查已有接口地址和非默认路由；出现重叠时拒绝启动，需在 B 选择另一个未使用的网段。详见[地址配置](docs/operations.md#准备地址)。

为 B 配置有效的 TLS 证书及私钥。A 的 `tls.server_name` 必须匹配证书；私有 CA 放在 A 的 `tls.ca_file` 中。使用系统信任的 CA 时可以省略 `ca_file`。证书生成、路径和启动说明见 [部署说明](docs/operations.md)。

在两端分别检查配置，再启动服务：

```sh
# B；示例 TUN 模式需要相应权限
sudo ./bin/crow check -config server.json
sudo ./bin/crow run -config server.json
```

```sh
# A；无需 sudo
./bin/crow check -config client.json
./bin/crow run -config client.json
```

## 使用

B 直接访问 A 的虚拟 IP，端口对应 A 上的原端口：

```sh
# A1 / A2 上有相应服务时
ssh user@10.253.240.2
curl http://10.253.240.3:8080/
```

A 使用本机 SOCKS5 访问 B。下面的请求会到达 B 的 `target_host:8080`：

```sh
curl --socks5-hostname 127.0.0.1:1080 http://10.253.240.1:8080/
```

在 A1 上访问 A2 的服务，把目标改为 A2 的虚拟 IP：

```sh
curl --socks5-hostname 127.0.0.1:1080 http://10.253.240.3:8080/
```

这条连接由 B 中转，不会在 A1、A2 之间尝试 P2P 直连。将有效的 `join_key` 配置给新 A 后启动即可加入；B 的租约文件保存其固定地址。上面的示例 IP 要替换为 B 实际分配给对应设备的地址。

SOCKS5 无需用户名和密码，只允许监听回环地址。它支持 TCP CONNECT 和 UDP ASSOCIATE；应用需要自身支持 SOCKS5 UDP，HTTP 代理环境变量不会让所有 UDP 流量自动走代理。

修改目标端口不需要增加端口映射。一个 h2mux 会话承载多个业务流，关闭某个业务流不会要求关闭其他流。底层连接断开时，已建立的业务连接会失败；重新连接后，新的业务连接可以恢复，Crow 不重放应用数据。

当前已验证客户端先结束上传、再读取完整响应的 TCP 半关闭流程。目标服务先关闭发送方向、随后继续等待客户端上传的特殊流程仍受上游 h2mux 服务端接口限制，可能提前结束上传；详见[协议边界](docs/protocol.md#tcp-半关闭边界)。

## 验证与开发

```sh
make test
make race
make vet
make fmt-check
```

Linux TUN 测试应在隔离的网络命名空间中运行，避免测试改变宿主机路由。有关测试入口和约束见 [CONTRIBUTING.md](CONTRIBUTING.md)。不能用 `ping` 替代实际 TCP/UDP 服务验证。

源码仓库为 `cdle/crow`。Linux amd64 A 端部署包可由 a1708 自动检测 GitHub 变更、编译并发布到 tlite；见[自动下载与 singleflight](docs/automatic-downloads.md)。集成测试在临时、隔离的 Linux 环境运行，不安装常驻服务。

## 文档

- [协议与兼容性](docs/protocol.md)
- [配置和运行](docs/operations.md)
- [依赖与许可证](docs/third-party.md)
- [实际验证记录](docs/validation.md)
- [三机部署与观测](docs/deployment-2026-11-29.md)
- [A 端自动编译与下载](docs/automatic-downloads.md)
- [B 控制面板、SSH 与远程升级](docs/dashboard.md)
- [远程升级流程](docs/upgrades.md)
- [tlite 传输证书和本次 TLS 排查](docs/tls-2026-11-30.md)
- [贡献指南](CONTRIBUTING.md)
- [安全报告](SECURITY.md)

## 许可证

Crow 使用 **GPL-3.0-or-later**。完整条款见 [LICENSE](LICENSE)。
