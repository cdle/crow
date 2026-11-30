# 贡献指南

请先阅读 [协议说明](docs/protocol.md)，理解正向和反向 h2mux 会话的区别。

## 本地开发

需要 `go.mod` 指定版本或更新的 Go 工具链。依赖版本固定在 `go.mod` / `go.sum` 中。

```sh
make build
make check
make race
```

修改 Go 文件后运行 `make fmt`。提交时应包含相关测试、文档和示例配置的同步修改。不要提交私钥、真实 UUID、运行时配置或构建产物。

## 测试要求

网络行为应通过实际连接验证，不以实现细节的镜像断言代替行为测试。修改数据通道时，应覆盖：

- A 的 SOCKS5 → B 的 TCP/UDP 服务。
- B 的虚拟 IP → A 的 TCP/UDP 服务。
- 多台 A 同时连接 B，A1 经 SOCKS5 → B → A2，UDP association 可访问多个 peer。
- 并发连接共享 h2mux 底层传输，且子流互不串数据。
- 断连、取消、超时、错误身份和资源清理。
- 首次身份生成、加入认证、地址持久化、重启后租约稳定、网段切换及状态损坏拒绝。

TUN 创建需要 Linux 的相应权限。应在隔离网络命名空间或专用测试容器中运行特权测试，不修改开发机默认路由。普通 `go test ./...` 不应要求 root。

Linux TUN 的构建标签是 `with_gvisor`，`make` 默认启用该标签，平台条件会在其他系统排除 TUN 实现。隔离测试的入口为：

```sh
CROW_TUN_TEST=1 go test -tags with_gvisor ./internal/tun -run '^TestTUNIntegration$' -v
```

此测试自行通过 `unshare --net` 重新执行，只有确认进入新网络命名空间后才改动网络。运行环境需要 `unshare`、`/dev/net/tun` 及创建网络命名空间和 TUN 的权限。也可以在编译机生成测试二进制，再传到 Linux 上执行：

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go test -tags with_gvisor \
  -c -o /tmp/crow-tun.test ./internal/tun
# 在有上述能力的隔离 Linux 测试环境运行
CROW_TUN_TEST=1 /tmp/crow-tun.test -test.run '^TestTUNIntegration$' -test.v
```

完整 CLI 测试会在新网络命名空间中启动 A/B、配置 TLS、创建 B 的 TUN，并以 UID/GID 65534、零有效 capabilities 运行 A：

```sh
make build
sudo python3 tests/e2e_linux.py --binary "$PWD/bin/crow"
```

该测试需要 Python 3、`iproute2`、`util-linux`、OpenSSL 和 `/dev/net/tun`。它验证虚拟 IP 的 TCP/UDP、A 的 SOCKS5、并发业务流、服务端先发数据、空 UDP 数据包及停止后的接口清理。CI 的 Linux TUN 任务会执行这两个隔离测试；无需在真实业务网络上运行测试服务。

协议变更需更新协议版本和 [docs/protocol.md](docs/protocol.md)，并说明旧客户端的行为。不要把另一个多路复用协议标记为 h2mux，也不要扩大对第三方客户端的兼容性声明而缺少互操作测试。

## 提交与评审

一个修改围绕一个可评审的问题。提交说明写清触发条件、行为变化及实际运行过的测试。性能结论需要给出测试环境和可复现方法，不根据实现推算吞吐量。

依赖更新需要检查许可证、最低 Go 版本和协议行为。Go 模块没有预设公开托管地址；在决定发布位置后，再统一修改模块路径和导入路径。
