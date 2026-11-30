# 依赖与许可证

Crow 复用已有的 Go 网络组件，具体版本以 `go.mod` 和 `go.sum` 为准。

当前 `sing-mux` 固定为 `v0.3.10-0.20261125130604-6c5b46f55eeb`，对应上游提交 `6c5b46f55eebf347bbdb46ee83a89f24b22a2445`。选择这个提交是因为 `v0.3.9` 在实际竞态测试中触发了 h2mux 会话重复关闭 channel 的崩溃；此提交包含上游的 `sync.Once` 修复、HTTP/2 响应体关闭修复和会话拨号改进。使用固定提交及 `go.sum`，不随上游分支自动更新。

| 直接依赖 | 用途 | 上游许可证 |
| --- | --- | --- |
| `github.com/sagernet/sing` | 网络接口、地址和数据包工具 | GPL-3.0-or-later |
| `github.com/sagernet/sing-mux` | h2mux 多路复用及 TCP/UDP 子流格式 | GPL-3.0-or-later |
| `github.com/sagernet/sing-tun` | Linux TUN 接口及网络栈 | GPL-3.0-or-later |
| `github.com/sagernet/netlink` | Linux 接口地址和路由管理 | Apache-2.0 |
| `golang.org/x/sys` | 平台系统调用和常量 | BSD-3-Clause |
| `golang.org/x/crypto` | SSH 协议、密钥解析和加密原语 | BSD-3-Clause |
| `github.com/creack/pty` | Unix SSH PTY 会话 | MIT |

上游版权和许可证保留在 Go 模块源码中。分发包含这些依赖的二进制时，应同时履行适用的 GPL 源代码提供义务。Crow 自身使用 GPL-3.0-or-later，完整文本见项目根目录的 `LICENSE`。

列出构建使用的全部模块：

```sh
go list -m all
```

本文件没有把 h2mux 描述为 Crow 自行发明的协议；Crow 自定义的部分是反向注册、路由和角色交换，见 [协议说明](protocol.md)。
