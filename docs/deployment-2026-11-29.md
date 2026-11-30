# 三机部署与观测：2026-11-29

源码在 NAS 的 `a1708/Code/crow`，macOS 挂载路径为 `/Volumes/nas/a1708/Code/crow`。所有 Go 编译在 a1708 执行；源代码暂存到 a1708 的 `/tmp` 构建后分发二进制。没有在 r4s、debian 容器或其他部署目标编译。

## 当前拓扑

| 主机 | 角色 | 架构 | 虚拟地址 | 入口 |
| --- | --- | --- | --- | --- |
| tcloud | B，中心中转 | Linux amd64 | `10.253.240.1` 服务别名 | TCP `24443`，TLS 1.3 |
| tlite | A1 | Linux amd64 | `10.253.240.2` | SOCKS5 `127.0.0.1:11081` |
| debian | A2 | Linux arm64 | `10.253.240.3` | SOCKS5 `127.0.0.1:11081` |

B 创建 `crow0`，接口地址为 `10.253.240.254/32`，安装专用路由 `10.253.240.0/24 dev crow0`。A1、A2 都主动连接 B。跨 A 流量经过 B，不做 P2P。

三台均以专用普通用户 `crow` 运行。实际读取 `/proc/<pid>/status`，两台 A 的 `CapEff`、`CapBnd`、`CapAmb` 均为零；B 三项均为 `0000000000001000`，即仅有 `CAP_NET_ADMIN`。三台的 `NoNewPrivs=1`。

tcloud 的 `crow-server.service`，以及 tlite、debian 的 `crow-client.service` 均已启动并设为开机启动。配置及服务模板通过实际 `check` 和 `systemd-analyze verify`。

## 实际验证

以下记录使用最终构建产物，版本显示为 `0.1.0-dev.20261129`：

- B 经真实 TUN 同时访问两台 A 的回环 TCP/UDP 服务。
- A1 经本机免密 SOCKS5 访问 B 和 A2；A2 同样访问 B 和 A1。
- 每个发起端执行 24 路并发 TCP，每路发送并逐字节/哈希校验 65,536 字节。验证服务端先发 banner、客户端先结束上传后收完整响应。
- 同一个 UDP socket/association 交替访问不同 peer，验证响应身份、来源虚拟 IP、普通数据报和空数据报。
- 负载完成时，B 实测有四条物理 carrier 连接；每台 A 两条，分别用于正向和反向 h2mux。连接数并不随 24 个业务流增加。
- 强制结束 tlite 的 A 进程后，systemd 自动拉起，重新连通。
- 重启 B，随后停止 A1、重启 A2、再启动 A1，验证反向加入顺序下两台 UUID 和虚拟 IP 均与原状态完全一致。各阶段重新执行双向 TCP/UDP。
- 继续通过真实 SSH 端口验证：tcloud/tlite 为 `22`，debian 为 `2222`。每台发起端在约 60 秒中完成 14 次 SSH banner 检查，共 42 次，全部成功，期间各自 PID 不变。
- 清理临时 echo/probe 服务、脚本与调试用 systemd override；正式 Crow 服务继续运行。

24 路测试的整组实测用时为 tcloud `17.191 s`、tlite `26.091 s`、debian `26.269 s`，包含 TCP、UDP 等多个步骤，不能换算为网络吞吐量。较早一轮使用 12 秒 socket 超时时发生过超时/连接失败；日志显示探针退出后仍有数据到达。最终轮使用 45 秒 TCP socket 等待时间并通过，现有证据不足以确定早先超时的唯一原因。

约 60 秒观测期间的资源数据：

| 主机 | 实测时长 | SSH 检查 | 结束 RSS | 进程 CPU 时间增量 |
| --- | ---: | ---: | ---: | ---: |
| tcloud | 60.646 s | 14/14 | 18,784 KiB | 0.04 s |
| tlite | 60.652 s | 14/14 | 18,428 KiB | 0.04 s |
| debian | 60.893 s | 14/14 | 16,260 KiB | 0.20 s |

RSS 来自 `/proc/<pid>/status`，CPU 时间增量来自 `/proc/<pid>/stat` 的用户态与内核态 ticks，并除以实际 `SC_CLK_TCK`。这些是该轮轻负载观测结果，不是资源上限或长期稳定性保证。

原始结果：[三机功能测试](validation-data/multihost-2026-11-29.json)、[连续观测](validation-data/observation-2026-11-29.json)。文件不包含加入密钥、UUID 或 TLS 私钥。

## 状态与凭据

| 文件 | 主机 | 用途与权限 |
| --- | --- | --- |
| `/etc/crow/server.json` | tcloud | B 配置、加入密钥，`root:crow 0640` |
| `/etc/crow/client.json` | 两台 A | B 入口、加入密钥、SOCKS 设置，`root:crow 0640` |
| `/var/lib/crow/leases.state.json` | tcloud | 网段和 UUID→IP 租约，`crow:crow 0600` |
| `/var/lib/crow/identity.state.json` | 两台 A | 各自首次生成的 UUID，`crow:crow 0600` |
| `/etc/crow/server.pem`、`server.key` | tcloud | 服务证书与私钥，`root:crow 0640` |
| `/etc/crow/ca.pem` | 三台 | 私有 CA 公共证书 |
| `/etc/crow/pki/ca.key` | 仅 tcloud | 签发用 CA 私钥，根用户私有目录内 `0600` |

加入密钥由安全随机源生成，未写入源代码、测试结果或日志。A 校验证书链及 `crow-b.internal` 主机名，不跳过 TLS 验证。B 服务证书到期时间为 **2027-12-31 13:59:46 UTC**，需在此之前续签；CA 私钥不分发到 A。

`/var/lib/crow` 的权限为 `crow:crow 0700`。普通程序升级只替换 `/opt/crow/crow` 并重启服务，不删除状态文件，因此身份与租约保持。

恢复时先停止对应服务，恢复 `/etc/crow` 配置/TLS 文件及 `/var/lib/crow` 状态，保持上述所有者和权限，再启动。A 的身份文件分别备份，不能互相复制；B 的租约与 `network` 必须对应。更换 B 网段会重新分配 IP，并把旧租约保存为 `leases.state.json.bak`。同网段冲突配置会拒绝启动，损坏状态也不会被自动重置。

每台主机已各自生成并检查可读的初始备份 `/var/backups/crow/initial-20261129.tar.gz`，权限为 `root:root 0600`，包含该机器的配置、证书/私钥、状态和 service 文件，不包含运行中的锁文件。它是本机恢复副本；不要将其中某台 A 的身份恢复到另一台 A。

例如在对应主机恢复时，先把下面的服务名设为 B 的 `crow-server` 或 A 的 `crow-client`：

```sh
crow_unit=crow-client
systemctl stop "$crow_unit"
tar -xzf /var/backups/crow/initial-20261129.tar.gz -C /
systemctl daemon-reload
systemctl start "$crow_unit"
```

## 使用和维护

在 tcloud 直接访问 A 的 SSH 服务，无需额外端口映射：

```sh
ssh 用户名@10.253.240.2
ssh -p 2222 用户名@10.253.240.3
```

A 上支持 SOCKS5 的应用使用 `127.0.0.1:11081`，例如访问 B 已有 HTTP 服务：

```sh
curl --socks5-hostname 127.0.0.1:11081 http://10.253.240.1:8080/
```

服务管理：

```sh
# tcloud
systemctl status crow-server --no-pager
journalctl -u crow-server -n 50 --no-pager
systemctl restart crow-server

# tlite / debian
systemctl status crow-client --no-pager
journalctl -u crow-client -n 50 --no-pager
systemctl restart crow-client
```

二进制位于 `/opt/crow/crow`，其哈希已与 `dist/SHA256SUMS` 核对。一次升级前的二进制保留为 `/opt/crow/crow.previous` 供应急回退；该旧构建缺少本次 h2mux 修复，正常运行应使用当前版本。

此网络提供 TCP/UDP 服务互访。A 没有系统 TUN，主动访问需要 SOCKS5；不提供二层广播、自动发现或 ICMP。目标服务先关闭发送方向、再等待上传的 TCP 半关闭顺序仍有限制，见[协议边界](protocol.md#tcp-半关闭边界)。
