# 配置和运行

## 准备地址

B 的 TCP 监听地址必须能被 A 主动访问。A 不需要公网地址或入站端口映射。

地址由 B 统一管理。B 的 `network` 定义虚拟网段，默认 `10.253.240.0/24`。A 首次运行时生成并保存随机 UUID，B 在验证 `join_key` 后分配并保存该 UUID 的虚拟 IP。A 的配置不包含虚拟网段或虚拟 IP，连接时由 B 下发。

默认地址关系：

- B 管理的网段：`10.253.240.0/24`
- B 服务别名：`10.253.240.1`
- 通常首台加入的 A：`10.253.240.2`，以 B 实际分配结果为准
- 通常第二台加入的 A：`10.253.240.3`，以 B 实际分配结果为准
- B 的 TUN 地址：`10.253.240.254/32`

`network` 必须为规范的网络前缀，至少容纳 8 个地址。Crow 为地址规划保留网段首尾地址，B 服务别名和 peer IP 使用中间的主机地址。省略 B 的 `virtual_ip` 时取网段首个主机地址；省略 `tun.address` 时取最后一个可用地址，使用主机前缀。B 为专用 `network` 安装一条到 `crow0` 的子网路由，使新设备加入后无需重建路由。B 拒绝发往尚未分配的虚拟地址的请求，避免再次经系统路由进入 TUN。

B 的服务别名供 A 的 SOCKS5 请求使用，不需要把它绑定到 B 的网卡上。默认网段保留网络地址、末地址、B 服务别名和 TUN 地址，因此可为 A 分配 252 个地址；已有离线设备的租约不会自动回收。

`10.253.240.0/24` 与 Tailscale 常用的 `100.64.0.0/10`、EasyTier 默认 DHCP 网段 `10.126.126.0/24` 不重叠。这些软件和物理局域网都允许自定义网段，不能仅凭默认值保证无冲突。启动 TUN 时，B 检查已有接口地址和非默认路由；网段重叠会拒绝启动，保留已有网络配置。默认路由不会因此被视为地址冲突。

自定义网段只需修改 B 的 `network`，并使显式设置的 B 服务别名、固定 peer IP 和 TUN 地址满足对应的配置约束；A 的身份配置不需要改变。B 不会静默切换网段。修改 `network` 后，B 会重新分配已知 UUID 的地址并保存旧状态备份；已经使用旧虚拟 IP 的应用需要改用新地址。

为兼容旧配置：未写 `network`、但显式写了 B 的 `virtual_ip` 时，IPv4 从该地址推导 `/24`，IPv6 推导 `/64`。建议在维护旧配置时补上明确的 `network`。旧配置显式指定的 `tun.address` 不会被默认值覆盖。

上游地址范围依据：Tailscale 官方文档「Reserved IP addresses」及 EasyTier 官方文档「快速组网」。记录的是它们常见或默认的范围，不是对其他组网软件可用地址的限制。

示例中 `B.example` 是占位主机名，需要替换成实际地址及 TLS 证书名称。

## TLS

默认启用 TLS 1.3。B 配置证书、私钥；A 验证证书链及主机名，不提供跳过校验的选项。

使用私有 CA 时，可用下面的 OpenSSL 命令生成测试证书。把 `B.example` 换成 A 实际使用并准备校验的名称。若直接使用 IP，在 SAN 中使用 `IP:实际地址`。

```sh
umask 077
openssl req -x509 -newkey rsa:3072 -sha256 -nodes \
  -keyout ca-key.pem -out ca.pem -days 365 \
  -subj "/CN=Crow private CA" \
  -addext "basicConstraints=critical,CA:TRUE" \
  -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -new -newkey rsa:3072 -nodes \
  -keyout server-key.pem -out server.csr \
  -subj "/CN=B.example"

cat > server-ext.cnf <<'EOF'
subjectAltName=DNS:B.example
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
EOF

openssl x509 -req -in server.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -out server.pem -days 90 -sha256 \
  -extfile server-ext.cnf
```

B 需要 `server.pem` 和 `server-key.pem`；A 只需要 `ca.pem`。CA 私钥用于后续签发，应单独保存，不放进 A、B 的运行目录。采用系统信任 CA 时，A 可省略 `ca_file`。

TLS 文件的相对路径以进程工作目录解析；`state_file` 的相对路径以配置文件所在目录解析。常驻服务建议使用证书和配置的绝对路径。配置文件包含加入密钥或旧式 UUID，建议设置为仅运行用户可读。

`tls.insecure_plaintext: true` 可显式关闭 TLS，只用于可信的隔离测试环境。该字段不能与其他 TLS 字段同时配置；它不改变 UUID 身份识别机制。

## 配置字段

未知字段和包含多个顶层 JSON 值的配置会被拒绝。

| 字段 | 模式 | 含义 |
| --- | --- | --- |
| `mode` | 两端 | `client` 表示 A，`server` 表示 B |
| `server` | A | B 的 `host:port` |
| `uuid` | A | 可选；省略时从状态文件载入或首次生成随机 UUID |
| `join_key` | 两端 | 新设备加入 B 所需的共享密钥，16–1024 字节 |
| `state_file` | 两端 | A 的身份或 B 的租约状态文件；默认配置文件路径加 `.state.json` |
| `listen` | B | 接收入站通道的 `host:port` |
| `network` | B | B 管理的虚拟网段，默认 `10.253.240.0/24` |
| `virtual_ip` | B | A 通过 SOCKS5 访问 B 本地服务的别名，默认网段首个主机地址 |
| `target_host` | 两端 | 服务映射目标的 IP 字面量，默认 `127.0.0.1` |
| `socks_listen` | 两端 | 本机免密 SOCKS5，只接受回环 IP 字面量 |
| `peers` | B | 可选的旧式固定绑定；使用 `join_key` 自动加入时无需预列设备 |
| `tls` | 两端 | TLS 身份和验证配置 |
| `mux.max_connections` | 两端 | 复用连接上限，默认 `1`，允许 `1..8` |
| `mux.min_streams` | 两端 | 新建连接前的流数阈值，默认 `16`，允许 `1..1024` |
| `reconnect.min_delay_ms` | A | 反向重连的最小等待时间，默认 `200` |
| `reconnect.max_delay_ms` | A | 反向重连的最大等待时间，默认 `10000` |
| `tun.enabled` | B | 是否创建 Linux TUN |
| `tun.name` | B | 接口名，默认 `crow0` |
| `tun.address` | B | 接口地址和前缀，默认网段最后可用地址的主机前缀；默认网段下为 `10.253.240.254/32` |
| `tun.mtu` | B | 默认 `1400`，配置允许 `1280..9000` |

A 的 `socks_listen` 默认 `127.0.0.1:1080`。B 不设置该字段时不提供 SOCKS5 调试入口。

`mux.max_connections` 不是最大业务连接数。HTTP/2 子流可共享底层连接；提高连接上限应根据实际负载测量决定，不能等同于按比例提高吞吐量。

B 中显式配置的多个 peer 的名称、UUID 和虚拟 IP 分别唯一，peer 地址必须属于 B 的 `network`。动态分配会排除这些固定地址。TUN 接口地址不能与服务虚拟 IP 相同；TUN 使用的地址族必须与 B 的 `network` 一致，自动加入模式也会在配置检查时验证。

## 状态文件和恢复

示例显式配置 `state_file`。A 的文件保存本机随机身份，B 的文件保存网段及 UUID→虚拟 IP 租约。省略该字段时，路径为配置文件路径加 `.state.json`，例如 `config/client.json.state.json`。显式相对路径相对于配置文件所在目录解析。

状态文件在 Unix 上使用 `0600` 权限，并通过临时文件、同步和原子替换保存。Windows 部署还应使用运行用户的私有目录和合适的 ACL。文件操作使用进程锁：B 在运行期间独占租约文件，A 在首次创建或读取身份时加锁。旁边的 `.lock` 文件可能一直保留，操作系统锁会在关闭或进程退出时释放；不要在进程运行期间删除它。

状态损坏时启动失败，不会悄悄为 A 重新生成身份或清空 B 的地址记录。状态文件应放在本机持久磁盘；同一 A 的身份文件只用于该设备。

- 同一 `network` 内，A 重连、A/B 重启以及连接顺序变化不会改变已有租约。
- 离线租约不会过期或自动转给其他设备。地址池满时新设备加入失败，已有设备仍保留地址。
- 改变 B 的 `network` 时，已知 UUID 会按确定顺序重新分配到新网段，旧状态保存在 `.bak` 备份中。保留的 UUID 身份不变，虚拟 IP 会变化。
- 同一网段内修改保留地址或固定 peer 绑定，与已有租约冲突时会报错，避免静默移动现有设备。

备份时保存 A 的身份文件、B 的租约文件和两端配置。恢复前停止对应 Crow 进程，再恢复文件及其仅运行用户可读写的权限；恢复 B 旧租约时也应恢复与该文件匹配的 `network`。A 丢失身份文件后会被视为新设备，B 丢失租约文件后无法保证原地址；不要把删除状态当作普通重启操作。

`join_key` 存在两端配置中，使用 `crow keygen` 生成并替换公开示例值。加入过程由 TLS 保护，不记录密钥到日志。旧式显式 `uuid` 与 `peers` 仍可使用；动态自动加入必须配置加入密钥。

## 多客户端和中转

同一个 B 可连接多台 A。示例文件 `examples/server.json` 提供网段和加入密钥；`examples/client.json` 对应 A1，`examples/client-a2.json` 对应 A2。每台 A 使用独立的状态文件，首次运行时自行生成身份；两台 A 使用同一个 B 的加入密钥。

| 请求 | 路径 |
| --- | --- |
| B 访问 A1 | B 应用 → A1 虚拟 IP → `crow0` → A1 反向通道 |
| A1 访问 B | A1 本机 SOCKS5 → B → B 的 `target_host` |
| A1 访问 A2 | A1 本机 SOCKS5 → B → A2 反向通道 → A2 的 `target_host` |

每台 A 都只需主动连接 B；A1 和 A2 不需要能直接连通。B 始终承担跨设备中转，不提供 P2P 模式。已配置 peer 默认可以相互访问服务，当前没有单独的 peer 间访问规则。

添加设备只需在新 A 配置正确的 B 地址、TLS 和加入密钥后启动。B 在保存租约后接纳该设备，无需重启。修改 B 的网络、加入密钥或旧式固定 peer 配置仍需重启 B；运行中的连接会断开，A 会重连。这里的地址分配属于 Crow 的已认证注册协议，不使用 DHCP 广播或二层自动发现。

B 可以直接用虚拟 IP 访问服务。A 没有 TUN，因此 A 的应用主动访问其他节点时需要 SOCKS5。B 所在物理局域网的其他设备也不会自动获得这些路由。

## 启动与停止

先检查配置：

```sh
./bin/crow check -config client.json
./bin/crow check -config server.json
```

`check` 校验配置和 TLS 文件，不创建接口。与当前操作系统接口、路由的冲突检查在 `run` 启动 TUN 时执行。

A 正常用户运行；B 只在启用 TUN 时需要创建接口和路由的权限。实际启动前确认没有其他接口占用配置名称。

```sh
./bin/crow run -config client.json
sudo ./bin/crow run -config server.json
```

使用 `SIGINT` 或 `SIGTERM` 停止。正常退出会关闭会话和 SOCKS5 连接，并清理 Crow 创建的 TUN 资源。对于被强制终止的进程，应检查接口与路由状态后再重新启动。

源码目录位于 NAS 时，可在编译机构建，再把二进制放到目标机器运行。编译不需要在存储服务器或路由器执行。

## systemd 常驻服务

Linux 可选用 [B 服务模板](../examples/crow-server.service) 或 [A 服务模板](../examples/crow-client.service)。模板采用独立的 `crow` 系统用户，二进制放在 `/opt/crow/crow`，配置放在 `/etc/crow/server.json` 或 `/etc/crow/client.json`，运行状态保存在 `/var/lib/crow`。A 不授予任何 capability；B 以普通 `crow` 用户运行，仅授予创建 TUN 和路由所需的 `CAP_NET_ADMIN`，并允许访问 `/dev/net/tun`。

以下命令以 Debian/Ubuntu 的首次安装为例，先将对应架构的二进制及所需配置复制到目标机器。已有 `crow` 系统用户时跳过创建用户这一步：

```sh
sudo useradd --system --user-group --home-dir /var/lib/crow \
  --shell /usr/sbin/nologin crow
sudo install -d -m 0755 /opt/crow
sudo install -m 0755 ./bin/crow /opt/crow/crow
sudo install -d -o root -g crow -m 0750 /etc/crow
sudo install -d -o crow -g crow -m 0700 /var/lib/crow
```

准备部署配置时，把 `state_file` 设为 `/var/lib/crow/server.state.json` 或 `/var/lib/crow/client.state.json`，并为 TLS 文件使用绝对路径。模板限制可写目录为 `/var/lib/crow`，因此不要沿用公开示例中的相对状态路径，以免尝试写入只读的 `/etc/crow`。新装 A 保持不填写 `uuid`；迁移已有节点时应先停止旧进程，将原身份或租约状态复制到新路径，并设置为 `crow:crow`、`0600`。

例如在 B 上安装已填写实际参数的配置、证书与服务：

```sh
sudo install -o root -g crow -m 0640 server.json /etc/crow/server.json
sudo install -o root -g crow -m 0640 server.pem /etc/crow/server.pem
sudo install -o root -g crow -m 0640 server-key.pem /etc/crow/server-key.pem
sudo install -m 0644 examples/crow-server.service \
  /etc/systemd/system/crow-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now crow-server
sudo systemctl status crow-server --no-pager
sudo journalctl -u crow-server -n 50 --no-pager
```

在 A 上安装客户端配置；使用私有 CA 时一并安装 `ca.pem`，并把配置中的 `tls.ca_file` 指向 `/etc/crow/ca.pem`：

```sh
sudo install -o root -g crow -m 0640 client.json /etc/crow/client.json
sudo install -o root -g crow -m 0640 ca.pem /etc/crow/ca.pem
sudo install -m 0644 examples/crow-client.service \
  /etc/systemd/system/crow-client.service
sudo systemctl daemon-reload
sudo systemctl enable --now crow-client
sudo systemctl status crow-client --no-pager
sudo journalctl -u crow-client -n 50 --no-pager
```

采用系统信任 CA 时跳过复制 `ca.pem`，并省略 `tls.ca_file`。A 的 SOCKS5 默认仍监听 `127.0.0.1:1080`，由本机应用使用。每个模板会先执行 `crow check`；运行异常退出时自动重启，手动停止使用 `systemctl stop crow-server` 或 `systemctl stop crow-client`。修改配置后使用对应的 `systemctl restart`，状态文件会继续保留。

安装命令需要管理员权限，A 服务进程本身不需要管理员或网络管理权限。两端配置保存 `join_key`，B 的证书私钥保存在 `/etc/crow/server-key.pem`；恢复时保留这些文件、A 的身份状态及 B 的租约状态，并恢复相同路径和权限。CA 私钥继续单独保存，不复制到运行目录。

## 无 TUN 调试

B 可以设置 `tun.enabled` 为 `false`，并设置：

```json
"socks_listen": "127.0.0.1:1081"
```

然后在 B 用 SOCKS5 访问 A 的虚拟 IP：

```sh
curl --socks5-hostname 127.0.0.1:1081 http://10.253.240.2:8080/
```

这用于验证反向通道和端口映射；普通应用直接访问虚拟 IP 仍需 TUN 或其他入口。

## 故障定位

| 表现 | 检查 |
| --- | --- |
| A 无法连接 B | B 的监听地址、防火墙、端口映射及 A 的出站网络 |
| TLS 校验失败 | 证书名称、有效期、A 的 CA 文件及双方时钟 |
| peer 无法注册 | 两端 UUID、B 的 peer 配置及反向连接日志 |
| 新设备无法加入 | 两端 `join_key`、B 的地址池是否已满、状态文件写权限和锁 |
| B 虚拟 IP 不通 | A 是否在线、B 的专用子网路由、TUN 权限及目标服务是否监听 |
| TUN 启动报告地址重叠 | B 的 `network`、已有网卡地址和非默认路由；选择另一个网段并调整 B 的地址配置 |
| 只有某些端口失败 | 相应服务是否存在，以及 `target_host` 是否能连接该端口 |
| TCP 成功但 UDP 失败 | 应用是否使用 UDP ASSOCIATE、UDP 目标是否应答、控制 TCP 是否仍打开 |
| 连接中断后业务失败 | 重新建立应用连接；Crow 不恢复已断开的 TCP 流 |

验证端口时运行真实应用请求。`ping` 成功表示该 VIP 的 Crow Echo 往返成功，不能证明目标 TCP/UDP 服务可用。

## 内置 SSH

A 默认关闭内置 SSH。B 面板为每个节点保存策略并通过认证控制流下发；策略包括启用标志、虚拟端口（默认 22）和最多 64 把公钥。启用时，发往 A 虚拟 IP 上该端口的 TCP 请求交给内置 SSH；关闭后恢复普通 `target_host` 端口映射。A 不创建物理 SSH 监听端口，本机原有服务继续按原地址提供访问。

启用后，连接在 A 进程用户下运行；交互 shell 使用 PTY，exec 使用精简的环境变量和 shell。主机密钥持久保存在 `<A.state_file>.ssh_host_key`，因此升级和重启不会改变指纹。停用 SSH、改变端口或改变公钥会关闭已有 SSH 会话；检测到控制流断开或超时时也会关闭会话并回到 disabled，重连后重新应用策略。当前发布平台中的 Linux 和 macOS 支持内置 SSH，Windows 会报告不支持。

例如面板显示 A 的运行用户为 `crow`，把该节点的虚拟端口设为 `2222` 并添加自己的公钥后，使用对应私钥连接（地址以实际分配为准）：

```sh
ssh -i ~/.ssh/id_ed25519 -p 2222 crow@10.253.240.2
```

首次连接时可将主机指纹与面板显示值核对。SSH 提供 shell、PTY 和 exec；当前不提供 SFTP 子系统、代理转发或端口转发。

## 真实 VIP Echo

B 的 TUN 为发往已分配 A 虚拟 IP 的 ICMP Echo 请求执行真实往返：B TUN → 反向 carrier → A 回显 → B TUN。每个请求有 3 秒超时、并发和速率限制；离线、未分配或没有返回内容时不会伪造 Echo Reply。A 不创建 TUN 或 raw socket，普通用户即可运行。Echo 只证明该 VIP 的 Crow 隧道往返，不证明任意 TCP/UDP 服务正在监听；服务验证仍应使用实际应用请求。

## 远程升级

B 面板的升级按钮调用 `POST /api/nodes/{uuid}/upgrade`。公开发布由 GitHub Actions 在 `cdle/crow` 的 `v*` 标签构建 Linux、macOS 和 Windows 归档及 `SHA256SUMS`；B 可请求最新稳定版本或精确标签。A 按自身平台下载，限制压缩包 64 MiB、展开后 128 MiB，只接受 GitHub release 下载主机和允许的 CDN 重定向。

A 运行 `crow run` 后，由普通用户启动器管理 worker。候选程序先通过 `crow version` 和 `crow check -config` 检查，再在 `<state_file>.updates/updates/` 下保存候选与 `active.json` 选择清单；事务日志位于 `<state_file>.updates/transaction.json`。候选 worker 启动后必须在 30 秒内重新连接 B 并获得确认，否则回滚到上一版本。升级成功后保留选择的版本、UUID、同一 B 网段内的虚拟 IP、配置和 SSH 主机密钥；下载、选择和回滚文件都在 A 状态目录旁，不覆盖 root 拥有的原程序。已报告升级能力和平台的 A 离线时仍可排队，在下次控制连接时执行；不支持升级的旧 A 需要先用普通部署包安装一次新版本。
