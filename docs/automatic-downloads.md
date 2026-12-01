# A 端包的自动编译与下载

发布器在 a1708 上通过 launchd 每五分钟检查 GitHub `cdle/crow` 的 `main`。
新提交先通过 Go 全包 race 测试和 vet，再交叉编译为静态 Linux amd64 程序。
tlite 提供 TCP `18088` 的静态 HTTP 下载服务。A 包内包含连接当前 tlite B 的配置、
安装脚本和 systemd 单元，不包含 UUID、身份状态或任何私钥。当前 B 的传输入口为
`crow.toolcalls.org:24443`，使用该域名的公开受信任证书；A 使用系统信任库，包内不含
私有 `ca.pem`。采用私有 CA 的其他部署仍可配置随包附带 CA 公共证书。

## singleflight 与发布规则

- 所有定时、手动触发共用进程级 `flock`。并发调用等待当前任务结束并复用结果。
- 同一源码提交及同一 B 加入配置只构建一次；B 加入密钥、CA、入口、TLS 服务名或
  信任模式变更也会触发重打包。
- 失败结果共享并冷却 60 秒，避免等待者逐个重新编译。下次定时检查可重试。
- 进程退出或崩溃自动释放内核锁，不删除锁文件，不依赖容易过期的 PID 文件。
- 构建失败保留当前下载包。上传后先核对 SHA-256、包内清单、B 配置一致性，
  并在 tlite 真实执行 Linux 程序的配置检查，再使用包内服务名和信任配置对运行中的 B
  完成 TLS 1.3 握手；校验失败时保留原下载包。验证通过后以原子替换发布完整文件。
- 下载请求直接读取已经发布的静态文件，不会启动编译进程；下载并发与构建并发独立。
- 保留最近三个版本包及其校验文件。`latest.json` 记录源码提交、构建时间、版本和校验值。

发布代码是 `scripts/publish_client.py`，包模板是 `packaging/client/`。
`tests/test_publisher.py` 覆盖八进程成功共享、失败共享、进程被杀后的锁恢复和状态恢复。

## a1708 上的运行位置

发布器及私有配置位于 `~/Library/Application Support/CrowPublisher/`，构建缓存位于其
`work/`。配置包含 GitHub 仓库、Go 路径、SSH 别名和 B 公网入口；真实加入密钥通过
SSH 在打包时读取，不写入仓库或发布器日志。临时包在任务结束后删除。

`config.json` 的 `server` 设置连接地址，`tls_server_name` 设置证书校验名称。
`tls_ca_file` 设置 B 上的 CA 文件路径；显式设为 `null` 或空字符串时使用 A 主机的系统
信任库，省略时兼容旧部署的 `/etc/crow/ca.pem`。省略 `tls_server_name` 时仍兼容
`crow-b.internal`。当前配置为：

```json
{
  "server": "crow.toolcalls.org:24443",
  "tls_server_name": "crow.toolcalls.org",
  "tls_ca_file": null
}
```

A 主机需有可用的系统根证书，例如 Debian/Ubuntu 的 `ca-certificates`。
公开证书正常续期无需重新打包 A；私有 CA 文件内容变化会触发重打包。

launchd 单元为 `~/Library/LaunchAgents/org.cdle.crow.publisher.plist`，每 300 秒检查一次，
登录时启动。a1708 必须开机、网络可用且该用户已登录；休眠或关机时暂停自动更新，
tlite 继续提供最后成功发布的包。发布日志自动轮转，每份 1 MiB，保留三个备份。

```sh
python3 "$HOME/Library/Application Support/CrowPublisher/publish_client.py" \
  --config "$HOME/Library/Application Support/CrowPublisher/config.json" --check-now
launchctl print gui/$(id -u)/org.cdle.crow.publisher
```

## tlite 上的位置

- B 配置、加入密钥：`/etc/crow/server.json`，`root:crow 0640`
- B 当前证书对：`/etc/crow/tls-current/fullchain.pem`、
  `/etc/crow/tls-current/privkey.pem`，`root:crow 0640`
- 证书签发与续期：`/etc/letsencrypt/live/crow.toolcalls.org/`；部署钩子
  `/etc/letsencrypt/renewal-hooks/deploy/crow.sh` 更新证书并重启 B
- 旧私有 CA 和身份保留在 `/etc/crow/ca.pem`、`/etc/crow/server.pem`、
  `/etc/crow/server.key`、`/etc/crow/pki/ca.key`，不再被当前 B/A 配置引用
- 下载服务私有设置：`/etc/crow/downloads.json`，`root:root 0600`
- Nginx 下载站配置：`/etc/nginx/conf.d/crow-downloads.conf`
- 发布目录：`/srv/crow-downloads/<随机路径>/`
- 下载入口：`http://<tlite公网地址>:18088/<随机路径>/crow-a-linux-amd64.tar.gz`

随机路径只写入机器上的私有设置和交付链接，不提交到 GitHub。包包含可加入 B 的真实
密钥，持有下载链接即可获取该密钥。HTTP 不加密，应只把链接交给要接入的设备。
修改 B 加入密钥会使后续自动发布包更新，已下载的旧包需要重新下载。

## A 端使用

解压后执行 `sudo sh ./install.sh`；使用 systemd，以普通用户 `crow`、零 capability
运行。默认 SOCKS5 为 `127.0.0.1:1080`。也可在用户可写目录执行 `./run.sh` 前台运行。
此包当前在 A 使用 SOCKS5，A 不创建 TUN。

每台 A 首次启动自动生成独立 UUID。重复安装保留该机的
`/var/lib/crow/identity.state.json`；不要复制已生成的身份到另一台 A。
已有配置会在安装前保存到 `/var/backups/crow/client-before-install-*`。

这里的自动下载发布器负责生成部署包；它不是已安装 A 的远程升级器。已支持升级的 A 可由 B 面板直接选择 GitHub release，流程和回滚见 [远程升级](upgrades.md)。尚未支持控制协议的旧 A 仍需重新下载并运行安装脚本一次。
