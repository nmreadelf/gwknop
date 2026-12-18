# gwknop 使用与部署指南

本文档说明如何编译、配置和部署 `gwknopd`（服务端）与 `gwknop`（客户端），同时提供 **`nftables`** 与 **`iptables` + `ipset`** 两套完整防火墙配置及 `systemd` 服务托管示例。

---

## 1. 运行前提

- **操作系统**：Linux，内核版本 **>= 5.8**（推荐 >= 6.6 以原生使用 `tcx` 挂载），需开启 BTF（存在 `/sys/kernel/btf/vmlinux`）。
- **防火墙后端（二选一）**：
  - **`nftables`（推荐）**：宿主机启用 `nftables`（内核 `nf_tables`）。
  - **`iptables` + `ipset`**：宿主机启用 `iptables`/`ip6tables` 与 `ipset`（内核需支持 `ip_set`、`ip_set_hash_ip`、`xt_set`）。
- **时钟同步**：建议服务端与客户端均启用 NTP / `chrony` 校时（默认允许时钟偏差 `±60s`）。
- **编译环境（仅构建机需要）**：Go >= 1.24、`clang`（用于 `go generate` 编译 eBPF 字节码）。运行期只需单个静态二进制，无额外依赖。

---

## 2. 编译与安装

```bash
# 生成 eBPF Go 绑定并编译服务端与客户端
make build

# 安装到系统路径
sudo install -m 0755 bin/gwknopd /usr/local/bin/gwknopd
sudo install -m 0755 bin/gwknop  /usr/local/bin/gwknop
```

---

## 3. 生成密钥

使用 `gwknopd keygen`（服务端）或 `gwknop keygen`（客户端）生成 32 字节 Base64 对称密钥（每个 Profile 独立一把密钥）：

```bash
gwknopd keygen
# 或 gwknop keygen
# 示例输出：
# 4u8z9Q2rK1xM7vP3nL6wT0yB5cF8hJ2kN4mQ6sV9xZ0=
```

---

## 4. 配置宿主机防火墙（二选一）

`gwknopd` 只负责往用户预建的纯 IP 集合中写入带 TTL 的 IP，不修改任何防火墙链和规则。

> **静态与动态集合分离**：静态永久白名单（`static_allow_v4`/`v6`，支持单 IP 与 CIDR 网段）与 `gwknopd` 管理的动态临时白名单（`gwknop_allow_v4`/`v6`，带 `timeout`）分开存放，既可避免静态 IP 意外敲门被覆盖为有限 TTL，也方便在静态集合中使用 CIDR 网段。

### 方案 A：nftables（推荐）

> **重要警告（防误清空现有规则）**：如果宿主机**已经存在** `nftables` 规则（例如 Docker、UFW、Firewalld 或已有自定义规则），**切勿直接执行带 `flush ruleset` 的 `nft -f /etc/nftables.conf`**，否则会瞬间清空宿主机全部现有规则！请优先使用下方 **方式 A1（手动命令增量添加）** 或 **不含 `flush ruleset` 的独立表增量加载**。

#### 方式 A1：手动 `nft` 命令增量添加（推荐用于已有规则的宿主机，零破坏）

逐条执行以下命令即可在不影响任何现有规则的前提下，为 TCP 22 端口加上 `gwknop` 保护：

```bash
# 0. 先查看宿主机当前已有表与 input 链，确认是否已有 table inet filter
sudo nft list tables
sudo nft -a list chain inet filter input 2>/dev/null || true

# 1. 确保表存在（若已存在则幂等无副作用，不会清空已有规则）
sudo nft add table inet filter

# 2. 创建静态永久白名单集合（支持单 IP 与 CIDR 网段）并加入自己的管理 IP（防锁死）
sudo nft add set inet filter static_allow_v4 '{ type ipv4_addr; flags interval; }'
sudo nft add set inet filter static_allow_v6 '{ type ipv6_addr; flags interval; }'
sudo nft add element inet filter static_allow_v4 '{ 10.0.0.0/8, 192.168.1.10 }'
sudo nft add element inet filter static_allow_v6 '{ fd00::/8, 2001:db8::10 }'

# 3. 创建 gwknopd 动态临时白名单集合（必须开启 flags timeout）
sudo nft add set inet filter gwknop_allow_v4 '{ type ipv4_addr; flags timeout; }'
sudo nft add set inet filter gwknop_allow_v6 '{ type ipv6_addr; flags timeout; }'

# 4. 创建独立子链 ssh_guard 并写入保护规则（带 counter 流量计数器，便于观测放行与拦截命中数）
sudo nft add chain inet filter ssh_guard
sudo nft add rule inet filter ssh_guard ct state established,related counter accept
sudo nft add rule inet filter ssh_guard ip saddr @static_allow_v4 counter accept
sudo nft add rule inet filter ssh_guard ip6 saddr @static_allow_v6 counter accept
sudo nft add rule inet filter ssh_guard ip saddr @gwknop_allow_v4 counter accept
sudo nft add rule inet filter ssh_guard ip6 saddr @gwknop_allow_v6 counter accept
sudo nft add rule inet filter ssh_guard counter drop

# 5. 确保 input 链存在，并用 insert 将跳转规则插入顶部（避免被已有的 accept 规则提前放行）
sudo nft add chain inet filter input '{ type filter hook input priority 0; policy accept; }'
sudo nft insert rule inet filter input tcp dport 22 counter jump ssh_guard

# 6. 查看各规则实时流量与拦截计数
sudo nft list chain inet filter ssh_guard
```

> **如何安全回滚/移除（不影响其他规则）**：
> ```bash
> # 1. 查出 "tcp dport 22 jump ssh_guard" 对应的 handle 编号
> sudo nft -a list chain inet filter input
> # 2. 按 handle 精确删除跳转规则（将 <HANDLE> 替换为查到的数字）
> sudo nft delete rule inet filter input handle <HANDLE>
> # 3. 删除独立链与集合
> sudo nft delete chain inet filter ssh_guard
> sudo nft delete set inet filter gwknop_allow_v4
> sudo nft delete set inet filter gwknop_allow_v6
> sudo nft delete set inet filter static_allow_v4
> sudo nft delete set inet filter static_allow_v6
> ```

#### 方式 A2：通过配置文件加载（全新主机或独立增量文件）

若使用配置文件（如 `/etc/nftables.d/gwknop.nft`），**文件中不要写 `flush ruleset`**，可安全执行 `sudo nft -c -f /etc/nftables.d/gwknop.nft`（干跑校验）后再 `sudo nft -f /etc/nftables.d/gwknop.nft` 增量加载（注意：若已有 `input` 链且前方已有 `accept` 规则，仍建议用方式 A1 的 `nft insert rule` 控制顺序）：

```nft
table inet filter {
    # 1. 静态永久白名单（由用户自行维护，支持单 IP 与 CIDR 网段，无 timeout）
    set static_allow_v4 {
        type ipv4_addr
        flags interval
        elements = { 10.0.0.0/8, 192.168.1.10 }
    }

    set static_allow_v6 {
        type ipv6_addr
        flags interval
        elements = { fd00::/8, 2001:db8::10 }
    }

    # 2. gwknopd 动态临时白名单（仅由 gwknopd 写入带 timeout 的单 IP，到期内核自动移除）
    set gwknop_allow_v4 {
        type ipv4_addr
        flags timeout
    }

    set gwknop_allow_v6 {
        type ipv6_addr
        flags timeout
    }

    # 独立维护 SSH 端口的放行与隐身丢弃规则（带 counter 流量计数）
    chain ssh_guard {
        # 1. 已建立连接持续放行（避免 TTL 到期后断开已连上的 SSH 长连接）
        ct state established,related counter accept

        # 2. 放行静态永久白名单（双栈）
        ip saddr @static_allow_v4 counter accept
        ip6 saddr @static_allow_v6 counter accept

        # 3. 放行 gwknopd 动态临时白名单（双栈）
        ip saddr @gwknop_allow_v4 counter accept
        ip6 saddr @gwknop_allow_v6 counter accept

        # 4. 其余流量（包含 NEW 与 INVALID）静默丢弃，彻底隐身
        counter drop
    }

    chain input {
        type filter hook input priority 0; policy accept;

        # 将目标端口为 TCP 22 的流量跳转到独立链 ssh_guard
        tcp dport 22 counter jump ssh_guard
    }
}
```

仅当文件确认不含 `flush ruleset`（或是全新无规则主机）时执行增量加载：

```bash
sudo nft -c -f /etc/nftables.d/gwknop.nft   # 先干跑校验语法
sudo nft -f /etc/nftables.d/gwknop.nft      # 增量加载，不清空已有规则
sudo systemctl enable --now nftables
```

#### 运行时手动增删静态永久白名单（nftables）

随时可以通过 `nft` 命令向静态集合添加或移除永不过期的单 IP 或 CIDR 网段：

```bash
# 添加永久静态 IPv4 / 网段
sudo nft add element inet filter static_allow_v4 { 203.0.113.50, 172.16.0.0/16 }

# 添加永久静态 IPv6 / 网段
sudo nft add element inet filter static_allow_v6 { 2001:db8::50 }

# 如需移除某个静态 IP
sudo nft delete element inet filter static_allow_v4 { 203.0.113.50 }
```

> **提示**：
> - `nft add element` 写入的是内核运行时状态，重启后如需持久化，请同步把该 IP/网段写进 `/etc/nftables.conf` 的 `static_allow_v4`/`v6` 中。
> - 如果宿主机只启用 IPv4（配置中留空 `set_v6`），请将 `input` 中的跳转改为 `meta nfproto ipv4 tcp dport 22 jump ssh_guard`，避免误拦截 IPv6 SSH。

---

### 方案 B：iptables + ip6tables + ipset

适用于仍使用 `iptables`（含 `iptables-legacy` 与 `iptables-nft`）的环境，同样采用静态/动态分离与独立 `SSH_GUARD` 子链：

```bash
# 1. 创建静态永久白名单（hash:net，支持单 IP 与 CIDR 网段，无 timeout）
sudo ipset create static_allow_v4 hash:net family inet
sudo ipset create static_allow_v6 hash:net family inet6
sudo ipset add static_allow_v4 10.0.0.0/8
sudo ipset add static_allow_v4 192.168.1.10
sudo ipset add static_allow_v6 fd00::/8

# 2. 创建 gwknopd 动态临时白名单（hash:ip，必须开启 timeout）
sudo ipset create gwknop_allow_v4 hash:ip family inet  timeout 30
sudo ipset create gwknop_allow_v6 hash:ip family inet6 timeout 30

# 3. IPv4 独立子链 SSH_GUARD（保护 TCP 22 端口）
sudo iptables -N SSH_GUARD
sudo iptables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A SSH_GUARD -m set --match-set static_allow_v4 src -j ACCEPT
sudo iptables -A SSH_GUARD -m set --match-set gwknop_allow_v4 src -j ACCEPT
sudo iptables -A SSH_GUARD -j DROP
sudo iptables -A INPUT -p tcp --dport 22 -j SSH_GUARD

# 4. IPv6 独立子链 SSH_GUARD（若仅启用 IPv4 可跳过本段）
sudo ip6tables -N SSH_GUARD
sudo ip6tables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo ip6tables -A SSH_GUARD -m set --match-set static_allow_v6 src -j ACCEPT
sudo ip6tables -A SSH_GUARD -m set --match-set gwknop_allow_v6 src -j ACCEPT
sudo ip6tables -A SSH_GUARD -j DROP
sudo ip6tables -A INPUT -p tcp --dport 22 -j SSH_GUARD
```

#### 运行时手动增删静态永久白名单（ipset）

```bash
# 添加永久静态 IPv4 / 网段
sudo ipset add static_allow_v4 203.0.113.50
sudo ipset add static_allow_v4 172.16.0.0/16

# 添加永久静态 IPv6 / 网段
sudo ipset add static_allow_v6 2001:db8::50

# 如需移除某个静态 IP
sudo ipset del static_allow_v4 203.0.113.50
```

> **持久化提示**：运行时通过 `nft` / `ipset` / `iptables` 添加的规则和集合在机器重启后会丢失，请参考 [persistence.md](persistence.md) 配置开机自动恢复与启动顺序依赖，确保防火墙集合在 `gwknopd` 启动前已就绪。

---

## 5. 编写服务端配置

创建配置目录与 `/etc/gwknop/gwknopd.yaml`（注意收紧权限，防止密钥泄露）：

```bash
sudo mkdir -p /etc/gwknop
sudo chmod 0700 /etc/gwknop
```

`/etc/gwknop/gwknopd.yaml` 示例：

```yaml
# 监听网卡：支持单网卡（interface: eth0）或多网卡列表（interfaces: [eth0, lo]）
# 支持以太网/lo 及 wg0/tun0/ppp0 等纯三层接口；与 gwknop serve 同机部署时可同时监听 eth0 和 lo
interfaces:
  - eth0
  - lo
knock_port: 62201               # UDP 敲门端口（eBPF 捕获后静默丢弃）
src_rate_limit_pps: 10          # 单源 IP 敲门限速（包/秒）
global_rate_limit_pps: 200      # 网卡全局敲门限速（包/秒）
max_clock_skew: 60s             # 允许客户端与服务端最大时间偏差

replay_store:
  path: /var/lib/gwknop/replay.wal
  max_entries: 100000

profiles:
  - name: ssh-admin
    id: 1
    key: "<替换为 gwknop keygen 生成的密钥>"
    default_ttl: 30s            # 支持 s/m/h/d/w 及组合写法（如 30s、1h30m、7d、1w2d）
    max_ttl: 7d
    # ip_mode 可选值：
    # - explicit_only（高安全推荐）：仅接受协议内认证的 IP（格式 2），防中间人改写外层源 IP
    # - both（默认）：同时接受格式 1 与格式 2，按报文类型分别取源地址或协议内 IP
    # - observed_only（不推荐）：仅接受格式 1（包源地址），存在中间人改写源 IP 风险
    ip_mode: both
    # 后端配置二选一：
    # 1) 使用 nftables：
    backend:
      type: nftables
      table: inet/filter
      set_v4: gwknop_allow_v4   # 留空可显式关闭 IPv4
      set_v6: gwknop_allow_v6   # 留空可显式关闭 IPv6
    # 2) 使用 iptables + ipset（注意：type 为 ipset 时不要填写 table 字段）：
    # backend:
    #   type: ipset
    #   set_v4: gwknop_allow_v4
    #   set_v6: gwknop_allow_v6
```

设置配置文件权限：

```bash
sudo chmod 0600 /etc/gwknop/gwknopd.yaml
```

---

## 6. 配置 systemd Service

创建 `/etc/systemd/system/gwknopd.service`：

```ini
[Unit]
Description=gwknop Single Packet Authorization Daemon
Documentation=https://github.com/kongsys/gwknop
After=network-online.target nftables.service
Wants=network-online.target nftables.service

[Service]
Type=simple
ExecStart=/usr/local/bin/gwknopd -config /etc/gwknop/gwknopd.yaml
Restart=on-failure
RestartSec=3s

# 自动创建并管理 /var/lib/gwknop（权限 0700），用于持久化防重放 WAL
StateDirectory=gwknop
StateDirectoryMode=0700

# 最小权限运行：仅保留加载 eBPF 与操作 Netlink/TC/nftables 所需能力
AmbientCapabilities=CAP_BPF CAP_NET_ADMIN
CapabilityBoundingSet=CAP_BPF CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadOnlyPaths=/etc/gwknop
ReadWritePaths=/var/lib/gwknop

# 避免日志刷屏或异常退出
LimitMEMLOCK=infinity

[Install]
WantedBy=multi-user.target
```

> **说明**：
> - 若使用 **`iptables` + `ipset`** 方案，请将 `After=` / `Wants=` 中的 `nftables.service` 替换为宿主机恢复 `ipset` 与 `iptables` 规则的服务（例如 Debian/Ubuntu 下的 `netfilter-persistent.service`），确保集合在 `gwknopd` 启动前已创建。
> - 若在 Linux 5.8~5.10 内核上遇到 `RLIMIT_MEMLOCK` 报错，可在 `AmbientCapabilities` 与 `CapabilityBoundingSet` 中额外补充 `CAP_SYS_RESOURCE`。

加载并启动服务：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now gwknopd
sudo systemctl status gwknopd
```

---

## 7. 客户端敲门使用

### 方式一：格式 2 — 通过 STUN 自动发现公网 IP 并上报（NAT 场景推荐）

在 NAT 环境下不需要手动查公网 IP，加 `-stun` 会先向 STUN 服务器查询本机公网出口 IP，再构造经 AEAD 认证的 **格式 2（75B）** 敲门包（可配合服务端 `ip_mode: explicit_only` 防止中间人改写外层源地址）：

```bash
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>" \
  -stun \
  -ttl 30

# 如需指定自定义 STUN 服务器（支持逗号分隔多地址故障切换；国内网络推荐 miwifi / bilibili）：
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>" \
  -stun \
  -stun-server "stun.miwifi.com:3478,stun.chat.bilibili.com:3478,stun.cloudflare.com:3478"
```

### 方式二：格式 2 — 手动指定客户端 IP

已知自身公网出口 IP（或需要替指定主机开门）时，可直接传 `-allow-ip`：

```bash
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>" \
  -allow-ip 198.51.100.25 \
  -ttl 30
```

### 方式三：格式 1 — 使用报文观察到的源地址（兜底）

不方便访问 STUN 且未知公网出口 IP 时，省略 `-stun` 和 `-allow-ip`（发送 58 字节格式 1 敲门包）：

```bash
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>"
```

### 配合 SSH 一键连接示例

```bash
gwknop knock -server 203.0.113.1:62201 -profile 1 -key "$GWKNOP_KEY" -stun && ssh user@203.0.113.1
```

> 每次重试敲门都必须重新执行 `gwknop knock`（生成全新 Nonce 和时间戳），同一原始 UDP 包不可重放。

---

### 方式四：客户端以 HTTP 守护进程运行（`gwknop serve`，配合前端反向代理）

适合在 Nginx / Caddy / Traefik 后端运行一个本地 HTTP 敲门代理服务：**HTTP 认证（SSO / BasicAuth / OAuth2-Proxy / mTLS）与限流完全由前端反向代理负责**，前端将合法请求与 `X-Forwarded-For` 转发给 `gwknop serve`（支持本地 TCP 端口或 Unix Domain Socket），由 `gwknop serve` 校验参数并向目标 `gwknopd` 发送 **格式 2（75B，AEAD 认证指定 IP）** SPA 包。

#### 1. 编写 `/etc/gwknop/clientd.yaml`

```yaml
# 支持本地 TCP（如 127.0.0.1:8080）或 Unix Socket（unix:/path[,mode]，默认权限 0666）
listen: unix:/run/gwknop/clientd.sock,0666
trust_proxy_headers: true
trusted_proxies:
  - 127.0.0.1/8
  - "::1/128"
default_ttl: 300s           # URL 未传 ttl 时默认 300s
default_max_ttl: 7d
allow_custom_ip: true       # 是否允许通过 URL 参数 ?ip= / ?src= 指定 IP
allow_direct_target: false  # 建议 false：仅允许敲 targets 中预定义的别名

targets:
  prod-ssh:
    addr: 203.0.113.1:62201
    profile: 1
    key: "<base64-key>"
    default_ttl: 300s
    max_ttl: 7d
```

#### 2. 启动客户端守护进程（前台测试 / systemd 托管）

前台验证：

```bash
gwknop serve -config /etc/gwknop/clientd.yaml
```

生产环境推荐使用 **systemd** 以非特权用户运行（完整模板见 `deploy/systemd/gwknop-clientd.service`）：

```bash
# 创建无登录权限的专用用户，并确保配置文件仅该用户可读
sudo useradd --system --no-create-home --shell /usr/sbin/nologin gwknop
sudo chown gwknop:gwknop /etc/gwknop/clientd.yaml
sudo chmod 0600 /etc/gwknop/clientd.yaml
```

创建 `/etc/systemd/system/gwknop-clientd.service`：

```ini
[Unit]
Description=gwknop Client HTTP Knock Daemon (gwknop serve)
Documentation=https://github.com/kongsys/gwknop
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# 无需 root 权限；Group 设为 Nginx 所属组（Debian/Ubuntu 为 www-data，RHEL/CentOS 为 nginx）以便访问 0660 Unix Socket
User=gwknop
Group=www-data
ExecStart=/usr/local/bin/gwknop serve -config /etc/gwknop/clientd.yaml
Restart=on-failure
RestartSec=3s

# 自动创建 /run/gwknop（0755 目录 + 0666 Unix Socket，供 unix:/run/gwknop/clientd.sock 使用）
RuntimeDirectory=gwknop
RuntimeDirectoryMode=0755

# 零特权能力加固
CapabilityBoundingSet=
AmbientCapabilities=
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadOnlyPaths=/etc/gwknop/clientd.yaml

[Install]
WantedBy=multi-user.target
```

启用并启动：

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now gwknop-clientd
sudo systemctl status gwknop-clientd
```

#### 3. 前端 Nginx 转发示例（认证与限流在 Nginx 层配置）

```nginx
# 限流区定义在 http {} 块中：
# limit_req_zone $binary_remote_addr zone=gwknop_limit:10m rate=5r/m;

location = /knock {
    # 1. 在前端代理层完成认证（如 auth_basic / auth_request 接 SSO / mTLS）与限流
    auth_basic "gwknop";
    auth_basic_user_file /etc/nginx/.htpasswd;
    limit_req zone=gwknop_limit burst=3 nodelay;

    # 2. 转发到 Unix Domain Socket（若 listen 用 127.0.0.1:8080，改为 http://127.0.0.1:8080/knock$is_args$args）
    proxy_pass http://unix:/run/gwknop/clientd.sock:/knock$is_args$args;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Real-IP $remote_addr;
}
```

#### 4. HTTP 调用示例（支持 `GET` / `POST`）

```bash
# 使用预定义别名 + 自动取 X-Forwarded-For 客户端 IP + 默认 TTL 300s
curl -u user:pass -X POST "https://knock.example.com/knock?target=prod-ssh"

# 指定自定义 IP 与 TTL（支持 300、300s、1h、7d）
curl -u user:pass -X POST "https://knock.example.com/knock?target=prod-ssh&ip=198.51.100.25&ttl=1h"

# 直接指定目标服务器 IP:Port 或 域名:Port（需设置 allow_direct_target: true）
# 1) 使用 clientd.yaml 中的 default_key：
curl -u user:pass -X POST "https://knock.example.com/knock?targetAddr=ssh.example.com:62201&ttl=1h"
# 2) 按请求显式传入密钥（推荐用请求头 X-GWKnop-Key 避免密钥进访问日志，也支持 URL 参数 ?key=...）：
curl -u user:pass -H "X-GWKnop-Key: <base64-key>" \
  -X POST "https://knock.example.com/knock?targetAddr=203.0.113.1:62201&profile=1&ttl=300s"
# 注意：若既未传 key 且 clientd.yaml 中 default_key 也为空，将不加密也不发包，返回 400（encrypted: false）
```

---

## 8. 常用运维与排查

```bash
# 1. 查看服务运行日志（支持在 service 的 ExecStart 中加 -debug 或 -log-json）
sudo journalctl -u gwknopd -f

# 2. 查看当前动态白名单剩余 TTL 与静态白名单
# (nftables 方案)
sudo nft list set inet filter gwknop_allow_v4
sudo nft list set inet filter static_allow_v4
# 动态集合示例输出：
# elements = { 198.51.100.25 timeout 30s expires 24s120ms }

# (iptables + ipset 方案)
sudo ipset list gwknop_allow_v4
sudo ipset list static_allow_v4
# 动态集合示例输出：
# Members:
# 198.51.100.25 timeout 24

# 3. 常见启动失败原因排查：
# - "target set not found"：nftables Set 或 ipset 尚未创建，检查防火墙持久化服务是否先于 gwknopd 启动
# - "does not have timeout flag enabled"：nftables Set 缺少 flags timeout，或 ipset 创建时未带 timeout 参数
# - "target set key type mismatch"：ipset 误建为 hash:net（动态集合必须为 hash:ip），或 IPv4/IPv6 地址族配置反了
# - "corrupted WAL record in middle of file"：replay.wal 完整记录 CRC 损坏（fail-closed），需检查磁盘并在确认后备份清理损坏文件
```
