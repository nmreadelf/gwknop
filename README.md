# gwknop

[English](README_en.md) | **简体中文**

`gwknop` 是一个基于 **Go + eBPF** 实现的单包认证（SPA, Single Packet Authorization）服务端与跨平台客户端，受 [fwknop](https://github.com/mrash/fwknop) 启发。

与传统 SPA 工具依赖 `libpcap` 抓包并动态修改宿主机防火墙规则不同，`gwknop` 遵循**单一职责原则**：
- **防火墙策略归用户**：用户自主维护 `nftables` 或 `iptables`/`ip6tables` 规则（放行哪些业务端口、已建立连接保活、静态白名单等），仅预先创建带 `timeout`（TTL）属性的纯 IP 集合。
- **敲门捕获、鉴权与写入集合归 `gwknopd`**：通过 eBPF 在内核态预过滤并静默丢弃敲门包（敲门端口本身完全隐身），在 Go 用户态完成 AEAD 验签与持久化防重放，再通过 Netlink 将合法 `{IP, TTL}` 写入用户的 `nftables` Set 或 `ipset`，到期由内核自动移除。

---

## 核心特性

- **零防火墙侵入**：不修改任何 `nftables` 链或 `iptables` 规则，与 UFW / Firewalld / Docker / Kubernetes 无缝共存；不调用外部命令，纯 Go Netlink 操作。
- **eBPF 内核预过滤与隐身**：
  - 支持 `tcx`（Linux >= 6.6）与 `clsact`（Linux 5.8~6.5，绝不删除共用 `clsact`）；
  - 支持多网卡同时挂载（如 `interfaces: [eth0, lo]`），双入口自动适配以太网/环回（含单/双层 VLAN）与纯三层接口（`wg0`、`tun0`、`tailscale0`、`ppp0`）；
  - 单源 IP + 全局双层令牌桶限速防洪泛，敲门包一律 `TC_ACT_SHOT` 静默丢弃（不回 `ICMP Port Unreachable`）。
- **现代二进制 AEAD 协议**：
  - 基于 **XChaCha20-Poly1305**，提供两种定长报文格式：格式 1（58B，报文观察源地址）与格式 2（75B，密文认证指定客户端 IP，防中间人改写外层源地址）；
  - 持久化 WAL 防重放（44B 定长 + `CRC32`、`fsync` 落盘、满容与完整记录损坏 fail-closed）。
- **双后端 & 双栈**：原生支持 **`nftables` Set** 与 **`iptables` + `ipset`**，均完整支持 IPv4 / IPv6 双栈与原子 TTL 刷新。
- **便捷客户端与 HTTP 触发器**：
  - 支持 Linux / macOS / Windows（x86 / amd64 / aarch64）单二进制运行；
  - 支持类似 `~/.ssh/config` 的本地快速配置（`~/.config/gwknop/client.yaml`），`gwknop knock <别名>` 一键触发 UDP 或 HTTP（含预定义 Header）敲门；
  - 支持 **`gwknop serve` HTTP 守护进程模式**（监听 `unix:/path,0666` 或本地 TCP），可挂在 Nginx / Caddy / Traefik 后通过 HTTP 请求触发敲门；
  - 内置 **RFC 5389 STUN** 公网 IP 自动发现（`-stun`），NAT 环境下也可直接使用更安全的格式 2；
  - 配置与 `-ttl` 均支持扩展时长写法（如 `30s`、`1h30m`、`7d`、`1w`）。

---

## 架构概览

```text
Client (gwknop: Linux / macOS / Windows)
   │  可选 STUN 发现公网 IP -> 发送加密 SPA 单包 (UDP/62201, 58B 或 75B)
   ▼
Linux Kernel (eBPF TC Ingress: gwknop_tc_eth / gwknop_tc_l3)
   │  长度校验 + 单IP/全局限速 -> 写入 Ringbuf -> TC_ACT_SHOT (静默丢弃)
   ▼
gwknopd (Go Daemon)
   │  XChaCha20-Poly1305 验签解密 -> 持久化 WAL 防重放 -> Netlink 写入 {IP, TTL}
   ▼
用户自维护防火墙 (nftables Set / iptables + ipset)
   - ct state established,related -> ACCEPT (已建立长连接持续保活)
   - static_allow Set             -> ACCEPT (静态永久白名单)
   - gwknop_allow Set             -> ACCEPT (动态临时白名单，到期内核自动过期)
   - 其余流量 (NEW / INVALID)      -> DROP   (业务端口彻底隐身)
```

---

## 快速开始

### 1. 编译（或从 GitHub Releases 下载预编译二进制）

```bash
# 需要 Go >= 1.24、clang、llvm（运行期零外部依赖）
make build
```

产物位于 `bin/gwknopd`（服务端，Linux）与 `bin/gwknop`（客户端）。

### 2. 生成密钥

```bash
./bin/gwknopd keygen
# 或 ./bin/gwknop keygen
```

### 3. 配置防火墙与 `gwknopd.yaml`

完整的 `nftables` / `iptables + ipset` 双栈规则、`gwknopd.yaml` 配置与 `systemd` 服务托管示例，请参见：
- [使用与部署指南](docs/usage.md)
- [防火墙规则与集合持久化指南（防重启丢失）](docs/persistence.md)

### 4. 客户端敲门

```bash
# 方式 A：使用本地预定义快速配置（~/.config/gwknop/client.yaml，支持 UDP 与 HTTP + 预定义 Header）
gwknop knock prod-ssh
gwknop knock corp-ssh -ttl 1h

# 方式 B：通过 STUN 自动发现公网 IP 并发送格式 2（75B，AEAD 认证指定 IP）
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>" \
  -stun \
  -stun-server "stun.miwifi.com:3478,stun.chat.bilibili.com:3478,stun.cloudflare.com:3478" \
  -ttl 30s

# 方式 C：手动指定客户端 IP（格式 2）或使用报文源地址（格式 1，58B）
gwknop knock -server 203.0.113.1:62201 -profile 1 -key "<base64-key>" -allow-ip 198.51.100.25 -ttl 1h
gwknop knock -server 203.0.113.1:62201 -profile 1 -key "<base64-key>"
```

### 5. HTTP Trigger 模式（`gwknop serve` + 前端反向代理）

如需通过浏览器书签、SSO 门户或 `curl` 经 Nginx / Caddy 触发敲门，可将客户端以 HTTP 守护进程运行（支持 `unix:/run/gwknop/clientd.sock,0666` 或本地 TCP，认证与限流由前端代理负责）：

```bash
gwknop serve -config /etc/gwknop/clientd.yaml

# 经前端反代触发（自动提取 X-Forwarded-For 客户端 IP，默认 TTL 300s）
curl -X POST "https://knock.example.com/knock?target=prod-ssh"
curl -X POST "https://knock.example.com/knock?targetAddr=ssh.example.com:62201&ttl=1h"
```

完整的客户端快速配置、`gwknop serve` 配置、Nginx 转发与 `systemd` 模板见：[使用与部署指南](docs/usage.md) 与 [客户端 HTTP 守护进程设计文档](docs/design/client-daemon.md)。

---

## 测试

```bash
# 单元测试（协议测试向量、WAL 故障恢复、配置与扩展时长、STUN 客户端，无需 root）
make test

# 端到端集成测试（在独立 Linux Network Namespace 中运行，宿主机零污染，需 root）
sudo make test-integration
```

---

## 文档导航

- [使用与部署指南（nftables / iptables + systemd）](docs/usage.md)
- [持久化指南（防重启规则与集合丢失）](docs/persistence.md)
- [核心架构设计文档](docs/design/architecture.md)
- [iptables + ipset 后端设计文档](docs/design/ipset-backend.md)
- [客户端 HTTP 守护进程设计文档（gwknop serve）](docs/design/client-daemon.md)
