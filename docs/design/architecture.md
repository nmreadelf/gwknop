# gwknop 架构设计文档

## 1. 背景与目标

`gwknop` 是受 [fwknop](https://github.com/mrash/fwknop) 启发的单包认证（SPA, Single Packet Authorization）守护进程与客户端，基于 **Go + eBPF** 实现。

### 1.1 核心设计理念（职责分离）

传统 SPA 工具依赖 `libpcap` 抓包并通过外部命令动态修改宿主机 `iptables`/`nftables` 规则，容易产生规则冲突、进程崩溃后规则残留锁死服务器、与 UFW/Firewalld/Docker/K8s 不兼容等问题。

`gwknop` 严格遵循单一职责原则——**防火墙策略归用户，敲门包预过滤、鉴权与动态 IP 集合写入归 `gwknopd`**：

- **用户侧负责**：编写和维护宿主机 `nftables` 或 `iptables` 规则（包括**实际放行哪些业务端口/协议**、`ESTABLISHED,RELATED` 长连接保活、静态管理白名单、NAT 转发等），并预先创建带 `timeout`（TTL）属性的纯 IP 集合（`nftables` Set 或 `ipset`）。
- **`gwknopd` 负责（只管合法 IP，不管业务端口）**：
  1. 通过 eBPF 在内核态对敲门端口做预过滤，通过 Ringbuf 上报疑似敲门包，并静默丢弃敲门包以保持敲门端口隐身。
  2. 在 Go 用户态完成解密、验签、持久化防重放校验与策略匹配，提取合法客户端 **IP** 与 **TTL**。
  3. 通过 Netlink 将 `{IP, TTL}` 写入用户预建的 `nftables` Set 或 `ipset`，到期由内核自动移除。

### 1.2 授权粒度说明

由于 `gwknopd` 仅操作纯 IP 集合，**授权粒度完全由 IP 集合及其防火墙引用规则决定**：
- 一旦多个服务（例如 SSH 与数据库）共用同一个 IP 集合，持有该 Profile 密钥的客户端敲门后即可访问该集合关联的所有服务。
- 如需按服务或角色隔离权限，应配置多个独立 Profile（使用不同密钥），分别写入不同的 IP 集合（如 `ssh_allow_v4`、`ops_allow_v4`），由用户防火墙规则分别绑定对应端口。

---

## 2. 部署前提与运行环境

仅满足“内核 >= 5.8”不足以保证运行，目标宿主机必须满足以下具体条件：

- **内核版本**：Linux >= 5.8（推荐 >= 6.6 以原生支持 `tcx`）。
- **必需内核配置**：
  - `CONFIG_BPF_SYSCALL=y`
  - `CONFIG_DEBUG_INFO_BTF=y`（宿主机存在 `/sys/kernel/btf/vmlinux`）
  - `CONFIG_NET_CLS_ACT=y`、`CONFIG_NET_SCH_INGRESS=y`（Linux 5.8~6.5 使用 `clsact` 挂载时必需）
  - 防火墙后端对应模块：`CONFIG_NF_TABLES=y`（`nftables` 后端）或 `CONFIG_IP_SET=y`（`ipset` 后端）
- **运行权限**：进程需具备 `CAP_BPF` 与 `CAP_NET_ADMIN`（Linux < 5.11 另需 `CAP_SYS_RESOURCE` 或调高 `RLIMIT_MEMLOCK`）。
- **持久化存储目录**：需具备可写目录（如 `/var/lib/gwknop/`，权限 `0700`）用于存放持久化防重放记录。
- **部署形态**：基于 `cilium/ebpf` + `bpf2go`（CO-RE），eBPF 字节码内嵌进 Go 二进制，运行期单二进制零外部命令依赖。

---

## 3. 总体架构与数据流

```text
Client (gwknop CLI)
   │  发送加密 SPA 单包 (UDP, 默认端口 62201, 格式1=58B / 格式2=75B, 设置 DF 位)
   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ Linux Kernel (eBPF: TC Ingress)                                      │
│                                                                      │
│  Ingress Packet (gwknop_tc_eth 或 gwknop_tc_l3，按网卡链路层自动挂载) │
│    ├─ 分片 / IPv6扩展头 / 畸形包 / 非目标 UDP 端口                    │
│    │     ──► TC_ACT_OK (放行给协议栈与用户防火墙，确保业务零干扰)      │
│    └─ 明确命中 UDP 敲门端口                                           │
│         ├─ 1. 载荷长度严格校验 (len == 58 || len == 75)               │
│         ├─ 2. 单源 IP 限速 (rate_limit_map) + 全局限速 (global_rate)  │
│         ├─ 3. 写入 spa_events (Ringbuf)，满则丢弃并计数               │
│         └─ 4. 返回 TC_ACT_SHOT (静默丢弃，不回 ICMP Port Unreachable) │
└─────────────────────────────────┬────────────────────────────────────┘
                                  │ Ringbuf: {family, src_ip, len, payload}
                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ User Space Daemon (gwknopd - Go)                                     │
│  1. 有界工作队列消费 Ringbuf 敲门事件                                 │
│  2. 按 ProfileID 定位密钥，XChaCha20-Poly1305 验签并解密              │
│  3. 严格校验明文字段、时间戳窗口 (±60s) 与 TTL 上限                   │
│  4. 原子执行持久化防重放 CheckAndRecord (满容 fail-closed)            │
│  5. 确定授权 IP (观察到的源地址或包内 AllowIP) 与最终 TTL             │
│  6. 通过 Backend (Netlink) 将 {IP, TTL} 写入目标 IP 集合              │
└─────────────────────────────────┬────────────────────────────────────┘
                                  │ Netlink: Add/Refresh {IP, TTL}
                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 用户自维护防火墙 (nftables / iptables + ipset)                        │
│  - 自行决定实际放行的业务端口与协议 (IPv4 + IPv6 双栈)                │
│  - ct state established,related -> ACCEPT (已建立长连接持续保活)      │
│  - 命中 static_allow Set        -> ACCEPT (用户自行维护静态白名单)    │
│  - 命中 gwknop_allow Set        -> ACCEPT (动态 TTL 到期内核自动移除) │
│  - 受保护端口其余流量 (NEW/INVALID) -> DROP (彻底隐身)                │
└──────────────────────────────────────────────────────────────────────┘
```

---

## 4. 内核态设计（eBPF）

### 4.1 支持的接口与报文范围（V1 明确边界）

为避免复杂边界下的不确定行为，V1 明确限定以下支持范围：

- **网络接口与双入口适配**：启动时通过 Netlink 查询目标网卡的链路层类型（`ARPHRD_*`），自动选择对应的 TC 入口程序（两者共用同一套 `handle_l3(skb, l3_off, proto)` L3/UDP 处理逻辑）：
  - **以太网 / 环回入口（`gwknop_tc_eth`）**：支持 `ARPHRD_ETHER`、`ARPHRD_LOOPBACK`（如物理网卡、virtio、veth、bridge、`lo`），从 offset 0 解析 14 字节 Ethernet 头及可选 VLAN 标签。
  - **纯三层入口（`gwknop_tc_l3`）**：支持 `ARPHRD_NONE`、`ARPHRD_PPP`、`ARPHRD_RAWIP`（如 `wg0`、`tun0`、`tailscale0`、`ppp0`、`wwan0`），无 L2 头，直接从 offset 0 按 `skb->protocol` 解析 IPv4/IPv6 头。
  - **其他未知链路层**（如 `ARPHRD_INFINIBAND`、`ARPHRD_CAN` 等）：启动时明确报错拒绝（Fail-Fast），绝不盲目偏移解析。
- **VLAN（仅 `gwknop_tc_eth`）**：支持标准单层/双层（QinQ）802.1Q，同时兼容网卡硬件 VLAN offload（检查 `skb->vlan_present`）与内联 802.1Q 标签。
- **IPv4**：支持带 IP Options 的报文（按 `ihl * 4` 计算偏移）；**不支持 IPv4 分片重组**（`frag_off & (IP_MF | IP_OFFSET) != 0` 视为分片包）。
- **IPv6**：支持标准 40 字节基础头；V1 **不遍历 IPv6 扩展头**，仅处理 `nexthdr == IPPROTO_UDP` 的报文。
- **传输层**：V1 **仅支持 UDP 敲门包**（暂不处理客户端 UDP 不通时的 TCP/ICMP/HTTP 等替代传输方案，留作后续按需扩展）；客户端发送时须设置 DF 位（`IP_PMTUDISC_DO`），且 V1 两种格式整包分别仅 58 字节 / 75 字节，远小于最小 MTU，不会触发合法分片。

### 4.2 解析失败与边界处置策略

eBPF 内核态遵循唯一确定性原则：**无法明确解析为目标 `knock_port` 的 UDP 报文，一律返回 `TC_ACT_OK` 放行给内核协议栈，确保正常业务零干扰**。

| 报文情形 | eBPF 处置 | 说明 |
| :--- | :--- | :--- |
| 非 IPv4/IPv6、非 UDP、目标端口非 `knock_port` | `TC_ACT_OK` | 正常业务流量，零干扰 |
| IPv4 分片包、携带 IPv6 扩展头、头部截断/畸形包 | `TC_ACT_OK` | 无法安全判定为敲门包，交由内核协议栈与用户防火墙处置 |
| 明确命中 `knock_port`，但 UDP 载荷长度不等于预期值 | `TC_ACT_SHOT` | 丢弃并累加 `drop_bad_len` 计数 |
| 明确命中 `knock_port`，触发单源 IP 或全局限速 | `TC_ACT_SHOT` | 丢弃并累加对应限速计数 |
| 明确命中 `knock_port`，写入 Ringbuf 成功或 Ringbuf 满 | `TC_ACT_SHOT` | 满时累加 `drop_ringbuf_full`；始终静默丢弃以隐藏敲门端口 |

> **安全边界说明**：由于分片包和携带 IPv6 扩展头的报文会走 `TC_ACT_OK` 进入协议栈，无法在 eBPF 层保证对这类异常探测包也 100% 静默；若需连带隐藏此类异常包，应由用户侧防火墙默认 `DROP` 未放行的 UDP 流量。

### 4.3 抗洪泛与过载保护

仅靠单源 IP 限速无法抵御分布式攻击或伪造源 IP 洪泛（攻击者可不断变换源 IP 占满 LRU Map、Ringbuf 或用户态 CPU）。因此采用三层保护：

1. **单源 IP 令牌桶（`rate_limit_map`）**：`BPF_MAP_TYPE_LRU_HASH`，限制单个源 IP 进入 Ringbuf 的速率（默认 `10 pps`，适当放宽以降低共享 NAT 下多个合法客户端互相影响的概率）。
2. **全局令牌桶（`global_rate_map`）**：限制网卡上所有敲门包进入 Ringbuf 的总速率（默认 `200 pps`），防止伪造源 IP 洪泛打爆 Ringbuf 与用户态 CPU。
3. **内核统计与用户态有界预算**：
   - `stats_map`（`BPF_MAP_TYPE_PERCPU_ARRAY`）统计 `rx_knock`、`drop_bad_len`、`drop_src_ratelimit`、`drop_global_ratelimit`、`drop_ringbuf_full`，由 Go 周期性读取并输出日志/监控。
   - Go 侧采用有界处理模型（单消费者或固定 Worker 池 + 有界通道），过载时让 Ringbuf 自然背压丢包，绝不无界积压内存导致 OOM。

### 4.4 TC 多网卡挂载与完整生命周期管理

- **多网卡共享对象挂载**：支持同时挂载多张网卡（如 `interfaces: [eth0, lo]` 或混合 `eth0` + `wg0`），所有网卡共享同一份已加载的 eBPF Map 与 `spa_events` Ringbuf；启动前先对所有目标网卡校验存在性与 `ARPHRD_*` 链路层类型，按各自类型分别绑定 `gwknop_tc_eth` 或 `gwknop_tc_l3`。任一网卡挂载失败时，自动回滚清理此前已挂载的所有 Link/filter。
- **Linux >= 6.6（优先 `tcx` 模式）**：
  - 使用 `link.AttachTCX` 为每张网卡创建**非 pinned** BPF Link，独立挂载，完全不触碰 `clsact` qdisc。
  - 启动失败、正常退出或 `SIGKILL`/OOM 崩溃时，内核随文件描述符关闭自动卸载全部 Link，无任何残留。
- **Linux 5.8~6.5（降级 `clsact` netlink filter 模式）**：
  - **绝不删除 `clsact` qdisc**：启动时若网卡尚无 `clsact` qdisc 则创建之；无论是否由 `gwknopd` 创建，退出时都**禁止删除 `clsact` qdisc**，以免破坏 Cilium 或宿主机其他程序共用的过滤器。
  - **专属 Filter 标识**：使用固定的 `Handle`（`0x67770001`）与专用 `Priority`（`0x6777`）标识 `gwknopd` 自身挂载的 filter。
  - **启动失败**：精确回滚删除所有已挂载网卡上的专属 filter 并关闭所有 BPF 资源。
  - **正常退出（`SIGTERM`/`SIGINT`）**：按专属 `Handle`/`Priority` 精确删除所有网卡上的自身 filter。
  - **异常退出（`SIGKILL`/OOM）与重启**：下次启动时，先探测各接口上是否存在相同专属 `Handle`/`Priority` 的残留 filter，若有则先清理或原子替换后再挂载，防止重复挂载；systemd 单元可配套 `ExecStopPost` 兜底清理该专属 filter。

### 4.5 BPF Maps 清单

| Map 名称 | 类型 | Key | Value | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| `config_map` | `BPF_MAP_TYPE_ARRAY` | `u32` (0) | `{knock_port, len_v1_src, len_v1_ip, src_pps, global_pps}` | 运行期过滤与限速参数 |
| `rate_limit_map` | `BPF_MAP_TYPE_LRU_HASH` | `{family, ip[16]}` | `{tokens, last_ns}` | 单源 IP 限速 |
| `global_rate_map` | `BPF_MAP_TYPE_ARRAY` | `u32` (0) | `{tokens, last_ns}` | 全局敲门包速率上限 |
| `stats_map` | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32` (指标 ID) | `u64` | 丢包与限速统计 |
| `spa_events` | `BPF_MAP_TYPE_RINGBUF` | - | `{family, src_ip[16], payload_len, payload[128]}` | 内核预过滤后上报 SPA 载荷 |

---

## 5. SPA 协议规范与安全设计

### 5.1 密码学原语与密钥轮换

V1 协议采用 **XChaCha20-Poly1305**（32 字节对称密钥 + 24 字节 Nonce + 16 字节 Poly1305 Tag）：
- 192-bit 长随机 Nonce 使同一密钥下随机碰撞的概率可忽略，但**同一密钥下实际重复使用相同 Nonce 仍会破坏机密性与认证性**。
- 客户端**必须**使用密码学安全随机数生成器（Go `crypto/rand`）为每次发送生成全新的 24 字节 Nonce（禁止使用计数器复用或伪随机源）。
- **密钥轮换**：支持在服务端配置多个活跃 `ProfileID` 指向同一目标 IP 集合，轮换期间新旧 Profile 并存，客户端切换完毕后下线旧 Profile 即可实现平滑轮换。

### 5.2 V1 严格二进制协议规范（两种报文格式）

所有多字节整数统一采用 **Big-Endian（网络字节序）**。协议定义两种显式报文格式，由公共头部中的 `MsgType` 区分：

#### 公共外层封装

```text
Offset  Size  Field
0       1     Version        (固定 0x01)
1       1     MsgType        (0x01 = 源地址模式, 0x02 = 指定 IP 模式；其他值一律拒绝)
2       4     ProfileID      (uint32, Big-Endian)
6       24    Nonce          (crypto/rand 生成的 24B 随机数)
30      N     Ciphertext     (XChaCha20 加密后的定长明文，格式1 N=12，格式2 N=29)
30+N    16    Tag            (Poly1305 认证标签)
```

- **AAD（附加认证数据）**：`Version(1B) || MsgType(1B) || ProfileID(4B)`（前 6 字节，防止版本、格式类型与 Profile 被篡改）。

#### 格式 1：根据包源地址模式（`MsgType = 0x01`，整包固定 58 字节）

协议明文不携带 IP，授权地址直接取自**报文观察到的源地址（observed source IP）**，适用于客户端位于 NAT 后且未知自身公网 IP 的场景。

| Offset | Size | Field | 严格校验规则 |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `Timestamp` (`int64`) | Unix 秒级时间戳，须满足 `|server_now - Timestamp| <= max_clock_skew`（默认 `60s`） |
| 8 | 4 | `TTL` (`uint32`) | 请求放行秒数；`0` 表示采用服务端 `default_ttl`；**`TTL > max_ttl` 一律拒绝**（不静默截断） |

#### 格式 2：协议指定客户端 IP 模式（`MsgType = 0x02`，整包固定 75 字节）

协议明文显式携带并认证授权 IP，服务端忽略外层源地址，直接放行密文内指定的 IP，适用于客户端已知自身公网 IP（防中间人改写外层源地址）或为指定主机开门的场景。

| Offset | Size | Field | 严格校验规则 |
| :--- | :--- | :--- | :--- |
| 0 | 8 | `Timestamp` (`int64`) | Unix 秒级时间戳，须满足 `|server_now - Timestamp| <= max_clock_skew`（默认 `60s`） |
| 8 | 4 | `TTL` (`uint32`) | 请求放行秒数；`0` 表示采用服务端 `default_ttl`；**`TTL > max_ttl` 一律拒绝**（不静默截断） |
| 12 | 1 | `AllowIPFamily` (`uint8`) | 必须为 `4`（IPv4）或 `6`（IPv6），其他值一律拒绝 |
| 13 | 16 | `AllowIP` (`[16]byte`) | `Family == 4` 时前 4 字节为 IPv4、**后 12 字节必须全 0**；`Family == 6` 时为 16 字节 IPv6；拒绝未指定地址（`0.0.0.0`/`::`）、组播地址及环回地址（`127.0.0.0/8`/`::1`） |

- **Profile 格式策略（`ip_mode`）与客户端选型原则**：
  - 格式 1（`MsgType = 0x01`）与格式 2（`MsgType = 0x02`）在单个报文上**互斥**：服务端严格按报文中的 `MsgType` 决定授权地址来源；若收到格式 2 但其协议内 IP 非法，**直接拒绝，绝不回退为外层源地址**。
  - **客户端侧建议**：已知自身公网出口 IP 时，优先构造并发送格式 2；仅当处于未知出口 IP 的 NAT 后时，才发送格式 1。
  - **服务端 `ip_mode` 策略**：
    - `explicit_only`（高安全推荐）：仅接受格式 2（`MsgType = 0x02`），收到格式 1 直接拒绝，彻底免疫中间人改写外层源地址。
    - `both`（默认，兼顾安全与 NAT 易用性）：同时接受格式 1 与格式 2，严格按各报文的 `MsgType` 分别采用观察到的源地址或协议内指定 IP。
    - `observed_only`（不推荐，仅限受控内网）：仅接受格式 1（`MsgType = 0x01`），收到格式 2 直接拒绝。**注意：该模式存在中间人攻击风险**（见 5.4 节）。
- **长度与类型强绑定**：收到 `MsgType = 0x01` 但整包长度不为 58 字节，或 `MsgType = 0x02` 但整包长度不为 75 字节时，一律拒绝。
- **协议测试向量**：在 `internal/spa/testdata/` 中固化标准测试向量（分别覆盖格式 1 与格式 2 的正常包，以及未知 `MsgType`、长度不匹配、超限 TTL、非法 IP、非零填充、篡改 AAD/密文用例），确保客户端与服务端行为严格一致。

### 5.3 持久化防重放设计（核心安全防线）

为消除进程重启或内存淘汰导致的重放窗口，**禁止使用会提前淘汰未过期条目的内存 LRU**，改为**持久化防重放存储（`ReplayStore`）**：

- **记录标识与保留期**：
  - 唯一标识：`digest = SHA-256(ProfileID || Nonce || Tag)`。
  - 过期时间：`expire_at = pkt.Timestamp + max_clock_skew`（至少保留至包时间戳加允许时钟偏差，确保在时间窗口内该包永远不可被重放）。
- **持久化 WAL 格式与故障恢复规则**：
  - **记录格式**：本地追加日志（如 `/var/lib/gwknop/replay.wal`），每条记录定长 44 字节：`Digest(32B) || ExpireAt(8B, int64 Big-Endian) || CRC32(4B, IEEE)`。
  - **写入或 `fsync` 失败**：必须先完成 WAL 写入与 `fsync` 落盘，再放行写入防火墙集合；若写入或 `fsync` 失败，**直接拒绝本次认证（fail-closed）**，不写入内存索引、不写入防火墙集合，并尝试将 WAL 截断回写入前偏移量，同时输出告警与指标。
  - **启动回放与损坏处理**：启动时顺序扫描并校验每条完整 44 字节记录的 `CRC32`。若文件末尾存在**不足一条完整记录的残余字节**（`size % 44 != 0`，可确认上次写入未完成），记录告警并自动 `truncate` 截断残余字节后继续启动；若**任意完整记录**（含最后一条）出现 `CRC32` 校验失败，因无法排除该记录已持久化并放行后发生磁盘损坏的可能，直接报错拒绝启动（fail-closed）。
  - **压缩重写（Compaction）与崩溃恢复**：采用原子临时文件替换流程——将所有未过期记录写入同目录 `replay.wal.tmp` -> 对临时文件 `fsync` -> `rename("replay.wal.tmp", "replay.wal")` -> 对父目录 `fsync`。若崩溃在 `rename` 之前，旧 `replay.wal` 保持完整，下次启动清理残留的 `.tmp` 文件即可；若崩溃在 `rename` 之后，新 `replay.wal` 已完整生效。
  - **系统时间回拨处理**：运行期追踪已观察到的最大墙钟时间 `high_water_wall`；若检测到系统时间回拨（`now < high_water_wall`），**暂停过期记录清理**（仍以 `high_water_wall` 作为清理判定基准）并输出告警，防止未真正过期的记录被提前清除。跨重启的大幅墙钟回拨无法单靠已压缩的 WAL 恢复，因此生产部署要求宿主机启用 NTP/chrony 平滑校时，禁止手动大幅回拨系统时间。
- **容量上限与 Fail-Closed 策略**：
  - 配置最大活跃记录上限 `max_replay_entries`（如 `100000`）。
  - 达到上限时先清理已过期记录；**若清理后仍满，严禁淘汰未过期记录，直接拒绝新的认证请求（fail-closed）**并输出告警与指标。
- **并发原子性与失败重试语义**：
  - `CheckAndRecord(digest, expireAt)` 在单一互斥锁内原子执行“查重 -> 持久化落盘（write + fsync）-> 写入内存索引”，并发到达的重复包仅允许一个通过。
  - **先登记防重放，再写入防火墙集合**：若防重放登记成功但后续 Netlink 写入集合失败，**绝不回滚删除防重放记录**（避免引入竞态重放窗口）。由于 SPA 为单向无回包协议，客户端在重试时**必须重新生成包含新 Nonce 与新时间戳的 SPA 包**，而非重发原包。

### 5.4 源地址信任边界与中间人攻击风险说明

- **为什么优先使用协议内 IP（格式 2，`MsgType = 0x02`）**：
  - 格式 2 将授权 IP 放在 AEAD 密文中一起认证，中间人无法篡改授权目标；即使截获报文并改写外层 UDP 源地址转发，服务端仍只会放行密文内指定的合法 IP。
  - 因此在客户端知晓自身公网出口 IP 的场景下，**应优先使用格式 2**（服务端可配置 `ip_mode: explicit_only` 强制要求）。
- **`observed_only` / 格式 1（`MsgType = 0x01`）的中间人攻击风险**：
  - 格式 1 不在协议内携带 IP，服务端只能回退读取**报文观察到的源地址（observed source IP）**，而外层 IP/UDP 头部**未受 SPA 密码学认证**。
  - **中间人攻击场景**：路径上的攻击者若截获合法客户端发出的格式 1 敲门包，可以拦截原包（或抢在原包到达前），将外层源 IP 改写为攻击者自己的 IP 并投递给服务端；服务端解密验签通过后会把**攻击者的 IP** 写入白名单（防重放只能阻止第二次使用，无法阻止攻击者抢先完成第一次认证）。
  - 此外，在共享 NAT 环境下，同一公网出口下的其他主机在 TTL 窗口内会共享放行资格。
  - 因此 **`observed_only` 存在明确的中间人源地址篡改风险**，仅建议在客户端处于未知出口 IP 的 NAT 后时使用格式 1（服务端可配 `ip_mode: both` 同时兼容格式 1 与格式 2，客户端在已知出口 IP 时优先发格式 2）。
- **纵深防御原则**：无论使用哪种格式，`gwknop` 仅作为防火墙前的隐身与附加访问门槛，用于缩小暴露面；SSH 等受保护业务服务**仍必须独立配置强身份认证**（如禁用密码登录、强制 SSH 公钥认证）。

---

## 6. 防火墙集合后端设计（Backend）

### 6.1 接口抽象

```go
type Entry struct {
    IP  netip.Addr
    TTL time.Duration
}

type Backend interface {
    // Validate 启动时校验已配置的 IP 集合是否存在、类型正确且支持 timeout
    Validate(ctx context.Context) error
    // Add 写入或刷新带 TTL 的 IP 条目
    Add(ctx context.Context, entry Entry) error
}
```

### 6.2 后端实现与双栈规则

1. **`nftables` 后端**（首选，基于 `github.com/google/nftables` 纯 Go Netlink）
   - 仅操作纯 IP 集合（`ipv4_addr` / `ipv6_addr`）。
   - `set_v4` 与 `set_v6` 均为可选配置，但**至少配置其一**；留空即显式关闭对应地址族（收到该地址族的敲门包时拒绝写入并记录日志，启动自检仅校验已配置的集合）。
   - **原子批量提交与重复敲门刷新 TTL**：利用 `nftables` 原生 Netlink Batch 事务（单次 `Flush()` 内核 RCU 原子切换，数据面零空窗）：
     - Linux >= 6.3：优先在同一个 Batch 中执行 `Destroy(ip)` + `Add(ip, ttl)`（`NFT_MSG_DESTROYSETELEM` 对不存在元素不报错），1 次原子提交完成新增或续期。
     - Linux 5.8~6.2：先执行 `Add(ip, ttl)`（带 `NLM_F_CREATE | NLM_F_EXCL`），若返回 `EEXIST` 则立刻发起原子 Batch `Delete(ip)` + `Add(ip, ttl)` 刷新 TTL（若两步间恰巧过期报 `ENOENT`，则回退单 `Add`）。
2. **`ipset` 后端**（兼容 `iptables` 环境，纯 Go Netlink）
   - 仅操作纯 IP 集合（`hash:ip`，创建时需开启 `timeout`）。
   - 同样支持 `set_v4`（`family inet`）与 `set_v6`（`family inet6`）独立启停。
   - 写入时携带 `IPSET_FLAG_EXIST` 标志，确保重复敲门自动刷新 TTL。

### 6.3 启动自检（Fail-Fast）

`gwknopd` 启动时对每个 Profile 已启用的地址族集合执行 `Validate()`：
- 校验目标 `table`/`set`（或 `ipset`）是否存在；
- 校验集合是否开启 `timeout` 标志；
- 校验集合键类型是否为对应地址族的纯 IP 类型；
- 任一校验失败直接输出明确错误并退出。

---

## 7. 配置文件规范与完整双栈防火墙示例

### 7.1 服务端配置示例（`gwknopd.yaml`）

```yaml
# 支持多网卡列表（也向后兼容单网卡 interface: eth0）
interfaces:
  - eth0
  - lo
knock_port: 62201
src_rate_limit_pps: 10
global_rate_limit_pps: 200
max_clock_skew: 60s

replay_store:
  path: /var/lib/gwknop/replay.wal
  max_entries: 100000

profiles:
  - name: ssh-admin
    id: 1
    key: "<base64-encoded-32-byte-key>"
    default_ttl: 30s
    max_ttl: 300s
    ip_mode: both             # both (默认，同时接受格式1与格式2) | explicit_only (高安全推荐) | observed_only (存在MITM风险)
    backend:
      type: nftables          # nftables | ipset
      table: inet/filter      # nftables 专用：<family>/<table_name>
      set_v4: gwknop_allow_v4 # 留空则显式关闭 IPv4 写入
      set_v6: gwknop_allow_v6 # 留空则显式关闭 IPv6 写入
```

> **提示**：若仅启用 IPv4（例如留空 `set_v6`），请注意 `nftables` 的 `inet` 表规则会同时匹配 IPv4 与 IPv6；若不希望丢弃 IPv6 SSH，应只对 `meta nfproto ipv4 tcp dport 22 drop` 生效，或在双栈环境下按下方完整示例同时配置 `set_v6`。

### 7.2 用户侧完整双栈防火墙示例

#### 方式一：`nftables` 双栈示例（与上方配置完全一致，可直接通过启动自检）

```nft
table inet filter {
    # 1. 静态永久白名单（用户自行维护，支持单 IP 与 CIDR 网段）
    set static_allow_v4 {
        type ipv4_addr
        flags interval
        elements = { 10.0.0.0/8, 192.168.1.10 }
    }

    set static_allow_v6 {
        type ipv6_addr
        flags interval
        elements = { fd00::/8 }
    }

    # 2. gwknopd 动态临时白名单（仅存放带 timeout 的单 IP，到期自动过期）
    set gwknop_allow_v4 {
        type ipv4_addr
        flags timeout
    }

    set gwknop_allow_v6 {
        type ipv6_addr
        flags timeout
    }

    # 独立维护 SSH 端口的放行与隐身丢弃规则
    chain ssh_guard {
        # 1. 已建立连接持续放行（避免 TTL 到期后断开 SSH 长连接）
        ct state established,related accept

        # 2. 放行静态永久白名单（双栈）
        ip saddr @static_allow_v4 accept
        ip6 saddr @static_allow_v6 accept

        # 3. 放行 gwknopd 动态临时白名单（双栈）
        ip saddr @gwknop_allow_v4 accept
        ip6 saddr @gwknop_allow_v6 accept

        # 4. 其余流量（包含 NEW 与 INVALID）静默丢弃，彻底隐身
        drop
    }

    chain input {
        type filter hook input priority 0; policy accept;

        # 将目标端口为 TCP 22 的流量跳转到独立链 ssh_guard
        tcp dport 22 jump ssh_guard
    }
}
```

#### 方式二：`iptables` + `ip6tables` + `ipset` 双栈示例

```bash
# 1. 预创建 IPv4 / IPv6 带 timeout 的 ipset
ipset create static_allow_v4 hash:net family inet
ipset create gwknop_allow_v4 hash:ip  family inet  timeout 30

ipset create static_allow_v6 hash:net family inet6
ipset create gwknop_allow_v6 hash:ip  family inet6 timeout 30

# 2. IPv4 规则
iptables -A INPUT -p tcp --dport 22 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -m set --match-set static_allow_v4 src -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -m set --match-set gwknop_allow_v4 src -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -j DROP

# 3. IPv6 规则
ip6tables -A INPUT -p tcp --dport 22 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A INPUT -p tcp --dport 22 -m set --match-set static_allow_v6 src -j ACCEPT
ip6tables -A INPUT -p tcp --dport 22 -m set --match-set gwknop_allow_v6 src -j ACCEPT
ip6tables -A INPUT -p tcp --dport 22 -j DROP
```

---

## 8. 项目目录结构规划

```text
gwknop/
├── bpf/
│   ├── gwknop.c              # eBPF TC Ingress 程序（双入口、敲门包捕获、双层限速、统计、Ringbuf、DROP）
│   └── common.h              # 内核态与用户态共享结构体定义
├── cmd/
│   ├── gwknopd/              # 服务端守护进程入口（含 keygen / help）
│   └── gwknop/               # 跨平台客户端 CLI（knock / serve / keygen / help + OS 专属 DF 标志）
├── docs/
│   ├── usage.md              # 用户使用与部署指南（nftables / iptables + systemd + clientd）
│   ├── persistence.md        # 防火墙规则与集合持久化指南（防重启丢失）
│   └── design/
│       ├── architecture.md   # 核心架构设计文档
│       ├── ipset-backend.md  # iptables + ipset 后端设计文档
│       └── client-daemon.md  # 客户端 HTTP 守护进程 (gwknop serve) 设计文档
├── internal/
│   ├── backend/
│   │   ├── backend.go        # Backend 接口定义
│   │   ├── nftables.go       # google/nftables Netlink 后端
│   │   └── ipset.go          # vishvananda/netlink ipset 后端
│   ├── bpfprog/              # bpf2go 生成文件、TC (tcx/clsact) 生命周期管理、Ringbuf 与统计读取
│   ├── clientd/              # 客户端 HTTP 守护进程（前端代理转发、XFF 防伪造、别名与 TTL 校验）
│   ├── config/               # YAML 配置解析、校验与扩展时长 (w/d/h/m/s)
│   ├── daemon/               # 有界事件循环、信号处理、结构化审计日志
│   ├── replay/               # 持久化防重放存储 (44B WAL + CRC32 + fail-closed 容量与损坏控制)
│   ├── spa/                  # V1 两种格式 (58B/75B) 二进制 AEAD 协议编解码与严格字段校验
│   └── stun/                 # RFC 5389 STUN 客户端（自动发现公网 IP，多服务器故障切换）
├── test/
│   └── integration/          # Linux network namespace 端到端集成测试（复用 nftables / ipset 双后端 + STUN）
├── .github/workflows/
│   └── build.yml             # 自动测试、多平台交叉编译与 Tag 自动发布
├── go.mod
└── Makefile
```

---

## 9. 分阶段实施路线

### Phase 1：安全边界完整的 MVP
- **内核态 (`bpf/gwknop.c`)**：双 TC 入口（`gwknop_tc_eth` 支持以太网/loopback + 单/双层 VLAN，`gwknop_tc_l3` 支持 `tun`/`wg`/`ppp` 等纯三层接口）、IPv4/IPv6 UDP 敲门包解析、两种固定长度（58B / 75B）校验、单源 IP + 全局双层限速、统计计数、Ringbuf 上报、`TC_ACT_SHOT` 静默丢弃；`tcx` / `clsact` 生命周期与残留 filter 清理。
- **协议与持久化防重放 (`internal/spa`, `internal/replay`)**：两种格式（58B 源地址模式 / 75B 指定 IP 模式）XChaCha20-Poly1305 协议、固化测试向量、持久化 WAL 防重放（原子查重、满容 fail-closed）。
- **后端 (`internal/backend/nftables.go`)**：IPv4/IPv6 双栈纯 IP 集合写入、启动自检、重复敲门 TTL 刷新。
- **CLI 与守护进程 (`cmd/gwknopd`, `cmd/gwknop`)**：含 `keygen`、两种格式发包与 DF 位设置。
- **Phase 1 必过测试（单元测试 + Network Namespace 集成测试）**：
  - 单元测试（`go test ./...`，无 root 依赖）：协议测试向量（格式 1 / 格式 2 正常包、未知 `MsgType`、长度与类型不匹配、超限 TTL、非法指定 IP、非零填充、篡改 AAD/密文）、持久化 WAL 防重放（并发原子性、重启重放、尾记录截断恢复、中间损坏拒绝启动、压缩崩溃恢复、时间回拨暂停清理、满容 fail-closed）与配置校验。
  - 集成测试（`sudo go test -v -race -tags=integration ./test/integration/...`）：基于独立 `netns` 对（`ns_client` <-> `ns_server` + `veth` / `tun0`）与真实 `gwknopd` 子进程、双栈 `nftables` 规则和轻量 TCP Echo Server，宿主机零污染，至少覆盖：
    1. **隐身与双栈放行**：未敲门 TCP 超时（非 `RST`）、UDP 敲门端口不回 `ICMP Port Unreachable`、IPv4/IPv6 下格式 1 与格式 2 敲门连通；
    2. **长连接与 TTL 续期**：短 TTL 到期后已有 TCP 连接不断、新连接被拒；过期前以新 Nonce 再次敲门成功刷新 TTL；
    3. **持久化防重放与 WAL**：10 并发重复包仅生效 1 次、`SIGTERM` 重启后重放被拒、WAL 尾记录损坏自动截断恢复、中间损坏拒绝启动；
    4. **异常退出与 TC 生命周期**：预挂无关 `clsact` dummy filter 后 `SIGKILL` 强杀 `gwknopd` 不破坏 `clsact` 与 dummy filter，重启能替换残留 filter 并正常工作，`SIGTERM` 正常退出仅清理自身 filter；
    5. **边界报文与双入口**：IPv4 分片包、802.1Q VLAN 包、错误长度包（命中 `drop_bad_len`）以及 `tun0` 纯三层入口验证。

### Phase 2：生产增强（部分已完成）
- [已完成] 实现 `internal/backend/ipset.go`（Netlink 方式支持 `iptables` + `ip6tables` + `ipset` 双栈），详见 [ipset-backend.md](ipset-backend.md)。
- [已完成] 多网卡同时挂载（`interfaces: [eth0, lo, ...]` 共享 eBPF 对象与 Ringbuf，按网卡链路层自动适配 `eth`/`l3` 并支持失败原子回滚）。
- [已完成] 客户端扩展能力：RFC 5389 STUN 公网 IP 自动发现（`internal/stun`）、扩展时长解析 `w`/`d`/`h`/`m`/`s`（`internal/config/duration.go`）、客户端 HTTP 守护进程模式 `gwknop serve`（详见 [client-daemon.md](client-daemon.md)）及 Linux/macOS/Windows 跨平台自动构建 CI。
- [待做] SIGHUP 配置热加载、Prometheus 指标暴露（含内核 `stats_map` 丢包统计与防重放拒绝计数）。

### Phase 3：生态扩展（按需）
- 增加原版 `fwknop` SPA 协议兼容解码器（AES-256-CBC + HMAC-SHA256）。
- 可选 XDP 挂载模式。
