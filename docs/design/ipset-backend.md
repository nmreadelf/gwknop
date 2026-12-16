# iptables + ipset 后端设计文档

## 1. 背景与定位

在已有 `nftables` 后端的基础上，为仍使用 `iptables` / `ip6tables`（含 `iptables-legacy` 与 `iptables-nft`）的 Linux 环境提供原生 **`ipset` 后端**支持。

沿用 `gwknop` 的核心职责边界：
- **用户侧负责**：维护 `iptables` / `ip6tables` 规则（推荐通过独立子链管理受保护端口），并预创建支持 `timeout` 的 `hash:ip` 类型 `ipset`。
- **`gwknopd` 负责**：零外部命令依赖（不调用 `ipset` / `iptables` CLI），直接复用已引入的 `github.com/vishvananda/netlink` 通过 Netlink 协议操作内核 `ip_set`，写入或刷新 `{IP, TTL}`。

---

## 2. 运行前提与内核依赖

- **内核模块/配置**：
  - `CONFIG_IP_SET`（`ip_set`）
  - `CONFIG_IP_SET_HASH_IP`（`ip_set_hash_ip`）
  - `CONFIG_NETFILTER_XT_SET`（`xt_set`，供 `iptables -m set` 使用）
- **运行权限**：与 `nftables` 后端完全一致，仅需 `CAP_BPF` + `CAP_NET_ADMIN`（无需额外权限）。
- **依赖变化**：零新增 Go 第三方依赖（直接复用 `github.com/vishvananda/netlink`）。

---

## 3. 后端实现设计（`internal/backend/ipset.go`）

实现统一的 `backend.Backend` 接口：

```go
type IPSetConfig struct {
    SetV4 string // 可选；留空显式关闭 IPv4 写入
    SetV6 string // 可选；留空显式关闭 IPv6 写入
}
```

### 3.1 启动自检（`Validate` — Fail-Fast）

`gwknopd` 启动时对每个已配置的集合调用一次 `netlink.IpsetList(setName)`（仅启动时执行，不在收包热路径调用），逐项校验：

1. **集合存在性**：`IpsetList` 返回 `ENOENT` 时报错 `ErrSetNotFound`。
2. **集合类型**：`res.TypeName` 必须严格等于 `"hash:ip"`（拒绝 `hash:net`、`hash:ip,port` 等），否则返回 `ErrWrongKeyType`。
3. **超时能力**：`res.Timeout` 必须为非 `nil`（即创建集合时开启了 `timeout` 选项），否则返回 `ErrNoTimeoutFlag`。
4. **地址族匹配**：
   - `set_v4` 必须满足 `res.Family == unix.AF_INET`（`family inet`）；
   - `set_v6` 必须满足 `res.Family == unix.AF_INET6`（`family inet6`）；
   - 不匹配时返回 `ErrWrongKeyType`。

### 3.2 写入与原子刷新 TTL（`Add`）

1. **地址族路由**：按 `entry.IP.Unmap()` 的 `Is4()` / `Is6()` 路由至 `set_v4` 或 `set_v6`；若对应地址族未配置，返回 `ErrFamilyDisabled`。
2. **TTL 换算与边界校验**：
   - `ipset` 超时粒度为秒级 `uint32`，且 **`timeout == 0` 在 `ipset` 语义中表示永不过期**。
   - 因此动态写入**严禁传入 `0`**：将 `entry.TTL` 转换为秒数时，任何 `(0, 1s)` 的正值至少向上取整为 `1` 秒；
   - 拒绝超过内核安全上限（`2147483s`，约 24.8 天，避免内核 `HZ` 毫秒换算溢出）的 TTL。
3. **单次 Netlink 原子新增/续期**：
   - 调用：
     ```go
     netlink.IpsetAdd(setName, &netlink.IPSetEntry{
         IP:      ipBytes,
         Timeout: &ttlSec,
         Replace: true, // 对应 IPSET_FLAG_EXIST，不存在则新增，已存在则原子刷新 TTL
     })
     ```
   - `Replace: true` 在内核 `ip_set` 锁内原子完成更新，**数据面零空窗**，且无需先删后加。

### 3.3 静态白名单与动态集合分离原则

- 强烈建议将**静态永久白名单**（`static_allow_v4`/`v6`，使用 `hash:net` 支持单 IP 与 CIDR 网段、不设超时）与 **`gwknopd` 动态集合**（`gwknop_allow_v4`/`v6`，使用 `hash:ip` 并开启 `timeout`）分开存放：
  - 避免静态管理 IP 误发敲门包后被 `Replace: true` 覆盖降级为有限 TTL；
  - 静态集合可使用 `hash:net` 方便管理整个内网段，而动态集合保持 `hash:ip` 精简高效。

---

## 4. 配置规范变更（`internal/config/config.go`）

- 放行 `backend.type: ipset`。
- 当 `backend.type == "ipset"` 时：
  - `set_v4` 与 `set_v6` 至少配置其一；
  - 若误配置了 `table` 字段，校验阶段直接报错提示（`table` 仅用于 `nftables`）。

配置示例：

```yaml
profiles:
  - name: ssh-admin
    id: 1
    key: "<base64-encoded-32-byte-key>"
    default_ttl: 30s
    max_ttl: 300s
    ip_mode: both
    backend:
      type: ipset
      set_v4: gwknop_allow_v4   # 留空则显式关闭 IPv4
      set_v6: gwknop_allow_v6   # 留空则显式关闭 IPv6
```

---

## 5. 用户侧防火墙规则示例（独立 `SSH_GUARD` 链）

与 `nftables` 文档保持一致，使用独立子链维护受保护端口，由 `INPUT` 跳转引用：

```bash
# 1. 创建静态永久白名单（hash:net，支持单 IP 与 CIDR 网段，无 timeout）
sudo ipset create static_allow_v4 hash:net family inet
sudo ipset create static_allow_v6 hash:net family inet6
sudo ipset add static_allow_v4 10.0.0.0/8
sudo ipset add static_allow_v4 192.168.1.10
sudo ipset add static_allow_v6 fd00::/8

# 2. 创建 gwknopd 动态临时白名单（hash:ip，开启 timeout）
sudo ipset create gwknop_allow_v4 hash:ip family inet  timeout 30
sudo ipset create gwknop_allow_v6 hash:ip family inet6 timeout 30

# 3. IPv4 独立子链 SSH_GUARD
sudo iptables -N SSH_GUARD
sudo iptables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A SSH_GUARD -m set --match-set static_allow_v4 src -j ACCEPT
sudo iptables -A SSH_GUARD -m set --match-set gwknop_allow_v4 src -j ACCEPT
sudo iptables -A SSH_GUARD -j DROP
sudo iptables -A INPUT -p tcp --dport 22 -j SSH_GUARD

# 4. IPv6 独立子链 SSH_GUARD
sudo ip6tables -N SSH_GUARD
sudo ip6tables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo ip6tables -A SSH_GUARD -m set --match-set static_allow_v6 src -j ACCEPT
sudo ip6tables -A SSH_GUARD -m set --match-set gwknop_allow_v6 src -j ACCEPT
sudo ip6tables -A SSH_GUARD -j DROP
sudo ip6tables -A INPUT -p tcp --dport 22 -j SSH_GUARD
```

---

## 6. 测试计划

### 6.1 单元测试
- `internal/config/config_test.go`：补充 `type: ipset` 合法配置、缺省 `set_v4`/`set_v6` 报错、误填 `table` 报错用例。
- `internal/backend/ipset_test.go`：补充 TTL 换算（`<1s` 向上取整为 `1s`、超上限拒绝、零值/负值拒绝）与地址族路由校验单测。

### 6.2 Network Namespace 集成测试（`test/integration/ipset_integration_test.go`）
在独立 `netns`（`srvNS` / `cliNS`）中执行，宿主机零污染：
1. **启动自检校验**：集合不存在、未开 `timeout`、类型误建为 `hash:net`、IPv4/IPv6 地址族错配时，`Validate()` 均准确拒绝。
2. **双栈隐身与放行**：通过 `netlink.IpsetCreate` 建集合 + `iptables`/`ip6tables` 建 `SSH_GUARD` 链；验证未敲门时 IPv4/IPv6 超时丢弃，格式 1（58B）与格式 2（75B）敲门后 TCP 连通。
3. **长连接保活与原子 TTL 刷新**：短 TTL（2s）过期后已有 TCP 长连接不断、新连接超时被拒；过期前再次敲门成功通过 `Replace: true` 续期 TTL。
4. *(若测试环境未安装 `iptables`/`ip6tables` 或内核未加载 `xt_set` 模块，相关用例明确 `t.Skip` 并输出原因。)*
