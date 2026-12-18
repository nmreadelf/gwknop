# 防火墙规则与集合持久化指南（防重启丢失）

Linux 运行时通过 `nft`、`iptables`、`ipset` 命令添加的规则和集合默认只存在于内存中，**机器重启后会全部丢失**。由于 `gwknopd` 启动时会执行严格自检（要求目标 `nftables` Set 或 `ipset` 必须已经存在），因此必须做好持久化，并保证开机启动顺序为：

```text
网卡就绪 (network-online.target)
  ──► 恢复防火墙集合与规则 (nftables.service / ipset+iptables 恢复服务)
        ──► 启动 gwknopd.service
```

---

## 方案 A：nftables 持久化（推荐）

`nftables` 原生通过配置文件与 `nftables.service` 实现持久化，且集合（Set）与规则（Chain）在同一配置文件中原子加载，不存在先后依赖问题。

### 1. 编写持久化配置

推荐保留系统原有的 `/etc/nftables.conf`，将 `gwknop` 规则单独放在 `/etc/nftables.d/gwknop.nft` 中引用，便于维护：

```bash
sudo mkdir -p /etc/nftables.d
```

创建 `/etc/nftables.d/gwknop.nft`：

```nft
table inet filter {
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

    set gwknop_allow_v4 {
        type ipv4_addr
        flags timeout
    }

    set gwknop_allow_v6 {
        type ipv6_addr
        flags timeout
    }

    chain ssh_guard {
        ct state established,related accept
        ip saddr @static_allow_v4 accept
        ip6 saddr @static_allow_v6 accept
        ip saddr @gwknop_allow_v4 accept
        ip6 saddr @gwknop_allow_v6 accept
        drop
    }

    chain input {
        type filter hook input priority 0; policy accept;
        tcp dport 22 jump ssh_guard
    }
}
```

在 `/etc/nftables.conf` 末尾加入 `include "/etc/nftables.d/*.nft"`：

> **重要警告**：仅当 `/etc/nftables.conf` 接管宿主机全部规则（全新主机）时才在顶部保留 `flush ruleset`。如果宿主机上还有 Docker / UFW / Firewalld 或其他手动维护的 `nftables` 规则，**切勿在手动执行 `nft -f` 时带 `flush ruleset`**，否则会清空所有已有规则；此时应直接对不含 `flush ruleset` 的 `/etc/nftables.d/gwknop.nft` 执行增量加载（或将 `gwknop` 放在独立表 `table inet gwknop` 中）。

```nft
#!/usr/sbin/nft -f
# 注意：已有其他防火墙规则的宿主机请勿直接手动运行带 flush ruleset 的文件！
flush ruleset
include "/etc/nftables.d/*.nft"
```

### 2. 校验并启用开机自启

```bash
# 先干跑检查语法（不改动当前内核规则）
sudo nft -c -f /etc/nftables.conf

# 应用规则并开启 nftables 开机自启
sudo nft -f /etc/nftables.conf
sudo systemctl enable --now nftables
```

### 3. 确保 `gwknopd.service` 晚于 `nftables.service` 启动

确认 `/etc/systemd/system/gwknopd.service` 的 `[Unit]` 段包含：

```ini
[Unit]
After=network-online.target nftables.service
Wants=network-online.target nftables.service
```

---

## 方案 B：iptables + ip6tables + ipset 持久化

`iptables` 方案有一个关键约束：**开机恢复时必须先创建 `ipset` 集合，再加载 `iptables`/`ip6tables` 规则**；否则 `iptables-restore` 遇到 `-m set --match-set ...` 会直接报错退出。

下面提供两种持久化方式，按系统环境任选其一。

### 方式 B1：Debian / Ubuntu 使用 `netfilter-persistent` + `ipset-persistent`

1. 安装持久化插件：

```bash
sudo apt update
sudo apt install -y iptables-persistent ipset-persistent
```

2. 清空动态集合里的临时 IP（避免把临时敲门 IP 固化进文件），然后保存：

```bash
sudo ipset flush gwknop_allow_v4
sudo ipset flush gwknop_allow_v6
sudo netfilter-persistent save
```

保存后会生成 `/etc/iptables/ipsets`、`/etc/iptables/rules.v4` 和 `/etc/iptables/rules.v6`。

3. 启用服务并配置 `gwknopd.service` 依赖：

```bash
sudo systemctl enable --now netfilter-persistent
```

在 `/etc/systemd/system/gwknopd.service` 的 `[Unit]` 段中修改为：

```ini
[Unit]
After=network-online.target netfilter-persistent.service
Wants=network-online.target
Requires=netfilter-persistent.service
```

---

### 方式 B2：发行版无关的独立 systemd 恢复服务（通用推荐）

如果宿主机是 RHEL / Rocky / Alpine / 精简镜像，或不想引入 `iptables-persistent`，可以直接用一个极简的 `oneshot` 服务专门管理 `gwknop` 所需的 `ipset` 与 `SSH_GUARD` 规则（幂等可重复执行，不影响 Docker 等其他规则链）。

1. 准备 `/etc/gwknop/ipsets.conf`（`ipset restore -exist` 格式）：

```text
create static_allow_v4 hash:net family inet -exist
create static_allow_v6 hash:net family inet6 -exist
flush static_allow_v4
flush static_allow_v6
add static_allow_v4 10.0.0.0/8 -exist
add static_allow_v4 192.168.1.10 -exist
add static_allow_v6 fd00::/8 -exist

create gwknop_allow_v4 hash:ip family inet timeout 30 -exist
create gwknop_allow_v6 hash:ip family inet6 timeout 30 -exist
```

2. 准备幂等初始化脚本 `/etc/gwknop/init-iptables.sh`：

```bash
#!/usr/bin/env bash
set -euo pipefail

# 1. 先恢复 ipset 集合（必须在 iptables 规则之前）
ipset restore -exist < /etc/gwknop/ipsets.conf

# 2. 幂等配置 IPv4 SSH_GUARD 链
iptables -N SSH_GUARD 2>/dev/null || true
iptables -F SSH_GUARD
iptables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A SSH_GUARD -m set --match-set static_allow_v4 src -j ACCEPT
iptables -A SSH_GUARD -m set --match-set gwknop_allow_v4 src -j ACCEPT
iptables -A SSH_GUARD -j DROP
iptables -C INPUT -p tcp --dport 22 -j SSH_GUARD 2>/dev/null || iptables -I INPUT 1 -p tcp --dport 22 -j SSH_GUARD

# 3. 幂等配置 IPv6 SSH_GUARD 链（如仅启用 IPv4 可删除本段）
ip6tables -N SSH_GUARD 2>/dev/null || true
ip6tables -F SSH_GUARD
ip6tables -A SSH_GUARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
ip6tables -A SSH_GUARD -m set --match-set static_allow_v6 src -j ACCEPT
ip6tables -A SSH_GUARD -m set --match-set gwknop_allow_v6 src -j ACCEPT
ip6tables -A SSH_GUARD -j DROP
ip6tables -C INPUT -p tcp --dport 22 -j SSH_GUARD 2>/dev/null || ip6tables -I INPUT 1 -p tcp --dport 22 -j SSH_GUARD
```

赋予执行权限并测试运行：

```bash
sudo chmod 0700 /etc/gwknop/init-iptables.sh
sudo /etc/gwknop/init-iptables.sh
```

3. 创建 `/etc/systemd/system/gwknop-firewall.service`：

```ini
[Unit]
Description=Initialize ipset and iptables rules for gwknop
After=network-online.target
Wants=network-online.target
Before=gwknopd.service

[Service]
Type=oneshot
ExecStart=/etc/gwknop/init-iptables.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
```

4. 在 `/etc/systemd/system/gwknopd.service` 中声明依赖并启用：

```ini
[Unit]
After=network-online.target gwknop-firewall.service
Requires=gwknop-firewall.service
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now gwknop-firewall gwknopd
```

---

## 重启前防锁死检查清单

1. **确认静态管理白名单**：至少把一台跳板机或常用管理 IP 写进 `static_allow_v4` / `static_allow_v6`，防止敲门异常时无法登录。
2. **确认 WAL 目录持久化**：`gwknopd.yaml` 中 `replay_store.path` 应位于持久磁盘路径 `/var/lib/gwknop/replay.wal`（不要放在 `/tmp` 等重启清空的内存盘）。
3. **验证开机服务状态**：执行 `sudo systemctl is-enabled nftables gwknopd`（或 `gwknop-firewall gwknopd`），确认全部为 `enabled`。
4. **重启后核对命令**：
   - `sudo systemctl status gwknopd`（确认无 `target set not found` 报错）；
   - `nftables` 方案：`sudo nft list table inet filter`；
   - `iptables` 方案：`sudo ipset list -n` 与 `sudo iptables -S SSH_GUARD`。
