# gwknop

**English** | [简体中文](README.md)

`gwknop` is a Single Packet Authorization (SPA) daemon and cross-platform client built with **Go + eBPF**, inspired by [fwknop](https://github.com/mrash/fwknop).

Unlike traditional SPA implementations that rely on `libpcap` and shell out to mutate host firewall rules, `gwknop` follows a strict **separation of responsibilities**:
- **Firewall policy belongs to the user**: You maintain your own `nftables` or `iptables`/`ip6tables` rules (protected ports, `ESTABLISHED,RELATED` connection tracking, static allowlists, etc.) and pre-create pure-IP sets with `timeout` (TTL) enabled.
- **Knock capture, authentication, and set updates belong to `gwknopd`**: An eBPF TC ingress program pre-filters and silently drops knock packets (keeping the knock port stealthy), the Go daemon verifies AEAD encryption and persistent replay protection, and writes `{IP, TTL}` via Netlink into your `nftables` set or `ipset`—where the kernel expires entries automatically.

---

## Key Features

- **Zero Firewall Intrusion**: Never touches firewall chains or rules—coexists cleanly with UFW, Firewalld, Docker, and Kubernetes. Pure Go Netlink with zero external CLI dependencies.
- **eBPF Pre-Filtering & Stealth**:
  - Supports `tcx` (Linux >= 6.6) with automatic fallback to `clsact` (Linux 5.8–6.5, never deleting shared `clsact` qdiscs);
  - Dual TC entry points auto-selected by interface link layer: Ethernet/loopback (including single/double 802.1Q VLAN) and L3-only interfaces (`wg0`, `tun0`, `tailscale0`, `ppp0`);
  - Per-source-IP + global dual-layer token bucket rate limiting; knock packets are always silently dropped (`TC_ACT_SHOT`, no `ICMP Port Unreachable`).
- **Modern Binary AEAD Protocol**:
  - Built on **XChaCha20-Poly1305** with two fixed-size formats: Format 1 (58B, observed source IP) and Format 2 (75B, AEAD-authenticated explicit client IP to prevent MITM source IP spoofing);
  - Persistent WAL replay store (44B fixed records + `CRC32`, `fsync` per entry, fail-closed on capacity exhaustion or complete-record corruption).
- **Dual Backends & Dual-Stack**: Native **`nftables` Set** and **`iptables` + `ipset`** backends, both supporting IPv4/IPv6 dual-stack and atomic TTL refresh.
- **Cross-Platform Client**:
  - Single-binary client for Linux, macOS, and Windows (`x86`, `amd64`, `aarch64`);
  - Built-in **RFC 5389 STUN** public IP discovery (`-stun`) so clients behind NAT can still use the more secure Format 2;
  - Extended duration syntax (`30s`, `1h30m`, `7d`, `1w`) supported in both YAML config and CLI `-ttl`.

---

## Architecture Overview

```text
Client (gwknop: Linux / macOS / Windows)
   │  Optional STUN public IP discovery -> Encrypted SPA UDP packet (58B or 75B)
   ▼
Linux Kernel (eBPF TC Ingress: gwknop_tc_eth / gwknop_tc_l3)
   │  Exact-length check + per-IP/global rate limit -> Ringbuf -> TC_ACT_SHOT (stealth drop)
   ▼
gwknopd (Go Daemon)
   │  XChaCha20-Poly1305 verify/decrypt -> Persistent WAL replay check -> Netlink {IP, TTL}
   ▼
User-Managed Firewall (nftables Set / iptables + ipset)
   - ct state established,related -> ACCEPT (keep active sessions alive past TTL)
   - static_allow Set             -> ACCEPT (permanent static allowlist)
   - gwknop_allow Set             -> ACCEPT (dynamic TTL entries, auto-expired by kernel)
   - Remaining traffic (NEW/INVALID) -> DROP (protected ports remain invisible)
```

---

## Quick Start

### 1. Build (or download pre-built binaries from GitHub Releases)

```bash
# Requires Go >= 1.24, clang, and llvm at build time (zero runtime dependencies)
make build
```

Binaries are output to `bin/gwknopd` (Linux server) and `bin/gwknop` (client).

### 2. Generate a Symmetric Key

```bash
./bin/gwknopd keygen
# or ./bin/gwknop keygen
```

### 3. Configure Firewall & `gwknopd.yaml`

For full dual-stack `nftables` / `iptables + ipset` examples, `gwknopd.yaml`, and hardened `systemd` unit files, see:
- [Usage & Deployment Guide (Chinese)](docs/usage.md)
- [Firewall Persistence Guide (Chinese)](docs/persistence.md)

### 4. Send a Knock Packet

```bash
# Recommended: auto-discover public IP via STUN and send Format 2 (75B, authenticated IP)
gwknop knock \
  -server 203.0.113.1:62201 \
  -profile 1 \
  -key "<base64-key>" \
  -stun \
  -stun-server "stun.cloudflare.com:3478,stun.l.google.com:19302" \
  -ttl 30s

# Explicit client IP (Format 2)
gwknop knock -server 203.0.113.1:62201 -profile 1 -key "<base64-key>" -allow-ip 198.51.100.25 -ttl 1h

# Fallback: use observed packet source IP (Format 1, 58B)
gwknop knock -server 203.0.113.1:62201 -profile 1 -key "<base64-key>"
```

---

## Testing

```bash
# Unit tests (protocol vectors, WAL crash recovery, config/duration, STUN client; no root required)
make test

# End-to-end integration tests (runs in isolated Linux network namespaces, zero host side effects; requires root)
sudo make test-integration
```

---

## Documentation

- [Usage & Deployment Guide (`nftables` / `iptables` + `systemd`)](docs/usage.md)
- [Firewall & Set Persistence Guide (Reboot Safety)](docs/persistence.md)
- [Core Architecture Design](docs/design/architecture.md)
- [`iptables` + `ipset` Backend Design](docs/design/ipset-backend.md)
- [Client HTTP Daemon Design (`gwknop serve`)](docs/design/client-daemon.md)
