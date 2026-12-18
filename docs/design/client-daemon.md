# 客户端 HTTP 守护进程设计文档（`gwknop serve`）

## 1. 背景与场景

在企业办公网、移动端或免安装本地二进制的场景下，用户通常希望通过浏览器书签、SSO 门户或简单 `curl` 触发 SPA 敲门，而不必在每台终端上分发对称密钥与安装客户端。

`gwknop serve` 将 `gwknop` 客户端以轻量 HTTP 守护进程运行在**前端反向代理**（如 Nginx / Caddy / Traefik + OAuth2-Proxy / Authelia / Cloudflare Access）之后：
- **前端代理负责**：TLS 终结、用户身份认证（SSO / BasicAuth / OIDC / mTLS）与 HTTP 限流，并将客户端真实来源通过 `X-Forwarded-For` / `X-Real-IP` 透传给后端（支持转发至本地 TCP 端口或 Unix Domain Socket）。
- **`gwknop serve` 负责**：不重复实现 HTTP 认证与限流，仅负责解析并校验目标别名/地址、授权源 IP 与 TTL 合法性，构造 **格式 2（75B，XChaCha20-Poly1305 AEAD 认证指定 IP）** SPA 报文并通过 UDP 发送至目标 `gwknopd`。

---

## 2. 数据流架构

```text
Browser / curl (用户终端)
   │  HTTPS: GET/POST /knock?target=prod-ssh&ttl=1h
   ▼
┌──────────────────────────────────────────────────────────────────────┐
│ 前端反向代理 (Nginx / Caddy / Traefik + SSO)                         │
│  1. 完成 HTTPS、用户身份认证与 HTTP 限流                             │
│  2. 附加 X-Forwarded-For / X-Real-IP                                 │
│  3. 转发至本地 TCP (127.0.0.1:8080) 或 Unix Socket (unix:/path)      │
└─────────────────────────────────┬────────────────────────────────────┘
                                  │ HTTP (TCP loopback / Unix Socket)
                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│ gwknop serve (客户端 HTTP 守护进程 - internal/clientd)               │
│  1. 解析目标: target/targetAddr -> 匹配预定义别名或受控直连地址       │
│  2. 解析授权 IP: URL 参数 ip/src -> 或受信任代理/Unix 套接字 XFF      │
│  3. 解析 TTL: URL 参数 ttl (默认 300s，超 max_ttl 拒绝)              │
│  4. 构造格式 2 (75B AEAD 认证指定 IP) SPA 包并发送 UDP               │
└─────────────────────────────────┬────────────────────────────────────┘
                                  │ UDP (75B Format 2, DF bit set)
                                  ▼
                             gwknopd (目标服务器)
```

---

## 3. HTTP 接口规范

### 3.1 健康检查
- `GET /healthz` -> `200 OK` `{"ok": true}`

### 3.2 敲门接口
- **方法与路径**：`GET /knock` 或 `POST /knock`
- **认证与限流**：由前置反向代理（Nginx / Caddy / Traefik）统一负责；`gwknop serve` 建议监听 `unix:/run/gwknop/clientd.sock,0666`（省略 `,mode` 时默认 `0666`）或 `127.0.0.1:8080`。
- **URL 查询参数**：

| 参数 | 别名 / 请求头 | 必填 | 说明 |
| :--- | :--- | :--- | :--- |
| `target` | `server`, `dest` | 与 `targetAddr` 二选一 | 预定义目标别名（`targets.<alias>`）；当开启 `allow_direct_target: true` 时也可直接填 `ip:port` 或 `domain:port` |
| `targetAddr` | `target_addr` | 否 | 显式指定目标服务器地址与端口（如 `203.0.113.1:62201`、`[2001:db8::1]:62201` 或 `ssh.example.com:62201`）；需开启 `allow_direct_target: true`（未开启返回 `403`） |
| `key` | 请求头 `X-GWKnop-Key` | 否 | 可选 Base64 32 字节加密密钥（优先于目标与 `default_key`）；若未传则回退使用目标密钥或 `default_key`。**若两者均为空，不加密也不发包，返回 `400` 并告知 `encrypted: false`（未指定密钥/未加密）** |
| `profile` | - | 否 | 可选 Profile ID（正整数），覆盖默认 `default_profile` 或目标配置的 `profile` |
| `ip` | `src` | 否 | 显式指定要放行的客户端 IP（IPv4/IPv6）；留空则自动从 HTTP 请求提取 |
| `ttl` | - | 否 | 放行时长，支持纯秒数与扩展单位（`300`、`300s`、`1h`、`7d`）；**留空默认 `300s`**（或目标 `default_ttl`） |

- **响应格式（JSON）**：
  - 成功（`200 OK`）：
    ```json
    {
      "ok": true,
      "target": "prod-ssh",
      "dest_addr": "203.0.113.1:62201",
      "authorized_ip": "198.51.100.25",
      "ttl": "5m0s"
    }
    ```
  - 失败（`400` / `401` / `403` / `404` / `405` / `502`）：
    ```json
    {
      "ok": false,
      "error": "requested ttl 192h0m0s exceeds max_ttl 168h0m0s"
    }
    ```

---

## 4. 参数校验与安全边界

### 4.1 目标地址防 SSRF / 反射保护
- 默认 `allow_direct_target: false`：只允许访问配置文件 `targets` 中预先声明的别名，未知别名返回 `404 Not Found`，杜绝将客户端守护进程滥用为任意 UDP 反射器。
- 开启 `allow_direct_target: true` 时，必须同时配置 `default_profile` 与 `default_key`，并对直连参数执行严格的 `host:port` 与端口范围（`1..65535`）校验。

### 4.2 客户端 IP 提取与防 `X-Forwarded-For` 伪造
按以下严格顺序解析授权 IP：
1. **显式 URL 参数（`ip` / `src`）**：
   - 先检查 `allow_custom_ip`（目标级配置优先于全局配置）；若禁用则返回 `403 Forbidden`。
   - 校验必须为合法可路由单播地址（拒绝 `0.0.0.0`/`::`、环回地址、组播地址）。
2. **HTTP 请求来源 IP**：
   - 当请求通过 **Unix Domain Socket** 接入（受文件系统权限保护，`r.RemoteAddr` 为 `@` 或空），或通过 TCP 接入且 `r.RemoteAddr` 命中 `trusted_proxies`（默认 `127.0.0.1/8`、`::1/128`）时，若 `trust_proxy_headers: true`，依次读取：
     1. `X-Forwarded-For` 最左侧首个客户端 IP（格式非法直接 `400` 拒绝）；
     2. `X-Real-IP`；
     3. 回退 `r.RemoteAddr`（Unix Socket 无远程 IP，若同时缺失 `ip`/`src` 与代理头则返回 `400`）。
   - 若 TCP `r.RemoteAddr` 不在 `trusted_proxies` 内，**直接忽略 `X-Forwarded-For` / `X-Real-IP`**，防止攻击者直连端口伪造代理头。

### 4.3 TTL 校验规则
- 未传 `ttl` 或传 `0`：采用目标配置的 `default_ttl`（全局默认 **`300s`**）。
- 传入自定义 `ttl`：使用 `internal/config.ParseDuration`（支持 `s`/`m`/`h`/`d`/`w`）或纯秒数解析；`ttl <= 0` 或 `ttl > target.max_ttl` 一律返回 `400 Bad Request`（不静默截断）。

### 4.4 始终使用格式 2（AEAD 认证指定 IP）
- 由于敲门包是由 `gwknop serve` 所在主机发出的，外层 UDP 源地址是代理机自身 IP 而非终端用户 IP。
- 因此 `gwknop serve` **始终构造格式 2（`MsgType = 0x02`，75B）**，将终端用户 IP 加密认证在 SPA 载荷内（配合目标 `gwknopd` 的 `ip_mode: explicit_only` 或 `both`）。

---

## 5. 配置文件规范（`clientd.yaml`）

```yaml
# 支持本地 TCP（127.0.0.1:8080）或 Unix Socket（unix:/path[,mode]，默认 0666）
listen: unix:/run/gwknop/clientd.sock,0666
trust_proxy_headers: true
trusted_proxies:
  - 127.0.0.1/8
  - "::1/128"
default_ttl: 300s
default_max_ttl: 7d
allow_custom_ip: true
allow_direct_target: false
# 仅在 allow_direct_target: true 或 targets 省略 profile/key 时需要：
# default_profile: 1
# default_key: "<base64-encoded-32-byte-key>"

targets:
  prod-ssh:
    addr: 203.0.113.1:62201
    profile: 1
    key: "<base64-encoded-32-byte-key>"
    default_ttl: 300s
    max_ttl: 7d
    allow_custom_ip: true
```

---

## 6. 测试覆盖（`internal/clientd/server_test.go`）

- 监听与传输：支持真实 Unix Domain Socket（`unix:/path`）监听、默认 `0666` 权限设置、退出清理与 `X-Forwarded-For` 解析；
- 目标解析：别名路由、未知别名 `404`、开启 `allow_direct_target` 后的 `targetAddr`（`ip:port` / `domain:port` / 覆盖别名地址）及禁用时 `403`；
- 代理头安全：受信任代理 `X-Forwarded-For` 正确提取，非受信任 `RemoteAddr` 伪造 `X-Forwarded-For` 被忽略；
- 参数策略：未传 `ttl` 默认 `300s`、扩展时长 `1h`/`7d` 解析、超 `max_ttl` 返回 `400`、`allow_custom_ip: false` 返回 `403`；
- 报文端到端校验：将 `clientd` 发出的原始字节流交由 `spa.Decode`（`IPModeExplicitOnly`）真实解密验签，断言 `AuthorizedIP` 与 `EffectiveTTL` 完全一致。
