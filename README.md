<div align="center">
  <img src="docs/images/logo.svg" width="96" alt="PopVPN-ProtocolAnalysis">

  <h1>PopVPN-ProtocolAnalysis</h1>

  <p>
    <strong>PopVPN 客户端协议分析与配置提取</strong><br>
    Bearer Token + HMAC 请求签名 · Ed25519 分块信封 · 按地区 Xray 配置下发（VLESS-Reality / VMess-TLS / Shadowsocks）
  </p>

  <p>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square"></a>
    <a href="NOTICE-LEGAL.md"><img alt="Usage" src="https://img.shields.io/badge/usage-authorized%20research-orange?style=flat-square"></a>
    <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-334155?style=flat-square">
    <img alt="Client" src="https://img.shields.io/badge/client-1.1.5-0b7285?style=flat-square">
    <img alt="Runtime" src="https://img.shields.io/badge/runtime-pure%20python-3776ab?style=flat-square">
    <a href="https://github.com/Angel-Gril/PopVPN_ProtocolAnalysis/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Angel-Gril/PopVPN_ProtocolAnalysis/ci.yml?style=flat-square&label=ci"></a>
  </p>
</div>

---

> 仅用于**授权范围内的安全研究**与互通性研究。详见 [NOTICE-LEGAL.md](NOTICE-LEGAL.md)。

## 简介

PopVPN 是一款商业 VPN 客户端（Android / iOS / macOS / Windows，v1.1.5）。本项目研究它**如何向客户端下发连接配置**，并给出一份可复现的**纯 Python** 提取实现。

与 FlyBird（APXS + mTLS 证书信封）不同，PopVPN 走的是 **Web API 体系**：

```
登录（Bearer token）
   │
   ▼
带 HMAC 签名的请求 ──► v2 分块信封（Ed25519 签名，gzip → 472 locations）
   │
   ▼
POST /v2/connect/resolve（location_id）──► primary_config + fallback_configs（Xray JSON）
   │
   ▼
Clash YAML / v2ray(base64) / sing-box JSON
```

整个流程**不依赖客户端证书、也不需要安装客户端**；关键是三件小事：

1. 每个请求需要 `X-Request-Signature`（HMAC-SHA256）——密钥由 App 内置材料
   经 `SHA256(A16 || "popvpn.hmac.secret.v1" || B16)` 派生（见 [docs/03](docs/03-request-signing.md) §4）；
2. `X-Request-Nonce` 必须是**单调递增的数字**，且 `X-Request-Device-Id` 要和登录时一致；
3. device_id 要固定并持久化——每次换新 id 都会多占一个设备名额（上限 5）。

## 快速开始

```powershell
# 1. 提取（默认走 v2：分块信封 → 按地区 resolve）
python src/extract.py --account <account@example.com> --password <password> --out out

# 2. 产出
out/clash.yaml      # Clash(Mihomo) 完整订阅（proxies + PopVPN / PopVPN-Auto 分组 + rules）
out/v2ray.txt       # 通用订阅：分享链接的 base64
out/singbox.json    # sing-box outbounds
out/links.txt       # 分享链接（每行一条）
out/proxies.json    # Clash 节点数组
out/envelope_v2.json
~/.popvpn/state.json  # device_id / nonce / token / refresh_token（含凭据，勿外传）
```

常用参数：`--locations JP,HK,SG`、`--limit N`、`--no-fallbacks`、`--v1`（旧路线）。

不联机也可以先跑离线自检（不需要账号/网络/客户端）：

```powershell
python tests/test_protocol.py
```

## 协议速览

| 环节 | 内容 | 文档 |
|---|---|---|
| 认证 | `POST /api/v1/auth/login`（`account_number` / `password` / `device_id` / `device_name` / `platform`）→ Bearer token | [docs/02](docs/02-api-and-auth.md) |
| 请求签名 | HMAC-SHA256，canonical 7 行；密钥由内置材料纯 Python 派生 | [docs/03](docs/03-request-signing.md) |
| 节点目录 | `GET /api/v2/servers/envelope` 分块（11 块）→ gzip → 472 locations；v1 一次 2604 节点 | [docs/04](docs/04-server-envelope.md) |
| 节点配置 | `POST /api/v2/connect/resolve` → `primary_config` + `fallback_configs`（Xray JSON / share URI） | [docs/04](docs/04-server-envelope.md) · [docs/05](docs/05-node-config.md) |
| 提取方法 | 登录 → 信封 → resolve → Clash/v2ray/sing-box 输出 | [docs/06](docs/06-extraction.md) |
| 安全观察 | CWE-602 视角：签名密钥内置、设备绑定不可信、配置明文下发 | [docs/07](docs/07-hardening-cwe602.md) |
| CF Worker 对照 | 社区 Worker 脚本评审 + 我们采纳的改进 | [docs/09](docs/09-worker-comparison.md) |

## 🧭 提取路线

| 路线 | 原理 | 依赖 | 状态 |
|---|---|---|---|
| **A. 纯协议（本项目）** | 登录 → HMAC 签名 → v2 信封 → resolve → 订阅 | python3（**无需客户端**） | ✅ **已验证** |
| **B. 本地会话复用** | 读客户端 SecureStore 里的 token/device_id，跳过登录 | 已登录的客户端 | 🟡 静态可行 |
| **C. 抓包 / TLS 中间人** | 解 HTTPS 看 API 响应 | 需绕过 SPKI pin | ❌ 被 pin 拦截 |
| **D. 客户端内存 / 调试** | 从进程内存或断点取 token/config | 调试环境 | ⚪ 未验证（有反调试） |
| **E. Xray 核心直跑** | 拿到的 Xray JSON 交给 `xray-core` 即可出网 | 任意 xray | ✅ **已验证** |

路线的完整说明、失败尝试与教训见 [docs/08-approaches.md](docs/08-approaches.md)。

## 客户端解剖

| 文件 | 说明 |
|---|---|
| `PopVPN.exe` / `PopVPN.dll` | WinUI 3 界面（.NET 8） |
| `PopVPN.Core.dll` | 业务核心：认证、API 客户端、加密、设置（**反编译主要对象**） |
| `popcore.dll` | Rust native：`popcore_h1`(HMAC)、`h2`(SPKI pin)、`h3`(信封验签)、`h5/h6`(加解密)、`h8`(证书 pin) |
| `Service/PopVPNService.dll` | 后台服务：拉起 `xray-core.exe`、TUN 入站、Wintun、WFP Kill Switch |
| `Service/xray-core.exe` | Xray 26.10.31（核心） |

## 仓库结构

```text
docs/        01-overview ~ 09-worker-comparison  协议、安全、路线与 Worker 对照
docs/images/ logo.svg  linuxdo.png               图标与社区友链
reports/     01-session-log                      分析过程记录
src/         popcore.py  popvpn_protocol.py  extract.py  extract_nodes.py
tests/       test_protocol.py                    离线自检（不需要网络/账号）
samples/     config.sample                       占位样例
```

## 已验证

- 纯 Python 派生的 HMAC 与客户端 native `popcore_h1` 输出逐字节一致（测试向量）；
- 登录 200 → v2 分块信封 200（11 块 / gzip 20.7 KB / 472 locations）；
- `v2/connect/resolve` 200（JP），返回 `primary_config` + `fallback_configs`；
- `extract.py --locations JP,SG` 实测产出 8 个节点 + `clash.yaml` / `v2ray.txt` / `singbox.json`；
- 用 `xray-core` 加载提取的 VLESS+Reality 配置起 SOCKS 入站，实测出网（出口为该节点地址）。

## 常见问题

**为什么签名一直 401？**
两个常见原因：nonce 不是单调的数字（用了 UUID 或倒退）、`device_id` 与登录时不一致；
另外 canonical 少了末尾的 `body_sha256` 也会对不上（GET 无 body 时为空字符串，但仍占第 7 行）。

**能不能不装客户端提取？**
可以。HMAC / payload 密钥可从 App 内置材料经 `SHA256(A16 || domain || B16)` 派生，
本项目 `src/popcore.py` 即纯 Python 实现，不依赖 `popcore.dll`。
（材料来源与验证见 [docs/03](docs/03-request-signing.md) §4。）

**拉 2604 个节点太慢？**
用默认的 v2 路线：`v2/connect/resolve` 按地区一次拿 primary + fallback，只请求需要的地区。

**device_id 为什么不能每次随机？**
每个 device_id 占用账号的一台设备名额（上限 5）。脚本把 device_id 存到 `~/.popvpn/state.json`
并默认复用（`--state` 可改）。

**登录返回 409 `device_limit_reached` 怎么办？**
账号 5 台设备满了。脚本会打印 409 响应里的 `sessions` 列表：用 `--evict <id>` 指定要踢掉的会话
（`v1/auth/evict-and-login`），或 `--auto-evict` 自动踢掉最早的一个 Windows 会话。

## 相关项目

- [FlyBird-ProtocolAnalysis](https://github.com/Angel-Gril/FlyBird-ProtocolAnalysis) — 飞鸟云（APXS v2 信封 + mTLS）
- [YunTi-ProtocolAnalysis](https://github.com/Angel-Gril/YunTi-ProtocolAnalysis) — 一云梯（同源 APXS）

## 💬 社区交流

本开源项目已链接并认可 [LINUX DO 社区](https://linux.do/)。

[![LINUX DO](docs/images/linuxdo.png)](https://linux.do/)

LINUX DO — 新的理想型社区。

欢迎 issue / PR：补充其他平台、改进提取实现、完善文档。
请**不要**提交任何真实凭据、节点信息或用于攻击的代码。

## 许可

MIT · 见 [LICENSE](LICENSE) 与 [NOTICE-LEGAL.md](NOTICE-LEGAL.md)
