<div align="center">
  <img src="docs/images/logo.svg" width="96" alt="PopVPN-ProtocolAnalysis">

  <h1>PopVPN-ProtocolAnalysis</h1>

  <p>
    <strong>PopVPN 客户端协议分析与配置提取</strong><br>
    Bearer Token + HMAC 请求签名 · Ed25519 服务器信封 · 逐节点 Xray 配置下发（VLESS-Reality / VMess-TLS / Shadowsocks）
  </p>

  <p>
    <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-MIT-blue?style=flat-square"></a>
    <a href="NOTICE-LEGAL.md"><img alt="Usage" src="https://img.shields.io/badge/usage-authorized%20research-orange?style=flat-square"></a>
    <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20macOS%20%7C%20Linux-334155?style=flat-square">
    <img alt="Client" src="https://img.shields.io/badge/client-1.1.5-0b7285?style=flat-square">
    <a href="https://github.com/Angel-Gril/PopVPN_ProtocolAnalysis/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/Angel-Gril/PopVPN_ProtocolAnalysis/ci.yml?style=flat-square&label=ci"></a>
  </p>
</div>

---

> 仅用于**授权范围内的安全研究**与互通性研究。详见 [NOTICE-LEGAL.md](NOTICE-LEGAL.md)。

## 简介

PopVPN 是一款商业 VPN 客户端（Android / iOS / macOS / Windows，v1.1.5）。本项目研究它**如何向客户端下发连接配置**，并给出一份可复现的纯协议提取实现。

与 FlyBird（APXS + mTLS 证书信封）不同，PopVPN 走的是 **Web API 体系**：

```
登录（Bearer token）
   │
   ▼
带 HMAC 签名的请求 ──► 服务器列表信封（Ed25519 签名，base64 payload）
   │
   ▼
逐节点配置 GET /v1/servers/{id}/config ──► 完整 Xray JSON（VLESS+Reality，VMess 兜底）
```

整个流程**不依赖客户端证书**；关键是两件小事：

1. 每个请求需要 `X-Request-Signature`（HMAC-SHA256，密钥内嵌在 native 库 `popcore.dll`）；
2. `X-Request-Nonce` 必须是**数字毫秒时间戳**，且 `X-Request-Device-Id` 要和登录时一致。

## 快速开始

```powershell
# 1. 准备（Windows 需已安装 PopVPN 客户端，以取得 popcore.dll 供 HMAC 调用）
python src/extract.py --account <account@example.com> --password <password> --limit 10 --out out

# 2. 产出
out/envelope.json   # 完整节点目录（信封元数据 + base64 payload 解码）
out/links.txt       # vless:// 分享链接
out/proxies.json    # Clash(Mihomo) 节点结构
```

不联机也可以先跑离线自检（不需要账号/网络）：

```powershell
python tests/test_protocol.py
```

## 协议速览

| 环节 | 内容 | 文档 |
|---|---|---|
| 认证 | `POST /api/v1/auth/login`（`account_number` / `password` / `device_id` / `device_name` / `platform`）→ Bearer token | [docs/02](docs/02-api-and-auth.md) |
| 请求签名 | HMAC-SHA256，canonical 7 行；密钥来自 `popcore.dll` 内嵌 | [docs/03](docs/03-request-signing.md) |
| 节点目录 | `GET /api/v1/servers/envelope` → Ed25519 签名信封 → base64 → 节点数组 | [docs/04](docs/04-server-envelope.md) |
| 节点配置 | `GET /api/v1/servers/{id}/config` → Xray JSON（VLESS+Reality、VMess+TLS、Shadowsocks） | [docs/05](docs/05-node-config.md) |
| 提取方法 | 从登录到 `vless://` 链接 / Clash 节点的完整流程 | [docs/06](docs/06-extraction.md) |
| 安全观察 | CWE-602 视角：签名密钥内嵌、设备绑定不可信、配置明文下发 | [docs/07](docs/07-hardening-cwe602.md) |

## 🧭 提取路线

| 路线 | 原理 | 依赖 | 状态 |
|---|---|---|---|
| **A. 纯协议（本项目）** | 登录 → HMAC 签名请求 → 信封 → 逐节点 config | python3 + `popcore.dll` | ✅ **已验证** |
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
| `popcore.dll` | Rust native：`popcore_h1(-HMAC)`、`h2`(SPKI pin)、`h3`(信封验签)、`h5/h6`(加解密)、`h8`(证书 pin) |
| `Service/PopVPNService.dll` | 后台服务：拉起 `xray-core.exe`、TUN 入站、Wintun、WFP Kill Switch |
| `Service/xray-core.exe` | Xray 26.10.31（核心） |

## 仓库结构

```text
docs/        01-overview ~ 08-approaches     协议、安全与提取路线文档
docs/images/ logo.svg  linuxdo.png           图标与社区友链
reports/     01-session-log                  分析过程记录
src/         popcore.py  popvpn_protocol.py  extract.py  extract_nodes.py
tests/       test_protocol.py                离线自检（不需要网络/账号）
samples/     config.sample                   占位样例
```

## 已验证

- 登录（HTTP 200）→ 带签名拉取服务器信封（2604 节点 / 64 国）→ 逐节点配置（HTTP 200）
- 提取出的 VLESS+Reality 配置用 `xray-core` 起 SOCKS 入站，实测出网（出口为该节点地址）

## 常见问题

**为什么我调用 `popcore_h1` 返回空？**
`popcore.dll` 是 native 库，必须在安装目录加载（DllImport 搜索路径是应用目录）。
本仓库 `src/popcore.py` 用 ctypes 显式绝对路径调用即可。

**为什么签名一直 401？**
三个常见原因：nonce 用了 UUID（必须是**数字毫秒**）、`device_id` 与登录时不一致、
canonical 少了末尾的 `body_sha256`（GET 无 body 时为空字符串，但仍占第 7 行）。

**能不能不装客户端提取？**
不能。`popcore.dll` 是 HMAC 密钥的唯一来源，必须先安装客户端取到它。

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
