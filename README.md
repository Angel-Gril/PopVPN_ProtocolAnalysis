# PopVPN-ProtocolAnalysis

<p>
  <strong>PopVPN Windows 客户端协议分析与配置提取</strong><br>
  Bearer Token + HMAC 请求签名 · Ed25519 服务器信封 · 逐节点 Xray 配置下发（VLESS-Reality / VMess-TLS / Shadowsocks）
</p>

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
docs/        01-overview ~ 07-hardening      协议与安全文档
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

## 许可

MIT · 见 [LICENSE](LICENSE) 与 [NOTICE-LEGAL.md](NOTICE-LEGAL.md)
