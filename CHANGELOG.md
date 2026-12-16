# Changelog

本项目记录对 PopVPN 客户端协议分析的完整过程。版本号对应**分析里程碑**，非软件版本。

## 1.0.1 — 2026-12-17

### 新增

- `docs/08-approaches.md`：**提取路线**（纯协议 / 本地会话复用 / 抓包 / 调试 / Xray 直跑），
  每条标注实际验证状态；附失败尝试记录。
- README：新增「🧭 提取路线」「💬 社区交流」章节、顶部 logo 与徽章，
  补齐 docs/images（logo.svg、linuxdo.png）。

## 1.0.0 — 2026-12-17

### 新增

- **协议分析**：客户端 1.1.5.7（Windows）的登录、签名、服务器信封、逐节点配置全链路还原。
- `docs/01-overview.md`：客户端结构（WinUI + .NET Core + popcore native + xray-core）。
- `docs/02-api-and-auth.md`：认证端点与模型（`account_number` / `device_id` / Bearer token）。
- `docs/03-request-signing.md`：HMAC-SHA256 请求签名（canonical 7 行、nonce 数字毫秒、
  native `popcore_h1`）。
- `docs/04-server-envelope.md`：Ed25519 签名服务器信封与节点目录字段（2604 节点）。
- `docs/05-node-config.md`：单节点 Xray JSON（VLESS+Reality、VMess+TLS fallback、DNS、路由）。
- `docs/06-extraction.md`：提取流程与脚本用法。
- `docs/07-hardening-cwe602.md`：CWE-602 视角的安全观察。
- `reports/01-session-log.md`：分析过程记录。
- `src/`：`popcore.py`（native HMAC 封装）、`popvpn_protocol.py`（API 客户端）、
  `extract_nodes.py`（Xray→Clash/vless 转换）、`extract.py`（CLI）。
- `tests/test_protocol.py`：离线自检（canonical、headers、节点转换）。
- `.github/workflows/ci.yml`：语法检查 + 离线自检。

### 验证

- 登录 200 → 服务器信封 200（1.2 MB，2604 节点 / 64 国）→ 节点配置 200。
- 提取的 VLESS+Reality 配置用 xray-core 跑通 SOCKS 代理，出口为节点公网 IP。
