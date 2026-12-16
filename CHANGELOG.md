# Changelog

本项目记录对 PopVPN 客户端协议分析的完整过程。版本号对应**分析里程碑**，非软件版本。

## 1.0.3 — 2026-12-17

### 修复 / 新增

- **设备名额（409）处理**：登录遇到 `device_limit_reached` 时打印 `sessions` 列表，
  新增 `--evict <session_id>` / `--auto-evict`（走 `v1/auth/evict-and-login`）与
  `PopClient.sessions()` / `evict_and_login()`。
- **状态文件默认位置**：`~/.popvpn/state.json`（跨 `--out` 复用同一 device_id；
  若 `<out>/state.json` 已存在则沿用），避免换目录就新建 device_id 占满 5 台设备。
- **按账号权益过滤节点**：读取 `v1/entitlements/me`，按 `is_premium` / `allowed_location_tiers`
  跳过 `requires_premium` 地区（`temporary_unlocked` 例外）、`is_selectable=false`、
  `lock_reason` 非空的地区；v1 模式同样过滤。
- **v2 resolve 的 429 退避**（5/15/30 s 重试）。
- 文档：`docs/02` 补 409 / evict-and-login 流程；`docs/04` 补 v2 location 权益字段；
  `docs/06` 补免费/高级节点实测表与设备名额说明；README FAQ 更新。

### 实测

- 免费节点 2149（RU）：v1 config 200，v2 resolve 200（primary + 2 fallback）
- 高级节点 4002（EG）：v1 config 200，v2 resolve 200（primary + 3 fallback）
- 账号 `PROMOTIONAL_PREMIUM`（`is_premium=true`），两类节点均可拉取

## 1.0.2 — 2026-12-17

### 新增

- **纯 Python 密钥派生**（`src/popcore.py`）：HMAC / payload 密钥由 App 内置材料
  `SHA256(A16 || domain || B16)` 派生，与客户端 native `popcore_h1` 输出逐字节一致；
  **不再需要安装客户端或 `popcore.dll`**。
- **v2 流程**：`v2/servers/envelope` 分块信封（11 块 / gzip 20.7 KB / 472 locations）+
  `v2/connect/resolve`（primary + fallback），替代逐节点 2604 次 `/config`。
- **状态持久化**：`out/state.json` 保存 device_id / nonce / token / refresh_token，
  复用登录态，固定 device_id 只占 1 台设备。
- **订阅输出**：`clash.yaml`、`v2ray.txt`（base64）、`singbox.json`、`links.txt`、`proxies.json`。
- **转换扩展**：支持 vless / vmess / shadowsocks / trojan，tcp / ws / grpc / xhttp，tls / reality。
- `docs/09-worker-comparison.md`：Linux.do CF Worker 脚本对照评审与采纳项。

### 测试

- 新增 HMAC 派生向量（对齐 native 输出）与 vmess / ss / sing-box 转换测试；
- 实测 `extract.py --locations JP,SG` 产出 8 个节点，v2 信封 / resolve 均 200。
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

