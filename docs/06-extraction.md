# 06 · 提取流程（参考实现）

全程走 API，**不需要浏览器、不需要客户端证书、也不需要装客户端**（密钥材料已还原，见 docs/03）。

默认走 v2：

```
① 登录                POST v1/auth/login                     → token
② v2 分块信封         GET  v2/servers/envelope (chunk=…)    → 472 locations（gzip 20 KB）
③ 按地区解析          POST v2/connect/resolve (location_id) → primary_config + fallback_configs
④ 转换输出            Clash YAML / v2ray(base64) / sing-box JSON / links
```

`--v1` 仍保留旧路线：`v1/servers/envelope`（2604 节点）→ 逐节点 `v1/servers/{id}/config`。

## 1. 运行

```powershell
python src/extract.py --account <account@example.com> --password <password> --out out
```

常用参数：

| 参数 | 说明 |
|---|---|
| `--account` / `--password` | 账号（`account_number` 字段） |
| `--locations` | 逗号分隔地区 ID；默认 15 个（`JP,HK,TW,SG,KR,US:SanJose,US:Seattle,GB,DE,FR,NL,CA,AU,CH,SE`） |
| `--limit` | 最多取多少个地区 |
| `--no-fallbacks` | 不要 fallback 配置 |
| `--device-id` | 指定设备 id；缺省用状态文件里的，再缺省随机 `win-<32hex>` |
| `--state` | 状态文件（默认 `~/.popvpn/state.json`，若 `<out>/state.json` 已存在则沿用）：device_id / nonce / token / refresh_token |
| `--v1` | 旧路线（v1 信封 + 逐节点 config）；`--protocol` 只在该模式生效 |
| `--evict <id>` | 登录返回 409 时，踢掉 409 响应 `sessions` 里指定 id 的设备再登录 |
| `--auto-evict` | 设备满时自动踢掉最早的一个 Windows 会话 |
| `--out` | 输出目录 |

## 2. 产出

| 文件 | 内容 |
|---|---|
| `out/clash.yaml` | Clash(Mihomo) 完整订阅（proxies + PopVPN/PopVPN-Auto 分组 + rules） |
| `out/v2ray.txt` | 通用订阅：分享链接的 **base64**（v2rayN 等） |
| `out/singbox.json` | sing-box outbounds |
| `out/links.txt` | 分享链接（每行一条） |
| `out/proxies.json` | Clash 节点数组 |
| `out/envelope_v2.json` | v2 信封元数据 + 解码后的 locations |
| `state.json`（默认 `~/.popvpn/state.json`） | device_id / nonce / token / refresh_token（**含凭据，勿外传**） |

## 3. 关键实现点（脚本已处理）

1. **HMAC 密钥纯 Python 派生**（docs/03 §4），与客户端 native `popcore_h1` 逐字节一致；
2. **canonical 7 行**：`"\n".join([METHOD, "/api/"+path, query, ts, nonce, device_id, body_sha256])`；
3. **nonce 单调递增**（当前毫秒与上次数值取 max+1；遇到 nonce 401 会跳到当前毫秒重试）；
4. **device_id 固定并持久化**：只占 1 个设备名额（上限 5）；换 id 等于多占一台设备；
5. **token 复用**：`out/state.json` 里已有 token 时先 `GET v1/account` 验证，
   失效再用 `refresh_token`（`v1/auth/refresh`）或重新登录；
6. **v2 resolve 自带 fallback**：一次请求拿到 primary + fallback（vmess 等），
   不用逐节点拉 `/config`；地区间 sleep ~1.5 s，429 时退避重试（可自行加）。

## 4. 实测记录

- 登录 200；
- v2 信封 200：11 块、gzip 后 20,711 B、**472 locations**（v1 是 1.2 MB / 2604 节点）；
- `v2/connect/resolve`（`JP`）200，返回 `primary_config`（Xray JSON）+ `fallback_configs`；
- `extract.py --locations JP,SG` 实测产出 8 个节点（primary + fallback），
  `clash.yaml` / `v2ray.txt` / `singbox.json` 均生成；
- 纯 Python HMAC 签名的 `GET v1/servers/envelope` 返回 200（与 native 结果一致）；
- 用 `xray-core` 加载提取的 Xray 配置（把 `tun-in` 换成 `socks` 入站），
  `curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org` 返回该节点公网 IP → **转发可用**。

## 5. 与网页账户中心的关系

`https://account.popvpn.app/dashboard` 只是 Laravel 账户面板（套餐、设备、账单），
**不提供订阅链接或配置下载**；登录后有 Cloudflare Turnstile，但没有可提取的订阅入口。
提取只能走上述 API。


## 6. 免费 / 高级节点与设备名额（实测）

**两类节点都能拉**（账号 `PROMOTIONAL_PREMIUM`，`is_premium=true`）：

| 测试 | 免费（`FREE_CORE`，`requires_premium=false`） | 高级（`PREMIUM_GLOBAL`，`requires_premium=true`） |
|---|---|---|
| 节点 | 2149 Russia - Moscow | 4002 Egypt - Cairo |
| v1 `/v1/servers/{id}/config` | 200 → vless + shadowsocks | 200 → vless + vmess + shadowsocks |
| v2 `/v2/connect/resolve` | 200 → primary + 2 fallback | 200 → primary + 3 fallback |

**v2 locations 自带权益字段**：`tier`（`FREE_CORE` / `PREMIUM_GLOBAL`）、`requires_premium`、
`temporary_unlocked`、`is_selectable`、`lock_reason`、`server_count`、`representative_node_id`。
脚本现在按 `entitlements.is_premium` / `allowed_location_tiers` 过滤：
非高级账号会跳过 `requires_premium` 地区（除非 `temporary_unlocked`），并跳过
`is_selectable=false` 或 `lock_reason` 非空的地区。

**设备名额**：`device_id` 每次换新都会占一个名额（上限 5）。之前测试反复用随机 id，
把账号占到 5/5，随后登录返回 **409 `device_limit_reached`**（响应里带 `kickout_token` 和
`sessions` 列表）。脚本已改为默认把状态存到 `~/.popvpn/state.json` 并复用；遇到 409 时
打印会话列表，可 `--evict <id>` 或 `--auto-evict` 走 `v1/auth/evict-and-login`。
`DELETE v1/auth/sessions/{id}` 也可单独踢掉某个会话（`Session revoked.`）。
