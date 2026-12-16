# 09 · CF Worker 脚本对照（worker.js / 教程）

来源：Linux.do 帖 `https://linux.do/t/topic/3375080`（@tmwl），附件 `worker.js`（26.1 KB）与 `教程.md`。
它是一个跑在 Cloudflare Workers 上的「PopVPN 套餐 → Clash / v2ray / sing-box 通用订阅链接」实现。

## 1. 它做了什么

```
Cron(0 */6 * * *) ─┐
                   ├─ refresh(): 用 KV 里的 token / refresh_token 登录态
                   │    → v2 分块信封 → 逐个地区 v2/connect/resolve
                   │    → xray JSON / 分享 URI → Clash 节点
                   └─ 写入 KV: cache(proxies) + state(token,refresh,nonce)
GET /sub/<SUB_TOKEN>?format=clash|v2ray|singbox → 只读 KV 缓存（零 PopVPN 请求）
```

关键设计：

| 设计 | 说明 |
|---|---|
| **device_id 固定**（Secret `POPVPN_DEVICE_ID`，32 hex） | 长期只占 1 台设备（上限 5），避免每次刷新都新增设备 |
| **token + refresh_token 存 KV** | `v1/auth/refresh` 续期；只有都失效时才用账号密码登录 |
| **KV 缓存 + Cron** | 订阅拉取只读 KV；避免每次拉订阅都打 PopVPN 接口 |
| **按地区 resolve** | 默认 15 个地区，`v2/connect/resolve` 一次拿到 primary + fallback |
| **三种输出** | Clash YAML、v2ray base64 分享链接、sing-box JSON |

## 2. 它验证/公开了什么（对我们最有价值）

1. **HMAC 密钥与 payload 密钥可离线派生**（`MATERIAL` + `deriveKey`）：
   `SHA256(A16 || domain || B16)`，与客户端 `HmacSigner.DeriveSecret` 完全一致。
   我们用纯 Python 复核：
   - 派生出的 HMAC 与 native `popcore_h1` 输出**逐字节相同**（见 `tests/test_protocol.py` 的向量）；
   - 用派生密钥签名调 `GET /api/v1/servers/envelope` 返回 **200**；
   - 因此**不需要安装客户端、不需要 `popcore.dll`**（本项目已改为纯 Python）。
2. **v2 分块信封**：`GET v2/servers/envelope?chunk=&chunk_size=&snapshot=`
   → 11 块 / `chunk_size=2048` / gzip 后 20,711 B / **472 locations**（v1 是 1.2 MB / 2604 节点）。
3. **`v2/connect/resolve`**：按 `location_id` 直接返回 `primary_config` + `fallback_configs`
   （Xray JSON 或分享 URI），不用逐节点 `/v1/servers/{id}/config`（那要 2604 次请求）。
4. **`PUBLISHER_PUBKEY_HEX`**（信封 Ed25519 验签公钥）与 v2 签名消息格式：
   `v{schema_version}|{version}|{issued_at}|hex(sha256(payload))`。
5. **device_id 可以是纯 32hex**（客户端是 `win-<32hex>`），服务端只按字符串认设备。
6. **nonce 是服务端按设备记的高水位**：Worker 遇到 `Invalid request signature nonce`
   会 `nonce += 100000` 重试（见 §4 的注意点）。

## 3. 我们已采纳的改进（v1.0.2）

- `src/popcore.py`：改为**纯 Python 密钥派生**，删除 `popcore.dll` 依赖（跨平台、零安装）；
- `src/popvpn_protocol.py`：新增 `v2` 分块信封、`resolve_location`、token 复用 + refresh；
- `src/extract_nodes.py`：支持 vless/vmess/shadowsocks/trojan + ws/grpc/xhttp + reality 的
  Clash 节点 / 分享链接 / sing-box outbound 转换；
- `src/extract.py`：默认走 v2 路线；新增 `clash.yaml`、`v2ray.txt`、`singbox.json` 输出；
  **device_id / nonce / token 持久化**（默认 `~/.popvpn/state.json`，含 409 设备满时的 evict 流程）；
- `tests/test_protocol.py`：新增派生密钥向量、vmess/ss/sing-box 转换测试。

## 4. 对 Worker 脚本的评审（可优化点）

| # | 问题 | 建议 |
|---|---|---|
| 1 | **信封验签 fail-open**：`verify(...)` 失败只 `console.warn` 后继续 | 改为拒绝使用/不写缓存（fail-closed），否则列表可被篡改注入 |
| 2 | **nonce 从 0 起的计数器**：同 device_id 若被「毫秒时间戳」实现用过，`+100000` 追不上 1.7×10¹² | 初始化 `nonce = max(counter, Date.now())`，或在 401 时直接跳到当前毫秒 |
| 3 | **硬编码客户端版本**（`1.1.4.6` / `1.1.3`） | 从 `v1/app/version` 取 `min_version` / `latest_version`；服务端收紧后旧版本号会被拒 |
| 4 | 固定 1.5 s/地区的串行 resolve（15 地区 1~2 分钟） | 有界并发（如 3~4 并发）+ 429 指数退避；Cron 15 分钟上限够用 |
| 5 | `xrayJsonToMihomo` 假定存在 `tag==="proxy"` 且 `outbounds[0]` 一定是代理 | 缺失时抛异常（仅被 catch 后跳过）；可回退到第一个 vless/vmess/ss 出站 |
| 6 | 分块抓取期间 snapshot 变更无重试 | 记录 snapshot，校验 `total_chunks` 一致；不一致重新从 0 拉 |
| 7 | 请求体总是走 `X-Payload-Enc`（AES-GCM） | 实测 login / v1、v2 接口**明文 JSON 也可用**；保留加密没问题，但代码更复杂 |
| 8 | 订阅链接即凭据（`/sub/<SUB_TOKEN>`） | 已做路径 token 校验；可加 IP/UA 限制或短期 token（非必须） |
| 9 | 依赖内置密钥材料 | 官方轮换密钥（教程也提到）时，Worker 与本项目都会失效；需重新从客户端提取 |

## 5. 结论

**有用，而且很关键**：它把我们从「必须依赖 `popcore.dll` 的 v1 路线」推进到了
「纯 Python + v2 resolve + 订阅化输出」的完整方案。我们吸收了它的密钥派生、v2 流程与
订阅输出，同时修掉了它的 fail-open 验签与 nonce/版本号等隐患。
