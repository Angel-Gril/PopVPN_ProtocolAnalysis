# 04 · 服务器目录信封（Ed25519 签名）

## 1. 请求

```http
GET https://api.popvpn.app/api/v1/servers/envelope
Authorization: Bearer <token>
X-Request-*: <HMAC 签名，见 docs/03>
```

（对应 `v2/servers/envelope` 为分块版本；客户端按 `prefer_chunked_envelope` 选择。）

## 2. 响应

```json
{"success":true,
 "data":{"envelope":"{\"version\":1797438759238,\"issued_at\":1797438759238,\"payload\":\"<base64>\",\"signature\":\"<base64 64B>\"}"}}
```

`envelope` 是一个 **JSON 字符串**（不是对象），解析后：

| 字段 | 类型 | 说明 |
|---|---|---|
| `version` | u64 | 毫秒时间戳，同时是缓存版本号（`lastVersion` 防回滚） |
| `issued_at` | u64 | 签发时间（毫秒） |
| `payload` | string | **base64** 的 JSON 节点目录 |
| `signature` | string | **Ed25519** 对 payload 的签名（88 字符 base64） |

客户端用 `popcore.dll` 的 `popcore_h3`（`VerifySignedEnvelope`）校验签名：
失败则拒绝使用（`Server list envelope signature verification failed` / `fail-closed`）。
对应地，缓存里存的是原始信封 JSON（`pop.server_list.cached_json` / `v2_cached_json`），
并且有 `pop.server_list.version` / `version_v2` 用于拒绝旧版本（**回滚保护**）。

## 3. payload 结构

```json
{"client_country":"CN",
 "optimal_node_id":4029,
 "nodes":[ ... ]}
```

单节点（`ServerNodeRaw`）：

| 字段 | 示例 | 说明 |
|---|---|---|
| `id` | `4029` | 节点 id（后续 `/config` 用） |
| `name` | `Serbia - Belgrade` | 显示名 |
| `city` / `country_code` / `country_name` | | 地理位置 |
| `ip_address` | `<node-ip>` | 入口 IP |
| `probe_host` / `probe_port` | `<probe-host>` / `52014` | 探测目标 |
| `supported_protocols` | `["vless_reality","vmess_tls","shadowsocks"]` | 支持协议 |
| `requires_premium` | `true` | 是否高级节点 |
| `tier` | `FREE_CORE` / `PREMIUM_GLOBAL` | 分级 |
| `load_percent` / `health_score` | | 负载与健康度 |
| `is_selectable` | `true` | 是否可选 |
| `subscription_url` | `null` | 保留字段 |

## 4. 实测规模

一次拉取（`client_country=CN`）：

```
节点总数  2604
国家/地区 64
分级      FREE_CORE 2244 / PREMIUM_GLOBAL 360
协议分布  vless_reality+vmess_tls+shadowsocks 974
          vmess_tls+shadowsocks 561
          shadowsocks+vmess 512
          vless_reality+vmess_tls 164
          shadowsocks only 140
支持 vless_reality 的节点：1258
```

## 5. 校验建议

- 用 `popcore_h3` 验证 `signature`：官方客户端是 **fail-closed**（验不过就拒绝使用列表）；
  第三方脚本若只 `console.warn` 继续用，等于放弃了防篡改保护；
- 校验 `version` 是否大于上次缓存版本；
- payload 的 base64 解码后必须是合法 JSON，且节点数组非空。

## 6. v2 分块信封（推荐）

`GET /api/v2/servers/envelope?chunk=<idx>&chunk_size=<n>&snapshot=<snap>`

- 首次不带 `snapshot`，响应里带：

```json
{"data":{"snapshot":"…","total_chunks":11,"chunk_data":"<base64>"}}
```

- 之后带上 `snapshot` 与 `chunk=1..total_chunks-1`，把 `chunk_data` 按序拼接；
- 拼接结果通常是 **gzip**，解压后是信封 JSON：

```json
{"schema_version":1,"version":…,"issued_at":…,"payload":"<base64>","signature":"<base64>"}
```

- `payload` 解 base64 后的 JSON（v2 是 **locations**，不再是 nodes）：

```json
{"client_country":"CN","optimal_location_id":"US:SanJose","total_locations":472,
 "locations":[{
   "location_id":"EG","country_code":"EG","country_name":"Egypt","city_name":null,
   "available_protocols":["vless_reality","vmess_tls","shadowsocks"],
   "best_load":9,"health_score":86,"is_selectable":true,"lock_reason":null,
   "latitude":30.05,"longitude":31.25,"probe_targets":[…]}]}
```

实测：`chunk_size=2048` → 11 块，gzip 后约 **20 KB**，`locations` 共 **472** 个
（v1 是 1.2 MB / 2604 个节点——v2 体积小两个数量级）。

**v2 签名消息**（Worker 脚本所用，Ed25519 公钥 `PUBLISHER_PUBKEY_HEX`，
`e84307124c8f87e7df278f2885beca0c5d420ceeafb76ce6b40e41179ec10833`）：

```
msg = "v{schema_version}|{version}|{issued_at}|" + hex(sha256(env.payload))
```

### 6.1 按地区解析：`v2/connect/resolve`

```http
POST /api/v2/connect/resolve
{"location_id":"JP","mode":"auto","preferred_protocol":"vless_reality","strict_protocol":true}
```

响应 `data`：

| 字段 | 说明 |
|---|---|
| `primary_config` | 主配置（**Xray JSON 字符串**）或分享 URI |
| `fallback_configs` | `[{transport_key, display_label, sni, config}]` 备用协议 |
| `transport_key` / `display_label` / `protocol_fallback` | 线路标签 |
| `node_id` / `location_id` / `country_code` / `city_name` | 选中的节点信息 |
| `dispatch_token` / `censorship_tier` / `mode` | 调度与分级 |

**这比 v1 的「逐节点 `/v1/servers/{id}/config`」高效得多**：
只按需要的地区 resolve 一次，就拿到 primary + fallback，不用遍历 2604 个节点。
响应有频率限制（Worker 脚本对 429 用 20/40/60 s 退避），地区间建议间隔 ~1.5 s。

