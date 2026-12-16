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

## 5. 校验建议（提取工具可选做）

- 用 `popcore_h3` 验证 `signature`（若 native 不可用则**仅提示**，不影响提取）；
- 校验 `version` 是否大于上次缓存版本；
- payload 的 base64 解码后必须是合法 JSON，且 `nodes` 非空。

