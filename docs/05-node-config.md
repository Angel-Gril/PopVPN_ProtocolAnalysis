# 05 · 单节点配置（Xray JSON）

## 1. 请求

```http
GET https://api.popvpn.app/api/v1/servers/{node_id}/config
Authorization: Bearer <token>
X-Request-*: <HMAC 签名>
```

## 2. 响应（`ServerConfigResponse`）

```json
{"success":true,"data":{
  "node_id":4029,
  "protocol":"vless",
  "display_label":"Apex",
  "config":"<JSON 字符串：完整 Xray 配置>",
  "static_config": "..."
}}
```

| 字段 | 说明 |
|---|---|
| `node_id` | 节点 id |
| `protocol` | 展示用协议名（如 `vless`） |
| `display_label` | 线路标签（如 `Apex`） |
| `config` | **字符串**，内容是完整 Xray 配置 JSON |
| `static_config` | 可选的静态配置片段 |

## 3. `config` 的结构（实测）

顶层键：`log` / `stats` / `policy` / `inbounds` / `outbounds` / `dns` / `routing`。

### 3.1 inbounds

```json
[{"tag":"tun-in","protocol":"tun","settings":{"name":"tun0","network":"tcp,udp"}}]
```

（客户端拿到后由 `popcore`/Service 改写为实际 TUN 配置；提取工具可替换为 `socks` 便于测试。）

### 3.2 outbounds

**主出口 `proxy`（VLESS + Reality）**：

```json
{
  "tag":"proxy","protocol":"vless",
  "settings":{"vnext":[{
      "address":"<ip>","port":52014,
      "users":[{"id":"<uuid>","flow":"xtls-rprx-vision","encryption":"none"}]}]},
  "streamSettings":{"network":"tcp","security":"reality",
    "realitySettings":{
      "shortId":"<shortId>","publicKey":"<publicKey>",
      "serverName":"<sni>","fingerprint":"random","spiderX":""}}
}
```

**兜底 `fallback`（VMess + TLS）**：

```json
{
  "tag":"fallback","protocol":"vmess",
  "settings":{"vnext":[{"address":"<ip>","port":11371,
      "users":[{"id":"<uuid>","security":"auto","alterId":0}]}]},
  "streamSettings":{"network":"tcp","security":"tls",
    "tlsSettings":{"serverName":"<sni>","allowInsecure":false,"fingerprint":"chrome"}}
}
```

其余固定 outbound：`dns-out`（DNS）、`block`。

### 3.3 dns

```json
{"queryStrategy":"UseIPv4",
 "servers":["https://1.1.1.1/dns-query","https://8.8.8.8/dns-query","localhost"]}
```

### 3.4 routing

`domainStrategy: AsIs`，规则把 `tun-in` 的 53 端口导向 `dns-out`、UDP/443 导向 `block` 等。

## 4. 协议族

节点 `supported_protocols` 里的取值：

| 值 | 对应 outbound |
|---|---|
| `vless_reality` | VLESS + Reality（`xtls-rprx-vision`） |
| `vmess_tls` | VMess + TLS（Mozilla/Chrome 指纹） |
| `shadowsocks` | Shadowsocks（部分节点） |

实际能拿到哪种，取决于节点与账号等级（`tier`）。

## 5. 转换

`src/extract_nodes.py` 提供：

- `clash_node(node, xray)` → Mihomo `vless` 节点字典（含 `reality-opts`、`client-fingerprint`）；
- `vless_link(node, xray)` → `vless://<uuid>@<addr>:<port>?security=reality&...` 分享链接。

字段映射见源码注释。
