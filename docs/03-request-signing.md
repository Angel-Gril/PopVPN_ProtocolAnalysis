# 03 · 请求签名（HMAC-SHA256）

> 这是 PopVPN 提取里**最容易卡住**的一步。所有需要签名的端点（`v1/servers/envelope`、
> `v1/servers/{id}/config`、`v2/connect/resolve`…）在缺签名时返回：

```json
{"success":false,"message":"Missing request signature."}
```

签名错误时返回：

```json
{"success":false,"message":"Invalid request signature nonce or device id."}
```

## 1. 请求头

每个请求都要带（来自 `PopApiClient.SendRawInternalAsync` 的反编译）：

```text
Accept: application/json
User-Agent: PopVPN/1.1.5
X-Platform: windows
X-Pop-Platform: windows
X-Channel: direct
X-App-Version: <当前版本>
X-Pop-App-Version: <当前版本>
Authorization: Bearer <token>        ← requiresAuth 时
```

签名相关（`X-Request-Signature` 非空才加）：

```text
X-Request-Timestamp: <unix 秒>
X-Request-Nonce:     <数字毫秒，单调递增>
X-Request-Device-Id: <device_id，必须与登录时一致>
X-Request-Signature: <hex(HMAC-SHA256)>
```

## 2. canonical 字符串

```
HmacSigner.CanonicalRequest(method, path, query, timestamp, nonce, deviceId, bodyHashHex)
    =  "\n".join([METHOD, path, canonical_query, timestamp, nonce, deviceId, bodyHashHex])
```

| 元素 | 值 |
|---|---|
| `METHOD` | 大写，如 `GET` / `POST` |
| `path` | **以 `/api/` 开头**的完整路径，如 `/api/v1/servers/envelope` |
| `canonical_query` | 把所有 query 参数按 key 排序（Ordinal），key/value 各自 RFC3986 编码，`k=v` 用 `&` 连接；无参数为空串 |
| `timestamp` | 秒级 Unix 时间（服务器时间校正后） |
| `nonce` | **纯数字毫秒**（单调递增；见 §5） |
| `deviceId` | 设备标识，如 `win-<32hex>`（也可为任意 32 位 hex，见 §5） |
| `bodyHashHex` | 请求体字节的 SHA-256 小写 hex；无 body 时为空串（**仍占第 7 行**） |

示例（GET、无 body、无 query）：

```text
GET
/api/v1/servers/envelope

1797438750
1797438759123
win-a5d720fadc32867a22517ddcc653c4d8

```

> 注意：无 query 时第 3 行为空，所以是 `GET\n/api/...\n\n<ts>\n...`（两个连续换行）。
> 无 body 时末尾还有一个空行。

## 3. 签名值

```csharp
string value = PopCoreNative.ComputeRequestHmacHex(canonical);   // 主路径（等价于下面的派生）
if (string.IsNullOrEmpty(value)) {
    var raw = DpapiSecretStore.LoadSecret("pop.hmac.secret");
    if (raw?.Length == 32)
        value = HmacSigner.ComputeHmacHex(HmacSigner.DeriveSecret(raw, "popvpn.hmac.secret.v1"), canonical);
}
```

签名 = `hex( HMAC-SHA256( HMAC key, canonical ) )`。`HMAC key` 是**构建级**的，
与账号无关，由域分隔派生：

```text
HMAC key    = SHA256( hex16(A) || "popvpn.hmac.secret.v1" || hex16(B) )
Payload key = SHA256( hex16(A) || "popvpn.payload.enc.v1" || hex16(B) )
```

其中 A/B 是 App 内置的两段 16 字节材料（见 §4）。这与客户端的
`HmacSigner.DeriveSecret(raw32, domain)` 完全一致（`raw32 = A || B`）。

## 4. 纯 Python 派生（不再需要 popcore.dll）

官方 App 内置的材料（不是账号级，所有安装相同）：

```python
HMAC_A16    = "d1c9b5605a620763419ffbd969d1062f"
HMAC_B16    = "10d31a4220b19cff590239afa6e0ba4d"
PAYLOAD_A16 = "b7bc75fcb59498bdf64a21966a9326a6"
PAYLOAD_B16 = "3f287af60202aacdd1c103e29fabe949"

HMAC_KEY = SHA256(bytes.fromhex(HMAC_A16) + b"popvpn.hmac.secret.v1"  + bytes.fromhex(HMAC_B16))
PAYLOAD_KEY = SHA256(bytes.fromhex(PAYLOAD_A16) + b"popvpn.payload.enc.v1" + bytes.fromhex(PAYLOAD_B16))
```

`src/popcore.py` 即此实现（零依赖 / 跨平台）：

```python
from popcore import hmac_hex
sig = hmac_hex(canonical)             # 64 位小写 hex
```

**验证（逐字节一致）**：对 canonical
`GET\n/api/v1/servers/envelope\n\n1797438453\nnonce123\ndevice-123\n`，
纯 Python 派生密钥与 native `popcore_h1` 的输出同为
`c726a6230f2b97626cfde2711a5f83d302f226e14b4696303314f959e8ebe1e7`；
用派生密钥签名访问 API 返回 200。

> 这条路线由 Linux.do 的 CF Worker 脚本（`@tmwl`）公开，本项目用纯 Python 复核并写进测试向量。

## 5. nonce 与 device_id

- **nonce 是服务端按设备维护的单调高水位**（防重放）。客户端实现是毫秒时间戳递增计数器；
  Worker 实现是从 KV 里读计数并 `+=1`，遇到 `Invalid request signature nonce` 就 `+100000` 重试。
  **两种实现不要在同一个 device_id 上混用**（毫秒时间戳 ~1.7×10¹² 远大于从 0 起的小计数）。
  本仓库统一用「当前毫秒 + 上次数值 +1」的 `max(...)` 方式，天然单调且不受时钟回拨影响。
- **device_id 固定**：同一账号反复登录时用同一个 uuid 只占 1 个设备名额（上限 5）。
  每次随机生成会不断占用名额。脚本默认持久化到 `~/.popvpn/state.json`（`--state` 可改）。
- 设备 id 形如 `win-<32hex>`（客户端从 MachineGuid 派生）；Worker 用纯 32hex 也能通过，
  说明服务端只按字符串认设备。

## 6. 签名校验的常见坑

| 现象 | 原因 |
|---|---|
| `Missing request signature` | 没带 `X-Request-Signature`（或为空） |
| `Invalid request signature nonce or device id` | nonce 不是数字/倒退、device_id 与登录不一致、canonical 拼错 |
| 时间戳漂移 | 用本机时间而非 `server_time` 校正；先拉 `v1/app/version` 拿 `server_time` |
| HMAC 结果对不上 | 用了 `popvpn.hmac.secret.v1` 之外的 domain，或拼接顺序写成 B||label||A |
