# 03 · 请求签名（HMAC-SHA256）

> 这是 PopVPN 提取里**最容易卡住**的一步。所有需要签名的端点（`v1/servers/envelope`、
> `v1/servers/{id}/config`、`v1/subscription/active`…）在缺签名时返回：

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
User-Agent: PopVPN/1.1.5.7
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
X-Request-Nonce:     <数字毫秒时间戳>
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
| `nonce` | **纯数字毫秒**时间戳（`NextNonce()` 递增计数器，从 `UtcNow.ToUnixTimeMilliseconds()` 起） |
| `deviceId` | `DeviceIdentifier.GetOrCreate()` 的值（`win-<32hex>`） |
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
string value = PopCoreNative.ComputeRequestHmacHex(canonical);   // 主路径
if (string.IsNullOrEmpty(value)) {
    var raw = DpapiSecretStore.LoadSecret("pop.hmac.secret");
    if (raw?.Length == 32)
        value = HmacSigner.ComputeHmacHex(HmacSigner.DeriveSecret(raw, "popvpn.hmac.secret.v1"), canonical);
}
```

- 主路径：**native `popcore_h1(canonical)` 返回 32 字节 HMAC**；
- 该密钥是**编译期内嵌在 popcore.dll 里的构建级常量**（release flavor），不是账号级；
- 客户端会把它转成小写 hex 放进 `X-Request-Signature`；
- fallback 路径（`pop.hmac.secret`，DPAPI 存储）在正常运行时通常为空，仅作兼容。

**这意味着：任何装了客户端的人都可以生成合法签名**——签名只证明"请求来自 PopVPN 客户端"，
真正的授权来自 Bearer token。

## 4. 在 Python 里调用 native 的 HMAC

`popcore.dll` 的 `popcore_h1` 是 C 导出函数：

```c
intptr_t popcore_h1(const uint8_t *data, size_t len, size_t *out_len);
void     popcore_free(intptr_t ptr, size_t len);
```

见 `src/popcore.py`：

```python
pc = PopCore()                       # 加载 popcore.dll
sig = pc.hmac_hex(canonical)         # 32 字节 -> 小写 hex
```

注意：`popcore.dll` 只以**内嵌资源**形式存在（由安装器释放），必须先从本机安装目录取到
（默认 `C:\Program Files\PopVPN\popcore.dll`，安装器静默到临时目录也可）。

## 5. 签名校验的常见坑

| 现象 | 原因 |
|---|---|
| `Missing request signature` | 没带 `X-Request-Signature`（或为空） |
| `Invalid request signature nonce or device id` | nonce 不是数字毫秒 / device_id 与登录不一致 / canonical 拼错 |
| 时间戳漂移 | 用本机时间而非 `server_time` 校正；先拉 `v1/app/version` 拿 `server_time` |
| 签名计算为空 | `popcore.dll` 没找到（DllImport 搜索路径是应用目录，不在 PATH） |
