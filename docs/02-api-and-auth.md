# 02 · 认证与账户 API

## 1. 登录

```http
POST https://api.popvpn.app/api/v1/auth/login
Content-Type: application/json
```

请求体（`LoginRequest`，全部 `[JsonPropertyName]`）：

| 字段 | 必填 | 说明 |
|---|---|---|
| `account_number` | ✅ | 邮箱 **或** 数字账户号（如 `<account-id>`） |
| `password` | ✅ | 密码 |
| `device_id` | 建议 | 设备标识，形如 `win-<32hex>`；**签名时必须同一个值** |
| `device_name` | 可选 | 如 `Windows-PC` |
| `platform` | 可选 | `windows` |
| `account_secret` | 可选 | 绑定凭据（`bind-credentials` 后） |

响应（实测）：

```json
{"success":true,"data":{
  "account_number":"<account-id>",
  "token":"<id>|<40hex>",
  "refresh_token":"<base64>",
  "expires_at":"2026-12-16T17:24:56+00:00",
  "has_active_subscription":true
}}
```

`token` 形如 `<纯数字>|<hex>`，放进后续请求的 `Authorization: Bearer <token>`。
`expires_at` 约在签发后数小时，过期用 `v1/auth/refresh` 换新。

## 2. 其余认证端点

| 端点 | 说明 |
|---|---|
| `POST v1/auth/refresh` | 用 `refresh_token` 换新的 `token`（`RefreshTokenRequest/Response`） |
| `POST v1/auth/otp/send` | 发送邮箱一次性验证码（`OtpSendRequest`） |
| `POST v1/auth/otp/verify` | 验证码登录（`OtpLoginRequest`） |
| `POST v1/auth/evict-and-login` | 踢掉一台设备并登录：`{kickout_token, evict_session_id, device_id, device_name, platform}` |
| `GET v1/auth/sessions` | 列出已登录设备：`[{id, device_name, is_current}]` |
| `DELETE v1/auth/sessions/{id}` | 踢掉指定会话（`{"success":true,"message":"Session revoked."}`） |
| `POST v1/auth/logout` | 登出 |

## 3. 账户与套餐

| 端点 | 响应模型 |
|---|---|
| `GET v1/entitlements/me` | `EffectiveEntitlement`（`active_device_limit` / `allowed_location_tiers` / `expires_at` / `is_premium` …） |
| `GET v1/account` | `AccountResponse`（`account_number` / `email` / `subscription_expires_at` / `active_subscription` …） |
| `GET v1/subscription/active` | `ActiveSubResponse`（`plan_name` / `expires_at` / `source`） |
| `GET v1/plans` | 套餐目录 |
| `GET v1/app/version?platform=windows&current_version=x.y.z` | `AppVersionCheckResponse` |

`v1/app/version` 会返回有用的全局信息：

```json
{"data":{
  "capabilities":{"api_v2":true,"envelope_chunking":true,"payload_gzip":true,
                  "recommended_chunk_size":6144},
  "features":{"anonymous_installations":false,"central_entitlements":true,
              "durable_anonymous_accounts":true},
  "min_version":"1.0.0","latest_version":"1.1.5",
  "network":{"censorship_tier":"ultra","client_country":"CN",
             "prefer_chunked_envelope":true,"prefer_fresh_http1":true,
             "recommended_mode":"stealth"},
  "server_time":1797438453
}}
```

关键点：

- `anonymous_installations: false` → `v1/installations/*` 相关端点在本部署**返回 404**
  （声明存在但未启用），所以不要尝试走"匿名安装"路线；
- `server_time` 是**服务器时间**；客户端用它与本机做偏差校正（`AdjustedUnixSeconds`），
  如果本机时间偏差大于允许范围，签名会被拒（时间戳校验）。

## 4. `requiresAuth` 与 `encrypt` 标记

`PopApiClient.SendAsync(method, path, body, requiresAuth, encrypt, …)` 两个布尔：

- `requiresAuth=true`：带 `Authorization: Bearer`；
- `encrypt=true`：请求/响应体用 `X-Payload-Enc: v1` 的 **AES-GCM 信封**（`AesGcmEnvelope`），
  密钥为 `pop.payload.key` 经 `DeriveSecret(…, "popvpn.payload.enc.v1")` 派生；
  响应端需要 `X-Payload-Req-Id` 匹配（防重放）。
  本项目主要流程（登录、信封、配置）**不需要** `encrypt=true`。



## 5. 设备名额（最多 5 台）与踢设备

登录时如果该账号已有 5 台设备，`POST v1/auth/login` 返回 **409**：

```json
{"success":false,"error":"device_limit_reached",
 "message":"Device limit reached for your plan. Choose an existing device to sign out.",
 "data":{"device_limit":5,"active_devices_count":5,"kickout_token":"<base64>",
         "sessions":[{"id":31776,"device_name":"Windows-PC","platform":"windows"}]}}
```

处理流程（实测）：

1. 从 409 的 `data.sessions` 选一个要踢掉的 `id`；
2. `POST v1/auth/evict-and-login`
   `{"kickout_token":"…","evict_session_id":<id>,"device_id":"<自己的 id>","device_name":"Windows-PC","platform":"windows"}`
   → 200 `{"success":true,"data":{"token":…,"refresh_token":…},"message":"Device replaced successfully."}`；
3. 后续请求用返回的新 token。

`kickout_token` 随 409 一起返回；`GET v1/auth/sessions`（带 Bearer）可随时查
`[{id, device_name, is_current}]`。

**注意**：`device_id` 要固定复用——每次新 id 都会占一个名额；脚本把状态默认存在
`~/.popvpn/state.json`，设备满时用 `--evict <id>`（或 `--auto-evict`）。
