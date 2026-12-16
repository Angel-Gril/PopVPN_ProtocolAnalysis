# 07 · 安全观察（CWE-602 视角）

> 从"客户端被假定为主导方能保护服务端安全机制"的角度，看 PopVPN 的设计里有哪几处
> 属于 CWE-602 类缺陷、以及它们对互通研究意味着什么。

## 1. 请求签名密钥是构建级常量（CWE-321 / CWE-798 近亲）

`popcore.dll` 的 `popcore_h1` 用的是**编译期内嵌**的 HMAC 密钥：

- 任何拿到客户端二进制（官网公开下载）的人，都能对任意 canonical 字符串生成合法签名；
- 也就是说 `X-Request-Signature` 只能证明"请求来自 PopVPN 客户端"，不能证明是账号本人；
- 真正保护账号的是 `Authorization: Bearer <token>`（登录态）。

**影响**：签名不构成权限边界；协议可被第三方工具完整复现（本项目即证明）。

**改进**：把签名密钥改为账号/设备级（注册时下发、可轮换 `rotate-key`），或者像 OAuth 那样
使用 token 绑定签名（DPoP）。

## 2. 设备标识客户端自报（CWE-602）

`device_id = "win-" + 32hex` 由 `DeviceIdentifier.GetOrCreate()` 在客户端本地生成
（`DeriveFromGuid(MachineGuid)`），**服务端只能看到客户端报上来的值**。

- 设备名额（`max 5`）与 "evict device" 能力都基于这个值；
- 客户端可以随意伪造不同 `device_id` 绕过设备数限制（再用 login 里的 `device_id` 绑定）；
- `v1/installations/*` 本应提供 Ed25519 设备密钥绑定（`CanonicalMessage("v1|register|…")`），
  但当前部署 `anonymous_installations=false`，这些端点 404，**实际未启用**。

**改进**：启用 installations 流程；把 `device_id` 与服务端注册的 Ed25519 公钥绑定，
服务端验证请求签名后再认设备身份。

## 3. 配置明文下发（CWE-602 直接命中）

节点配置（含 VLESS `uuid`、Reality `publicKey`、`shortId`、VMess `uuid`）以**明文 JSON 字符串**
通过 API 返回；信封只对**目录**做了 Ed25519 签名，**没有加密**。

- 抓包/中间人（在能解 TLS 的终端上）或任何有 token 的客户端都能读到全部凭据；
- 由于 TLS pin 是 SPKI pin（`popcore_h2`），普通中间人受阻，但客户端本身（或本地恶意软件）
  可以直接拿到明文；
- 对比 FlyBird 的 APXS v2（AES-GCM + Ed25519），PopVPN 少了传输层的"客户端持有密文"。

**改进**：对 `config` 字段做端到端加密（或至少对 `uuid`/`publicKey`/`shortId` 加密）。

## 4. TLS 固定（做得好的一面）

- `popcore_h2_pin`：SPKI 白名单固定（`CloudflareRootPins` 等）；
- `ValidateServerCertificate` 做 SPKI 校验；
- 信封签名 fail-closed：native 不可用时拒绝使用服务器列表。

这些属于正确的防护，应保留。

## 5. 提取工具应守的边界

- 只用自己的账号、自己的 token；
- 不批量注册、不枚举他人账号、不做登录爆破；
- 提取产物仅用于互通/研究，不外传凭据；
- 不把真实 `uuid`/`publicKey`/`shortId` 提交到公开仓库（见 `NOTICE-LEGAL.md`）。
