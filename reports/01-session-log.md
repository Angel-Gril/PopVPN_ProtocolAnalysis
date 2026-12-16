# 01 · 分析过程记录（2026-12-17）

> 记录一次完整的分析会话：从拿到账户开始，到用提取的配置跑通代理。

## 1. 入口：网页账户中心

`https://account.popvpn.app/` 是 Laravel 服务端渲染的账户面板，登录带 Cloudflare Turnstile。
登录后可见概览、套餐、服务器、设备、账单等页面，**没有任何订阅链接或配置下载入口**。

- 设备页提示：`Sign in on any PopVPN app to activate a device slot.`
  → 配置只发给客户端，网页端拿不到。
- `/servers` 页面只列国家/地区与在线状态，不含连接参数。

结论：必须分析客户端。

## 2. 客户端获取

- 下载页：`https://popvpn.app/download`
- Windows 安装包：`https://dl.popvpn.app/windows/PopVPN-Setup.exe`
  （Inno Setup 6.7，约 99 MB；7-Zip 26 与 innoextract 1.9 均无法解包）

由于解包工具不支持新版 Inno，改用**静默安装到临时目录**取得文件：

```
PopVPN-Setup.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /DIR=<tmp> /LOG=<log>
```

安装产物：

| 文件 | 说明 |
|---|---|
| `PopVPN.exe` / `PopVPN.dll` | WinUI 3 界面 |
| `PopVPN.Core.dll` | 核心（认证、API、加密）——反编译的主要目标 |
| `popcore.dll` | Rust native（HMAC、pin、验签、加解密） |
| `Service/PopVPNService.dll` | 后台服务 |
| `Service/xray-core.exe` | Xray 26.10.31 |

## 3. 反编译与接口测绘

用 ILSpy 的反编译库（`ICSharpCode.Decompiler`）直接反编译 `PopVPN.Core.dll`，得到：

- `ApiRoutes` 常量类 → 全部端点；
- `PopClient` → 请求头、签名流程；
- `HmacSigner.CanonicalRequest` → canonical 7 行；
- `PopCoreNative` → native 导出（`popcore_h1` 等）；
- `ServerConfigResponse` / `ServerNodeRaw` 等模型。

同时在 `popcore.dll`（release flavor）上验证了 `popcore_h1` 可以独立调用并返回 32 字节 HMAC。

## 4. 打通 API

1. `POST /api/v1/auth/login` `{account_number, password}` → 200（无 device_id 也可）
2. `GET /api/v1/servers/envelope` 无签名 → 401 `Missing request signature.`
3. 用 `popcore_h1` 计算签名，加上 `X-Request-*` 头 → 首次 401
   `Invalid request signature nonce or device id.`
   - 排查发现两点：
     a. `NextNonce()` 是**数字毫秒**，不是随机 UUID；
     b. `device_id` 必须与登录请求中提交的一致（登录时带 `device_id`）。
4. 修正后 → **200**，响应 1.2 MB（信封 JSON 字符串，base64 payload 解码出 2604 节点）。
5. `GET /api/v1/servers/{id}/config`（同签名）→ **200**，返回 Xray JSON（VLESS+Reality）。

## 5. 可用性验证

把返回的 Xray 配置改成 SOCKS 入站，用客户端自带的 `xray-core.exe` 启动：

```
Service/xray-core.exe -c xray_test.json
curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
→ <node-ip>     （该节点公网出口，塞尔维亚）
```

## 6. 结论

- PopVPN 的"配置"= **Xray JSON**，由 API 逐节点下发，无加密信封、无客户端证书；
- 鉴权 = Bearer token + 构建级 HMAC 签名（密钥内嵌在 native 库）；
- 提取可行且稳定：`src/extract.py` 已验证。

