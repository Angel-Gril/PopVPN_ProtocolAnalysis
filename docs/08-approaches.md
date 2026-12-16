# 08 · 提取路线：能做到的与做不到的

> 对照 FlyBird 的"四条路线"，这里把 PopVPN 能走的几条路都摆出来，
> 并标注**实际验证状态**——没验证过的就写没验证过，不充数。

## 路线总表

| 路线 | 原理 | 依赖 | 状态 |
|---|---|---|---|
| **A. 纯协议（本项目）** | 登录 → HMAC 签名 → v2 信封 → 按地区 resolve → 订阅输出 | python3（**纯 Python 派生密钥，无需客户端**） | ✅ **已验证** |
| **B. 本地会话复用** | 从客户端 SecureStore 读已保存的 token / device_id，跳过登录 | 已登录的客户端 | 🟡 静态可行，未实测 |
| **C. 抓包 / TLS 中间人** | 解开 HTTPS 看 API 响应 | 绕过 SPKI pin | ❌ 被 pin 拦截 |
| **D. 客户端内存 / 调试器** | 从进程内存或断点取 token / config | 调试环境 | ⚪ 未验证（有反调试） |
| **E. Xray 核心直跑** | 把拿到的 config 丢给 `xray-core` 即可出网 | 任意 xray 二进制 | ✅ **已验证** |

> B/C/D 是"如果纯协议不可行时的备选"，本项目的纯协议路线已经跑通，所以没有继续投入 B/C/D。

---

## A. 纯协议（本项目实现）

```
① POST /api/v1/auth/login           → token
② GET  /api/v1/servers/envelope     → 节点目录（Ed25519 信封）
③ GET  /api/v1/servers/{id}/config  → Xray JSON
④ xray-core -c <config>             → SOCKS/TUN 出网
```

关键点（docs/03）：签名密钥由 App 内置材料纯 Python 派生（与 native `popcore_h1` 逐字节一致）；`nonce` 是**单调递增数字**；
`device_id` 与登录一致。

**脚本**：`src/extract.py`
**实测**：登录 200 → 信封 200（2604 节点）→ 配置 200 → xray SOCKS 出网（节点公网 IP）。

---

## B. 本地会话复用（静态推断，未实测）

客户端把登录态存在 DPAPI 保护的 SecureStore：

```
%LOCALAPPDATA%\PopVPN\SecureStore\<sha256(name)>.dat
```

反编译看到的键名：

| 键 | 内容 |
|---|---|
| `pop.auth.token` | Bearer token |
| `pop.auth.refresh_token` | 刷新令牌 |
| `pop.device.id` | 设备 id（`win-<32hex>`） |
| `pop.hmac.secret` | HMAC 备用密钥（32B，正常走 native 时应为空） |
| `pop.payload.key` | 请求/响应 payload 加密密钥（32B） |
| `pop.request.nonce` | 上次 nonce 计数（毫秒） |
| `pop.server_list.cached_json` / `v2_cached_json` | 服务器目录缓存（含 Ed25519 信封） |
| `pop.server_list.version` / `version_v2` | 缓存版本号（防回滚） |

理论上可以做：脚本以当前 Windows 用户身份 `CryptUnprotectData` 解出 `pop.auth.token`
与 `pop.device.id` → 跳过登录直接签名请求。

**为什么没做**：纯协议路线已通，且这条路线需要客户端**已登录**才有数据；另外
该密钥在正常运行时为空（走 native），但 App 内置材料已可纯 Python 派生 HMAC 密钥，所以本路线**不再需要** `popcore.dll`。

## C. 抓包 / TLS 中间人（被拦截）

客户端有 **SPKI pin**：

```csharp
ValidateServerCertificate(sender, cert, chain, sslPolicyErrors)
    → ExtractSpki(cert) 在 _pinSet 里？
```

以及 native 的 `popcore_h2_pin(spki)`、`popcore_h8(certSha256)`。
普通自签 CA 的中间人证书会因为 pin 不匹配被拒。

**要抓包只有两条路**：patch `popcore.dll` 的 pin 判定，或用 Frida/hook 改
`ValidateServerCertificate` 的返回值。两者都要改运行时，不在"纯协议提取"范围内。

## D. 客户端内存 / 调试器（未验证，有反调试）

`PopVPN.Core.Security.WindowsIntegrityGuard` 收了一整组信号：

```
IsDebuggerPresent / CheckRemoteDebuggerPresent / NtQueryInformationProcess(ProcessDebugPort)
NtSetInformationThread(ThreadHideFromDebugger) / NtQuerySystemInformation(SystemKernelDebuggerInformation)
硬件断点（DR0-3）/ ntdll 完整性 / 内核代码完整性 / 进程路径签名
```

并且会把结果上报（`IntegritySignals`、`Environment*` 头）。
所以附加调试器/内存 dump 的路线成本明显高于 A。

## E. Xray 核心直跑（验证用）

从 API 拿到的是**完整 Xray 配置**（inbounds/outbounds/dns/routing）。
把它交给 `Service/xray-core.exe` 或任何兼容 Xray 即可：

```powershell
# 把 inbounds 换成 socks
python - <<'PY'
import json
d = json.load(open("config.json"))
d["inbounds"] = [{"tag":"socks-in","protocol":"socks","listen":"127.0.0.1","port":10808}]
json.dump(d, open("xray_test.json","w"), ensure_ascii=False)
PY
& xray-core.exe -c xray_test.json
curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org
```

**实测**：出口即该节点公网 IP。

---

## 失败尝试记录

| 尝试 | 结果 | 原因 |
|---|---|---|
| 7-Zip 26 解安装包 | ❌ | Inno Setup 6.7 不在支持列表 |
| innoextract 1.9 | ❌ | 同上（`Could not determine setup data version`） |
| 静默安装到临时目录 | ✅ | 成功拿到 `popcore.dll` 等全部文件 |
| 调 `v1/installations/*` | 404 | `anonymous_installations=false`（服务端未启用） |
| nonce 用随机 UUID | 401 `Invalid request signature nonce or device id.` | 必须是数字毫秒 |
| 登录不带 `device_id` | 签名 401 | 与登录时 device_id 不一致 |

## 为什么不做更多

纯协议路线（A）已经满足研究目标，并且是**无侵入**的（不 patch、不调试、不抓包）；
其余路线要么被 pin/反调试拦住，要么需要改动客户端二进制。它们的价值在于
"当 A 失效时"的备选，因此这里只做清点，不做实现。

