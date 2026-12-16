# 06 · 提取流程（参考实现）

整体只有四步，全部走 API，不需要浏览器、不需要客户端证书：

```
① 登录                  POST v1/auth/login                → token
② 服务器目录信封        GET  v1/servers/envelope (签名)    → 2604 节点
③ 逐节点配置            GET  v1/servers/{id}/config（签名） → Xray JSON
④ 转换输出              vless:// 链接 / Clash 节点 / YAML
```

## 1. 前置：拿到 `popcore.dll`

HMAC 密钥内嵌在客户端 native 库里，**必须先安装一份客户端**（任意版本均可，release flavor）：

```
C:\Program Files\PopVPN\popcore.dll
```

提取脚本默认从安装目录加载；也可用 `--popcore` 指定路径。

## 2. 运行

```powershell
python src/extract.py ^
  --account <account@example.com> ^
  --password <password> ^
  --device-id win-<32hex> ^
  --popcore "C:\Program Files\PopVPN\popcore.dll" ^
  --limit 10 ^
  --out out
```

参数：

| 参数 | 说明 |
|---|---|
| `--account` / `--password` | 账号（`account_number` 字段） |
| `--device-id` | 留空则随机生成 `win-<32hex>`；**同一个 id 要在登录和后续签名中一致** |
| `--popcore` | popcore.dll 路径 |
| `--limit` | 抓取多少个节点的 config（每节点一次请求；2604 全量较慢） |
| `--protocol` | 过滤（默认 `vless_reality`） |
| `--country` | 可选，按 `country_code` 过滤（如 `JP,US,SG`） |
| `--out` | 输出目录 |

## 3. 产出

| 文件 | 内容 |
|---|---|
| `out/envelope.json` | 信封元数据（version/issued_at/signature）+ 解码后的节点目录 |
| `out/links.txt` | `vless://...` 分享链接（每行一条） |
| `out/proxies.json` | Clash（Mihomo）节点结构数组 |

## 4. 关键实现点（脚本已处理）

1. **签名 canonical**：7 行，`"\n".join([METHOD, "/api/"+path, query, ts, nonce, device_id, body_sha256])`；
2. **nonce 必须是数字毫秒**（不是 UUID），否则服务端返回
   `Invalid request signature nonce or device id.`；
3. **device_id 与登录一致**：登录时带上 `device_id`/`device_name`/`platform`；
4. **HMAC 调用 native**：`popcore_h1` 返回 32 字节，转小写 hex；
5. **vless 链接**需要把 `streamSettings.realitySettings` 里的 `publicKey`/`shortId`/`serverName`/`fingerprint`
   和 `users[0].flow` 一起带进 query。

## 5. 实测记录

- 登录 200，`token` 正常；
- 信封 200，payload 解码后 **2604 节点 / 64 国**（FREE_CORE 2244、PREMIUM_GLOBAL 360）；
- 抽 5 个节点取 config 均 200，转成 `vless://` 链接成功；
- 用 `Service/xray-core.exe` 加载其中一份 Xray 配置（把 `tun-in` 换成 `socks` 入站），
  `curl --socks5-hostname 127.0.0.1:10808 https://api.ipify.org` 返回该节点的公网 IP → **转发可用**。

## 6. 与网页账户中心的关系

`https://account.popvpn.app/dashboard` 只是 Laravel 账户面板（套餐、设备、账单），
**不提供订阅链接或配置下载**；登录后有 Cloudflare Turnstile，但没有可提取的订阅入口。
提取只能走上述 API。
