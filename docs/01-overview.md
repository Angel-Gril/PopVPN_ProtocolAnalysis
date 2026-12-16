# 01 · 概览：客户端结构与通信模型

> 分析对象：PopVPN Windows 客户端 **1.1.5.7**（官网最新 1.1.5，`min_version` 1.0.0）。
> 安装包：`https://dl.popvpn.app/windows/PopVPN-Setup.exe`（Inno Setup 安装器，约 99 MB）。

## 1. 安装后的文件

| 文件 | 体积 | 作用 |
|---|---|---|
| `PopVPN.exe` / `PopVPN.dll` | 295 KB / 874 KB | WinUI 3 界面层（.NET 8） |
| `PopVPN.Core.dll` | 389 KB | 业务核心：认证服务、API 客户端、加密、设置 |
| `popcore.dll` | 726 KB | Rust native：HMAC、SPKI pin、信封验签、payload 加解密 |
| `Service/PopVPNService.dll` | 76 KB | 后台服务：控 xray、TUN、Wintun、WFP Kill Switch |
| `Service/xray-core.exe` | 33 MB | **Xray 26.10.31**，真正建立隧道的核心 |
| `libsodium.dll` / `NSec.Cryptography.dll` | 337 / 92 KB | 密码学依赖 |

**架构一句话**：界面（WinUI）→ 核心（.NET）→ 服务（.NET Service）→ 核心隧道（xray-core）。
配置由**服务端下发为 xray JSON**，客户端只负责改写（加 inbounds/routing）后交给 xray。

## 2. 通信模型

```
        ┌──────────────────────────────┐
        │  account.popvpn.app          │  网页账户中心（Laravel SSR + Turnstile）
        └──────────────┬───────────────┘
                       │ 登录后只看看套餐/设备（不提供配置下载）
                       ▼
        ┌──────────────────────────────┐
        │  api.popvpn.app/api/         │  客户端 API
        │   v1/auth/login              │  Bearer token
        │   v1/servers/envelope       │  HMAC 签名 → 节点目录（Ed25519 信封）
        │   v1/servers/{id}/config    │  HMAC 签名 → Xray JSON
        │   v1/tunnel/connect ...     │  连接生命周期（心跳/断开）
        └──────────────┬───────────────┘
                       │
                       ▼
        xray-core（VLESS+Reality / VMess+TLS / Shadowsocks）
```

网页端**不提供任何配置文件下载**；配置只能通过 API 拿。

## 3. 与飞鸟/一云梯的关系

| 项 | FlyBird | PopVPN |
|---|---|---|
| 信封 | APXS v2（AES-GCM + Ed25519） | 无信封加密；JSON + Ed25519 签名（目录） |
| 身份 | mTLS 三/四张客户端证书 | Bearer token + HMAC 请求签名（密钥内置） |
| 节点下发 | 一份整体 YAML | **逐节点** Xray JSON |
| 传输核心 | 私有 anytls / mihomo | **Xray**（VLESS+Reality） |
| 设备绑定 | 无 | 有 `device_id`，但客户端自报 |

两者是**完全不同的厂商/体系**，没有共享协议常量。

## 4. 端点总表（从 `PopVPN.Core` 常量还原）

基础地址：`https://api.popvpn.app/api/`

| 用途 | 路径 |
|---|---|
| 登录 / 注册 / 登出 / 刷新 | `v1/auth/login` `v1/auth/register` `v1/auth/logout` `v1/auth/refresh` |
| OTP | `v1/auth/otp/send` `v1/auth/otp/verify` |
| 设备踢下线 | `v1/auth/evict-and-login` `v1/auth/sessions` |
| 匿名安装（声明但未启用） | `v1/installations/challenge` `v1/installations` `v1/installations/authenticate` `v1/installations/me` `v1/installations/rotate-key` |
| **节点目录** | `v1/servers/envelope` `v2/servers/envelope` |
| **单节点配置** | `v1/servers/{id}/config` |
| 连接解析 | `v2/connect/resolve` `v2/connect/feedback` |
| 状态 | `v1/plans` `v1/entitlements/me` `v1/subscription/active` |
| 账户 | `v1/account`（+`change-password` `bind-credentials` `email/*`） |
| 隧道生命周期 | `v1/tunnel/connect` `v1/tunnel/heartbeat` `v1/tunnel/disconnect` |
| 版本/地理 | `v1/app/version` `v1/geo` |
