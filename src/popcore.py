#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""popcore.py — PopVPN 客户端内置材料的纯 Python 派生（不再依赖 popcore.dll）。

客户端的请求签名密钥不是账号级、也不是每条安装独立生成，而是从**构建级材料**
按域分隔派生出来的：

    key = SHA256( A16 || domain || B16 )          # 与 HmacSigner.DeriveSecret 一致
    HMAC key    = SHA256( HMAC_A16    || "popvpn.hmac.secret.v1"    || HMAC_B16 )
    Payload key = SHA256( PAYLOAD_A16 || "popvpn.payload.enc.v1"    || PAYLOAD_B16 )
    signature   = hex( HMAC-SHA256( HMAC key, canonical ) )

这组材料与官方 App 内嵌的完全一致（不是按账号生成的），由社区 Worker 脚本公开、
本项目用纯 Python 复核：
  - 派生出的 HMAC 与客户端 native `popcore_h1` 的输出逐字节一致；
  - 用派生密钥签名访问 `GET /api/v1/servers/envelope` 返回 200。

因此提取器不再需要安装客户端取 `popcore.dll`，Windows / Linux / macOS / Termux 都能跑。
"""
from __future__ import annotations

import hashlib
import hmac

# --- 构建级材料（与官方 App 内嵌一致）--------------------------------------
HMAC_A16 = "d1c9b5605a620763419ffbd969d1062f"
HMAC_B16 = "10d31a4220b19cff590239afa6e0ba4d"
PAYLOAD_A16 = "b7bc75fcb59498bdf64a21966a9326a6"
PAYLOAD_B16 = "3f287af60202aacdd1c103e29fabe949"

HMAC_DOMAIN = "popvpn.hmac.secret.v1"
PAYLOAD_DOMAIN = "popvpn.payload.enc.v1"

# 服务器信封 Ed25519 验签公钥（v2 信封签名用；可选校验）
PUBLISHER_PUBKEY_HEX = (
    "e84307124c8f87e7df278f2885beca0c5d420ceeafb76ce6b40e41179ec10833"
)


def derive_secret(a16: str, domain: str, b16: str) -> bytes:
    """等价于 HmacSigner.DeriveSecret(hex(A)||hex(B), domain)。"""
    raw = bytes.fromhex(a16) + domain.encode() + bytes.fromhex(b16)
    return hashlib.sha256(raw).digest()


HMAC_KEY = derive_secret(HMAC_A16, HMAC_DOMAIN, HMAC_B16)
PAYLOAD_KEY = derive_secret(PAYLOAD_A16, PAYLOAD_DOMAIN, PAYLOAD_B16)


def hmac_hex(canonical: str, key: bytes = HMAC_KEY) -> str:
    return hmac.new(key, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


class PopCore:
    """向后兼容的签名器接口（旧版用 ctypes 调 popcore.dll，现在纯 Python）。"""

    def __init__(self, path: str | None = None):
        # path 参数仅为兼容旧调用；纯 Python 实现不会加载任何 DLL。
        self.path = path

    def hmac_bytes(self, canonical: str) -> bytes:
        return bytes.fromhex(hmac_hex(canonical))

    def hmac_hex(self, canonical: str) -> str:
        return hmac_hex(canonical)
