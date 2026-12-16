#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""popvpn_protocol.py — PopVPN API 的参考实现（登录 / 签名 / 信封 / 节点配置）。

只依赖标准库 + popcore.py（HMAC via native）。
所有请求都按 docs/03 的规则签名。
"""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import time
import urllib.parse
import urllib.request

API = "https://api.popvpn.app/api/"
APP_VERSION = "1.1.5"
UA = "PopVPN/" + APP_VERSION


class PopProtocolError(Exception):
    pass


def canonical_request(method: str, path: str, query: str, ts: str, nonce: str,
                      device_id: str, body_hash: str) -> str:
    """docs/03 canonical：7 行、\\n 连接；query 需已按 key 排序并 RFC3986 编码。"""
    return "\n".join([method.upper(), path, query, ts, nonce, device_id, body_hash])


def canonical_query(params: dict | list[tuple[str, str]] | None) -> str:
    if not params:
        return ""
    items = params.items() if isinstance(params, dict) else params
    enc = lambda s: urllib.parse.quote(str(s), safe="")  # noqa: E731
    return "&".join(f"{enc(k)}={enc(v)}" for k, v in sorted(items, key=lambda kv: kv[0]))


class PopClient:
    def __init__(self, popcore, device_id: str, base_url: str = API,
                 app_version: str = APP_VERSION, timeout: int = 40):
        self.pc = popcore
        self.device_id = device_id
        self.base = base_url
        self.app_version = app_version
        self.timeout = timeout
        self.token: str | None = None
        self.ctx = ssl.create_default_context()

    # ---------- 底层请求 ----------
    def _headers(self, path: str, body: bytes, query: str, ts: int, nonce: str) -> dict:
        body_hash = hashlib.sha256(body).hexdigest() if body else ""
        canon = canonical_request("GET" if not body else "POST", "/api/" + path,
                                  query, str(ts), nonce, self.device_id, body_hash)
        sig = self.pc.hmac_hex(canon)
        h = {
            "Accept": "application/json",
            "User-Agent": UA,
            "X-Platform": "windows",
            "X-Pop-Platform": "windows",
            "X-Channel": "direct",
            "X-App-Version": self.app_version,
            "X-Pop-App-Version": self.app_version,
            "X-Request-Timestamp": str(ts),
            "X-Request-Nonce": nonce,
            "X-Request-Device-Id": self.device_id,
            "X-Request-Signature": sig,
        }
        if self.token:
            h["Authorization"] = f"Bearer {self.token}"
        return h

    def request(self, method: str, path: str, body: dict | None = None,
                params: dict | None = None) -> dict:
        method = method.upper()
        q = canonical_query(params)
        body_bytes = json.dumps(body, separators=(",", ":")).encode() if body else b""
        if body_bytes:
            # body 签名 hash 基于实际发送的字节；这里与 request 重复计算一次
            pass
        ts = int(time.time())
        nonce = str(int(time.time() * 1000))
        # 重新按实际 body 计算
        h = self._headers(path, body_bytes, q, ts, nonce)
        if body_bytes:
            h["Content-Type"] = "application/json"

        url = self.base + path + (("?" + q) if q else "")
        req = urllib.request.Request(url, data=body_bytes or None, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            raise PopProtocolError(f"HTTP {e.code}: {detail}") from None

    # ---------- 业务 ----------
    def login(self, account: str, password: str) -> dict:
        d = self.request("POST", "v1/auth/login", {
            "account_number": account,
            "password": password,
            "device_id": self.device_id,
            "device_name": "Windows-PC",
            "platform": "windows",
        })
        self.token = (d.get("data") or {}).get("token")
        if not self.token:
            raise PopProtocolError(f"登录响应缺 token: {d}")
        return d["data"]

    def server_envelope(self) -> dict:
        d = self.request("GET", "v1/servers/envelope")
        env = json.loads((d.get("data") or {}).get("envelope") or "{}")
        if not env.get("payload"):
            raise PopProtocolError("信封缺 payload")
        payload = json.loads(base64.b64decode(env["payload"]))
        return {"meta": {k: env.get(k) for k in ("version", "issued_at", "signature")},
                "payload": payload}

    def node_config(self, node_id: int) -> dict:
        d = self.request("GET", f"v1/servers/{node_id}/config")
        data = d.get("data") or {}
        xray = json.loads(data["config"]) if data.get("config") else {}
        return {"node_id": data.get("node_id"), "protocol": data.get("protocol"),
                "display_label": data.get("display_label"), "xray": xray}

    def app_version(self, current: str | None = None) -> dict:
        cur = current or self.app_version
        return self.request("GET", "v1/app/version",
                            params={"platform": "windows", "current_version": cur})

    def entitlements(self) -> dict:
        return self.request("GET", "v1/entitlements/me")
