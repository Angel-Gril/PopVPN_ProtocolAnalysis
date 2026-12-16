#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""popvpn_protocol.py — PopVPN API 的参考实现（登录 / 签名 / v2 信封 / resolve）。

只依赖标准库 + popcore.py（纯 Python 派生密钥，无需客户端）。
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.popvpn.app/api/"
APP_VERSION = "1.1.5"
UA = "PopVPN/" + APP_VERSION


class PopProtocolError(Exception):
    def __init__(self, message: str, status: int | None = None, payload: dict | None = None):
        super().__init__(message)
        self.status = status
        self.payload = payload or {}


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
                 app_version: str = APP_VERSION, timeout: int = 40,
                 nonce: int | None = None):
        self.pc = popcore
        self.device_id = device_id
        self.base = base_url
        self.app_version = app_version
        self.timeout = timeout
        self.token: str | None = None
        self.refresh_token: str | None = None
        # nonce 是服务端按设备记的高水位单调值；优先用「毫秒时间戳」并保证不倒退
        self.nonce = int(nonce) if nonce else int(time.time() * 1000)
        self.ctx = ssl.create_default_context()

    # ---------- 底层请求 ----------
    def _next_nonce(self) -> str:
        now = int(time.time() * 1000)
        self.nonce = max(self.nonce + 1, now)
        return str(self.nonce)

    def _build_headers(self, method: str, path: str, body: bytes,
                       query: str, ts: int, nonce: str) -> dict:
        body_hash = hashlib.sha256(body).hexdigest() if body else ""
        canon = canonical_request(method, "/api/" + path, query,
                                  str(ts), nonce, self.device_id, body_hash)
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
                params: dict | None = None, auth: bool = True,
                _retry_auth: bool = True) -> dict:
        method = method.upper()
        q = canonical_query(params)
        body_bytes = json.dumps(body, separators=(",", ":")).encode() if body is not None else b""
        ts = int(time.time())
        nonce = self._next_nonce()
        h = self._build_headers(method, path, body_bytes, q, ts, nonce)
        if not auth:
            h.pop("Authorization", None)
        if body_bytes:
            h["Content-Type"] = "application/json"

        url = self.base + path + (("?" + q) if q else "")
        req = urllib.request.Request(url, data=body_bytes or None, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, context=self.ctx, timeout=self.timeout) as r:
                raw = r.read()
                if not raw:
                    return {}
                return json.loads(raw)
        except urllib.error.HTTPError as e:
            raw = e.read()
            text = raw.decode("utf-8", "replace")
            try:
                payload = json.loads(text) if text else {}
            except Exception:
                payload = {}
            detail = text[:400]
            msg = detail.lower()
            if e.code == 401 and "nonce" in msg and "device id" in msg:
                # 本地 nonce 落后于服务端高水位：跳到当前毫秒再试一次
                self.nonce = int(time.time() * 1000) + 100000
                return self.request(method, path, body, params, auth, _retry_auth)
            if (e.code == 401 and auth and _retry_auth and self.refresh_token
                    and "unauthenticated" in msg):
                if self._refresh():
                    return self.request(method, path, body, params, auth, False)
            raise PopProtocolError(f"HTTP {e.code}: {detail}", e.code, payload) from None

    def _refresh(self) -> bool:
        d = self.request("POST", "v1/auth/refresh",
                         {"refresh_token": self.refresh_token}, auth=False,
                         _retry_auth=False)
        dd = d.get("data") or {}
        if dd.get("token"):
            self.token = dd["token"]
            self.refresh_token = dd.get("refresh_token") or self.refresh_token
            return True
        return False

    # ---------- 业务 ----------
    def login(self, account: str, password: str) -> dict:
        d = self.request("POST", "v1/auth/login", {
            "account_number": account,
            "password": password,
            "device_id": self.device_id,
            "device_name": "Windows-PC",
            "platform": "windows",
        }, auth=False)
        data = d.get("data") or {}
        if not data.get("token"):
            raise PopProtocolError(f"登录响应缺 token: {d}")
        self.token = data["token"]
        self.refresh_token = data.get("refresh_token")
        return data

    def account(self) -> dict:
        return self.request("GET", "v1/account")

    def sessions(self) -> dict:
        """GET v1/auth/sessions → [{id, device_name, is_current}]"""
        return self.request("GET", "v1/auth/sessions")

    def revoke_session(self, session_id: int) -> dict:
        """DELETE v1/auth/sessions/{id} → 踢掉指定会话。"""
        return self.request("DELETE", f"v1/auth/sessions/{int(session_id)}")

    def evict_and_login(self, kickout_token: str, evict_session_id: int) -> dict:
        """踢掉一台已有设备并登录（设备满 5 台时用）。"""
        d = self.request("POST", "v1/auth/evict-and-login", {
            "kickout_token": kickout_token,
            "evict_session_id": evict_session_id,
            "device_id": self.device_id,
            "device_name": "Windows-PC",
            "platform": "windows",
        }, auth=False)
        data = d.get("data") or {}
        if data.get("token"):
            self.token = data["token"]
            self.refresh_token = data.get("refresh_token") or self.refresh_token
        return d

    # ---------- 服务器目录 ----------
    def envelope_v1(self) -> dict:
        """v1 信封：一次性返回 2604 个节点。"""
        d = self.request("GET", "v1/servers/envelope")
        env = json.loads((d.get("data") or {}).get("envelope") or "{}")
        if not env.get("payload"):
            raise PopProtocolError("信封缺 payload")
        payload = json.loads(base64.b64decode(env["payload"]))
        return {"meta": {k: env.get(k) for k in ("version", "issued_at", "signature")},
                "payload": payload}

    def envelope_v2(self, chunk_size: int = 2048) -> dict:
        """v2 分块信封（推荐）：11 块、gzip 后约 20 KB；payload 里是 locations。"""
        parts: list[bytes] = []
        snapshot = ""
        total = None
        idx = 0
        while total is None or idx < total:
            d = self.request("GET", "v2/servers/envelope", params={
                "chunk": idx, "chunk_size": chunk_size, "snapshot": snapshot})
            dd = d.get("data") or {}
            snapshot = dd.get("snapshot") or snapshot
            total = dd.get("total_chunks", total)
            parts.append(base64.b64decode(dd["chunk_data"]))
            idx += 1
        blob = b"".join(parts)
        try:
            env = json.loads(gzip.decompress(blob))
        except OSError:
            env = json.loads(blob)
        if not env.get("payload"):
            raise PopProtocolError("v2 信封缺 payload")
        payload = json.loads(base64.b64decode(env["payload"]))
        return {
            "meta": {k: env.get(k) for k in
                     ("schema_version", "version", "issued_at", "signature")},
            "snapshot": snapshot,
            "payload": payload,
        }

    def resolve_location(self, location_id: str, preferred_protocol: str = "vless_reality",
                         strict_protocol: bool = True) -> dict:
        """v2/connect/resolve：按 location 直接拿 primary_config + fallback_configs。"""
        d = self.request("POST", "v2/connect/resolve", {
            "location_id": location_id,
            "mode": "auto",
            "preferred_protocol": preferred_protocol,
            "strict_protocol": strict_protocol,
        })
        return d.get("data") or {}

    # ---------- v1 兼容 ----------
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
