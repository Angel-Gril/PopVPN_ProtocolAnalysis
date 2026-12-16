#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_nodes.py — 把 PopVPN 的 Xray 节点配置转成 Clash 节点 / vless 分享链接。"""
from __future__ import annotations

import urllib.parse


def _vless_outbound(xray: dict) -> dict | None:
    for o in (xray.get("outbounds") or []):
        if o.get("protocol") == "vless" and o.get("tag") == "proxy":
            return o
    return None


def _first_vnext(outbound: dict) -> dict:
    return (outbound.get("settings") or {}).get("vnext", [{}])[0] or {}


def _first_user(vnext: dict) -> dict:
    return (vnext.get("users") or [{}])[0] or {}


def clash_node(node: dict, xray: dict) -> dict | None:
    """Xray VLESS+Reality → Mihomo vless 节点字典。"""
    ob = _vless_outbound(xray)
    if not ob:
        return None
    vn = _first_vnext(ob)
    user = _first_user(vn)
    st = ob.get("streamSettings") or {}
    rs = st.get("realitySettings") or {}
    out = {
        "name": node.get("name"),
        "type": "vless",
        "server": vn.get("address"),
        "port": vn.get("port"),
        "uuid": user.get("id"),
        "network": st.get("network", "tcp"),
        "tls": True,
        "udp": True,
        "flow": user.get("flow", ""),
        "servername": rs.get("serverName", ""),
        "client-fingerprint": rs.get("fingerprint", "chrome"),
    }
    if rs.get("publicKey"):
        out["reality-opts"] = {
            "public-key": rs.get("publicKey", ""),
            "short-id": rs.get("shortId", ""),
        }
    return out


def vless_link(node: dict, xray: dict) -> str | None:
    """Xray VLESS+Reality → vless:// 分享链接。"""
    ob = _vless_outbound(xray)
    if not ob:
        return None
    vn = _first_vnext(ob)
    user = _first_user(vn)
    st = ob.get("streamSettings") or {}
    rs = st.get("realitySettings") or {}
    params = {
        "type": st.get("network", "tcp"),
        "security": st.get("security", "none"),
        "encryption": user.get("encryption", "none"),
        "flow": user.get("flow", ""),
        "sni": rs.get("serverName", ""),
        "fp": rs.get("fingerprint", ""),
        "pbk": rs.get("publicKey", ""),
        "sid": rs.get("shortId", ""),
    }
    q = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in params.items() if v)
    name = urllib.parse.quote(node.get("name", "node"))
    return f"vless://{user.get('id')}@{vn.get('address')}:{vn.get('port')}?{q}#{name}"


def vmess_fallback(xray: dict) -> dict | None:
    """提取 fallback（VMess+TLS）outbound 摘要（不生成链接，仅信息）。"""
    for o in (xray.get("outbounds") or []):
        if o.get("protocol") == "vmess" and o.get("tag") == "fallback":
            vn = _first_vnext(o)
            st = o.get("streamSettings") or {}
            return {"address": vn.get("address"), "port": vn.get("port"),
                    "security": st.get("security"),
                    "sni": (st.get("tlsSettings") or {}).get("serverName")}
    return None
