#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract_nodes.py — Xray 出站配置 → Clash(Mihomo) 节点 / vless 等分享链接 / sing-box outbound。

支持协议：vless（含 reality）、vmess、shadowsocks、trojan。
支持传输：tcp、ws、grpc、xhttp。
"""
from __future__ import annotations

import base64
import json
import urllib.parse


def _proxy_outbound(xray: dict) -> dict | None:
    for o in (xray.get("outbounds") or []):
        if o.get("tag") == "proxy":
            return o
    for o in (xray.get("outbounds") or []):
        if o.get("protocol") in ("vless", "vmess", "shadowsocks", "trojan"):
            return o
    return None


def _vnext(ob: dict) -> dict:
    return (ob.get("settings") or {}).get("vnext", [{}])[0] or {}


def _user(vnext: dict) -> dict:
    return (vnext.get("users") or [{}])[0] or {}


def _server(ob: dict) -> dict:
    return (ob.get("settings") or {}).get("servers", [{}])[0] or {}


def _stream(ob: dict) -> tuple[str, str, dict, dict]:
    st = ob.get("streamSettings") or {}
    return (st.get("network") or "tcp", st.get("security") or "none",
            st.get("realitySettings") or {}, st.get("tlsSettings") or {})


def _endpoint(ob: dict) -> dict:
    proto = ob.get("protocol")
    if proto == "shadowsocks":
        s = _server(ob)
        return {"proto": "ss", "server": s.get("address"), "port": s.get("port"),
                "cipher": s.get("method"), "password": s.get("password")}
    if proto == "trojan":
        s = _server(ob)
        return {"proto": "trojan", "server": s.get("address"), "port": s.get("port"),
                "password": s.get("password")}
    vn = _vnext(ob)
    u = _user(vn)
    return {"proto": proto, "server": vn.get("address"), "port": vn.get("port"),
            "uuid": u.get("id"), "flow": u.get("flow", ""),
            "cipher": u.get("security", "auto"), "alter_id": u.get("alterId", 0),
            "encryption": u.get("encryption", "none")}


# ---------------------------------------------------------------- Clash(Mihomo)
def clash_node(name: str, xray: dict) -> dict | None:
    ob = _proxy_outbound(xray)
    if not ob:
        return None
    ep = _endpoint(ob)
    net, sec, rs, ts = _stream(ob)
    p = {"name": name, "server": ep["server"], "port": ep["port"], "udp": True}

    if ep["proto"] == "ss":
        p.update({"type": "ss", "cipher": ep["cipher"], "password": ep["password"]})
        return p
    if ep["proto"] == "trojan":
        p.update({"type": "trojan", "password": ep["password"]})
    else:
        p.update({"type": ep["proto"], "uuid": ep["uuid"]})
        if ep["proto"] == "vmess":
            p["alterId"] = ep.get("alter_id", 0)
            p["cipher"] = ep.get("cipher") or "auto"
        if ep.get("flow"):
            p["flow"] = ep["flow"]

    if sec == "tls":
        p["tls"] = True
        if ts.get("serverName"):
            p["servername"] = ts["serverName"]
        if ts.get("fingerprint"):
            p["client-fingerprint"] = ts["fingerprint"]
        if ts.get("allowInsecure"):
            p["skip-cert-verify"] = True
    elif sec == "reality":
        p["tls"] = True
        p["servername"] = rs.get("serverName", "")
        p["client-fingerprint"] = rs.get("fingerprint", "chrome")
        p["reality-opts"] = {"public-key": rs.get("publicKey", ""),
                             "short-id": rs.get("shortId", "")}

    if net == "ws":
        ws = ob.get("streamSettings", {}).get("wsSettings") or {}
        p["network"] = "ws"
        p["ws-opts"] = {"path": ws.get("path", "/"), "headers": ws.get("headers", {})}
    elif net == "grpc":
        g = ob.get("streamSettings", {}).get("grpcSettings") or {}
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": g.get("serviceName", "")}
    elif net == "xhttp":
        x = ob.get("streamSettings", {}).get("xhttpSettings") or {}
        p["network"] = "xhttp"
        p["xhttp-opts"] = {"path": x.get("path", "/"), "host": x.get("host", ""),
                           "mode": x.get("mode", "auto")}
    elif net != "tcp":
        p["network"] = net
    return p


# ---------------------------------------------------------------- 分享链接
def _b64url(s: str) -> str:
    return base64.urlsafe_b64encode(s.encode()).decode().rstrip("=")


def share_link(name: str, xray: dict) -> str | None:
    ob = _proxy_outbound(xray)
    if not ob:
        return None
    ep = _endpoint(ob)
    net, sec, rs, ts = _stream(ob)
    q = {}
    if ep["proto"] == "ss":
        userinfo = _b64url(f"{ep['cipher']}:{ep['password']}")
        return f"ss://{userinfo}@{ep['server']}:{ep['port']}#{urllib.parse.quote(name)}"
    if ep["proto"] == "vmess":
        v = {"v": "2", "ps": name, "add": ep["server"], "port": str(ep["port"]),
             "id": ep["uuid"], "aid": str(ep.get("alter_id", 0)),
             "scy": ep.get("cipher") or "auto", "net": net, "type": "none",
             "host": "", "path": "", "tls": "", "sni": ""}
        if sec == "tls":
            v["tls"] = "tls"
            v["sni"] = ts.get("serverName", "")
        if net == "ws":
            ws = ob.get("streamSettings", {}).get("wsSettings") or {}
            v["path"] = ws.get("path", "/")
            v["host"] = ((ws.get("headers") or {}).get("Host") or "")
        elif net == "grpc":
            v["path"] = (ob.get("streamSettings", {}).get("grpcSettings") or {}).get("serviceName", "")
        return "vmess://" + base64.b64encode(json.dumps(v).encode()).decode()
    # vless / trojan
    user = urllib.parse.quote(ep.get("uuid") or ep.get("password") or "", safe="")
    if ep["proto"] == "vless":
        q["encryption"] = "none"
        if ep.get("flow"):
            q["flow"] = ep["flow"]
    if sec == "reality":
        q.update({"security": "reality", "pbk": rs.get("publicKey", ""),
                  "sid": rs.get("shortId", "")})
    else:
        q["security"] = "tls" if sec == "tls" else "none"
        if sec == "tls" and ts.get("serverName"):
            q["sni"] = ts["serverName"]
    if rs.get("serverName"):
        q["sni"] = rs["serverName"]
    fp = rs.get("fingerprint") or ts.get("fingerprint")
    if fp:
        q["fp"] = fp
    q["type"] = net
    if net == "ws":
        ws = ob.get("streamSettings", {}).get("wsSettings") or {}
        q["path"] = ws.get("path", "/")
        host = (ws.get("headers") or {}).get("Host")
        if host:
            q["host"] = host
    elif net == "grpc":
        q["serviceName"] = (ob.get("streamSettings", {}).get("grpcSettings") or {}).get("serviceName", "")
    elif net == "xhttp":
        x = ob.get("streamSettings", {}).get("xhttpSettings") or {}
        q["path"] = x.get("path", "/")
        if x.get("host"):
            q["host"] = x["host"]
        if x.get("mode"):
            q["mode"] = x["mode"]
    qs = "&".join(f"{k}={urllib.parse.quote(str(v), safe='')}" for k, v in q.items())
    return f"{ep['proto']}://{user}@{ep['server']}:{ep['port']}?{qs}#{urllib.parse.quote(name)}"


# ---------------------------------------------------------------- sing-box
def singbox_outbound(name: str, xray: dict) -> dict | None:
    ob = _proxy_outbound(xray)
    if not ob:
        return None
    ep = _endpoint(ob)
    net, sec, rs, ts = _stream(ob)
    o = {"type": {"ss": "shadowsocks"}.get(ep["proto"], ep["proto"]),
         "tag": name, "server": ep["server"], "server_port": ep["port"]}
    if ep["proto"] == "ss":
        o["method"] = ep["cipher"]
        o["password"] = ep["password"]
    elif ep["proto"] == "trojan":
        o["password"] = ep["password"]
    else:
        o["uuid"] = ep["uuid"]
        if ep["proto"] == "vmess":
            o["alter_id"] = ep.get("alter_id", 0)
            o["security"] = ep.get("cipher") or "auto"
        if ep.get("flow"):
            o["flow"] = ep["flow"]
    if sec in ("tls", "reality"):
        tls = {"enabled": True, "server_name": rs.get("serverName") or ts.get("serverName", "")}
        fp = rs.get("fingerprint") or ts.get("fingerprint")
        if fp:
            tls["utls"] = {"enabled": True, "fingerprint": fp}
        if sec == "reality":
            tls["reality"] = {"enabled": True, "public_key": rs.get("publicKey", ""),
                              "short_id": rs.get("shortId", "")}
        o["tls"] = tls
    if net == "ws":
        ws = ob.get("streamSettings", {}).get("wsSettings") or {}
        o["transport"] = {"type": "ws", "path": ws.get("path", "/"),
                          "headers": ws.get("headers", {})}
    elif net == "grpc":
        o["transport"] = {"type": "grpc",
                          "service_name": (ob.get("streamSettings", {}).get("grpcSettings") or {}).get("serviceName", "")}
    return o


# ---------------------------------------------------------------- 兼容旧接口
def vless_link(node: dict, xray: dict) -> str | None:
    return share_link(node.get("name", "node"), xray)


def vmess_fallback(xray: dict) -> dict | None:
    for o in (xray.get("outbounds") or []):
        if o.get("protocol") == "vmess" and o.get("tag") == "fallback":
            vn = _vnext(o)
            st = o.get("streamSettings") or {}
            return {"address": vn.get("address"), "port": vn.get("port"),
                    "security": st.get("security"),
                    "sni": (st.get("tlsSettings") or {}).get("serverName")}
    return None
