#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""离线自检：不需要网络、账号或客户端。"""
import base64
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

import extract_nodes as EN  # noqa: E402
import popcore  # noqa: E402
import popvpn_protocol as P  # noqa: E402


SAMPLE_XRAY = {
    "inbounds": [{"tag": "tun-in", "protocol": "tun"}],
    "outbounds": [
        {"tag": "proxy", "protocol": "vless",
         "settings": {"vnext": [{"address": "203.0.113.10", "port": 52014,
                                 "users": [{"id": "00000000-0000-0000-0000-000000000000",
                                            "flow": "xtls-rprx-vision",
                                            "encryption": "none"}]}]},
         "streamSettings": {"network": "tcp", "security": "reality",
                            "realitySettings": {"publicKey": "PUBKEY_PLACEHOLDER",
                                                "shortId": "a1b2c3d4",
                                                "serverName": "example.com",
                                                "fingerprint": "random"}}},
        {"tag": "fallback", "protocol": "vmess",
         "settings": {"vnext": [{"address": "203.0.113.11", "port": 11371,
                                 "users": [{"id": "00000000-0000-0000-0000-000000000001"}]}]},
         "streamSettings": {"network": "tcp", "security": "tls",
                            "tlsSettings": {"serverName": "fb.example.com"}}},
    ],
}

SAMPLE_VMESS = {"outbounds": [{
    "tag": "proxy", "protocol": "vmess",
    "settings": {"vnext": [{"address": "203.0.113.20", "port": 443,
                            "users": [{"id": "00000000-0000-0000-0000-000000000002",
                                       "security": "auto", "alterId": 0}]}]},
    "streamSettings": {"network": "ws", "security": "tls",
                       "tlsSettings": {"serverName": "ws.example.com", "fingerprint": "chrome"},
                       "wsSettings": {"path": "/ws", "headers": {"Host": "ws.example.com"}}}}]}

SAMPLE_SS = {"outbounds": [{
    "tag": "proxy", "protocol": "shadowsocks",
    "settings": {"servers": [{"address": "203.0.113.30", "port": 8388,
                              "method": "aes-256-gcm", "password": "p"}]}}]}


def test_hmac_key_matches_native():
    # 该向量来自 popcore.dll 的 popcore_h1（release flavor）
    canon = "GET\n/api/v1/servers/envelope\n\n1797438453\nnonce123\ndevice-123\n"
    assert popcore.hmac_hex(canon) == (
        "c726a6230f2b97626cfde2711a5f83d302f226e14b4696303314f959e8ebe1e7"), \
        popcore.hmac_hex(canon)
    print("hmac_key_matches_native: ok")


def test_canonical_request():
    s = P.canonical_request("get", "/api/v1/servers/envelope", "", "1700000000",
                            "1700000000000", "win-" + "0" * 32, "")
    assert s == "GET\n/api/v1/servers/envelope\n\n1700000000\n1700000000000\nwin-" + "0" * 32 + "\n", repr(s)
    print("canonical_request: ok")


def test_canonical_query():
    assert P.canonical_query({"b": "2", "a": "1"}) == "a=1&b=2"
    assert P.canonical_query({"platform": "windows", "current_version": "1.1.5"}) \
        == "current_version=1.1.5&platform=windows"
    print("canonical_query: ok")


def test_headers_build():
    cli = P.PopClient(popcore.PopCore(), "win-" + "1" * 32)
    cli.token = "tok"
    h = cli._build_headers("GET", "v1/servers/envelope", b"", "", 1700000000, "1700000000123")
    assert h["X-Request-Timestamp"] == "1700000000"
    assert h["X-Request-Nonce"] == "1700000000123"
    assert h["Authorization"] == "Bearer tok"
    assert len(h["X-Request-Signature"]) == 64
    print("headers_build: ok")


def test_clash_node():
    c = EN.clash_node("Serbia - Belgrade", SAMPLE_XRAY)
    assert c["type"] == "vless" and c["server"] == "203.0.113.10" and c["port"] == 52014
    assert c["flow"] == "xtls-rprx-vision"
    assert c["reality-opts"]["public-key"] == "PUBKEY_PLACEHOLDER"
    assert c["reality-opts"]["short-id"] == "a1b2c3d4"
    assert c["servername"] == "example.com"
    print("clash_node: ok")


def test_vless_link():
    link = EN.share_link("Serbia - Belgrade", SAMPLE_XRAY)
    assert link.startswith("vless://00000000-0000-0000-0000-000000000000@203.0.113.10:52014?")
    for part in ("security=reality", "flow=xtls-rprx-vision", "pbk=PUBKEY_PLACEHOLDER",
                 "sid=a1b2c3d4", "sni=example.com"):
        assert part in link, part
    print("vless_link: ok")


def test_vmess():
    c = EN.clash_node("vmess", SAMPLE_VMESS)
    assert c["type"] == "vmess" and c["network"] == "ws"
    assert c["ws-opts"]["path"] == "/ws"
    assert EN.share_link("vmess", SAMPLE_VMESS).startswith("vmess://")
    print("vmess: ok")


def test_ss():
    c = EN.clash_node("ss", SAMPLE_SS)
    assert c["type"] == "ss" and c["cipher"] == "aes-256-gcm"
    assert EN.share_link("ss", SAMPLE_SS).startswith("ss://")
    print("ss: ok")


def test_singbox():
    o = EN.singbox_outbound("x", SAMPLE_XRAY)
    assert o["type"] == "vless" and o["tls"]["reality"]["public_key"] == "PUBKEY_PLACEHOLDER"
    print("singbox: ok")


def test_vmess_fallback():
    fb = EN.vmess_fallback(SAMPLE_XRAY)
    assert fb and fb["port"] == 11371 and fb["security"] == "tls", fb
    print("vmess_fallback: ok")


def test_no_vless():
    assert EN.clash_node("x", {"outbounds": []}) is None
    assert EN.share_link("x", {"outbounds": []}) is None
    print("no_vless: ok")


def test_envelope_shape():
    payload = {"client_country": "CN", "nodes": [{"id": 1, "name": "n"}], "optimal_node_id": 1}
    env = {"version": 1, "issued_at": 1, "signature": "sig",
           "payload": base64.b64encode(json.dumps(payload).encode()).decode()}
    assert json.loads(base64.b64decode(env["payload"]))["nodes"][0]["id"] == 1
    print("envelope_shape: ok")


def test_protocol_error_attrs():
    e = P.PopProtocolError("x", 409, {"error": "device_limit_reached"})
    assert e.status == 409 and e.payload["error"] == "device_limit_reached"
    print("protocol_error_attrs: ok")


def test_location_tier_filter():
    import extract as E
    premium = {"is_selectable": True, "lock_reason": None,
               "requires_premium": True, "temporary_unlocked": False}
    free = {"is_selectable": True, "lock_reason": None, "requires_premium": False}
    assert E.location_allowed(free, False, set()) is True
    assert E.location_allowed(premium, False, set()) is False
    assert E.location_allowed(premium, True, {"PREMIUM_GLOBAL"}) is True
    assert E.location_allowed({"is_selectable": False}, True, set()) is False
    assert E.location_allowed({"lock_reason": "premium"}, True, set()) is False
    assert E.location_allowed({**premium, "temporary_unlocked": True}, False, set()) is True
    print("location_tier_filter: ok")


if __name__ == "__main__":
    test_hmac_key_matches_native()
    test_canonical_request()
    test_canonical_query()
    test_headers_build()
    test_clash_node()
    test_vless_link()
    test_vmess()
    test_ss()
    test_singbox()
    test_vmess_fallback()
    test_no_vless()
    test_envelope_shape()
    test_protocol_error_attrs()
    test_location_tier_filter()
    print("全部通过")
