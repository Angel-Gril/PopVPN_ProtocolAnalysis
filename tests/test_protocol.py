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


def test_canonical_request():
    s = P.canonical_request("get", "/api/v1/servers/envelope", "", "1700000000",
                            "1700000000000", "win-" + "0" * 32, "")
    assert s == "GET\n/api/v1/servers/envelope\n\n1700000000\n1700000000000\nwin-" + "0" * 32 + "\n", repr(s)
    print("canonical_request: ok")


def test_canonical_query():
    q = P.canonical_query({"b": "2", "a": "1"})
    assert q == "a=1&b=2", q
    q2 = P.canonical_query({"platform": "windows", "current_version": "1.1.5"})
    assert q2 == "current_version=1.1.5&platform=windows", q2
    print("canonical_query: ok")


class FakeCore:
    def __init__(self):
        self.last = None

    def hmac_hex(self, canonical):
        self.last = canonical
        return "00" * 32


def test_headers_build():
    fc = FakeCore()
    cli = P.PopClient(fc, "win-" + "1" * 32)
    cli.token = "tok"
    h = cli._headers("v1/servers/envelope", b"", "", 1700000000, "1700000000123")
    assert h["X-Request-Signature"] == "00" * 32
    assert h["X-Request-Timestamp"] == "1700000000"
    assert h["X-Request-Nonce"] == "1700000000123"
    assert h["Authorization"] == "Bearer tok"
    assert fc.last.endswith("win-" + "1" * 32 + "\n")
    print("headers_build: ok")


def test_clash_node():
    node = {"name": "Serbia - Belgrade", "id": 4029}
    c = EN.clash_node(node, SAMPLE_XRAY)
    assert c["type"] == "vless"
    assert c["server"] == "203.0.113.10" and c["port"] == 52014
    assert c["flow"] == "xtls-rprx-vision"
    assert c["reality-opts"]["public-key"] == "PUBKEY_PLACEHOLDER"
    assert c["reality-opts"]["short-id"] == "a1b2c3d4"
    assert c["servername"] == "example.com"
    print("clash_node: ok")


def test_vless_link():
    node = {"name": "Serbia - Belgrade", "id": 4029}
    link = EN.vless_link(node, SAMPLE_XRAY)
    assert link.startswith("vless://00000000-0000-0000-0000-000000000000@203.0.113.10:52014?")
    for part in ("security=reality", "flow=xtls-rprx-vision", "pbk=PUBKEY_PLACEHOLDER",
                 "sid=a1b2c3d4", "sni=example.com"):
        assert part in link, part
    print("vless_link: ok")


def test_vmess_fallback():
    fb = EN.vmess_fallback(SAMPLE_XRAY)
    assert fb and fb["port"] == 11371 and fb["security"] == "tls", fb
    print("vmess_fallback: ok")


def test_no_vless():
    assert EN.clash_node({"name": "x"}, {"outbounds": []}) is None
    assert EN.vless_link({"name": "x"}, {"outbounds": []}) is None
    print("no_vless: ok")


def test_envelope_shape():
    payload = {"client_country": "CN", "nodes": [{"id": 1, "name": "n"}], "optimal_node_id": 1}
    env = {"version": 1, "issued_at": 1, "signature": "sig",
           "payload": base64.b64encode(json.dumps(payload).encode()).decode()}
    decoded = json.loads(base64.b64decode(env["payload"]))
    assert decoded["nodes"][0]["id"] == 1
    print("envelope_shape: ok")


if __name__ == "__main__":
    test_canonical_request()
    test_canonical_query()
    test_headers_build()
    test_clash_node()
    test_vless_link()
    test_vmess_fallback()
    test_no_vless()
    test_envelope_shape()
    print("全部通过")
