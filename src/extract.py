#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract.py — PopVPN 配置提取 CLI（登录 → 信封 → 逐节点配置 → 链接/Clash 节点）。"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from popcore import PopCore  # noqa: E402
from popvpn_protocol import PopClient, PopProtocolError  # noqa: E402
import extract_nodes as EN  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description="PopVPN 配置提取")
    ap.add_argument("--account", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--device-id", default=None)
    ap.add_argument("--popcore", default=None)
    ap.add_argument("--limit", type=int, default=10)
    ap.add_argument("--protocol", default="vless_reality")
    ap.add_argument("--country", default=None, help="逗号分隔，如 JP,US,SG")
    ap.add_argument("--out", default="out")
    a = ap.parse_args()

    os.makedirs(a.out, exist_ok=True)
    device_id = a.device_id or ("win-" + secrets.token_hex(16))

    try:
        pc = PopCore(a.popcore)
    except Exception as e:
        print(f"popcore 加载失败：{e}")
        return 2

    cli = PopClient(pc, device_id)
    try:
        print("① 登录 ...")
        info = cli.login(a.account, a.password)
        print(f"   token ok  expires_at={info.get('expires_at')}")

        print("② 拉服务器信封 ...")
        env = cli.server_envelope()
        payload = env["payload"]
        nodes = payload.get("nodes") or []
        print(f"   节点 {len(nodes)}  client_country={payload.get('client_country')}")
        json.dump(env, open(os.path.join(a.out, "envelope.json"), "w", encoding="utf-8"),
                  ensure_ascii=False)

        want = [n for n in nodes if a.protocol in (n.get("supported_protocols") or [])]
        if a.country:
            cc = {c.strip().upper() for c in a.country.split(",")}
            want = [n for n in want if (n.get("country_code") or "").upper() in cc]
        print(f"   过滤后 {len(want)} 个")
        picked = want[:a.limit]

        links, proxies = [], []
        for i, n in enumerate(picked):
            try:
                cfg = cli.node_config(n["id"])
            except PopProtocolError as e:
                print(f"   [{i}] {n.get('name')} 失败：{e}")
                continue
            link = EN.vless_link(n, cfg["xray"])
            node = EN.clash_node(n, cfg["xray"])
            if link:
                links.append(link)
            if node:
                proxies.append(node)
            print(f"   [{i}] {n['id']} {n.get('name')} -> {'ok' if link else 'no vless outbound'}")

        if links:
            open(os.path.join(a.out, "links.txt"), "w", encoding="utf-8").write("\n".join(links))
        json.dump(proxies, open(os.path.join(a.out, "proxies.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
        print(f"完成：{len(links)} 条链接 -> {a.out}")
        return 0
    except PopProtocolError as e:
        print(f"协议错误：{e}")
        return 1
    except Exception as e:  # noqa: BLE001
        print(f"失败：{type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
