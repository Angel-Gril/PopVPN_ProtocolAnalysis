#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""extract.py — PopVPN 配置提取 CLI。

两种模式：
  默认（v2）：登录 → v2 分块信封（locations）→ 逐个地区 v2/connect/resolve
             → primary_config + fallback_configs → Clash YAML / v2ray / sing-box / links
  --v1      ：登录 → v1 信封（2604 节点）→ 逐节点 /v1/servers/{id}/config

纯 Python 派生 HMAC 密钥（src/popcore.py），不再需要安装客户端。
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from popcore import PopCore  # noqa: E402
from popvpn_protocol import PopClient, PopProtocolError  # noqa: E402
import extract_nodes as EN  # noqa: E402

DEFAULT_LOCATIONS = ["JP", "HK", "TW", "SG", "KR", "US:SanJose", "US:Seattle",
                     "GB", "DE", "FR", "NL", "CA", "AU", "CH", "SE"]
PROTOCOL_PREFERENCE = ["vless_reality", "vmess_tls", "vless_grpc", "vless",
                       "vmess", "shadowsocks"]


# ---------------------------------------------------------------- YAML / 输出
def yaml_scalar(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return json.dumps(str(v), ensure_ascii=False)


def dump_yaml(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                lines.append(f"{pad}{k}:")
                lines.extend(dump_yaml(v, indent + 1))
            elif isinstance(v, list):
                lines.append(f"{pad}{k}: []")
            elif isinstance(v, dict):
                lines.append(f"{pad}{k}: {{}}")
            else:
                lines.append(f"{pad}{k}: {yaml_scalar(v)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict) and item:
                sub = dump_yaml(item, indent + 1)
                lines.append(f"{pad}- {sub[0].strip()}")
                lines.extend(sub[1:])
            else:
                lines.append(f"{pad}- {yaml_scalar(item)}")
    return lines


def clash_yaml(proxies: list[dict]) -> str:
    names = [p.get("name") for p in proxies]
    cfg = {
        "mixed-port": 7890, "allow-lan": False, "mode": "rule",
        "log-level": "info", "ipv6": True,
        "dns": {"enable": True, "enhanced-mode": "fake-ip",
                "nameserver": ["https://dns.google/dns-query",
                               "https://cloudflare-dns.com/dns-query"]},
        "proxies": proxies,
        "proxy-groups": [
            {"name": "PopVPN", "type": "select", "proxies": ["PopVPN-Auto", *names]},
            {"name": "PopVPN-Auto", "type": "url-test", "proxies": names,
             "url": "https://www.gstatic.com/generate_204", "interval": 300},
        ],
        "rules": ["MATCH,PopVPN"],
    }
    return "# PopVPN 订阅，含节点凭证，不要分享\n" + "\n".join(dump_yaml(cfg)) + "\n"


# ---------------------------------------------------------------- 解析
def parse_xray(config: str):
    c = (config or "").strip()
    if c.startswith("{"):
        try:
            return json.loads(c)
        except Exception:
            return None
    return None


def entry_from_xray(name: str, xray: dict) -> dict | None:
    if not xray:
        return None
    proxy = EN.clash_node(name, xray)
    if not proxy:
        return None
    return {"name": name, "proxy": proxy,
            "link": EN.share_link(name, xray),
            "singbox": EN.singbox_outbound(name, xray)}


def pick_locations(locations: list[dict], wanted: list[str], limit: int | None):
    by_id = {l.get("location_id"): l for l in locations}
    out = []
    for wid in wanted:
        loc = by_id.get(wid)
        if loc:
            out.append(loc)
        else:
            print(f"   跳过未知地区 {wid}")
    return out[:limit] if limit else out


# ---------------------------------------------------------------- 两种模式
def collect_v2(client: PopClient, args) -> list[dict]:
    env = client.envelope_v2()
    locations = env["payload"].get("locations") or []
    print(f"   v2 locations: {len(locations)}  (snapshot={env['snapshot'][:12]}…)")
    json.dump(env, open(os.path.join(args.out, "envelope_v2.json"), "w", encoding="utf-8"),
              ensure_ascii=False)
    wanted = ([s.strip() for s in args.locations.split(",") if s.strip()]
              if args.locations else DEFAULT_LOCATIONS)
    picked = pick_locations(locations, wanted, args.limit)
    print(f"   选取 {len(picked)} 个地区")

    entries, seen = [], set()
    for loc in picked:
        avail = loc.get("available_protocols") or []
        label = loc["location_id"].replace(":", "-")
        for proto in PROTOCOL_PREFERENCE:
            if avail and proto not in avail:
                continue
            try:
                d = client.resolve_location(loc["location_id"], proto)
            except PopProtocolError as e:
                print(f"   [warn] {loc['location_id']} {proto}: {e}")
                continue
            if not d.get("primary_config"):
                continue
            xray = parse_xray(d["primary_config"])
            e = entry_from_xray(f"PopVPN-{label}-{d.get('transport_key', proto)}", xray) if xray else None
            if e and e["name"] not in seen:
                seen.add(e["name"]); entries.append(e)
            if not args.no_fallbacks:
                for f in (d.get("fallback_configs") or []):
                    fx = parse_xray(f.get("config", ""))
                    if not fx:
                        continue
                    fe = entry_from_xray(
                        f"PopVPN-{label}-{f.get('transport_key', 'fb')}-fb", fx)
                    if fe and fe["name"] not in seen:
                        seen.add(fe["name"]); entries.append(fe)
            break
        print(f"   {loc['location_id']}: 累计 {len(entries)} 个节点")
    return entries


def collect_v1(client: PopClient, args) -> list[dict]:
    env = client.envelope_v1()
    nodes = env["payload"].get("nodes") or []
    print(f"   v1 节点: {len(nodes)}")
    json.dump(env, open(os.path.join(args.out, "envelope_v1.json"), "w", encoding="utf-8"),
              ensure_ascii=False)
    want = [n for n in nodes if args.protocol in (n.get("supported_protocols") or [])]
    print(f"   支持 {args.protocol} 的节点 {len(want)}")
    entries = []
    for n in want[:args.limit]:
        try:
            cfg = client.node_config(n["id"])
        except PopProtocolError as e:
            print(f"   [warn] {n['id']} {n.get('name')}: {e}")
            continue
        e = entry_from_xray(n.get("name") or str(n["id"]), cfg["xray"])
        if e:
            entries.append(e)
    return entries


def main() -> int:
    ap = argparse.ArgumentParser(description="PopVPN 配置提取")
    ap.add_argument("--account", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--device-id", default=None)
    ap.add_argument("--popcore", default=None, help="兼容旧参数，忽略")
    ap.add_argument("--state", default=None,
                    help="device_id/nonce/token 持久化文件（默认 <out>/state.json）")
    ap.add_argument("--locations", default=None, help="逗号分隔地区 ID，如 JP,HK,SG")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--protocol", default="vless_reality", help="v1 模式过滤")
    ap.add_argument("--no-fallbacks", action="store_true")
    ap.add_argument("--v1", action="store_true", help="走 v1 信封 + 逐节点 config")
    ap.add_argument("--out", default="out")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    state_path = a.state or os.path.join(a.out, "state.json")
    state = {}
    if os.path.exists(state_path):
        try:
            state = json.load(open(state_path, encoding="utf-8"))
        except Exception:
            state = {}

    device_id = a.device_id or state.get("device_id") or ("win-" + secrets.token_hex(16))
    pc = PopCore(a.popcore)
    cli = PopClient(pc, device_id, nonce=state.get("nonce"))

    try:
        if state.get("token"):
            cli.token = state["token"]
            cli.refresh_token = state.get("refresh_token")
            try:
                cli.account()
                print("① 复用已保存 token")
            except PopProtocolError:
                cli.token = None
                cli.refresh_token = None
                print("① token 失效，重新登录")
                cli.login(a.account, a.password)
        else:
            print("① 登录 ...")
            cli.login(a.account, a.password)

        entries = collect_v1(cli, a) if a.v1 else collect_v2(cli, a)
        proxies = [e["proxy"] for e in entries if e.get("proxy")]
        links = [e["link"] for e in entries if e.get("link")]
        singbox = [e["singbox"] for e in entries if e.get("singbox")]

        json.dump(proxies, open(os.path.join(a.out, "proxies.json"), "w", encoding="utf-8"),
                  ensure_ascii=False, indent=1)
        open(os.path.join(a.out, "clash.yaml"), "w", encoding="utf-8").write(clash_yaml(proxies))
        open(os.path.join(a.out, "links.txt"), "w", encoding="utf-8").write("\n".join(links))
        open(os.path.join(a.out, "v2ray.txt"), "w", encoding="utf-8").write(
            base64.b64encode("\n".join(links).encode()).decode() + "\n")
        json.dump({"outbounds": singbox}, open(os.path.join(a.out, "singbox.json"), "w",
                  encoding="utf-8"), ensure_ascii=False, indent=2)
        print(f"完成：{len(proxies)} 个节点 -> {a.out}")
        print("  clash.yaml / v2ray.txt / singbox.json / links.txt / proxies.json")
        json.dump({"device_id": device_id, "nonce": cli.nonce,
                   "token": cli.token, "refresh_token": cli.refresh_token},
                  open(state_path, "w", encoding="utf-8"), ensure_ascii=False)
        return 0
    except Exception as e:  # noqa: BLE001
        print(f"失败：{type(e).__name__}: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
