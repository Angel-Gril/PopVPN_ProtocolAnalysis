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
import time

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


def location_allowed(loc: dict, is_premium: bool, allowed_tiers: set[str]) -> bool:
    """按账号权益过滤地区：不可选 / 锁定 / 无高级权益时的 PREMIUM 地区。"""
    if loc.get("is_selectable") is False:
        return False
    if loc.get("lock_reason"):
        return False
    if loc.get("requires_premium") and not loc.get("temporary_unlocked"):
        if not is_premium and "PREMIUM_GLOBAL" not in allowed_tiers:
            return False
    return True


def pick_locations(locations: list[dict], wanted: list[str], limit: int | None,
                   is_premium: bool = True, allowed_tiers: set[str] | None = None):
    allowed = allowed_tiers or set()
    by_id = {l.get("location_id"): l for l in locations}
    out = []
    for wid in wanted:
        loc = by_id.get(wid)
        if not loc:
            print(f"   跳过未知地区 {wid}")
            continue
        if not location_allowed(loc, is_premium, allowed):
            print(f"   跳过无权限/不可选地区 {wid} (requires_premium={loc.get('requires_premium')})")
            continue
        out.append(loc)
    return out[:limit] if limit else out


def resolve_with_backoff(client: PopClient, location_id: str, proto: str,
                         waits=(0, 5, 15, 30)) -> dict | None:
    """v2/connect/resolve，429 时按 waits 退避；其他错误上抛。"""
    for i, wait in enumerate(waits):
        if wait:
            time.sleep(wait)
        try:
            return client.resolve_location(location_id, proto)
        except PopProtocolError as e:
            if e.status == 429 and i < len(waits) - 1:
                print(f"   [429] {location_id} {proto}，退避 {waits[i + 1]}s")
                continue
            if e.status == 429:
                return None
            raise
    return None


# ---------------------------------------------------------------- 两种模式
def collect_v2(client: PopClient, args, ent: dict) -> list[dict]:
    env = client.envelope_v2()
    locations = env["payload"].get("locations") or []
    print(f"   v2 locations: {len(locations)}  (snapshot={env['snapshot'][:12]}…)")
    json.dump(env, open(os.path.join(args.out, "envelope_v2.json"), "w", encoding="utf-8"),
              ensure_ascii=False)
    wanted = ([s.strip() for s in args.locations.split(",") if s.strip()]
              if args.locations else DEFAULT_LOCATIONS)
    is_premium = bool(ent.get("is_premium"))
    allowed = set(ent.get("allowed_location_tiers") or [])
    print(f"   entitlements: is_premium={is_premium} allowed_tiers={sorted(allowed) or '-'}")
    picked = pick_locations(locations, wanted, args.limit, is_premium, allowed)
    print(f"   选取 {len(picked)} 个地区")

    entries, seen = [], set()
    for loc in picked:
        avail = loc.get("available_protocols") or []
        label = loc["location_id"].replace(":", "-")
        tier = loc.get("tier") or ("PREMIUM_GLOBAL" if loc.get("requires_premium") else "FREE_CORE")
        for proto in PROTOCOL_PREFERENCE:
            if avail and proto not in avail:
                continue
            try:
                d = resolve_with_backoff(client, loc["location_id"], proto)
            except PopProtocolError as e:
                print(f"   [warn] {loc['location_id']} {proto}: {e}")
                continue
            if not d or not d.get("primary_config"):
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
            print(f"   {loc['location_id']} [{tier}] -> {len(entries)} 个节点")
            break
        else:
            print(f"   {loc['location_id']} [{tier}]: 无可用协议/配置")
    return entries


def collect_v1(client: PopClient, args, ent: dict | None = None) -> list[dict]:
    env = client.envelope_v1()
    nodes = env["payload"].get("nodes") or []
    print(f"   v1 节点: {len(nodes)}")
    json.dump(env, open(os.path.join(args.out, "envelope_v1.json"), "w", encoding="utf-8"),
              ensure_ascii=False)
    ent = ent or {}
    is_premium = bool(ent.get("is_premium"))
    allowed = set(ent.get("allowed_location_tiers") or [])
    premium_ok = is_premium or "PREMIUM_GLOBAL" in allowed
    want = [n for n in nodes if args.protocol in (n.get("supported_protocols") or [])
            and (premium_ok or not n.get("requires_premium"))]
    print(f"   支持 {args.protocol} 的节点 {len(want)}（premium_ok={premium_ok}）")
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


def default_state_path(out_dir: str) -> str:
    """状态文件默认放用户主目录（跨 --out 复用同一 device_id，避免占满设备名额）。"""
    if os.environ.get("POPVPN_STATE"):
        return os.environ["POPVPN_STATE"]
    legacy = os.path.join(out_dir, "state.json")
    if os.path.exists(legacy):
        return legacy
    return os.path.join(os.path.expanduser("~"), ".popvpn", "state.json")


def do_login(cli: PopClient, a) -> None:
    """登录；设备满 5 台时打印 sessions 并可 --evict / --auto-evict 踢一台。"""
    try:
        print("① 登录 ...")
        cli.login(a.account, a.password)
        return
    except PopProtocolError as e:
        if not (e.status == 409 and (e.payload or {}).get("error") == "device_limit_reached"):
            raise
        dd = (e.payload or {}).get("data") or {}
        sessions = dd.get("sessions") or []
        print(f"   设备名额已满: {dd.get('active_devices_count')}/{dd.get('device_limit')}")
        for s in sessions:
            print(f"   session id={s.get('id')}  {s.get('device_name')}  platform={s.get('platform')}")
        target = a.evict
        if target is None and a.auto_evict:
            cand = [s for s in sessions if s.get("platform") == "windows"]
            if cand:
                target = min(cand, key=lambda s: s["id"])["id"]
        if target is None:
            print("   请用 --evict <session_id> 指定要踢掉的会话，或加 --auto-evict")
            raise SystemExit(2)
        print(f"   踢掉 session {target} 并登录 ...")
        cli.evict_and_login(dd.get("kickout_token"), int(target))


def main() -> int:
    ap = argparse.ArgumentParser(description="PopVPN 配置提取")
    ap.add_argument("--account", required=True)
    ap.add_argument("--password", required=True)
    ap.add_argument("--device-id", default=None)
    ap.add_argument("--popcore", default=None, help="兼容旧参数，忽略")
    ap.add_argument("--state", default=None,
                    help="device_id/nonce/token 持久化文件（默认 ~/.popvpn/state.json；"
                         "若 <out>/state.json 已存在则沿用）")
    ap.add_argument("--locations", default=None, help="逗号分隔地区 ID，如 JP,HK,SG")
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--protocol", default="vless_reality", help="v1 模式过滤")
    ap.add_argument("--no-fallbacks", action="store_true")
    ap.add_argument("--v1", action="store_true", help="走 v1 信封 + 逐节点 config")
    ap.add_argument("--evict", type=int, default=None,
                    help="设备满时踢掉指定 session id（409 响应 sessions 列表里的 id）")
    ap.add_argument("--auto-evict", action="store_true",
                    help="设备满时自动踢掉最早的一个 Windows 会话")
    ap.add_argument("--out", default="out")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    state_path = a.state or default_state_path(a.out)
    os.makedirs(os.path.dirname(os.path.abspath(state_path)), exist_ok=True)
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
                do_login(cli, a)
        else:
            do_login(cli, a)

        ent = {}
        try:
            ent = (cli.entitlements() or {}).get("data") or {}
            print(f"   权益: is_premium={ent.get('is_premium')} plan={ent.get('plan')} "
                  f"tiers={ent.get('allowed_location_tiers')}")
        except PopProtocolError as e:
            print(f"   [warn] entitlements 获取失败: {e}")

        print(f"   state: {state_path}  device_id: {device_id}")
        entries = collect_v1(cli, a, ent) if a.v1 else collect_v2(cli, a, ent)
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
