#!/usr/bin/env python3
"""
Grandgetta — client config generator. Stdlib only.

Turns subscription links into ready files for apps that don't eat a sub link:
  * sing-box JSON        (Hiddify / sing-box / NekoBox)
  * Clash Meta YAML      (Clash Verge / FlClash / Stash)
  * iOS DNS profile      (.mobileconfig — encrypted DNS, DoH or DoT)
  * Android Private DNS  (hostname to paste in Settings, printed)
  * Telegram links       (tg://proxy MTProto + tg://socks SOCKS5)

Usage:
  python3 scripts/gen_client_configs.py --sub-file links.txt --out-dir out/
  python3 scripts/gen_client_configs.py --sub https://.../sub/xxxx --out-dir out/
  python3 scripts/gen_client_configs.py --dns-domain dns.example.com --brand Gak --out-dir out/
  python3 scripts/gen_client_configs.py --mtproto host:8446:ee... --socks host:1080:user:pass
"""
import argparse
import base64
import json
import os
import sys
import urllib.parse
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from checker import decode_subscription, parse_link  # noqa: E402
import multilayer  # noqa: E402
import privacy_profile as pp  # noqa: E402
import toggles as tg  # noqa: E402


def _q(info):
    return info.get("query") or {}


def to_singbox(links, privacy=False, ultra=None, second_server=None,
               fail_closed=True, healthcheck=True, toggle_overrides=None):
    t = tg.resolve(env={}, overrides={
        **({"privacy": True} if privacy else {}),
        **({"ultra": ultra} if ultra else {}),
        "ultra_fail_closed": fail_closed,
        "ultra_healthcheck": healthcheck,
        **(toggle_overrides or {})})
    privacy = t["privacy"]
    outbounds = []
    for ln in links:
        info = parse_link(ln)
        if not info:
            continue
        q, kind = _q(info), info["kind"]
        base = {"tag": info["name"], "server": info["host"],
                "server_port": info["port"]}
        if kind == "vless":
            ob = {**base, "type": "vless", "uuid": info["user"],
                  "flow": q.get("flow", "")}
            if q.get("security") == "reality":
                ob["tls"] = {"enabled": True, "server_name": q.get("sni", ""),
                             "utls": {"enabled": True,
                                      "fingerprint": q.get("fp", "chrome")},
                             "reality": {"enabled": True,
                                         "public_key": q.get("pbk", ""),
                                         "short_id": q.get("sid", "")}}
            elif q.get("security") == "tls":
                ob["tls"] = {"enabled": True, "server_name": q.get("sni", "")}
            if q.get("type") == "ws":
                ob["transport"] = {"type": "ws", "path": q.get("path", "/"),
                                   "headers": {"Host": q.get("host", "")}}
            elif q.get("type") == "grpc":
                ob["transport"] = {"type": "grpc",
                                   "service_name": q.get("serviceName", "")}
            outbounds.append(ob)
        elif kind == "trojan":
            outbounds.append({**base, "type": "trojan",
                              "password": info["user"],
                              "tls": {"enabled": True,
                                      "server_name": q.get("sni", info["host"])}})
        elif kind == "ss":
            outbounds.append({**base, "type": "shadowsocks",
                              "method": info["user"], "password": info["password"]})
        elif kind in ("hysteria2", "hy2"):
            outbounds.append({**base, "type": "hysteria2",
                              "password": info["user"],
                              "tls": {"enabled": True,
                                      "server_name": q.get("sni", info["host"]),
                                      "insecure": q.get("insecure") == "1"}})
        elif kind == "tuic":
            # TUIC v5 (QUIC, encrypted) — sing-box/Clash Meta modern transport
            outbounds.append({**base, "type": "tuic", "uuid": info["user"],
                              "password": info["password"] or "",
                              "congestion_control": q.get("congestion_control", "bbr"),
                              "tls": {"enabled": True,
                                      "server_name": q.get("sni", info["host"]),
                                      "alpn": ["h3"]}})
        elif kind in ("socks", "socks5"):
            if privacy:
                continue  # plain proxy removed in privacy profile
            outbounds.append({**base, "type": "socks", "version": "5",
                              "username": info["user"],
                              "password": info["password"]})
    tags = [o["tag"] for o in outbounds]
    cfg = {
        "log": {"disabled": True} if t["no_log"] else {"level": "info"},
        "dns": {"servers": [{"tag": "remote", "address": "https://1.1.1.1/dns-query",
                             "detour": "proxy"},
                            {"tag": "local", "address": "local", "detour": "direct"}],
                "final": "remote", "strategy": "prefer_ipv4"},
        "inbounds": [{"type": "mixed", "tag": "mixed-in",
                      "listen": "127.0.0.1", "listen_port": 2080}],
        "outbounds": [
            {"type": "selector", "tag": "proxy", "outbounds": tags + ["auto"],
             "default": tags[0] if tags else "direct"},
            {"type": "urltest", "tag": "auto", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "3m"},
            *outbounds,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": {"final": "proxy", "auto_detect_interface": True,
                  "rules": ([{"port": [80], "outbound": "block"}]
                            if t["block_http"] else [])
                           + ([{"port": [53], "outbound": "block"}]
                              if t["dns_encrypted_only"] else [])},
    }
    if t["dns_encrypted_only"]:
        # DoH inside tunnel only; no local/plain DNS fallback.
        cfg["dns"] = {"servers": [{"tag": "remote",
                                   "address": "https://1.1.1.1/dns-query",
                                   "detour": "proxy"}],
                      "final": "remote", "strategy": "prefer_ipv4"}
        cfg["_grandgetta"] = pp.signed_version(
            {"outbounds": tags, "privacy": True})
    if t["ultra"] != "off":
        u = multilayer.singbox_ultra(
            t["ultra"], second_server=second_server,
            fail_closed=t["ultra_fail_closed"],
            healthcheck=t["ultra_healthcheck"])
        cfg["outbounds"] = u["outbounds"] + cfg["outbounds"]
        cfg["route"]["final"] = u["route_final"]
        for srv in cfg["dns"]["servers"]:
            if srv.get("detour") == "proxy":
                srv["detour"] = u["dns_detour"]
        cfg["_ultra_option"] = {
            "option": "ultra", "default": False, "mode": t["ultra"],
            "fail_closed": t["ultra_fail_closed"], "blocked": u["blocked"],
            "why_fa": multilayer.OWNER_SEES["fa"],
            "cost_fa": multilayer.SPEED_NOTE["fa"]}
    cfg["_toggles"] = t
    return cfg


def to_clash(links, privacy=False):
    """Minimal Clash Meta YAML (hand-rolled; no yaml dependency)."""
    lines = ["mixed-port: 7890", "allow-lan: false", "mode: rule",
             "log-level: silent" if privacy else "log-level: info",
             "ipv6: false",
             "dns:", "  enable: true", "  enhanced-mode: fake-ip",
             "  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]",
             "proxies:"]
    names = []
    for ln in links:
        info = parse_link(ln)
        if not info:
            continue
        q, kind, name = _q(info), info["kind"], info["name"]
        names.append(name)
        if kind == "vless":
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: vless",
                      f"    server: {info['host']}", f"    port: {info['port']}",
                      f"    uuid: {info['user']}", "    udp: true",
                      f"    flow: {q.get('flow', '')}"]
            if q.get("security") == "reality":
                lines += ["    tls: true", f"    servername: {q.get('sni', '')}",
                          f"    client-fingerprint: {q.get('fp', 'chrome')}",
                          "    reality-opts:",
                          f"      public-key: {q.get('pbk', '')}",
                          f"      short-id: {q.get('sid', '')}"]
            if q.get("type") == "ws":
                lines += ["    network: ws", "    ws-opts:",
                          f"      path: {q.get('path', '/')}",
                          "      headers:", f"        Host: {q.get('host', '')}"]
            elif q.get("type") == "grpc":
                lines += ["    network: grpc", "    grpc-opts:",
                          f"      grpc-service-name: {q.get('serviceName', '')}"]
        elif kind == "trojan":
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: trojan", f"    server: {info['host']}",
                      f"    port: {info['port']}", f"    password: {info['user']}",
                      f"    sni: {q.get('sni', info['host'])}", "    udp: true"]
        elif kind == "ss":
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: ss", f"    server: {info['host']}",
                      f"    port: {info['port']}", f"    cipher: {info['user']}",
                      f"    password: {json.dumps(info['password'] or '')}",
                      "    udp: true"]
        elif kind in ("hysteria2", "hy2"):
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: hysteria2", f"    server: {info['host']}",
                      f"    port: {info['port']}", f"    password: {info['user']}",
                      f"    sni: {q.get('sni', info['host'])}"]
        elif kind == "tuic":
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: tuic",
                      f"    server: {info['host']}", f"    port: {info['port']}",
                      f"    uuid: {info['user']}",
                      f"    password: {json.dumps(info['password'] or '')}",
                      f"    sni: {q.get('sni', info['host'])}",
                      "    alpn: [h3]", "    udp-relay-mode: native"]
        elif kind in ("socks", "socks5"):
            if privacy:
                names.pop()
                continue
            lines += [f"  - name: {json.dumps(name, ensure_ascii=False)}",
                      "    type: socks5", f"    server: {info['host']}",
                      f"    port: {info['port']}", f"    username: {info['user']}",
                      f"    password: {json.dumps(info['password'] or '')}",
                      "    udp: true"]
    lines += ["proxy-groups:",
              "  - name: PROXY", "    type: select",
              "    proxies: [AUTO, " + ", ".join(
                  json.dumps(n, ensure_ascii=False) for n in names) + "]",
              "  - name: AUTO", "    type: url-test",
              "    url: https://www.gstatic.com/generate_204",
              "    interval: 300",
              "    proxies: [" + ", ".join(
                  json.dumps(n, ensure_ascii=False) for n in names) + "]",
              "rules:"] + (["  - DST-PORT,80,REJECT",
                             "  - DST-PORT,53,REJECT"] if privacy else []) + [
              "  - GEOIP,private,DIRECT", "  - MATCH,PROXY", ""]
    return "\n".join(lines)


def ios_dns_profile(domain, brand="Gak", doh=True):
    """iOS/macOS encrypted-DNS .mobileconfig (DoH default, DoT optional)."""
    payload_uuid = str(uuid.uuid4()).upper()
    inner_uuid = str(uuid.uuid4()).upper()
    if doh:
        dns_settings = f"""<key>DNSProtocol</key><string>HTTPS</string>
        <key>ServerURL</key><string>https://{domain}/dns-query</string>"""
    else:
        dns_settings = f"""<key>DNSProtocol</key><string>TLS</string>
        <key>ServerName</key><string>{domain}</string>"""
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>PayloadContent</key><array><dict>
    <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
    <key>PayloadIdentifier</key><string>panel.gak.dns.{inner_uuid}</string>
    <key>PayloadUUID</key><string>{inner_uuid}</string>
    <key>PayloadVersion</key><integer>1</integer>
    <key>PayloadDisplayName</key><string>{brand} Encrypted DNS</string>
    <key>DNSSettings</key><dict>
        {dns_settings}
    </dict>
  </dict></array>
  <key>PayloadDisplayName</key><string>{brand} DNS</string>
  <key>PayloadIdentifier</key><string>panel.gak.dns.{payload_uuid}</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{payload_uuid}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict></plist>
"""


def telegram_links(mtproto=None, socks=None):
    out = []
    if mtproto:
        host, port, secret = (mtproto.split(":", 2) + ["", "", ""])[:3]
        out.append(f"tg://proxy?server={host}&port={port}&secret={secret}")
        out.append(f"https://t.me/proxy?server={host}&port={port}&secret={secret}")
    if socks:
        parts = socks.split(":")
        host, port = parts[0], parts[1]
        user = parts[2] if len(parts) > 2 else ""
        pw = parts[3] if len(parts) > 3 else ""
        out.append(f"tg://socks?server={host}&port={port}&user={user}&pass={pw}")
        out.append(f"https://t.me/socks?server={host}&port={port}&user={user}&pass={pw}")
    return out


def main():
    ap = argparse.ArgumentParser(description="Grandgetta client config generator")
    ap.add_argument("--sub")
    ap.add_argument("--sub-file")
    ap.add_argument("--dns-domain", help="domain serving DoH/DoT, e.g. dns.example.com")
    ap.add_argument("--brand", default="Gak")
    ap.add_argument("--mtproto", help="host:port:secret")
    ap.add_argument("--socks", help="host:port:user:pass")
    ap.add_argument("--out-dir", default="out")
    ap.add_argument("--privacy", action="store_true",
                    help="Privacy: no plain socks, log off, DoH-only, block 80/53")
    ap.add_argument("--ultra", choices=["off", "tor", "two-server", "auto"],
                    default=None,
                    help="فوق‌امن multi-layer toggle (slower; owner sees only incoming IP)")
    ap.add_argument("--ultra-fail-closed", action=argparse.BooleanOptionalAction,
                    default=True, help="block instead of leaking if layer 2 is down")
    ap.add_argument("--no-block-http", action="store_true",
                    help="toggle off plain-HTTP block (privacy child switch)")
    ap.add_argument("--no-dns-encrypted-only", action="store_true")
    ap.add_argument("--no-no-log", action="store_true")
    args = ap.parse_args()

    links = []
    if args.sub:
        req = urllib.request.Request(args.sub, headers={"User-Agent": "gak-gen"})
        with urllib.request.urlopen(req, timeout=15) as r:
            links = decode_subscription(r.read().decode(errors="ignore"))
    if args.sub_file:
        with open(args.sub_file) as f:
            links = decode_subscription(f.read())

    os.makedirs(args.out_dir, exist_ok=True)
    written = []
    if links:
        p = os.path.join(args.out_dir, "sing-box.json")
        with open(p, "w") as f:
            json.dump(to_singbox(
                links, args.privacy, args.ultra,
                fail_closed=args.ultra_fail_closed,
                toggle_overrides={
                    **({"block_http": False} if args.no_block_http else {}),
                    **({"dns_encrypted_only": False}
                       if args.no_dns_encrypted_only else {}),
                    **({"no_log": False} if args.no_no_log else {})}),
                f, ensure_ascii=False, indent=2)
        written.append(p)
        p = os.path.join(args.out_dir, "clash.yaml")
        with open(p, "w") as f:
            f.write(to_clash(links, args.privacy))
        written.append(p)
    if args.dns_domain:
        for doh, suffix in [(True, "doh"), (False, "dot")]:
            p = os.path.join(args.out_dir, f"{args.brand.lower()}-dns-{suffix}.mobileconfig")
            with open(p, "w") as f:
                f.write(ios_dns_profile(args.dns_domain, args.brand, doh))
            written.append(p)
        print(f"Android Private DNS hostname: {args.dns_domain}")
        print(f"DoH URL: https://{args.dns_domain}/dns-query")
    for link in telegram_links(args.mtproto, None if args.privacy else args.socks):
        print(link)
    for p in written:
        print("wrote", p)
    if not written and not (args.mtproto or args.socks):
        ap.print_help()
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
