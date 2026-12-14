#!/usr/bin/env python3
"""Offline unit tests for checker.py + gen_client_configs.py (no network)."""
import base64
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import checker  # noqa: E402
import gen_client_configs as gen  # noqa: E402

FAIL = 0


def check(name, cond):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + name)
    if not cond:
        FAIL += 1


VLESS = ("vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
         "?security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=abcd"
         "&flow=xtls-rprx-vision&type=tcp#Gak-Reality")
TROJAN = "trojan://secretpw@5.6.7.8:2053?security=reality&sni=www.microsoft.com#Gak-Trojan"
SS = "ss://" + base64.urlsafe_b64encode(b"2022-blake3-aes-128-gcm:pwpw").decode() \
     + "@9.9.9.9:8388#Gak-SS2022"
HY2 = "hysteria2://hypw@1.2.3.4:443?sni=example.com#Gak-Hysteria2"
SOCKS = "socks://user1:pass1@1.2.3.4:1080#Gak-SOCKS5"

info = checker.parse_link(VLESS)
check("parse vless host/port/name", info["host"] == "1.2.3.4"
      and info["port"] == 443 and info["name"] == "Gak-Reality")
check("parse vless sni/flow", info["sni"] == "www.microsoft.com"
      and info["query"]["flow"] == "xtls-rprx-vision")
info = checker.parse_link(SS)
check("parse ss method/password", info["user"] == "2022-blake3-aes-128-gcm"
      and info["password"] == "pwpw" and info["port"] == 8388)
info = checker.parse_link(SOCKS)
check("parse socks creds", info["user"] == "user1" and info["password"] == "pass1")
check("parse garbage -> None", checker.parse_link("hello") is None)

plain = "\n".join([VLESS, TROJAN, SS])
check("decode plain sub", len(checker.decode_subscription(plain)) == 3)
b64 = base64.b64encode(plain.encode()).decode()
check("decode base64 sub", len(checker.decode_subscription(b64)) == 3)

links = [VLESS, TROJAN, SS, HY2, SOCKS]
sb = gen.to_singbox(links)
types = [o["type"] for o in sb["outbounds"]]
check("sing-box has all protocols",
      all(t in types for t in ("vless", "trojan", "shadowsocks",
                               "hysteria2", "socks", "selector", "urltest")))
vless_ob = [o for o in sb["outbounds"] if o["type"] == "vless"][0]
check("sing-box reality block",
      vless_ob["tls"]["reality"]["public_key"] == "PUBKEY"
      and vless_ob["tls"]["utls"]["fingerprint"] == "chrome")
check("sing-box json serializable", bool(json.dumps(sb)))

clash = gen.to_clash(links)
check("clash has reality-opts + groups",
      "reality-opts:" in clash and "proxy-groups:" in clash
      and "type: hysteria2" in clash and "type: socks5" in clash)

prof = gen.ios_dns_profile("dns.example.com", "Gak", doh=True)
check("ios doh profile", "https://dns.example.com/dns-query" in prof
      and "com.apple.dnsSettings.managed" in prof)
prof = gen.ios_dns_profile("dns.example.com", "Gak", doh=False)
check("ios dot profile", "<string>TLS</string>" in prof
      and "dns.example.com" in prof)

tg = gen.telegram_links("1.2.3.4:8446:eeSECRET", "1.2.3.4:1080:user1:pass1")
check("telegram links", tg[0].startswith("tg://proxy?server=1.2.3.4")
      and tg[2].startswith("tg://socks?server=1.2.3.4")
      and "user=user1" in tg[2])

# MTProto FakeTLS secret -> cover domain extraction (offline, no connect:
# use an unroutable port check only for parsing path via mtproto_check on
# 127.0.0.1 closed port must FAIL gracefully, not crash)
secret = "ee" + "00" * 16 + b"www.google.com".hex()
res = checker.mtproto_check(f"127.0.0.1:9:{secret}", timeout=1.0)
check("mtproto check fails gracefully on closed port", res["ok"] is False)

res = checker.socks5_check("127.0.0.1:9:user:pass", timeout=1.0)
check("socks check fails gracefully", res["ok"] is False)
res = checker.dns_udp_check("127.0.0.1", timeout=1.0, port=9)
check("dns check fails gracefully", res["ok"] is False)

print("----")
print("ALL CHECKER TESTS PASSED" if FAIL == 0 else f"{FAIL} FAILED")
sys.exit(FAIL)
