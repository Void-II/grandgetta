#!/usr/bin/env python3
"""Offline unit tests for bootstrap_inbounds builders + routing merge.
Run: python3 tests/test_bootstrap.py   (exit 0 = all pass)"""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["GAK_DOMAIN"] = "panel.example.com"
os.environ["GAK_HYSTERIA"] = "1"
import bootstrap_inbounds as b  # noqa: E402

KEYS = {"privateKey": "priv", "publicKey": "pub"}
fails = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


plan = b.build_plan(KEYS, tor_on=True, warp_on=True, sub_id="sub123")
remarks = [p["remark"] for p in plan]
for want in ["Gak-Reality", "Gak-XHTTP", "Gak-Trojan", "Gak-CDN", "Gak-gRPC",
             "Gak-Hysteria2", "Gak-SS2022", "Gak-Tor-US", "Gak-WARP"]:
    check(f"inbound {want} in plan", want in remarks)
check("remarks unique", len(remarks) == len(set(remarks)))
check("tags unique", len({p['tag'] for p in plan}) == len(plan))
for p in plan:
    for field in ("settings", "streamSettings", "sniffing"):
        json.loads(p[field])  # raises if invalid
check("all payload JSON fields valid", True)
check("ports in range", all(1 <= p["port"] <= 65535 for p in plan))

# Same user (subId/email) across every inbound -> one subscription
sub_ids = set()
for p in plan:
    for c in json.loads(p["settings"]).get("clients", []):
        sub_ids.add(c.get("subId"))
check("single subId across matrix", sub_ids == {"sub123"})

# Reality stream sanity
reality = next(p for p in plan if p["remark"] == "Gak-Reality")
stream = json.loads(reality["streamSettings"])
check("reality dest/sni set", stream["realitySettings"]["dest"].endswith(":443")
      and stream["realitySettings"]["serverNames"])
check("reality shortIds present", len(stream["realitySettings"]["shortIds"]) >= 1)
client = json.loads(reality["settings"])["clients"][0]
check("vision flow on main", client.get("flow") == "xtls-rprx-vision")

# Without domain/tor/warp, conditional inbounds disappear cleanly
b.DOMAIN = ""
os.environ.pop("GAK_HYSTERIA", None)
plan2 = b.build_plan(KEYS, tor_on=False, warp_on=False, sub_id="s2")
r2 = [p["remark"] for p in plan2]
check("no CDN/gRPC/Hysteria without domain",
      not any(x in r2 for x in ["Gak-CDN", "Gak-gRPC", "Gak-Hysteria2"]))
check("no Tor/WARP when off", "Gak-Tor-US" not in r2 and "Gak-WARP" not in r2)
check("core matrix remains", all(x in r2 for x in
      ["Gak-Reality", "Gak-XHTTP", "Gak-Trojan", "Gak-SS2022"]))

# Routing merge: idempotent, exit rules first, no duplicate outbounds
outbounds, rules = b.routing_additions(True, True)
tpl = {"outbounds": [{"tag": "direct", "protocol": "freedom"}],
       "routing": {"rules": [{"type": "field", "outboundTag": "direct"}]}}
merged = b.merge_template(tpl, outbounds, rules)
tags = [o["tag"] for o in merged["outbounds"]]
check("tor+warp outbounds merged", "tor" in tags and "warp" in tags)
check("exit rule first", merged["routing"]["rules"][0].get("outboundTag") in ("tor", "warp"))
merged2 = b.merge_template(merged, outbounds, rules)
check("merge idempotent (outbounds)",
      len(merged2["outbounds"]) == len(merged["outbounds"]))
check("merge idempotent (rules)",
      len(merged2["routing"]["rules"]) == len(merged["routing"]["rules"]))
check("private-IP block rule present",
      any(r.get("outboundTag") == "blocked" for r in merged["routing"]["rules"]))

print("----")
print(f"{'ALL PASS' if not fails else str(len(fails)) + ' FAILURES: ' + ', '.join(fails)}")
sys.exit(1 if fails else 0)
