#!/usr/bin/env python3
"""Toggles + ultra multi-layer + guard extras. Offline."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import guard  # noqa: E402
import multilayer as ml  # noqa: E402
import toggles as tg  # noqa: E402
from gen_client_configs import to_singbox  # noqa: E402

fails = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


# Toggles
t = tg.resolve(env={})
check("defaults: privacy off, ultra off, fail-closed on",
      t["privacy"] is False and t["ultra"] == "off"
      and t["ultra_fail_closed"] is True and t["block_http"] is False)
t = tg.resolve(env={"GAK_PRIVACY": "1"})
check("privacy turns children on, plain proxies off",
      t["block_http"] and t["dns_encrypted_only"] and t["no_log"]
      and t["proto_socks"] is False and t["proto_http_proxy"] is False)
t = tg.resolve(env={"GAK_PRIVACY": "1", "GAK_BLOCK_HTTP": "0"})
check("child toggle off individually", t["privacy"] and not t["block_http"]
      and t["no_log"])
t = tg.resolve(env={}, overrides={"ultra": "auto"},
               user_overrides={"ultra": "tor", "padding": True})
check("override beats per-user", t["ultra"] == "auto" and t["padding"])
try:
    tg.resolve(env={}, overrides={"nope": True})
    check("unknown toggle raises", False)
except ValueError:
    check("unknown toggle raises", True)
try:
    tg.resolve(env={"GAK_ULTRA": "banana"})
    check("bad choice raises", False)
except ValueError:
    check("bad choice raises", True)
check("every protocol toggleable",
      all(f"proto_{p}" in tg.REGISTRY for p in tg.PROTOCOLS))
check("env lines round-trip",
      "GAK_ULTRA=tor" in tg.env_lines(tg.resolve(env={}, overrides={"ultra": "tor"})))

# Multi-layer
u = ml.singbox_ultra("tor")
tags = [o["tag"] for o in u["outbounds"]]
check("tor layer detours via layer1, route+dns via ultra",
      u["outbounds"][0]["detour"] == "proxy"
      and u["route_final"] == "ultra" and u["dns_detour"] == "ultra")
check("fail-closed: block member, never direct",
      "block" in u["outbounds"][-1]["outbounds"]
      and "direct" not in u["outbounds"][-1]["outbounds"])
u = ml.singbox_ultra("auto", health={"ultra-tor": {"ok": False},
                                     "ultra-hop2": {"ok": True, "ms": 90}})
check("auto healthcheck urltest present",
      any(o["type"] == "urltest" for o in u["outbounds"]))
ordered, blocked = ml.choose_layer2(
    "auto", {"ultra-tor": {"ok": False}, "ultra-hop2": {"ok": False}})
check("all layer2 down + fail-closed = blocked", blocked and ordered == [])
ordered, blocked = ml.choose_layer2(
    "auto", {"ultra-tor": {"ok": True, "ms": 300},
             "ultra-hop2": {"ok": True, "ms": 80}})
check("failover picks fastest healthy", ordered[0] == "ultra-hop2")
x = ml.xray_ultra("two-server")
check("xray chain dialerProxy + blackhole fallback",
      x["outbounds"][0]["streamSettings"]["sockopt"]["dialerProxy"] == "proxy"
      and x["fallback"] == "blocked")
check("per-user ultra switch",
      ml.per_user_ultra({"name": "a", "ultra": "tor"}, tg.resolve(env={}))["enabled"]
      and not ml.per_user_ultra({"name": "b"}, tg.resolve(env={}))["enabled"])

# Client gen integration
links = ["vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443"
         "?security=reality&sni=example.com&pbk=PK&sid=ab#Gak-Reality"]
sb = to_singbox(links, privacy=True, ultra="auto")
check("singbox ultra final + dns detour ultra",
      sb["route"]["final"] == "ultra"
      and sb["dns"]["servers"][0]["detour"] == "ultra"
      and sb["_ultra_option"]["fail_closed"] is True)
sb = to_singbox(links, privacy=True,
                toggle_overrides={"block_http": False})
check("singbox child toggle: 80 open, 53 blocked",
      {tuple(r["port"]) for r in sb["route"]["rules"]} == {(53,)})

# Guard
r = guard.leak_report({"exit_ip": "1.2.3.4", "expected_exit_ip": "1.2.3.4",
                       "dns_via_tunnel": True, "http80_open": False,
                       "webrtc_ip": "1.2.3.4"})
check("leak report clean", r["verdict"] == "clean")
r = guard.leak_report({"exit_ip": "9.9.9.9", "expected_exit_ip": "1.2.3.4"})
check("leak report leak + unknown honest",
      r["verdict"] == "leak" and r["unknown"])
check("kill switch reversible steps",
      any(s["reversible"] for s in guard.kill_switch_plan()["steps"]))
check("cap warn/cut", guard.cap_decision(95, 100)["action"] == "warn"
      and guard.cap_decision(100, 100)["action"] == "cut")
check("rate throttle", guard.rate_decision(999, 10)["action"] == "throttle")
check("padding + sni + fingerprint",
      guard.padding_profile("heavy")["max_bytes"] == 1024
      and guard.sni_rotation(["a.com", "b.com"], "u1")["sni"] in ("a.com", "b.com")
      and guard.fingerprint("u1")["randomised"])

print("----")
print("ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}")
sys.exit(1 if fails else 0)
