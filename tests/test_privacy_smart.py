#!/usr/bin/env python3
"""Privacy profile + smart decisions + TUIC/WireGuard. Offline."""
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
os.environ["GAK_DOMAIN"] = "panel.example.com"
os.environ["GAK_WG"] = "1"
import bootstrap_inbounds as b  # noqa: E402
import privacy_profile as pp  # noqa: E402
import smart  # noqa: E402
from gen_client_configs import to_clash, to_singbox  # noqa: E402
from intake import recommend  # noqa: E402

fails = []


def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        fails.append(name)


KEYS = {"privateKey": "priv", "publicKey": "pub"}
plan = b.build_plan(KEYS, tor_on=True, warp_on=False, sub_id="s", privacy=True)
protos = {p["protocol"] for p in plan}
remarks = [p["remark"] for p in plan]
check("privacy: no plain socks/http", not (protos & {"socks", "http"}))
check("privacy: all encrypted", all(pp.is_encrypted_inbound(p) for p in plan))
check("privacy: WireGuard present", "Gak-WireGuard" in remarks)
check("privacy: SS2022 kept (self-encrypted)", "Gak-SS2022" in remarks)
check("privacy: sniffing metadataOnly",
      all(json.loads(p["sniffing"])["metadataOnly"] for p in plan))
plain = b.build_plan(KEYS, tor_on=False, warp_on=False, sub_id="s")
check("non-privacy keeps socks/http",
      {"socks", "http"} <= {p["protocol"] for p in plain})

rules = pp.privacy_routing_rules()
check("block HTTP/80", any(r.get("port") == "80" for r in rules))
check("block plain DNS/53", any(r.get("port") == "53" for r in rules))
exc = pp.privacy_routing_rules(allow_http_exception=True)
check("HTTP exception only explicit", not any(r.get("port") == "80" for r in exc)
      and any(r.get("port") == "53" for r in exc))

tpl = pp.apply_privacy_template({})
check("No-Log access off", tpl["log"]["access"] == "none"
      and tpl["log"]["dnsLog"] is False)
check("logs on RAM", tpl["log"]["error"].startswith("/run/"))
check("aggregate stats only",
      tpl["policy"]["levels"]["0"]["statsUserUplink"] is False
      and tpl["policy"]["system"]["statsInboundUplink"] is True)
check("DoH-only DNS, no fallback",
      tpl["dns"]["disableFallback"] is True
      and tpl["dns"]["servers"][0]["address"].startswith("https://"))
tpl2 = pp.apply_privacy_template(tpl)
check("privacy template idempotent",
      len(tpl2["routing"]["rules"]) == len(tpl["routing"]["rules"]))

sv = pp.signed_version({"a": 1}, signing_key="test-key")
check("signed version v1 + hmac", sv["version"] == "v1" and sv["signed"]
      and len(sv["signature"]) == 64 and len(sv["config_sha256"]) == 64)
check("fingerprint changes on tamper",
      pp.config_fingerprint({"a": 1}) != pp.config_fingerprint({"a": 2}))
check("placeholders not invented", sv["support_id"] == ""
      and sv["powered_by_display_required"] == "")

ultra = pp.multilayer_client_option("tor")
check("ultra is option, not default, slower noted",
      ultra["default"] is False and "سرعت کمتر" in ultra["cost_fa"])

check("core nano/no-root = sing-box >1024",
      pp.select_core(ram_mb=512, root=False)["core"] == "sing-box"
      and pp.select_core(ram_mb=512, root=False)["port_floor"] == 1025)
check("core antifilter = xray",
      pp.select_core(ram_mb=4096, cpu=2, root=True,
                     profile="antifilter")["core"] == "xray")
check("core default = sing-box",
      pp.select_core(ram_mb=4096, cpu=2, root=True)["core"] == "sing-box")

# Smart
d = smart.decide({"privacy": True, "carriers": ["irancell"], "users": 5,
                  "volume_gb": 500, "clean_ip": True},
                 probe={"ram_mb": 512, "cpu": 1, "access_mode": "user",
                        "disk_free_mb": 900},
                 checks=[{"name": "dns doh", "ok": False, "detail": "timeout"}],
                 load=6)
check("smart profile privacy+", d["profile"].startswith("privacy+"))
check("smart core sing-box nano", d["core"]["core"] == "sing-box")
check("smart carrier order irancell CDN first",
      d["protocol_order"][0] == "CDN-WS" or "CDN-WS" not in d["protocol_order"])
check("smart per-user cap", d["smart_defaults"]["per_user_gb_cap"] == 100)
check("smart self-heal dns first",
      d["self_heal"][0]["action"] == "dns-fix")
check("smart unknowns honest", isinstance(d["unknowns_fa"], list))
d2 = smart.decide({"budget": 20, "goal": "selling", "users": 100,
                   "domain": True, "root": True, "ram_mb": 8192, "cpu": 4})
check("smart selling + xray antifilter path",
      d2["profile"] == "selling" and d2["features"]["cdn_ws"] == "on")
check("smart no-udp drops UDP protocols",
      "Hysteria2" not in smart.protocol_order(udp_ok=False, domain=True))

# Intake privacy wiring
r = recommend(0, 5, True, False, "personal", ["mokhaberat"], privacy=True,
              ultra="tor", ram_mb=512)
check("intake privacy summary + honest note",
      r["privacy"]["block_outbound_http_80"] is True
      and any("HTTPS" in x for x in r["risks_fa"]))
check("intake smart core", r["core"]["core"] == "sing-box")

# Client gen: TUIC + privacy
links = ["tuic://11111111-2222-3333-4444-555555555555:pw@1.2.3.4:443"
         "?sni=example.com#Gak-TUIC",
         "socks5://user:pass@1.2.3.4:1080#plain"]
sb = to_singbox(links, privacy=True, ultra="tor")
types = [o["type"] for o in sb["outbounds"]]
check("singbox TUIC in, plain socks out (privacy)",
      "tuic" in types and "socks" not in types)
check("singbox privacy log off + block 80/53",
      sb["log"].get("disabled") is True
      and {tuple(r["port"]) for r in sb["route"]["rules"]} == {(80,), (53,)})
check("singbox ultra option present, not default",
      sb["_ultra_option"]["default"] is False)
cl = to_clash(links, privacy=True)
check("clash TUIC + REJECT 80/53, no socks5",
      "type: tuic" in cl and "DST-PORT,80,REJECT" in cl
      and "type: socks5" not in cl)

print("----")
print("ALL PASS" if not fails else f"{len(fails)} FAILURES: {fails}")
sys.exit(1 if fails else 0)
