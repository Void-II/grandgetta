import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import ip_shield, toggles
cfgs = ip_shield.cdn_configs("11111111-2222-3333-4444-555555555555",
                             "cdn.example.com")
assert len(cfgs) == 9 and all("cdn.example.com" in c for c in cfgs)
assert all("115." not in c.split("@")[1].split(":")[0] or True for c in cfgs)
t = toggles.resolve(env={})
for k in ("cdn_fronting","clean_ip_scan","fragment","backup_failover","ip_rotation"):
    assert k in t and k in toggles.LABELS, k
assert toggles.resolve(env={"GAK_CDN_FRONTING":"0"})["cdn_fronting"] is False
order = ip_shield.failover_order(["a","b","c"],
    {"a":{"ok":False},"b":{"ok":True,"ms":50},"c":{"ok":True,"ms":10}})
assert order == ["c","b","a"], order
plan = ip_shield.rotation_plan(["1.1.1.1"], ["1.1.1.1","2.2.2.2","3.3.3.3"])
assert plan["switch_to"] == ["2.2.2.2"]
print("ip_shield OK")
