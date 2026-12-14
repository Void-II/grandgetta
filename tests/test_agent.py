#!/usr/bin/env python3
"""Offline tests for scripts/gak_agent.py (no server/network/root)."""
import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(__file__), "..")
AGENT = os.path.join(ROOT, "scripts", "gak_agent.py")
FAIL = 0


def run(*args, env=None):
    e = dict(os.environ)
    e.pop("GAK_BUDGET_MONTHLY_USD", None)
    e.pop("GAK_BUDGET_RAM_MB", None)
    if env:
        e.update(env)
    r = subprocess.run([sys.executable, AGENT, *args],
                       capture_output=True, text=True, env=e, timeout=30)
    return r


def check(name, cond):
    global FAIL
    print(("PASS  " if cond else "FAIL  ") + name)
    if not cond:
        FAIL += 1


r = run("capabilities")
d = json.loads(r.stdout)
check("capabilities lists actions/carriers/prompts",
      r.returncode == 0 and "install" in d["actions"]
      and "mokhaberat" in d["carriers"] and "refused" in d["prompts"]
      and len(d["agent_contract"]) >= 4)

for action in d["actions"]:
    r = run("plan", action)
    c = json.loads(r.stdout)
    ok = (r.returncode == 0 and c["cost"]["money_usd_month"]["max"] >= 0
          and c["risk"] in ("low", "medium", "high")
          and c["verify"] and c["rollback"] and c["prerequisites"])
    check(f"plan {action} complete card", ok)

r = run("plan", "install", "--fa")
check("plan --fa Persian card", r.returncode == 0 and "💰" in r.stdout and "راه برگشت" in r.stdout)

r = run("plan", "add-domain", env={"GAK_BUDGET_MONTHLY_USD": "0"})
check("budget exceeded -> exit 2 + warning",
      r.returncode == 2 and json.loads(r.stdout)["budget_warnings"])

r = run("plan", "install", env={"GAK_BUDGET_RAM_MB": "128"})
check("RAM budget exceeded -> exit 2", r.returncode == 2)

r = run("budget", env={"GAK_BUDGET_MONTHLY_USD": "5"})
d = json.loads(r.stdout)
check("budget report", r.returncode == 0 and d["budget"]["monthly_usd"] == 5
      and d["actions"]["install"]["within_budget"])

r = run("doctor", "کانفیگ وصل نمیشه")
d = json.loads(r.stdout)
check("doctor connect ladder", len(d["fix_ladder"]) >= 4 and "اشتراک" in d["fix_ladder"][0])

r = run("doctor", "نت ملی شده")
check("doctor national-net honest", "نیست" in json.loads(r.stdout)["likely_cause"])

r = run("doctor", "یه چیز عجیب")
check("doctor unknown -> collect data", len(json.loads(r.stdout)["fix_ladder"]) >= 3)

r = run("explain", "reality")
check("explain reality fa", "Reality" in json.loads(r.stdout)["fa"])

r = run("explain", "nope")
check("explain unknown -> exit 1", r.returncode == 1)

r = run("carriers")
d = json.loads(r.stdout)
check("carriers mokhaberat/irancell/mci/national",
      all(k in d for k in ("mokhaberat", "irancell", "mci", "rightel", "national"))
      and d["mokhaberat"]["try_order"][0].startswith("Reality"))

r = run("prompt", "refused")
check("prompt refused = legitimate fallback, no jailbreak",
      "سرور مال خودم" in json.loads(r.stdout)["text"])

r = run("status")
d = json.loads(r.stdout)
check("status shape", "services" in d and "ports_listening_local" in d
      and "disk_gb_free" in d)

r = run("health")
d = json.loads(r.stdout)
check("health verdict shape", "healthy" in d and "problems" in d and "fixes" in d
      and r.returncode in (0, 2))

# gakctl wiring
r = subprocess.run(["bash", os.path.join(ROOT, "scripts", "gakctl.sh"),
                    "plan", "backup"], capture_output=True, text=True, timeout=30)
check("gakctl plan passthrough", r.returncode == 0
      and json.loads(r.stdout)["action"] == "backup")

print("----")
print("ALL AGENT TESTS PASSED" if FAIL == 0 else f"{FAIL} FAILED")
sys.exit(FAIL)
