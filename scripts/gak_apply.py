#!/usr/bin/env python3
"""Grandgetta v1 — modular idempotent apply engine.

Pipeline: probe -> plan -> apply -> verify -> rollback (auto on failure).
Default is DRY-RUN: nothing changes unless --apply is given, and irreversible
steps additionally need --yes-irreversible. Every step is idempotent: if its
check already passes, apply is skipped. Before applying, a snapshot of every
file a step will touch is taken; if verify fails, applied steps roll back in
reverse order from that snapshot.

A plan is JSON: {"steps": [{"id", "title_fa", "risk", "cost_usd_month",
"irreversible": bool, "files": [{"path", "content"}], "verify_contains":
{"path", "text"}}]}. File steps are the safe built-in kind; shell commands
are never executed from a plan (agent runs those itself, with plan cards from
gak_agent.py). Secrets must never appear in a plan file or logs.

Usage:
  python3 scripts/gak_apply.py plan.json            # probe+plan (dry-run)
  python3 scripts/gak_apply.py plan.json --apply    # apply+verify/rollback
  python3 scripts/gak_apply.py --demo               # built-in demo plan, dry-run
Exit: 0 ok/dry-run, 2 verify failed (rolled back), 3 refused irreversible.
"""
import argparse, hashlib, json, os, shutil, sys, tempfile, time

def _sha(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]

def probe(step):
    """Return list of file states: ok (already desired) / change / create."""
    out = []
    for f in step.get("files", []):
        path = os.path.expanduser(f["path"])
        if not os.path.exists(path):
            out.append({"path": path, "state": "create"})
        elif open(path, encoding="utf-8", errors="replace").read() == f["content"]:
            out.append({"path": path, "state": "ok"})
        else:
            out.append({"path": path, "state": "change"})
    return out

def plan(plan_data):
    steps = []
    for s in plan_data.get("steps", []):
        states = probe(s)
        steps.append({"id": s["id"], "title_fa": s.get("title_fa", s["id"]),
                      "risk": s.get("risk", "low"),
                      "cost_usd_month": s.get("cost_usd_month", 0),
                      "irreversible": bool(s.get("irreversible")),
                      "files": states,
                      "action": "skip (already applied)" if states and
                                all(x["state"] == "ok" for x in states) else "apply"})
    return {"version": "v1", "steps": steps,
            "total_cost_usd_month": sum(s["cost_usd_month"] for s in steps),
            "irreversible_steps": [s["id"] for s in steps if s["irreversible"]]}

def _snapshot(paths, snap_dir):
    os.makedirs(snap_dir, exist_ok=True)
    manifest = {}
    for i, path in enumerate(paths):
        if os.path.exists(path):
            dst = os.path.join(snap_dir, str(i))
            shutil.copy2(path, dst)
            manifest[path] = dst
        else:
            manifest[path] = None
    json.dump(manifest, open(os.path.join(snap_dir, "manifest.json"), "w"))
    return manifest

def _rollback(manifest):
    for path, dst in manifest.items():
        if dst is None:
            if os.path.exists(path):
                os.remove(path)
        else:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            shutil.copy2(dst, path)

def verify(step):
    for path, text in (step.get("verify_contains") or {}).items():
        path = os.path.expanduser(path)
        if not os.path.exists(path) or text not in open(
                path, encoding="utf-8", errors="replace").read():
            return False, f"verify failed: {path} does not contain expected text"
    for f in step.get("files", []):
        path = os.path.expanduser(f["path"])
        if not os.path.exists(path) or open(
                path, encoding="utf-8", errors="replace").read() != f["content"]:
            return False, f"verify failed: {path} content mismatch"
    return True, "ok"

def apply(plan_data, yes_irreversible=False, snap_root=None):
    p = plan(plan_data)
    if p["irreversible_steps"] and not yes_irreversible:
        return {"ok": False, "refused_irreversible": p["irreversible_steps"],
                "plan": p}, 3
    paths = [os.path.expanduser(f["path"])
             for s in plan_data["steps"] for f in s.get("files", [])]
    snap_dir = os.path.join(snap_root or tempfile.gettempdir(),
                            f"grandgetta-snap-{int(time.time())}")
    manifest = _snapshot(sorted(set(paths)), snap_dir)
    applied = []
    for s, ps in zip(plan_data["steps"], p["steps"]):
        if ps["action"].startswith("skip"):
            continue
        for f in s.get("files", []):
            path = os.path.expanduser(f["path"])
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
            tmp = path + ".tmp-grandgetta"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(f["content"])
            os.replace(tmp, path)  # atomic
        applied.append(s["id"])
        ok, why = verify(s)
        if not ok:
            _rollback(manifest)
            return {"ok": False, "failed_step": s["id"], "why": why,
                    "rolled_back": True, "snapshot": snap_dir,
                    "applied_before_failure": applied}, 2
    return {"ok": True, "applied": applied, "snapshot": snap_dir,
            "plan": p}, 0

DEMO = {"steps": [{"id": "demo-config", "title_fa": "کانفیگ نمونه",
                   "risk": "low", "cost_usd_month": 0,
                   "files": [{"path": "/tmp/grandgetta-demo.conf",
                              "content": "# Grandgetta v1 demo\n"}]}]}

def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("plan_file", nargs="?")
    ap.add_argument("--apply", action="store_true",
                    help="actually apply (default: dry-run, changes nothing)")
    ap.add_argument("--yes-irreversible", action="store_true")
    ap.add_argument("--demo", action="store_true")
    a = ap.parse_args(argv)
    data = DEMO if a.demo else json.load(open(a.plan_file, encoding="utf-8"))
    if not a.apply:
        out = plan(data)
        out["dry_run"] = True
        out["note_fa"] = "هیچ تغییری اعمال نشد؛ برای اجرا --apply بزن"
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    out, code = apply(data, yes_irreversible=a.yes_irreversible)
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return code

if __name__ == "__main__":
    sys.exit(main())
