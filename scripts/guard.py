#!/usr/bin/env python3
"""Grandgetta v1 — guard extras, each behind its own toggle.

Leak self-test report, panic kill-switch plan, per-user cap auto-cut,
abuse rate limit, traffic padding profile, SNI rotation, fingerprint
randomisation. Pure decision logic (offline-testable); the caller wires
the verdicts into the panel/core. Nothing here logs user destinations.
"""
import hashlib

FINGERPRINTS = ["chrome", "firefox", "safari", "edge", "ios", "android"]
PADDING = {  # name -> (min_bytes, max_bytes, note_fa)
    "off": (0, 0, "بدون پدینگ"),
    "light": (16, 128, "پدینگ سبک؛ سربار کم"),
    "heavy": (128, 1024, "پدینگ سنگین؛ حجم بیشتر، الگوی ترافیک مبهم‌تر"),
}


def leak_report(obs):
    """obs: {exit_ip, expected_exit_ip, dns_servers:[...], dns_via_tunnel,
    http80_open, webrtc_ip}. Returns checks + verdict; missing data is
    reported as unknown, never as pass."""
    checks = []
    def add(name, ok, detail):
        checks.append({"name": name,
                       "status": "unknown" if ok is None else
                                 "pass" if ok else "leak",
                       "detail": detail})
    add("exit-ip",
        None if not obs.get("exit_ip") or not obs.get("expected_exit_ip")
        else obs["exit_ip"] == obs["expected_exit_ip"],
        f"exit={obs.get('exit_ip')} expected={obs.get('expected_exit_ip')}")
    add("dns", obs.get("dns_via_tunnel"),
        f"resolvers={obs.get('dns_servers') or 'unknown'}")
    add("http80", None if obs.get("http80_open") is None
        else not obs["http80_open"],
        "plain HTTP egress must be blocked in privacy profile")
    add("webrtc", None if not obs.get("webrtc_ip")
        else obs["webrtc_ip"] == obs.get("exit_ip"),
        f"webrtc={obs.get('webrtc_ip') or 'unknown'}")
    leaks = [c["name"] for c in checks if c["status"] == "leak"]
    unknown = [c["name"] for c in checks if c["status"] == "unknown"]
    return {"checks": checks, "leaks": leaks, "unknown": unknown,
            "verdict": "leak" if leaks else
                       "unknown" if unknown else "clean",
            "note_fa": "نامشخص یعنی تست انجام نشده، نه یعنی سالمه."}


def kill_switch_plan(reason="panic"):
    """Panic: stop inbounds, block egress, keep panel reachable only from
    the owner's allowlist. Reversible; data/configs untouched."""
    return {"reason": reason, "steps": [
        {"do": "disable_all_inbounds", "reversible": True},
        {"do": "egress_default_drop_except_panel_allowlist",
         "reversible": True},
        {"do": "rotate_subscription_tokens", "reversible": False,
         "warn_fa": "لینک‌های ساب قبلی باطل می‌شن؛ کاربران لینک جدید می‌گیرن"},
        {"do": "snapshot_config_before_change", "reversible": True}],
        "note_fa": "قطع اضطراری برگشت‌پذیره؛ کانفیگ و کاربرها حذف نمی‌شن."}


def cap_decision(used_gb, cap_gb, warn_at=0.9):
    if not cap_gb:
        return {"action": "none", "why": "no cap"}
    ratio = used_gb / cap_gb
    if ratio >= 1:
        return {"action": "cut", "why": f"{used_gb}/{cap_gb} GB — سقف پر شد"}
    if ratio >= warn_at:
        return {"action": "warn", "why": f"{used_gb}/{cap_gb} GB — نزدیک سقف"}
    return {"action": "none", "why": f"{used_gb}/{cap_gb} GB"}


def rate_decision(conn_per_min, mbps, max_conn=300, max_mbps=0):
    """Abuse guard: connection flood / runaway bandwidth. 0 = unlimited."""
    if max_conn and conn_per_min > max_conn:
        return {"action": "throttle",
                "why": f"{conn_per_min} conn/min > {max_conn}"}
    if max_mbps and mbps > max_mbps:
        return {"action": "throttle", "why": f"{mbps} Mbps > {max_mbps}"}
    return {"action": "none", "why": "within limits"}


def padding_profile(name="light"):
    if name not in PADDING:
        raise ValueError(f"unknown padding: {name}")
    lo, hi, note = PADDING[name]
    return {"name": name, "min_bytes": lo, "max_bytes": hi, "note_fa": note,
            "honest_fa": "پدینگ الگو رو مبهم می‌کنه، ناشناس‌سازی کامل نیست."}


def _pick(seed, items):
    n = int(hashlib.sha256(str(seed).encode()).hexdigest(), 16)
    return items[n % len(items)]


def sni_rotation(pool, seed):
    """Deterministic pick from the owner's SNI pool (stable per user/day,
    rotates when the seed changes). Pool must be real, reachable SNIs."""
    pool = [s for s in pool if s]
    if not pool:
        raise ValueError("empty SNI pool")
    return {"sni": _pick(seed, pool), "pool_size": len(pool)}


def fingerprint(seed, enabled=True):
    if not enabled:
        return {"fingerprint": "chrome", "randomised": False}
    return {"fingerprint": _pick(seed, FINGERPRINTS), "randomised": True}
