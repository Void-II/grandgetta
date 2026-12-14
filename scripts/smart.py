#!/usr/bin/env python3
"""Grandgetta v1 — «خیلی هوشمند»: smart decisions, pure/offline-testable.

decide() fuses intake answers + server probe + checker results into one
prioritized plan: profile, core (sing-box/Xray), features on/off with
reasons, protocol order per carrier, and self-healing actions ranked by
impact. No invented data: unknown inputs stay unknown and produce a
"measure first" action instead of a guess. Fully free, version v1.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from privacy_profile import select_core  # noqa: E402

CARRIER_ORDER = {
    "mokhaberat": ["Reality", "XHTTP", "CDN-WS", "Trojan", "SS2022"],
    "mci": ["Reality", "CDN-WS", "XHTTP", "Hysteria2", "SS2022"],
    "irancell": ["CDN-WS", "Reality", "Hysteria2", "XHTTP", "SS2022"],
    "rightel": ["Reality", "Hysteria2", "CDN-WS", "XHTTP", "SS2022"],
}
DEFAULT_ORDER = ["Reality", "XHTTP", "CDN-WS", "Trojan", "Hysteria2",
                 "SS2022", "WireGuard", "TUIC"]


def protocol_order(carriers=(), udp_ok=True, domain=False, privacy=False):
    order = list(DEFAULT_ORDER)
    for c in carriers or ():
        if c in CARRIER_ORDER:
            head = CARRIER_ORDER[c]
            order = head + [p for p in order if p not in head]
            break
    if not udp_ok:  # NAT/TCP-only: UDP protocols cannot work, say so
        order = [p for p in order if p not in ("Hysteria2", "WireGuard", "TUIC")]
    if not domain:
        order = [p for p in order if p != "CDN-WS"]
    if privacy:  # plain proxies never appear; all listed are encrypted
        order = [p for p in order if p not in ("SOCKS5", "HTTPProxy")]
    return order


def self_heal_actions(checks=(), probe=None, load=None):
    """checks: [{name, ok, detail}] from checker.py. Returns ranked actions
    (impact 1=highest). Recommendations only — execution goes through
    gak_apply.py dry-run/confirm, never blind."""
    probe = probe or {}
    actions = []
    failed = [c for c in checks or () if not c.get("ok")]
    names = " ".join((c.get("name") or "") + (c.get("detail") or "")
                     for c in failed).lower()
    if failed and ("dns" in names or "doh" in names or "dot" in names):
        actions.append({"impact": 1, "action": "dns-fix",
                        "fa": "DNS خرابه: DoH/DoT داخل تونل رو ری‌استارت کن، پورت 53 ساده رو بسته نگه دار، نشت DNS رو با checker دوباره تست کن"})
    if failed and ("reality" in names or "tls" in names or "sni" in names):
        actions.append({"impact": 1, "action": "rotate-sni",
                        "fa": "Reality/TLS رد می‌شه: SNI/dest رو عوض کن، CDN-WS رو جلو بنداز، IP تمیز دوم آماده کن"})
    if failed and ("tor" in names or "warp" in names):
        actions.append({"impact": 3, "action": "exit-restart",
                        "fa": "خروجی Tor/WARP خوابیده: سرویسش رو ری‌استارت کن؛ تا درست شد ترافیک رو مستقیم بفرست، کاربر رو قطع نکن"})
    if len(failed) >= 3:
        actions.append({"impact": 1, "action": "failover",
                        "fa": "چند کانفیگ با هم خرابن: احتمال فیلتر IP/قطعی سرور — بک‌آپ رو روی سرور دوم بالا بیار و لینک اشتراک رو ثابت نگه دار"})
    elif failed:
        actions.append({"impact": 2, "action": "reorder-configs",
                        "fa": "کانفیگ خراب رو ته لیست بفرست و سالم‌ها رو جلو؛ auto url-test کلاینت خودش بهترین رو انتخاب می‌کنه"})
    if load is not None and load > 4:
        actions.append({"impact": 2, "action": "shed-load",
                        "fa": "لود بالاست: Tor/WARP و چکر سنگین رو موقت خاموش کن، سقف کاربر هم‌زمان رو کم کن"})
    ram = probe.get("ram_mb") or 0
    if ram and ram < 700:
        actions.append({"impact": 3, "action": "nano-trim",
                        "fa": "RAM کمه: sing-box به‌جای Xray، لاگ روی RAM با سقف، Tor خاموش مگر لازم"})
    if probe.get("disk_free_mb") and probe["disk_free_mb"] < 1500:
        actions.append({"impact": 2, "action": "disk-trim",
                        "fa": "دیسک پره: لاگ/بک‌آپ قدیمی رو بچرخون، بک‌آپ رو بیرون سرور نگه دار"})
    if not checks:
        actions.append({"impact": 4, "action": "measure-first",
                        "fa": "دادهٔ چکر نداریم: اول checker.py رو از اپراتورهای واقعی اجرا کن، بعد تصمیم بگیر — حدس نمی‌زنیم"})
    return sorted(actions, key=lambda a: a["impact"])


def decide(intake=None, probe=None, checks=(), load=None):
    """One smart plan from whatever is known. intake keys mirror
    intake.recommend inputs; probe keys mirror server_probe.probe()."""
    intake, probe = intake or {}, probe or {}
    ram = intake.get("ram_mb") or probe.get("ram_mb") or 0
    cpu = intake.get("cpu") or probe.get("cpu") or 0
    root = intake.get("root")
    if root is None:
        root = probe.get("access_mode") in ("root", "sudo")
    users = intake.get("users") or 5
    goal = intake.get("goal") or "personal"
    budget = intake.get("budget") or 0
    privacy = bool(intake.get("privacy"))
    domain = bool(intake.get("domain"))
    carriers = intake.get("carriers") or []
    udp_ok = probe.get("udp_ok", True)
    if probe.get("features", {}).get("hysteria2_udp", "").startswith("off"):
        udp_ok = False

    if goal == "selling" or users > 30:
        profile = "selling"
    elif budget >= 10 or intake.get("risk") == "low" and budget > 0:
        profile = "antifilter"
    elif budget > 0:
        profile = "balanced"
    else:
        profile = "economic"
    if privacy:
        profile = "privacy+" + profile

    core = select_core(ram_mb=ram, cpu=cpu, root=root,
                       profile=profile.replace("privacy+", ""),
                       needs_xhttp=profile.endswith("antifilter"))
    features = {
        "tor_exit": "on" if ram >= 1500 else "off (RAM) — فقط اگه لازم شد",
        "warp_exit": "optional" if ram >= 700 else "off (RAM)",
        "hysteria2_wireguard_tuic": "on" if udp_ok else "off (UDP نداری — NAT؟)",
        "cdn_ws": "on" if domain else "needs domain (رایگان: DuckDNS/deSEC)",
        "dns": "DoH/DoT داخل تونل؛ 53 ساده بسته" if privacy else "DoH/DoT + محلی",
        "plain_socks_http": "removed (privacy)" if privacy else "auth-only",
        "block_http_80": privacy,
        "no_log": privacy,
        "checker_minutes": 30 if ram and ram < 700 else 15,
        "backup": "daily, off-server, encrypted",
        "ultra_multilayer": "option only (slower), never default" if privacy else "n/a",
    }
    defaults = {
        "per_user_gb_cap": (round(intake["volume_gb"] / max(users, 1))
                            if intake.get("volume_gb") else None),
        "max_concurrent_hint": max(2, int(cpu * 25)) if cpu else None,
        "log_cap_mb": 20 if ram and ram < 700 else 50,
        "swap_gb": 1 if ram and ram < 1200 and root else 0,
    }
    return {
        "version": "v1", "free_for_all": True, "smart": True,
        "profile": profile, "core": core, "features": features,
        "protocol_order": protocol_order(carriers, udp_ok, domain, privacy),
        "smart_defaults": defaults,
        "self_heal": self_heal_actions(checks, probe, load),
        "unknowns_fa": [x for x, known in (
            ("RAM/CPU سرور نامعلومه — server_probe.py رو اجرا کن", bool(ram)),
            ("تمیزی IP نامعلومه — از اپراتور واقعی تست کن",
             intake.get("clean_ip") is not None),
            ("نتیجهٔ چکر نداریم", bool(checks)),
        ) if not known],
    }
