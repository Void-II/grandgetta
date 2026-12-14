#!/usr/bin/env python3
"""Grandgetta v1 — Privacy profile (pure, offline-testable).

Honest scope: on a single server the root owner inherently sees the user IP,
destination IP/domain, and time/volume. HTTPS *content* stays unreadable;
plain HTTP is readable/tamperable and cannot be auto-encrypted to the origin.
This module therefore: encrypted inbounds only, blocks outbound plain HTTP
(port 80) and plain DNS (port 53), DoH/DoT DNS inside the tunnel, real
No-Log (access log off, aggregate stats only, RAM logs + rotation), a config
fingerprint + signed version shown to the user (tamper-evident), an optional
«فوق‌امن» multi-layer client option (Tor / two-server split trust, slower,
never the default), and core selection (sing-box lightweight default for
nano/no-root on ports >1024; Xray only for hardest anti-filter XHTTP/Reality).

Placeholders (support id, site name/domain, Powered-by display) are
configurable via env and are NOT invented here — the owner has not answered yet.
"""
import hashlib
import hmac
import json
import os

VERSION = "v1"

# Protocols whose wire format is encrypted by design.
ENCRYPTED_PROTOCOLS = {"vless", "trojan", "shadowsocks", "hysteria",
                       "wireguard", "vmess"}
PLAIN_PROTOCOLS = {"socks", "http"}          # removed in privacy profile
ENCRYPTED_SECURITY = {"reality", "tls"}      # stream security values
# shadowsocks-2022 / wireguard encrypt themselves: security "none" is fine.
SELF_ENCRYPTED = {"shadowsocks", "wireguard"}

HONEST_NOTE_FA = (
    "صادقانه: صاحب روت‌دار سرور تک‌سروره ذاتاً IP کاربر، IP/دامنهٔ مقصد و "
    "زمان/حجم ترافیک رو می‌بینه؛ محتوای HTTPS خونده نمی‌شه، ولی HTTP ساده "
    "قابل خوندن و دستکاریه و خودکار تا سایت مقصد رمز نمی‌شه. صاحب روت "
    "می‌تونه بعداً لاگ رو روشن کنه — برای همین هش کانفیگ و نسخهٔ امضاشده "
    "به کاربر نشون داده می‌شه تا دستکاری معلوم بشه."
)


def placeholders():
    """Configurable, never invented: empty until the owner answers."""
    return {
        "support_id": os.environ.get("GAK_SUPPORT_ID", ""),
        "site_name": os.environ.get("GAK_SITE_NAME", ""),
        "site_domain": os.environ.get("GAK_SITE_DOMAIN", ""),
        "powered_by_display_required": os.environ.get(
            "GAK_POWERED_BY_REQUIRED", ""),  # "" = unanswered
        "powered_by": "Powered by Grandgetta",
    }


def is_encrypted_inbound(payload):
    proto = (payload.get("protocol") or "").lower()
    if proto in PLAIN_PROTOCOLS or proto not in ENCRYPTED_PROTOCOLS:
        return False
    if proto in SELF_ENCRYPTED:
        return True
    try:
        stream = json.loads(payload.get("streamSettings") or "{}")
    except ValueError:
        return False
    return (stream.get("security") or "none").lower() in ENCRYPTED_SECURITY


def filter_plan(plan):
    """Privacy profile: keep encrypted inbounds only. Returns (kept, removed)."""
    kept, removed = [], []
    for p in plan:
        (kept if is_encrypted_inbound(p) else removed).append(p)
    return kept, removed


def privacy_routing_rules(allow_http_exception=False):
    """Block outbound plain HTTP + plain DNS. The HTTP exception path exists
    only behind an explicit user warning/choice (allow_http_exception=True
    is set by the caller after showing the warning — never silently)."""
    rules = [
        {"type": "field", "port": "53", "network": "udp,tcp",
         "outboundTag": "blocked", "_why": "plain DNS blocked; DoH/DoT in tunnel only"},
        {"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"},
    ]
    if not allow_http_exception:
        rules.insert(0, {"type": "field", "port": "80", "network": "tcp",
                         "outboundTag": "blocked",
                         "_why": "plain HTTP blocked (readable/tamperable); "
                                 "exception only with explicit user warning"})
    return rules


def xray_dns_config(doh_url="https://1.1.1.1/dns-query"):
    """Encrypted DNS only, resolved inside the tunnel; no plain fallback."""
    return {
        "servers": [{"address": doh_url, "skipFallback": True}],
        "queryStrategy": "UseIP",
        "disableCache": False,
        "disableFallback": True,
        "disableFallbackIfMatch": True,
        "tag": "dns-in",
    }


def xray_log_config():
    """Real No-Log: access log OFF; error log minimal, on RAM (tmpfs) with
    rotation handled by install (logrotate / journald volatile)."""
    return {"access": "none", "error": "/run/grandgetta/xray-error.log",
            "loglevel": "warning", "dnsLog": False}


def xray_stats_config():
    """Aggregate stats only — no per-user counters to profile anyone."""
    return {
        "stats": {},
        "policy": {
            "levels": {"0": {"statsUserUplink": False,
                             "statsUserDownlink": False}},
            "system": {"statsInboundUplink": True,
                       "statsInboundDownlink": True,
                       "statsOutboundUplink": True,
                       "statsOutboundDownlink": True},
        },
    }


def apply_privacy_template(template, allow_http_exception=False):
    """Merge No-Log + encrypted DNS + aggregate stats + block rules into an
    Xray template dict. Idempotent; returns a new dict."""
    tpl = json.loads(json.dumps(template)) if template else {}
    tpl["log"] = xray_log_config()
    tpl["dns"] = xray_dns_config()
    tpl.update(xray_stats_config())
    tpl.setdefault("outbounds", [{"tag": "direct", "protocol": "freedom"},
                                 {"tag": "blocked", "protocol": "blackhole"}])
    if not any(o.get("tag") == "blocked" for o in tpl["outbounds"]):
        tpl["outbounds"].append({"tag": "blocked", "protocol": "blackhole"})
    tpl.setdefault("routing", {"domainStrategy": "AsIs", "rules": []})
    existing = tpl["routing"].setdefault("rules", [])
    seen = {json.dumps(r, sort_keys=True) for r in existing}
    fresh = [r for r in privacy_routing_rules(allow_http_exception)
             if json.dumps(r, sort_keys=True) not in seen]
    tpl["routing"]["rules"] = fresh + existing  # blocks win over generic rules
    return tpl


def config_fingerprint(config):
    """SHA-256 of canonical JSON — shown to the user; any owner-side change
    to the served config changes the hash, so tampering is visible."""
    canon = json.dumps(config, sort_keys=True, ensure_ascii=False,
                       separators=(",", ":")).encode()
    return hashlib.sha256(canon).hexdigest()


def signed_version(config, signing_key=None):
    """Version + fingerprint, HMAC-signed when the owner provides a key
    (env GAK_SIGNING_KEY, never stored in the repo). Without a key the
    fingerprint is still tamper-evident, just not authenticated — said so."""
    fp = config_fingerprint(config)
    key = signing_key if signing_key is not None else os.environ.get(
        "GAK_SIGNING_KEY", "")
    out = {"version": VERSION, "config_sha256": fp,
           "honest_note_fa": HONEST_NOTE_FA, **placeholders()}
    if key:
        out["signature"] = hmac.new(key.encode(), f"{VERSION}:{fp}".encode(),
                                    hashlib.sha256).hexdigest()
        out["signed"] = True
    else:
        out["signature"] = ""
        out["signed"] = False
        out["signing_note_fa"] = ("کلید امضا تنظیم نشده (GAK_SIGNING_KEY): هش "
                                  "دستکاری رو نشون می‌ده ولی احراز هویت نمی‌کنه")
    return out


def select_core(ram_mb=0, cpu=0, root=True, profile="balanced",
                needs_xhttp=False):
    """sing-box = lightweight default (nano / no-root, ports >1024).
    Xray only for hardest anti-filter (XHTTP/Reality) on a capable server."""
    nano = (ram_mb and ram_mb < 1024) or (cpu and cpu < 1)
    if not root or nano:
        return {"core": "sing-box", "port_floor": 1025,
                "why_fa": "سرور nano/بدون روت: sing-box سبک‌تره، پورت بالای 1024، روت لازم نیست"}
    if profile == "antifilter" or needs_xhttp:
        return {"core": "xray", "port_floor": 443,
                "why_fa": "سخت‌ترین ضدفیلتر (XHTTP/Reality): فقط Xray"}
    return {"core": "sing-box", "port_floor": 1025,
            "why_fa": "پیش‌فرض سبک sing-box؛ Xray فقط وقتی ضدفیلتر سخت لازم شد"}


def multilayer_client_option(mode="tor", second_server=None):
    """«فوق‌امن» multi-layer client option — OPTION, not default, slower.
    mode=tor: client chains through Tor so the Grandgetta server sees only
    the user IP + an encrypted blob, not the destination.
    mode=two-server: split trust across two independently-owned servers."""
    if mode == "tor":
        return {
            "option": "ultra", "default": False, "mode": "tor",
            "sing_box_outbound": {"type": "tor", "tag": "ultra-tor",
                                  "detour": "proxy"},
            "why_fa": "سرور Grandgetta فقط IP کاربر و دادهٔ رمز شده می‌بینه، نه مقصد رو",
            "cost_fa": "سرعت کمتر (چندلایه)؛ گزینهٔ اختیاریه، پیش‌فرض نیست",
        }
    if mode == "two-server":
        return {
            "option": "ultra", "default": False, "mode": "two-server",
            "second_server": second_server or "<second-server-config>",
            "sing_box_outbound": {"type": "vless", "tag": "ultra-hop2",
                                  "detour": "proxy"},
            "why_fa": "اعتماد تقسیم می‌شه: سرور اول کاربر رو می‌بینه نه مقصد، سرور دوم مقصد رو می‌بینه نه کاربر",
            "cost_fa": "سرعت کمتر + نیاز به سرور دوم با صاحب متفاوت؛ پیش‌فرض نیست",
        }
    raise ValueError(f"unknown multilayer mode: {mode}")


def privacy_summary(allow_http_exception=False, ultra=None):
    return {
        "profile": "privacy", "version": VERSION, "free_for_all": True,
        "encrypted_inbounds_only": sorted(ENCRYPTED_PROTOCOLS),
        "plain_removed": sorted(PLAIN_PROTOCOLS),
        "block_outbound_http_80": not allow_http_exception,
        "http_exception": ("explicit user warning + choice only"
                           if allow_http_exception else "none"),
        "dns": "DoH/DoT inside tunnel only; plain port 53 blocked",
        "no_log": {"access_log": "off", "stats": "aggregate only",
                   "logs": "RAM (/run) + rotation",
                   "honest": "root owner can re-enable logging; hash+signature expose tampering"},
        "ultra_option": multilayer_client_option(ultra) if ultra else None,
        "honest_note_fa": HONEST_NOTE_FA,
        **placeholders(),
    }
