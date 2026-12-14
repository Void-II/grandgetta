#!/usr/bin/env python3
"""Grandgetta v1 — IP shield: keep the origin IP from being blocked.

Honest model:
- Direct configs contain the server IP. Anyone (censor, carrier, user)
  can see and block it. Reality hides the *protocol*, not the IP.
- CDN fronting (Cloudflare Worker / custom domain on Cloudflare) puts a
  Cloudflare edge IP in client configs; the origin IP never appears.
  The censor sees Cloudflare, Cloudflare sees the origin. A custom
  domain survives better than *.workers.dev, which some carriers slow.
- Clean-IP variants: several Cloudflare edge IPs x TLS ports
  (443/8443/2053/2083/2087), WS-101 verified, so one blocked edge IP
  does not kill the pack. Scan from the user's carrier when possible.
- Fragment + SNI rotation help when SNI-based filtering, not IP
  blocking, is the problem.
- Backup domain/IP failover + rotation: when an IP/domain is burned,
  switch clients via subscription update, never by reinstalling.
Pure/offline-testable; network probes live in checker.py.
"""
import urllib.parse

CDN_PORTS = (443, 8443, 2053, 2083, 2087)
DEFAULT_CLEAN_IPS = ("104.17.148.22", "172.67.74.226", "104.18.32.1",
                     "188.114.96.1", "104.19.16.1", "104.20.8.1",
                     "104.24.1.1", "104.26.1.1")
WARNINGS = {
    "fa": "کانفیگ مستقیم IP سرور را نشان می‌دهد و قابل بلاک است؛ CDN آن را از کاربر و فیلتر مخفی می‌کند ولی کلادفلر IP اصلی را می‌بیند.",
    "en": "Direct configs expose the server IP and can be blocked; CDN hides it from users/censors, but Cloudflare sees the origin.",
    "ru": "Прямые конфиги показывают IP сервера и могут быть заблокированы; CDN скрывает его от пользователей и цензора, но Cloudflare видит origin.",
}

def cdn_configs(uuid, host, clean_ips=DEFAULT_CLEAN_IPS, ports=CDN_PORTS,
                name_prefix="CDN"):
    """VLESS-WS-TLS configs via Cloudflare edge IPs; origin IP absent."""
    out = []
    for i, ip in enumerate(clean_ips, 1):
        port = ports[(i - 1) % len(ports)]
        fp = ("chrome", "firefox", "safari")[(i - 1) % 3]
        out.append(
            "vless://%s@%s:%d?encryption=none&security=tls&sni=%s&fp=%s"
            "&type=ws&host=%s&path=%%2F#" % (uuid, ip, port, host, fp, host)
            + urllib.parse.quote("%s %d | Cloudflare" % (name_prefix, i),
                                 safe=""))
    out.append(
        "vless://%s@%s:443?encryption=none&security=tls&sni=%s&fp=chrome"
        "&type=ws&host=%s&path=%%2F#" % (uuid, host, host, host)
        + urllib.parse.quote("%s | Cloudflare" % name_prefix, safe=""))
    return out

def fragment_params(length="10-20", interval="10-20", packets="tlshello"):
    return {"packets": packets, "length": length, "interval": interval}

def failover_order(candidates, health):
    """Healthy first, fastest first; unknown health last (never fake)."""
    def key(c):
        h = health.get(c) or {}
        return (0 if h.get("ok") else 1 if h.get("ok") is False else 2,
                h.get("ms", 10 ** 9))
    return sorted(candidates, key=key)

def rotation_plan(burned, backups):
    """Subscription-side switch when an IP/domain is burned."""
    fresh = [b for b in backups if b not in burned]
    return {"burned": list(burned), "switch_to": fresh[:1],
            "keep_as_backup": fresh[1:],
            "action": "update subscription configs; do not reinstall"}
