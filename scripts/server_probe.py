#!/usr/bin/env python3
"""Detect what kind of (free) server this is and how Grandgetta should adapt.

Pure stdlib. Safe to run anywhere: no root, no network by default, no writes
except a bind test on ephemeral ports. Output is JSON (agents) or --fa
(Persian, humans). The point: an agent OR a beginner runs ONE command and
learns the access mode (root / sudo / no-root user / restricted), the size
profile (nano..medium), and exactly which features are on, degraded, or off.
"""
import argparse, json, os, platform, shutil, socket, subprocess, sys

def profile_for(ram_mb, disk_free_mb):
    if ram_mb < 700 or disk_free_mb < 1500: return "nano"
    if ram_mb < 1500: return "micro"
    if ram_mb < 3500: return "small"
    return "medium"

def access_mode(uid, has_sudo, can_bind_low):
    if uid == 0: return "root"
    if has_sudo: return "sudo"
    return "user"  # no root: user-mode (~/.gak-panel, ports >1024)

def feature_matrix(profile, mode, systemd, udp_ok=True):
    rootish = mode in ("root", "sudo")
    nano = profile == "nano"
    f = {
        "panel_3xui":      "on" if rootish else "user-mode (home dir, high port)",
        "reality_tcp":     "on (443)" if (rootish or True) else "on",
        "mtproto":         "on",
        "socks_http_proxy":"on (authenticated)",
        "dns_local":       "off (save RAM)" if nano else "on",
        "dns_doh_dot":     "needs domain+cert; high ports in user-mode",
        "tor_exit":        "off (RAM) — enable only if >=1.5GB" if profile in ("nano","micro") else "on",
        "warp_exit":       "off (RAM)" if nano else "optional",
        "hysteria2_udp":   "on" if udp_ok else "off (no UDP forwarding on this host)",
        "bbr_sysctl":      "on" if rootish else "off (needs root) — not fatal",
        "firewall":        "on" if rootish else "off (needs root) — rely on provider panel + strong auth",
        "fail2ban":        "on" if rootish else "off (needs root) — random panel path + strong password instead",
        "systemd_service": "system" if (systemd and rootish) else ("user (--user)" if systemd else "pidfile supervisor (gak_user_mode.sh)"),
        "swap":            "create 1GB" if (rootish and profile in ("nano","micro")) else ("ask provider / zram" if profile in ("nano","micro") else "not needed"),
        "checker":         "every 30 min" if nano else "every 15 min",
        "log_cap_mb":      20 if nano else (50 if profile == "micro" else 200),
        "backup":          "daily, keep 7, copy OFF-server (free servers die without warning)",
    }
    if not rootish:
        f["ports"] = "all >1024 (e.g. panel 2053, reality 8443, mtproto 8446); 443 only if provider forwards it"
    return f

def _mem_mb():
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal:"): return int(line.split()[1]) // 1024
    except Exception: pass
    return 0

def _bind_ok(port):
    s = socket.socket()
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port)); return True
    except OSError:
        return False
    finally:
        s.close()

def probe(net=False):
    uid = os.getuid() if hasattr(os, "getuid") else -1
    has_sudo = False
    if uid != 0 and shutil.which("sudo"):
        try:
            has_sudo = subprocess.run(["sudo","-n","true"], timeout=5,
                                      capture_output=True).returncode == 0
        except Exception: has_sudo = False
    ram = _mem_mb()
    disk = shutil.disk_usage(os.path.expanduser("~"))
    systemd = os.path.exists("/run/systemd/system")
    container = os.path.exists("/.dockerenv") or "docker" in _read("/proc/1/cgroup") or "kubepods" in _read("/proc/1/cgroup")
    mode = access_mode(uid, has_sudo, _bind_ok(443))
    profile = profile_for(ram, disk.free // (1024*1024))
    osrel = {}
    for line in _read("/etc/os-release").splitlines():
        if "=" in line:
            k, v = line.split("=", 1); osrel[k] = v.strip('"')
    out = {
        "access_mode": mode, "uid": uid, "sudo_passwordless": has_sudo,
        "profile": profile, "ram_mb": ram, "cpu": os.cpu_count(),
        "disk_free_mb": disk.free // (1024*1024),
        "os": osrel.get("PRETTY_NAME", platform.system()),
        "arch": platform.machine(), "systemd": systemd, "container": container,
        "can_bind_443": _bind_ok(443), "can_bind_high_port": _bind_ok(18080),
        "home_writable": os.access(os.path.expanduser("~"), os.W_OK),
        "package_manager": next((m for m in ("apt-get","dnf","apk","yum") if shutil.which(m)), None),
        "features": feature_matrix(profile, mode, systemd),
        "next_step": {
            "root": "bash install.sh (full mode)",
            "sudo": "sudo bash install.sh (full mode)",
            "user": "bash scripts/gak_user_mode.sh init  # no-root mode, see docs/fa/free-servers-full.md",
        }[mode],
        "honest_limits": [
            "Shared web hosting (no long-running processes) cannot run a VPN/proxy at all — only a subscription page/redirect.",
            "NAT free servers usually forward TCP only: no Hysteria2/WireGuard (UDP).",
            "Free servers can be deleted/suspended without warning: off-server backup is mandatory, not optional.",
        ],
    }
    if net:
        out["public_ip"] = _public_ip()
    return out

def _read(p):
    try: return open(p, errors="ignore").read()
    except Exception: return ""

def _public_ip():
    import urllib.request
    for url in ("https://api.ipify.org", "https://ifconfig.me/ip"):
        try: return urllib.request.urlopen(url, timeout=5).read().decode().strip()
        except Exception: continue
    return None

FA = {"root":"روت کامل","sudo":"سودو (روت با sudo)","user":"بدون روت (حالت کاربری)",
      "nano":"خیلی کوچیک","micro":"کوچیک","small":"متوسط","medium":"خوب"}
def render_fa(r):
    lines = [f"🔎 نوع دسترسی: {FA.get(r['access_mode'], r['access_mode'])}",
             f"📦 اندازه سرور: {FA.get(r['profile'], r['profile'])} — رم {r['ram_mb']}MB، دیسک آزاد {r['disk_free_mb']}MB، {r['cpu']} هسته",
             f"🖥 {r['os']} ({r['arch']}) · systemd: {'بله' if r['systemd'] else 'نه'} · کانتینر: {'بله' if r['container'] else 'نه'}",
             "", "قابلیت‌ها در این سرور:"]
    lines += [f"  • {k}: {v}" for k, v in r["features"].items()]
    lines += ["", f"▶️ قدم بعدی: {r['next_step']}", "", "⚠️ واقعیت‌ها:"]
    lines += [f"  • {x}" for x in r["honest_limits"]]
    return "\n".join(lines)

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fa", action="store_true", help="Persian human output")
    ap.add_argument("--net", action="store_true", help="also fetch public IP")
    a = ap.parse_args()
    r = probe(net=a.net)
    print(render_fa(r) if a.fa else json.dumps(r, ensure_ascii=False, indent=2))
