#!/usr/bin/env python3
"""
Grandgetta — create the FULL inbound matrix + first user via the 3x-ui API.
No manual panel clicking. Run on the server as root after install.sh:

    python3 scripts/bootstrap_inbounds.py            # create everything enabled
    python3 scripts/bootstrap_inbounds.py --plan     # dry-run: print plan JSON, change nothing

Matrix (each skipped cleanly if its precondition is missing):
  <Brand>-Reality    VLESS+Reality TCP 443          ⭐ main, fastest
  <Brand>-XHTTP      VLESS+XHTTP+Reality 8443       fallback fingerprint
  <Brand>-Trojan     Trojan+Reality 2053            second fallback
  <Brand>-CDN        VLESS+WS+TLS (needs GAK_DOMAIN) Cloudflare-fronted, IP-block escape
  <Brand>-gRPC       VLESS+gRPC+TLS (needs GAK_DOMAIN) CDN alternative
  <Brand>-Hysteria2  Hysteria2 UDP (GAK_HYSTERIA=1 + UDP + cert/domain)
  <Brand>-SS2022     Shadowsocks-2022               light backup
  <Brand>-Tor-<CC>   VLESS+Reality -> Tor SOCKS     country exit (default US)
  <Brand>-WARP       VLESS+Reality -> WARP SOCKS    IP-change exit
  <Brand>-SOCKS5     SOCKS5 auth (TCP+UDP)          Telegram/games/any app
  <Brand>-HTTPProxy  HTTP/HTTPS proxy auth          browsers/Windows/tools

Tor/WARP routing is applied to the Xray template through the panel API
(outbounds + routing rules merged idempotently) — not left as homework.
If this panel version exposes a different template endpoint, the exact JSON
to apply is printed and the run reports it as NOT applied (never fakes it).

Env: GAK_BRAND, GAK_TOR_COUNTRY, GAK_DOMAIN, GAK_REALITY_DEST, GAK_WARP=1,
     GAK_HYSTERIA=1, GAK_USER_GB, GAK_USER_DAYS, GAK_USER_EMAIL,
     GAK_PROXY=0 to skip SOCKS5/HTTP proxy, GAK_SOCKS_PORT (1080),
     GAK_HTTP_PROXY_PORT (2081), GAK_PROXY_USER / GAK_PROXY_PASS to pin creds
     (otherwise generated; read them back from the panel, never from chat)
Secrets are never printed in full. Idempotent: existing remarks are skipped.
"""
import argparse
import base64
import json
import os
import secrets
import subprocess
import sys
import urllib.request
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import privacy_profile as pp  # noqa: E402
import smart as smart_mod  # noqa: E402

BRAND = os.environ.get("GAK_BRAND", "Gak")
TOR_CC = os.environ.get("GAK_TOR_COUNTRY", "us").upper()
DOMAIN = os.environ.get("GAK_DOMAIN", "").strip()
REALITY_DEST = os.environ.get("GAK_REALITY_DEST", "www.microsoft.com:443")
REALITY_SNI = REALITY_DEST.split(":")[0]
ENV_FILE = os.environ.get("GAK_ENV_FILE", "/etc/x-ui/install-result.env")
USER_EMAIL = os.environ.get("GAK_USER_EMAIL", f"{BRAND.lower()}-user1")
USER_GB = float(os.environ.get("GAK_USER_GB", "0") or 0)
USER_DAYS = int(os.environ.get("GAK_USER_DAYS", "0") or 0)


# ---------------------------------------------------------------- builders
def _sniffing():
    return {"enabled": True, "destOverride": ["http", "tls", "quic"], "metadataOnly": False}


def reality_stream(private_key, public_key, network="tcp", path=None):
    stream = {
        "network": network,
        "security": "reality",
        "realitySettings": {
            "show": False, "dest": REALITY_DEST, "xver": 0,
            "serverNames": [REALITY_SNI], "privateKey": private_key,
            "shortIds": [uuid.uuid4().hex[:8], uuid.uuid4().hex[:16]],
            "settings": {"publicKey": public_key, "fingerprint": "chrome", "spiderX": "/"},
        },
    }
    if network == "tcp":
        stream["tcpSettings"] = {"acceptProxyProtocol": False, "header": {"type": "none"}}
    elif network == "xhttp":
        stream["xhttpSettings"] = {"path": path or "/", "host": "", "mode": "auto"}
    return stream


def tls_stream(network, domain, path="/", service=""):
    stream = {
        "network": network, "security": "tls",
        "tlsSettings": {
            "serverName": domain, "minVersion": "1.2", "maxVersion": "1.3",
            "cipherSuites": "", "rejectUnknownSni": False, "allowInsecure": False,
            "alpn": ["h2", "http/1.1"],
            "settings": {"fingerprint": "chrome"},
            "certificates": [{
                "certificateFile": f"/etc/letsencrypt/live/{domain}/fullchain.pem",
                "keyFile": f"/etc/letsencrypt/live/{domain}/privkey.pem",
            }],
        },
    }
    if network == "ws":
        stream["wsSettings"] = {"acceptProxyProtocol": False, "path": path,
                                "host": domain, "headers": {}}
    elif network == "grpc":
        stream["grpcSettings"] = {"serviceName": service or "gak", "multiMode": False}
    elif network == "xhttp":
        stream["xhttpSettings"] = {"path": path, "host": domain, "mode": "auto"}
    return stream


def vless_settings(client, flow="xtls-rprx-vision"):
    c = dict(client)
    if flow:
        c["flow"] = flow
    return {"clients": [c], "decryption": "none", "fallbacks": []}


def make_client(sub_id):
    expiry = 0
    if USER_DAYS > 0:
        import time
        expiry = int((time.time() + USER_DAYS * 86400) * 1000)
    return {
        "id": str(uuid.uuid4()), "email": USER_EMAIL, "limitIp": 0,
        "totalGB": int(USER_GB * 1024 ** 3) if USER_GB else 0,
        "expiryTime": expiry, "enable": True, "subId": sub_id,
        "tgId": "", "reset": 0,
    }


def inbound_payload(remark, port, protocol, settings, stream, tag):
    return {
        "up": 0, "down": 0, "total": 0, "remark": remark, "enable": True,
        "expiryTime": 0, "listen": "", "port": port, "protocol": protocol,
        "settings": json.dumps(settings),
        "streamSettings": json.dumps(stream),
        "sniffing": json.dumps(_sniffing()),
        "tag": tag,
    }


def build_plan(keys, tor_on, warp_on, sub_id=None, privacy=False):
    """Return list of inbound payloads for everything whose precondition holds.
    Pure function (keys injected) so it is unit-testable offline."""
    sub_id = sub_id or uuid.uuid4().hex[:16]
    client = make_client(sub_id)
    priv, pub = keys["privateKey"], keys["publicKey"]
    plan = []

    def vless(remark, port, stream, tag, flow="xtls-rprx-vision"):
        plan.append(inbound_payload(remark, port, "vless",
                                    vless_settings(client, flow), stream, tag))

    vless(f"{BRAND}-Reality", 443, reality_stream(priv, pub, "tcp"), "inbound-reality")
    vless(f"{BRAND}-XHTTP", 8443, reality_stream(priv, pub, "xhttp", "/xhttp"),
          "inbound-xhttp", flow="")
    # Trojan + Reality
    trojan_client = {"password": secrets.token_urlsafe(24), "email": USER_EMAIL,
                     "limitIp": 0, "totalGB": client["totalGB"],
                     "expiryTime": client["expiryTime"], "enable": True, "subId": sub_id}
    plan.append(inbound_payload(
        f"{BRAND}-Trojan", 2053, "trojan",
        {"clients": [trojan_client], "fallbacks": []},
        reality_stream(priv, pub, "tcp"), "inbound-trojan"))
    # CDN family (needs a domain with a real cert)
    if DOMAIN:
        vless(f"{BRAND}-CDN", 2083, tls_stream("ws", DOMAIN, "/ws"), "inbound-cdn", flow="")
        vless(f"{BRAND}-gRPC", 2087, tls_stream("grpc", DOMAIN), "inbound-grpc", flow="")
    # Hysteria2 (UDP + cert; opt-in because panel support varies by version)
    if os.environ.get("GAK_HYSTERIA") == "1" and DOMAIN:
        hy_client = {"auth": secrets.token_urlsafe(24), "email": USER_EMAIL,
                     "limitIp": 0, "totalGB": client["totalGB"],
                     "expiryTime": client["expiryTime"], "enable": True, "subId": sub_id}
        plan.append(inbound_payload(
            f"{BRAND}-Hysteria2", 443, "hysteria",
            {"version": 2, "clients": [hy_client]},
            {"network": "hysteria", "security": "tls",
             "tlsSettings": tls_stream("ws", DOMAIN)["tlsSettings"],
             "hysteriaSettings": {"version": 2, "udpIdleTimeout": 60,
                                  "masquerade": {"type": "proxy",
                                                 "url": "https://" + REALITY_SNI}}},
            "inbound-hysteria2"))
    # Shadowsocks-2022 light backup
    ss_pw = base64.b64encode(secrets.token_bytes(16)).decode()
    plan.append(inbound_payload(
        f"{BRAND}-SS2022", 8388, "shadowsocks",
        {"method": "2022-blake3-aes-128-gcm", "password": ss_pw, "network": "tcp,udp",
         "clients": [{"method": "2022-blake3-aes-128-gcm",
                      "password": base64.b64encode(secrets.token_bytes(16)).decode(),
                      "email": USER_EMAIL, "limitIp": 0,
                      "totalGB": client["totalGB"], "expiryTime": client["expiryTime"],
                      "enable": True, "subId": sub_id}]},
        {"network": "tcp", "security": "none",
         "tcpSettings": {"acceptProxyProtocol": False, "header": {"type": "none"}}},
        "inbound-ss2022"))
    # Classic authenticated proxies for every app (Telegram SOCKS link,
    # browsers, games, downloaders). NEVER unauthenticated: open proxies
    # get scanned and burn the server IP within hours.
    if os.environ.get("GAK_PROXY", "1") != "0":
        proxy_user = os.environ.get("GAK_PROXY_USER") or f"{BRAND.lower()}proxy"
        proxy_pass = os.environ.get("GAK_PROXY_PASS") or secrets.token_urlsafe(18)
        socks_port = int(os.environ.get("GAK_SOCKS_PORT", "1080"))
        http_port = int(os.environ.get("GAK_HTTP_PROXY_PORT", "2081"))
        plan.append(inbound_payload(
            f"{BRAND}-SOCKS5", socks_port, "socks",
            {"auth": "password", "udp": True, "ip": "127.0.0.1",
             "accounts": [{"user": proxy_user, "pass": proxy_pass}]},
            {"network": "tcp", "security": "none",
             "tcpSettings": {"acceptProxyProtocol": False,
                             "header": {"type": "none"}}},
            "inbound-socks5"))
        plan.append(inbound_payload(
            f"{BRAND}-HTTPProxy", http_port, "http",
            {"allowTransparent": False,
             "accounts": [{"user": proxy_user, "pass": proxy_pass}]},
            {"network": "tcp", "security": "none",
             "tcpSettings": {"acceptProxyProtocol": False,
                             "header": {"type": "none"}}},
            "inbound-http-proxy"))
    # WireGuard (encrypted by design; UDP + keys). Opt-in GAK_WG=1;
    # secret key from env or generated on-server (never printed).
    if os.environ.get("GAK_WG") == "1":
        plan.append(inbound_payload(
            f"{BRAND}-WireGuard", int(os.environ.get("GAK_WG_PORT", "51820")),
            "wireguard",
            {"mtu": 1420,
             "secretKey": os.environ.get("GAK_WG_SECRET_KEY", "<generated-on-server>"),
             "peers": [{"publicKey": "<client-public-key>",
                        "allowedIPs": ["10.66.66.2/32"]}],
             "clients": [{"email": USER_EMAIL, "enable": True, "subId": sub_id}]},
            {"network": "udp", "security": "none"}, "inbound-wireguard"))
    # Exits
    if tor_on:
        vless(f"{BRAND}-Tor-{TOR_CC}", 8444, reality_stream(priv, pub, "tcp"), "inbound-tor")
    if warp_on:
        vless(f"{BRAND}-WARP", 8445, reality_stream(priv, pub, "tcp"), "inbound-warp")
    if privacy:
        # Encrypted inbounds only: plain SOCKS5/HTTP removed (or wrap in TLS
        # outside this matrix); sniffing metadata-only.
        plan, _removed = pp.filter_plan(plan)
        for payload in plan:
            sniff = json.loads(payload["sniffing"])
            sniff.update({"destOverride": ["tls", "quic"], "metadataOnly": True})
            payload["sniffing"] = json.dumps(sniff)
    return plan


def routing_additions(tor_on, warp_on, privacy=False,
                      allow_http_exception=False):
    """Outbounds + rules to merge into the Xray template (idempotent merge)."""
    outbounds, rules = [], []
    if tor_on:
        outbounds.append({"tag": "tor", "protocol": "socks",
                          "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]}})
        rules.append({"type": "field", "inboundTag": ["inbound-tor"], "outboundTag": "tor"})
    if warp_on:
        outbounds.append({"tag": "warp", "protocol": "socks",
                          "settings": {"servers": [{"address": "127.0.0.1", "port": 40000}]}})
        rules.append({"type": "field", "inboundTag": ["inbound-warp"], "outboundTag": "warp"})
    if privacy:
        # Block plain HTTP/80 + plain DNS/53 first (exception only with
        # explicit user warning); private-IP block included there.
        rules = pp.privacy_routing_rules(allow_http_exception) + rules
    else:
        rules.append({"type": "field", "ip": ["geoip:private"], "outboundTag": "blocked"})
    return outbounds, rules


def merge_template(template, outbounds, rules, privacy=False,
                   allow_http_exception=False):
    """Merge into an existing xray template dict without duplicating tags."""
    tpl = json.loads(json.dumps(template)) if template else {}
    tpl.setdefault("outbounds", [{"tag": "direct", "protocol": "freedom"},
                                 {"tag": "blocked", "protocol": "blackhole"}])
    have = {o.get("tag") for o in tpl["outbounds"]}
    for ob in outbounds:
        if ob["tag"] not in have:
            tpl["outbounds"].append(ob)
    tpl.setdefault("routing", {"domainStrategy": "AsIs", "rules": []})
    existing = tpl["routing"].setdefault("rules", [])
    def key(r):
        return json.dumps(r, sort_keys=True)
    seen = {key(r) for r in existing}
    # Exit rules must win over generic rules: prepend new ones, keep order.
    fresh = [r for r in rules if key(r) not in seen]
    tpl["routing"]["rules"] = fresh + existing
    if privacy:
        tpl = pp.apply_privacy_template(tpl, allow_http_exception)
    return tpl


# ---------------------------------------------------------------- panel API
def read_env(path):
    env = {}
    try:
        with open(path) as f:
            for line in f:
                line = line.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    env[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        sys.exit(f"{path} not found — run install.sh first "
                 "(or create an API token in Panel Settings → Security).")
    return env


class Panel:
    def __init__(self, base, token):
        self.base = base.rstrip("/")
        self.token = token

    def call(self, method, path, payload=None, soft=False):
        url = f"{self.base}/panel/api/{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        if data:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read().decode())
        except Exception as e:  # noqa: BLE001
            body = ""
            if hasattr(e, "read"):
                try:
                    body = e.read().decode()[:500]
                except Exception:
                    pass
            if soft:
                return {"success": False, "msg": f"{e} {body}"}
            sys.exit(f"API call failed: {method} {path} -> {e} {body}\n"
                     "Check upstream 3x-ui API docs for this version and adapt.")


def service_active(name):
    return subprocess.run(["systemctl", "is-active", "--quiet", name]).returncode == 0


def apply_routing(panel, tor_on, warp_on, privacy=False,
                  allow_http_exception=False):
    """Try the known template endpoints across panel versions; report honestly."""
    outbounds, rules = routing_additions(tor_on, warp_on, privacy,
                                         allow_http_exception)
    if not outbounds and not privacy:
        return "no exits enabled — routing untouched"
    # Ladder of (get, post) endpoint pairs seen across 3x-ui versions.
    attempts = [
        ("xray/getXrayConfig", "xray/updateXrayConfig"),
        ("setting/getXrayTemplate", "setting/updateXrayTemplate"),
        ("xray", "xray"),
    ]
    for get_path, post_path in attempts:
        got = panel.call("GET", get_path, soft=True)
        obj = got.get("obj") if isinstance(got, dict) else None
        if isinstance(obj, str):
            try:
                obj = json.loads(obj)
            except ValueError:
                obj = None
        if not isinstance(obj, dict):
            continue
        merged = merge_template(obj, outbounds, rules, privacy,
                                allow_http_exception)
        res = panel.call("POST", post_path,
                         {"xrayTemplateConfig": json.dumps(merged)}, soft=True)
        if res.get("success"):
            return f"routing applied via {post_path} (restart Xray to activate)"
    print("\n⚠️ Could not apply Tor/WARP routing via API on this panel version.")
    print("Apply this merge manually in Panel → Xray Configs (or adapt the endpoint):")
    print(json.dumps({"outbounds+": outbounds, "routing.rules+": rules}, indent=2))
    return "routing NOT applied — manual merge printed above"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--plan", action="store_true",
                    help="dry-run: print the inbound plan as JSON, change nothing")
    ap.add_argument("--privacy", action="store_true",
                    help="Privacy profile: encrypted inbounds only, block "
                         "HTTP/80 + plain DNS/53, No-Log, aggregate stats")
    ap.add_argument("--allow-http-exception", action="store_true",
                    help="ONLY after explicit user warning: allow plain HTTP/80")
    ap.add_argument("--ultra", choices=["tor", "two-server"], default=None,
                    help="optional فوق‌امن multi-layer client option (slower)")
    args = ap.parse_args()

    privacy = args.privacy or os.environ.get("GAK_PRIVACY") == "1"
    tor_on = TOR_CC != "OFF" and (args.plan or service_active("tor"))
    warp_on = os.environ.get("GAK_WARP") == "1"

    if args.plan:
        plan = build_plan({"privateKey": "<generated-by-panel>",
                           "publicKey": "<generated-by-panel>"},
                          tor_on, warp_on, sub_id="<sub-id>", privacy=privacy)
        print(json.dumps({"brand": BRAND, "domain": DOMAIN or None,
                          "tor": TOR_CC if tor_on else None, "warp": warp_on,
                          "inbounds": [{"remark": p["remark"], "port": p["port"],
                                        "protocol": p["protocol"], "tag": p["tag"]}
                                       for p in plan],
                          "routing": routing_additions(
                              tor_on, warp_on, privacy,
                              args.allow_http_exception),
                          "privacy": (pp.privacy_summary(
                              args.allow_http_exception, args.ultra)
                              if privacy else None),
                          "signed_version": pp.signed_version(
                              {"inbounds": [p["remark"] for p in plan]}),
                          "smart": smart_mod.decide(
                              {"privacy": privacy, "domain": bool(DOMAIN),
                               "root": True})},
                         indent=2, ensure_ascii=False))
        return

    env = read_env(ENV_FILE)
    port = env.get("XUI_PANEL_PORT", "")
    base_path = env.get("XUI_WEB_BASE_PATH", "/").strip("/")
    token = env.get("XUI_API_TOKEN", "")
    if not token:
        sys.exit("XUI_API_TOKEN missing — create one in Panel Settings → Security → API Token.")
    base = f"http://127.0.0.1:{port}" + (f"/{base_path}" if base_path else "")
    panel = Panel(base, token)

    status = panel.call("GET", "server/status")
    print("Panel API OK:", json.dumps(status.get("obj", {}))[:200])
    existing = panel.call("GET", "inbounds/list").get("obj") or []
    remarks = {i.get("remark") for i in existing}
    print("Existing inbounds:", sorted(r for r in remarks if r) or "none")

    cert = panel.call("GET", "server/getNewX25519Cert").get("obj") or {}
    if not cert.get("privateKey"):
        sys.exit("Could not get Reality x25519 keys from panel API — check endpoint name.")
    plan = build_plan(cert, tor_on, warp_on, privacy=privacy)

    created, skipped, failed = [], [], []
    for payload in plan:
        if payload["remark"] in remarks:
            skipped.append(payload["remark"])
            continue
        res = panel.call("POST", "inbounds/add", payload, soft=True)
        if res.get("success"):
            created.append(payload["remark"])
        else:
            failed.append((payload["remark"], str(res.get("msg", res))[:200]))
    print("Created:", created or "none")
    print("Skipped (already existed):", skipped or "none")
    for name, err in failed:
        print(f"FAILED {name}: {err}  (adapt payload to this panel version, re-run — idempotent)")

    print(apply_routing(panel, tor_on, warp_on, privacy,
                        args.allow_http_exception))
    if privacy:
        print(pp.HONEST_NOTE_FA)
        print("Config fingerprint (show to user):",
              pp.signed_version({"inbounds": [p["remark"] for p in plan]})["config_sha256"])
    print("\nNext: copy user1's subscription link from the panel, test every config "
          "from a real client, verify exit IPs (README §8).")


if __name__ == "__main__":
    main()
