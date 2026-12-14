#!/usr/bin/env python3
"""Grandgetta v1 — ultra multi-layer (فوق‌امن), first-class and toggleable.

Goal: the Grandgetta server owner sees only the user's incoming IP and an
encrypted blob — not the destination, not the content. On a single server
that is impossible (the server itself connects to the destination), so the
traffic chains through a second layer the first owner does not control:

  user -> Grandgetta server (layer 1: sees user IP only)
       -> Tor network  OR  second server, different owner (layer 2)
       -> destination

Modes: tor | two-server | auto (healthiest of the two). Toggleable per
profile and per user. Fail-closed by default: if layer 2 is down, traffic
is blocked instead of silently leaking direct. Health check + failover
pick the working layer-2 option. Cost, said plainly: slower.
"""
MODES = ("off", "tor", "two-server", "auto")
SPEED_NOTE = {
    "fa": "چندلایه کندتره؛ سرعت به لایه دوم بستگی داره. در عوض صاحب سرور اول فقط IP ورودی رو می‌بینه.",
    "en": "Multi-layer is slower; speed depends on layer 2. In return the first server owner sees only the incoming IP.",
    "ru": "Многослойный режим медленнее; скорость зависит от второго слоя. Зато владелец первого сервера видит только входящий IP.",
}
OWNER_SEES = {
    "fa": "صاحب سرور اول: فقط IP کاربر + دادهٔ رمز شده. مقصد و محتوا رو نمی‌بینه.",
    "en": "First server owner: only the user IP + encrypted data. No destination, no content.",
    "ru": "Владелец первого сервера: только IP пользователя и шифрованные данные. Ни назначения, ни содержимого.",
}


def layer2_outbounds(mode, second_server=None):
    """sing-box outbounds for layer 2, each detouring through layer 1
    (tag "proxy"). two-server needs the second server's outbound dict
    (from its own subscription); without it we emit a clear placeholder
    instead of inventing credentials."""
    out = []
    if mode in ("tor", "auto"):
        out.append({"type": "tor", "tag": "ultra-tor", "detour": "proxy"})
    if mode in ("two-server", "auto"):
        hop = dict(second_server) if second_server else {
            "type": "vless", "server": "<second-server-host>",
            "server_port": 443, "uuid": "<second-server-uuid>",
            "tls": {"enabled": True, "server_name": "<second-server-sni>",
                    "reality": {"enabled": True,
                                "public_key": "<second-server-pbk>",
                                "short_id": "<second-server-sid>"}}}
        hop["tag"] = "ultra-hop2"
        hop["detour"] = "proxy"
        out.append(hop)
    return out


def choose_layer2(mode, health=None, fail_closed=True):
    """Health-aware pick. health: {tag: {"ok": bool, "ms": int}}.
    Returns (ordered_tags, blocked). With fail_closed and nothing healthy,
    blocked=True and the only route is "block" — never direct."""
    tags = [o["tag"] for o in layer2_outbounds(mode)]
    health = health or {}
    healthy = [t for t in tags if health.get(t, {}).get("ok", True)]
    healthy.sort(key=lambda t: health.get(t, {}).get("ms", 9999))
    if healthy:
        return healthy, False
    return ([], True) if fail_closed else (tags, False)


def singbox_ultra(mode, second_server=None, fail_closed=True,
                  healthcheck=True, health=None):
    """Outbounds + route patch for a sing-box client config.
    Route final becomes the ultra selector; DNS detours through it too,
    so name resolution also hides the destination from layer 1."""
    if mode == "off":
        return {"outbounds": [], "route_final": None, "dns_detour": None,
                "blocked": False}
    if mode not in MODES:
        raise ValueError(f"unknown ultra mode: {mode}")
    layers = layer2_outbounds(mode, second_server)
    ordered, blocked = choose_layer2(mode, health, fail_closed)
    members = ordered or [o["tag"] for o in layers]
    if fail_closed:
        members = members + ["block"]  # last resort is block, never direct
    outbounds = list(layers)
    if healthcheck and len(layers) > 1:
        outbounds.append({
            "type": "urltest", "tag": "ultra-auto",
            "outbounds": [o["tag"] for o in layers],
            "url": "https://www.gstatic.com/generate_204",
            "interval": "1m", "tolerance": 150,
            "interrupt_exist_connections": False})
        members = ["ultra-auto"] + members
    outbounds.append({
        "type": "selector", "tag": "ultra", "outbounds": members,
        "default": "block" if blocked else members[0],
        "interrupt_exist_connections": True})
    return {"outbounds": outbounds, "route_final": "ultra",
            "dns_detour": "ultra", "blocked": blocked,
            "fail_closed": fail_closed, "mode": mode,
            "speed_note": SPEED_NOTE, "owner_sees": OWNER_SEES}


def xray_ultra(mode, second_server=None, fail_closed=True):
    """Xray flavour: layer-2 outbound chained via dialerProxy to layer 1;
    routing sends everything to it, with blackhole as the fail-closed
    fallback instead of freedom/direct."""
    if mode == "off":
        return {"outbounds": [], "rules": []}
    if mode == "tor":
        l2 = {"tag": "ultra-tor", "protocol": "socks",
              "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]},
              "streamSettings": {"sockopt": {"dialerProxy": "proxy"}}}
    elif mode in ("two-server", "auto"):
        l2 = dict(second_server) if second_server else {
            "tag": "ultra-hop2", "protocol": "vless",
            "settings": {"vnext": [{"address": "<second-server-host>",
                                    "port": 443,
                                    "users": [{"id": "<second-server-uuid>",
                                               "encryption": "none"}]}]}}
        l2.setdefault("tag", "ultra-hop2")
        l2.setdefault("streamSettings", {}).setdefault(
            "sockopt", {})["dialerProxy"] = "proxy"
    else:
        raise ValueError(f"unknown ultra mode: {mode}")
    fallback = "blocked" if fail_closed else "direct"
    return {"outbounds": [l2],
            "rules": [{"type": "field", "network": "tcp,udp",
                       "outboundTag": l2["tag"]}],
            "fallback": fallback, "speed_note": SPEED_NOTE,
            "owner_sees": OWNER_SEES}


def per_user_ultra(user, toggles):
    """Per-user switch wins over the profile switch; both are toggles."""
    mode = user.get("ultra", toggles.get("ultra", "off"))
    if mode not in MODES:
        raise ValueError(f"unknown ultra mode: {mode}")
    return {"user": user.get("name", ""), "ultra": mode,
            "enabled": mode != "off",
            "fail_closed": bool(user.get(
                "ultra_fail_closed", toggles.get("ultra_fail_closed", True)))}
