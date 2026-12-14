#!/usr/bin/env python3
"""Grandgetta v1 — every feature is a toggle (pure, offline-testable).

One registry for all on/off switches: privacy, HTTP block, encrypted-DNS
only, no-log, ultra multi-layer (Tor / two-server / auto), fail-closed,
health check, core selection, each protocol, and the guard extras
(padding, SNI rotation, fingerprint randomisation, leak self-test,
integrity hash, panic kill-switch, per-user cap, rate limit, encrypted
backup, update rollback, smart mode).

Resolution order: explicit override > per-user override > env > default.
Privacy profile turns its children on by default; each child can still be
switched off individually (that is the point of toggles). Turning privacy
off does not force children off if they were set explicitly.
"""
import os

# name -> (env var, default, kind)   kind: bool | choice:...
REGISTRY = {
    "privacy":            ("GAK_PRIVACY", False, "bool"),
    "block_http":         ("GAK_BLOCK_HTTP", None, "bool"),      # None = follow privacy
    "dns_encrypted_only": ("GAK_DNS_ENCRYPTED_ONLY", None, "bool"),
    "no_log":             ("GAK_NO_LOG", None, "bool"),
    "ultra":              ("GAK_ULTRA", "off", "choice:off,tor,two-server,auto"),
    "ultra_fail_closed":  ("GAK_ULTRA_FAIL_CLOSED", True, "bool"),
    "ultra_healthcheck":  ("GAK_ULTRA_HEALTHCHECK", True, "bool"),
    "core":               ("GAK_CORE", "auto", "choice:auto,sing-box,xray"),
    "smart":              ("GAK_SMART", True, "bool"),
    "padding":            ("GAK_PADDING", False, "bool"),
    "sni_rotation":       ("GAK_SNI_ROTATION", False, "bool"),
    "fingerprint_random": ("GAK_FP_RANDOM", False, "bool"),
    "leak_test":          ("GAK_LEAK_TEST", True, "bool"),
    "integrity_hash":     ("GAK_INTEGRITY_HASH", True, "bool"),
    "kill_switch":        ("GAK_KILL_SWITCH", True, "bool"),
    "per_user_cap":       ("GAK_PER_USER_CAP", True, "bool"),
    "rate_limit":         ("GAK_RATE_LIMIT", True, "bool"),
    "encrypted_backup":   ("GAK_ENCRYPTED_BACKUP", True, "bool"),
    "update_rollback":    ("GAK_UPDATE_ROLLBACK", True, "bool"),
    # IP shield: hide the origin IP so it does not get blocked.
    "cdn_fronting":       ("GAK_CDN_FRONTING", True, "bool"),
    "clean_ip_scan":      ("GAK_CLEAN_IP_SCAN", True, "bool"),
    "fragment":           ("GAK_FRAGMENT", False, "bool"),
    "backup_failover":    ("GAK_BACKUP_FAILOVER", True, "bool"),
    "ip_rotation":        ("GAK_IP_ROTATION", False, "bool"),
}
PROTOCOLS = ["reality", "xhttp", "grpc", "trojan", "ss2022", "hysteria2",
             "wireguard", "tuic", "mtproto", "socks", "http_proxy",
             "cdn", "warp", "tor_exit"]
for _p in PROTOCOLS:
    REGISTRY[f"proto_{_p}"] = (f"GAK_PROTO_{_p.upper()}", True, "bool")
# Plain proxies default off inside privacy (handled in resolve()).

PRIVACY_CHILDREN = ["block_http", "dns_encrypted_only", "no_log"]
TRUE = {"1", "true", "yes", "on", "y"}
FALSE = {"0", "false", "no", "off", "n", ""}


def _parse(name, raw):
    kind = REGISTRY[name][2]
    if kind == "bool":
        if isinstance(raw, bool):
            return raw
        v = str(raw).strip().lower()
        if v in TRUE:
            return True
        if v in FALSE:
            return False
        raise ValueError(f"{name}: not a boolean: {raw!r}")
    choices = kind.split(":", 1)[1].split(",")
    v = str(raw).strip().lower()
    if v not in choices:
        raise ValueError(f"{name}: {raw!r} not in {choices}")
    return v


def resolve(env=None, overrides=None, user_overrides=None):
    """Return the full toggle dict. Unknown keys raise (typos must not
    silently do nothing)."""
    env = os.environ if env is None else env
    overrides = overrides or {}
    user_overrides = user_overrides or {}
    for src in (overrides, user_overrides):
        bad = set(src) - set(REGISTRY)
        if bad:
            raise ValueError(f"unknown toggle(s): {sorted(bad)}")
    out, explicit = {}, set()
    for name, (var, default, _kind) in REGISTRY.items():
        if name in overrides:
            out[name] = _parse(name, overrides[name]); explicit.add(name)
        elif name in user_overrides:
            out[name] = _parse(name, user_overrides[name]); explicit.add(name)
        elif var in env:
            out[name] = _parse(name, env[var]); explicit.add(name)
        else:
            out[name] = default
    for child in PRIVACY_CHILDREN:
        if out[child] is None:
            out[child] = bool(out["privacy"])
    if out["privacy"]:
        for plain in ("proto_socks", "proto_http_proxy"):
            if plain not in explicit:
                out[plain] = False
    if out["ultra"] == "off":
        out["ultra_fail_closed"] = out["ultra_fail_closed"]  # kept, inert
    return out


def env_lines(toggles):
    """Render toggles back to env assignments (for install/panel export)."""
    lines = []
    for name in REGISTRY:
        var = REGISTRY[name][0]
        v = toggles[name]
        lines.append(f"{var}={'1' if v is True else '0' if v is False else v}")
    return lines


LABELS = {  # fa / en / ru for UI + docs
    "privacy": ("پروفایل حریم خصوصی", "Privacy profile", "Профиль приватности"),
    "block_http": ("بلاک HTTP ساده", "Block plain HTTP", "Блокировать обычный HTTP"),
    "dns_encrypted_only": ("DNS فقط رمزنگاری‌شده", "Encrypted DNS only", "Только шифрованный DNS"),
    "no_log": ("بدون لاگ", "No-Log", "Без логов"),
    "ultra": ("فوق‌امن چندلایه", "Ultra multi-layer", "Сверхбезопасный многослойный"),
    "ultra_fail_closed": ("قطع امن هنگام خرابی لایه دوم", "Fail-closed if layer 2 is down", "Блокировка при сбое второго слоя"),
    "ultra_healthcheck": ("چک سلامت و جابه‌جایی خودکار", "Health check + auto-failover", "Проверка здоровья и автовыбор"),
    "core": ("هسته", "Core", "Ядро"),
    "smart": ("حالت هوشمند", "Smart mode", "Умный режим"),
    "padding": ("پدینگ ترافیک", "Traffic padding", "Паддинг трафика"),
    "sni_rotation": ("چرخش SNI", "SNI rotation", "Ротация SNI"),
    "fingerprint_random": ("اثر انگشت تصادفی", "Random fingerprint", "Случайный отпечаток"),
    "leak_test": ("تست نشت", "Leak self-test", "Тест утечек"),
    "integrity_hash": ("هش سلامت کانفیگ", "Config integrity hash", "Хеш целостности конфига"),
    "kill_switch": ("کلید قطع اضطراری", "Panic kill-switch", "Аварийный выключатель"),
    "per_user_cap": ("سقف حجم هر کاربر", "Per-user data cap", "Лимит трафика на пользователя"),
    "rate_limit": ("محدودیت نرخ", "Rate limit", "Ограничение скорости"),
    "encrypted_backup": ("بکاپ رمزنگاری‌شده", "Encrypted backup", "Шифрованный бэкап"),
    "update_rollback": ("بازگشت خودکار آپدیت", "Update auto-rollback", "Автооткат обновления"),
    "cdn_fronting": ("مخفی‌کردن IP پشت CDN", "Hide IP behind CDN", "Скрыть IP за CDN"),
    "clean_ip_scan": ("اسکن IP تمیز کلادفلر", "Clean-IP scan", "Сканирование чистых IP"),
    "fragment": ("فرگمنت ضدفیلتر", "Anti-filter fragment", "Антифильтр-фрагментация"),
    "backup_failover": ("جابه‌جایی خودکار به پشتیبان", "Backup failover", "Автопереход на резерв"),
    "ip_rotation": ("چرخش IP/دامنه", "IP/domain rotation", "Ротация IP/домена"),
}
