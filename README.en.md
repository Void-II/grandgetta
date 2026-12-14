<div align="center">

# Grandgetta

<img src="https://github.com/tastk90.png" alt="Gak" width="180">

**A smart, fully free, multilayer proxy/VPN panel — built by Gak**

[![Version](https://img.shields.io/badge/version-v1-blue)](VERSION)
[![Free](https://img.shields.io/badge/free-for%20everyone-brightgreen)](LICENSE.md)
[![Rust](https://img.shields.io/badge/core-Rust%20%2B%20Python-orange)](rust/)
[![Stars](https://img.shields.io/github/stars/tastk90/grandgetta?style=social)](https://github.com/tastk90/grandgetta/stargazers)

### If Grandgetta helps you, please **Star** this project

**[Star on GitHub](https://github.com/tastk90/grandgetta)** ·
[Intro site](https://tastk90.github.io/grandgetta/) ·
[فارسی](README.fa.md) · [Русский](README.ru.md)

</div>

**Fully free for everyone** — personal and commercial use alike, no paid tier, no per-server fee, no user cap from us. Please keep the Gak credit / “Powered by Grandgetta”.

Grandgetta is a smart, agent-friendly proxy/VPN panel built on the Sanaei 3x-ui fork (GPL-3.0 core; see [LICENSE.md](LICENSE.md)). Version stays **v1** permanently.

## Highlights

- **Smart intake**: budget, country/carrier, users/volume, root access, RAM/CPU, clean IP, domain, personal vs selling, risk → automatic profile (economic / balanced / antifilter / selling / privacy) with estimated monthly cost and budget-cap warnings.
- **Privacy profile**: encrypted inbounds only (Reality/TLS, Shadowsocks 2022, Hysteria2, WireGuard), plain-HTTP egress blocked, encrypted DNS only (DoH/DoT, plain 53 blocked), real no-log (aggregate stats only, RAM logs + rotation), signed config hash so tampering is visible, optional ultra multi-layer mode (Tor / two-server). Honest limits in [docs/PRIVACY-FA.md](docs/PRIVACY-FA.md).
- **Core selection**: sing-box lightweight default for nano/no-root servers (ports >1024), Xray only for the hardest anti-filter profile (XHTTP/Reality); auto-selected by server power.
- **Protocols**: Reality, XHTTP, gRPC, Trojan, Shadowsocks 2022, Hysteria2, WireGuard, TUIC v5 (client export), MTProto, SOCKS5+HTTP proxy, encrypted DNS.
- **Safe apply**: modular idempotent probe → plan → apply → verify → rollback, dry-run by default, snapshot before apply, auto-rollback on verify failure, irreversible steps need explicit confirmation, secrets never in plans/logs.
- **Self-healing**: real checker + autoheal (DNS, SNI rotation, failover, load shedding), encrypted backup + one-command migration.
- **Glass iPhone-style UI**: fa/en/ru/ar/tr/zh, RTL/LTR, dark/light.

## Install

```bash
bash install.sh --dry-run   # show the plan first
bash install.sh             # apply
```

Full configuration reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md) · FAQ (fa): [docs/FAQ-FA.md](docs/FAQ-FA.md) · Risks & solutions: [docs/RISKS-FA.md](docs/RISKS-FA.md)

## Honest notes

- A single-server root owner can see user IP, destination IP/domain, and traffic time/volume; HTTPS content stays unreadable. Plain HTTP is readable/tamperable and cannot be auto-encrypted to the origin — the Privacy profile blocks it.
- During a national-internet cutoff, no config works without an in-country relay; we never fake configs.
- Secrets belong only on your server — never in Git, logs, or chat.

## License

Fully free for everyone. The 3x-ui core is GPL-3.0 (factual attribution in [LICENSE.md](LICENSE.md)).

## Ultra multi-layer + toggles
With `GAK_ULTRA=tor|two-server|auto` traffic chains user → Grandgetta
server (its owner sees only the incoming IP and encrypted data, not the
destination or content) → Tor or a second, differently-owned server →
destination. DNS follows the same chain. Health check + auto-failover
between layer-2 options; fail-closed by default (layer 2 down = blocked,
never a silent direct leak). Honest cost: slower. Per-user switch too.
Every feature is individually toggleable (privacy, HTTP block, encrypted
DNS, no-log, ultra, core auto/sing-box/xray, each protocol, padding, SNI
rotation, random fingerprint, leak self-test, integrity hash, panic
kill-switch, per-user cap, rate limit, encrypted backup, update
rollback) via env/flag/UI switch — full table in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## IP shield — hide the origin IP (fa/en/ru)

| Toggle | Env | Default |
|---|---|---|
| cdn_fronting | GAK_CDN_FRONTING | on |
| clean_ip_scan | GAK_CLEAN_IP_SCAN | on |
| fragment | GAK_FRAGMENT | off |
| backup_failover | GAK_BACKUP_FAILOVER | on |
| ip_rotation | GAK_IP_ROTATION | off |

**فارسی:** کانفیگ مستقیم IP سرور را نشان می‌دهد و فیلتر می‌تواند همان IP را ببندد. راه درست: CDN کلادفلر (Worker یا دامنه اختصاصی روی کلادفلر) جلوی سرور؛ توی کانفیگ کاربر فقط IP کلادفلر هست و IP اصلی هیچ‌جا نیست. چند IP تمیز کلادفلر با پورت‌های 443/8443/2053/2083/2087 بگذار تا بلاک یکی، همه را نخواباند. دامنه اختصاصی از workers.dev پایدارتر است. فرگمنت و چرخش SNI برای فیلتر SNI است، نه بلاک IP. وقتی IP یا دامنه سوخت، با آپدیت ساب به پشتیبان بچرخ؛ سرور را از نو نصب نکن. صادقانه: کلادفلر IP اصلی را می‌بیند.

**English:** Direct configs expose the server IP and a censor can block that IP. Put Cloudflare CDN (Worker or a custom domain on Cloudflare) in front: client configs contain only Cloudflare edge IPs, never the origin. Ship several clean edge IPs across ports 443/8443/2053/2083/2087 so one blocked edge does not kill the pack. A custom domain survives better than workers.dev. Fragment and SNI rotation fight SNI filtering, not IP blocking. When an IP/domain is burned, rotate via subscription update to a backup; never reinstall. Honestly: Cloudflare sees the origin IP.

**Русский:** Прямые конфиги показывают IP сервера, и цензор может заблокировать именно его. Поставьте впереди CDN Cloudflare (Worker или свой домен на Cloudflare): в конфигах клиентов только edge-IP Cloudflare, origin нигде нет. Давайте несколько чистых edge-IP на портах 443/8443/2053/2083/2087, чтобы блокировка одного не убивала весь пакет. Свой домен живёт дольше, чем workers.dev. Фрагментация и ротация SNI — против SNI-фильтрации, а не блокировки IP. Когда IP/домен сгорел, переключайтесь обновлением подписки на резерв; не переустанавливайте сервер. Честно: Cloudflare видит origin IP.

---

 **Star Grandgetta:** https://github.com/tastk90/grandgetta
## Rust core (fast, low RAM)

The panel/agent core is rewritten in **Rust** (`rust/`, zero dependencies,
std only) for speed and low memory. Python stays as a fallback.
Measured: **402 KB binary, ~2.4 MB RAM** serving the panel
(Python intake alone peaks ~16.6 MB).

```bash
cd rust && cargo build --release
./target/release/grandgetta serve --port 8787 --root ../ui
./target/release/grandgetta toggles --json
./target/release/grandgetta intake --budget 0 --users 5 --goal personal
./target/release/grandgetta plan --privacy --ultra auto
./target/release/grandgetta cdn --uuid YOUR_UUID --host cdn.example.com
./target/release/grandgetta check example.com:443
```

Exact guide for simple language models: [docs/AI-GUIDE.md](docs/AI-GUIDE.md). National-net (نت ملی) notes are in the Persian docs.
