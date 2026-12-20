<div align="center">

# Grandgetta

<img src="assets/grandgetta.webp" alt="Grandgetta" width="220">

**A smart, fully free, multilayer proxy/VPN panel — built by Gak**

[![Version](https://img.shields.io/badge/version-v1.0.9.7-blue)](VERSION)
[![Free](https://img.shields.io/badge/free-for%20everyone-brightgreen)](LICENSE.md)
[![Rust](https://img.shields.io/badge/core-Rust-orange)](rust/)
[![Stars](https://img.shields.io/github/stars/tastk90/grandgetta?style=social)](https://github.com/tastk90/grandgetta/stargazers)

[Star on GitHub](https://github.com/tastk90/grandgetta) ·
[Intro site](https://grandgetta.xmx.lat/) ·
[Persian](README.fa_IR.md) · [Russian](README.ru_RU.md)

</div>

![Grandgetta dashboard](assets/screenshot.svg)

**Fully free for everyone** — personal and commercial use alike, no paid tier, no per-server fee, no user cap from us. Please keep the Gak credit / “Powered by Grandgetta”.

Grandgetta is a smart, lightweight, AI-friendly (rule-based, not autonomous) management layer for proxy/VPN servers — built for weak and no-root servers first. Today it runs its own Rust core panel; the long-term goal is managing other panels (3x-ui, Marzban, Hiddify) from one place instead of only competing as another panel (see ROADMAP.md — that part is future, not current). It is fully free forever, including commercial use: no paid tier, no per-server fee, no user cap with its own Rust core. The standalone Rust panel includes a Persian subscription page and server dashboard. The optional root installer can set up the GPL-3.0 3x-ui core underneath; see [LICENSE.md](LICENSE.md). Current stable version: **v1.0.9.7** (see [CHANGELOG.md](CHANGELOG.md) and [Releases](https://github.com/tastk90/grandgetta/releases)).

## Highlights

- **Smart intake**: budget, country/carrier, users/volume, root access, RAM/CPU, clean IP, domain, personal vs selling, risk → automatic profile (economic / balanced / antifilter / selling / privacy) with estimated monthly cost and budget-cap warnings.
- **Privacy profile**: encrypted inbounds only (Reality/TLS, Shadowsocks 2022, Hysteria2, WireGuard), plain-HTTP egress blocked, encrypted DNS only (DoH/DoT, plain 53 blocked), no-log by default (aggregate stats only, RAM logs + rotation; a root owner can re-enable logging), signed config hash so tampering is visible, optional ultra multi-layer mode (Tor / two-server). Honest limits in [docs/en/privacy.md](docs/en/privacy.md).
- **Core selection**: sing-box lightweight default for nano/no-root servers (ports >1024), Xray only for the hardest anti-filter profile (XHTTP/Reality); auto-selected by server power.
- **Protocols**: Reality, XHTTP, gRPC, Trojan, Shadowsocks 2022, Hysteria2, WireGuard, TUIC v5 (client export), MTProto, SOCKS5+HTTP proxy, encrypted DNS.
- **Safe apply**: modular idempotent probe → plan → apply → verify → rollback, dry-run by default, snapshot before apply, auto-rollback on verify failure, irreversible steps need explicit confirmation, secrets never in plans/logs.
- **Self-healing**: real checker + autoheal (DNS, SNI rotation, failover, load shedding), encrypted backup + one-command migration.
- **Standalone Rust panel** with a responsive Persian subscription page, route search, protocol filters, and a live server dashboard. Root installations use the original Sanaei 3x-ui UI.

## Documentation

Categorized docs: [docs/README.md](docs/README.md) — install, panel, profiles, protocols, privacy, multilayer, IP shield, toggles, free servers, troubleshooting, agent guide.

## Install

```bash
curl -fsSL grandgetta.xmx.lat/i|bash   # one command; root/no-root auto-detected
```

Full configuration reference: [docs/CONFIGURATION.md](docs/CONFIGURATION.md) · FAQ (fa): [docs/en/troubleshooting.md](docs/en/troubleshooting.md) · Risks & solutions: [docs/en/troubleshooting.md](docs/en/troubleshooting.md)

## Honest notes

- A single-server root owner can see user IP, destination IP/domain, and traffic time/volume; HTTPS content stays unreadable. Plain HTTP is readable/tamperable and cannot be auto-encrypted to the origin — the Privacy profile blocks it.
- During a national-internet cutoff, no config works without an in-country relay; we never fake configs.
- Secrets belong only on your server — never in Git, logs, or chat.

## License

Fully free for everyone, personal and commercial alike. Grandgetta is licensed **GPL-3.0-or-later** ([LICENSE](LICENSE)); third-party components (3x-ui, Xray, sing-box, Tor, mtg, dnsproxy) keep their own licenses — see [LICENSE.md](LICENSE.md).

## Ultra multi-layer + toggles
With `GAK_ULTRA=tor|two-server|auto` traffic chains user → Grandgetta
server (its owner sees the incoming IP, timing/volume and encrypted
data; the destination is visible to the exit layer, not this server,
and HTTPS content stays unreadable — a root owner can still re-enable
logging, which the config hash/signature is there to expose) → Tor or a second, differently-owned server →
destination. DNS follows the same chain. Health check + auto-failover
between layer-2 options. Fail-closed behavior is a design goal, not yet
proven by tunnel tests — do not rely on it as a kill-switch guarantee.
Honest cost: slower. Per-user switch too.
Every feature is individually toggleable (privacy, HTTP block, encrypted
DNS, no-log, ultra, core auto/sing-box/xray, each protocol, padding, SNI
rotation, random fingerprint, leak self-test, integrity hash, panic
kill-switch (in development, not yet tunnel-test proven), per-user cap,
rate limit, encrypted backup, update
rollback) via env/flag/UI switch — full table in
[docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## IP shield — hide the origin IP

| Toggle | Env | Default |
|---|---|---|
| cdn_fronting | GAK_CDN_FRONTING | on |
| clean_ip_scan | GAK_CLEAN_IP_SCAN | on |
| fragment | GAK_FRAGMENT | off |
| backup_failover | GAK_BACKUP_FAILOVER | on |
| ip_rotation | GAK_IP_ROTATION | off |

Direct configs expose the server IP and a censor can block that IP. Put Cloudflare CDN (Worker or a custom domain on Cloudflare) in front: client configs contain only Cloudflare edge IPs, never the origin. Ship several clean edge IPs across ports 443/8443/2053/2083/2087 so one blocked edge does not kill the pack. A custom domain survives better than workers.dev. Fragment and SNI rotation fight SNI filtering, not IP blocking. When an IP/domain is burned, rotate via subscription update to a backup; never reinstall. Honestly: Cloudflare sees the origin IP.

---

 **Star Grandgetta:** https://github.com/tastk90/grandgetta
## Rust core (fast, low RAM)

The panel/agent core **and all helper scripts** are rewritten in **Rust**
(`rust/`, zero dependencies, std only) for speed and low memory. The Rust
binary is the default path everywhere (installer, cron checker, `gakctl.sh`);
Python was removed from the repo entirely.
Measured: **1.44 MiB binary (x86_64; 1.26–1.56 MiB across builds), panel idle RSS 3.19–3.35 MiB**; helpers vs Python on the
same machine: `bootstrap --plan` 2.2 ms vs 101 ms, `probe` 3.7 ms vs 65 ms,
`intake-full` 1.9 ms vs 57 ms (~30-55x faster, no interpreter startup).
TLS handshakes and tar.gz/AES use system `openssl`/`tar` when present
everything else is native.

```bash
cd rust && cargo build --release
./target/release/grandgetta serve --port 8787 --root ../ui
./target/release/grandgetta toggles --json
./target/release/grandgetta intake --budget 0 --users 5 --goal personal
./target/release/grandgetta plan --privacy --ultra auto
./target/release/grandgetta cdn --uuid YOUR_UUID --host cdn.example.com
./target/release/grandgetta check example.com:443
./target/release/grandgetta bootstrap --plan        # inbound matrix (dry-run)
./target/release/grandgetta checker --sub-file links.txt --json
./target/release/grandgetta gen --sub-file links.txt --out-dir out/
./target/release/grandgetta agent plan install
./target/release/grandgetta backup create --encrypt
./target/release/grandgetta probe                   # free-server profile
```

Exact guide for simple language models: [docs/AI-GUIDE.md](docs/AI-GUIDE.md). National-network notes are in the Persian docs.

## Documentation

- [Configuration reference](docs/CONFIGURATION.md)
- [Exact guide for simple language models and beginners](docs/AI-GUIDE.md)
- [Intro site](https://grandgetta.xmx.lat/) (GitHub Pages, `site/`, custom domain grandgetta.xmx.lat)
- [Changelog](CHANGELOG.md) · [Releases](https://github.com/tastk90/grandgetta/releases)
- [Contributing](CONTRIBUTING.md) · [License](LICENSE.md)

## Brand story

The name Grandgetta is inspired by Grundgetta, the grumpy guardian
character from Sesame Street / the Muppets, with the spelling changed.
Our Grandgetta is a grumpy guardian for your server: suspicious of
every open port, unimpressed by weak passwords, and happiest when
everything is encrypted, backed up and boring. The mascot artwork in
this repository is original and independent. Grandgetta is not
affiliated with, endorsed by, or connected to Sesame Workshop, the
Muppets, or any of their owners, and no trademark is claimed over
their names or characters.

## Contributors

Every contributor is credited here and in release notes. See [CONTRIBUTING.md](CONTRIBUTING.md) to join — code, docs, translations and testing all count.

## Why / Story / Philosophy

Control the chaos. Built for weak servers. Ready for hard networks.
Grandgetta is the grumpy guardian for your server — guardian,
strategist, rebel — fully free forever, fail-closed over false
confidence, honest about what is verified and what is not.
Full story, seven principles and enemies (Bloat, Fog, Leak, Break,
Noise): [docs/BRAND.md](docs/BRAND.md). v1.0.9.7 is the current stable release (see CHANGELOG.md).
