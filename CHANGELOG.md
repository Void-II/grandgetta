# Grandgetta — Changelog
- Auto-switch first: `auto` urltest/url-test group contains ALL 15 configs (CDN/Vision/Direct included), generate_204 every 60s, fastest healthy wins and switches automatically on any network. Admin panel is now distinct and small with live API data; exact DLN Liquid Circle UI has one source (`docs/index.html`), subscription is a tiny loader — HTML duplication removed. Tor Turkey template: ConfluxEnabled 0 (verified live: Conflux kept old NL circuits; fresh circuits exit TR) and real-exit verification required.
- Deep-audit fixes: unknown CLI commands and invalid plan/guard/cdn/intake input now fail with nonzero exit instead of silently succeeding; panel API gained `/api/configs15`, GET/HEAD-only semantics (405 otherwise), `--bind` with a no-login warning, security headers, and mtime-revalidated UI cache (updates no longer need a restart); no-root mode stop actually stops the service (pidfile now holds the real pid), keepalive/torrc paths fixed, panel binds localhost by default; panel docs now describe the exact DLN Liquid Circle UI; broken fa doc link fixed. Regression tests added for all of these.
- Smaller/faster/stronger: mascot 400 KB -> 42 KB (512px WebP), bounded panel queue with load shedding, profile-sized workers (GAK_WORKERS), read/write timeouts, dead code removed. Free-server profiles ultra-nano (128-256 MB) and nano (512 MB/1 core), `grandgetta free-server` auto-detect/simulate, no-root user-space install with cron keepalive and sing-box nano template.
- Python removed entirely: all `scripts/*.py` helpers and Python tests deleted; Rust subcommands are the only helper path (Go panel option remains).

Persian version: [CHANGELOG.fa.md](CHANGELOG.fa.md)

## v1.0.1 — 2026-12-14
- Python helpers ported to Rust: bootstrap/checker/gen/agent/apply/backup/probe/smart/intake-full/privacy/multilayer/ip-shield/guard/fingerprint are now subcommands of the Rust binary (zero dependencies); installer, checker cron and gakctl.sh use Rust; Python was then removed entirely. Helpers measured ~30-55x faster than Python; binary 805 KB, panel RSS ~2.4 MB.
- Rust core optimization: static registry without allocation, panel server with a 4-thread pool and UI file cache, allocation-light JSON output.
- Full language separation: English main page, README.fa_IR.md Persian only, README.ru_RU.md Russian only, docs split into docs/en and docs/fa.
- Dark glass panel UI with light mode, fixed Persian RTL layout, Persian digits, mobile dock and scrollable tables.
- Bug fix: the Grandgetta mascot image is served in the UI (webp + assets path); broken links and mixed-language text fixed.

## v1 — 2026-12-14
- Full Sanaei 3x-ui fork panel: one-command automated install, Reality/XHTTP/Trojan/CDN-WS/gRPC/Hysteria2/SS2022/Tor-US/WARP/MTProto inbounds.
- Encrypted DNS (DoH/DoT/Private DNS), SOCKS5+HTTP, Telegram proxy, real checker + autoheal.
- Complete panel UI and subscription page; Persian/English/Russian (+Arabic/Turkish/Chinese).
- Agent control plane: plan with cost/budget/risk/rollback, health/doctor, modifier for different agents.
- Smart intake (`grandgetta intake-full`): budget/type/carrier questions, economic/balanced/antifilter/selling profile recommendation.
- Risks and solutions everywhere: `docs/en/troubleshooting.md`
- Free servers: nano to medium profiles, root/no-root detection, encrypted backup and migration.
- License: fully free for everyone, personal and commercial (GPL-3.0 core) — `LICENSE.md`
- Brand: Grandgetta, created by Gak (`assets/gak.png`)
- Full intake (country/volume/RAM/CPU/clean IP/risk + approximate cost and budget warnings), modular apply engine `grandgetta apply` (probe, plan, apply, verify, rollback; dry-run by default, idempotent), complete risk checklist, glass UI.
- Privacy profile (`GAK_PRIVACY=1`): encrypted inbounds only, plain HTTP/80 and DNS/53 blocked, DoH/DoT inside the tunnel, real no-log + config hash/signature, optional ultra multilayer, honest doc `docs/en/privacy.md`
- Smart mode (`grandgetta smart`): automatic profile/core, carrier protocol ordering, smart defaults, prioritized self-healing.
- Extra protocols: WireGuard (`GAK_WG=1`) and TUIC v5 in sing-box/Clash client output.
