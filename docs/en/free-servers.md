# Free Servers

Honest list. Free tiers change often; verify before promising.
- Solare: free VPS, daily reward, NAT ports, no UDP forwarding.
- Vertex Nodes: free Amsterdam tier, IPv6-only, needs Cloudflare fronting.
- KataBump: small RAM, renewal every few days.
- switched.cloud: free only for the first days, then daily tokens.
- Oracle / Google / AWS: free tiers exist but require a card.
- Shared hosting: no proxy processes allowed; do not use.

Rules: the user creates accounts themselves. Never sign up, pay, or use
fake details for the user. If a site demands a card and the user said
no card, close that path and pick another.

## Weak / free-server profiles (auto-detected)

Run `grandgetta free-server` (alias of `probe`) — it detects RAM, CPU,
disk, root/sudo/user, NAT ports and prints the profile plus limits.
Simulate before buying: `grandgetta free-server --ram-mb 256 --cpu 1 --disk-mb 500 --root no --ipv6-only --one-port --sleep`.

| Profile | RAM | Workers | Extras |
|---|---|---|---|
| ultra-nano | 128-384 MB | 1 | Rust panel + sing-box only; Tor/WARP/MTProto/DNS off, checker 60 min, log cap 5 MB |
| nano | 384-768 MB (512 MB / 1 core target) | 2 | extras off by default, checker 30 min |
| micro/small/medium | 768 MB+ | up to 4 | optional extras |

Measured panel RSS: about 2.5 MB idle (1 worker, also under a 128 MB
virtual-memory ulimit and pinned to 1 CPU). Binary about 0.81 MB;
binary + UI + config about 1 MB on disk (proxy core binary is extra).
IPv6-only or one-port servers: use Cloudflare fronting/CDN configs.
Sleep/idle servers: cron `@reboot` + 5-minute keepalive, expect cold
starts. Shared hosting that kills long-running processes cannot run a
proxy — subscription page/redirect only.

## No root

```bash
bash install.sh                 # auto-switches to user-space install
# or explicitly:
bash scripts/gak_user_mode.sh install
bash scripts/gak_user_mode.sh start
```

Everything lives in `~/.gak-panel`, ports are above 1024, no systemd is
required (pidfile supervisor; systemd --user if available), and a
sing-box nano template is generated at `~/.gak-panel/etc/sing-box-nano.json`.

## Altare (free plan: 4 GB RAM, 125% CPU, 15 GB disk, 1 server)

Grandgetta runs comfortably on the Altare free plan: the panel uses
about 3.3 MiB RAM, leaving nearly all 4 GB for the VPN engine and
users. Suggested profile: medium, 4 workers, capped logs.

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

Root or no-root is detected automatically. Simulate the profile:
`grandgetta free-server --ram-mb 4096 --cpu 1 --disk-mb 15360`

Full step-by-step tutorial with pictures: [altare.md](altare.md)

## Relay with free sites

Full relay tutorial (CDN, Linux relay, Worker, shared hosting): [relay.md](relay.md)
