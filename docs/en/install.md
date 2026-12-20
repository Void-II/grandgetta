# Install

## Requirements
- Linux server: Ubuntu 22.04/24.04 or Debian recommended.
- RAM: ultra-nano 128-256 MB (panel only), nano 512 MB / 1 core, 1 GB+ comfortable. Disk: ~1 MB for Grandgetta itself, 5 GB+ comfortable with cores/logs.
- Root access for full install; no-root mode uses ports above 1024.
- Public IP, or NAT with forwarded TCP ports. UDP only if forwarded.

## Steps
```bash
git clone https://github.com/tastk90/grandgetta.git
cd grandgetta
bash install.sh --dry-run   # plan only, changes nothing
sudo bash install.sh
```
Read the dry-run plan first. Check profile, ports, domain, Tor country.
After install, credentials are in `/root/gak-panel-summary.txt` (chmod 600).
Never paste that file into chat or Git.

## No-root install (no sudo)
Without root (free server), plain `bash install.sh` switches to the
no-root user-space install by itself; no apt/dnf/apk needed. Or directly:
```bash
bash scripts/gak_user_mode.sh install
bash scripts/gak_user_mode.sh start
bash scripts/gak_user_mode.sh status
bash scripts/gak_user_mode.sh stop
```
One-liner works too (the repo files are fetched under your home):
```bash
curl -fsSL https://raw.githubusercontent.com/tastk90/grandgetta/v1.0.9.6/install.sh | bash
```
Everything lives in `~/.gak-panel` and the panel listens on
`http://127.0.0.1:12053` (change with `GAK_PANEL_PORT`; for an external
bind set `GAK_PANEL_BIND=0.0.0.0` — a login token is then generated in
`~/.gak-panel/etc/panel-token`). All ports are above 1024. The binary is
fetched automatically (prebuilt release asset, else cargo/go build, else
user-space rustup), so no cargo is required. This is a real VPN, not
just a panel: the official sing-box binary is downloaded user-space, a
Reality UUID/keypair is generated (kept across reinstalls), and the
client link lands in `~/.gak-panel/etc/client-link.txt` (Reality port
18443, change with `GAK_REALITY_PORT`; set `GAK_HOST` to your server
IP/domain; skip with `GAK_NO_SINGBOX=1`). Survival: a systemd --user
unit if available, else a cron keepalive (@reboot plus every 5
minutes), else the exact line to add is printed.

Honest limits: no root means no BBR, firewall or fail2ban (kernel/root
features) and no port 443 unless the provider forwards it. Shared web
hosting that kills long-running processes cannot run a proxy at all.

## Variants
```bash
sudo GAK_PRIVACY=1 bash install.sh        # privacy profile
sudo GAK_DOMAIN=example.com bash install.sh
sudo GAK_TOR_COUNTRY=off bash install.sh  # no Tor exit
sudo GAK_WARP=1 bash install.sh
```
Full options: [configuration](../CONFIGURATION.md).

## Verify
```bash
bash scripts/healthcheck.sh
grandgetta checker
curl -s -o /dev/null -w '%{http_code}\n' <SUBSCRIPTION_LINK>   # expect 200
```

## Install counter (opt-in, off by default)
The one-line install (`curl -fsSL grandgetta.xmx.lat/i|bash`) sends
**nothing** by default. If you want to be counted, opt in explicitly:
`curl -fsSL grandgetta.xmx.lat/i | GG_TELEMETRY=1 bash`
That sends one anonymous ping (no body, empty user agent); only a daily
total is kept. `GG_NO_TELEMETRY=1` always wins over opt-in.
