# Shared-hosting mode (alwaysdata) — Rust

For a user who has **only shared hosting** (e.g. alwaysdata) and no VPS.

## What runs there
- The Rust core as a **static musl binary** (~1 MB), no root needed.
- Panel status/subscription pages and sub links. (Panel UI in a root install is the original Sanaei 3x-ui UI; shared hosting has no 3x-ui.)
- API: `/grandgetta/api/health`, `/grandgetta/api/configs15`, `/grandgetta/api/toggles`
  (the WSGI entry invokes the binary per request and caches 5 minutes).
- Config generation, intake, smart plan, checker.

## Honest limits
Shared hosting gives **no public port and no long-running process**, so no
proxy core (Xray/sing-box) can run there and there is no VPN exit from the
hosting IP. Traffic must relay through an external server (a free VPS) or a
Cloudflare Worker/CDN front; alwaysdata hosts the panel + subscription only.

## Install on alwaysdata
```bash
cargo build --release --target x86_64-unknown-linux-musl
# upload: binary -> ~/grandgetta/grandgetta
#         ui/subscription.html -> ~/grandgetta/ui/index.html
#         ui/preview.html (admin) -> ~/grandgetta/ui/admin.html
grandgetta shared-hosting          # plan as JSON
grandgetta shared-hosting --wsgi   # WSGI shim to merge into www/app.py
```
Then restart the site in the alwaysdata admin. Live example:
`https://<your-account>.alwaysdata.net/grandgetta`
