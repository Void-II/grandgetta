# Grandgetta — Configuration reference

All settings use environment variables (env) or command-line flags. Never put secrets in git, logs or chat; secrets stay only on your server with restricted access (chmod 600).

## Environment variables

| Variable | Purpose | Default |
|---|---|---|
| `GAK_PROFILE` | Profile: `economic` / `balanced` / `antifilter` / `selling` / `privacy` | automatic from intake |
| `GAK_PRIVACY` | `1` = Privacy profile (encrypted inbounds only, plain HTTP/80 and plain DNS blocked, no-log) | off |
| `GAK_DOMAIN` | Panel/subscription domain | — |
| `GAK_SITE_NAME` / `GAK_SITE_DOMAIN` | Display site name and domain (optional) | empty |
| `GAK_SUPPORT_ID` | Support ID shown in the panel (optional) | empty |
| `GAK_POWERED_BY_REQUIRED` | Show "Powered by Grandgetta" | polite request, not required |
| `GAK_BRAND` | Display brand name | Grandgetta |
| `GAK_USER_GB` / `GAK_USER_DAYS` | Default per-user volume and duration | from intake |
| `GAK_BUDGET_MONTHLY_USD` | Monthly budget cap (warn when exceeded) | — |
| `GAK_BUDGET_RAM_MB` / `GAK_BUDGET_TRAFFIC_GB` | RAM/traffic caps for smart selection | — |
| `GAK_DNS` / `GAK_DNS_ADBLOCK` / `GAK_DNS_PUBLIC` | Encrypted DNS DoH/DoT, adblock, public/private | DoH/DoT inside the tunnel |
| `GAK_PROXY` / `GAK_SOCKS_PORT` / `GAK_HTTP_PROXY_PORT` | SOCKS5+HTTP proxy for all apps | — |
| `GAK_PROXY_USER` / `GAK_PROXY_PASS` | Proxy username/password (secret, server only) | — |
| `GAK_MTPROTO` / `GAK_MTG_DOMAIN` / `GAK_MTG_ADTAG` | Telegram MTProto proxy | — |
| `GAK_HYSTERIA` | Hysteria2 (needs UDP) | — |
| `GAK_WG` / `GAK_WG_PORT` / `GAK_WG_SECRET_KEY` | WireGuard (secret key, server only) | off |
| `GAK_CDN` | CDN fronting to escape IP blocking | — |
| `GAK_WARP` | WARP exit | off |
| `GAK_TOR_COUNTRY` / `GAK_TOR_STRICT` | Tor exit country and strict mode | US |
| `GAK_REALITY_DEST` | Reality destination (SNI) | automatic |
| `GAK_SIGNING_KEY` | Config signing key for tamper detection (secret) | no key = signature does not authenticate |
| `GAK_BACKUP_PASSPHRASE` | Encrypted backup passphrase (secret) | — |
| `GAK_DRY_RUN` | `1` = show the plan only, do not apply | off |
| `GAK_BOOTSTRAP` / `GAK_SKIP_PANEL` | Bootstrap inbounds / skip panel | — |
| `GAK_HOME` / `GAK_ENV_FILE` | Install path and env file | — |
| `GAK_REPO` / `GAK_FORK_REPO` | Source/fork repository | — |
| `GAK_USER_EMAIL` | User email for the TLS certificate | — |

## Panel settings page (complete)

The panel settings page covers **everything**: all 39 toggles plus every
non-secret field above (profile, brand, domains, support ID, per-user
defaults, budgets, DNS service/adblock/public, proxy + ports, MTProto
domain, WireGuard port, WARP, Tor country/strict, Reality destination,
panel port, workers). Simple mode shows the essentials; Pro mode shows
all of it, grouped and searchable, in fa/en/ru.

- `GET /api/settings` — current toggles + fields.
- `POST /api/settings` (JSON) — validate and save to `settings.env`
  (mode 600, atomic, partial saves merge). Empty value = unset/auto.
  Unknown keys and secrets are rejected; core/install settings apply
  after a restart or reinstall.
- `POST /api/settings/reset` — delete `settings.env`, back to defaults.
- Secrets (panel token, proxy password, WireGuard key, signing key,
  backup passphrase) are **never** accepted or shown by the settings
  API/UI; set them on the server only. `GAK_SETTINGS_FILE` overrides
  the save path (default: `settings.env` next to the install root).
- CLI: `grandgetta settings` prints the same JSON.

## Important flags

- Install: `install.sh --dry-run` shows the plan first.
- Privacy: `--privacy`; an HTTP exception only with `--allow-http-exception` after an explicit warning.
- Ultra: `--ultra tor` or `--ultra two-server` (optional, slower).
- Smart intake: `grandgetta intake-full` with `--budget --country --carriers --clean-ip --risk --ram-mb --cpu --root --goal`.
- Safe apply: `grandgetta apply` — probe, plan, apply, verify, rollback; dry-run by default, irreversible steps never run without explicit confirmation.

## Profiles

- **economic** — cheapest layout for a small budget.
- **balanced** — speed/stability/cost balance (usual default).
- **antifilter** — hardest protocols (Reality/XHTTP and more) for heavy filtering.
- **selling** — for selling subscriptions: volume/device/IP caps, rate limits, automatic abuse cutoff.
- **privacy** — encrypted inbounds only, plain HTTP and plain DNS egress blocked, real no-log. Honest details: [privacy.md](en/privacy.md)

## Core selection

- **sing-box** — light, default for nano servers and no-root mode (ports above 1024).
- **Xray** — only the hardest anti-filter profile (XHTTP/Reality).
- Selection is automatic from server strength and intake answers; unknowns are never guessed ("measure first").

## Toggles (everything on/off)

Every feature has its own switch: env, flag, UI switch, and for ultra even per user. Precedence: explicit override, user override, env, default. Privacy turns on its children (plain-HTTP block, encrypted DNS, no-log) but each can be turned off separately. Unknown switches error out, never silently pass. Full registry: `grandgetta toggles --json`.

| Toggle | Env | Default | Description |
|---|---|---|---|
| `privacy` | `GAK_PRIVACY` | False | Privacy profile |
| `block_http` | `GAK_BLOCK_HTTP` | follows Privacy | Block plain HTTP |
| `dns_encrypted_only` | `GAK_DNS_ENCRYPTED_ONLY` | follows Privacy | Encrypted DNS only |
| `no_log` | `GAK_NO_LOG` | follows Privacy | No-Log |
| `ultra` | `GAK_ULTRA` | off | Ultra multi-layer |
| `ultra_fail_closed` | `GAK_ULTRA_FAIL_CLOSED` | True | Fail-closed if layer 2 is down |
| `ultra_healthcheck` | `GAK_ULTRA_HEALTHCHECK` | True | Health check + auto-failover |
| `core` | `GAK_CORE` | auto | Core |
| `smart` | `GAK_SMART` | True | Smart mode |
| `padding` | `GAK_PADDING` | False | Traffic padding |
| `sni_rotation` | `GAK_SNI_ROTATION` | False | SNI rotation |
| `fingerprint_random` | `GAK_FP_RANDOM` | False | Random fingerprint |
| `leak_test` | `GAK_LEAK_TEST` | True | Leak self-test |
| `integrity_hash` | `GAK_INTEGRITY_HASH` | True | Config integrity hash |
| `kill_switch` | `GAK_KILL_SWITCH` | True | Panic kill-switch |
| `per_user_cap` | `GAK_PER_USER_CAP` | True | Per-user data cap |
| `rate_limit` | `GAK_RATE_LIMIT` | True | Rate limit |
| `encrypted_backup` | `GAK_ENCRYPTED_BACKUP` | True | Encrypted backup |
| `update_rollback` | `GAK_UPDATE_ROLLBACK` | True | Update auto-rollback |
| `proto_reality` | `GAK_PROTO_REALITY` | True | proto_reality |
| `proto_xhttp` | `GAK_PROTO_XHTTP` | True | proto_xhttp |
| `proto_grpc` | `GAK_PROTO_GRPC` | True | proto_grpc |
| `proto_trojan` | `GAK_PROTO_TROJAN` | True | proto_trojan |
| `proto_ss2022` | `GAK_PROTO_SS2022` | True | proto_ss2022 |
| `proto_hysteria2` | `GAK_PROTO_HYSTERIA2` | True | proto_hysteria2 |
| `proto_wireguard` | `GAK_PROTO_WIREGUARD` | True | proto_wireguard |
| `proto_tuic` | `GAK_PROTO_TUIC` | True | proto_tuic |
| `proto_mtproto` | `GAK_PROTO_MTPROTO` | True | proto_mtproto |
| `proto_socks` | `GAK_PROTO_SOCKS` | True | proto_socks |
| `proto_http_proxy` | `GAK_PROTO_HTTP_PROXY` | True | proto_http_proxy |
| `proto_cdn` | `GAK_PROTO_CDN` | True | proto_cdn |
| `proto_warp` | `GAK_PROTO_WARP` | True | proto_warp |
| `proto_tor_exit` | `GAK_PROTO_TOR_EXIT` | True | proto_tor_exit |
| `proto_stealth` | `GAK_PROTO_STEALTH` | False | WireGuard over WSS/443 (WStunnel), opt-in; needs domain + TLS cert, see `grandgetta stealth` |
| `ipv4_tunnel` | `GAK_IPV4_TUNNEL` | False | IPv4-over-tunnel for IPv6-only nodes: WARP outbound (auto) or NAT64 Jool/Tayga on dual-stack + local Unbound + WireGuard private IPv4 + ip_forward/masquerade, opt-in; needs root, see `grandgetta ipv4-tunnel` and docs/en/ipv4-tunnel.md |
| `ipv4_tunnel_engine` | `GAK_IPV4_TUNNEL_ENGINE` | auto | IPv4 egress engine: auto (= warp, IPv6-only), warp, jool, tayga (NAT64, dual-stack only) |
| `nat64_prefix` | `GAK_NAT64_PREFIX` | 64:ff9b::/96 | NAT64/DNS64 prefix (well-known, or a /96 inside local-use 64:ff9b:1::/48) |
| `ipv6_tunnel` | `GAK_IPV6_TUNNEL` | False | IPv6-over-tunnel for IPv4-only nodes (mirror of ipv4_tunnel): WARP outbound (auto) or 6in4 broker + local Unbound + WireGuard ULA + ip_forward/masquerade, opt-in; needs root, see `grandgetta ipv6-tunnel` and docs/en/ipv6-tunnel.md |
| `ipv6_tunnel_engine` | `GAK_IPV6_TUNNEL_ENGINE` | auto | IPv6 egress engine: auto (= warp, IPv4-only), warp, broker (6in4, public IPv4 + protocol 41) |
| `ipv6_broker_server` | `GAK_IPV6_BROKER_SERVER` | | 6in4 server public IPv4 (broker engine) |
| `ipv6_broker_prefix` | `GAK_IPV6_BROKER_PREFIX` | | Routed global IPv6 prefix /48../64 (broker engine) |

Protocols have separate switches too: `GAK_PROTO_REALITY`, `GAK_PROTO_XHTTP`, `GAK_PROTO_GRPC`, `GAK_PROTO_TROJAN`, `GAK_PROTO_SS2022`, `GAK_PROTO_HYSTERIA2`, `GAK_PROTO_WIREGUARD`, `GAK_PROTO_TUIC`, `GAK_PROTO_MTPROTO`, `GAK_PROTO_SOCKS`, `GAK_PROTO_HTTP_PROXY`, `GAK_PROTO_CDN`, `GAK_PROTO_WARP`, `GAK_PROTO_TOR_EXIT` (default on; plain SOCKS/HTTP default off inside Privacy).

### Ultra multilayer (`GAK_ULTRA=off|tor|two-server|auto`)
User, then the Grandgetta server (layer 1: its owner sees only the incoming IP and encrypted data, not destination or content), then Tor or a second server with a different owner (layer 2), then the destination. `auto` picks the healthiest/fastest second layer with health checks and fails over. `GAK_ULTRA_FAIL_CLOSED=1` (default): if layer 2 dies, traffic is blocked, never leaked direct. Honest cost: slower. Per-user configurable. Implementation: `grandgetta multilayer`; extra guards (leak test, panic kill-switch, per-user cap, rate limit, padding, SNI rotation, random fingerprint): `grandgetta guard`.
