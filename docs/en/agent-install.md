# Grandgetta — Agent install guide

## 0. Instructions to the executing agent — read fully before acting

You are the executing agent (Muse / ChatGPT / Gemini / Cursor / any coding or chat agent).
The user gave you this file (or its GitHub link) and said "install this".
Your job: **build a complete, working, tested proxy/VPN panel on the user's own server** —
not a tutorial. Deliver ready-to-use subscription + MTProto links at the end.

**This project is a fork-based setup of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui)**
(the "Sanaei" panel, GPL-3.0). Do NOT write a panel from scratch and do NOT invent a custom
panel UI. The panel is 3x-ui itself, with the Gak theme layer in `ui/` applied on top (§7).
Everything around it (one-command installer, Tor-US exit, free-domain flow, automation)
is what this repo adds.

### Capability modes — detect yours, tell the user which one you are in
Full adaptation layer: **`docs/en/agent-modifier.md`** (capability self-test,
checkpoint protocol, error-recovery trees). Summary:
- **Mode A — full agent** (SSH + terminal + browser): you connect, install, test live, deliver links.
- **Mode B — terminal, no server access:** checkpoint protocol — one command
  block, exact expected output, user pastes result (secrets redacted).
- **Mode C — browser, no terminal:** you drive web consoles; shell via checkpoints/web terminal.
- **Mode D — chat only:** guided install, step by step; never claim verification you didn't do.
- **Mode E — IDE/code agent:** clone, adapt, `--plan`/`GAK_DRY_RUN=1` first, diffs before applying.
Your mode is your weakest relevant axis. Degrade one mode on failure, say so, continue.

### Ground rules (non-negotiable)
1. **Ask first (§1), build second, verify always (§8).** Short questions, plain language,
   user's language (default Persian), one decision at a time — never a wall of jargon.
2. **Never ask for secrets in chat.** No passwords/private keys/tokens in plain chat.
   Secure credential form if the platform has one; otherwise the user types secrets
   only into the server/browser themselves. If pasted anyway: never repeat it, tell them to rotate.
3. **Automate everything automatable.** The default path is the one-command installer (§3).
   Manual steps are only: providing the server, optional free-domain registration clicks (§5),
   and entering secrets in secure forms. If you find yourself asking the user to click through
   panel menus, stop — use the panel API (§4.3) instead.
4. **Verify with evidence.** "Done" = live test passed (§8): service up, client connects,
   exit IP checked. Never claim success because a script exited 0.
5. **Don't lock the user out.** Back up configs before edits; keep the current SSH session open
   while changing firewall/ports; test a second session; know the provider's web-console path.
6. **Current upstream docs win.** If this file and the official 3x-ui/Xray/Tor docs disagree,
   follow the docs and tell the user what changed.
7. **Progress pings** on long steps; report failures exactly, with the next move.

---

## 1. Question phase — ask ALL before building (user's language,  = recommendation)

**Q1 — Server?** "Do you have a server (VPS)?" Yes → collect IP, SSH port, OS (Ubuntu 22.04/24.04 ),
location, RAM/CPU/disk, and **port situation**: full public IP, or NAT with few forwarded
TCP ports (which ports? UDP forwarded?). Root access?
No → §1.1 helps them pick; user creates/pays themselves.

**Q2 — Purpose?** "1) Telegram only 2) all apps 3) both"

**Q3 — Who uses it?** "Just you, family/friends, or selling?" → default package (GB / days / devices).

**Q4 — Exits / locations?** Explain honestly: "Your server has one IP. Extra exits are:"
-  **Tor exit — USA** (free, auto-installed by §3): "You get a US IP, but it is slow."
  Country is configurable (`GAK_TOR_COUNTRY=us|de|nl|...`).
- **WARP exit** (free): the IP changes, the country is not your choice.
- **Second server** (paid): only real chosen-country full-speed option.
- **CDN fronting** (needs domain §5): hides server IP when it's blocked.

**Q5 — Domain?** "Do you have a domain? It helps for panel HTTPS and a clean subscription link; everything also works without one."
No → offer the free options in §5 (agent suggests, user clicks to register, agent wires DNS via API).

**Q6 — Brand name for configs?** Default `Gak` → configs named `Gak-Reality`, `Gak-Tor-US`, …

**Q7 — Client apps?** Android/iOS/Windows → recommend Hiddify (all), v2rayNG (Android),
Streisand/Happ (iOS). Subscription link works in all; MTProto link opens Telegram directly.

Then show a 5-line build summary and wait for "build / go". If the user already said
"just install it", show the summary with defaults and proceed in the same turn.

### 1.1 No server yet — help them pick (you never pay or sign up as them)
Criteria in plain words + 2–3 concrete current options checked live (never prices from memory):
nearest low-ping country first; 1 vCPU / 1–2 GB RAM / 10–20 GB disk is plenty personal;
must have root SSH, Ubuntu 22.04/24.04, public IPv4, UDP open if Hysteria2/WireGuard wanted.
NAT-only servers work (§3.2) but lose UDP protocols — warn before they buy.
Free tiers: only if truly free — **no card, no fake address/phone, ever**; if a service
demands what the user won't give, drop it and move to the next option.

---

## 2. What gets built (the default stack)

| Piece | What | How |
|---|---|---|
| Panel | 3x-ui (Sanaei fork) + Gak theme | official installer, non-interactive |
| Main config | VLESS + Reality (TCP 443)  | panel API |
| Fallbacks | VLESS+XHTTP+Reality, Trojan+Reality, Shadowsocks-2022 | panel API |
| CDN escape | VLESS+WS+TLS and gRPC+TLS behind Cloudflare (needs domain) | panel API |
| Speed (if UDP) | Hysteria2 (opt-in, needs cert) | panel API |
| Telegram | MTProto FakeTLS (mtg) | systemd service |
| US exit  | Tor client, `ExitNodes {us}`, routing applied via API | auto, §6.1 |
| IP-change exit | Cloudflare WARP (optional), routing applied via API | §6.2 |
| Users | volume / expiry / device limit + subscription link + iOS sub page | panel + `ui/subscription.html` |
| UI | iOS glass theme, ALL panel screens, fa/en/ru/ar/tr/zh, dark/light, RTL/LTR | `ui/` §7 |
| Tuning | BBR + fq, buffers, NTP, swap, fail2ban, firewall, log rotation, backup cron, healthcheck | installer |
Full method matrix incl. national-net reality: `docs/fa/fa/methods-matrix.md`.

---

## 3. One-command install (the automated path)

On the server, as root (Ubuntu/Debian):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/<OWNER>/gak-panel/main/install.sh)
```

Non-interactive with options (all optional, defaults shown):

```bash
GAK_BRAND=Gak GAK_TOR_COUNTRY=us GAK_WARP=1 GAK_MTPROTO=1 GAK_DOMAIN= GAK_REPO=<OWNER>/gak-panel \
  bash <(curl -Ls https://raw.githubusercontent.com/<OWNER>/gak-panel/main/install.sh)
```

Preview first, change nothing: `GAK_DRY_RUN=1 bash install.sh` prints the
full plan (detected OS/arch/RAM/UDP + every step). Supported: Ubuntu/Debian ,
RHEL-family (dnf), Alpine (best-effort); NAT/no-UDP servers detected and
reported, UDP protocols skipped honestly.

What `install.sh` does automatically, in order:
1. Detects OS/arch; updates packages; installs curl/jq/ufw/fail2ban/qrencode.
2. NTP on; BBR+fq sysctl; 1 GB swap if RAM ≤ 1 GB and no swap.
3. Installs 3x-ui via the **official** installer in non-interactive mode
   (`XUI_NONINTERACTIVE=1`), random panel port/path/username/password/API token.
   Reads `/etc/x-ui/install-result.env` (root-only) — never prints secrets to logs.
4. Installs Tor as a **client only**, SOCKS on `127.0.0.1:9050`,
   `ExitNodes {us}` + `StrictNodes 0`, control port with cookie auth (IP rotation).
5. Optional WARP (`GAK_WARP=1`) in SOCKS proxy mode.
6. Firewall: opens only SSH + chosen protocol ports + panel port; re-tests SSH.
7. Writes a summary file `/root/gak-panel-summary.txt` (panel URL, where credentials live,
   next steps) and prints the panel URL + what to do next.
8. Runs `scripts/bootstrap_inbounds.py` (panel API) to create the default inbounds
   and the first user + subscription link — no manual panel clicking.

Idempotency: re-running must not duplicate inbounds or reset credentials; check before creating.
If any step fails, the script stops, says exactly which step and why, and leaves the server
reachable (SSH untouched until firewall step, which is verified before finishing).

### 3.1 Fork note
Until the Gak fork of 3x-ui publishes its own releases, `install.sh` installs upstream
MHSanaei/3x-ui and applies the Gak theme (§7). Set `GAK_FORK_REPO=<owner>/3x-ui` to install
from the fork's releases instead. The fork must stay GPL-3.0 and keep upstream attribution.

### 3.2 NAT servers (single/few forwarded TCP ports)
No UDP → no Hysteria2/WireGuard; say so plainly. Put HAProxy on the public TCP port and
route by SNI: SSH banner → SSH, panel/subscription HTTP → panel, Reality SNI → Reality
inbound, MTProto FakeTLS SNI → mtg. Enable PROXY protocol to Xray inbounds so real client
IPs survive (device counting depends on it). Verify each route from outside before the next.
Keep a known-good HAProxy backup — a bad edit here locks everything including SSH.

---

## 4. Panel configuration (via API, not clicking)

### 4.1 Hardening (immediately after install)
Random port + random web base path + strong generated credentials (installer does this —
verify, never leave defaults). Domain exists → Let's Encrypt cert + panel/subscription HTTPS.
Set timezone, subscription remark template = brand, enable Xray access log + rotation
(device counting), enable subscription service.

### 4.2 Default inbounds (create only what Q2/Q4 selected)
- **VLESS+Reality**  main: TCP 443, flow `xtls-rprx-vision`, camouflage dest/SNI = a real
  fast TLS1.3+HTTP/2 site, tested from the server before committing; fresh x25519 keys + short IDs.
- **Fallback**: Trojan+Reality or VLESS+XHTTP+Reality, different SNI — one fingerprint block
  must not kill everything.
- **Hysteria2** (UDP only): real cert if domain, else self-signed + tell the user what
  `insecure=1` means; masquerade = real site; honest bandwidth hints.
- **Shadowsocks-2022** light backup. **WireGuard** only if asked (UDP, easy to throttle).
- **Tor-US variant**: duplicate of the main inbound routed to the Tor SOCKS outbound (§6.1),
  named `Gak-Tor-US`. Same pattern for WARP.
- Never: plain VMess without TLS, open unauthenticated SOCKS/HTTP proxy.

### 4.3 Panel API automation
All endpoints under `<base-path>/panel/api/`, `Authorization: Bearer <XUI_API_TOKEN>`
(token from `/etc/x-ui/install-result.env`). Useful calls (verify against current upstream
docs before use — endpoints evolve): server status, new x25519 cert, new UUID,
inbounds list/add, clients add, xray config template (outbounds/routing for Tor/WARP).
`scripts/bootstrap_inbounds.py` implements the default flow; adapt it, don't click menus.

### 4.4 Users & subscription
Per person: one client on all inbounds, volume (GB) + expiry (days) + optional IP/device limit.
Deliver the **subscription link** as the main artifact + individual links/QR as backup.
Explain device counting honestly: it's IP-based approximation (mobile IPs change, household
NAT hides devices); behind HAProxy it needs PROXY protocol or it's fiction.
Teach: add/renew/disable user, reset traffic, see online devices — 3 lines each, plain words.

---

## 5. Free domains — agent suggests, user registers, agent wires it up

The agent **cannot** register accounts in the user's name (CAPTCHA/identity/ToS) and must
never invent fake details. The flow is: agent suggests 2–3 options below with one-line
pros/cons → user registers with their own clicks (agent narrates screen-by-screen in Mode A)
→ user gives the DNS API token via secure form → agent sets records + cert automatically.

| Option | What you get | Agent automation |
|---|---|---|
| **DuckDNS** (duckdns.org) | `name.duckdns.org`, free forever | update via token URL — fully automatic |
| **deSEC** (desec.io) | `name.dedyn.io`, free, DNSSEC | REST API with token — fully automatic |
| **sslip.io / nip.io** | `1-2-3-4.sslip.io` resolves to your IP, **no signup at all** | instant; good for quick HTTPS tests |
| **FreeDNS** (afraid.org) | free subdomains on shared domains | manual-ish; dynamic update URL exists |
| **EU.org** | real free domain (`name.eu.org`) | approval can take days/weeks |
| **is-a.dev / js.org** | free subdomain via GitHub PR | for dev sites, not panels |
| **GitHub Student Pack** | free `.me` domain (Namecheap) if student | user claims; agent then uses Cloudflare DNS API |
| **Cloudflare** (free plan) | DNS + CDN for a domain you own | API token → agent manages records + CDN config (§6.3) |

 Freenom is dead — never suggest it. Any "free domain" asking for a card = drop it.
DNS records: `panel`/`sub` A → server IP, proxy OFF (grey) for panel/Reality,
ON (orange) only for the CDN config. Verify resolution before issuing certs.

---

## 6. Exits: USA / different IP / different country

Explain first: "The inbound config lives on your server; the exit can change. Each exit is a separate named config in the subscription." Pattern: duplicate inbound → routing rule → special outbound.

### 6.1 Tor exit — USA by default  (auto-installed)
Tor **client only** (never a relay/exit node unless the user explicitly wants that and
understands abuse complaints). `SocksPort 127.0.0.1:9050`, `ExitNodes {us}`,
`StrictNodes 0` (preference, not a hard pin — hard pinning shrinks the pool and breaks
circuits; if the user insists on strict, warn and set it). Xray outbound `socks → 127.0.0.1:9050`
tag `tor`; routing: inbound `*-tor` → `tor`. Config named `Gak-Tor-US`.
New IP on demand: control-port `NEWNYM` (respect ~10 s rate limit) via `scripts/gakctl.sh tor-new-ip`.
Verify: exit IP is a Tor exit in/near the US, speed measured and reported honestly (often 1–10 Mbps).
Warn: slow; some sites block/CAPTCHA Tor; never banking; not for MTProto/downloads.
Country variants (`Gak-Tor-DE`): separate Tor instance/SOCKS port each, max 2–3.

### 6.2 WARP exit (optional)
WARP in SOCKS proxy mode (doesn't hijack server routing). Outbound tag `warp`, config `Gak-WARP`.
Verify exit is Cloudflare + `warp=on` on the trace endpoint. Country is Cloudflare's choice.

### 6.3 CDN fronting (IP-block escape hatch)
Needs user domain on Cloudflare (free OK), proxied record. Only WS/gRPC/XHTTP pass the CDN —
create VLESS-WS-TLS or gRPC-TLS inbound behind the domain, name `Gak-CDN`.
Warn: Cloudflare sees metadata, can terminate; check current ToS stance, tell the user plainly.

### 6.4 Second server (real second location)
Repeat §3 on server 2, merge both into ONE subscription (external links in panel or merged
subscription file), enable client url-test/lowest-ping auto-select. Only true chosen-country
full-speed option — say the cost plainly.

---

### 6.5 IP/domain blocked — escape ladder (try in order, test each)
1. Change SNI/dest + port. 2. Switch protocol (Reality → XHTTP → Trojan → SS2022).
3. CDN config (WS/gRPC) — hides server IP. 4. New free domain + cert (§5).
5. New IP / second server merged into the same subscription.
6. Client-side fragment/ECH where the app supports it (carrier-dependent, no guarantee).
Tor/WARP change the exit; they do NOT fix inbound blocking.

### 6.6 National internet / international cutoff (national-internet cutoff) — say it plainly
If international connectivity is fully cut, **no protocol reaches a foreign
server** — not Reality, not Tor, not a foreign CDN. Possibly-working, limited
fallbacks (prepare + test them BEFORE a cutoff, as backup configs):
domestic relay/server (only as good as its own uplink), CDN/domestic-whitelisted
fronts (fragile, check ToS), DNS tunneling via dnstt/slipstream (very slow,
text-grade, usually dead in a full cutoff), SNI-whitelist tricks
(carrier-dependent). Never sell/promise around this. Details:
`docs/fa/fa/methods-matrix.md` layer 4.

## 7. UI — iPhone-grade, complete coverage (not a shell)

**Design language:** iOS — SF-like system font stack (zero webfont downloads,
works offline), frosted glass over an animated aurora, iOS system colors,
large-radius cards (22–28px), bottom dock on phones, safe-area insets, 44px
touch targets, dark-first + full light mode.

**Coverage rule:** `ui/gak-theme.css` overrides **every** Ant Design Vue
component the panel can render — layout/sider/header, menus (incl. collapsed
+ submenus), dashboard cards/statistics, inbound & client tables (filters,
sorters, pagination, expanded rows, fixed columns), every form control
(input, select, cascader, tree-select, date/time pickers, switch, checkbox,
radio, segmented, slider, upload, color picker, OTP), modals, drawers,
popovers, tooltips, dropdowns, notifications, alerts, tags/badges, progress,
skeleton/empty/result states, tabs, collapse, steps, timeline, login —
including rarely-used screens. Tokens are CSS variables, so new upstream
screens inherit the look automatically; coverage does not rot.
Optimized: aurora animates transform/opacity only, `backdrop-filter` only on
floating surfaces, `content-visibility` on tables, reduced-motion and
reduced-transparency respected.

**Languages:** `ui/gak-i18n.js` — **Persian / English / Russian** (+ Arabic /
Türkçe / 中文), instant switching, `dir` flips for RTL, persisted choice,
`?lang=ru` deep-link. Covers all Gak surfaces; the panel's own translations
handle panel strings. Set both to the user's language.

**Surfaces shipped:**
- `ui/gak-theme.css` — the complete theme layer (apply: `scripts/apply-theme.sh`
  — fork hook, or nginx `sub_filter` injection with backup + auto-rollback;
  if neither is possible it says so plainly instead of faking "themed").
- `ui/preview.html` — interactive demo of ALL screens (dashboard, configs,
  clients, settings, logs, login) with language + theme switchers and dock.
- `ui/subscription.html` — the end-user page: usage ring, remaining/expiry,
  copy-link, config list with fastest/backup tags, MTProto button, 6 languages.

**Fork path:** in the 3x-ui fork, bake the same tokens into the Vue source so
the theme is built-in; keep every upstream screen/function identical, rebase
on upstream releases. A React rebuild (React Bits/Magic UI/Aceternity) is
only on explicit user order — warn about maintenance cost; default is the
theme layer, which already delivers the look on the real panel.

## 8. Verification checklist — all must pass before "done"

- [ ] SSH works in a fresh session after firewall/port changes.
- [ ] Services active+enabled: panel, Xray, Tor, mtg, HAProxy (as applicable).
- [ ] Listening sockets match the port plan; nothing extra exposed.
- [ ] Panel loads from outside, login works, theme applied, Xray core running.
- [ ] Subscription link HTTP 200, decodes to expected configs with correct names/order.
- [ ] Each config connects from a real client; exit IP = expected (server / Tor-US / WARP).
- [ ] Speed + ping measured per main config, reported as numbers.
- [ ] MTProto link connects in Telegram; ping noted.
- [ ] Tor variant: exit is Tor, country ≈ chosen, speed measured; `tor-new-ip` changes IP.
- [ ] User volume/expiry/limit correct; app shows remaining via subscription.
- [ ] Reboot/restart test: everything returns without manual help (warn before rebooting live).
- [ ] Backups exist; credentials delivered securely; no defaults anywhere.

## 9. Final delivery report (exactly this shape, user's language)
1. What was built (server location, panel, protocols, exits, brand).
2. Your links: subscription (main), MTProto, panel URL. Credentials only via secure channel.
3. How to connect: 3–5 lines per platform the user has; switch location; update subscription.
4. How to manage users: add/renew/disable; where online/usage is seen.
5. Test evidence: per config connected?, exit IP/location, ping, speed — measured, not invented.
6. Honest limits (UDP unavailable, Tor speed, one server = one real location, national-net).
7. Backups + recovery (paths, provider console, what to do if SSH/panel dies).
8. Real next options only (domain+HTTPS, second location, CDN) with one-line cost/benefit.
Then ask: "Are you connected? Which config is fastest?" — job ends when the user confirms from their device.

## 10. Maintenance & troubleshooting
Monthly: check panel/Xray/Tor versions; back up panel DB before upgrades; upgrade one
component at a time; re-run §8. Watchdog: `Restart=always` everywhere + optional health cron
reporting only failures. Rotate logs (full disk = silent death). Weekly encrypted backup of
panel DB + configs to a place the user controls; test restore once.
IP blocked → escape order: switch SNI/dest → fallback protocol → CDN config → new IP/second
server (Tor/WARP exits don't fix inbound blocking). Locked out of SSH → provider console.
Subscription stale → open link, decode, compare, refresh in app. Tor slow/blocked → new
circuit, fewer pinned countries, or direct/WARP for that site.

## Appendix — build order cheat sheet
1. Ask Q1–Q7 → summary → user confirms. 2. Server ready (§1.1/§5 clicks if needed).
3. One command (§3): panel + Tor-US + tuning + firewall + inbounds + first user.
4. Domain + HTTPS if chosen (§5). 5. Theme (§7). 6. Verify (§8). 7. Report (§9).
8. Confirm from user's device. 9. Maintenance notes (§10).

---
*Grandgetta — fork-based on MHSanaei/3x-ui (GPL-3.0). Panel UI © upstream; theme & automation in this repo.*


---

