# Complete tutorial: free Altare server + install Grandgetta

Written for total beginners. Follow it step by step; at the end you have a
real free Linux server with Grandgetta installed on it.
Every command is in a code block — hit GitHub's copy button and paste.

## What you get (exact free-plan profile)

![Real Altare pricing page; first column Always Free with 4 GB memory, 125% CPU, 15 GB disk, 1 server](images/altare/pricing-real.svg)

*Real screenshot of Altare pricing, 19 Dec 2026; the free plan is the first column.*

| Item | Always Free |
|---|---|
| Price | $0, no card |
| Memory | 4 GB (4096 MiB) |
| CPU | 125% (1.25 shared cores) |
| Disk | 15 GB |
| Server slots | 1 server (give it the whole pool) |
| Locations | All standard locations |
| U3 storage | 10 GB, 5 buckets |
| KV | 1 GB, 3M reads/month |

Pricing: https://altare.gg/en/pricing

The Grandgetta panel uses ~3.3 MiB RAM, so almost all of the 4 GB
stays free for the VPN engine and your users.

> Honest note: Altare's dedicated VPS is paid; the free option is the
> **Ubuntu Sandbox** — real Linux with root SSH inside the free slot.
> Traffic: Altare states no volume cap for servers and free egress;
> the real cap is only known by testing, it is not proven unlimited.

## Step 1: Sign up

![Real Altare login page; Continue with Google and Continue with Discord buttons, email/password form, Create one link](images/altare/console-login-real.svg)

*Real screenshot of the console login; no account yet, click **Create one**.*

1. Go to https://console.altare.gg
2. No account? Click **Create one** and sign up with email + password
   (or Continue with Google / Discord).
3. Verify your email (link in your inbox).
4. Sign in; you see the Default team on the Always Free plan.

## Step 2: Link Discord

Altare requires a linked Discord account to start the server:
click **Link Discord** in the console, sign in to Discord, approve.
No Discord account? Create one free at discord.com. No fake details.

## Step 3: Mobile verification (free-hosting lock)

![Step illustration: scan the QR, install the Altare app, tap Link this phone](images/altare/step2-mobile-verify.svg)

Free hosting stays locked until your phone is linked:

1. Go to https://console.altare.gg/verify-phone
2. Scan the QR code with your phone.
3. Download and install the Altare app from that page.
4. Sign in in the app and tap **Link this phone**.
5. Back in the console, refresh Apps; **+ Create app** becomes active.

Do not delete the app; verification is tied to it and deleting it may
re-lock hosting. (A paid plan also unlocks it, but needs a card.)

## Step 4: Create the server (Ubuntu Sandbox)

![Step illustration: Apps, Create app, choose Ubuntu 24.04 Sandbox, full free resources](images/altare/step3-create-sandbox.svg)

1. In the console: **Apps → + Create app**
2. Choose **Ubuntu 24.04 Sandbox** (real Linux, root SSH).
3. Name it, for example:

```text
grandgetta
```

4. Location: keep the best available. If it is full
   ("No node in this region can fit"), pick another location.
5. Set resources exactly to the free ceiling:

```text
Memory: 4 GiB
CPU: 125%
Disk: 15 GiB
```

## Step 5: SSH key (instead of a root password)

![Step illustration: create a key on your computer and paste the public key into the Altare form](images/altare/step4-ssh-key.svg)

The form asks for a root password or an SSH key. The key is safer.
On your computer (Linux/macOS terminal, or Windows PowerShell):

```bash
ssh-keygen -t ed25519
```

Then print and copy the **public** key:

```bash
cat ~/.ssh/id_ed25519.pub
```

The output is one line starting with `ssh-ed25519`; paste that line
into the Altare form. No root password needed.
**Never paste the private key** (`id_ed25519` without `.pub`) anywhere.

Click **Create** and wait for installation. If starting asks to
**Link Discord**, do step 2 and press **Start** again.
Take the SSH host and port from the server page in the console.

## Step 6: Connect to the server

Replace with your own host and port from the console:

```bash
ssh root@your-server-host -p port
```

The command looks like this example:

```bash
ssh root@cz-prg01.altare.global -p 25145
```

First time it asks to trust the key; type `yes` and Enter.

## Step 7: Install Grandgetta (one command)

![Real Grandgetta English site with the one-line install command in the page terminal](images/altare/grandgetta-site-real.svg)

*Real screenshot of the Grandgetta site; the install command is the one shown.*

Inside the server, run this one command:

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

That's it. The installer auto-detects root/no-root and architecture,
verifies the checksum, and prints the panel URL at the end.
Open the panel, answer the goal question, and create users.

Site: https://grandgetta.xmx.lat (Iran) —
https://grandgetta.pages.dev (global mirror).

> The Altare sandbox has no systemd and inbound ports come from
> allocations; if the panel does not open from outside, add an
> allocation under Network in the console, or use an SSH tunnel:

```bash
ssh -L 12053:127.0.0.1:12053 root@your-server-host -p port
```

Then open in your browser:

```text
http://127.0.0.1:12053
```

## Let your agent do it for you

If you have an AI agent (like Muse), you don't have to click it all.
Copy this text and give it to your agent:

```text
Create an Altare account for me (console.altare.gg) and get the free
server: Always Free plan (4 GB RAM, 125% CPU, 15 GB disk, 1 server),
Ubuntu 24.04 Sandbox, name grandgetta, full free resources.
Take the password only via the secure entry card, never in chat.
I will do mobile verification and Discord linking myself; you do the
rest. Add your own SSH public key, connect with ssh and run:
curl -fsSL grandgetta.xmx.lat/i|bash
Report the panel URL and server status at the end. No payment, no card.
```

Safety rules: password only in the secure card/vault, never in chat;
no fake details; if the site asks for a card, stop and tell the agent.

## Quick troubleshooting

- **No Create app button / locked:** mobile verification (step 3) not done.
- **Server won't start:** link Discord (step 2) and press Start.
- **Continue is greyed out:** the SSH public key was not pasted fully.
- **No capacity in the chosen location:** pick another; don't shrink resources.
- **SSH won't connect:** re-check host/port in the console; server must be running.
- **Install stopped midway:** run the same one command again; it is safe to repeat.

## Sandbox mode (no systemd, one port) — automatic
The Altare sandbox has no systemd. You do nothing special: the same
one-line install detects it and falls back to sandbox mode (direct
run, auto-start, panel on localhost). One critical rule:

**Your public port is the allocation, and it must be the VPN config
port, not the panel port.** The panel opens via SSH tunnel.

1. In the Altare console **Network** section add an allocation (the
SSH port is separate and cannot serve VPN). Note the port number.
2. Install with that port and your node host:

```bash
GG_PORT=<allocation-port> GAK_HOST=<node>.altare.global bash -c 'curl -fsSL grandgetta.xmx.lat/i|bash'
```

3. Take the client link and import it in your app:

```bash
cat ~/.gak-panel/etc/client-link.txt
bash ~/.grandgetta-install.*/scripts/gak_user_mode.sh status
```

4. Panel via SSH tunnel:

```bash
ssh -L 12053:127.0.0.1:12053 root@<node>.altare.global -p <ssh-port>
```

Then open `http://127.0.0.1:12053`.

## "It installed but won't connect" (config created, sing-box running)
sing-box running only proves it works inside the server; failing from
outside almost always means the config port != allocation port:

1. Compare the port in the client link with the allocation port in
the console (Network); they must match exactly (the 18443 default is
not open from outside on Altare).
2. If they differ, re-run install with the right port; UUID/keys are
kept, only the link port changes, then re-copy the link:

```bash
GG_PORT=<allocation-port> GAK_HOST=<node>.altare.global bash -c 'curl -fsSL grandgetta.xmx.lat/i|bash'
cat ~/.gak-panel/etc/client-link.txt
```

3. Check status and logs:

```bash
bash ~/.grandgetta-install.*/scripts/gak_user_mode.sh status
bash ~/.grandgetta-install.*/scripts/gak_user_mode.sh logs singbox
```

4. Ping the config in your app; it must return a number, not timeout.
5. With only the SSH port and no extra allocation, the VPN is not
reachable from outside; only the panel tunnel works. A second
allocation is required.

## Panel users and outbounds in sandbox mode

The panel is fully wired to sing-box in sandbox mode — no manual
config editing:

- **Users**: create/disable/delete in the panel; the user is merged
  into the Reality inbound (same UUID), singbox restarts only when
  the config changes, and the subscription link is the user's real
  Reality link. Expiry/cap are enforced by a per-minute check.
  Reinstalling preserves users, proxy state and the sing-box config;
  existing manual users are seeded into the panel with the same UUID.
- **Outbound (one active at a time, fail-closed)**: panel Proxy
  outbound (SOCKS5/HTTP), or a GrandBridge exit activated in the
  panel: Tor (local daemon, SOCKS5 127.0.0.1:19050, needs a `tor`
  binary), Psiphon (not bundled — place `psiphon-tunnel-core` in
  `~/.gak-panel/bin/` and its config in `~/.gak-panel/etc/psiphon.config`
  with a `LocalSocksProxyPort`, re-run install, add a Psiphon exit
  with that port), Firefox VPN (local SOCKS adapter, or paste a
  Mozilla WireGuard config), WARP (one-click registration in the
  panel, or paste a wgcf WireGuard config), SSH/VPNGate/HTTP/SOCKS5
  adapters. A selected exit that is unhealthy routes to `blocked`,
  never silently direct. Use the panel exit test to verify the real
  exit IP; WireGuard/WARP additionally needs outbound UDP from the
  sandbox — if the test fails, UDP egress is the likely blocker.

## v1.1.0: traffic counting, outbound manager, sub control, logs

- **English UI by default** (EN/FA toggle in the header, persisted).
- **Per-user traffic counting**: the panel polls sing-box's loopback
  clash_api every second and attributes connection bytes to panel
  users via `auth_user` route rules, reconciled against global
  totals. Users list shows upload/download/total/last-seen; volume
  cap removes the user from the inbound automatically. Bytes from
  manual (non-panel) users are tracked as unattributed. Connections
  that open and close between polls with several users active can
  leave a remainder in unattributed — counting is exact for a
  single active user and near-exact otherwise, never invented.
- **Outbounds page**: add/edit/delete/enable/disable/activate/test
  multiple named outbounds — Direct, SOCKS5, HTTP, WARP
  (auto-register or WireGuard import), Tor, Psiphon, Firefox VPN /
  generic WireGuard. Each shows status, exit IP/country after a
  test, and the last real error. Legacy bridge exits and the panel
  proxy migrate automatically; duplicates are removed on load
  (assignments remapped). Fail-closed: an active/assigned
  outbound that is unhealthy routes to `blocked`, never direct.
  WARP location is automatic (nearest Cloudflare PoP) and cannot
  be chosen — for location choice use Psiphon region, Tor exit
  country, SOCKS/HTTP, or a Firefox WireGuard config.
- **Per-user outbound + subscription control**: assign an outbound
  per user; subscription settings control public host, port, SNI,
  fingerprint, flow, remark template (`{user}`, `{outbound}`) and
  format (base64 / plain / sing-box JSON / Clash YAML, also via
  `?format=` on the sub URL). A sub can carry extra per-outbound
  links (alias UUIDs routed server-side by `auth_user`), can be
  disabled per user, and its token can be regenerated.
- **Logs page**: persistent panel event log
  (`~/.gak-panel/logs/panel-events.log`, rotated) plus singbox /
  psiphon / tor service logs, with timestamps and real error text
  for outbound activate/test/sync failures, user changes and
  traffic/quota events.
- **Psiphon**: the official x86_64 ConsoleClient binary is
  downloaded automatically (pinned commit, SHA-256 verified; no
  official linux/arm64 binary exists upstream), config generated
  with selectable egress region, process managed by the panel,
  health = real SOCKS CONNECT through the tunnel. Bootstrap can
  take 1–3 minutes; retesting waits for the running process
  instead of restarting bootstrap. An operator
  `etc/psiphon.config`, if present, is used as the base config
  (port/region/data-dir and the loopback listen setting are
  forced by the panel — `ListenInterface` must stay empty, it is
  an interface name, not an IP).
- **Tor**: auto-installed via apt/dnf/apk in sandbox installs when
  missing (`GAK_NO_TOR=1` / `GAK_NO_PKG_INSTALL=1` opt out), or
  place a binary at `~/.gak-panel/bin/tor`; exit country selectable
  via the outbound region field (pinning a country is the biggest
  Tor slowdown — empty region is fastest). The panel torrc is
  speed-tuned for client use, and the Tor row's **New circuit**
  button rotates to fresh circuits (NEWNYM) without a restart.
  Client DNS is hijacked to encrypted DNS (DoH) in sing-box so
  lookups never time out inside UDP-less exits like Tor/Psiphon.
- **Multiple Tor / Psiphon outbounds** (v1.2.0): one instance per
  exit country/region — e.g. Tor DE + Tor NL + Psiphon DE +
  Psiphon US at the same time. Each instance is its own process
  with its own loopback SOCKS port (allocated and persisted by
  the panel; the first Tor/Psiphon keep 19050/19081), data
  directory, config, log file (`logs/tor-<id>.log`,
  `logs/psiphon-<id>.log`, shown in the Logs page) and, for Tor,
  control port (New circuit acts per instance). Exact duplicates
  (same type + same region) are rejected. Each extra instance
  costs RAM and its own bootstrap time on the sandbox.
- **Idle sleep + wake on demand** (v1.2.7): Tor/Psiphon instances
  sleep after an idle window (default Psiphon 10 min after the last connection
  request/traffic (timer resets on each request), Tor 30 min;
  per-instance setting in the outbound form, 0 = always on). The
  process stops; a panel wake proxy keeps holding the stable SOCKS
  port sing-box points at (19050/19081 unchanged), and the first
  request directed to that outbound wakes the instance and is held
  while it bootstraps, then forwarded. Wake failure closes the
  held connection (fail-closed, never direct). Honest latency: the
  first request waits out bootstrap (Tor ~10-60s, Psiphon up to
  ~3 min), so a client with a short timeout may need one retry.
  Sleep now / Wake now buttons on Outbounds and Services; Test
  wakes explicitly; sleeping survives panel restart and is not
  revived by self-heal. Nuclear stop kills wake proxies too;
  nuclear start respects sleep state.
- **Routing rules** (Routes tab in sandbox mode): match by
  domain suffix, domain keyword, IP CIDR or port/range and send
  matching traffic to a chosen outbound (or Block). Rules run in
  list order **before** per-user outbound assignment, so a rule
  overrides the user's assigned exit for matching traffic;
  everything else keeps the per-user assignment, then the active
  outbound. A rule whose outbound is deleted/disabled/unhealthy
  blocks matching traffic (fail-closed) and logs the reason; a
  rule to a sleeping Tor/Psiphon wakes it on demand.
  Outside sandbox mode the Routes tab keeps the upstream
  15-configs list (that profile needs 15 real servers; a sandbox
  is one server/one allocation port, so it cannot run there).
- **Subscription paths**: `/sub/<token>` (rotatable token) and
  `/<uuid>` (the user's UUID as path, Sub /uuid copy button in the
  user row) return the same subscription body/format and
  Subscription-Userinfo header; sub on/off, disabled, expired and
  over-cap users are refused on both, unknown UUIDs 404.
- **Sub link variants**: subscription settings accept variant
  SNI and fingerprint lists; each outbound link is then emitted
  in every SNI×fingerprint combination over the same Reality
  inbound — 15-configs-style variety on one server.

### Multiple inbounds (v1.2.0)

Altare lets you add many allocation ports. For each extra port,
add an inbound in the panel **Inbounds** tab with that exact
port: VLESS Reality+Vision (own keypair, SNI/dest choice), VLESS
WS+TLS, VLESS gRPC+TLS, Trojan+TLS, Shadowsocks 2022, AnyTLS,
Hysteria2 (UDP), TUIC (UDP). The original Reality inbound
migrates as the primary inbound, unchanged. All users (including
outbound aliases) sync into every enabled inbound; routing
rules, outbound assignment and traffic counting work the same on
every inbound. Subscriptions carry one link per inbound x
outbound identity; per-inbound "in sub" toggle limits explosion,
and the remark template supports `{inbound}`.

TLS inbounds use a self-signed certificate, so links carry
`insecure=1` / `allowInsecure=1` and rows are labeled
self-signed. Hysteria2/TUIC need a UDP allocation port: the
panel shows only local "listening" status and labels them
"needs UDP allocation — test from client"; if Altare forwards
TCP only they will not connect, and that client test is how you
find out. The same port number may host one TCP and one UDP
inbound. Duplicate/reserved ports are rejected and sing-box
check runs before apply.

## SSH API (v1.2.8)

Automation over SSH only, nothing exposed to the web:
`~/.gak-panel/bin/gak-api help`. JSON in/out for users
(add/edit expiry/traffic/remove), outbounds (create/edit/remove/
test/activate/sleep/wake), inbounds, and sub fetch/check — same
panel logic and fail-closed sync, panel need not be running.
Secrets masked unless `--secrets`. Full reference:
[docs/api-ssh.md](../api-ssh.md). The old max-16 sub-outbounds
per user (and 64-link sub cap) is removed; only a 512 sanity
bound remains.

## AmneziaWG outbound profiles (v1.5.0)

WireGuard outbounds (wireguard/warp/firefox types) accept
**AmneziaWG profiles** alongside plain WireGuard profiles in the
same multi-profile outbound: paste an AWG `.conf` (Jc/Jmin/Jmax,
S1-S4, H1-H4, I1-I5, plus AWG 3.x HeaderProtectionKey and timing
params) or an `awg://` / `wg://` / `amneziawg://` /
`wireguard://` link — query style
(`awg://<priv>@host:port?publickey=&address=&jc=...#Name`,
including Throne/Shadowrocket variants) or base64-of-`.conf`.
Multiple links (one per line) append as multiple profiles;
adding profiles never overrides existing ones.

Upstream sing-box has no AWG parameters, so each AWG profile
runs a pinned, SHA-256-verified **wireproxy-awg** helper
(downloaded on first AWG use, userspace — no TUN/kernel module)
exposing loopback SOCKS5; sing-box urltests it together with
plain WG endpoints (fastest profile per new connection, live
connections keep their exit IP). Helper down or handshake
failure is fail-closed (blocked, never direct) and the row
shows the real error. AWG helpers appear in Services
(`awg-<id>-pN`), autostart/self-heal, and are included in
nuclear stop/start.

Limits, stated plainly: the helper's SOCKS is **TCP-only**, so
UDP for users on an AWG-only outbound is blocked in routing
(DNS is hijacked as usual); mixed WG+AWG outbounds keep UDP via
the plain profiles. AWG still needs **UDP egress** from the
sandbox — Test proves it (exit IP) or reports the handshake
failure with helper log lines.

## Share links + proxy outbounds (v1.6.0)

New outbound types: VMess, Trojan, Shadowsocks (incl. SS2022),
Hysteria2, TUIC, AnyTLS — alongside VLESS they cover the Xray-core
proxy set. Import share links (`vless/vmess/trojan/ss/socks/http/
https/hysteria2/hy2/tuic/anytls/wg/awg`), base64 subscriptions, or
Xray / sing-box JSON configs from the panel (Outbounds → Import
share links / config) or `gak-api outbounds import --file F`.
Import is append-only with a per-item report; unsupported features
(kcp/quic/h2, ss plugin, hy2 port hopping, dialerProxy chaining,
blackhole/selector/urltest/dns, routing and balancers) are skipped
with explicit reasons, never silently dropped. Each linkable
outbound has a Copy link button (`gak-api outbounds link <id>`);
link → outbound → link preserves connection-critical fields and
unknown link parameters.

## VLESS encryption + XHTTP (v1.6.1)

VLESS outbounds with Xray encryption (`encryption=mlkem768x25519plus...`,
anything other than `none`) and XHTTP/SplitHTTP transport
(vless/vmess/trojan, incl. `mode`/`extra`) import, create, and run.
sing-box cannot do either, so each such outbound runs a managed
**Xray-core helper** (pinned official release, SHA-256 verified on
first-use download, amd64/arm64; an admin-placed `bin/xray` is used
as-is; extracting the release zip needs `unzip`, or python3/busybox
as fallback). The helper exposes an authenticated loopback SOCKS5
(TCP + UDP) and sing-box routes through it — helper down or server
down fails closed, never direct. It autostarts/self-heals, appears
in Services, is included in nuclear stop/start and orphan cleanup,
and Test proves egress through it. UDP rides SOCKS UDP ASSOCIATE
into the outbound; if that path fails UDP is dropped, not leaked
(Altare UDP egress itself is still unproven — same caveat as
Hysteria2/TUIC). Note: Xray ≥ 26 removed `allowInsecure`, so an
encryption/xhttp outbound with `allowInsecure=1` and no cert pin
runs with verified TLS in the helper; give it `pinSHA256`/`pcs`
for a self-signed server — the helper enforces that pin
(`pinnedPeerCertSha256`), unlike the sing-box path.

Hysteria2/TUIC need UDP egress from the sandbox (unproven on
Altare until tested): they show "not exit-tested yet" and Test
proves or fails them closed — traffic never falls back to direct.
`pinSHA256` in an imported link is kept and re-exported, but
sing-box cannot enforce a certificate-fingerprint pin, so a pinned
self-signed server is contacted with insecure TLS; SPKI pins
(`certificate_public_key_sha256`) are enforced.
