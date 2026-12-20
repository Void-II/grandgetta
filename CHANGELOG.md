# Grandgetta — Changelog

## v1.0.9.7 — 2026-12-20 — released (Latest)

Fix release: subscription-link fix and install-counter opt-in now reach
the one-line install (`curl -fsSL grandgetta.xmx.lat/i|bash`).

- Dual-purpose subscription link: `/sub/<token>` opens the subscription
  page in a browser and returns raw configs to apps (Hiddify etc.), so
  importing the copied link no longer fails with "unable to determine
  config format". Every user row now has a subscription-link button
  (rotates the token; the old link stops working).
- Auto-update toggle in panel Settings, default on.
- Install counter is now opt-in: no ping unless `GG_TELEMETRY=1`;
  `GG_NO_TELEMETRY=1` always wins. Measured size/RAM numbers corrected
  (1.44 MiB x86_64, 1.26–1.56 MiB across architectures; idle RAM
  3.19–3.35 MiB) and overclaims in docs qualified.
- Honest state unchanged: VPNGate/GrandBridge exits are not routed to
  user traffic yet; `kill_switch=false`.

## v1.0.9.6 — 2026-12-20 — released

Fix release: everything merged to main since v1.0.9.5 now reaches
the one-line install (`curl -fsSL grandgetta.xmx.lat/i|bash`).

- Altare/sandbox fix: root without systemd running (proot/sandbox)
  auto-falls-back to sandbox mode instead of attempting a full
  x-ui install that cannot work there; panel on localhost + tunnel,
  `GG_PORT` = your allocated public port.
- Atomic x-ui install: previous install is snapshotted and restored
  byte-for-byte if extraction fails — a failed update never destroys
  a working install.
- Lighter auto-backups (30-day retention, configurable), relay
  tutorial completed (fa/en).
- Transparent install counter: the one-line script sends one
  anonymous ping (no IP/user-agent/personal data stored, daily
  total only). Opt out: `GG_NO_TELEMETRY=1`.
- Honest state unchanged: GG-59/71/04 improved-partial, not fixed;
  VPNGate/GrandBridge exits are not routed to user traffic yet;
  `kill_switch=false`.

## v1.0.9.5 — 2026-12-18 — released

Everything merged to main since v1.0.8, published as one release.
Public version is four-part (1.0.9.5); Cargo carries the SemVer core
(1.0.9) and the binary reports 1.0.9.5.

- Panel: exact v27 shell restored — smart goal presets, automatic
  root/no-root runtime labels (detected from uid, never a manual
  choice), decision dashboard, categorized navigation, dedicated
  login dialog, honest health/status (no fake "healthy").
- Subscription/site: redesigned presentation with real numbers and
  honest comparison, three-step connect card, masked link, copy/QR,
  sticky mobile bar, SEO (robots/sitemap/canonical/OG), local
  Vazirmatn+Inter, exact brand SVG icon system.
- GrandSponsor: local rotating sponsors (off by default), free
  sponsored plan, income simulator, optional donate/support link,
  aggregate capped counters, sponsor image hosted locally by
  default, neutral first-party names, always labelled.
- GrandRescue: mutual-consent subscription failover between admins
  (off by default); only SHA-256 token hashes + quota/expiry sync,
  revocable instantly, signed health pings.
- GrandBridge: standard upstream exits (Firefox/Tor/WARP/SSH/
  VPNGate/HTTP/SOCKS5) per user/group, ultra-light core, off by
  default = zero extra RAM/CPU. Real Firefox routing NOT VERIFIED.
- VPNGate one-click residential-IP activation and SOCKS5/HTTP exit
  proxy in panel. Honest state: not routed to user configs yet
  (`not_routed_to_configs_yet`), no proven Kill Switch/DNS proof.
- Scale: streaming user scan + token index + pagination, metrics and
  queue cap with load shedding; 1M-user local benchmarks JSON RSS
  282→95 MB, SQLite ~6 MB. Dual JSON/SQLite storage (below).
- Fixes: SQLite `database is locked` (busy_timeout before WAL),
  acceptance CDP serialisation, single-flight login session,
  updater lock heartbeat, UFW rollback scope, RAM optimization.
- CI: compatibility matrix (x86_64/ARM64 glibc/musl) and root/no-root
  install matrix on GitHub runners.


- Dual user storage: JSON stays default for small servers; optional SQLite mode (`grandgetta storage migrate|rollback|status|bench`) for large installs — single-row edits, indexed token lookup, SQL pagination, reversible verified migration. SQLite loads from system libsqlite3 at runtime, no new binary dependency. `engine-sync` still reads users.json (export via rollback first).

- Panel login: one shared session module (`ui/session.js`) for the
  preview and dashboard layers; a delayed 401 from a request sent
  before login retries with the stored session instead of opening a
  second token prompt (unit test + real-browser dialogs=1).
- Updater lock: heartbeat from the lock owner; a live owner is never
  stolen from for age alone, reclaim of a dead/stale-heartbeat lock
  is atomic (single winner), and the guard removes only its own lock.
- Installer UFW rollback deletes only rules this install added;
  pre-existing rules survive a failed `ufw enable` (stub-tested).
- RELEASE-POLICY.md updated to the released v1.0.8 / next-patch
  v1.0.9 reality; main branch protection still needs maintainer
  GitHub approval.

## v1.0.8 — 2026-12-17 — Stabilization (released)

Fixes from the external v1.0.7 review; no new features. Released
2026-12-17 as GitHub Latest (PR #21 merged; tag on merge commit
`292d416`). The pre-fix audit in `AUDIT-v1.0.8.md` keeps its original
NO-GO verdict for that point in time; a dated post-release addendum at
the end of that file reconciles it with the shipped state.

- Installer: default pinned ref is the latest stable release (STABLE_VERSION, currently v1.0.8); release installs fetch the attested `grandgetta-<ver>-source.tar.gz` release asset and verify it against the release `SHA256SUMS.txt` — checksum is mandatory, the old "repo tarball over HTTPS without a pin" exception is gone (branch refs require `GAK_REPO_SHA256` or explicit `GAK_ALLOW_UNVERIFIED=1`). The root curl-pipe path no longer fetches a tag under `refs/heads/`.
- Updater: source tarball integrity is mandatory the same way (release asset + `SHA256SUMS.txt`; custom URL/branch needs a `GAK_UPDATE_SHA256` pin or `GAK_ALLOW_UNVERIFIED=1`). Release workflow now publishes the source tarball asset, attested and listed in `SHA256SUMS.txt`/`MANIFEST.json`.
- Users file: panel and `engine-sync` now share a cross-process lock (`users.json.lock`, stale-lock breaking) around every read-modify-write, so concurrent edits cannot silently drop each other.
- Traffic: sing-box counters are read via its v2ray_api StatsService (`--singbox-api <addr>`, Xray CLI as gRPC client) with separate baselines so Xray + sing-box folds never double-count; without the address it still reports NOT RUN. Revoked users' existing connections are cut when the operator sets `GAK_ENGINE_RESTART_CMD` (opt-in engine restart; reported as `existing_connections_cut` only on success).
- CI: browser-auth / traffic-dns / engine-traffic failures now fail the workflow (SKIP still exits 0); previously exit codes were only echoed, so a failing test could print green.
- Docs/version: public defaults pin the latest stable release via STABLE_VERSION.
- GG-59 partially fixed (Rust panel): panel settings state lives in an in-memory store seeded from the environment; load/save/reset never mutate process env (regression-tested).
- GG-71/GG-04: Go panel now implements /api/users CRUD + file accounting + /api/me with Rust-compatible users.json (token shown once, SHA-256 at rest, cap/expiry/disable, corrupt-file quarantine); configs15/carrier and engine config regeneration remain Rust-only and are labeled 501/unknown, never faked. GG-71/GG-04 remain partial: Go engine accounting and full Rust parity are not complete.
- Tests at release: Rust 116/116, Go 12/12, CI 11 success + 1 skipped (SKIP is not a pass).
- Honest status: the 24h soak was INTERRUPTED by a Solare hosting outage before completion (not PASS, not an application failure); a fresh 12h stability soak runs 2026-12-17 22:47 → 2026-12-18 10:47 Tehran time, result unknown until it finishes. Main-branch protection still needs maintainer GitHub approval. Hand-rolled SHA-256/HMAC (zero-dependency design; known-answer tested). The panel UI is not yet unified and its backend is still a prototype.

## v1.0.7 — 2026-12-16 — Production Reliability & Security Hardening

- Panel auth: per-IP login rate limit (10 failures / 5 min), `/api/logout` session revocation, bounded session store (64, earliest-expiry eviction), weak panel tokens (<16 chars) refused on non-loopback binds, loud plain-HTTP warning.
- DNS-rebinding/CSRF: loopback Host allowlist for the no-token panel, exact `application/json` media-type parsing from headers only (body lines and `text/plain; x=application/json` no longer pass), duplicate Content-Length rejected, bearer token read from headers only.
- HTTP: CSP/X-Frame-Options/nosniff/referrer headers, authenticated static files `Cache-Control: private`, public `/api/health` returns only `{"ok":false,"status":"unknown"}` without auth (detail requires admin auth).
- Users: corrupt users file is quarantined and reported instead of silently emptying accounts; volume cap also enforced at token-auth time; each user gets a persistent protocol UUID at creation. Real engine traffic accounting: `grandgetta engine-sync` maps each panel user to VLESS credentials (persistent UUID + name as stats identity), folds trusted Xray per-user counters (statsquery, loopback API) into users.json restart-safely without double counting, and enforces cap/expiry/disable by live removal (`xray api rmu`) plus regenerated Xray/sing-box configs (0600) excluding revoked users. Existing connections are not forcibly cut (reported in sync output); sing-box counter read is NOT RUN (no CLI stats client), config revocation sync only. Bootstrap: uncapped SOCKS/HTTP/WireGuard inbounds are omitted when a volume cap is set unless GAK_ALLOW_UNCAPPED=1; Clash privacy rejects private destinations instead of DIRECT.
- Backup: decrypted temp files created owner-only (0600) up front, never world-readable in shared /tmp.
- Supply chain: installer defaults to pinned tag v1.0.6 (never main), unsafe archive paths/links rejected before extraction (installer + updater), update lock against concurrent updates, update backup archive 0600, release workflow emits attested MANIFEST.json, all GitHub Actions pinned to immutable SHAs.
- CI: acceptance (10s soak; 24h NOT RUN), browser-auth, traffic-dns and Go vet/build jobs added; CODEOWNERS expanded.
- Go fallback: server timeouts + header limits, security headers, `/admin` fixed, version aligned, private cache. Go still lacks /api/users*, /api/me, /api/configs15, /api/carrier (explicit limitation, Rust core is the reference).
- Tests: 80 Rust unit tests, acceptance 9 pass / 0 fail / 4 skip locally, and tests/engine-traffic.sh PASS with real Xray 26.11.9 (200,000-byte VLESS transfer counted as 200,194 used bytes; cap revocation denied new traffic live and after engine restart; expired user excluded). Traffic leg used a loopback target with a test-only private-route patch because the sandbox has no direct egress.

## v1.0.6 — 2026-12-15 — "The Stabilization Release"

Security/install/proof release (no new feature sprawl):
- Installer: arch names aligned end-to-end (x86_64/arm64, musl-static auto-selected on no-glibc hosts); 3x-ui installer pinned to v3.12.0 with baked verified SHA256 — fresh root install needs no extra env, checksum still mandatory.
- Release workflow builds x86_64, x86_64-musl-static, arm64 and arm64-musl-static, publishes SHA256SUMS and GitHub build-provenance attestations (`gh attestation verify <asset> --repo tastk90/grandgetta`). Auto-update uses the latest stable release (never main), mandatory checksum, attestation verified when `gh` is present (`GAK_REQUIRE_ATTESTATION=1` to require it); opt out with `grandgetta update auto off`.
- Privacy fails closed: no valid route means block, never direct (sing-box and Clash). Raw sing-box outbounds pass the same privacy policy as links. Aggregate per-user byte counters stay on so volume caps work without destination/access/DNS logging.
- Protocol toggles take effect in bootstrap (`GAK_PROTO_REALITY/XHTTP/TROJAN/SHADOWSOCKS=0` removes the inbound); WireGuard keys are real native X25519 keygen (RFC 7748), client key written to a 0600 file; settings and users are controllable from the standalone panel UI.
- Health API is real: panel vs core process, config validity, DNS and outbound TCP reported separately with honest unknown states (no static fake ok).
- existing_sub_id only reuses a Grandgetta-managed user's subscription id. Restore aborts if the pre-restore safety backup fails. Bootstrap rolls back inbounds it created when a later step fails. Stale Tor/WARP/privacy routing rules are removed when settings change. Xray version/capability checked before XHTTP.
- Secrets redacted in checker/fetch errors (no subscription URLs/tokens/UUIDs). Generated configs and backup archives are 0600, backup dirs 0700, regardless of umask. Scheduled backups are encrypted by default and refuse plaintext when no passphrase is configured. Country slots are never guessed from leftover links.
- Resource detection reads cgroup v1/v2 memory limits and profiles by min(host, cgroup). Supervision uses Restart= services/watchdog restart. Go fallback carries the same auth/CSRF guards or warns loudly as degraded. Reinstall revalidates sing-box config and quarantines/repairs an invalid one.
- Standalone panel users: create/delete/disable, volume cap enforced, expiry, per-user token (shown once, stored hashed), admin vs user API separation. Multi-server/admin roles/history charts remain roadmap, not claimed.
- Update system: no-Cargo path downloads the verified release binary, copy/rollback errors fail loudly, default ref is the latest stable tag. Backup MAC key derived with PBKDF2 (210k iterations, separate salt; legacy GGMAC1 still verifiable with a warning).
- Checker: TLS WebSocket probe inside TLS (verified / TLS-ok-unverified / failed), honest wording that 101 does not prove auth/traffic.
- License aligned to GPL-3.0-or-later everywhere; third-party licenses documented separately.
- Tests: 75 Rust unit tests, tests/acceptance.sh, tests/benchmark.sh, docs/en+fa benchmark and test-matrix with honest not-run cells (ARM64 hardware, Iran carriers, 24h soak, real protocol handshakes not claimed).

## v1.0.5 — 2026-12-15

- Randomness fail-closed: no time-based fallback for UUIDs/tokens/keys.
- Backups authenticated (encrypt-then-MAC, HMAC-SHA256 verified before decrypt; legacy unauthenticated .enc refused by default).
- Checker does a real WebSocket upgrade handshake for ws configs.
- Rollback failures are reported (`rollback_errors`), not swallowed.
- Installer `status` exits non-zero when a service is stopped; update check reports binary vs tree version.
- Honest privacy wording; `crypto.rs` split out of `helpers.rs`; ROADMAP.md.

## v1.0.4 — 2026-12-15

- Fix release asset naming: installer now downloads `grandgetta-<version>-linux-<arch>` exactly as published, with mandatory SHA256 verification against the release `SHA256SUMS.txt` (unverified downloads are refused).
- Panel login: the dashboard shell loads without a token and asks for `GAK_PANEL_TOKEN`, sending it as a Bearer header; APIs stay protected.
- CSRF: `POST /api/settings/reset` now requires `Content-Type: application/json` like settings save.
- CI: GitHub Actions runs Rust tests, shell syntax and repo tests on every push/PR; tagged releases build binaries + `SHA256SUMS.txt` automatically.
- Standard GPL-3.0 `LICENSE` file (GitHub-detectable), `SECURITY.md`, dashboard screenshot in README.

## v1.0.3 — 2026-12-15

- Redesigned the standalone Rust dashboard and subscription page with a responsive Persian layout, route search, protocol filters, and per-route details.
- The no-root installer checks that the standalone panel's shared assets are present before copying them.
- IPv6-over-tunnel for IPv4-only nodes (2026-12-15, Gak's order «برعکسشم باشه v4 را v6 کنه تو تنظیمات اضافه کن»): the mirror of ipv4-tunnel — optional, off by default, new `ipv6_tunnel` toggle (`GAK_IPV6_TUNNEL=1`, 41 toggles now) plus panel settings `ipv6_tunnel_engine` (auto|warp|broker), `ipv6_broker_server`, `ipv6_broker_prefix` (31 settings fields; Go core parity, incl. the missing `warp` choice in its ipv4 engine list). New `grandgetta ipv6-tunnel [--engine auto|warp|broker] [--broker-server IP] [--broker-prefix 2001:470:…::/64] [--json|--script|--systemd|--client]` generates (never auto-runs) the root setup: `auto`=WARP IPv6 outbound over native IPv4 (wgcf, IPv6-only AllowedIPs, policy table 667, fail-closed, works behind NAT), `broker`=6in4 sit tunnel with routed prefix + NAT66 (public IPv4 + protocol 41, script refuses behind NAT, warns if broker silent); 6to4/Teredo deliberately not offered (dead relays). Distinct subnets/table/interfaces from ipv4-tunnel (10.66.67.0/24, fd66:67::/64, gak-warp6) so both run together. Docs: docs/en/ipv6-tunnel.md + docs/fa/ipv6-tunnel.md (separate). 61 Rust unit tests.
- IPv4-over-tunnel engine decision (2026-12-15, Gak delegated: «هرچی خودت میدونی»): `auto` now resolves to **WARP** — the only engine that works on a truly IPv6-only node, since local Jool/Tayga NAT64 needs an IPv4 pool/egress and cannot invent IPv4. New `warp` engine: wgcf WireGuard profile to a WARP IPv6 endpoint, IPv4-only AllowedIPs + `Table = off` + policy routing (table 666) so only tunnel clients' IPv4 enters WARP (fail-closed, raw IPv4 literals work, IPv6 stays native, server routing untouched), local Unbound DoT-forwarding DNS for tunnel clients. `jool`/`tayga` kept for dual-stack nodes; generated script now refuses without a global IPv4 on egress, Jool gets its missing `pool4`, Tayga pool masquerade added. Docs fa/en rewritten (WARP first, NAT64 fallback); 55 Rust unit tests.
- IPv4-over-tunnel for IPv6-only nodes (2026-12-15, Gak's order «به پنل اضافه کن»): optional, off by default — new `ipv4_tunnel` toggle (`GAK_IPV4_TUNNEL=1`, 40 toggles now) plus panel settings `ipv4_tunnel_engine` (auto|jool|tayga) and `nat64_prefix`. New `grandgetta ipv4-tunnel [--engine auto|jool|tayga] [--nat64-prefix 64:ff9b::/96] [--wg-subnet 10.66.66.0/24] [--wg6-subnet fd66:66::/64] [--iface eth0] [--json|--script|--systemd|--client]` generates (never auto-runs) the full root setup: WireGuard private IPv4 + ULA IPv6 for clients, `ip_forward`, NAT64 via Jool (kernel) or Tayga (userspace TUN), DNS64 via local Unbound synthesizing AAAA under the NAT64 prefix, nftables masquerade, systemd oneshot and client snippet with DNS pinned to the DNS64 resolver. Honest limits: needs root + native IPv6 egress (no shared hosting/no-root), raw IPv4 literals still need 464XLAT. Docs: docs/en/ipv4-tunnel.md + docs/fa/ipv4-tunnel.md (separate). 55 Rust unit tests.
- Stealth transport (2026-12-15, Gak's pick): optional, off by default — WireGuard UDP wrapped in WebSocket+TLS on TCP/443 (WStunnel, Windscribe-style) for networks blocking UDP/WireGuard. New `proto_stealth` toggle (`GAK_PROTO_STEALTH=1`, 39 toggles now; enabling it implies the WireGuard inbound in bootstrap) and `grandgetta stealth [--domain D] [--port 443] [--path /stealth] [--wg-port 51820] [--local-port 51821] [--json|--systemd|--client]` generating the pinned server command (`--restrict-to 127.0.0.1:<wg_port>`, never an open relay), client command and systemd unit. Needs a domain + TLS certificate; wstunnel binary stays external so the core stays small; honestly slower than native WireGuard (TCP head-of-line blocking). 49 Rust unit tests. Real-server test 2026-12-15 (Solare VPS, isolated netns client, production untouched): found and fixed two bugs before deploy — wstunnel >= 10 server flag is `--restrict-http-upgrade-path-prefix` (old generated command errored), and the client now passes `--tls-verify-certificate` (wstunnel does not verify by default). Verified live: UDP echo 30/30 at 148/512/1280/1400 B, wrong path prefix rejected, `--restrict-to` blocks other destinations (no open relay), real WireGuard handshake + ping 0% loss + 20 MB TCP through WG-over-WSS. Honest limit: the VPS provider NAT only forwards selected ports, so a high test port was unreachable from outside — production Stealth must ride TCP/443 (SNI routing) with a real domain + certificate.
- Panel UI is now the **original Sanaei 3x-ui UI** (2026-12-15, Gak's order): the custom Grandgetta UI/theme layer was removed — `ui/gak-theme.css` is intentionally empty, `ui/gak-i18n.js` is a no-op stub, `scripts/apply-theme.sh` applies nothing (only warns about old theme leftovers), and the installer no longer tells anyone to apply a theme. The standalone Rust core (no-root/shared hosting, which has no 3x-ui of its own) serves plain status/subscription pages with live API data; `docs/index.html` is a small intro page. Temporary, until the final Grandgetta UI is designed.

## v1.0.2 — 2026-12-15
- No-root fixes (2026-12-15): fresh no-root install no longer dies without a prebuilt binary/cargo — binary fetch chain (local build → PATH → arch-matched prebuilt release asset with ELF/version/sha256 checks → cargo → Go core → user-space rustup minimal, `GAK_NO_RUSTUP=1` to skip). Exact DLN subscription UI (`docs/index.html`) copy is verified and fails loudly instead of silently 404ing. No-root mode is now a real VPN, not just a panel: official sing-box downloaded user-space, real Reality UUID/keypair generated (no `REPLACE_*` placeholders, kept across reinstalls so links never change), client link in `~/.gak-panel/etc/client-link.txt`, tor service registered when the tor binary exists, external panel bind (`GAK_PANEL_BIND`) auto-generates a login token, and survival uses a systemd --user unit, else cron keepalive, else prints the exact line. Verified as user `nobody` from a fresh checkout with no binary/cargo: panel + sing-box running, `/subscription.html` 200 (exact UI), Reality port listening, clean stop, reinstall keeps keys. Regression tests added; suite ALL TESTS PASSED.
- Automatic carrier detection (2026-12-15): `grandgetta carrier detect|order|profiles` + panel `GET /api/carrier`. Detects the user's operator locally from client ASN (Irancell 44244, MCI 197207, Mokhaberat 58224, Rightel 57218, Shatel 31549, Asiatech 43754, Mobinnet 50810), ASN org name or PTR — no third-party IP lookup, nothing logged — and orders ALL configs best-first for that carrier (CDN-WS 443 always outranks odd-port Reality; UDP demoted, never dropped, on mobile). Unknown carrier = original order unchanged, so detection can never break a subscription. Docs: `docs/fa/carriers-full.md`, `docs/en/profiles.md`. 40 Rust unit tests.
- Important-bug fixes + unlimited configs (2026-12-15): new `grandgetta configs` — add as many configs as you want, any style/method (repeated `--link`/`--sub-file`/`--sub`/`--stdin`, raw sing-box outbound JSON, raw Clash/Mihomo proxy YAML), all in one AUTO url-test group; `gen` accepts the same unlimited inputs; panel `GET /api/configs`. VMess (classic base64-JSON) and AnyTLS/HTTP links now parse and generate; IPv6 hosts work in links/probes/proxy specs. Checker honesty: UDP (Hysteria2/TUIC/WireGuard) is `unverified`, never false-OK; TLS probe requires a completed handshake; `--timeout` validated (negative/NaN no longer crashes); `--self` optional-off is unverified, exit 3 when only unverified. Clash YAML quotes every string scalar and iOS `.mobileconfig` XML-escapes brand/domain. Installer copies docs/assets/config, curl-pipe fetches the full repo tarball incl. Rust source (optional `GAK_INSTALL_RUST=1` cargo build), downloads verify sha256 (pinned `GAK_*_SHA256` enforced, upstream checksums checked for mtg/dnsproxy), firewall opens only enabled services' ports. Backup/apply: unpredictable private temp dirs, tar entries inspected before extract (symlink/hardlink/../ refused), `--encrypt` without passphrase creates nothing (no plaintext left), `--keep 0` rejected, file modes recorded and restored, apply writes via O_EXCL temp + atomic rename preserving permissions. 33 Rust unit tests + expanded e2e.
- Critical-bug fixes (2026-12-15): panel login — default bind is now 127.0.0.1 and a non-loopback bind without `GAK_PANEL_TOKEN` refuses to start; with a token every route except `/api/health` needs `Authorization: Bearer`. `configs15` now builds a real client from exactly 15 links (`--sub-file links.txt --format clash|singbox`): 15 proxies/outbounds + AUTO/auto url-test (60s) with matching names/tags; partial input and sing-box+XHTTP fail loudly instead of emitting broken/partial configs. Bootstrap is fail-closed: any failed inbound or unapplied routing exits nonzero, idempotency matches tag/port+protocol (conflicts reported, not skipped), privacy mode deletes previously created SOCKS/HTTP inbounds, and the existing subId is reused so subscriptions never fragment. Ultra DNS detours through `ultra` (was `proxy`, leaking destinations to layer 1) with plain DNS blocked and no direct DNS. Config fingerprint/signature now covers the full config, not inbound names only. Clash VLESS+TLS emits `tls: true`, XHTTP transport is generated, duplicate proxy names are deduped, checker exit code is capped so 256 failures cannot wrap to 0. Regression tests added (28 unit tests + e2e).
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
