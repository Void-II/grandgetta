# Grandgetta architecture

This document describes how Grandgetta is actually built today (1.0.x),
including the honest limits. Planned work is marked as planned; it is not
described as if it existed. For the version plan see
[ROADMAP.md](ROADMAP.md).

## What Grandgetta is

Grandgetta is a smart, lightweight, AI-friendly management layer for weak
and no-root servers. "Smart" means rule-based automation with explicit,
inspectable rules — profile selection by measured RAM/disk, carrier-aware
config ordering, health checks, self-healing cron jobs — not an autonomous
AI making unsupervised changes. "AI-friendly" means the state, settings,
and commands are plain files and JSON that an external assistant (or a
human with `grep`) can read and reason about. The long-term direction is
managing other panels (3x-ui, Marzban, Hiddify) from one place, not only
competing as one more panel.

It is fully free forever, including commercial use. There is no paid
tier, no per-server fee, and no user cap.

The proxy data plane itself is not Grandgetta code: sing-box / xray (and
optional helpers such as Tor, mtg, dnsproxy, wstunnel) carry the traffic.
Grandgetta installs, configures, orders, checks, backs up, and repairs
them. Keeping the management layer separate from the data plane is what
lets it stay small enough for a 512 MB / 1-core free server, and below.

## Layout

```text
grandgetta/
  rust/            Rust core (primary): panel server + agent logic
    src/main.rs    CLI dispatch, toggle registry, panel HTTP server, users API
    src/helpers.rs shared helpers: JSON, config generation, profiles, guards
    src/helpers/   checker.rs (probes), backup.rs (encrypted backup)
    src/crypto.rs  SHA-256/HMAC, fail-closed randomness, tokens
    src/update.rs  self-update with verification and rollback
    src/carrier.rs carrier detection + config ordering (local signals only)
    src/stealth.rs WireGuard-over-WSS setup generation (opt-in)
    src/ipv4tunnel.rs / ipv6tunnel.rs  tunnel setup generation (opt-in)
    src/service.rs Windows Service host for the panel
  go/              Go fallback core: panel server + toggles + settings
  ui/              panel static files served by the core
  docs/index.html  the exact DLN Liquid Circle UI (do not redesign)
  install.sh       installer: root mode and no-root user mode
  scripts/         gakctl, user-mode supervisor, healthcheck, autoheal, dev
  tests/           run-tests.sh (offline), acceptance.sh, benchmark.sh
  docs/en, docs/fa documentation, one language per file, never mixed
```

## Rust core

The Rust core is the primary implementation. It has **zero dependencies**
— `rust/Cargo.toml` declares an empty `[dependencies]` and everything is
`std` only. That is a deliberate design constraint, not an accident:

- the binary stays small and its RAM use stays tiny on weak servers;
- it builds offline once the toolchain exists;
- there is no dependency tree to audit, pin, or get supply-chain-attacked
  through;
- release builds use `opt-level = "z"`, LTO, one codegen unit, stripped.

The cost is real and accepted: things a crate would provide (TLS
handshakes, tar.gz, AES) are either implemented natively in `crypto.rs`
(SHA-256/HMAC, token generation) or delegated to system tools when present
(`openssl`, `tar`), with fail-closed behavior when they are absent. Hand-
rolled JSON parsing/rendering lives in `helpers.rs`. Reviewers should hold
this code to a higher bar precisely because it is hand-rolled.

### Modules

- **`main.rs`** — CLI dispatch for all subcommands (`toggles`, `intake`,
  `plan`, `check`, `checker`, `gen`, `bootstrap`, `agent`, `apply`,
  `backup`, `configs`, `carrier`, `stealth`, tunnels, `update`, `serve`,
  `service`, `version`), the static toggle registry (41 toggles resolved
  from environment/`settings.env`), the panel HTTP server (fixed small
  thread pool, static-file cache, `/api/health`, `/api/system`,
  `/api/toggles`, `/api/settings`, `/api/configs`, `/api/users`), and the
  standalone user store logic (create/delete/disable/cap/expiry, tokens
  stored as SHA-256 hashes only).
- **`helpers.rs`** — the shared toolbox: JSON value type with parser and
  renderer, HTML/JSON escaping, server-profile selection from measured
  RAM/disk (`full` / `lite` / `nano` / `ultra-nano`), free-server profile
  logic, config generation, guard decisions (per-user cap, rate limit,
  padding, SNI rotation, fingerprint, kill switch, leak test), and
  secret-file writing. It is currently the largest file in the tree;
  splitting it further is an open community issue.
- **`helpers/checker.rs`** — link parsing, subscription decoding, and
  TCP/TLS/WebSocket probes used to test whether configs actually answer.
  Real per-protocol handshakes (Reality, XHTTP, Hysteria2, WireGuard) are
  still being added; until a handshake exists for a protocol, the checker
  reports only what it measured and does not claim the config works.
- **`helpers/backup.rs`** — encrypted backup create/verify/restore:
  tar.gz payload, AES-256-CBC via system `openssl`, encrypt-then-MAC with
  PBKDF2 key derivation. Without a passphrase the scheduled backup is
  skipped, never written in plaintext.
- **`crypto.rs`** — native SHA-256 and HMAC, constant-time comparison,
  URL-safe token generation, and randomness read from `/dev/urandom`
  that **fails closed**: if randomness is unavailable, operations that
  need it error out instead of falling back to something predictable.
- **`update.rs`** — self-update: HTTPS-only (or `file://` for local
  mirrors/tests), strictly validated repo/ref, checksum verification
  against `SHA256SUMS.txt`, a tarball backup of the install tree before
  any change, restore on failed rebuild, settings/user data never
  touched, and no restart unless `--restart` is explicitly given (an
  update must not disconnect users). A git checkout is never overwritten.
- **`carrier.rs`** — carrier (operator) detection from signals the server
  already has at request time (client ASN / ASN organisation / PTR
  hostname passed by a reverse proxy), then stable-sorting **all** configs
  by how well each protocol/transport/port fits that carrier. Nothing is
  dropped, no user IP is sent to a third-party lookup, nothing is logged,
  and an unknown carrier returns the original order byte for byte.
- **`stealth.rs`** — opt-in WireGuard-over-WebSocket-over-TLS (WStunnel)
  for networks that block or throttle UDP. It only **generates** the exact
  server/client commands, systemd unit, and client endpoint; the wstunnel
  binary is external and not bundled, and the module never runs anything
  by itself.
- **`ipv4tunnel.rs` / `ipv6tunnel.rs`** — opt-in mirror pair: IPv4 egress
  for IPv6-only nodes, IPv6 egress for IPv4-only nodes (WARP, broker, or
  translation engines). Like stealth, they generate inspectable setup
  (script, configs, systemd unit, client snippet) and never execute it
  themselves.
- **`service.rs`** — Windows Service host: speaks the Service Control
  Manager protocol over `advapi32` FFI (still zero dependencies) so the
  panel can run as a real Windows service; run by hand it falls back to
  foreground serving. On Linux it reports that it is Windows-only; systemd
  or user mode is used instead.

### Panel server

`grandgetta serve [--bind IP] [--port 8787] [--root ui]` serves the panel
and its JSON API. The default bind is loopback (`127.0.0.1`). Binding a
non-loopback address without `GAK_PANEL_TOKEN` set is refused — the panel
must never come up unauthenticated on a public interface by accident.
With a token set, requests authenticate with the panel token and receive a
per-session token; settings reset is CSRF-protected. Live stats come from
`/proc` (RSS, memory, load), so `/api/system` reports measured values, not
estimates.

## Go fallback core

`go/` is a smaller, standard-library-only Go implementation of the panel
server, toggle registry, and settings handling (`main.go`, `settings.go`).
It exists for environments where the Go toolchain/runtime is the practical
option and as a measured comparison point (see `docs/en/rust-vs-go.md`):
Go is more ergonomic for concurrency (`net/http`, goroutine per
connection); Rust wins on binary size and RAM.

Honest limits of the fallback:

- It implements the panel API surface (`/api/health`, `/api/system`,
  `/api/toggles`, `/api/settings`, `/api/configs`, static `ui/`), not the
  full agent command set. Checker, backup, carrier ordering, tunnels,
  stealth, and self-update are Rust-core features.
- It is a fallback, not a second full implementation kept at feature
  parity. New management features land in Rust first; the Go core is kept
  correct for what it does implement.
- Its version string can lag the Rust core between releases; the Rust
  core's version (from `Cargo.toml` / `VERSION`) is authoritative.

## Install modes and paths

`install.sh` supports two modes; the same core binary runs in both.

**Root mode** (VPS with root): installs under `/usr/local/share/gak-panel`
(symlinked as `/usr/local/bin/grandgetta`), secrets and service env files
under `/etc/gak-panel/` (directory mode 0700, env files 0600), logs under
`/var/log/gak-panel/`, systemd units for the panel and optional helpers,
and cron entries for checker (15 min), autoheal (5 min), weekly encrypted
backup, and daily auto-update check/apply. Release binaries are verified
against `SHA256SUMS.txt`; the installer refuses downloads it cannot
verify. ARM64 and musl-static assets are selected automatically.

**No-root user mode** (shared hosting, free shells, no systemd): detected
automatically when root is unavailable, or run via
`scripts/gak_user_mode.sh`. Everything lives under `~/.gak-panel`
(override with `GAK_HOME`), all ports are above 1024, and a small
supervisor keeps services alive from a `services.conf` list. A Rust
shared-hosting mode additionally runs the panel where only a web process
is available. Limits are honest: no low ports, no kernel tuning, no
systemd restart guarantees — the profile logic picks settings that fit
instead of pretending otherwise.

**Windows**: `scripts/install-windows.ps1` registers the panel as a
Windows service via the `service` subcommand.

## Data files and state

State is plain files on purpose — inspectable, backup-friendly, and
readable by an external assistant without a database client.

- **`settings.env`** — the persisted panel settings and toggles as
  `KEY=value` lines (`GAK_*` keys). Location: `GAK_SETTINGS_FILE` if set,
  otherwise next to the panel root (`<root>/../settings.env`). Real
  environment variables win over the file. Secrets are **not** stored
  here: the panel token, proxy password, and WireGuard keys live only in
  the server environment / root-only env files.
- **`users.json`** — standalone panel users: name, volume cap, used
  bytes, expiry, disabled flag, and the SHA-256 hash of each user token
  (never the token itself). Location: `GAK_USERS_FILE` if set, otherwise
  next to the panel root. Writes are atomic (temp file + rename) under a
  lock, with secret-file permissions.
- **Backups** — encrypted tarballs (see `helpers/backup.rs`); the
  passphrase lives in a root-only env file (`/etc/gak-panel/backup.env`,
  0600) in root mode. No passphrase means no backup, never a plaintext
  one.
- **Logs** — `/var/log/gak-panel/` in root mode. Privacy defaults keep
  user IPs out of Grandgetta's own logs; what the underlying cores log is
  controlled by the privacy toggles.

For local development, `scripts/dev.sh` points `GAK_SETTINGS_FILE` and
`GAK_USERS_FILE` at a temp directory so a checkout is never used as live
state.

## Security model (honest version)

What Grandgetta does:

- Panel binds loopback by default and refuses a public bind without a
  token; token login plus per-session tokens; CSRF protection on
  settings reset.
- Randomness is fail-closed (`/dev/urandom` or error). User tokens are
  stored only as SHA-256 hashes and compared in constant time.
- Backups are encrypt-then-MAC (AES-256-CBC + HMAC, PBKDF2) and are
  skipped rather than written unencrypted.
- Installer and self-update verify SHA256 checksums and refuse
  unverifiable downloads; releases carry build-provenance attestations.
  Independent release signing (minisign/cosign) is planned, not done yet.
- Privacy is fail-closed by default: carrier detection uses only local
  signals, sends nothing to third parties, and logs nothing; telemetry
  and compatibility reports exist only as explicit opt-in, if ever.
- Generated setups (stealth, tunnels) are printed for inspection and
  never executed silently. Sensitive automation requires admin approval
  with a rollback path; that guardrail is a design rule for the 2.0 smart
  agent and already applies to updates (no restart without `--restart`).

What Grandgetta does not do, and does not claim:

- It is not a new proxy protocol and does not make a filtered server IP
  reachable by itself; CDN fronting, relays, or a different exit are
  deployment answers, not magic in the panel.
- The checker proves only the probes it actually ran. A TCP/TLS/WS probe
  passing is not a full protocol handshake; protocols without a real
  handshake check are reported as such.
- Hand-rolled crypto-adjacent code (SHA-256/HMAC, JSON) is small and
  tested, but it has not had an independent security audit. AES and TLS
  are delegated to system `openssl` rather than implemented here.
- The panel is an admin tool: anyone with the panel token has full
  control. There are no multi-admin roles yet (planned), so the token
  must be treated like a root password.
- No-root and shared-hosting modes inherit the host's limits and trust
  model; Grandgetta cannot give a shared host root-level isolation.

## Where this is going

- **1.1** stable daily use: clean-VPS install matrix, reboot/crash
  recovery proven, longer soak, real protocol handshakes in the checker.
- **1.2** modular architecture (splitting `helpers.rs` further is part of
  this) and a standard, documented API so other tools — including AI
  assistants — can manage a server through a stable surface.
- **1.5** adapters to manage other panels: 3x-ui first, then Marzban and
  Hiddify, from the same lightweight layer.
- **2.0** smart infrastructure agent: rule-based automation proposing
  changes, with admin approval and rollback for every sensitive change.
- **2.5** plugin ecosystem on top of the 1.2 API.
- **3.0** unified multi-server management.

Open work behind each step is listed in
[docs/en/community-issues.md](docs/en/community-issues.md).
