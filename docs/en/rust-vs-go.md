# Rust vs Go — measured, not guessed

Partial panel API only (`/api/health`, `/api/toggles`, static UI) — the Go core is
experimental and panel-only: no user management, traffic accounting, configs15
or carrier (those return explicit 501). It is not a security or feature
equivalent of the Rust core (GG-04/GG-71). Measured on the
same machine, 2026-12-14. Go 1.23.4, `-trimpath -ldflags="-s -w"`, CGO off.
Rust release: opt-level z, LTO, strip, panic=abort, zero dependencies.

| Metric | Rust (default) | Go (optional, `go/`) |
|---|---|---|
| Binary | 428,360 B | 5,329,048 B (12.4x) |
| RAM idle (RSS) | 2,284 KB | 5,320 KB |
| RAM after load | 2,328 KB | 11,400 KB (GC heap grows) |
| /api/toggles, 1 client | 1,866 req/s | 2,034 req/s |
| /api/toggles, 50 concurrent | 2,383 req/s | 1,733 req/s |
| GC pauses | none | yes (small) |
| Cross-compile | needs target toolchain | trivial: `GOARCH=arm64 go build` (verified, 5.1 MB) |
| Concurrency model | fixed 4-thread pool | goroutine per connection + keep-alive |

Decision: **Rust stays the default core** — far smaller binary, ~5x less
RAM under load, faster at concurrency. Go is kept as an option for
operators who prefer Go tooling or easy cross-compiles:
`cd go && go build -o grandgetta-go . && ./grandgetta-go serve --port 8787 --root ../ui`

## Helpers — Rust only

All helpers are Rust subcommands in the same binary (no Python files in the repo):
`bootstrap` (inbound plan + panel API apply), `checker`, `gen`
(sing-box/Clash/iOS DNS/Telegram links), `agent`, `apply`, `backup`
(create/verify/restore/list, SHA-256 manifest, optional AES via openssl),
`probe`, `smart`, `intake-full`, `privacy`, `multilayer`, `ip-shield`,
`guard`, `fingerprint`. The installer, the 15-minute checker cron and
`gakctl.sh` use the Rust binary. Python was removed from the repo.

Measured on the same machine (10 runs each, 2026-12-14):

| Command | Rust | Python |
|---|---|---|
| `bootstrap --plan` | 2.2 ms | 101.5 ms |
| `probe` | 3.7 ms | 65.0 ms |
| `intake-full` / `intake --json` | 1.9 ms | 56.6 ms |

Binary grew 428 KB -> 805 KB for the added helpers; panel RSS stays
~2.4 MB. TLS handshakes use system `openssl s_client`, archives use
system `tar`, AES uses `openssl enc` — if those are missing the checker
says so honestly instead of faking a result.
