# Rust vs Go — measured, not guessed

Same panel API (`/api/health`, `/api/toggles`, `/api/system`, static UI),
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
