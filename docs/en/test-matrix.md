# Test matrix

What is actually tested, how, and what is honestly not run yet. A row
that says "scripted" means `tests/acceptance.sh` or
`tests/benchmark.sh` performs the check and prints PASS, FAIL or SKIP
with evidence; the existence of the check is not a pass. SKIP means
"not run in this environment", never "passed". A row that says "not
run" has no script and no result, and nothing in the docs may claim
otherwise.

## How to run

```bash
bash tests/acceptance.sh                 # soak defaults to 60s
GG_SOAK_SECS=10 bash tests/acceptance.sh # shorter soak
GG_OFFLINE=1 bash tests/acceptance.sh    # skip the release download
bash tests/benchmark.sh                  # size / idle RSS / startup
```

Acceptance runs in a temp directory, binds the panel to `127.0.0.1`
on an ephemeral high port only, kills its children on exit, and exits
nonzero only when a check FAILs. Optional environment:
`GG_BIN` (prebuilt binary), `GG_BACKUP_FILE` plus
`GAK_BACKUP_PASSPHRASE` (verify a real encrypted backup),
`GG_REPO` (release-check repository, default `tastk90/grandgetta`).

## Matrix

| Area | Method | Status |
|---|---|---|
| Privacy fail-closed routing | Generate a privacy sing-box config whose only link is plain SOCKS (excluded by privacy mode); resolve `route.final` through selector/urltest defaults and assert it never resolves to `direct`, or that gen refuses to write a config | Scripted (acceptance check 1); result depends on the run |
| DNS leak via generated config | Generate privacy and privacy+ultra configs; assert every DNS server detours through `proxy` (privacy) or `ultra` (ultra), no `local` resolver, correct `route.final`, and route rules blocking ports 53 and 80 | Scripted (acceptance check 2) |
| Secret redaction | Run the checker with a fake token in subscription and DoH URLs on a dead loopback port; assert the token never appears in stdout or stderr | Scripted (acceptance check 3) |
| Encrypted auto-backup | With `GG_BACKUP_FILE` set: file must exist, end in `.enc`, and pass `backup verify` with `GAK_BACKUP_PASSPHRASE`. With only the passphrase set: create and verify a temp encrypted backup. With neither: SKIP with reason | Scripted (acceptance check 4); a real deployment backup is verified only when its path is provided |
| Release asset checksum | Download the latest published release's `SHA256SUMS.txt` and the asset matching this machine's architecture from GitHub; verify with `sha256sum -c`. Offline or unreachable: SKIP | Scripted (acceptance check 5); needs network |
| Panel crash/restart | Start `serve` on loopback, kill with SIGKILL, restart on the same port, require `/api/health` to answer | Scripted (acceptance check 6) |
| sing-box crash/restart | Same kill/restart cycle with a minimal sing-box config, only when a sing-box binary is on `PATH` or in `~/.gak-panel/bin`; otherwise SKIP | Scripted (acceptance check 6); environment-dependent |
| Invalid sing-box config repair | Look for a repair hook in `scripts/` or `rust/src`; run it only if it has a documented safe CLI, otherwise SKIP with the reason | Scripted detection (acceptance check 7); no repair hook with a documented CLI exists yet, so this currently SKIPs |
| Soak | Panel plus `/api/health` loop for `GG_SOAK_SECS` (default 60), reporting the exact elapsed duration and ok/failed counts | Scripted (acceptance check 8); a 60s or 10s run is not a 24h soak |
| Memory caps 128/256/512 MB | Run `version` and `toggles --json` under `systemd-run --user -p MemoryMax` when available, else `ulimit -v`; record pass/fail per cap and the method used | Scripted (acceptance check 9); `ulimit -v` caps virtual memory, which is stricter and different from a cgroup RSS cap |
| Load | 100 concurrent `/api/health` requests from Python threads; report ok count, wall time and min/avg/p95/max latency | Scripted (acceptance check 10); loopback health load is not proxy throughput |
| Binary size, idle RSS, startup | `tests/benchmark.sh`: exact size, `VmRSS` after 1s idle on loopback, median of 5 `version` runs plus serve-to-health time; sing-box/xray/3x-ui only when present; total RAM of pre-existing service processes | Scripted (benchmark); see [benchmark.md](benchmark.md) |
| ARM64 hardware | Run acceptance and benchmark on real ARM64 hardware | Not run; x86_64 results do not transfer |
| Iran carriers | Measure config survival, ping and throughput from inside Iranian carrier networks (mobile and fixed) | Not run from this environment; no carrier figure is claimed |
| 24h soak | `GG_SOAK_SECS=86400` on a weak server, with the exact duration and failure count reported | Not run; short soaks must not be quoted as 24h |
| Real Hysteria2 handshake | Real client completes a Hysteria2 connection and passes traffic | Not proven by config generation or by the checker, which reports UDP protocols as unverified |
| Real WireGuard handshake | Real client completes a WireGuard connection and passes traffic | Not proven locally |
| Real Reality handshake | Real client completes a Reality connection and passes traffic | Not proven locally; a TLS probe to the borrowed SNI is not a Reality session |
| Real WebSocket+TLS | Real client completes a WS+TLS connection and passes traffic | A 101 upgrade response proves the endpoint accepts upgrades, not that authentication or traffic works |

## Not implemented (roadmap honesty)

These do not exist yet, so they have no test rows and no results:

- Multi-server management (one panel controlling several servers).
- Admin roles / multiple panel admins with different permissions.
- History charts (traffic or health history graphs over time).

When one of them is implemented, it gets a row here with its method
before it gets a claim anywhere else.
