# Benchmark

Grandgetta publishes measurements, not marketing numbers. Every figure
comes from running `tests/benchmark.sh` on a real machine at a stated
time; anything the script could not measure on that machine is printed
as "not measured" with the reason, never filled in from another
machine, another version, or an estimate.

## How to run

```bash
bash tests/benchmark.sh
```

The script prints a markdown table to stdout (diagnostics go to
stderr). It uses a prebuilt binary when one exists
(`rust/target/release/grandgetta`, `./grandgetta`, or `$GG_BIN`) and
otherwise builds one with `~/.cargo/bin/cargo`. It binds loopback
ports only, works in a temp directory, and kills every child process
it starts.

## Methodology

- Binary size: exact byte count of the binary file, shown in KiB and
  MiB.
- Idle RSS: the panel (`grandgetta serve`) is started on
  `127.0.0.1` on an ephemeral high port, left idle for 1 second after
  `/api/health` answers, and `VmRSS` is read from
  `/proc/<pid>/status`. RSS counts shared pages in full for each
  process; it is not PSS and not a cgroup total.
- Startup: median wall time of 5 `grandgetta version` runs, plus the
  time from starting `serve` to the first successful `/api/health`
  answer on loopback. Loopback health timing says nothing about proxy
  throughput, latency from Iran, or behaviour under a filtering
  network.
- sing-box, xray and 3x-ui rows: measured only when a binary is
  present on `PATH` or in `~/.gak-panel/bin`. sing-box and xray are
  started with a minimal loopback inbound config; 3x-ui is started in
  a temp `HOME`/working directory so its database stays in the temp
  dir. When a binary is absent, or exits immediately, the row says
  "not measured" and why. Only Grandgetta startup is timed; the other
  rows do not claim a startup figure.
- Total service RAM: before starting anything of its own, the script
  scans `/proc` for already-running `grandgetta`, `sing-box`, `xray`,
  `x-ui`/`3x-ui` and `tor` processes and sums their `VmRSS`, listing
  each process. If none are running, it reports 0 KiB from 0
  processes; that is a statement about that moment, not a claim that
  a full deployment uses no memory.
- Environment line: date (UTC), kernel/architecture, CPU count and
  total RAM of the machine that produced the table, so numbers are
  never quoted without their context.

## What is not measured here

These cells are intentionally empty until someone runs them on the
real thing and pastes the output with its environment line:

- ARM64 hardware: release binaries for ARM64 exist, but no idle-RSS or
  startup figure is claimed for ARM64 until measured on ARM64
  hardware (an x86_64 number does not transfer).
- Iran carriers: no ping, throughput or config-survival figure for
  Iranian mobile or fixed carriers is claimed from a non-Iran machine.
  Carrier behaviour changes with filtering policy and must be measured
  from inside those networks.
- 24h soak: the acceptance soak defaults to 60 seconds and reports
  its exact duration. It is not a 24-hour soak and must not be quoted
  as one. A real 24h run (`GG_SOAK_SECS=86400`) on a weak server is
  still outstanding.
- Real protocol handshakes: Hysteria2, WireGuard, Reality and
  WebSocket+TLS are only claimed as working where a real client
  completed a real connection. Config generation, a TCP connect, or a
  checker "unverified" result is not proof of a working protocol, and
  this benchmark does not measure any of them.
- Throughput under load, many-user behaviour, and weak-server
  (128-512 MB) endurance: memory-cap acceptance checks run
  `version`/`toggles` under a cap; they do not prove a full panel
  plus core plus Tor stack fits or performs in that budget.

## Roadmap honesty

The following are not implemented and no benchmark number implies
otherwise:

- Multi-server management (one panel controlling several servers).
- Admin roles / multiple panel admins with different permissions.
- History charts (traffic or health history graphs over time).

Until those exist and are measured, they stay in this list, not in a
feature table.

## Acceptance checks

`tests/acceptance.sh` is the companion to this benchmark: privacy
fail-closed routing, DNS detour assertions on generated configs,
secret redaction in checker errors, encrypted-backup verification,
release-asset checksum download, panel/sing-box crash-restart, a
timed soak, memory-capped runs at 128/256/512 MB, and 100 concurrent
health requests. Each check prints PASS, FAIL or SKIP with evidence;
SKIP means "not run here", never "passed". See
[test-matrix.md](test-matrix.md) for what is covered and what is not.
