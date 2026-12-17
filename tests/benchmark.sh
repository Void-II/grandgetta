#!/usr/bin/env bash
# Grandgetta — local benchmark. Prints a markdown table to stdout;
# diagnostics go to stderr. Every number is measured on this machine
# at run time; anything that cannot be measured is reported as
# "not measured" with the reason. No invented numbers.
#
#   bash tests/benchmark.sh
#
# Measured for Grandgetta: binary size, idle RSS of `serve` on
# loopback (VmRSS from /proc), startup time (median of 5 `version`
# runs, plus time from `serve` start to first /api/health answer).
# sing-box / xray / 3x-ui are measured only when a binary is present
# on PATH or in ~/.gak-panel/bin; otherwise their row says so.
# Total service RAM sums VmRSS of already-running grandgetta,
# sing-box, xray, x-ui and tor processes (scanned before this script
# starts anything of its own).
#
# Optional environment: GG_BIN (prebuilt grandgetta binary path).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"

TMP="$(mktemp -d "${TMPDIR:-/tmp}/grandgetta-benchmark.XXXXXX")" || exit 1
CHILD_PIDS=""
cleanup() {
  local pid
  for pid in $CHILD_PIDS; do kill "$pid" 2>/dev/null || true; done
  for pid in $CHILD_PIDS; do wait "$pid" 2>/dev/null || true; done
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
track() { CHILD_PIDS="$CHILD_PIDS $1"; }
kill_child() {
  kill "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}

have_python3=0; command -v python3 >/dev/null 2>&1 && have_python3=1
have_curl=0; command -v curl >/dev/null 2>&1 && have_curl=1

free_port() {
  if [ "$have_python3" = 1 ]; then
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
  else
    echo $((20000 + $$ % 20000))
  fi
}

file_size() { # path -> bytes
  wc -c < "$1" 2>/dev/null | tr -d ' '
}
human_kib() { # bytes -> "1234 KiB (1.2 MiB)"
  awk -v b="$1" 'BEGIN { printf "%d KiB (%.2f MiB)", b/1024, b/1048576 }'
}
rss_kib() { # pid -> VmRSS KiB or empty
  awk '/^VmRSS:/ { print $2 }' "/proc/$1/status" 2>/dev/null
}

# ---------- total service RAM of pre-existing processes (scan first) ----------
total_ram_line="not measured (python3 unavailable for /proc scan)"
if [ "$have_python3" = 1 ]; then
  total_ram_line="$(python3 <<'PYEOF'
import os
names = {"grandgetta", "sing-box", "xray", "x-ui", "3x-ui", "tor"}
found = []
for pid in os.listdir("/proc"):
    if not pid.isdigit():
        continue
    try:
        with open("/proc/%s/cmdline" % pid, "rb") as f:
            argv0 = f.read().split(b"\0")[0].decode(errors="replace")
        base = os.path.basename(argv0)
        if base not in names:
            continue
        rss = None
        with open("/proc/%s/status" % pid) as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    rss = int(line.split()[1])
        if rss is not None:
            found.append((base, int(pid), rss))
    except Exception:
        continue
if not found:
    print("0 KiB from 0 running grandgetta/sing-box/xray/x-ui/tor processes (none running at scan time)")
else:
    total = sum(r for _, _, r in found)
    detail = ", ".join("%s pid %d %d KiB" % (n, p, r) for n, p, r in sorted(found))
    print("%d KiB (%.2f MiB) from %d process(es): %s" % (total, total / 1024.0, len(found), detail))
PYEOF
)"
fi

# ---------- grandgetta binary ----------
BIN=""
if [ -n "${GG_BIN:-}" ] && [ -x "${GG_BIN:-}" ]; then
  BIN="$GG_BIN"
elif [ -x rust/target/release/grandgetta ]; then
  BIN="$ROOT/rust/target/release/grandgetta"
elif [ -x ./grandgetta ]; then
  BIN="$ROOT/grandgetta"
else
  CARGO=""
  [ -x "$HOME/.cargo/bin/cargo" ] && CARGO="$HOME/.cargo/bin/cargo"
  [ -z "$CARGO" ] && command -v cargo >/dev/null 2>&1 && CARGO="$(command -v cargo)"
  if [ -n "$CARGO" ]; then
    echo "building grandgetta with $CARGO (no prebuilt binary found)..." >&2
    if "$CARGO" build --release --manifest-path rust/Cargo.toml >"$TMP/cargo.log" 2>&1 \
       && [ -x rust/target/release/grandgetta ]; then
      BIN="$ROOT/rust/target/release/grandgetta"
    else
      echo "cargo build failed; see tail: $(tail -n 3 "$TMP/cargo.log" | tr '\n' ' ')" >&2
    fi
  fi
fi

gg_size="not measured (binary unavailable)"
gg_rss="not measured (binary unavailable)"
gg_startup="not measured (binary unavailable)"
gg_note="binary unavailable; build rust/ or set GG_BIN"
gg_exit=1

if [ -n "$BIN" ]; then
  gg_exit=0
  gg_version="$("$BIN" version 2>&1 | head -n 1)"
  gg_size="$(human_kib "$(file_size "$BIN")")"
  gg_note="$gg_version; $BIN"

  # Startup: median of 5 `version` runs.
  if [ "$have_python3" = 1 ]; then
    gg_startup="$(python3 - "$BIN" <<'PYEOF'
import statistics, subprocess, sys, time
times = []
for _ in range(5):
    t0 = time.time()
    subprocess.run([sys.argv[1], "version"], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, timeout=10)
    times.append((time.time() - t0) * 1000.0)
print("version median %.1f ms of 5 runs (min %.1f, max %.1f)"
      % (statistics.median(times), min(times), max(times)))
PYEOF
)"
  else
    gg_startup="not measured (python3 unavailable)"
  fi

  # Idle RSS + serve-to-health startup on loopback.
  port="$(free_port)"
  serve_t0_ms=""
  [ "$have_python3" = 1 ] && serve_t0_ms="$(python3 -c 'import time; print(int(time.time()*1000))')"
  GAK_SETTINGS_FILE="$TMP/settings.env" GAK_PANEL_TOKEN="" \
    "$BIN" serve --bind 127.0.0.1 --port "$port" --root ui \
    >"$TMP/panel.log" 2>&1 &
  panel_pid=$!
  track "$panel_pid"
  healthy=0
  for _ in $(seq 1 100); do
    if [ "$have_curl" = 1 ]; then
      curl -sf --max-time 2 "http://127.0.0.1:$port/api/health" >/dev/null 2>&1 && { healthy=1; break; }
    elif [ "$have_python3" = 1 ]; then
      python3 - "$port" <<'PYEOF' && { healthy=1; break; }
import sys, urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:%s/api/health" % sys.argv[1], timeout=2) as r:
        sys.exit(0 if r.status == 200 else 1)
except Exception:
    sys.exit(1)
PYEOF
    else
      break
    fi
    kill -0 "$panel_pid" 2>/dev/null || break
    sleep 0.05
  done
  if [ "$healthy" = 1 ]; then
    if [ -n "$serve_t0_ms" ]; then
      serve_ms=$(( $(python3 -c 'import time; print(int(time.time()*1000))') - serve_t0_ms ))
      gg_startup="$gg_startup; serve-to-health ${serve_ms} ms"
    fi
    sleep 1
    rss="$(rss_kib "$panel_pid")"
    if [ -n "$rss" ]; then
      gg_rss="$rss KiB ($(awk -v k="$rss" 'BEGIN { printf "%.2f", k/1024 }') MiB) idle serve, loopback port $port"
    else
      gg_rss="not measured (/proc/$panel_pid/status unreadable)"
    fi
  else
    gg_rss="not measured (panel did not answer /api/health: $(tail -n 1 "$TMP/panel.log"))"
  fi
  kill_child "$panel_pid"
fi

# ---------- optional cores: only when a binary is present ----------
find_bin() { # name...
  local name
  for name in "$@"; do
    if command -v "$name" >/dev/null 2>&1; then command -v "$name"; return 0; fi
    if [ -x "$HOME/.gak-panel/bin/$name" ]; then echo "$HOME/.gak-panel/bin/$name"; return 0; fi
  done
  return 1
}

# measure_core <label> <bin> <version-args...> -- config written by caller
# Sets CORE_SIZE / CORE_RSS / CORE_STARTUP / CORE_NOTE via stdout lines.
measure_singbox() {
  local sb="$1" port pid rss ver
  ver="$(timeout 5 "$sb" version </dev/null 2>&1 | head -n 1)"
  port="$(free_port)"
  cat > "$TMP/bench-sing-box.json" <<EOF
{"log":{"level":"error"},
 "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":$port}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"final":"direct"}}
EOF
  "$sb" run -c "$TMP/bench-sing-box.json" >"$TMP/bench-sing-box.log" 2>&1 &
  pid=$!; track "$pid"
  sleep 1
  if kill -0 "$pid" 2>/dev/null; then
    rss="$(rss_kib "$pid")"
    echo "RSS|${rss:-} KiB idle, minimal mixed-inbound config on loopback"
  else
    echo "RSS|not measured (exited: $(tail -n 1 "$TMP/bench-sing-box.log"))"
  fi
  kill_child "$pid"
  echo "NOTE|$ver; $sb"
}

measure_xray() {
  local xr="$1" port pid rss ver
  ver="$(timeout 5 "$xr" version </dev/null 2>&1 | head -n 1)"
  port="$(free_port)"
  cat > "$TMP/bench-xray.json" <<EOF
{"log":{"loglevel":"error"},
 "inbounds":[{"listen":"127.0.0.1","port":$port,"protocol":"socks","settings":{}}],
 "outbounds":[{"protocol":"freedom"}]}
EOF
  "$xr" run -c "$TMP/bench-xray.json" >"$TMP/bench-xray.log" 2>&1 &
  pid=$!; track "$pid"
  sleep 1
  if kill -0 "$pid" 2>/dev/null; then
    rss="$(rss_kib "$pid")"
    echo "RSS|${rss:-} KiB idle, minimal socks-inbound config on loopback"
  else
    echo "RSS|not measured (exited: $(tail -n 1 "$TMP/bench-xray.log"))"
  fi
  kill_child "$pid"
  echo "NOTE|$ver; $xr"
}

measure_3xui() {
  local xu="$1" pid rss ver
  ver="$(timeout 5 "$xu" version </dev/null 2>&1 | head -n 1)"
  [ -z "$ver" ] && ver="$(timeout 5 "$xu" -v </dev/null 2>&1 | head -n 1)"
  # Run in a temp HOME/cwd so any database it creates stays in $TMP.
  mkdir -p "$TMP/3xui-home"
  ( cd "$TMP/3xui-home" && HOME="$TMP/3xui-home" exec "$xu" run ) \
    </dev/null >"$TMP/bench-3xui.log" 2>&1 &
  pid=$!; track "$pid"
  sleep 1
  if kill -0 "$pid" 2>/dev/null; then
    rss="$(rss_kib "$pid")"
    echo "RSS|${rss:-} KiB idle, temp HOME/cwd"
  else
    echo "RSS|not measured (did not stay running: $(tail -n 1 "$TMP/bench-3xui.log"))"
  fi
  kill_child "$pid"
  echo "NOTE|${ver:-version unknown}; $xu"
}

core_row() { # label, finder-names..., measure-function
  local label="$1" fn="$2"; shift 2
  local bin
  if ! bin="$(find_bin "$@")"; then
    printf '| %s | not measured | not measured | not measured | binary not on PATH or in ~/.gak-panel/bin |\n' "$label"
    return
  fi
  local size rss_line note_line
  size="$(human_kib "$(file_size "$bin")")"
  local out
  out="$("$fn" "$bin")"
  rss_line="$(printf '%s\n' "$out" | sed -n 's/^RSS|//p' | head -n 1)"
  note_line="$(printf '%s\n' "$out" | sed -n 's/^NOTE|//p' | head -n 1)"
  [ -z "$rss_line" ] && rss_line="not measured"
  printf '| %s | %s | %s | not measured (only Grandgetta startup is timed) | %s |\n' \
    "$label" "$size" "$rss_line" "$note_line"
}

# ---------- report ----------
mem_total_kib="$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo 2>/dev/null)"
cpu_count="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo unknown)"
echo "Grandgetta benchmark, measured $(date -u +%FT%TZ) on $(uname -srm), ${cpu_count} CPU(s), MemTotal ${mem_total_kib:-unknown} KiB."
echo "Idle RSS is VmRSS from /proc after 1s idle on loopback. Loopback panel-http health timing is not proxy throughput and not tunnel-traffic."
echo
echo "| Component | Binary size | Idle RSS | Startup | Notes |"
echo "|---|---|---|---|---|"
printf '| Grandgetta | %s | %s | %s | %s |\n' "$gg_size" "$gg_rss" "$gg_startup" "$gg_note"
core_row "sing-box" measure_singbox sing-box
core_row "xray" measure_xray xray
core_row "3x-ui" measure_3xui 3x-ui x-ui
printf '| Total service RAM (pre-existing processes) | - | %s | - | scanned before this script started anything |\n' "$total_ram_line"

exit "$gg_exit"
