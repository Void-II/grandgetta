#!/usr/bin/env bash
# Grandgetta soak test: continuous panel + periodic real-traffic
# checks with full resource monitoring. Designed for stable
# infrastructure (dedicated VPS/VM), isolated from development and
# CI, bind on 127.0.0.1 only, no firewall changes.
#
# Usage:
#   GG_BIN=/path/to/grandgetta GG_SOAK_HOURS=24 bash tests/soak.sh [logdir]
#   GG_SOAK_HOURS=72 for the extended run (only after a clean 24h).
#
# Identity recorded at start: commit (if in a git tree), binary
# SHA256, boot ID, PIDs, full test configuration. A reboot during
# the run invalidates it as an uninterrupted soak: the boot ID is
# re-checked every cycle and a change aborts with INTERRUPTED.
# Interrupted/resumed sessions are never combined into one result.
# Raw evidence stays in <logdir> (copy it out of ephemeral hosts).
set -u
BIN="${GG_BIN:-rust/target/release/grandgetta}"
HOURS="${GG_SOAK_HOURS:-24}"
PORT="${GG_SOAK_PORT:-18799}"
INTERVAL="${GG_SOAK_INTERVAL:-60}"
LOGDIR="${1:-soak-$(date -u +%Y%m%dT%H%M%SZ)}"
mkdir -p "$LOGDIR"
LOG="$LOGDIR/soak.log"
[ -x "$BIN" ] || { echo "FAIL soak -- binary $BIN missing" | tee -a "$LOG"; exit 1; }
BOOT_ID="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
{
  echo "soak_start_iso=$(date -u +%FT%TZ)"
  echo "soak_hours=$HOURS interval_s=$INTERVAL port=$PORT"
  echo "binary=$BIN"
  echo "binary_sha256=$(sha256sum "$BIN" | cut -d' ' -f1)"
  echo "commit=$(git rev-parse HEAD 2>/dev/null || echo unknown-not-a-git-tree)"
  echo "boot_id=$BOOT_ID"
  echo "host=$(hostname) kernel=$(uname -r)"
} | tee "$LOGDIR/identity.txt" >> "$LOG"
TOKEN="soak-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
GAK_PANEL_TOKEN="$TOKEN" "$BIN" serve --bind 127.0.0.1 --port "$PORT" \
  --root "${GG_SOAK_ROOT:-ui}" >>"$LOGDIR/panel.log" 2>&1 &
PANEL_PID=$!
echo "panel_pid=$PANEL_PID soak_pid=$$" | tee -a "$LOGDIR/identity.txt" >> "$LOG"
trap 'kill $PANEL_PID 2>/dev/null' EXIT
END=$(( $(date +%s) + HOURS * 3600 ))
ok=0; fail=0
while [ "$(date +%s)" -lt "$END" ]; do
  NOW_BOOT="$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || echo unknown)"
  if [ "$NOW_BOOT" != "$BOOT_ID" ]; then
    echo "$(date -u +%FT%TZ) INTERRUPTED boot_id changed ($BOOT_ID -> $NOW_BOOT) ok=$ok fail=$fail" >> "$LOG"
    exit 2
  fi
  if ! kill -0 "$PANEL_PID" 2>/dev/null; then
    echo "$(date -u +%FT%TZ) FAIL panel process died ok=$ok fail=$fail" >> "$LOG"
    exit 1
  fi
  T0=$(date +%s%N)
  HEALTH="$(curl -s --max-time 5 -H "Authorization: Bearer $TOKEN" \
    "http://127.0.0.1:$PORT/api/health" || true)"
  T1=$(date +%s%N); LAT_MS=$(( (T1 - T0) / 1000000 ))
  # Periodic real API traffic, not only health: settings + toggles.
  CODE1="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/settings" || echo 000)"
  CODE2="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
    -H "Authorization: Bearer $TOKEN" "http://127.0.0.1:$PORT/api/toggles" || echo 000)"
  RSS="$(awk '/VmRSS/{print $2}' "/proc/$PANEL_PID/status" 2>/dev/null || echo -1)"
  FD="$(ls "/proc/$PANEL_PID/fd" 2>/dev/null | wc -l)"
  TH="$(awk '/Threads/{print $2}' "/proc/$PANEL_PID/status" 2>/dev/null || echo -1)"
  CPU="$(awk '{print $14+$15}' "/proc/$PANEL_PID/stat" 2>/dev/null || echo -1)"
  DISK="$(du -sk "$LOGDIR" 2>/dev/null | cut -f1)"
  if [ "$CODE1" = 200 ] && [ "$CODE2" = 200 ] && [ -n "$HEALTH" ]; then
    ok=$((ok+1)); ST=OK
  else
    fail=$((fail+1)); ST=FAIL
  fi
  echo "$(date -u +%FT%TZ) $ST rss_kb=$RSS fd=$FD threads=$TH cpu_ticks=$CPU api_latency_ms=$LAT_MS settings=$CODE1 toggles=$CODE2 logdir_kb=$DISK ok=$ok fail=$fail health=$HEALTH" >> "$LOG"
  sleep "$INTERVAL"
done
echo "$(date -u +%FT%TZ) SOAK-COMPLETE hours=$HOURS ok=$ok fail=$fail boot_id=$BOOT_ID" >> "$LOG"
[ "$fail" = 0 ]
