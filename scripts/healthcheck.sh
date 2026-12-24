#!/usr/bin/env bash
# Grandgetta — healthcheck. Prints PASS/FAIL per check; exit code = #failures.
# Safe to run anytime (read-only by default). Cron example (alert only):
#   */15 * * * * bash /usr/local/share/gak-panel/scripts/healthcheck.sh >/tmp/gak-health.txt || cat /tmp/gak-health.txt
# With --heal it first runs autoheal.sh, which actually restarts dead
# services (system units + no-root pidfile services), then re-checks.
set -uo pipefail
if [ "${1:-}" = "--heal" ]; then
  bash "$(cd "$(dirname "$0")" && pwd)/autoheal.sh" || true
fi
FAIL=0
INSTALLED=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
skip() { printf 'SKIP  %s\n' "$*"; }

# Services (only those installed)
for s in x-ui sing-box xray grandgetta tor gak-mtproto gak-dns haproxy nginx; do
  if systemctl list-unit-files "$s.service" >/dev/null 2>&1 && \
     systemctl list-unit-files "$s.service" 2>/dev/null | grep -q "$s"; then
    INSTALLED=$((INSTALLED + 1))
    systemctl is-active --quiet "$s" && pass "service $s active" || fail "service $s NOT active"
  else
    skip "service $s not installed"
  fi
done

# Clock (Reality/TLS break with skewed time)
YEAR="$(date -u +%Y)"
[ "$YEAR" -ge 2025 ] && pass "clock sane ($(date -u +%FT%TZ))" || fail "clock looks wrong: $(date -u)"

# BBR
[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" = bbr ] \
  && pass "BBR active" || skip "BBR not active (kernel/provider limit)"

# Listening ports that should exist when panel is up
if command -v ss >/dev/null 2>&1 && systemctl is-active --quiet x-ui 2>/dev/null; then
  ss -tln 2>/dev/null | grep -q ':443 ' && pass "port 443 listening (Reality)" \
    || fail "port 443 not listening — Reality inbound down?"
fi

# Exits
if systemctl is-active --quiet tor 2>/dev/null; then
  curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip 2>/dev/null \
    | grep -q '"IsTor":true' && pass "Tor exit working" || fail "Tor running but exit check failed"
fi
if curl -s --max-time 5 --socks5 127.0.0.1:40000 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -q 'warp=on'; then
  pass "WARP exit working"
else
  skip "WARP not reachable (off or down — check if you enabled it)"
fi

# Disk / RAM headroom
DISK_PCT="$(df / | awk 'NR==2 {gsub("%","",$5); print $5}')"
[ "${DISK_PCT:-0}" -lt 90 ] && pass "disk ${DISK_PCT}% used" || fail "disk ${DISK_PCT}% used — rotate logs / clean backups"
RAM_PCT="$(free | awk 'NR==2 {printf "%d", $3*100/$2}')"
[ "${RAM_PCT:-0}" -lt 95 ] && pass "RAM ${RAM_PCT}% used" || fail "RAM ${RAM_PCT}% used"

# No-root pidfile services (panel/singbox/xray/... in ~/.gak-panel):
# report dead ones; --heal / autoheal restarts them.
BASE="${GAK_HOME:-$HOME/.gak-panel}"
if [ -f "$BASE/services.conf" ]; then
  while IFS='|' read -r name _command; do
    [ -z "$name" ] && continue
    case "$name" in \#*) continue ;; esac
    INSTALLED=$((INSTALLED + 1))
    pidf="$BASE/run/$name.pid"; alive=0
    if [ -f "$pidf" ]; then
      read -r pid start < "$pidf" 2>/dev/null || pid=""
      case "${pid:-}" in ''|*[!0-9]*) pid="" ;; esac
      if [ -n "$pid" ] && [ -n "${start:-}" ] && kill -0 "$pid" 2>/dev/null; then
        stat_line="$(cat "/proc/$pid/stat" 2>/dev/null || echo '')"
        rest="${stat_line##*) }"
        # shellcheck disable=SC2086
        set -- $rest
        [ "${20:-}" = "$start" ] && alive=1
      fi
    fi
    [ "$alive" = 1 ] && pass "no-root service $name running (pid $pid)" \
      || fail "no-root service $name DEAD (pidfile check) — heal: bash scripts/healthcheck.sh --heal"
  done <<EOF
$(grep -vE '^\s*(#|$)' "$BASE/services.conf" 2>/dev/null || true)
EOF
fi

# Encrypted backup freshness (weekly cron). Plaintext copies are a FAIL:
# encrypted_backup is on by default, so a plaintext DB/archive on disk
# means an old or misconfigured backup path.
BACKUP_DIR="${GAK_BACKUP_DIR:-/root/gak-backups}"
for plain in "$BACKUP_DIR"/gak-backup-*.tar.gz "$BACKUP_DIR"/*/x-ui.db; do
  [ -f "$plain" ] && fail "PLAINTEXT backup on disk: $plain — run gakctl.sh backup (encrypted) and remove the plaintext copy"
done
if ls "$BACKUP_DIR"/*.tar.gz.enc >/dev/null 2>&1; then
  NEWEST="$(ls -t "$BACKUP_DIR"/*.tar.gz.enc | head -1)"
  AGE_D=$(( ( $(date +%s) - $(stat -c %Y "$NEWEST") ) / 86400 ))
  [ "$AGE_D" -le 8 ] && pass "encrypted panel backup ${AGE_D}d old" || fail "encrypted panel backup ${AGE_D}d old — backup cron broken or passphrase missing in /etc/gak-panel/backup.env?"
elif [ "$INSTALLED" -gt 0 ]; then
  fail "no encrypted panel backup yet (set passphrase in /etc/gak-panel/backup.env mode 0600, run: gakctl.sh backup)"
else
  skip "no encrypted panel backup yet (set passphrase in /etc/gak-panel/backup.env mode 0600, run: gakctl.sh backup)"
fi

# Nothing installed at all is NOT "all checks passed": a bare host
# with sane clock/disk/RAM has no Grandgetta service to be healthy.
if [ "$INSTALLED" -eq 0 ]; then
  fail "no Grandgetta service installed (no system unit, no no-root services.conf entries) — nothing to call healthy"
fi

echo "----"
[ "$FAIL" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "$FAIL CHECK(S) FAILED"
exit "$FAIL"
