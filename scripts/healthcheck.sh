#!/usr/bin/env bash
# Grandgetta — healthcheck. Prints PASS/FAIL per check; exit code = #failures.
# Safe to run anytime (read-only). Cron example (alert only on failure):
#   */15 * * * * bash /usr/local/share/gak-panel/scripts/healthcheck.sh >/tmp/gak-health.txt || cat /tmp/gak-health.txt
set -uo pipefail
FAIL=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
skip() { printf 'SKIP  %s\n' "$*"; }

# Services (only those installed)
for s in x-ui tor gak-mtproto gak-dns haproxy nginx; do
  if systemctl list-unit-files "$s.service" >/dev/null 2>&1 && \
     systemctl list-unit-files "$s.service" 2>/dev/null | grep -q "$s"; then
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
if systemctl is-active --quiet x-ui 2>/dev/null; then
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

# Panel DB backup freshness (weekly cron)
if ls /root/gak-backups/*/x-ui.db >/dev/null 2>&1; then
  NEWEST="$(ls -t /root/gak-backups/*/x-ui.db | head -1)"
  AGE_D=$(( ( $(date +%s) - $(stat -c %Y "$NEWEST") ) / 86400 ))
  [ "$AGE_D" -le 8 ] && pass "panel backup ${AGE_D}d old" || fail "panel backup ${AGE_D}d old — backup cron broken?"
else
  skip "no panel backup yet (run: gakctl.sh backup)"
fi

echo "----"
[ "$FAIL" -eq 0 ] && echo "ALL CHECKS PASSED" || echo "$FAIL CHECK(S) FAILED"
exit "$FAIL"
