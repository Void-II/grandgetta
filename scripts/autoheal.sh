#!/usr/bin/env bash
# Grandgetta — autoheal: restart a dead service ONCE per cooldown, log it.
# Cron example (every 5 min):
#   */5 * * * * bash /usr/local/share/gak-panel/scripts/autoheal.sh >>/var/log/gak-panel/autoheal.log 2>&1
# Never loops: a service restarted in the last 30 min is left alone and
# reported, so a truly broken config surfaces instead of restart-storming.
set -uo pipefail
STATE_DIR="/var/lib/gak-panel/autoheal"
mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="/tmp/gak-autoheal"
mkdir -p "$STATE_DIR"
COOLDOWN=1800
NOW="$(date +%s)"

for s in x-ui tor gak-mtproto gak-dns haproxy nginx; do
  systemctl list-unit-files "$s.service" 2>/dev/null | grep -q "$s" || continue
  systemctl is-active --quiet "$s" && continue
  LAST="$(cat "$STATE_DIR/$s" 2>/dev/null || echo 0)"
  if [ $((NOW - LAST)) -lt "$COOLDOWN" ]; then
    echo "$(date -Is) $s still down, restarted $(( (NOW - LAST) / 60 ))m ago — NOT restarting again; human/agent needed: journalctl -u $s -n 50"
    continue
  fi
  echo "$(date -Is) $s is down — restarting once"
  echo "$NOW" > "$STATE_DIR/$s"
  systemctl restart "$s" 2>/dev/null || true
  sleep 3
  systemctl is-active --quiet "$s" \
    && echo "$(date -Is) $s recovered" \
    || echo "$(date -Is) $s STILL down after restart — check: journalctl -u $s -n 50"
done
