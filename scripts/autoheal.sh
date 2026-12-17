#!/usr/bin/env bash
# Grandgetta — autoheal: restart a dead service ONCE per cooldown, log it.
# Cron example (every 5 min):
#   */5 * * * * bash /usr/local/share/gak-panel/scripts/autoheal.sh >>/var/log/gak-panel/autoheal.log 2>&1
# Never loops: a service restarted in the last 30 min is left alone and
# reported, so a truly broken config surfaces instead of restart-storming.
# Covers, in order:
#   1. system units: panel (x-ui/grandgetta), sing-box, xray, tor, ...
#   2. systemd --user supervisor unit (grandgetta-noroot) if installed
#   3. no-root pidfile services (~/.gak-panel/services.conf): a dead
#      pidfile process (pid + starttime check, pid-reuse safe) is
#      actually restarted via gak_user_mode.sh start <name>, not just
#      reported. Set GAK_HOME to override the no-root base.
set -uo pipefail
umask 077
STATE_DIR="${GAK_AUTOHEAL_STATE:-/var/lib/gak-panel/autoheal}"
mkdir -p "$STATE_DIR" 2>/dev/null || STATE_DIR="/tmp/gak-autoheal"
mkdir -p "$STATE_DIR"; chmod 700 "$STATE_DIR" 2>/dev/null || true
# One autoheal at a time: cron + healthcheck --heal overlapping both
# passed the cooldown check and restarted the same service twice.
if command -v flock >/dev/null 2>&1; then
  exec 9>"$STATE_DIR/.autoheal.lock"
  if ! flock -n 9; then
    echo "$(date -Is) another autoheal is running — skipping"
    exit 0
  fi
fi
COOLDOWN="${GAK_AUTOHEAL_COOLDOWN:-1800}"
NOW="$(date +%s)"
HERE="$(cd "$(dirname "$0")" && pwd)"
BASE="${GAK_HOME:-$HOME/.gak-panel}"

# cooldown_ok <key>: 0 if this key may be restarted now (and records it)
cooldown_ok() {
  local last
  last="$(cat "$STATE_DIR/$1" 2>/dev/null || echo 0)"
  case "$last" in ''|*[!0-9]*) last=0 ;; esac
  if [ $((NOW - last)) -lt "$COOLDOWN" ]; then
    echo "$(date -Is) $1 still down, restarted $(( (NOW - last) / 60 ))m ago — NOT restarting again; human/agent needed"
    return 1
  fi
  printf '%s\n' "$NOW" > "$STATE_DIR/.$1.tmp.$$" && mv "$STATE_DIR/.$1.tmp.$$" "$STATE_DIR/$1"
  chmod 600 "$STATE_DIR/$1" 2>/dev/null || true
  return 0
}

# 1. System units (only those installed). x-ui = Sanaei panel + xray;
# sing-box/xray/grandgetta cover standalone cores and the Go/Rust panel.
for s in x-ui sing-box xray grandgetta tor gak-mtproto gak-dns haproxy nginx; do
  systemctl list-unit-files "$s.service" 2>/dev/null | grep -q "$s" || continue
  systemctl is-active --quiet "$s" && continue
  cooldown_ok "$s" || { echo "  check: journalctl -u $s -n 50"; continue; }
  echo "$(date -Is) $s is down — restarting once"
  systemctl restart "$s" 2>/dev/null || true
  sleep 3
  systemctl is-active --quiet "$s" \
    && echo "$(date -Is) $s recovered" \
    || echo "$(date -Is) $s STILL down after restart — check: journalctl -u $s -n 50"
done

# 2. systemd --user supervisor unit, when installed for this user.
if systemctl --user list-unit-files grandgetta-noroot.service >/dev/null 2>&1 \
   && systemctl --user list-unit-files grandgetta-noroot.service 2>/dev/null | grep -q grandgetta-noroot \
   && ! systemctl --user is-active --quiet grandgetta-noroot.service 2>/dev/null; then
  if cooldown_ok "user-grandgetta-noroot"; then
    echo "$(date -Is) grandgetta-noroot (user supervisor) is down — restarting once"
    systemctl --user restart grandgetta-noroot.service 2>/dev/null || true
    sleep 3
    systemctl --user is-active --quiet grandgetta-noroot.service \
      && echo "$(date -Is) grandgetta-noroot recovered" \
      || echo "$(date -Is) grandgetta-noroot STILL down — check: journalctl --user -u grandgetta-noroot -n 50"
  fi
fi

# 3. No-root pidfile services: restart the dead ones for real.
# pid_alive mirrors gak_user_mode.sh: pidfile "<pid> <starttime>",
# starttime = field 22 of /proc/<pid>/stat (pid-reuse guard).
proc_starttime() {
  local stat rest
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  rest="${stat##*) }"
  # shellcheck disable=SC2086
  set -- $rest
  printf '%s' "${20:-}"
}
pid_alive() {
  local pid start cur
  [ -f "$1" ] || return 1
  read -r pid start < "$1" 2>/dev/null || return 1
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$pid" 2>/dev/null || return 1
  [ -n "${start:-}" ] || return 1
  cur="$(proc_starttime "$pid")" || return 1
  [ -n "$cur" ] && [ "$cur" = "$start" ]
}

if [ -f "$BASE/services.conf" ] && [ -f "$HERE/gak_user_mode.sh" ]; then
  while IFS='|' read -r name _command; do
    [ -z "$name" ] && continue
    case "$name" in \#*) continue ;; esac
    pid_alive "$BASE/run/$name.pid" && continue
    cooldown_ok "pidfile-$name" || { echo "  check: $BASE/logs/$name.log"; continue; }
    echo "$(date -Is) $name (no-root pidfile service) is DEAD — restarting"
    if GAK_HOME="$BASE" bash "$HERE/gak_user_mode.sh" start "$name"; then
      echo "$(date -Is) $name recovered"
    else
      echo "$(date -Is) $name STILL down after restart — check: $BASE/logs/$name.log"
    fi
  done <<EOF
$(grep -vE '^\s*(#|$)' "$BASE/services.conf" 2>/dev/null || true)
EOF
fi
