#!/usr/bin/env bash
# Grandgetta — Altare sandbox mode (proot, no systemd, ONE public port).
# Altare free sandbox: persistent Ubuntu, SSH root, no systemd, 1 allocation.
# This runs the panel binary directly (no service manager), supervised by a
# pidfile + restart loop, bound to the single allocated port.
#   GG_PORT=<allocation port> scripts/altare-sandbox.sh start|stop|status
#   GG_BIN=/path/to/grandgetta   (default: ./grandgetta, then PATH)
# Panel access: the allocated port, or SSH tunnel:
#   ssh -L 8787:127.0.0.1:$GG_PORT root@<node>.altare.global -p <ssh-port>
set -uo pipefail
BASE="${GAK_HOME:-$HOME/.gak-panel}"; mkdir -p "$BASE/run" "$BASE/logs"
PORT="${GG_PORT:-8787}"; BIND="${GG_BIND:-0.0.0.0}"
BIN="${GG_BIN:-}"; [ -z "$BIN" ] && [ -x ./grandgetta ] && BIN=./grandgetta
[ -z "$BIN" ] && BIN="$(command -v grandgetta || true)"
PIDF="$BASE/run/altare-sandbox.pid"; LOG="$BASE/logs/altare-sandbox.log"
alive() { [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; }
case "${1:-status}" in
  start)
    [ -n "$BIN" ] && [ -x "$BIN" ] || { echo "Grandgetta binary not found: set GG_BIN=/path/to/grandgetta" >&2; exit 1; }
    alive && { echo "already running pid $(cat "$PIDF") port $PORT"; exit 0; }
    command -v systemctl >/dev/null 2>&1 || echo "no systemd (sandbox/proot): direct run + pidfile supervisor"
    nohup bash -c "while true; do \"$BIN\" serve --bind \"$BIND\" --port \"$PORT\"; echo \"[sandbox] exited, restart in 3s\"; sleep 3; done" >>"$LOG" 2>&1 &
    echo $! > "$PIDF"; sleep 1
    alive && echo "Grandgetta sandbox mode: pid $(cat "$PIDF") http://$BIND:$PORT (one port, no systemd)" || { echo "failed, see $LOG" >&2; exit 1; } ;;
  stop) alive && kill "$(cat "$PIDF")" && rm -f "$PIDF" && echo stopped || echo "not running" ;;
  status) alive && echo "running pid $(cat "$PIDF") port $PORT" || echo "stopped" ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
