#!/usr/bin/env bash
# Grandgetta — NO-ROOT mode for free servers without root access.
# Everything lives in ~/.gak-panel, all ports >1024, services supervised by
# pidfiles (or systemd --user if available). Honest limits: no BBR/firewall/
# fail2ban (kernel/root features), no port 443 unless the provider forwards
# it, and shared web hosting that kills long-running processes cannot run a
# proxy at all — see docs/fa/free-servers-full.md.
#
#   gak_user_mode.sh install  user-space install (binary+UI, high port, no root)
#   gak_user_mode.sh init     create ~/.gak-panel layout + services.conf template
#   gak_user_mode.sh start|stop|restart|status|logs [name]
# services.conf lines:  name|command...   (binaries you placed in ~/.gak-panel/bin)
set -uo pipefail
BASE="${GAK_HOME:-$HOME/.gak-panel}"
CONF="$BASE/services.conf"

init() {
  mkdir -p "$BASE"/{bin,etc,db,logs,run,backups}
  chmod 700 "$BASE"
  if [ ! -f "$CONF" ]; then
    cat > "$CONF" <<'EOF'
# name|command  — uncomment after placing binaries in ~/.gak-panel/bin
# panel|~/.gak-panel/bin/x-ui run
# tor|tor -f ~/.gak-panel/etc/torrc
# mtproto|~/.gak-panel/bin/mtg run ~/.gak-panel/etc/mtg.toml
# dns|~/.gak-panel/bin/dnsproxy -l 127.0.0.1 -p 15353 -u https://dns.google/dns-query
EOF
  fi
  cat > "$BASE/etc/torrc.example" <<EOF
SocksPort 127.0.0.1:19050
DataDirectory $BASE/db/tor
ExitNodes {us}
StrictNodes 0
EOF
  cat > "$BASE/etc/sing-box-nano.json" <<'EOF'
{"log":{"level":"warn","timestamp":true},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":18443,"users":[{"uuid":"REPLACE_UUID","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"www.microsoft.com","reality":{"enabled":true,"handshake":{"server":"www.microsoft.com","server_port":443},"private_key":"REPLACE_PRIVATE_KEY","short_id":[""]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
EOF
  local self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  cat > "$BASE/keepalive.sh" <<EOF
#!/usr/bin/env bash
# Cron-safe keepalive for sleep/idle free servers (no root, no systemd).
export GAK_HOME="$BASE"
exec bash "$self" start
EOF
  chmod +x "$BASE/keepalive.sh" 2>/dev/null || true
  echo "✅ no-root layout ready: $BASE"
  echo "Ports (all >1024): panel 12053 · reality 18443 · mtproto 18446 · socks 11080 · http-proxy 12081 · dns 15353 · tor 19050"
  echo "Next: put binaries in $BASE/bin, edit $CONF, then: $0 start"
  if systemctl --user status >/dev/null 2>&1; then
    echo "systemd --user available: prefer user units with Restart=on-failure + loginctl enable-linger (may need admin)."
  else
    echo "No systemd --user: pidfile supervisor will be used; add a cron @reboot line so services survive restarts:"
    echo "  @reboot $0 start"
  fi
}

install_user() {
  init
  local src="$(cd "$(dirname "$0")/.." && pwd)"
  if [ -x "$src/rust/target/release/grandgetta" ]; then
    cp "$src/rust/target/release/grandgetta" "$BASE/bin/grandgetta"
  elif command -v grandgetta >/dev/null 2>&1; then
    cp "$(command -v grandgetta)" "$BASE/bin/grandgetta"
  elif [ -f "$src/rust/Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    (cd "$src/rust" && cargo build --release && cp target/release/grandgetta "$BASE/bin/grandgetta")
  else
    echo "No prebuilt grandgetta binary and no cargo: install Rust (rustup) or place the binary in $BASE/bin" >&2; return 1
  fi
  chmod +x "$BASE/bin/grandgetta"
  mkdir -p "$BASE/ui" "$BASE/assets"
  cp -a "$src/ui/." "$BASE/ui/" 2>/dev/null || true
  cp -a "$src/assets/grandgetta.webp" "$BASE/assets/" 2>/dev/null || true
  local port="${GAK_PANEL_PORT:-12053}" workers="${GAK_WORKERS:-1}"
  if ! grep -q '^panel|' "$CONF" 2>/dev/null; then
    echo "panel|GAK_WORKERS=$workers $BASE/bin/grandgetta serve --bind 127.0.0.1 --port $port --root $BASE/ui" >> "$CONF"
  fi
  # Optional cron survival: @reboot + 5-min keepalive (only if crontab exists)
  if command -v crontab >/dev/null 2>&1; then
    ( crontab -l 2>/dev/null | grep -v 'gak_user_mode.sh start' || true
      echo "@reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start # grandgetta no-root"
      echo "*/5 * * * * GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start >/dev/null 2>&1 # grandgetta keepalive"
    ) | crontab - 2>/dev/null && echo "cron @reboot + keepalive installed" || echo "cron not writable — add @reboot manually"
  fi
  echo "No-root install ready. Start: bash $0 start · Panel: http://127.0.0.1:$port"
  echo "sing-box nano template: $BASE/etc/sing-box-nano.json (fill UUID/private_key, high port 18443)"
}

each_service() { grep -vE '^\s*(#|$)' "$CONF" 2>/dev/null || true; }

start_one() {
  local name="$1" cmd="$2" pidf="$BASE/run/$1.pid"
  if [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; then
    echo "$name: already running (pid $(cat "$pidf"))"; return 0
  fi
  cmd="${cmd//\~/$HOME}"
  ( cd "$BASE" && GG_PIDF="$pidf" setsid nohup bash -c 'echo $$ > "$GG_PIDF"; exec env '"$cmd" >>"$BASE/logs/$name.log" 2>&1 & )
  sleep 1
  if kill -0 "$(cat "$pidf")" 2>/dev/null; then echo "$name: started (pid $(cat "$pidf"))"
  else echo "$name: FAILED to start — see $BASE/logs/$name.log" >&2; return 1; fi
}

stop_one() {
  local pidf="$BASE/run/$1.pid"
  if [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null; then
    kill -- "-$(cat "$pidf")" 2>/dev/null || kill "$(cat "$pidf")" 2>/dev/null; sleep 1
    kill -9 -- "-$(cat "$pidf")" 2>/dev/null || kill -9 "$(cat "$pidf")" 2>/dev/null || true
    echo "$1: stopped"
  else echo "$1: not running"; fi
  rm -f "$pidf"
}

cmd="${1:-status}"; only="${2:-}"
case "$cmd" in
  init) init ;;
  install) install_user ;;
  start|stop|restart|status)
    [ -f "$CONF" ] || { echo "run: $0 init first" >&2; exit 1; }
    rc=0; found=0
    while IFS='|' read -r name command; do
      [ -z "$name" ] && continue
      [ -n "$only" ] && [ "$only" != "$name" ] && continue
      found=1
      case "$cmd" in
        start) start_one "$name" "$command" || rc=1 ;;
        stop) stop_one "$name" ;;
        restart) stop_one "$name"; start_one "$name" "$command" || rc=1 ;;
        status)
          pidf="$BASE/run/$name.pid"
          if [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null
          then echo "$name: running (pid $(cat "$pidf"))"
          else echo "$name: stopped"; fi ;;
      esac
    done <<EOF
$(each_service)
EOF
    [ "$found" = 1 ] || echo "no services enabled in $CONF (uncomment lines first)"
    exit $rc ;;
  logs) tail -n 50 "$BASE/logs/${only:-panel}.log" 2>/dev/null || echo "no log yet" ;;
  *) echo "Usage: $0 {install|init|start|stop|restart|status|logs} [name]" >&2; exit 1 ;;
esac
