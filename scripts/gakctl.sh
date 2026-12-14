#!/usr/bin/env bash
# Grandgetta — management helper. Usage: bash scripts/gakctl.sh <command>
#   status      services + exit IPs + listening ports + disk/RAM
#   health      full healthcheck (scripts/healthcheck.sh), exit code = failures
#   tor-new-ip  fresh Tor circuit (new exit IP)    tor-ip   current Tor exit
#   warp-ip     current WARP exit check
#   backup      panel DB + configs -> /root/gak-backups/<date>/ (keeps last 4)
#   restore <dir>  restore a backup (asks nothing; agent confirms with user first)
#   restart     restart panel + tor + mtproto (warn users: brief disconnect)
#   logs [svc]  last 50 log lines (x-ui|tor|gak-mtproto|gak-dns)
#   check       checker.py --self (ports + exit IP, real probes)
#   links       Telegram MTProto/SOCKS links + DNS info (+QR if qrencode)
#   dns         test local DNS service + show DoH/DoT endpoints
#   speed       quick download speed test (Cloudflare)
#   probe       detect free-server profile/access (root/sudo/no-root) [--fa]
#   backup-full encrypted full backup (gak_backup.py) · verify/restore-full <file>
#   user ...    no-root mode (gak_user_mode.sh init/start/stop/status)
#   agent ...   agent control plane (scripts/gak_agent.py): plan/budget/health/
#               doctor/explain/carriers/prompt — JSON, cost+budget before acting
set -uo pipefail
cmd="${1:-status}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# Rust core is the default path; Python scripts are the optional fallback.
GAK_BIN=""
for c in "$HERE/../grandgetta" "$HERE/grandgetta" "$(command -v grandgetta 2>/dev/null)"; do
  [ -n "$c" ] && [ -x "$c" ] && GAK_BIN="$c" && break
done

case "$cmd" in
  status)
    for s in x-ui tor gak-mtproto gak-dns haproxy nginx; do
      printf '%-14s %s\n' "$s" "$(systemctl is-active "$s" 2>/dev/null || echo inactive/absent)"
    done
    echo "Server exit IP: $(curl -s --max-time 5 https://api.ipify.org || echo '?')"
    echo "Tor exit IP:    $(curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 https://api.ipify.org || echo 'tor not reachable')"
    echo "WARP trace:     $(curl -s --max-time 8 --socks5 127.0.0.1:40000 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null | grep -E '^(ip|warp)=' | tr '\n' ' ' || echo 'warp not reachable')"
    echo "RAM/disk:       $(free -m | awk 'NR==2{print $3"/"$2" MB"}') · $(df -h / | awk 'NR==2{print $4" free"}')"
    ss -tlnp 2>/dev/null | grep -E ':(443|1080|2053|2081|2083|2087|5353|8388|8443|8444|8445|8446|853|9050)\b' || true
    ;;
  health)
    exec bash "$HERE/healthcheck.sh"
    ;;
  tor-new-ip)
    COOKIE=""
    for c in /run/tor/control.authcookie /var/lib/tor/control_auth_cookie; do
      [ -f "$c" ] && COOKIE="$c" && break
    done
    [ -n "$COOKIE" ] || { echo "Tor control cookie not found — is tor running with CookieAuthentication?" >&2; exit 1; }
    python3 - "$COOKIE" <<'PY'
import socket, sys
cookie = open(sys.argv[1], "rb").read().hex()
s = socket.create_connection(("127.0.0.1", 9051), timeout=10)
f = s.makefile("rb")
s.sendall(f"AUTHENTICATE {cookie}\r\n".encode()); print(f.readline().decode().strip())
s.sendall(b"SIGNAL NEWNYM\r\n"); print(f.readline().decode().strip())
s.sendall(b"QUIT\r\n")
PY
    sleep 3
    echo "New Tor exit IP: $(curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 https://api.ipify.org || echo '?')"
    ;;
  tor-ip)
    curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 https://check.torproject.org/api/ip; echo
    ;;
  warp-ip)
    curl -s --max-time 8 --socks5 127.0.0.1:40000 https://www.cloudflare.com/cdn-cgi/trace || echo "warp not reachable"
    ;;
  backup)
    DEST="/root/gak-backups/$(date +%F-%H%M%S)"
    mkdir -p "$DEST"
    cp -a /etc/x-ui/x-ui.db "$DEST/" 2>/dev/null || echo "panel DB not at /etc/x-ui/x-ui.db — find via: x-ui settings"
    cp -a /etc/tor/torrc "$DEST/" 2>/dev/null || true
    cp -a /etc/gak-panel "$DEST/gak-panel-etc" 2>/dev/null || true
    cp -a /root/gak-panel-summary.txt "$DEST/" 2>/dev/null || true
    chmod -R 600 "$DEST"
    # keep last 4 backups
    ls -1dt /root/gak-backups/*/ 2>/dev/null | tail -n +5 | xargs -r rm -rf
    echo "Backup written to $DEST (copy it off-server, encrypted)"
    ;;
  restore)
    SRC="${2:-}"
    [ -n "$SRC" ] && [ -d "$SRC" ] || { echo "Usage: $0 restore /root/gak-backups/<date>" >&2; exit 1; }
    echo "Restoring from $SRC — current DB backed up first."
    bash "$0" backup
    [ -f "$SRC/x-ui.db" ] && cp -a "$SRC/x-ui.db" /etc/x-ui/x-ui.db
    [ -f "$SRC/torrc" ] && cp -a "$SRC/torrc" /etc/tor/torrc
    systemctl restart x-ui tor 2>/dev/null || true
    echo "Restored. Verify: bash $0 health"
    ;;
  check)
    if [ -n "$GAK_BIN" ]; then exec "$GAK_BIN" checker --self;
    else exec python3 "$HERE/checker.py" --self; fi
    ;;
  links)
    IP="$(curl -s --max-time 5 https://api.ipify.org || hostname -I | awk '{print $1}')"
    if [ -f /etc/gak-panel/mtproto.env ]; then
      # shellcheck disable=SC1091
      . /etc/gak-panel/mtproto.env
      echo "Telegram MTProto: tg://proxy?server=${IP}&port=${MTG_PORT:-8446}&secret=${MTG_SECRET}"
      echo "                  https://t.me/proxy?server=${IP}&port=${MTG_PORT:-8446}&secret=${MTG_SECRET}"
      command -v qrencode >/dev/null 2>&1 && qrencode -t ANSIUTF8 "tg://proxy?server=${IP}&port=${MTG_PORT:-8446}&secret=${MTG_SECRET}"
    else
      echo "MTProto: not installed (GAK_MTPROTO=1)"
    fi
    echo "SOCKS5 (Telegram/apps): tg://socks?server=${IP}&port=${GAK_SOCKS_PORT:-1080}&user=<panel-user>&pass=<panel-pass>"
    echo "  (real user/pass live in the panel SOCKS5 inbound — never paste them in chat)"
    echo "HTTP proxy: ${IP}:${GAK_HTTP_PROXY_PORT:-2081} (same user/pass)"
    echo "DNS: local 127.0.0.1:5353; DoH https://<your-domain>:8447/dns-query; DoT <your-domain>:853 (Android Private DNS)"
    ;;
  dns)
    if [ -n "$GAK_BIN" ]; then "$GAK_BIN" checker --dns 127.0.0.1:5353 || true; else python3 "$HERE/checker.py" --dns 127.0.0.1:5353 || true; fi
    systemctl is-active gak-dns 2>/dev/null || echo "gak-dns not active"
    ss -ulnp 2>/dev/null | grep -E ':(5353|53)\b' || true
    ;;
  speed)
    curl -s -o /dev/null -w 'download: %{speed_download} B/s (%{size_download} bytes in %{time_total}s)\n' \
      --max-time 30 "https://speed.cloudflare.com/__down?bytes=25000000" || echo "speed test failed"
    ;;
  restart)
    for s in x-ui tor gak-mtproto gak-dns; do systemctl restart "$s" 2>/dev/null && echo "$s restarted" || echo "$s: absent/failed"; done
    ;;
  logs)
    journalctl -u "${2:-x-ui}" -n 50 --no-pager 2>/dev/null || echo "no journal for ${2:-x-ui}"
    ;;
  probe) if [ -n "$GAK_BIN" ]; then exec "$GAK_BIN" probe "${@:2}"; else exec python3 "$HERE/server_probe.py" "${@:2}"; fi ;;
  backup-full) if [ -n "$GAK_BIN" ]; then exec "$GAK_BIN" backup create "${@:2}"; else exec python3 "$HERE/gak_backup.py" create "${@:2}"; fi ;;
  verify) if [ -n "$GAK_BIN" ]; then exec "$GAK_BIN" backup verify "${@:2}"; else exec python3 "$HERE/gak_backup.py" verify "${@:2}"; fi ;;
  restore-full) if [ -n "$GAK_BIN" ]; then exec "$GAK_BIN" backup restore "${@:2}"; else exec python3 "$HERE/gak_backup.py" restore "${@:2}"; fi ;;
  user) exec bash "$HERE/gak_user_mode.sh" "${@:2}" ;;
  agent|plan|budget|doctor|explain|carriers|prompt)
    if [ -n "$GAK_BIN" ]; then
      if [ "$cmd" = agent ]; then exec "$GAK_BIN" agent "${@:2}";
      else exec "$GAK_BIN" agent "$cmd" "${@:2}"; fi
    elif [ "$cmd" = agent ]; then exec python3 "$HERE/gak_agent.py" "${@:2}";
    else exec python3 "$HERE/gak_agent.py" "$cmd" "${@:2}"; fi
    ;;
  *)
    echo "Usage: $0 {status|health|check|links|dns|speed|tor-new-ip|tor-ip|warp-ip|backup|restore <dir>|probe|backup-full|verify <f>|restore-full <f>|user <cmd>|restart|logs [svc]|agent <plan|budget|health|doctor|explain|carriers|prompt> ...}" >&2
    exit 1 ;;
esac
