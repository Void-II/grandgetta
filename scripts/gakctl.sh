#!/usr/bin/env bash
# Grandgetta — management helper. Usage: bash scripts/gakctl.sh <command>
#   status      services + exit IPs + listening ports + disk/RAM
#   health      full healthcheck (scripts/healthcheck.sh), exit code = failures
#   tor-new-ip  fresh Tor circuit (new exit IP)    tor-ip   current Tor exit
#   warp-ip     current WARP exit check
#   backup      ENCRYPTED backup (default) -> /root/gak-backups/*.tar.gz.enc
#               via `grandgetta backup create --encrypt` (keeps last 4).
#               Passphrase: GAK_BACKUP_PASSPHRASE env, or the root-only
#               env file /etc/gak-panel/backup.env (mode 0600, dir 0700):
#                 GAK_BACKUP_PASSPHRASE='...'
#               encrypted_backup is ON by default; with no passphrase the
#               backup is SKIPPED loudly — never a plaintext DB copy.
#               Plaintext copy only if explicitly disabled with
#               GAK_ENCRYPTED_BACKUP=0 (env or backup.env).
#   restore <dir|.enc>  restore a backup (asks nothing; agent confirms first)
#   restart     restart panel + tor + mtproto (warn users: brief disconnect)
#   logs [svc]  last 50 log lines (x-ui|tor|gak-mtproto|gak-dns)
#   check       grandgetta checker --self (ports + exit IP, real probes)
#   links       Telegram MTProto/SOCKS links + DNS info (+QR if qrencode)
#   dns         test local DNS service + show DoH/DoT endpoints
#   speed       quick download speed test (Cloudflare)
#   probe       detect free-server profile/access (root/sudo/no-root) [--fa]
#   backup-full encrypted full backup (grandgetta backup) · verify/restore-full <file>
#   user ...    no-root mode (gak_user_mode.sh init/start/stop/status)
#   agent ...   agent control plane (grandgetta agent): plan/budget/health/
#               doctor/explain/carriers/prompt — JSON, cost+budget before acting
#   update [check|apply]  self-update from GitHub (backup + rollback built in)
#   auto-update on|off|status  daily auto-update (systemd timer / cron)
set -uo pipefail
cmd="${1:-status}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# Rust core is required for helper commands.
GAK_BIN=""
for c in "$HERE/../grandgetta" "$HERE/grandgetta" "$(command -v grandgetta 2>/dev/null)"; do
  [ -n "$c" ] && [ -x "$c" ] && GAK_BIN="$c" && break
done
need_bin() { [ -n "$GAK_BIN" ] || { echo "grandgetta Rust binary not found — build rust/ or install the binary first." >&2; exit 1; }; }

# ---- backup settings (GG-02/GG-12) -------------------------------------
# Root-only env file holding the backup passphrase. Override the path
# only for tests / no-root installs (GAK_BACKUP_ENV); production default:
BACKUP_ENV="${GAK_BACKUP_ENV:-/etc/gak-panel/backup.env}"
BACKUP_DIR="${GAK_BACKUP_DIR:-/root/gak-backups}"

# Parse (never source) KEY=value lines for the two backup keys, so a
# stray line in backup.env cannot execute as root. Real env wins.
load_backup_env() {
  [ -f "$BACKUP_ENV" ] || return 0
  local perms line key val
  perms="$(stat -c %a "$BACKUP_ENV" 2>/dev/null || echo '')"
  case "$perms" in
    600|400) ;;
    *) echo "ERROR: $BACKUP_ENV has mode ${perms:-unknown}, must be 0600 (it holds the backup passphrase) — refusing to read it. Fix: chmod 600 $BACKUP_ENV" >&2; return 1 ;;
  esac
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    key="${line%%=*}"; val="${line#*=}"
    [ "$key" = "$line" ] && continue
    val="${val%\"}"; val="${val#\"}"; val="${val%\'}"; val="${val#\'}"
    val="${val//\'\\\'\'/\'}"
    case "$key" in
      GAK_BACKUP_PASSPHRASE) [ -n "${GAK_BACKUP_PASSPHRASE:-}" ] || GAK_BACKUP_PASSPHRASE="$val" ;;
      GAK_ENCRYPTED_BACKUP)  [ -n "${GAK_ENCRYPTED_BACKUP:-}" ]  || GAK_ENCRYPTED_BACKUP="$val" ;;
    esac
  done < "$BACKUP_ENV"
  [ -n "${GAK_BACKUP_PASSPHRASE:-}" ] && export GAK_BACKUP_PASSPHRASE
  return 0
}

# encrypted_backup defaults ON; only an explicit off value disables it.
encrypted_backup_on() {
  case "$(printf '%s' "${GAK_ENCRYPTED_BACKUP:-1}" | tr '[:upper:]' '[:lower:]')" in
    0|false|no|off|n) return 1 ;;
    *) return 0 ;;
  esac
}

# Backup tree perms: dirs 0700 (need x to traverse), files 0600.
# Never a recursive 600 — that strips x from directories.
fix_backup_perms() { # dir
  [ -d "$1" ] || return 0
  find "$1" -type d -exec chmod 700 {} + 2>/dev/null || true
  find "$1" -type f -exec chmod 600 {} + 2>/dev/null || true
}

do_backup() (
  umask 077
  load_backup_env || exit 1
  mkdir -p "$BACKUP_DIR" || { echo "ERROR: cannot create $BACKUP_DIR" >&2; exit 1; }
  chmod 700 "$BACKUP_DIR"
  if encrypted_backup_on; then
    if [ -z "${GAK_BACKUP_PASSPHRASE:-}" ]; then
      echo "ERROR: encrypted_backup is ON (default) but no backup passphrase is set — SKIPPING backup, NO plaintext copy made." >&2
      echo "ERROR: set GAK_BACKUP_PASSPHRASE in $BACKUP_ENV (root-only, mode 0600), e.g.:" >&2
      echo "ERROR:   install -d -m 700 $(dirname "$BACKUP_ENV") && printf \"GAK_BACKUP_PASSPHRASE='%s'\\n\" 'YOUR-PASSPHRASE' > $BACKUP_ENV && chmod 600 $BACKUP_ENV" >&2
      echo "ERROR: (or explicitly opt out with GAK_ENCRYPTED_BACKUP=0 — not recommended)" >&2
      exit 1
    fi
    need_bin
    # Rust core archives panel DB + configs and encrypts; on failure it
    # removes its own plaintext staging archive.
    GAK_BACKUP_PASSPHRASE="$GAK_BACKUP_PASSPHRASE" \
      "$GAK_BIN" backup create --encrypt --out "$BACKUP_DIR" --keep 4 || {
        echo "ERROR: encrypted backup failed — no plaintext fallback taken." >&2; exit 1; }
    # No plaintext copies left: drop tool-owned plaintext archives.
    for plain in "$BACKUP_DIR"/gak-backup-*.tar.gz; do
      [ -f "$plain" ] || continue
      echo "Removing plaintext backup archive left in $BACKUP_DIR: $plain" >&2
      rm -f "$plain"
    done
    # Legacy plaintext dated dirs are user data: flag loudly, never
    # silently delete; healthcheck fails until they are dealt with.
    for legacy in "$BACKUP_DIR"/*/x-ui.db; do
      [ -f "$legacy" ] || continue
      echo "WARNING: legacy PLAINTEXT panel DB backup still on disk: $legacy — encrypt it (gakctl.sh backup) and remove the plaintext copy." >&2
    done
    fix_backup_perms "$BACKUP_DIR"
    echo "Encrypted backup written to $BACKUP_DIR (copy it off-server; passphrase in $BACKUP_ENV)"
  else
    echo "WARNING: GAK_ENCRYPTED_BACKUP=0 — writing a PLAINTEXT backup. Anyone with this file has your panel DB." >&2
    DEST="$BACKUP_DIR/$(date +%F-%H%M%S)"
    mkdir -p "$DEST"; chmod 700 "$DEST"
    cp -a /etc/x-ui/x-ui.db "$DEST/" 2>/dev/null || echo "panel DB not at /etc/x-ui/x-ui.db — find via: x-ui settings"
    cp -a /etc/tor/torrc "$DEST/" 2>/dev/null || true
    cp -a /etc/gak-panel "$DEST/gak-panel-etc" 2>/dev/null || true
    cp -a /root/gak-panel-summary.txt "$DEST/" 2>/dev/null || true
    fix_backup_perms "$BACKUP_DIR"
    # keep last 4 dated backups
    ls -1dt "$BACKUP_DIR"/*/ 2>/dev/null | tail -n +5 | xargs -r rm -rf
    echo "Plaintext backup written to $DEST (copy it off-server, encrypted)"
  fi
)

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
    COOKIE_HEX="$(od -An -tx1 "$COOKIE" | tr -d ' 
')"
    exec 3<>/dev/tcp/127.0.0.1/9051
    printf 'AUTHENTICATE %s
' "$COOKIE_HEX" >&3; IFS= read -r -u 3 line; echo "$line"
    printf 'SIGNAL NEWNYM
' >&3; IFS= read -r -u 3 line; echo "$line"
    printf 'QUIT
' >&3; exec 3<&- 3>&-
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
    do_backup
    ;;
  restore)
    SRC="${2:-}"
    if [ -n "$SRC" ] && [ -f "$SRC" ]; then
      # Encrypted archive: delegate to the Rust core restore.
      load_backup_env || exit 1
      need_bin; exec "$GAK_BIN" backup restore "$SRC" "${@:3}"
    fi
    [ -n "$SRC" ] && [ -d "$SRC" ] || { echo "Usage: $0 restore /root/gak-backups/<date>|<archive.tar.gz.enc>" >&2; exit 1; }
    echo "Restoring from $SRC — current DB backed up first."
    if ! bash "$0" backup; then
      echo "ERROR: pre-restore backup failed — restore ABORTED (fix the backup first, e.g. set the passphrase in $BACKUP_ENV)." >&2
      exit 1
    fi
    umask 077
    [ -f "$SRC/x-ui.db" ] && cp -a "$SRC/x-ui.db" /etc/x-ui/x-ui.db
    [ -f "$SRC/torrc" ] && cp -a "$SRC/torrc" /etc/tor/torrc
    systemctl restart x-ui tor 2>/dev/null || true
    echo "Restored. Verify: bash $0 health"
    ;;
  check)
    need_bin; exec "$GAK_BIN" checker --self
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
    need_bin; "$GAK_BIN" checker --dns 127.0.0.1:5353 || true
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
  probe) need_bin; exec "$GAK_BIN" probe "${@:2}" ;;
  backup-full)
    # Same policy as `backup`: encrypted by default, passphrase from the
    # root-only env file, refuse plaintext when encrypted_backup is on.
    umask 077
    load_backup_env || exit 1
    need_bin
    if encrypted_backup_on; then
      [ -n "${GAK_BACKUP_PASSPHRASE:-}" ] || {
        echo "ERROR: encrypted_backup is ON (default) but no passphrase in env or $BACKUP_ENV — refusing plaintext backup." >&2; exit 1; }
      case " $* " in *" --encrypt "*) exec "$GAK_BIN" backup create "${@:2}" ;;
        *) exec "$GAK_BIN" backup create --encrypt "${@:2}" ;; esac
    fi
    echo "WARNING: GAK_ENCRYPTED_BACKUP=0 — backup-full will be PLAINTEXT unless --encrypt is passed." >&2
    exec "$GAK_BIN" backup create "${@:2}" ;;
  verify) load_backup_env || exit 1; need_bin; exec "$GAK_BIN" backup verify "${@:2}" ;;
  restore-full) umask 077; load_backup_env || exit 1; need_bin; exec "$GAK_BIN" backup restore "${@:2}" ;;
  user) exec bash "$HERE/gak_user_mode.sh" "${@:2}" ;;
  update) need_bin; exec "$GAK_BIN" update "${@:2}" ;;
  auto-update) need_bin; exec "$GAK_BIN" update auto "${@:2}" ;;
  agent|plan|budget|doctor|explain|carriers|prompt)
    need_bin
    if [ "$cmd" = agent ]; then exec "$GAK_BIN" agent "${@:2}";
    else exec "$GAK_BIN" agent "$cmd" "${@:2}"; fi
    ;;
  *)
    echo "Usage: $0 {status|health|check|links|dns|speed|tor-new-ip|tor-ip|warp-ip|backup|restore <dir>|probe|backup-full|verify <f>|restore-full <f>|user <cmd>|restart|logs [svc]|update [check|apply]|auto-update on|off|status|agent <plan|budget|health|doctor|explain|carriers|prompt|update> ...}" >&2
    exit 1 ;;
esac
