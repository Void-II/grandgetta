#!/usr/bin/env bash
# Auto-backup restore test: scheduled encrypted backup -> retention
# -> verify -> restore into a clean prefix -> byte comparison.
set -euo pipefail
cd "$(dirname "$0")/.."
BIN="${GG_BIN:-rust/target/release/grandgetta}"
[ -x "$BIN" ] || { echo "SKIP: binary not built ($BIN)"; exit 0; }
command -v curl >/dev/null || { echo "SKIP: curl missing"; exit 0; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"; kill ${PANEL_PID:-} 2>/dev/null || true' EXIT
mkdir -p "$TMP/panel/ui" "$TMP/backups"
printf '{"users":[{"name":"restore-me"}]}' > "$TMP/panel/users.json"
printf 'GAK_BRAND='"'"'Gak'"'"'\n' > "$TMP/panel/settings.env"
# Two stale backups: retention keep=2 must prune the oldest after the
# scheduled run adds a fresh verified one.
for n in 1 2; do printf 'stale%s' "$n" > "$TMP/backups/gak-backup-old$n.tar.gz.enc"; touch -d "@$(( $(date +%s) - 90000 - n ))" "$TMP/backups/gak-backup-old$n.tar.gz.enc"; done
PORT=$((24000 + $$ % 20000))
GAK_BACKUP_PASSPHRASE='auto-backup-test-passphrase' \
GAK_AUTO_BACKUP=1 GAK_AUTO_BACKUP_INTERVAL_HOURS=24 GAK_AUTO_BACKUP_KEEP=2 \
GAK_AUTO_BACKUP_DIR="$TMP/backups" GAK_SETTINGS_FILE="$TMP/panel/settings.env" \
  "$BIN" serve --bind 127.0.0.1 --port "$PORT" --root "$TMP/panel/ui" >"$TMP/panel.log" 2>&1 &
PANEL_PID=$!
for _ in $(seq 1 30); do
  ls "$TMP"/backups/gak-backup-*.tar.gz.enc 2>/dev/null | grep -v old && break
  sleep 1
done
kill "$PANEL_PID" 2>/dev/null || true; PANEL_PID=
NEW="$(ls -t "$TMP"/backups/gak-backup-*.tar.gz.enc | grep -v old | head -1)"
[ -n "$NEW" ] || { echo "FAIL: scheduled backup not created"; cat "$TMP/panel.log"; exit 1; }
COUNT="$(ls "$TMP"/backups/gak-backup-*.tar.gz.enc | wc -l)"
[ "$COUNT" = "2" ] || { echo "FAIL: retention keep=2 left $COUNT backups"; exit 1; }
export GAK_BACKUP_PASSPHRASE='auto-backup-test-passphrase'
"$BIN" backup verify "$NEW" >/dev/null
mkdir -p "$TMP/restored"
"$BIN" backup restore "$NEW" --target-prefix "$TMP/restored" --yes >/dev/null
cmp "$TMP/panel/users.json" "$TMP/restored$TMP/panel/users.json"
cmp "$TMP/panel/settings.env" "$TMP/restored$TMP/panel/settings.env"
# Destination upload: fake curl proves WebDAV PUT of the .enc file only,
# with the password in stdin config, never in argv.
mkdir -p "$TMP/bin" "$TMP/panel2/ui" "$TMP/backups2"
cat > "$TMP/bin/curl" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$CURL_LOG.argv"
cat >> "$CURL_LOG.stdin"
FAKE
chmod +x "$TMP/bin/curl"
cp "$TMP/panel/users.json" "$TMP/panel2/users.json"
cp "$TMP/panel/settings.env" "$TMP/panel2/settings.env"
CURL_LOG="$TMP/curl" PATH="$TMP/bin:$PATH" GAK_BACKUP_PASSPHRASE='auto-backup-test-passphrase' GAK_WEBDAV_PASSWORD='webdav-secret' GAK_AUTO_BACKUP=1 GAK_AUTO_BACKUP_DESTINATION=webdav GAK_AUTO_BACKUP_WEBDAV_URL='https://dav.example.com/backups' GAK_AUTO_BACKUP_WEBDAV_USER='kasra' GAK_AUTO_BACKUP_DIR="$TMP/backups2" GAK_SETTINGS_FILE="$TMP/panel2/settings.env"   "$BIN" serve --bind 127.0.0.1 --port $((PORT+1)) --root "$TMP/panel2/ui" >"$TMP/panel2.log" 2>&1 &
PANEL_PID=$!
for _ in $(seq 1 30); do [ -s "$TMP/curl.argv" ] && break; sleep 1; done
kill "$PANEL_PID" 2>/dev/null || true; PANEL_PID=
grep -q 'https://dav.example.com/backups/gak-backup-.*\.enc' "$TMP/curl.argv"
! grep -q 'webdav-secret' "$TMP/curl.argv"
grep -q 'webdav-secret' "$TMP/curl.stdin"
echo "PASS auto-backup scheduled encrypted backup + retention + verify + restore + webdav upload"
