#!/usr/bin/env bash
# GG-02 / GG-05 regression tests.
# GG-02: encrypted_backup defaults ON; with no passphrase the backup must
#        be skipped loudly and NO plaintext copy may be created.
# GG-05: an existing sing-box config that fails `sing-box check` must be
#        quarantined (0600) and regenerated, never kept as-is.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# --- GG-02 -----------------------------------------------------------------
mkdir -p "$tmp/backups" "$tmp/etc"
out="$(GAK_BACKUP_ENV="$tmp/etc/backup.env" GAK_BACKUP_DIR="$tmp/backups" \
  bash scripts/gakctl.sh backup 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'NO plaintext copy'; then
  echo "PASS gg02-backup-no-passphrase -- refused loudly, exit=$rc"
else
  echo "FAIL gg02-backup-no-passphrase -- exit=$rc out=$out"; fail=1
fi
if [ -z "$(find "$tmp/backups" -type f -print -quit)" ]; then
  echo "PASS gg02-no-plaintext-file -- backup dir empty"
else
  echo "FAIL gg02-no-plaintext-file -- files created: $(find "$tmp/backups" -type f)"; fail=1
fi
# backup.env with loose perms must be refused, not read.
printf "GAK_BACKUP_PASSPHRASE='x'\n" > "$tmp/etc/backup.env"; chmod 644 "$tmp/etc/backup.env"
out="$(GAK_BACKUP_ENV="$tmp/etc/backup.env" GAK_BACKUP_DIR="$tmp/backups" \
  bash scripts/gakctl.sh backup 2>&1)"; rc=$?
if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -q 'must be 0600'; then
  echo "PASS gg02-backup-env-perms -- loose backup.env refused"
else
  echo "FAIL gg02-backup-env-perms -- exit=$rc out=$out"; fail=1
fi

# --- GG-05 -----------------------------------------------------------------
# Extract setup_singbox_inner from the installer and run it against a fake
# sing-box whose `check` rejects the pre-existing config but accepts the
# regenerated one, and whose key generation is deterministic.
mkdir -p "$tmp/base/etc" "$tmp/base/bin"
cat > "$tmp/base/bin/sing-box" <<'FAKE'
#!/usr/bin/env bash
case "$1" in
  check) grep -q '"private_key":"FAKEPRIV"' "$3" ;;
  generate)
    case "$2" in
      uuid) echo "11111111-2222-4333-8444-555555555555" ;;
      reality-keypair) printf 'PrivateKey: FAKEPRIV\nPublicKey: FAKEPUB\n' ;;
    esac ;;
  *) exit 1 ;;
esac
FAKE
chmod +x "$tmp/base/bin/sing-box"
cfg="$tmp/base/etc/sing-box.json"
printf '{"broken":true}\n' > "$cfg"; chmod 644 "$cfg"
# Pull the function body out of the installer without running the installer.
awk '/^setup_singbox_inner\(\) \{/,/^\}/' scripts/gak_user_mode.sh > "$tmp/fn.sh"
grep -q 'quarantined=' "$tmp/fn.sh" || { echo "FAIL gg05-extract -- quarantine code not found"; exit 1; }
(
  BASE="$tmp/base"; export BASE
  GAK_HOST="127.0.0.1"; export GAK_HOST
  remove_service() { :; }
  # shellcheck disable=SC1091
  . "$tmp/fn.sh"
  setup_singbox_inner
) > "$tmp/gg05.log" 2>&1
q="$(find "$tmp/base/etc" -name 'sing-box.json.invalid-*' -print -quit)"
if [ -n "$q" ] && grep -q '"broken":true' "$q"; then
  echo "PASS gg05-invalid-config-quarantined -- $q"
else
  echo "FAIL gg05-invalid-config-quarantined -- log: $(cat "$tmp/gg05.log")"; fail=1
fi
if [ -n "$q" ] && [ "$(stat -c %a "$q")" = 600 ]; then
  echo "PASS gg05-quarantine-mode-600"
else
  echo "FAIL gg05-quarantine-mode-600"; fail=1
fi
if grep -q '"private_key":"FAKEPRIV"' "$cfg" && [ "$(stat -c %a "$cfg")" = 600 ]; then
  echo "PASS gg05-config-regenerated -- new valid config in place, mode 600"
else
  echo "FAIL gg05-config-regenerated -- cfg: $(cat "$cfg" 2>/dev/null)"; fail=1
fi

[ "$fail" -eq 0 ] && echo "PASS backup-quarantine-regression (GG-02/GG-05)"
exit "$fail"
