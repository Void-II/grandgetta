#!/usr/bin/env bash
# UFW rollback regression: when `ufw --force enable` fails, the
# installer must delete ONLY the rules this install actually added.
# A pre-existing rule (e.g. an admin's 443/tcp from before
# Grandgetta) must survive rollback — `ufw allow` on it succeeds as
# a no-op, which the old code mistook for "we added it".
#
# Isolated: a fake `ufw` stub on PATH, functions extracted from
# install.sh between the ufw-rollback-functions markers. No root,
# no network, no real firewall. Mandatory in tests/run-tests.sh.
set -u
cd "$(dirname "$0")/.." || exit 1
fail=0
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"

# Fake ufw: state = one rule per line in $UFW_STUB_STATE, every
# invocation appended to $UFW_STUB_LOG. Enable/show failures are
# injected via UFW_STUB_ENABLE_RC / UFW_STUB_SHOW_RC.
cat > "$tmp/bin/ufw" <<'FAKE'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$UFW_STUB_LOG"
case "$1" in
  show) # show added
    [ "${UFW_STUB_SHOW_RC:-0}" = 0 ] || exit "$UFW_STUB_SHOW_RC"
    echo "Added user rules (see 'ufw status' for running firewall):"
    while IFS= read -r r; do
      [ -n "$r" ] && echo "ufw allow $r"
    done < "$UFW_STUB_STATE"
    ;;
  allow)
    grep -qx "$2" "$UFW_STUB_STATE" 2>/dev/null || echo "$2" >> "$UFW_STUB_STATE"
    echo "Rule added" ;;
  delete) # delete allow <rule>
    grep -vx "$3" "$UFW_STUB_STATE" > "$UFW_STUB_STATE.tmp" || true
    mv "$UFW_STUB_STATE.tmp" "$UFW_STUB_STATE" ;;
  --force) # --force enable
    exit "${UFW_STUB_ENABLE_RC:-0}" ;;
  status) echo "Status: inactive" ;;
  *) exit 1 ;;
esac
FAKE
chmod +x "$tmp/bin/ufw"
export UFW_STUB_STATE="$tmp/state" UFW_STUB_LOG="$tmp/log"
export PATH="$tmp/bin:$PATH"

# Pull the functions out of the installer without running it.
awk '/^# >>> ufw-rollback-functions/,/^# <<< ufw-rollback-functions/' \
  install.sh > "$tmp/fn.sh"
grep -q '^ufw_configure()' "$tmp/fn.sh" \
  || { echo "FAIL ufw-extract -- ufw_configure not found in install.sh"; exit 1; }
log()  { printf '[test] %s\n' "$*"; }
warn() { printf '[test] WARN: %s\n' "$*" >&2; }
die()  { printf '[test] ERROR: %s\n' "$*" >&2; exit 1; }
# shellcheck disable=SC1091
. "$tmp/fn.sh"

reset_stub() { # pre-existing rules...
  : > "$UFW_STUB_STATE"; : > "$UFW_STUB_LOG"
  for r in "$@"; do echo "$r" >> "$UFW_STUB_STATE"; done
  UFW_STUB_ENABLE_RC=0; UFW_STUB_SHOW_RC=0
  export UFW_STUB_ENABLE_RC UFW_STUB_SHOW_RC
}
check() { # name condition...
  name="$1"; shift
  if "$@"; then echo "PASS $name"; else echo "FAIL $name"; fail=1; fi
}
deletes_are() { # expected delete lines, space-separated ("" = none)
  got="$(grep '^delete ' "$UFW_STUB_LOG" | tr '\n' ';')"
  [ "$got" = "$1" ]
}
state_has()     { grep -qx "$1" "$UFW_STUB_STATE"; }
state_lacks()   { ! grep -qx "$1" "$UFW_STUB_STATE"; }

# --- 1. Core regression: pre-existing 443/tcp + new 8443/tcp,
#        enable fails -> delete called ONLY for 8443/tcp.
reset_stub 22/tcp 443/tcp
UFW_STUB_ENABLE_RC=1
ufw_configure "22" "443 8443" "" "" >/dev/null 2>&1; rc=$?
check "ufw-enable-fail-rc -- configure reports failure" [ "$rc" -ne 0 ]
check "ufw-rollback-deletes-only-new -- delete only 8443/tcp" \
  deletes_are "delete allow 8443/tcp;"
check "ufw-preexisting-443-survives" state_has 443/tcp
check "ufw-preexisting-ssh-survives" state_has 22/tcp
check "ufw-new-8443-rolled-back" state_lacks 8443/tcp

# --- 2. Enable succeeds: nothing is deleted, both rules stay.
reset_stub 22/tcp 443/tcp
ufw_configure "22" "443 8443" "" "" >/dev/null 2>&1; rc=$?
check "ufw-enable-ok-rc" [ "$rc" -eq 0 ]
check "ufw-enable-ok-no-delete" deletes_are ""
check "ufw-enable-ok-rules-kept" state_has 8443/tcp

# --- 3. Duplicate new rule (panel port == service port): tracked
#        once, deleted once, on enable failure.
reset_stub 22/tcp
UFW_STUB_ENABLE_RC=1
ufw_configure "22" "8443" "" "8443" >/dev/null 2>&1; rc=$?
check "ufw-duplicate-deleted-once" deletes_are "delete allow 8443/tcp;"

# --- 4. Pre-existence unknown (`ufw show added` fails, status
#        inactive): fail-safe — rollback deletes NOTHING, even a
#        rule this install may have added, rather than risk
#        deleting a pre-existing one.
reset_stub 22/tcp 443/tcp
UFW_STUB_SHOW_RC=1; UFW_STUB_ENABLE_RC=1
ufw_configure "22" "443 8443" "" "" >/dev/null 2>&1; rc=$?
check "ufw-unknown-preexistence-no-delete" deletes_are ""
check "ufw-unknown-preexisting-443-survives" state_has 443/tcp

[ "$fail" -eq 0 ] && echo "PASS ufw-rollback (pre-existing rules survive)"
exit "$fail"
