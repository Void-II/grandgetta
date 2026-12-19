#!/usr/bin/env bash
# Atomic x-ui install: failed upstream extract restores previous install.
set -u
cd "$(dirname "$0")/.." || exit 1
pass=0; fail=0
ok(){ if [ "$1" -eq 0 ]; then pass=$((pass+1)); echo "PASS $2"; else fail=$((fail+1)); echo "FAIL $2"; fi; }
bash -n install.sh; ok $? "bash -n install.sh"
grep -q "previous installation restored from snapshot" install.sh; ok $? "restore path wired"
# Extract the atomic block and run it against fake roots + mock upstream.
block="$(sed -n '/^  XUI_ROOTS=/,/snapshot dropped/p' install.sh)"
[ -n "$block" ]; ok $? "atomic block found"
run_case(){ # $1=mock-body $2=expect-rc
  T="$(mktemp -d)"; mkdir -p "$T/x-ui" "$T/etc"
  echo OLD > "$T/x-ui/x-ui"; chmod +x "$T/x-ui/x-ui"; echo OLDCONF > "$T/etc/db"
  printf '#!/usr/bin/env bash\n%s\n' "$1" > "$T/up.sh"
  ( log(){ echo "$*"; }; die(){ echo "DIE $*" >&2; exit 1; }
    GAK_XUI_ROOTS="$T/x-ui:$T/etc" GAK_XUI_SNAP_DIR="$T" TMP_INSTALL="$T/up.sh"
    eval "$block" ) >"$T/out" 2>&1; echo $?
}
rc="$(run_case 'rm -rf "$GAK_XUI_ROOTS"; rm -rf "${GAK_XUI_ROOTS%%:*}"; echo "Failed to extract the x-ui release archive"; exit 1')"
# note: mock deletes first root only; check via fresh case below for contents
[ "$rc" != 0 ]; ok $? "failed extract exits nonzero"
# Content check with explicit roots
T="$(mktemp -d)"; mkdir -p "$T/x-ui" "$T/etc"; echo OLD > "$T/x-ui/x-ui"; chmod +x "$T/x-ui/x-ui"; echo OLDCONF > "$T/etc/db"
printf '#!/usr/bin/env bash\nrm -rf "%s/x-ui" "%s/etc"\nexit 1\n' "$T" "$T" > "$T/up.sh"
( log(){ :; }; die(){ exit 1; }; GAK_XUI_ROOTS="$T/x-ui:$T/etc" GAK_XUI_SNAP_DIR="$T" TMP_INSTALL="$T/up.sh"; eval "$block" ) 2>/dev/null
[ "$(cat "$T/x-ui/x-ui" 2>/dev/null)" = OLD ] && [ "$(cat "$T/etc/db" 2>/dev/null)" = OLDCONF ]
ok $? "previous install restored byte-for-byte after failed extract"
# Success case: new binary verified, snapshot dropped
printf '#!/usr/bin/env bash\nmkdir -p "%s/x-ui"\necho NEW > "%s/x-ui/x-ui"\nchmod +x "%s/x-ui/x-ui"\n' "$T" "$T" "$T" > "$T/up.sh"
( log(){ :; }; die(){ exit 1; }; GAK_XUI_ROOTS="$T/x-ui:$T/etc" GAK_XUI_SNAP_DIR="$T" TMP_INSTALL="$T/up.sh"; eval "$block" ) 2>/dev/null; rc=$?
[ $rc -eq 0 ] && [ "$(cat "$T/x-ui/x-ui")" = NEW ] && ! ls -d "$T"/gak-xui-snap.* >/dev/null 2>&1
ok $? "successful install kept, snapshot dropped"
echo "xui-atomic-install: $pass PASS, $fail FAIL"
[ $fail -eq 0 ]
