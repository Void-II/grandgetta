#!/usr/bin/env bash
# Tests site/i bootstrap with a mock installer (no network, no real install).
set -u
cd "$(dirname "$0")/.." || exit 1
pass=0; fail=0
ok(){ if [ "$1" -eq 0 ]; then pass=$((pass+1)); echo "PASS $2"; else fail=$((fail+1)); echo "FAIL $2"; fi; }
mock="$(mktemp)"; printf '#!/usr/bin/env bash\necho MOCK_INSTALLER_RAN "$@"\n' > "$mock"

out="$(GG_INSTALL_URL="file://$mock" bash site/i --dry-run 2>&1)"; rc=$?
[ $rc -eq 0 ] && printf '%s' "$out" | grep -q MOCK_INSTALLER_RAN; ok $? "bootstrap fetches and runs installer"
printf '%s' "$out" | grep -q -- '--dry-run'; ok $? "args passed through"
if [ "$(id -u)" -eq 0 ]; then want="root detected"; else want="no root"; fi
printf '%s' "$out" | grep -q "$want"; ok $? "root/no-root detection printed ($want)"
GG_INSTALL_URL="file:///nonexistent-xyz" bash site/i >/dev/null 2>&1; [ $? -ne 0 ]; ok $? "bad URL fails loudly"
cmd='curl -fsSL grandgetta.xmx.lat/i|bash'
[ "${#cmd}" -le 40 ]; ok $? "command short (${#cmd} chars)"
grep -qF "$cmd" README.md && grep -qF "$cmd" README.fa_IR.md && grep -qF "$cmd" README.ru_RU.md
ok $? "README en/fa/ru show only short command"
rm -f "$mock"
echo "one-line-install: $pass PASS, $fail FAIL"
[ $fail -eq 0 ]
