#!/usr/bin/env bash
# Altare sandbox: no-systemd auto fallback + allocated-port config.
set -u
cd "$(dirname "$0")/.." || exit 1
pass=0; fail=0
ok(){ if [ "$1" -eq 0 ]; then pass=$((pass+1)); echo "PASS $2"; else fail=$((fail+1)); echo "FAIL $2"; fi; }
bash -n install.sh scripts/gak_user_mode.sh scripts/altare-sandbox.sh site/i
ok $? "bash -n install/user-mode/sandbox/bootstrap"
grep -q "حالت سندباکس" docs/fa/altare.md && grep -q "Sandbox mode" docs/en/altare.md
ok $? "docs fa/en have sandbox mode"
grep -q "GG_PORT" docs/fa/altare.md && grep -q "GG_PORT" docs/en/altare.md && grep -q "وصل نمی‌شود" docs/fa/altare.md && grep -q "won't connect" docs/en/altare.md
ok $? "docs fa/en allocated-port + won't-connect steps"
out="$(GAK_SYSTEMD_RUNNING=0 GG_PORT=25146 GAK_DRY_RUN=1 bash install.sh 2>&1)"; rc=$?
[ $rc -eq 0 ] && printf '%s' "$out" | grep -qi "sandbox mode" && printf '%s' "$out" | grep -q "25146"
ok $? "no-systemd dry-run plans sandbox on allocated port"
out="$(GAK_SYSTEMD_RUNNING=1 GAK_DRY_RUN=1 bash install.sh 2>&1)"
printf '%s' "$out" | grep -qi "sandbox mode (no systemd"; [ $? -ne 0 ]
ok $? "systemd dry-run does not plan sandbox"
mock="$(mktemp)"; printf '#!/usr/bin/env bash\necho MOCK_OK\n' > "$mock"
out="$(GG_INSTALL_URL="file://$mock" bash site/i 2>&1)"
printf '%s' "$out" | grep -q MOCK_OK && printf '%s' "$out" | grep -q "Grandgetta:"
ok $? "bootstrap runs and prints detection"
rm -f "$mock"
grep -q "Reality port moved" scripts/gak_user_mode.sh && grep -q "GAK_SANDBOX" scripts/gak_user_mode.sh
ok $? "allocated-port move + sandbox auto-start wired"
echo "altare-sandbox: $pass PASS, $fail FAIL"
[ $fail -eq 0 ]
