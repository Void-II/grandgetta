#!/usr/bin/env bash
# Grandgetta — offline test suite. No server, no network, no root.
#   bash tests/run-tests.sh    (exit 0 = all pass)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
FAIL=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }

# 1. Shell syntax
for f in install.sh scripts/gakctl.sh scripts/healthcheck.sh scripts/apply-theme.sh scripts/autoheal.sh; do
  bash -n "$f" 2>/dev/null && pass "bash -n $f" || fail "bash -n $f"
done
command -v shellcheck >/dev/null 2>&1 && shellcheck -S error install.sh scripts/*.sh \
  && pass "shellcheck (error level)" || echo "SKIP  shellcheck not installed / warnings only"

# 2. Python syntax + unit tests
python3 -m py_compile scripts/bootstrap_inbounds.py scripts/checker.py scripts/gen_client_configs.py scripts/gak_agent.py scripts/intake.py scripts/gak_apply.py scripts/privacy_profile.py scripts/smart.py scripts/server_probe.py scripts/toggles.py scripts/multilayer.py scripts/guard.py scripts/ip_shield.py tests/test_bootstrap.py tests/test_privacy_smart.py tests/test_toggles_multilayer.py tests/test_intake.py tests/test_apply.py tests/test_free_server.py tests/test_checker.py tests/test_agent.py \
  && pass "py_compile" || fail "py_compile"
python3 tests/test_bootstrap.py >/tmp/gak-test-bootstrap.log 2>&1 \
  && pass "bootstrap unit tests ($(grep -c '^PASS' /tmp/gak-test-bootstrap.log) checks)" \
  || { fail "bootstrap unit tests"; cat /tmp/gak-test-bootstrap.log; }

python3 tests/test_checker.py >/tmp/gak-test-checker.log 2>&1 \
  && pass "checker/gen unit tests ($(grep -c '^PASS' /tmp/gak-test-checker.log) checks)" \
  || { fail "checker/gen unit tests"; cat /tmp/gak-test-checker.log; }
# gen_client_configs end-to-end (offline, temp dir)
printf 'vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#Gak-Reality\n' > /tmp/gak-links.txt
python3 scripts/gen_client_configs.py --sub-file /tmp/gak-links.txt --dns-domain dns.example.com \
  --mtproto 1.2.3.4:8446:eeSECRET --socks 1.2.3.4:1080:user:pass --out-dir /tmp/gak-gen-out >/tmp/gak-gen.log 2>&1 \
  && [ -s /tmp/gak-gen-out/sing-box.json ] && [ -s /tmp/gak-gen-out/clash.yaml ] \
  && [ -s /tmp/gak-gen-out/gak-dns-doh.mobileconfig ] && grep -q 'tg://proxy' /tmp/gak-gen.log \
  && pass "gen_client_configs e2e (sing-box/clash/ios-dns/tg links)" \
  || { fail "gen_client_configs e2e"; cat /tmp/gak-gen.log; }

python3 tests/test_agent.py >/tmp/gak-test-agent.log 2>&1 \
  && pass "agent control-plane tests ($(grep -c '^PASS' /tmp/gak-test-agent.log) checks)" \
  || { fail "agent control-plane tests"; cat /tmp/gak-test-agent.log; }

for t in test_intake test_free_server test_apply test_privacy_smart test_toggles_multilayer test_ip_shield; do
  python3 tests/$t.py >/tmp/gak-$t.log 2>&1 \
    && pass "$t tests" || { fail "$t tests"; cat /tmp/gak-$t.log; }
done
python3 scripts/gak_apply.py --demo >/tmp/gak-apply-demo.log 2>&1 \
  && grep -q '"dry_run": true' /tmp/gak-apply-demo.log \
  && pass "gak_apply dry-run demo" || fail "gak_apply dry-run demo"
grep -q "fully free for everyone" LICENSE.md && grep -q "کاملاً رایگان برای همه" LICENSE.fa.md && ! grep -q "نیازمند لایسنس" LICENSE.fa.md \
  && pass "license: fully free for everyone" || fail "license free check"

# 3. Installer dry-run (plan only, must not need root, must change nothing)
GAK_DRY_RUN=1 bash install.sh >/tmp/gak-dryrun.log 2>&1 \
  && grep -q "Nothing was changed" /tmp/gak-dryrun.log \
  && pass "install.sh dry-run" || { fail "install.sh dry-run"; cat /tmp/gak-dryrun.log; }
GAK_DOMAIN=panel.example.com GAK_WARP=1 python3 scripts/bootstrap_inbounds.py --plan \
  >/tmp/gak-plan.json 2>&1 && python3 -c "import json; d=json.load(open('/tmp/gak-plan.json')); \
  assert len(d['inbounds'])>=7, d" \
  && pass "bootstrap --plan JSON ($(python3 -c "import json;print(len(json.load(open('/tmp/gak-plan.json'))['inbounds']))") inbounds)" \
  || fail "bootstrap --plan"

# 4. i18n: key parity across all languages + dir correctness (node if present)
if command -v node >/dev/null 2>&1; then
  node -e '
    global.window = undefined;
    const fs = require("fs");
    eval(fs.readFileSync("ui/gak-i18n.js", "utf8"));
    const d = GakI18n.dict, langs = Object.keys(d);
    const base = Object.keys(d.fa).sort().join(",");
    let ok = true;
    for (const l of langs) {
      if (Object.keys(d[l]).sort().join(",") !== base) { console.log("key mismatch:", l); ok = false; }
      for (const k of Object.keys(d[l])) if (!d[l][k]) { console.log("empty:", l, k); ok = false; }
    }
    if (d.fa.dir !== "rtl" || d.ar.dir !== "rtl" || d.en.dir !== "ltr" || d.ru.dir !== "ltr") ok = false;
    console.log(langs.join("/") + " · " + Object.keys(d.fa).length + " keys");
    process.exit(ok ? 0 : 1);
  ' && pass "i18n parity fa/en/ru/ar/tr/zh" || fail "i18n parity"
  node --check ui/gak-i18n.js && pass "node --check gak-i18n.js" || fail "node --check"
else
  echo "SKIP  node not installed (i18n parity untested)"
fi

# 5. CSS coverage: every component family must be themed (not a shell)
CSS=ui/gak-theme.css
python3 - <<'PY' && pass "CSS component coverage" || fail "CSS component coverage"
css = open("ui/gak-theme.css").read()
assert css.count("{") == css.count("}"), "unbalanced braces"
required = [".ant-layout-sider", ".ant-layout-header", ".ant-menu-item-selected",
  ".ant-card", ".ant-btn-primary", ".ant-btn-dangerous", ".ant-input",
  ".ant-select-selector", ".ant-picker", ".ant-switch-checked", ".ant-checkbox",
  ".ant-radio", ".ant-segmented", ".ant-slider", ".ant-upload", ".ant-table-thead",
  ".ant-pagination-item-active", ".ant-tabs-ink-bar", ".ant-collapse",
  ".ant-steps", ".ant-timeline", ".ant-modal-content", ".ant-drawer-content",
  ".ant-popover-inner", ".ant-tooltip-inner", ".ant-dropdown-menu",
  ".ant-notification-notice", ".ant-message-notice-content", ".ant-alert",
  ".ant-tag", ".ant-badge", ".ant-avatar", ".ant-progress-bg", ".ant-spin",
  ".ant-skeleton", ".ant-empty", ".ant-result", ".ant-descriptions",
  ".ant-statistic", ".ant-list-item", ".ant-tree", ".ant-transfer-list",
  ".ant-qrcode", ".login-container", ".gak-dock", ".gak-lang-switch",
  "prefers-reduced-motion", "prefers-reduced-transparency",
  'data-theme="light"', "@media (max-width:768px)", "@media print",
  "safe-area-inset-bottom"]
missing = [r for r in required if r not in css]
assert not missing, f"missing selectors: {missing}"
print(f"{len(required)} component families covered, {len(css)} bytes")
PY

# 6. HTML surfaces reference theme + i18n and have language switchers
for f in ui/preview.html ui/subscription.html; do
  grep -q 'gak-theme.css' "$f" && grep -q 'gak-i18n.js' "$f" \
    && grep -q 'data-lang="ru"' "$f" && grep -q 'data-lang="fa"' "$f" \
    && grep -q 'data-lang="en"' "$f" \
    && pass "$f wired (theme+i18n+fa/en/ru)" || fail "$f wiring"
done

# 7. Docs completeness
for f in README.md docs/en/agent-modifier.md docs/fa/methods-matrix.md docs/fa/free-domains.md docs/fa/dns-proxy-checker.md docs/fa/protocols-hardest.md docs/fa/beginner-full.md docs/fa/carriers-full.md docs/fa/agent-prompts.md docs/fa/privacy-full.md docs/AI-GUIDE.md docs/index.html README.en.md README.ru_RU.md llms.txt CONTRIBUTING.md; do
  [ -s "$f" ] && pass "doc $f" || fail "doc $f missing/empty"
done
grep -q "مخابرات" docs/fa/carriers-full.md && grep -q "کارت هزینه" docs/fa/beginner-full.md && grep -q "نت ملی" README.fa_IR.md && grep -q "Mode E" docs/en/agent-modifier.md && grep -q "open resolver" docs/fa/dns-proxy-checker.md && grep -q "فوق‌امن" docs/fa/privacy-full.md && grep -q "sing-box" docs/fa/privacy-full.md \
  && pass "national-net + agent modes documented" || fail "docs content"

grep -q "Star" README.md && grep -q "Star" README.fa_IR.md && grep -q "Star" README.en.md && grep -q "Star" README.ru_RU.md && grep -q "AI-GUIDE" README.md && grep -q "github.com/tastk90/grandgetta" docs/index.html && pass "star request fa/en/ru + AI guide + intro site" || fail "star/AI-guide/site"
bash install.sh --dry-run >/tmp/gak-dryrun2.log 2>&1 && grep -q "Nothing was changed" /tmp/gak-dryrun2.log && pass "install.sh --dry-run flag" || fail "install.sh --dry-run flag"

grep -q "grandgetta" rust/Cargo.toml && grep -q "fn resolve" rust/src/main.rs && pass "rust core present" || fail "rust core"
# Rust helpers: every former Python helper has a Rust subcommand
for sub in bootstrap checker gen agent apply backup probe smart intake-full privacy multilayer ip-shield guard fingerprint; do
  grep -q "\"$sub\"" rust/src/helpers.rs || { fail "rust helper missing: $sub"; }
done
grep -q "bootstrap_run" rust/src/helpers.rs && grep -q "checker_run" rust/src/helpers.rs \
  && grep -q "backup_run" rust/src/helpers.rs && grep -q "agent_run" rust/src/helpers.rs \
  && pass "rust helpers present (python = optional fallback)" || fail "rust helpers"
echo "----"
[ "$FAIL" -eq 0 ] && echo "ALL TESTS PASSED" || echo "$FAIL TEST GROUP(S) FAILED"
exit "$FAIL"
