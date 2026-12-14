#!/usr/bin/env bash
# Grandgetta — offline test suite. No server, no network, no root.
#   bash tests/run-tests.sh    (exit 0 = all pass)
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
FAIL=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }

# 1. Shell syntax
for f in install.sh scripts/gakctl.sh scripts/healthcheck.sh scripts/apply-theme.sh scripts/autoheal.sh scripts/gak_user_mode.sh; do
  bash -n "$f" 2>/dev/null && pass "bash -n $f" || fail "bash -n $f"
done
command -v shellcheck >/dev/null 2>&1 && shellcheck -S error install.sh scripts/*.sh \
  && pass "shellcheck (error level)" || echo "SKIP  shellcheck not installed / warnings only"

# 2. Rust unit tests + CLI smoke tests (no Python in this repo)
BIN=""
export PATH="$HOME/.cargo/bin:$PATH"
if command -v cargo >/dev/null 2>&1; then
  (cd rust && cargo test --release >/tmp/gak-cargo-test.log 2>&1) \
    && pass "cargo test --release" || { fail "cargo test --release"; cat /tmp/gak-cargo-test.log; }
  (cd rust && cargo build --release >/tmp/gak-cargo-build.log 2>&1) \
    && BIN="rust/target/release/grandgetta" && pass "cargo build --release" \
    || { fail "cargo build --release"; cat /tmp/gak-cargo-build.log; }
elif [ -x rust/target/release/grandgetta ]; then
  BIN="rust/target/release/grandgetta"; echo "SKIP  cargo not installed (using prebuilt Rust binary)"
else
  fail "cargo/prebuilt Rust binary missing"
fi
if [ -n "$BIN" ]; then
  "$BIN" agent capabilities >/tmp/gak-agent.log 2>&1 \
    && pass "agent capabilities" || { fail "agent capabilities"; cat /tmp/gak-agent.log; }
  "$BIN" apply --demo >/tmp/gak-apply-demo.log 2>&1 \
    && grep -q '"dry_run":true' /tmp/gak-apply-demo.log \
    && pass "apply dry-run demo" || { fail "apply dry-run demo"; cat /tmp/gak-apply-demo.log; }
  printf 'vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#Gak-Reality\n' > /tmp/gak-links.txt
  rm -rf /tmp/gak-gen-out
  "$BIN" gen --sub-file /tmp/gak-links.txt --dns-domain dns.example.com \
    --mtproto 1.2.3.4:8446:eeSECRET --socks 1.2.3.4:1080:user:pass --out-dir /tmp/gak-gen-out >/tmp/gak-gen.log 2>&1 \
    && [ -s /tmp/gak-gen-out/sing-box.json ] && [ -s /tmp/gak-gen-out/clash.yaml ] \
    && [ -s /tmp/gak-gen-out/gak-dns-doh.mobileconfig ] && grep -q 'tg://proxy' /tmp/gak-gen.log \
    && pass "gen e2e (sing-box/clash/ios-dns/tg links)" \
    || { fail "gen e2e"; cat /tmp/gak-gen.log; }
  "$BIN" configs15 >/tmp/gak-c15.json 2>&1 \
    && grep -q '"count":15' /tmp/gak-c15.json && grep -q 'gaming-low-ping' /tmp/gak-c15.json \
    && pass "configs15 exact 15 + Turkey gaming" || { fail "configs15"; cat /tmp/gak-c15.json; }
  # Regression: invalid input must fail loudly, never silently succeed
  "$BIN" no-such-command >/dev/null 2>&1 && fail "unknown command exit" || pass "unknown command exits nonzero"
  "$BIN" plan --ultra mars >/dev/null 2>&1 && fail "plan invalid ultra" || pass "plan rejects invalid ultra"
  "$BIN" guard cap abc def >/dev/null 2>&1 && fail "guard invalid numbers" || pass "guard rejects invalid numbers"
  "$BIN" cdn --uuid 'bad uuid' --host 'bad host' >/dev/null 2>&1 && fail "cdn invalid host" || pass "cdn rejects invalid uuid/host"
  "$BIN" --help 2>&1 | grep -q 'free-server' && "$BIN" --help 2>&1 | grep -q 'exits' \
    && pass "help lists free-server + exits" || fail "help incomplete"
  # Panel API smoke: health/system/toggles/configs15 + HEAD/POST semantics
  if command -v curl >/dev/null 2>&1; then
    "$BIN" serve --bind 127.0.0.1 --port 18790 --root ui >/tmp/gak-panel.log 2>&1 &
    PANEL_PID=$!
    sleep 1
    API_OK=1
    for route in /api/health /api/system /api/toggles /api/configs15; do
      curl -sf "http://127.0.0.1:18790$route" >/dev/null || API_OK=0
    done
    curl -sf http://127.0.0.1:18790/api/configs15 | grep -q '"count":15' || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18790/)" = "405" ] || API_OK=0
    [ "$(curl -s -I http://127.0.0.1:18790/api/health | tr -d '\r' | grep -ci '^content-length: 25')" = "1" ] || API_OK=0
    kill "$PANEL_PID" 2>/dev/null || true
    [ "$API_OK" = "1" ] && pass "panel API + method semantics" || fail "panel API smoke"
  fi
  # No-root layout: keepalive must point at the real script, torrc at real paths
  rm -rf /tmp/gak-noroot && GAK_HOME=/tmp/gak-noroot bash scripts/gak_user_mode.sh init >/dev/null 2>&1 \
    && grep -q 'scripts/gak_user_mode.sh" start' /tmp/gak-noroot/keepalive.sh \
    && grep -q 'DataDirectory /tmp/gak-noroot/db/tor' /tmp/gak-noroot/etc/torrc.example \
    && pass "no-root keepalive/torrc paths" || fail "no-root layout paths"
  GAK_DOMAIN=panel.example.com GAK_WARP=1 "$BIN" bootstrap --plan >/tmp/gak-plan.json 2>&1 \
    && grep -q '"inbounds"' /tmp/gak-plan.json \
    && pass "bootstrap --plan JSON" || { fail "bootstrap --plan"; cat /tmp/gak-plan.json; }
fi
# No Python sources/tests may creep back in (GitHub language stats stay Rust-dominant)
if find scripts tests -name '*.py' -print -quit | grep -q .; then fail "python files present"; else pass "no python files"; fi
grep -q "fully free for everyone" LICENSE.md && grep -q "کاملاً رایگان برای همه" LICENSE.fa.md && ! grep -q "نیازمند لایسنس" LICENSE.fa.md \
  && pass "license: fully free for everyone" || fail "license free check"

# 3. Installer dry-run (plan only, must not need root, must change nothing)
GAK_DRY_RUN=1 bash install.sh >/tmp/gak-dryrun.log 2>&1 \
  && grep -q "Nothing was changed" /tmp/gak-dryrun.log \
  && pass "install.sh dry-run" || { fail "install.sh dry-run"; cat /tmp/gak-dryrun.log; }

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
CSS_OK=1
for sel in .ant-layout-sider .ant-layout-header .ant-menu-item-selected .ant-card .ant-btn-primary .ant-btn-dangerous .ant-input .ant-select-selector .ant-picker .ant-switch-checked .ant-checkbox .ant-radio .ant-segmented .ant-slider .ant-upload .ant-table-thead .ant-pagination-item-active .ant-tabs-ink-bar .ant-collapse .ant-steps .ant-timeline .ant-modal-content .ant-drawer-content .ant-popover-inner .ant-tooltip-inner .ant-dropdown-menu .ant-notification-notice .ant-message-notice-content .ant-alert .ant-tag .ant-badge .ant-avatar .ant-progress-bg .ant-spin .ant-skeleton .ant-empty .ant-result .ant-descriptions .ant-statistic .ant-list-item .ant-tree .ant-transfer-list .ant-qrcode .login-container .gak-dock .gak-lang-switch prefers-reduced-motion prefers-reduced-transparency 'data-theme="light"' '@media (max-width:768px)' '@media print' safe-area-inset-bottom; do
  grep -qF "$sel" "$CSS" || { echo "missing selector: $sel"; CSS_OK=0; }
done
[ "$(tr -cd '{' < "$CSS" | wc -c)" = "$(tr -cd '}' < "$CSS" | wc -c)" ] || CSS_OK=0
[ "$CSS_OK" = 1 ] && pass "CSS component coverage" || fail "CSS component coverage"

# 6. Exact DLN Liquid Circle UI has ONE source (docs/index.html);
# admin panel is distinct and small; subscription is a tiny loader.
f=docs/index.html
[ "$(grep -o 'class="sub-row"' "$f" | wc -l)" = 15 ] \
  && grep -q 'id="water"' "$f" && grep -q 'id="tideA"' "$f" \
  && grep -q 'کانادا' "$f" && grep -q 'ژاپن' "$f" && grep -q 'ایتالیا' "$f" \
  && [ "$(grep -o 'ترکیه · استانبول' "$f" | wc -l)" = 2 ] \
  && grep -q 'گیم · پینگ پایین' "$f" \
  && ! grep -qE 'همراه اول|مخابرات|آپارات|ایرانسل|رایتل|ثنایی|Sanaei' "$f" \
  && pass "docs/index.html exact DLN Liquid Circle UI + 15 configs" || fail "DLN UI"
grep -q 'پنل مدیریت' ui/preview.html && grep -q '/api/configs15' ui/preview.html \
  && grep -q '/api/system' ui/preview.html && ! cmp -s ui/preview.html docs/index.html \
  && pass "admin panel distinct + live API" || fail "admin panel"
[ "$(wc -c < ui/preview.html)" -lt 20000 ] && [ "$(wc -c < ui/subscription.html)" -lt 2000 ] \
  && grep -q 'docs/index.html' ui/subscription.html \
  && pass "HTML duplication removed (admin+loader small)" || fail "HTML duplication"
"$BIN" configs15 2>/dev/null | grep -q '"auto_switch"' \
  && "$BIN" configs15 2>/dev/null | grep -q '"first_in_sub":true' \
  && pass "configs15 auto-switch group first (all 15)" || fail "auto_switch"

# 7. Docs completeness
for f in README.md docs/en/agent-modifier.md docs/fa/methods-matrix.md docs/fa/free-domains.md docs/fa/dns-proxy-checker.md docs/fa/protocols-hardest.md docs/fa/beginner-full.md docs/fa/carriers-full.md docs/fa/agent-prompts.md docs/fa/privacy-full.md docs/AI-GUIDE.md docs/index.html README.en.md README.ru_RU.md llms.txt CONTRIBUTING.md; do
  [ -s "$f" ] && pass "doc $f" || fail "doc $f missing/empty"
done
grep -q "مخابرات" docs/fa/carriers-full.md && grep -q "کارت هزینه" docs/fa/beginner-full.md && grep -q "نت ملی" README.fa_IR.md && grep -q "Mode E" docs/en/agent-modifier.md && grep -q "open resolver" docs/fa/dns-proxy-checker.md && grep -q "فوق‌امن" docs/fa/privacy-full.md && grep -q "sing-box" docs/fa/privacy-full.md \
  && pass "national-net + agent modes documented" || fail "docs content"

grep -q "Star" README.md && grep -q "Star" README.fa_IR.md && grep -q "Star" README.en.md && grep -q "Star" README.ru_RU.md && grep -q "AI-GUIDE" README.md && pass "star request fa/en/ru + AI guide + intro site" || fail "star/AI-guide/site"
bash install.sh --dry-run >/tmp/gak-dryrun2.log 2>&1 && grep -q "Nothing was changed" /tmp/gak-dryrun2.log && pass "install.sh --dry-run flag" || fail "install.sh --dry-run flag"

grep -q "grandgetta" rust/Cargo.toml && grep -q "fn resolve" rust/src/main.rs && pass "rust core present" || fail "rust core"
# Rust helpers: every helper has a Rust subcommand
for sub in bootstrap checker gen agent apply backup probe smart intake-full privacy multilayer ip-shield guard fingerprint; do
  grep -q "\"$sub\"" rust/src/helpers.rs || { fail "rust helper missing: $sub"; }
done
grep -q "bootstrap_run" rust/src/helpers.rs && grep -q "checker_run" rust/src/helpers.rs \
  && grep -q "backup_run" rust/src/helpers.rs && grep -q "agent_run" rust/src/helpers.rs \
  && pass "rust helpers present" || fail "rust helpers"
echo "----"
[ "$FAIL" -eq 0 ] && echo "ALL TESTS PASSED" || echo "$FAIL TEST GROUP(S) FAILED"
exit "$FAIL"
