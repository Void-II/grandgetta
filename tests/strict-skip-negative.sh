#!/usr/bin/env bash
# Negative test for the GG_STRICT mechanism (tests/strict-lib.sh):
# a MANDATORY operational group whose engine/tool is missing must
#   - FAIL (nonzero exit, explicit FAIL line) under GG_STRICT=1, and
#   - report SKIP-MANDATORY / DEGRADED (never PASS) without it,
# while a genuinely OPTIONAL skip stays SKIP-OPTIONAL in both modes.
# Fast and offline: group scripts check their engine binary before
# building or starting anything. Exit 0 = mechanism behaves.
set -u
cd "$(dirname "$0")/.." || exit 1
FAIL=0
check() { # description expected_rc_nonzero(0/1) output_pattern -- cmd...
  local desc="$1" want_fail="$2" pattern="$3"; shift 3; [ "$1" = "--" ] && shift
  local out rc
  out="$("$@" 2>&1)"; rc=$?
  printf '%s\n' "$out" | sed 's/^/    /'
  if [ "$want_fail" = 1 ] && [ "$rc" -eq 0 ]; then
    echo "FAIL strict-negative: $desc -- expected nonzero exit, got 0"; FAIL=1; return
  fi
  if [ "$want_fail" = 0 ] && [ "$rc" -ne 0 ]; then
    echo "FAIL strict-negative: $desc -- expected exit 0, got $rc"; FAIL=1; return
  fi
  case "$out" in
    *"$pattern"*) echo "PASS strict-negative: $desc (exit $rc)" ;;
    *) echo "FAIL strict-negative: $desc -- output lacks '$pattern'"; FAIL=1 ;;
  esac
}

echo "== mandatory group, engine missing, GG_STRICT=1 must FAIL"
check "engine-traffic no xray strict" 1 "FAIL engine-traffic -- GG_STRICT=1" -- \
  env GG_STRICT=1 XRAY_BIN=/nonexistent/xray bash tests/engine-traffic.sh
check "singbox-compat no sing-box strict" 1 "FAIL singbox-compat -- GG_STRICT=1" -- \
  env GG_STRICT=1 SINGBOX_BIN=/nonexistent/sing-box bash tests/singbox-compat.sh
# Fake gen-only binary: traffic-dns config checks pass, then the
# configured live leg must hit the missing-sing-box mandatory skip.
FAKEBIN="$(mktemp -d)/fake-grandgetta"
cat > "$FAKEBIN" <<'EOF'
#!/usr/bin/env bash
out=""
while [ $# -gt 0 ]; do [ "$1" = "--out-dir" ] && out="$2"; shift; done
mkdir -p "$out"
printf '{"dns":{"servers":[{"detour":"proxy"}]},"route":{"rules":[{"port":[53],"outbound":"block"}]}}' > "$out/sing-box.json"
chmod 600 "$out/sing-box.json"
EOF
chmod +x "$FAKEBIN"
check "traffic-dns configured link, no sing-box, strict" 1 "FAIL live-traffic -- GG_STRICT=1" -- \
  env GG_STRICT=1 GG_BIN="$FAKEBIN" GG_CLIENT_LINK='vless://u@127.0.0.1:443#x' \
      PATH=/usr/bin:/bin bash tests/traffic-dns.sh
rm -rf "$(dirname "$FAKEBIN")"

echo "== mandatory group, engine missing, no strict = DEGRADED not PASS"
check "engine-traffic no xray degraded" 0 "SKIP-MANDATORY engine-traffic" -- \
  env GG_STRICT=0 XRAY_BIN=/nonexistent/xray bash tests/engine-traffic.sh
check "singbox-compat no sing-box degraded" 0 "SKIP-MANDATORY singbox-compat" -- \
  env GG_STRICT=0 SINGBOX_BIN=/nonexistent/sing-box bash tests/singbox-compat.sh

echo "== optional skip stays optional even under GG_STRICT=1"
# traffic-dns with a real binary but no GG_CLIENT_LINK: config checks
# run, live leg is SKIP-OPTIONAL with its reason, exit 0 in strict.
BIN_CAND="${GG_BIN:-rust/target/release/grandgetta}"
if [ -x "$BIN_CAND" ]; then
  check "traffic-dns live-traffic optional in strict" 0 "SKIP-OPTIONAL live-traffic" -- \
    env GG_STRICT=1 GG_BIN="$BIN_CAND" bash tests/traffic-dns.sh
else
  echo "SKIP-OPTIONAL strict-negative optional-leg -- binary $BIN_CAND missing; optional-leg case not run"
fi

[ "$FAIL" -eq 0 ] && echo "PASS strict-skip-negative (all cases)" || echo "FAIL strict-skip-negative"
exit "$FAIL"
