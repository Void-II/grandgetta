#!/usr/bin/env bash
# Installer test in Altare conditions: plain container, NO systemd.
# Usage: bash tests/installer-altare.sh [live|checkout]
#   live     = fetch https://grandgetta.xmx.lat/i exactly as a user does
#   checkout = run this repo's site/i
# Every assertion is named and reported PASS/FAIL; any FAIL exits 1.
# GG_NO_TELEMETRY=1 is always set: the install counter must not move.
set -u

MODE="${1:-live}"
GG_PORT_TEST="${GG_PORT_TEST:-28443}"
PANEL_PORT="${GAK_PANEL_PORT:-12053}"
COUNTER_URL="https://grandgetta-counter.zyst733.workers.dev/count"
WORK="$(mktemp -d /tmp/gg-altare-test.XXXXXX)"
export HOME="$WORK/home"
mkdir -p "$HOME"
LOG="$WORK/install.log"
LOG2="$WORK/install-rerun.log"
LOG3="$WORK/install-failed-fetch.log"
FAILURES=0
RESULTS=""

note() { # status name detail
  RESULTS="${RESULTS}| $1 | $2 | $3 |
"
  echo "[$1] $2 — $3"
  [ "$1" = "FAIL" ] && FAILURES=$((FAILURES + 1))
  return 0
}

cleanup() {
  for pidf in "$HOME"/.gak-panel/run/*.pid; do
    [ -f "$pidf" ] || continue
    pid="$(awk '{print $1}' "$pidf" 2>/dev/null || true)"
    [ -n "${pid:-}" ] && kill "$pid" 2>/dev/null || true
  done
  sleep 1
  for pidf in "$HOME"/.gak-panel/run/*.pid; do
    [ -f "$pidf" ] || continue
    pid="$(awk '{print $1}' "$pidf" 2>/dev/null || true)"
    [ -n "${pid:-}" ] && kill -9 "$pid" 2>/dev/null || true
  done
}
trap cleanup EXIT

counter_total() {
  curl -fsS --max-time 10 "$COUNTER_URL" 2>/dev/null \
    | grep -o '"total":[0-9]*' | head -1 | cut -d: -f2
}

run_installer() { # logfile [extra env assignments...]
  local log="$1"; shift
  if [ "$MODE" = "live" ] && [ $# -eq 0 ]; then
    curl -fsSL https://grandgetta.xmx.lat/i \
      | env GG_NO_TELEMETRY=1 GG_PORT="$GG_PORT_TEST" GAK_HOST=127.0.0.1 \
          GAK_PANEL_PORT="$PANEL_PORT" HOME="$HOME" "$@" bash >"$log" 2>&1
    return "${PIPESTATUS[1]}"
  fi
  env GG_NO_TELEMETRY=1 GG_PORT="$GG_PORT_TEST" GAK_HOST=127.0.0.1 \
    GAK_PANEL_PORT="$PANEL_PORT" HOME="$HOME" "$@" bash site/i >"$log" 2>&1
  return $?
}

echo "== installer-altare test: mode=$MODE port=$GG_PORT_TEST home=$HOME"

# 0. The container really has no systemd; otherwise this test is void.
if [ -d /run/systemd/system ]; then
  note FAIL "no-systemd precondition" "/run/systemd/system exists — not Altare conditions"
else
  note PASS "no-systemd precondition" "/run/systemd/system absent"
fi

COUNT_BEFORE="$(counter_total || true)"
echo "counter before: ${COUNT_BEFORE:-unreadable}"

# 1. Run the installer as a user would.
run_installer "$LOG"
RC=$?
tail -n 40 "$LOG" || true
if [ "$RC" -eq 0 ]; then
  note PASS "installer exit code" "exit 0"
else
  note FAIL "installer exit code" "exit $RC (see install.log artifact)"
fi

# 2. Sandbox/no-systemd mode was detected and printed.
if grep -qiE "sandbox mode|no systemd" "$LOG"; then
  note PASS "sandbox detection" "$(grep -iE 'sandbox mode|no systemd' "$LOG" | head -1)"
else
  note FAIL "sandbox detection" "no sandbox/no-systemd line in log"
fi

# 3. The v1.0.9.5 x-ui failure must not appear.
if grep -qE "x-ui/bin|previous installation has already been removed|3x-ui installer failed" "$LOG"; then
  note FAIL "no x-ui extraction failure" "$(grep -E 'x-ui/bin|previous installation|3x-ui installer failed' "$LOG" | head -1)"
else
  note PASS "no x-ui extraction failure" "no x-ui/bin or removed-install error in log"
fi

# 4. Panel process answers HTTP on localhost.
PANEL_CODE=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  PANEL_CODE="$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 \
    "http://127.0.0.1:${PANEL_PORT}/" 2>/dev/null || true)"
  [ -n "$PANEL_CODE" ] && [ "$PANEL_CODE" != "000" ] && break
  sleep 2
done
case "$PANEL_CODE" in
  200|301|302|401|403)
    note PASS "panel HTTP" "GET http://127.0.0.1:${PANEL_PORT}/ -> $PANEL_CODE" ;;
  *)
    note FAIL "panel HTTP" "GET http://127.0.0.1:${PANEL_PORT}/ -> ${PANEL_CODE:-no response}" ;;
esac

# 5. GG_PORT reached the sing-box config and the client link.
CFG="$HOME/.gak-panel/etc/sing-box.json"
LINK="$HOME/.gak-panel/etc/client-link.txt"
if [ -f "$CFG" ] && grep -q "\"listen_port\":${GG_PORT_TEST}" "$CFG"; then
  note PASS "GG_PORT in sing-box config" "listen_port=${GG_PORT_TEST}"
else
  note FAIL "GG_PORT in sing-box config" "listen_port ${GG_PORT_TEST} not found in $CFG"
fi
if [ -f "$LINK" ] && grep -q ":${GG_PORT_TEST}[?#]" "$LINK"; then
  note PASS "GG_PORT in client link" "link port=${GG_PORT_TEST} (link itself not printed)"
else
  note FAIL "GG_PORT in client link" "port ${GG_PORT_TEST} not found in client-link.txt"
fi
if grep -q "$GG_PORT_TEST" "$LOG"; then
  note PASS "port guidance in log" "$(grep "$GG_PORT_TEST" "$LOG" | head -1)"
else
  note FAIL "port guidance in log" "port ${GG_PORT_TEST} never mentioned in log"
fi

# 6. Previous install preservation: config+link survive a re-run
#    byte-for-byte, and survive a later failed-fetch run untouched.
#    (x-ui atomic restore is full-install only; sandbox mode installs
#    no x-ui, so preservation is proven on the sandbox artifacts.)
if [ -f "$CFG" ] && [ -f "$LINK" ]; then
  SUM1="$(cat "$CFG" "$LINK" | sha256sum | cut -d' ' -f1)"
  run_installer "$LOG2"
  RC2=$?
  SUM2="$(cat "$CFG" "$LINK" | sha256sum | cut -d' ' -f1)"
  if [ "$RC2" -eq 0 ] && [ "$SUM1" = "$SUM2" ]; then
    note PASS "re-run preserves config+link" "sha256 unchanged across re-run"
  else
    note FAIL "re-run preserves config+link" "rerun exit=$RC2 sha before=$SUM1 after=$SUM2"
  fi
  run_installer "$LOG3" GG_INSTALL_URL="https://127.0.0.1:9/install.sh"
  RC3=$?
  SUM3="$(cat "$CFG" "$LINK" | sha256sum | cut -d' ' -f1)"
  if [ "$RC3" -ne 0 ] && [ "$SUM1" = "$SUM3" ]; then
    note PASS "failed fetch preserves install" "failed run exit=$RC3, sha256 unchanged"
  else
    note FAIL "failed fetch preserves install" "failed-fetch exit=$RC3 sha before=$SUM1 after=$SUM3"
  fi
else
  note FAIL "previous-install preservation" "config/link missing, cannot test preservation"
fi

# 6b. Sandbox panel wiring: env in services.conf, reality.json,
# seeded panel users, tor/psiphon guidance in log.
SVC="$HOME/.gak-panel/services.conf"
if grep -q "GAK_SANDBOX=1" "$SVC" && grep -q "GAK_SINGBOX_RESTART_CMD=" "$SVC"; then
  note PASS "sandbox panel env" "GAK_SANDBOX + restart cmd in services.conf"
else
  note FAIL "sandbox panel env" "sandbox env missing from $SVC"
fi
if [ -f "$HOME/.gak-panel/etc/reality.json" ]; then
  note PASS "reality.json persisted" "public Reality params for panel sub links"
else
  note FAIL "reality.json persisted" "etc/reality.json missing"
fi
if [ -f "$HOME/.gak-panel/users.json" ] && grep -q '"uuid"' "$HOME/.gak-panel/users.json"; then
  note PASS "panel users seeded" "initial sing-box user is panel-visible"
else
  note FAIL "panel users seeded" "users.json missing/empty after install"
fi
if grep -qi "psiphon" "$LOG"; then
  note PASS "psiphon seam guidance" "installer explains user-supplied tunnel-core"
else
  note FAIL "psiphon seam guidance" "no psiphon line in install log"
fi

# 6b. Build-deps detection (bare sandbox has no cc -> cargo build dies
# with "linker `cc` not found"): stub PATH + package manager, no real
# installs. Extracts ensure_build_deps from the installer script.
DEPS_WORK="$WORK/build-deps"; mkdir -p "$DEPS_WORK"
BASH_BIN="$(command -v bash)"
awk '/^# Rust source build needs/,/^# Grandgetta binary without root/' \
  scripts/gak_user_mode.sh | sed '$d' > "$DEPS_WORK/deps.sh"
run_deps_case() { # name with_cc opt_out
  local dir="$DEPS_WORK/$1"; mkdir -p "$dir/bin"
  printf '#!/bin/sh\necho 0\n' > "$dir/bin/id"
  printf '#!/bin/sh\necho "apt-get $*" >> "%s/apt.log"\ncase "$*" in *install*) printf "#!/bin/sh\\nexit 0\\n" > "%s/bin/cc"; chmod +x "%s/bin/cc";; esac\n' \
    "$dir" "$dir" "$dir" > "$dir/bin/apt-get"
  [ "$2" = 1 ] && printf '#!/bin/sh\nexit 0\n' > "$dir/bin/cc"
  chmod +x "$dir/bin/"*
  ( PATH="$dir/bin" GAK_NO_PKG_INSTALL="$3" "$BASH_BIN" -c '. "$1"; ensure_build_deps' _ "$DEPS_WORK/deps.sh" ) \
    > "$dir/out.log" 2>&1
  echo $?
}
if [ -s "$DEPS_WORK/deps.sh" ]; then
  RC_CC=$(run_deps_case cc-present 1 0)
  if [ "$RC_CC" = 0 ] && [ ! -f "$DEPS_WORK/cc-present/apt.log" ]; then
    note PASS "build deps: cc present" "no package install attempted"
  else
    note FAIL "build deps: cc present" "rc=$RC_CC apt.log present=$([ -f "$DEPS_WORK/cc-present/apt.log" ] && echo yes || echo no)"
  fi
  RC_APT=$(run_deps_case cc-missing-apt 0 0)
  if [ "$RC_APT" = 0 ] && grep -q "apt-get update" "$DEPS_WORK/cc-missing-apt/apt.log" \
     && grep -q "install -y -qq gcc libc6-dev" "$DEPS_WORK/cc-missing-apt/apt.log"; then
    note PASS "build deps: cc missing + apt" "auto-installed gcc libc6-dev"
  else
    note FAIL "build deps: cc missing + apt" "rc=$RC_APT log=$(cat "$DEPS_WORK/cc-missing-apt/apt.log" 2>/dev/null | tr '\n' ';')"
  fi
  RC_OPT=$(run_deps_case cc-missing-optout 0 1)
  if [ "$RC_OPT" != 0 ] && [ ! -f "$DEPS_WORK/cc-missing-optout/apt.log" ] \
     && grep -q "apt-get install -y gcc libc6-dev" "$DEPS_WORK/cc-missing-optout/out.log"; then
    note PASS "build deps: opt-out" "clear manual command, no install attempted"
  else
    note FAIL "build deps: opt-out" "rc=$RC_OPT out=$(tail -1 "$DEPS_WORK/cc-missing-optout/out.log" 2>/dev/null)"
  fi
else
  note FAIL "build deps: extraction" "ensure_build_deps not found in scripts/gak_user_mode.sh"
fi

# 6b. Psiphon/Tor auto-setup present (pinned download + sha, apt tor).
if grep -q 'setup_psiphon' scripts/gak_user_mode.sh \
   && grep -q 'psiphon-tunnel-core-binaries' scripts/gak_user_mode.sh \
   && grep -q '1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb' scripts/gak_user_mode.sh \
   && grep -q 'ensure_tor' scripts/gak_user_mode.sh; then
  note PASS "psiphon/tor auto-setup" "pinned psiphon download + tor install in installer"
else
  note FAIL "psiphon/tor auto-setup" "setup_psiphon/ensure_tor missing"
fi

# 7. Counter did not move (GG_NO_TELEMETRY=1 on every run).
COUNT_AFTER="$(counter_total || true)"
echo "counter after: ${COUNT_AFTER:-unreadable}"
if [ -n "${COUNT_BEFORE:-}" ] && [ "$COUNT_BEFORE" = "$COUNT_AFTER" ]; then
  note PASS "counter unchanged" "total $COUNT_BEFORE -> $COUNT_AFTER"
else
  note FAIL "counter unchanged" "total ${COUNT_BEFORE:-?} -> ${COUNT_AFTER:-?} (external hits can also move it)"
fi

# Keep logs where the workflow artifact step can find them.
mkdir -p /tmp/gg-altare-logs
cp "$LOG" "/tmp/gg-altare-logs/install-${MODE}.log" 2>/dev/null || true
cp "$LOG2" "/tmp/gg-altare-logs/install-${MODE}-rerun.log" 2>/dev/null || true
cp "$LOG3" "/tmp/gg-altare-logs/install-${MODE}-failed-fetch.log" 2>/dev/null || true

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "## installer-altare ($MODE, no systemd)"
    echo "| result | assertion | detail |"
    echo "|---|---|---|"
    printf '%s' "$RESULTS"
  } >> "$GITHUB_STEP_SUMMARY"
fi

echo "== installer-altare ($MODE): failures=$FAILURES"
[ "$FAILURES" -eq 0 ]
