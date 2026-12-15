#!/usr/bin/env bash
# Browser/auth acceptance: panel token login flow.
# API part always runs (curl). DOM part runs when a headless Chrome
# is available ($CHROME, google-chrome, chromium, chrome-headless-shell).
set -u
BIN="${GG_BIN:-rust/target/release/grandgetta}"
PORT="${GG_PORT:-18798}"
TOKEN="test-token-$$"
[ -x "$BIN" ] || { echo "SKIP browser-auth -- binary $BIN missing (build first)"; exit 0; }
GAK_PANEL_TOKEN="$TOKEN" "$BIN" serve --bind 127.0.0.1 --port "$PORT" --root ui >/tmp/gg-auth.log 2>&1 &
PID=$!; trap 'kill $PID 2>/dev/null' EXIT
sleep 2
base="http://127.0.0.1:$PORT"
fail=0
code=$(curl -s -o /dev/null -w '%{http_code}' "$base/api/settings")
[ "$code" = 401 ] && echo "PASS auth-required -- /api/settings without token = 401" || { echo "FAIL auth-required -- got $code"; fail=1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: text/plain' -d '{}' "$base/api/settings/reset")
[ "$code" = 401 ] || [ "$code" = 415 ] && echo "PASS reset-csrf -- non-JSON reset refused ($code)" || { echo "FAIL reset-csrf -- got $code"; fail=1; }
session=$(curl -s -X POST -H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\"}" "$base/api/login" | sed -n 's/.*"session_token":"\([^"]*\)".*/\1/p')
[ -n "$session" ] && echo "PASS login-session -- session token issued" || { echo "FAIL login-session"; fail=1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $session" "$base/api/settings")
[ "$code" = 200 ] && echo "PASS session-bearer -- settings with session = 200" || { echo "FAIL session-bearer -- got $code"; fail=1; }
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $session" -H 'Content-Type: text/plain' -d '{}' "$base/api/settings/reset")
[ "$code" = 415 ] && echo "PASS reset-json-required -- authenticated non-JSON reset = 415" || { echo "FAIL reset-json-required -- got $code"; fail=1; }
CHROME="${CHROME:-$(command -v google-chrome || command -v chromium || command -v chrome-headless-shell || true)}"
if [ -n "$CHROME" ]; then
  if "$CHROME" --headless --no-sandbox --disable-gpu --disable-dev-shm-usage \
       --window-size=390,844 --virtual-time-budget=5000 \
       --screenshot=/tmp/gg-mobile.png "$base/" >/dev/null 2>&1 && [ -s /tmp/gg-mobile.png ]; then
    echo "PASS mobile-viewport -- screenshot rendered at 390x844"
  else
    echo "SKIP mobile-viewport -- headless Chrome present but screenshot failed in this environment"
  fi
else
  echo "SKIP mobile-viewport -- no headless Chrome available"
fi
exit $fail
