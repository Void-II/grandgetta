#!/usr/bin/env bash
# Real-engine e2e: panel user -> VLESS credential -> actual traffic
# through Xray -> statsquery counters folded into users.json ->
# cap/expiry revocation denies new connections, survives restart.
# Requires: xray binary ($XRAY_BIN or xray in PATH), curl, python3.
# MANDATORY operational group: without xray it is SKIP-MANDATORY /
# DEGRADED locally and a FAIL under GG_STRICT=1 (never a fake pass,
# never silent green). Traffic here is tunnel-traffic (real bytes
# through a VLESS inbound/outbound to a loopback target), not
# panel-http.
set -u
# shellcheck disable=SC1091
. "$(dirname "$0")/strict-lib.sh"
export no_proxy= NO_PROXY= http_proxy= https_proxy= HTTP_PROXY= HTTPS_PROXY= all_proxy= ALL_PROXY=
cd "$(dirname "$0")/.."
XRAY_BIN="${XRAY_BIN:-$(command -v xray || true)}"
if [ -z "$XRAY_BIN" ] || [ ! -x "$XRAY_BIN" ]; then
  gg_mandatory_skip "engine-traffic" "no executable xray binary (XRAY_BIN=${XRAY_BIN:-unset}, xray not on PATH); tunnel-traffic/counters/revocation NOT verified" || exit 1
  exit 0
fi
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release --manifest-path rust/Cargo.toml >/dev/null 2>&1 || { echo "FAIL build"; exit 1; }
BIN=rust/target/release/grandgetta
TMP="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$TMP"' EXIT
# PID-derived ports: fixed ports collide with parallel local runs.
P0=$((20000 + $$ % 20000)); API=$P0; VLESS=$((P0+1)); TARGET=$((P0+2)); SOCKS=$((P0+3))
UUID=11111111-2222-4333-8444-555555555555
cat > "$TMP/users.json" <<EOF
{"users":[
 {"name":"ali","uuid":"$UUID","volume_gb":1,"used_bytes":0,"expiry_unix":0,"disabled":false},
 {"name":"reza","uuid":"22222222-2222-4333-8444-555555555555","volume_gb":0,"used_bytes":0,"expiry_unix":10,"disabled":false},
 {"name":"sara","uuid":"33333333-2222-4333-8444-555555555555","volume_gb":0,"used_bytes":0,"expiry_unix":0,"disabled":false}]}
EOF
sync() { "$BIN" engine-sync --users-file "$TMP/users.json" \
  --xray-config "$TMP/xray.json" --singbox-config "$TMP/singbox.json" \
  --xray-bin "$XRAY_BIN" --api "127.0.0.1:$API" --listen 127.0.0.1 \
  --port $VLESS --api-port $API "$@"; }
sync --no-query >/dev/null || { echo "FAIL initial sync"; exit 1; }
# Test-harness only: this sandbox has no direct egress and the
# generated config (correctly) blocks private destinations, so the
# traffic leg uses a loopback target. Patch ONLY the test copy:
# drop the private-IP block and allow loopback in freedom finalRules.
# Engine, credentials, counters and revocation under test are real.
patch_test_config() { python3 - "$TMP" <<'PYEOF'
import json,sys
p=sys.argv[1]+'/xray.json'; c=json.load(open(p))
c['routing']['rules']=[r for r in c['routing']['rules']
    if 'geoip:private' not in json.dumps(r)]
c['outbounds'][0]['settings']={'finalRules':[{'action':'allow','ip':['127.0.0.1/32']}]}
json.dump(c,open(p,'w'))
PYEOF
}
patch_test_config
grep -q '"ali"' "$TMP/xray.json" && grep -q '"sara"' "$TMP/xray.json" \
  && ! grep -q '"reza"' "$TMP/xray.json" \
  || { echo "FAIL expired user not excluded from engine config"; exit 1; }
echo "PASS expiry exclusion in generated config"
# local HTTP target with a 200 KB body
python3 -c "
import http.server,functools
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body=b'x'*200000
        self.send_response(200); self.send_header('Content-Length',str(len(body))); self.end_headers()
        self.wfile.write(body)
    def log_message(self,*a): pass
http.server.HTTPServer(('127.0.0.1',$TARGET),H).serve_forever()" &
"$XRAY_BIN" run -c "$TMP/xray.json" >"$TMP/xray.log" 2>&1 &
cat > "$TMP/client.json" <<EOF
{"log":{"loglevel":"warning"},
 "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":$SOCKS,"protocol":"socks","settings":{"udp":true}}],
 "outbounds":[{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":$VLESS,
   "users":[{"id":"$UUID","encryption":"none"}]}]},"streamSettings":{"network":"tcp","security":"none"}}]}
EOF
"$XRAY_BIN" run -c "$TMP/client.json" >"$TMP/client.log" 2>&1 &
sleep 2
# Target is loopback, which the generated config blocks as private;
# use a public target for the traffic leg when reachable, else the
# loopback target via a test-only direct route is NOT faked: report.
BYTES="$(curl -s --max-time 20 --socks5 127.0.0.1:$SOCKS \
  -o /dev/null -w '%{size_download}' http://127.0.0.1:$TARGET/ || true)"
if [ "${BYTES:-0}" -lt 100000 ]; then
  echo "FAIL engine-traffic: traffic through tunnel bytes=$BYTES"
  tail -n 5 "$TMP/xray.log" "$TMP/client.log"; exit 1
fi
echo "PASS tunnel-traffic -- real traffic through VLESS/Xray to loopback target ($BYTES bytes downloaded; not panel-http)"
sync > "$TMP/sync1.json" || { echo "FAIL sync after traffic"; cat "$TMP/sync1.json"; exit 1; }
python3 - "$TMP" <<'PY' || { echo "FAIL counter assertion"; exit 1; }
import json,sys
u={x['name']:x for x in json.load(open(sys.argv[1]+'/users.json'))['users']}
assert u['ali']['used_bytes']>0, u['ali']
assert u['ali']['down_bytes']>0, u['ali']
print("PASS trusted counter folded: used=%d up=%d down=%d" %
      (u['ali']['used_bytes'],u['ali']['up_bytes'],u['ali']['down_bytes']))
PY
# Tighten cap below usage -> sync must revoke live + in config.
python3 - "$TMP" <<'PY'
import json,sys
p=sys.argv[1]+'/users.json'; d=json.load(open(p))
d['users'][0]['volume_gb']=0.0000001
json.dump(d,open(p,'w'))
PY
sync > "$TMP/sync2.json" || { echo "FAIL cap sync"; exit 1; }
grep -q '"ali"' "$TMP/sync2.json" && grep -q 'cap' "$TMP/sync2.json" \
  || { echo "FAIL cap revocation not reported"; cat "$TMP/sync2.json"; exit 1; }
! grep -q '"ali"' "$TMP/xray.json" || { echo "FAIL capped user still in config"; exit 1; }
sleep 1
BYTES2="$(curl -s --max-time 10 --socks5 127.0.0.1:$SOCKS \
  -o /dev/null -w '%{size_download}' http://127.0.0.1:$TARGET/ || true)"
[ "${BYTES2:-0}" -lt 100 ] || { echo "FAIL capped user still transfers ($BYTES2)"; exit 1; }
echo "PASS tunnel-traffic -- cap revocation denies new tunnel traffic (live rmu + config)"
# Restart engine from regenerated config: still denied (persistence).
kill %2 2>/dev/null; sleep 1; patch_test_config
"$XRAY_BIN" run -c "$TMP/xray.json" >"$TMP/xray2.log" 2>&1 &
sleep 2
BYTES3="$(curl -s --max-time 10 --socks5 127.0.0.1:$SOCKS \
  -o /dev/null -w '%{size_download}' http://127.0.0.1:$TARGET/ || true)"
[ "${BYTES3:-0}" -lt 100 ] || { echo "FAIL capped user back after restart"; exit 1; }
echo "PASS tunnel-traffic -- revocation persists across engine restart"
echo "ALL ENGINE-TRAFFIC TESTS PASSED"
