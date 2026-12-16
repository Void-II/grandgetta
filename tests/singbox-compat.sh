#!/usr/bin/env bash
# Real-engine regression: generated sing-box configs must load on the
# OFFICIAL sing-box build (1.14.x: no with_v2ray_api tag, legacy DNS
# `address` servers removed, unknown top-level fields rejected).
# Requires: sing-box binary ($SINGBOX_BIN or sing-box in PATH), curl.
# Without sing-box it prints SKIP and exits 0 (never fakes a pass);
# a SKIP here is NOT operational success.
set -u
export no_proxy= NO_PROXY= http_proxy= https_proxy= HTTP_PROXY= HTTPS_PROXY= all_proxy= ALL_PROXY=
cd "$(dirname "$0")/.."
SB="${SINGBOX_BIN:-$(command -v sing-box || true)}"
if [ -z "$SB" ]; then echo "SKIP singbox-compat: no sing-box binary"; exit 0; fi
export PATH="$HOME/.cargo/bin:$PATH"
BIN="${GG_BIN:-rust/target/release/grandgetta}"
if [ ! -x "$BIN" ]; then
  cargo build --release --manifest-path rust/Cargo.toml >/dev/null 2>&1 || { echo "FAIL build"; exit 1; }
fi
TMP="$(mktemp -d)"; trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$TMP"' EXIT
UUID=11111111-2222-4333-8444-555555555555
fail() { echo "FAIL singbox-compat: $1"; exit 1; }
"$SB" version | head -1
cat > "$TMP/users.json" <<EOF
{"users":[{"name":"alice","uuid":"$UUID","volume_gb":1,"used_bytes":0,"expiry_unix":0,"disabled":false}]}
EOF
# Server config: capability-detected; official build => no v2ray_api.
"$BIN" engine-sync --users-file "$TMP/users.json" \
  --singbox-config "$TMP/sb-server.json" --no-query \
  --listen 127.0.0.1 --port 18443 --singbox-bin "$SB" > "$TMP/sync.json" \
  || fail "engine-sync"
grep -q '"singbox_v2ray_api"' "$TMP/sync.json" || fail "capability not reported"
"$SB" check -c "$TMP/sb-server.json" || fail "server config rejected by engine"
# Accounting requested on a build without with_v2ray_api must
# fail-safe explicitly, never silently disable quota.
if "$SB" version | grep -q 'with_v2ray_api'; then
  echo "note: engine has with_v2ray_api; fail-safe branch not applicable"
else
  if "$BIN" engine-sync --users-file "$TMP/users.json" \
      --singbox-config "$TMP/sb-server2.json" \
      --singbox-api 127.0.0.1:10086 --singbox-bin "$SB" 2>"$TMP/err.txt"; then
    fail "accounting on incapable engine did not fail-safe"
  fi
  grep -q "refusing to silently disable accounting" "$TMP/err.txt" \
    || fail "fail-safe error not explicit: $(cat "$TMP/err.txt")"
fi
# Client configs (privacy + plain): new DNS format, no metadata fields.
for mode in privacy plain; do
  extra=""; [ "$mode" = privacy ] && extra="--privacy"
  "$BIN" configs --link "vless://$UUID@127.0.0.1:18443?encryption=none&type=tcp#alice" \
    --format singbox $extra --meta-out "$TMP/sb-client-$mode.meta.json" \
    > "$TMP/sb-client-$mode.json" || fail "gen $mode client"
  "$SB" check -c "$TMP/sb-client-$mode.json" || fail "$mode client rejected by engine"
  grep -Eq '"_grandgetta"|"_signed"|"_unsupported"|"_ultra_option"' \
    "$TMP/sb-client-$mode.json" && fail "metadata leaked into $mode engine JSON"
done
# Real traffic through unmodified generated server+privacy-client
# configs, then negative control: dead proxy must fail, not bypass.
if [ "${GG_OFFLINE:-0}" = "1" ]; then
  echo "SKIP singbox-compat traffic: GG_OFFLINE=1 (config checks above still ran)"
  echo "PASS singbox-compat (config level)"
  exit 0
fi
"$SB" run -c "$TMP/sb-server.json" >"$TMP/server.log" 2>&1 &
SERVER_PID=$!
"$SB" run -c "$TMP/sb-client-privacy.json" >"$TMP/client.log" 2>&1 &
CLIENT_PID=$!
sleep 3
curl -s --noproxy '' --max-time 15 --socks5-hostname 127.0.0.1:2080 \
  https://example.com/ | grep -qi "<title>Example Domain" \
  || fail "traffic through generated configs"
kill "$SERVER_PID" 2>/dev/null; sleep 2
if curl -s --noproxy '' --max-time 10 --socks5-hostname 127.0.0.1:2080 \
    https://example.com/ >/dev/null; then
  fail "dead proxy request succeeded (direct bypass)"
fi
kill "$CLIENT_PID" 2>/dev/null
echo "PASS singbox-compat"
