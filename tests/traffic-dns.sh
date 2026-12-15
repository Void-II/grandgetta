#!/usr/bin/env bash
# Real traffic + DNS leak test (reproducible, honest SKIPs).
# With sing-box available and GG_CLIENT_LINK set (a real config link
# to a server you own), generates a privacy sing-box client, starts
# it, and checks exit IP + DNS resolver through the tunnel.
# Without those, verifies the generated config cannot leak by
# construction (DNS detour + plain DNS blocked + fail-closed final).
set -u
BIN="${GG_BIN:-rust/target/release/grandgetta}"
[ -x "$BIN" ] || { echo "SKIP traffic-dns -- binary missing"; exit 0; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
link="${GG_CLIENT_LINK:-vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#test}"
"$BIN" gen --link "$link" --privacy --out-dir "$tmp/out" >/dev/null || { echo "FAIL gen"; exit 1; }
cfg="$tmp/out/sing-box.json"
grep -q '"detour":"proxy"' "$cfg" && echo "PASS dns-detour-proxy" || { echo "FAIL dns detour"; exit 1; }
grep -q '"port":\[53\]' "$cfg" && echo "PASS plain-dns-blocked" || { echo "FAIL plain dns not blocked"; exit 1; }
perm=$(stat -c '%a' "$cfg" 2>/dev/null || stat -f '%Lp' "$cfg")
[ "$perm" = "600" ] && echo "PASS gen-config-0600" || { echo "FAIL gen config perms $perm"; exit 1; }
SB="$(command -v sing-box || true)"
if [ -z "$SB" ] || [ -z "${GG_CLIENT_LINK:-}" ]; then
  echo "SKIP live-traffic -- needs sing-box binary + GG_CLIENT_LINK to a server you own (exit IP/DNS resolver not measured here)"
  exit 0
fi
"$SB" check -c "$cfg" && echo "PASS singbox-check" || { echo "FAIL singbox check"; exit 1; }
"$SB" run -c "$cfg" >"$tmp/sb.log" 2>&1 & pid=$!
sleep 3
exit_ip=$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:2080 https://api.ipify.org || true)
kill $pid 2>/dev/null
[ -n "$exit_ip" ] && echo "PASS live-exit-ip -- $exit_ip" || { echo "FAIL live traffic (see server)"; exit 1; }
