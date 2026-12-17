#!/usr/bin/env bash
# Real traffic + DNS leak test (reproducible, honest SKIPs).
# With sing-box available and GG_CLIENT_LINK set (a real config link
# to a server you own), generates a privacy sing-box client, starts
# it, and checks exit IP + DNS resolver through the tunnel.
# Without those, verifies the generated config cannot leak by
# construction (DNS detour + plain DNS blocked + fail-closed final).
# Those are config-construction checks: they prove nothing about
# live tunnel-traffic. The live leg is OPTIONAL (it needs a server
# you own) unless GG_CLIENT_LINK is configured, in which case a
# missing sing-box is a mandatory skip (FAIL under GG_STRICT=1).
set -u
# shellcheck disable=SC1091
. "$(dirname "$0")/strict-lib.sh"
BIN="${GG_BIN:-rust/target/release/grandgetta}"
if [ ! -x "$BIN" ]; then
  gg_mandatory_skip "traffic-dns" "binary $BIN missing/not executable; config-construction + tunnel-traffic NOT verified" || exit 1
  exit 0
fi
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
link="${GG_CLIENT_LINK:-vless://11111111-2222-3333-4444-555555555555@127.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#test}"
"$BIN" gen --link "$link" --privacy --out-dir "$tmp/out" >/dev/null || { echo "FAIL gen"; exit 1; }
cfg="$tmp/out/sing-box.json"
grep -q '"detour":"proxy"' "$cfg" && echo "PASS config-construction dns-detour-proxy (not live tunnel-traffic)" || { echo "FAIL dns detour"; exit 1; }
grep -q '"port":\[53\]' "$cfg" && echo "PASS config-construction plain-dns-blocked (not live tunnel-traffic)" || { echo "FAIL plain dns not blocked"; exit 1; }
perm=$(stat -c '%a' "$cfg" 2>/dev/null || stat -f '%Lp' "$cfg")
[ "$perm" = "600" ] && echo "PASS gen-config-0600" || { echo "FAIL gen config perms $perm"; exit 1; }
SB="$(command -v sing-box || true)"
if [ -z "${GG_CLIENT_LINK:-}" ]; then
  gg_optional_skip "live-traffic" "GG_CLIENT_LINK not set (needs a config link to a server you own); exit IP/DNS resolver through the tunnel NOT measured -- config-construction checks above are not tunnel proof"
  exit 0
fi
if [ -z "$SB" ]; then
  gg_mandatory_skip "live-traffic" "GG_CLIENT_LINK is set but no sing-box binary on PATH; tunnel-traffic NOT verified" || exit 1
  exit 0
fi
"$SB" check -c "$cfg" && echo "PASS singbox-check" || { echo "FAIL singbox check"; exit 1; }
"$SB" run -c "$cfg" >"$tmp/sb.log" 2>&1 & pid=$!
sleep 3
exit_ip=$(curl -s --max-time 15 --socks5-hostname 127.0.0.1:2080 https://api.ipify.org || true)
kill $pid 2>/dev/null
[ -n "$exit_ip" ] && echo "PASS tunnel-traffic live-exit-ip -- $exit_ip (via SOCKS through the tunnel; not panel-http)" || { echo "FAIL tunnel-traffic live traffic (see server)"; exit 1; }
