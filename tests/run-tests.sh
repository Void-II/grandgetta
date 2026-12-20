#!/usr/bin/env bash
# Grandgetta — offline test suite. No server, no network, no root.
#   bash tests/run-tests.sh    (exit 0 = all pass)
# GG_STRICT=1 (CI): mandatory checks that cannot run (cargo, node)
# FAIL instead of skipping; the run ends DEGRADED, never "ALL TESTS
# PASSED", when mandatory coverage was skipped locally. Panel API
# checks are panel-http (loopback only, not tunnel-traffic, GG-50).
set -uo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/strict-lib.sh"
DEGRADED=0
cd "$(dirname "$0")/.." || exit 1
FAIL=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }

# 1. Shell syntax
for f in install.sh scripts/gakctl.sh scripts/healthcheck.sh scripts/apply-theme.sh scripts/autoheal.sh scripts/gak_user_mode.sh; do
  bash -n "$f" 2>/dev/null && pass "bash -n $f" || fail "bash -n $f"
done
bash tests/xui-atomic-install.sh >/dev/null 2>&1 && pass "xui atomic install restore" || fail "xui atomic install restore"
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -S error install.sh scripts/*.sh && pass "shellcheck (error level)" || fail "shellcheck (error level)"
else
  # Optional here: security.yml runs a dedicated ShellCheck job.
  gg_optional_skip "shellcheck" "shellcheck not installed (dedicated ShellCheck job in security.yml covers it)"
fi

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
  BIN="rust/target/release/grandgetta"
  gg_mandatory_skip "cargo test/build" "cargo not installed, using prebuilt Rust binary; Rust tests NOT run" || FAIL=$((FAIL + 1))
  DEGRADED=1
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
  rm -rf /tmp/gak-gen-many
  "$BIN" gen --link 'vless://u1@10.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#A' \
      --link 'trojan://pw@10.0.0.2:443?sni=example.com#B' --link 'anytls://pw@10.0.0.3:443?sni=example.com#C' \
      --out-dir /tmp/gak-gen-many >/tmp/gak-gen-many.log 2>&1 \
    && grep -q '"A"' /tmp/gak-gen-many/clash.yaml && grep -q '"B"' /tmp/gak-gen-many/clash.yaml \
    && grep -q '"C"' /tmp/gak-gen-many/clash.yaml \
    && pass "gen repeated --link accumulates (unlimited)" || { fail "gen repeated --link"; cat /tmp/gak-gen-many.log; }
  "$BIN" configs15 >/tmp/gak-c15.json 2>&1 \
    && grep -q '"count":15' /tmp/gak-c15.json && grep -q 'gaming-low-ping' /tmp/gak-c15.json \
    && grep -q '"metadata_only":true' /tmp/gak-c15.json \
    && pass "configs15 exact 15 + Turkey gaming" || { fail "configs15"; cat /tmp/gak-c15.json; }
  # configs15 real client: 15 links -> 15 proxies + AUTO (60s); partial input fails
  : > /tmp/gak-links15.txt
  for id in ca-toronto-01 us-newyork-01 us-losangeles-02 us-chicago-03 de-frankfurt-01 de-frankfurt-02 de-berlin-03 se-stockholm-01 jp-tokyo-01 fr-paris-01 fi-helsinki-01 it-milan-01 gb-london-01 tr-istanbul-01 tr-istanbul-02; do
    printf 'vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#%s\n' "$id" >> /tmp/gak-links15.txt
  done
  "$BIN" configs15 --sub-file /tmp/gak-links15.txt --format clash >/tmp/gak-c15-clash.yaml 2>&1 \
    && [ "$(grep -c 'type: vless' /tmp/gak-c15-clash.yaml)" = "15" ] \
    && grep -q 'interval: 60' /tmp/gak-c15-clash.yaml \
    && pass "configs15 clash: 15 real proxies + AUTO 60s" || { fail "configs15 clash"; cat /tmp/gak-c15-clash.yaml; }
  "$BIN" configs15 --sub-file /tmp/gak-links15.txt --format singbox >/tmp/gak-c15-sb.json 2>&1 \
    && grep -q '"tag":"auto"' /tmp/gak-c15-sb.json && grep -q '"tag":"tr-istanbul-02"' /tmp/gak-c15-sb.json \
    && grep -q '"detour":"auto"' /tmp/gak-c15-sb.json \
    && pass "configs15 singbox: 15 outbounds + auto + DNS detour" || { fail "configs15 singbox"; cat /tmp/gak-c15-sb.json; }
  head -14 /tmp/gak-links15.txt > /tmp/gak-links14.txt
  "$BIN" configs15 --sub-file /tmp/gak-links14.txt --format clash >/dev/null 2>&1 \
    && fail "configs15 partial input must fail" || pass "configs15 partial input fails loudly"
  # Unlimited configs, any style/method: 25 mixed links + raw extras,
  # repeated inputs accumulate, ALL land in AUTO.
  : > /tmp/gak-many.txt
  for i in $(seq 1 25); do
    printf 'vless://11111111-2222-3333-4444-5555555555%02d@10.0.0.%d:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#M%d\n' "$i" "$i" "$i" >> /tmp/gak-many.txt
  done
  printf '[{"type":"wireguard","tag":"WG-raw","server":"10.9.9.9","server_port":51820}]' > /tmp/gak-raw-sb.json
  printf '  - name: "RAW-CLASH"\n    type: wireguard\n    server: "10.9.9.9"\n    port: 51820\n' > /tmp/gak-raw-clash.yaml
  "$BIN" configs --sub-file /tmp/gak-many.txt --link 'trojan://pw@10.1.1.1:443?sni=example.com#T1' \
      --clash-proxy-file /tmp/gak-raw-clash.yaml --format clash --auto-interval 30 >/tmp/gak-many.yaml 2>&1 \
    && [ "$(grep -c 'type: vless' /tmp/gak-many.yaml)" = "25" ] \
    && grep -q 'RAW-CLASH' /tmp/gak-many.yaml && grep -q 'interval: 30' /tmp/gak-many.yaml \
    && pass "configs unlimited clash (25+trojan+raw, AUTO 30s)" || { fail "configs unlimited clash"; cat /tmp/gak-many.yaml; }
  "$BIN" configs --sub-file /tmp/gak-many.txt --singbox-outbound-file /tmp/gak-raw-sb.json \
      --format singbox >/tmp/gak-many.json 2>&1 \
    && grep -q '"tag":"WG-raw"' /tmp/gak-many.json && grep -q '"tag":"M25"' /tmp/gak-many.json \
    && pass "configs unlimited singbox (+raw outbound)" || { fail "configs unlimited singbox"; cat /tmp/gak-many.json; }
  "$BIN" configs --sub-file /tmp/gak-many.txt --format json 2>/dev/null | grep -q '"count":25' \
    && pass "configs json count" || fail "configs json count"
  "$BIN" configs 2>/dev/null | grep -q 'configs-unlimited' \
    && pass "configs help (no limit)" || fail "configs help"
  # Checker honesty: bad timeout rejected, UDP never reported ok
  "$BIN" checker --timeout -1 --link 'vless://u@127.0.0.1:443#x' >/dev/null 2>&1 \
    && fail "checker negative timeout must fail" || pass "checker rejects negative timeout"
  "$BIN" checker --timeout abc --link 'vless://u@127.0.0.1:443#x' >/dev/null 2>&1 \
    && fail "checker bad timeout must fail" || pass "checker rejects bad timeout"
  "$BIN" checker --link 'hysteria2://pw@127.0.0.1:443?sni=example.com#HY2' --json >/tmp/gak-udp.json 2>&1
  grep -q '"status":"unverified"' /tmp/gak-udp.json && ! grep -q '"ok":1' /tmp/gak-udp.json \
    && pass "checker UDP unverified (not false ok)" || { fail "checker UDP honesty"; cat /tmp/gak-udp.json; }
  # Backup safety: --keep 0 and --encrypt without passphrase create nothing
  rm -rf /tmp/gak-bk && mkdir -p /tmp/gak-bk/src && echo hello > /tmp/gak-bk/src/f.txt
  "$BIN" backup create --include /tmp/gak-bk/src --out /tmp/gak-bk --keep 0 >/dev/null 2>&1 \
    && fail "backup --keep 0 must fail" || pass "backup rejects --keep 0"
  env -u GAK_BACKUP_PASSPHRASE "$BIN" backup create --include /tmp/gak-bk/src --out /tmp/gak-bk --encrypt >/dev/null 2>&1 \
    && fail "backup --encrypt without passphrase must fail" || pass "backup encrypt needs passphrase"
  [ -z "$(ls -A /tmp/gak-bk | grep -v '^src$' || true)" ] \
    && pass "failed backup left no plaintext archive" || fail "plaintext archive left behind"
  GAK_BACKUP_PASSPHRASE=test-pass-123 "$BIN" backup create --include /tmp/gak-bk/src --out /tmp/gak-bk --encrypt >/dev/null 2>&1 \
    && ls /tmp/gak-bk/*.enc >/dev/null 2>&1 \
    && GAK_BACKUP_PASSPHRASE=test-pass-123 "$BIN" backup verify /tmp/gak-bk/*.enc >/dev/null 2>&1 \
    && pass "backup encrypt+verify roundtrip" || fail "backup encrypt roundtrip"
  # Ultra DNS must detour through ultra, never proxy/direct
  "$BIN" gen --sub-file /tmp/gak-links.txt --privacy --ultra tor --out-dir /tmp/gak-gen-ultra >/dev/null 2>&1 \
    && grep -q '"detour":"ultra"' /tmp/gak-gen-ultra/sing-box.json \
    && ! grep -q '"detour":"direct"' /tmp/gak-gen-ultra/sing-box.json \
    && pass "ultra DNS detour (no leak to layer 1)" || fail "ultra DNS detour"
  # Regression: invalid input must fail loudly, never silently succeed
  "$BIN" no-such-command >/dev/null 2>&1 && fail "unknown command exit" || pass "unknown command exits nonzero"
  "$BIN" plan --ultra mars >/dev/null 2>&1 && fail "plan invalid ultra" || pass "plan rejects invalid ultra"
  "$BIN" guard cap abc def >/dev/null 2>&1 && fail "guard invalid numbers" || pass "guard rejects invalid numbers"
  "$BIN" cdn --uuid 'bad uuid' --host 'bad host' >/dev/null 2>&1 && fail "cdn invalid host" || pass "cdn rejects invalid uuid/host"
  "$BIN" --help 2>&1 | grep -q 'free-server' && "$BIN" --help 2>&1 | grep -q 'exits' \
    && pass "help lists free-server + exits" || fail "help incomplete"
  # IPv4-over-tunnel: toggle off by default, auto=warp (IPv6-only),
  # jool/tayga NAT64 need dual-stack; script is valid bash for every
  # engine, client DNS matches engine, junk rejected loudly.
  "$BIN" toggles --json | grep -q '"ipv4_tunnel":false' \
    && GAK_IPV4_TUNNEL=1 "$BIN" toggles --json | grep -q '"ipv4_tunnel":true' \
    && pass "ipv4_tunnel toggle (off default, on via env)" || fail "ipv4_tunnel toggle"
  IPV4_OK=1
  for eng in auto warp jool tayga; do
    "$BIN" ipv4-tunnel --engine "$eng" --script > /tmp/gak-ipv4-$eng.sh 2>/dev/null \
      && bash -n /tmp/gak-ipv4-$eng.sh || IPV4_OK=0
  done
  grep -q 'net.ipv4.ip_forward = 1' /tmp/gak-ipv4-auto.sh \
    && grep -q 'wgcf register --accept-tos' /tmp/gak-ipv4-auto.sh \
    && grep -q 'ip rule add from 10.66.66.0/24 table 666' /tmp/gak-ipv4-auto.sh \
    && grep -q 'oifname "gak-warp" masquerade' /tmp/gak-ipv4-auto.sh \
    && ! grep -q 'jool instance' /tmp/gak-ipv4-auto.sh || IPV4_OK=0
  grep -q 'jool instance add grandgetta --netfilter --pool6 64:ff9b::/96' /tmp/gak-ipv4-jool.sh \
    && grep -q 'pool4 add' /tmp/gak-ipv4-jool.sh \
    && grep -q 'dns64-prefix: 64:ff9b::/96' /tmp/gak-ipv4-jool.sh || IPV4_OK=0
  "$BIN" ipv4-tunnel --client | grep -q 'DNS = 10.66.66.1' || IPV4_OK=0
  "$BIN" ipv4-tunnel --engine tayga --client | grep -q 'DNS = fd66:66::1' || IPV4_OK=0
  "$BIN" ipv4-tunnel --json | grep -q '"resolved_engine":"warp"' || IPV4_OK=0
  "$BIN" ipv4-tunnel --nat64-prefix 2001:db8::/96 >/dev/null 2>&1 && IPV4_OK=0
  "$BIN" ipv4-tunnel --engine openvpn >/dev/null 2>&1 && IPV4_OK=0
  [ "$IPV4_OK" = "1" ] && pass "ipv4-tunnel warp-auto + NAT64 script/client/json + validation" \
    || fail "ipv4-tunnel generation"
  # IPv6-over-tunnel (mirror): toggle off by default, auto=warp over
  # native IPv4 (table 667), broker=6in4 needs server+routed prefix;
  # script is valid bash for every engine, junk rejected loudly.
  "$BIN" toggles --json | grep -q '"ipv6_tunnel":false' \
    && GAK_IPV6_TUNNEL=1 "$BIN" toggles --json | grep -q '"ipv6_tunnel":true' \
    && pass "ipv6_tunnel toggle (off default, on via env)" || fail "ipv6_tunnel toggle"
  IPV6_OK=1
  for eng in auto warp; do
    "$BIN" ipv6-tunnel --engine "$eng" --script > /tmp/gak-ipv6-$eng.sh 2>/dev/null \
      && bash -n /tmp/gak-ipv6-$eng.sh || IPV6_OK=0
  done
  "$BIN" ipv6-tunnel --engine broker --broker-server 216.66.80.26 \
      --broker-prefix 2001:470:1f07:123::/64 --script > /tmp/gak-ipv6-broker.sh 2>/dev/null \
    && bash -n /tmp/gak-ipv6-broker.sh || IPV6_OK=0
  grep -q 'getent ahostsv4 engage.cloudflareclient.com' /tmp/gak-ipv6-auto.sh \
    && grep -q 'AllowedIPs = ::/0' /tmp/gak-ipv6-auto.sh \
    && grep -q 'ip -6 rule add from fd66:67::/64 table 667' /tmp/gak-ipv6-auto.sh \
    && grep -q 'oifname "gak-warp6" masquerade' /tmp/gak-ipv6-auto.sh \
    && ! grep -q 'mode sit' /tmp/gak-ipv6-auto.sh || IPV6_OK=0
  grep -q 'ip tunnel add gak-6in4 mode sit remote 216.66.80.26' /tmp/gak-ipv6-broker.sh \
    && grep -q 'ip addr add 2001:470:1f07:123::1/64 dev gak-6in4' /tmp/gak-ipv6-broker.sh \
    && ! grep -q 'wgcf register' /tmp/gak-ipv6-broker.sh || IPV6_OK=0
  "$BIN" ipv6-tunnel --client | grep -q 'DNS = 10.66.67.1' || IPV6_OK=0
  "$BIN" ipv6-tunnel --json | grep -q '"resolved_engine":"warp"' || IPV6_OK=0
  "$BIN" ipv6-tunnel --engine broker >/dev/null 2>&1 && IPV6_OK=0
  "$BIN" ipv6-tunnel --engine broker --broker-server 192.168.1.1 \
      --broker-prefix 2001:470:1f07:123::/64 >/dev/null 2>&1 && IPV6_OK=0
  "$BIN" ipv6-tunnel --engine 6to4 >/dev/null 2>&1 && IPV6_OK=0
  [ "$IPV6_OK" = "1" ] && pass "ipv6-tunnel warp-auto + broker 6in4 script/client/json + validation" \
    || fail "ipv6-tunnel generation"
  # Panel API smoke: health/system/toggles/configs15 + HEAD/POST semantics
  if command -v curl >/dev/null 2>&1; then
    rm -f /tmp/gak-settings-test.env
    PPORT=$((20000 + $$ % 20000))  # PID-derived: fixed ports collide with parallel runs
    GAK_SETTINGS_FILE=/tmp/gak-settings-test.env "$BIN" serve --bind 127.0.0.1 --port "$PPORT" --root ui >/tmp/gak-panel.log 2>&1 &
    PANEL_PID=$!
    sleep 1
    API_OK=1
    for route in /api/health /api/system /api/toggles /api/configs15 /api/configs; do
      curl -sf "http://127.0.0.1:$PPORT$route" >/dev/null || API_OK=0
    done
    curl -sf http://127.0.0.1:$PPORT/api/configs15 | grep -q '"count":15' || API_OK=0
    curl -sf http://127.0.0.1:$PPORT/api/configs | grep -q 'configs-unlimited' || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$PPORT/)" = "405" ] || API_OK=0
    # Complete settings: GET = 43 toggles + 42 fields; POST saves+merges to
    # settings.env (600); secrets/bad values rejected; reset clears.
    curl -sf http://127.0.0.1:$PPORT/api/settings | grep -q '"tor_country"' || API_OK=0
    curl -sf http://127.0.0.1:$PPORT/api/settings | grep -q '"auto_backup"' || API_OK=0
    curl -sf http://127.0.0.1:$PPORT/api/settings | grep -q '"auto_update":true' || API_OK=0
    # Dual-purpose sub link: app gets raw base64 configs, browser 302s
    # to the page; sub-link rotation kills the old token.
    SUBTOK=$(curl -sf -X POST -H 'Content-Type: application/json' -d '{"name":"subtest","volume_gb":10,"days":30}' http://127.0.0.1:$PPORT/api/users | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
    curl -sf http://127.0.0.1:$PPORT/sub/$SUBTOK | base64 -d 2>/dev/null | grep -q '^vless://' || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H 'Accept: text/html' http://127.0.0.1:$PPORT/sub/$SUBTOK)" = "302" ] || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PPORT/sub/wrong-token)" = "403" ] || API_OK=0
    curl -sf -X POST -H 'Content-Type: application/json' -d '{"name":"subtest"}' http://127.0.0.1:$PPORT/api/users/sub-link | grep -q '"sub_path":"/sub/' || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PPORT/sub/$SUBTOK)" = "403" ] || API_OK=0
    curl -sf http://127.0.0.1:$PPORT/api/settings | grep -q '"auto_backup_interval_hours"' || API_OK=0
    curl -sf -X POST -H 'Content-Type: application/json' -d '{"privacy":true,"user_gb":10,"tor_country":"tr","ipv4_tunnel":true,"ipv4_tunnel_engine":"tayga","nat64_prefix":"64:ff9b::/96","ipv6_tunnel":true,"ipv6_tunnel_engine":"broker","ipv6_broker_server":"216.66.80.26","ipv6_broker_prefix":"2001:470:1f07:123::/64"}' http://127.0.0.1:$PPORT/api/settings >/dev/null || API_OK=0
    curl -sf -X POST -H 'Content-Type: application/json' -d '{"brand":"Gak"}' http://127.0.0.1:$PPORT/api/settings >/dev/null || API_OK=0
    grep -q "GAK_PRIVACY='1'" /tmp/gak-settings-test.env && grep -q "GAK_BRAND='Gak'" /tmp/gak-settings-test.env && grep -q "GAK_IPV4_TUNNEL='1'" /tmp/gak-settings-test.env && grep -q "GAK_IPV4_TUNNEL_ENGINE='tayga'" /tmp/gak-settings-test.env && grep -q "GAK_IPV6_TUNNEL='1'" /tmp/gak-settings-test.env && grep -q "GAK_IPV6_TUNNEL_ENGINE='broker'" /tmp/gak-settings-test.env && grep -q "GAK_IPV6_BROKER_PREFIX='2001:470:1f07:123::/64'" /tmp/gak-settings-test.env || API_OK=0
    [ "$(stat -c %a /tmp/gak-settings-test.env 2>/dev/null || stat -f %Lp /tmp/gak-settings-test.env)" = "600" ] || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"panel_token":"x"}' http://127.0.0.1:$PPORT/api/settings)" = "400" ] || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"socks_port":70000}' http://127.0.0.1:$PPORT/api/settings)" = "400" ] || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: text/plain' -d '{"privacy":true}' http://127.0.0.1:$PPORT/api/settings)" = "415" ] || API_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:$PPORT/api/settings/reset)" = "415" ] || API_OK=0
    curl -sf -X POST -H 'Content-Type: application/json' -d '{}' http://127.0.0.1:$PPORT/api/settings/reset >/dev/null && [ ! -e /tmp/gak-settings-test.env ] || API_OK=0
    curl -s http://127.0.0.1:$PPORT/api/health | grep -q '"panel":"running"' || API_OK=0
    curl -s http://127.0.0.1:$PPORT/api/health | grep -q '"core":' || API_OK=0
    kill "$PANEL_PID" 2>/dev/null || true
    [ "$API_OK" = "1" ] && pass "panel-http panel API + method semantics (loopback only, not tunnel-traffic)" || fail "panel-http panel API smoke"
    # Panel login: non-loopback without token must refuse to start;
    # with GAK_PANEL_TOKEN, APIs need the bearer token (health stays open)
    if GAK_PANEL_TOKEN= "$BIN" serve --bind 0.0.0.0 --port $((PPORT + 1)) --root ui >/tmp/gak-panel-public.log 2>&1; then
      fail "panel public bind without token must refuse"
    else
      grep -q 'GAK_PANEL_TOKEN' /tmp/gak-panel-public.log \
        && pass "panel refuses public bind without login" || fail "panel public bind refusal message"
    fi
    GG_TEST_PANEL_TOKEN=$(printf "t%.0s" $(seq 1 32))
    GAK_PANEL_TOKEN=$GG_TEST_PANEL_TOKEN "$BIN" serve --bind 127.0.0.1 --port $((PPORT + 2)) --root ui >/tmp/gak-panel-auth.log 2>&1 &
    PANEL_PID=$!
    sleep 1
    AUTH_OK=1
    [ "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$((PPORT + 2))/api/system)" = "401" ] || AUTH_OK=0
    [ "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer wrong-$GG_TEST_PANEL_TOKEN" http://127.0.0.1:$((PPORT + 2))/api/system)" = "401" ] || AUTH_OK=0
    curl -sf -H "Authorization: Bearer $GG_TEST_PANEL_TOKEN" http://127.0.0.1:$((PPORT + 2))/api/system >/dev/null || AUTH_OK=0
    curl -sf http://127.0.0.1:$((PPORT + 2))/api/health >/dev/null || AUTH_OK=0
    kill "$PANEL_PID" 2>/dev/null || true
    [ "$AUTH_OK" = "1" ] && pass "panel-http panel token login (401 without, 200 with)" || fail "panel-http panel token login"
  fi
  # No-root layout: keepalive must point at the real script, torrc at real paths
  rm -rf /tmp/gak-noroot && GAK_HOME=/tmp/gak-noroot bash scripts/gak_user_mode.sh init >/dev/null 2>&1 \
    && grep -q 'scripts/gak_user_mode.sh" start' /tmp/gak-noroot/keepalive.sh \
    && grep -q 'DataDirectory /tmp/gak-noroot/db/tor' /tmp/gak-noroot/etc/torrc.example \
    && pass "no-root keepalive/torrc paths" || fail "no-root layout paths"
  # No-root install (offline: local binary, no sing-box download): exact
  # subscription UI must be copied and the panel service registered.
  if [ -x "$BIN" ]; then
    rm -rf /tmp/gak-noroot-install
    GAK_HOME=/tmp/gak-noroot-install GAK_NO_SINGBOX=1 GAK_NO_DOWNLOAD=1 GAK_NO_SURVIVAL=1 \
      bash scripts/gak_user_mode.sh install >/tmp/gak-noroot-install.log 2>&1 \
      && cmp -s docs/index.html /tmp/gak-noroot-install/docs/index.html \
      && grep -q '^panel|' /tmp/gak-noroot-install/services.conf \
      && pass "no-root install copies UI pages + registers panel" \
      || { fail "no-root install"; cat /tmp/gak-noroot-install.log; }
  fi
  # Binary fetch chain + real sing-box setup must stay in the script
  grep -q 'releases/download' scripts/gak_user_mode.sh \
    && grep -q 'generate reality-keypair' scripts/gak_user_mode.sh \
    && grep -q 'client-link.txt' scripts/gak_user_mode.sh \
    && pass "no-root binary fetch + sing-box Reality setup present" \
    || fail "no-root fetch/sing-box setup missing"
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
  && grep -q "docs/ + assets/ + config/" /tmp/gak-dryrun.log \
  && grep -q "ONLY the enabled" /tmp/gak-dryrun.log \
  && pass "install.sh dry-run (docs/assets + enabled-only firewall)" || { fail "install.sh dry-run"; cat /tmp/gak-dryrun.log; }

# 4. Panel UI = original Sanaei 3x-ui UI (stock, temporary): the custom
# Grandgetta theme/i18n layer must stay removed — empty CSS, no-op JS,
# apply-theme applies nothing, no custom-UI claims in shipped surfaces.
if command -v node >/dev/null 2>&1; then
  node --check ui/gak-i18n.js && pass "node --check gak-i18n.js (no-op stub)" || fail "node --check"
else
  gg_mandatory_skip "node --check gak-i18n.js" "node not installed; JS syntax NOT verified" || FAIL=$((FAIL + 1))
  DEGRADED=1
fi
! grep -qE '^\s*\.|^\s*#|\{' ui/gak-theme.css \
  && grep -q 'intentionally empty' ui/gak-theme.css \
  && pass "gak-theme.css intentionally empty (stock Sanaei UI)" || fail "theme CSS not empty"
bash scripts/apply-theme.sh >/tmp/gak-apply-theme.log 2>&1 \
  && grep -q 'original Sanaei 3x-ui UI' /tmp/gak-apply-theme.log \
  && grep -q 'Nothing to apply' /tmp/gak-apply-theme.log \
  && pass "apply-theme.sh is a stock-UI no-op" || { fail "apply-theme no-op"; cat /tmp/gak-apply-theme.log; }
! grep -R --exclude=panel.css -qiE 'DLN|Liquid Circle' ui docs/index.html README.md README.en.md README.fa_IR.md README.ru_RU.md llms.txt docs/en/panel.md docs/fa/panel.md \
  && pass "legacy theme branding is absent" || fail "legacy theme branding left behind"
grep -qi 'original Sanaei 3x-ui' README.md && grep -q 'رابط اصلی ثنایی' README.fa_IR.md \
  && grep -q 'Beyond the ordinary' docs/index.html && grep -q 'Vazirmatn' docs/fonts.css && grep -q '#173F3B' ui/panel.css \
  && pass "stock Sanaei root UI documented fa/en + branded intro site" || fail "stock UI docs"

# 5. Standalone Rust panel pages and their shared live-data assets.
if command -v node >/dev/null 2>&1; then
  node --check ui/panel.js && pass "node --check panel.js" || fail "panel JavaScript syntax"
  node --check ui/session.js && pass "node --check session.js" || fail "session JavaScript syntax"
  bash tests/session-delayed-401.sh \
    && pass "delayed 401 after login retries without a second prompt" \
    || fail "delayed-401 session regression"
else
  gg_mandatory_skip "node --check panel.js" "node not installed; JS syntax NOT verified" || FAIL=$((FAIL + 1))
  gg_mandatory_skip "node --check session.js + delayed-401 test" "node not installed; session JS NOT verified" || FAIL=$((FAIL + 1))
  DEGRADED=1
fi
grep -q 'lang="fa" dir="rtl"' ui/preview.html \
  && grep -q 'href="/panel.css"' ui/preview.html && grep -q 'src="/panel.js"' ui/preview.html \
  && grep -q 'src="/session.js"' ui/preview.html \
  && [ -s ui/panel.css ] && [ -s ui/panel.js ] && [ -s ui/session.js ] \
  && pass "ui/preview.html loads shared RTL panel assets" || fail "standalone panel assets for ui/preview.html"
grep -q '"/session.js"' rust/src/main.rs && grep -q '"/session.js": true' go/main.go \
  && grep -q 'ui/session.js' scripts/gak_user_mode.sh \
  && pass "session.js in Rust/Go/no-root serving allowlists" || fail "session.js serving allowlist"
# Subscription page is user-scoped: it must NOT load the admin panel.js.
grep -q 'lang="fa" dir="rtl"' ui/subscription.html \
  && grep -q 'href="/panel.css"' ui/subscription.html \
  && ! grep -q 'src="/panel.js"' ui/subscription.html \
  && pass "ui/subscription.html RTL + css, no admin panel.js" || fail "standalone panel assets for ui/subscription.html"
# Mobile sticky copy/QR bar must stay hidden (and unclickable) until the
# connect card scrolls past, so it never covers the connect steps.
grep -qF ".stickybar.show{transform:none;opacity:1;visibility:visible;pointer-events:auto}" ui/sub.css \
  && grep -qF "visibility:hidden;pointer-events:none" ui/sub.css \
  && grep -qF "card.getBoundingClientRect().bottom<0" ui/subscription.html \
  && pass "sub sticky bar hidden until connect card passes" || fail "sub sticky bar overlap guard"
grep -qF '/api/configs15' ui/panel.js && grep -qF '/api/system' ui/panel.js \
  && pass "standalone panel uses live Rust APIs" || fail "standalone panel API wiring"
# v27 restore: root/no-root auto-detected by server, never a manual
# panel choice; same unified panel, capability labels only. Smart
# goal onboarding mandatory on first open, presets switchable.
! grep -q 'mode-seg\|data-mode' ui/preview.html ui/panel.js \
  && grep -qF 'id="runtime-label"' ui/preview.html \
  && grep -qF 'runtime' rust/src/main.rs && grep -qF 'runtimeName' go/main.go \
  && grep -qF 'capabilities' rust/src/main.rs \
  && grep -qF 'goal-overlay' ui/panel.js \
  && grep -qF 'data-goal' ui/panel.js \
  && grep -qF 'id="goal-select"' ui/preview.html \
  && grep -qF 'data-preset="simple"' ui/panel-v27.css \
  && grep -qF 'getElementById("ads-slot")' ui/panel.js \
  && pass "v27 goal presets + auto runtime, no manual root switch" || fail "v27 goal/runtime restore"
# Goal cards: bigger, per-goal exact-detail toggle, less text on mobile.
grep -qF 'goal-detail-btn' ui/panel.js && grep -qF 'جزئیات دقیق' ui/panel.js \
  && grep -qF 'minmax(240px,1fr)' ui/panel-v27.css \
  && grep -qF '.goal-card span{display:none}' ui/panel-v27.css \
  && grep -qF '.goal-overlay{position:fixed;inset:0;z-index:80;display:grid;place-items:center;padding:18px;background:var(--bg)}' ui/panel-v27.css \
  && pass "goal cards bigger + exact detail + less mobile text, no glass" || fail "goal card size/detail/mobile"
# UI-remaining review fixes: zero chart bar stays 0%, charts reuse the
# already-loaded state (no /api/users refetch+sort every 30s), login
# dialog follows theme tokens, ad images send no referrer, site uses
# brand tokens + local Vazirmatn (no Google Fonts).
grep -qF 'value > 0 && max > 0 ? Math.max(2' ui/panel.js \
  && ! grep -qF 'request("/api/users"), request("/api/configs15")' ui/panel.js \
  && grep -qF 'function topUsers' ui/panel.js \
  && pass "chart zero bar + stats reuse loaded state" || fail "chart zero/stats polling"
grep -qF 'var(--surface,#fff)' ui/session.js && grep -qF 'var(--brand-primary,#173F3B)' ui/session.js \
  && pass "login dialog follows theme tokens" || fail "login theme tokens"
grep -qF 'referrerPolicy = "no-referrer"' ui/ads.js \
  && grep -q 'حریم خصوصی عکس' ui/panel.js \
  && grep -qF '/api/note/pic' ui/note.js && grep -qF 'image_external' ui/panel.js \
  && grep -qF 'image_external' rust/src/ads.rs \
  && pass "sponsor image local by default + external opt-in warning" || fail "ad image privacy"
grep -qF 'donate_link must be https://' rust/src/ads.rs \
  && grep -qF 'gg-note-support-cta' ui/note.js \
  && grep -qF 'note-donate-link' ui/panel.js \
  && pass "donate support link https-only + sub output" || fail "donate support link"
! grep -q 'fonts.googleapis' site/index.html site/fa/index.html \
  && grep -q 'href="fonts.css"' site/index.html && grep -q 'href="../fonts.css"' site/fa/index.html \
  && grep -q 'Vazirmatn' site/fonts.css && grep -q -- '--green:#173F3B' site/index.html \
  && grep -q -- '--green:#D6E66A' site/index.html \
  && pass "site brand tokens + local Vazirmatn, no Google Fonts" || fail "site brand/font"
# One exact-brand SVG system: filled cube/tunnel/C/lime-node mark and a
# shared 24-unit icon sprite across site, panel and subscription.
grep -q 'id="gg-mark"' site/index.html && grep -q 'id="gg-mark"' ui/preview.html \
  && grep -q 'id="gg-mark"' ui/subscription.html && grep -q '#D6E66A' assets/logo.svg \
  && grep -q '#173F3B' assets/logo-dark.svg && [ -s site/favicon.svg ] \
  && grep -q 'href="favicon.svg"' site/index.html && grep -q 'href="../favicon.svg"' site/fa/index.html \
  && ! grep -q '<span class="mark">G</span>' ui/subscription.html \
  && ! grep -q '⚠' ui/subscription.html \
  && pass "exact brand SVG mark + shared icons site/panel/subscription" || fail "brand SVG system"
# GrandSponsor executable contract: real binary + HTTP formats,
# rotation coherence, anti-fake counter cap, privacy fields, and
# bounded RAM/CPU/disk writes under a public-read flood.
if [ -n "$BIN" ] && command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  GG_BIN="$BIN" bash tests/sponsor-contract.sh \
    && pass "GrandSponsor executable contract (formats/rotation/anti-fake/privacy/RAM/CPU)" \
    || fail "GrandSponsor executable contract"
else
  gg_mandatory_skip "GrandSponsor executable contract" "binary/curl/python3 missing; sponsor HTTP contract NOT verified" || FAIL=$((FAIL + 1))
  DEGRADED=1
fi
grep -q 'Sitemap: https://grandgetta.xmx.lat/sitemap.xml' site/robots.txt \
  && grep -q 'https://grandgetta.xmx.lat/fa/' site/sitemap.xml \
  && grep -q 'hreflang="fa"' site/index.html && grep -q 'application/ld+json' site/index.html \
  && grep -q 'id="compare"' site/index.html && grep -q 'پنل VPN سبک Rust' site/index.html \
  && pass "site presentation + SEO robots/sitemap/hreflang/JSON-LD" || fail "site presentation/SEO"
# GrandBridge executable contract: real binary + real TCP
# adapter; default OFF, capability truth, fail-closed resolve,
# group isolation, 3-fail unhealthy.
if [ -n "$BIN" ] && command -v curl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  GG_BIN="$BIN" bash tests/bridge-contract.sh \
    && pass "GrandBridge executable contract (caps/fail-closed/groups/health)" \
    || fail "GrandBridge executable contract"
else
  gg_mandatory_skip "GrandBridge executable contract" "binary/curl/python3 missing; bridge HTTP contract NOT verified" || FAIL=$((FAIL + 1))
  DEGRADED=1
fi
grep -q 'bridgeSection' ui/panel.js && grep -q 'GrandBridge' docs/fa/bridge.md \
  && grep -q 'GrandBridge' docs/en/bridge.md && grep -q 'OFF by default' rust/src/bridge.rs \
  && pass "GrandBridge panel section + fa/en docs + default off" || fail "GrandBridge UI/docs"
grep -q 'id="rescue-slot"' ui/preview.html && grep -q 'rescueSection' ui/panel.js \
  && grep -q 'GrandRescue' docs/fa/rescue.md && grep -q 'GrandRescue' docs/en/rescue.md \
  && grep -q 'OFF by default' rust/src/rescue.rs \
  && pass "GrandRescue panel slot + fa/en docs + default off" || fail "GrandRescue UI/docs"
[ "$(wc -c < ui/preview.html)" -lt 20000 ] && [ "$(wc -c < ui/subscription.html)" -lt 20000 ] \
  && [ "$(wc -c < docs/index.html)" -lt 20000 ] \
  && pass "UI HTML pages are small" || fail "UI page size"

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
# Version consistency regression (PR #22 CI: VERSION=1.0.8 while
# rust/Cargo.toml said 1.0.7 after the stable-pin change, and the
# ci.yml "Check version consistency" step failed before building).
# Candidate version must agree across VERSION and the binary; Cargo
# carries the SemVer core (first three components) of VERSION.
# STABLE_VERSION is the separate latest-stable pin and must merely
# be a well-formed version (it is NOT required to equal VERSION).
V_FILE="$(tr -d ' \t\r\n' < VERSION)"
V_CARGO="$(sed -n 's/^version = "\([^"]*\)".*/\1/p' rust/Cargo.toml | head -n 1)"
V_STABLE="$(tr -d ' \t\r\n' < STABLE_VERSION 2>/dev/null)"
V_CORE="$(printf '%s' "$V_FILE" | cut -d. -f1-3)"
if [ -n "$V_FILE" ] && [ "$V_CORE" = "$V_CARGO" ]; then
  pass "version consistency VERSION core == Cargo ($V_FILE / $V_CARGO)"
else
  fail "version consistency: VERSION=$V_FILE core=$V_CORE != rust/Cargo.toml version=$V_CARGO"
fi
case "$V_STABLE" in
  [0-9]*.[0-9]*.[0-9]*) pass "STABLE_VERSION well-formed separate pin ($V_STABLE)" ;;
  *) fail "STABLE_VERSION missing/malformed: '$V_STABLE'" ;;
esac
if [ -n "$BIN" ]; then
  "$BIN" version 2>/dev/null | grep -q "grandgetta $V_FILE " \
    && pass "binary version matches VERSION ($V_FILE)" \
    || fail "binary version != VERSION ($V_FILE): $("$BIN" version 2>/dev/null | head -n 1)"
fi
grep -q "v$V_FILE" CHANGELOG.md \
  && pass "CHANGELOG mentions v$V_FILE" || fail "CHANGELOG has no v$V_FILE entry"

# Browser-driver regression guard (PR #22 CI): the CDP wait loop must
# wait for settings to load, not break on session+health alone and
# assert settings while three concurrent prompt/login flows race.
grep -q 'and settings_loaded(dom)' tests/browser-auth.sh \
  && grep -q 'def settings_loaded' tests/browser-auth.sh \
  && grep -q 'def write_frame' tests/browser-auth.sh \
  && grep -q 'write_lock = threading.Lock()' tests/browser-auth.sh \
  && grep -q 'evaluate transient' tests/browser-auth.sh \
  && pass "browser-auth waits for settings-loaded condition + serialised CDP writes" \
  || fail "browser-auth wait loop / CDP write serialisation missing"

# Strict-mode negative test: a mandatory operational group that
# cannot run must FAIL under GG_STRICT=1 and report DEGRADED (not
# PASS) without it. Fast: the group scripts check their engine
# binary before building anything.
if bash tests/strict-skip-negative.sh >/tmp/gak-strict-negative.log 2>&1; then
  pass "strict-skip negative test (mandatory skip fails under GG_STRICT=1)"
  cat /tmp/gak-strict-negative.log
else
  fail "strict-skip negative test"; cat /tmp/gak-strict-negative.log
fi
# GG-02/GG-05 regression: no plaintext backup without passphrase;
# invalid sing-box config quarantined and regenerated on reinstall.
if bash tests/backup-quarantine-regression.sh >/tmp/gak-backup-quarantine.log 2>&1; then
  pass "backup/quarantine regression (GG-02/GG-05)"
  cat /tmp/gak-backup-quarantine.log
else
  fail "backup/quarantine regression (GG-02/GG-05)"; cat /tmp/gak-backup-quarantine.log
fi
# UFW rollback regression: enable failure must delete only rules
# this install added; pre-existing rules survive. Offline fake-ufw
# stub, no root/network — mandatory, always runs (no skip path).
if bash tests/ufw-rollback.sh >/tmp/gak-ufw-rollback.log 2>&1; then
  pass "ufw rollback keeps pre-existing rules"
  cat /tmp/gak-ufw-rollback.log
else
  fail "ufw rollback keeps pre-existing rules"; cat /tmp/gak-ufw-rollback.log
fi
echo "----"
if [ "$FAIL" -ne 0 ]; then
  echo "$FAIL TEST GROUP(S) FAILED"
elif [ "$DEGRADED" = 1 ]; then
  echo "DEGRADED -- mandatory coverage skipped (see SKIP-MANDATORY above); NOT all tests passed"
else
  echo "ALL TESTS PASSED"
fi
exit "$FAIL"
