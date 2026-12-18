#!/bin/bash
# GrandRescue live simulation: two real panels on loopback.
set -u
BIN=${BIN:-$(cd "$(dirname "$0")/.." && pwd)/rust/target/release/grandgetta}
W=$(mktemp -d /tmp/gg-rescue-sim.XXXXXX)
mkdir -p "$W/a/ui" "$W/b/ui"
cp $(cd "$(dirname "$0")/.." && pwd)/ui/preview.html $(cd "$(dirname "$0")/.." && pwd)/ui/panel.js "$W/a/ui/" 2>/dev/null
cp $(cd "$(dirname "$0")/.." && pwd)/ui/preview.html $(cd "$(dirname "$0")/.." && pwd)/ui/panel.js "$W/b/ui/" 2>/dev/null
PA=18787; PB=18788
TOK_A=admin-token-aaaa-123456; TOK_B=admin-token-bbbb-123456
PASS=0; FAIL=0
chk(){ if [ "$2" = "$3" ]; then echo "PASS $1"; PASS=$((PASS+1)); else echo "FAIL $1 (got: $2 want: $3)"; FAIL=$((FAIL+1)); fi; }
has(){ case "$2" in *"$3"*) echo "PASS $1"; PASS=$((PASS+1));; *) echo "FAIL $1 (missing $3 in: $2)"; FAIL=$((FAIL+1));; esac; }
start_a(){ GAK_PANEL_TOKEN=$TOK_A "$BIN" serve --bind 127.0.0.1 --port $PA --root "$W/a/ui" >"$W/a.log" 2>&1 & echo $! > "$W/a.pid"; }
start_b(){ GAK_PANEL_TOKEN=$TOK_B "$BIN" serve --bind 127.0.0.1 --port $PB --root "$W/b/ui" >"$W/b.log" 2>&1 & echo $! > "$W/b.pid"; }
api(){ # port token method path body
  curl -s -X "$3" -H "Authorization: Bearer $2" -H "Content-Type: application/json" \
    ${5:+-d "$5"} "http://127.0.0.1:$1$4"; }
start_a; start_b; sleep 1

# default off on both
has "default-off-A" "$(api $PA $TOK_A GET /api/rescue/admin)" '"enabled":false'
has "default-off-B" "$(api $PB $TOK_B GET /api/rescue/admin)" '"enabled":false'
# mutual consent: enable both, invite on A, accept on B
api $PA $TOK_A POST /api/rescue/admin "{\"enabled\":true,\"role\":\"primary\",\"peer_url\":\"http://127.0.0.1:$PB\",\"peer_name\":\"B\"}" >/dev/null
api $PB $TOK_B POST /api/rescue/admin "{\"enabled\":true,\"role\":\"backup\",\"peer_url\":\"http://127.0.0.1:$PA\",\"peer_name\":\"A\",\"max_rescued_users\":10,\"rescue_gb\":5,\"rescue_days\":7,\"fail_threshold\":3}" >/dev/null
INV=$(api $PA $TOK_A POST /api/rescue/invite '{}' | sed -n 's/.*"invite_code":"\([^"]*\)".*/\1/p')
has "invite-issued" "$INV" ""
[ -n "$INV" ] && { echo "PASS invite-nonempty"; PASS=$((PASS+1)); } || { echo "FAIL invite-nonempty"; FAIL=$((FAIL+1)); }
has "paired-B" "$(api $PB $TOK_B POST /api/rescue/accept "{\"peer_url\":\"http://127.0.0.1:$PA\",\"invite_code\":\"$INV\"}")" '"paired":true'
has "paired-A" "$(api $PA $TOK_A GET /api/rescue/admin)" '"paired":true'
# invite is one-time: reuse must fail
REUSE=$(api $PB $TOK_B POST /api/rescue/accept "{\"peer_url\":\"http://127.0.0.1:$PA\",\"invite_code\":\"$INV\"}")
case "$REUSE" in *'"paired":true'*) echo "FAIL invite-reuse-accepted"; FAIL=$((FAIL+1));; *) echo "PASS invite-one-time"; PASS=$((PASS+1));; esac
# NOTE: failed re-accept must not unpair B
has "still-paired-after-reuse" "$(api $PB $TOK_B GET /api/rescue/admin)" '"paired":true'

# create user on A, sync snapshot to B
USER=$(api $PA $TOK_A POST /api/users '{"name":"ali","volume_gb":50,"days":30}')
UTOK=$(echo "$USER" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')
[ -n "$UTOK" ] && { echo "PASS user-created"; PASS=$((PASS+1)); } || { echo "FAIL user-created: $USER"; FAIL=$((FAIL+1)); }
has "sync-now" "$(api $PA $TOK_A POST /api/rescue/sync-now '{}')" '"users":1'
has "snapshot-on-B" "$(api $PB $TOK_B GET /api/rescue/admin)" '"rescued_users":1'
# before failover: user token does NOT authenticate on B
ME=$(curl -s -H "Authorization: Bearer $UTOK" http://127.0.0.1:$PB/api/me)
case "$ME" in *ali*) echo "FAIL pre-failover-auth"; FAIL=$((FAIL+1));; *) echo "PASS pre-failover-no-auth"; PASS=$((PASS+1));; esac
# healthy check keeps rescue off
has "healthy-check" "$(api $PB $TOK_B POST /api/rescue/check-now '{}')" '"rescue_active":false'

# SIMULATE DOWN: kill primary, three failed checks -> failover
kill "$(cat $W/a.pid)"; sleep 1
api $PB $TOK_B POST /api/rescue/check-now '{}' >/dev/null
api $PB $TOK_B POST /api/rescue/check-now '{}' >/dev/null
ST=$(api $PB $TOK_B POST /api/rescue/check-now '{}')
has "failover-active" "$ST" '"rescue_active":true'
ME=$(curl -s -H "Authorization: Bearer $UTOK" http://127.0.0.1:$PB/api/me)
has "rescued-auth" "$ME" '"rescued":true'
has "rescued-cap-5gb" "$ME" '"volume_gb":5'
CFG=$(curl -s -H "Authorization: Bearer $UTOK" http://127.0.0.1:$PB/api/configs15)
has "rescued-configs15" "$CFG" 'configs'

# primary returns: two good checks stand rescue down
start_a; sleep 1
api $PB $TOK_B POST /api/rescue/check-now '{}' >/dev/null
ST=$(api $PB $TOK_B POST /api/rescue/check-now '{}')
has "stand-down" "$ST" '"rescue_active":false'

# revoke on B: instant, peer notified, rescued auth gone
has "revoke" "$(api $PB $TOK_B POST /api/rescue/revoke '{}')" '"peer_notified":true'
has "revoked-A-too" "$(api $PA $TOK_A GET /api/rescue/admin)" '"paired":false'
has "revoked-B-off" "$(api $PB $TOK_B GET /api/rescue/admin)" '"enabled":false'

kill "$(cat $W/a.pid)" "$(cat $W/b.pid)" 2>/dev/null
echo "RESULT PASS=$PASS FAIL=$FAIL workdir=$W"
[ "$FAIL" = 0 ]
