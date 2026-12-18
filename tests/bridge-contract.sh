#!/usr/bin/env bash
# GrandBridge executable contract (panel-http, loopback only).
# Real binary + real TCP adapter listener; verifies over HTTP:
# default OFF blocks, admin auth required, exit add+probe,
# capability truth (Firefox web-ports/no-UDP), fail-closed
# resolve, group isolation, 3-fail unhealthy, remove.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
BIN="${GG_BIN:-rust/target/release/grandgetta}"
[ -x "$BIN" ] || { echo "FAIL bridge-contract -- binary $BIN missing"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "FAIL bridge-contract -- curl missing"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "FAIL bridge-contract -- python3 missing"; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gg-bridge-contract.XXXXXX")" || exit 1
mkdir -p "$WORK/ui"
cp ui/preview.html ui/subscription.html ui/panel.css ui/panel-v27.css \
   ui/sub.css ui/qr.js ui/note.js ui/panel.js ui/session.js "$WORK/ui/"
PORT="${GG_BRIDGE_PORT:-$((26000 + $$ % 8000))}"
TOKEN="bridge-contract-token-$$"
GAK_SETTINGS_FILE="$WORK/settings.env" GAK_PANEL_TOKEN="$TOKEN" \
  "$BIN" serve --bind 127.0.0.1 --port "$PORT" --root "$WORK/ui" \
  >"$WORK/panel.log" 2>&1 &
PID=$!
cleanup() { kill "$PID" 2>/dev/null || true; wait "$PID" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT
BASE="http://127.0.0.1:$PORT"
ready=0
for _ in $(seq 1 50); do
  curl -sf --max-time 2 "$BASE/api/health" >/dev/null 2>&1 && { ready=1; break; }
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.2
done
[ "$ready" = 1 ] || { echo "FAIL bridge-contract -- panel did not start"; tail -n 5 "$WORK/panel.log"; exit 1; }

GG_BASE="$BASE" GG_TOKEN="$TOKEN" python3 - <<'PYEOF'
import json, os, socket, sys, urllib.error, urllib.request

BASE, TOKEN = os.environ["GG_BASE"], os.environ["GG_TOKEN"]
fails = []
def chk(name, cond, extra=""):
    print(("PASS " if cond else "FAIL ") + name + ((" " + str(extra)) if extra and not cond else ""))
    if not cond: fails.append(name)

def call(path, method="GET", body=None, admin=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None: req.add_header("Content-Type", "application/json")
    if admin: req.add_header("Authorization", "Bearer " + TOKEN)
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode() or "{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")

# Real local adapter endpoint (what a Firefox/Tor client exposes).
adapter = socket.socket(); adapter.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
adapter.bind(("127.0.0.1", 0)); adapter.listen(8)
aport = adapter.getsockname()[1]

code, _ = call("/api/bridge")
chk("unauthenticated-401", code == 401, code)
code, st = call("/api/bridge", admin=True)
b = st.get("bridge", {})
chk("default-off", code == 200 and b.get("enabled") is False and b.get("exits") == [], st)
chk("honest-not-routed", b.get("routing") == "not_routed_to_configs_yet"
    and b.get("kill_switch") is False, b)
chk("exit-record-32b", b.get("exit_record_bytes") == 32, b)

code, r = call("/api/bridge/resolve", "POST", {"user": "u1", "port": 443}, admin=True)
chk("resolve-blocked-module-off", r.get("route") == "blocked" and r.get("reason") == "module_off", r)

code, _ = call("/api/bridge/exit", "POST",
               {"kind": "bogus", "label": "x", "host": "127.0.0.1", "port": aport}, admin=True)
chk("invalid-kind-400", code == 400, code)

code, st = call("/api/bridge/exit", "POST",
                {"kind": "firefox", "label": "ff", "host": "127.0.0.1", "port": aport},
                admin=True)
ex = (st.get("bridge", {}).get("exits") or [{}])[0]
chk("firefox-exit-probed-healthy", code == 200 and ex.get("healthy") is True, st)
chk("firefox-caps-truth", ex.get("caps_udp") is False
    and ex.get("caps_web_ports_only") is True and ex.get("caps_dns_remote") is True, ex)

call("/api/bridge/admin", "POST", {"enabled": True}, admin=True)
code, r = call("/api/bridge/resolve", "POST", {"user": "u1", "port": 443}, admin=True)
chk("resolve-web-to-firefox", r.get("route") == "upstream" and r.get("label") == "ff", r)
code, r2 = call("/api/bridge/resolve", "POST", {"user": "u1", "port": 443}, admin=True)
chk("resolve-stable-per-user", r2.get("label") == "ff", r2)
for name, req in [("udp-never-firefox", {"user": "u1", "port": 53, "udp": True}),
                  ("ssh-port-never-firefox", {"user": "u1", "port": 22})]:
    code, r = call("/api/bridge/resolve", "POST", req, admin=True)
    chk(name + "-fail-closed", r.get("route") == "blocked"
        and r.get("reason") == "no_healthy_exit_fail_closed", r)

# Group-1 socks5 exit must not serve group 2; serves group 1 UDP.
call("/api/bridge/exit", "POST",
     {"kind": "socks5", "label": "s5g1", "host": "127.0.0.1", "port": aport, "group": 1},
     admin=True)
code, r = call("/api/bridge/resolve", "POST",
               {"user": "u2", "group": 1, "port": 53, "udp": True}, admin=True)
chk("group1-udp-via-socks5", r.get("route") == "upstream" and r.get("label") == "s5g1", r)
code, r = call("/api/bridge/resolve", "POST",
               {"user": "u2", "group": 2, "port": 53, "udp": True}, admin=True)
chk("group-isolation", r.get("route") == "blocked", r)

# Kill adapter: 3 probes -> unhealthy -> fail-closed everywhere.
adapter.close()
for _ in range(3):
    call("/api/bridge/probe", "POST", {}, admin=True)
code, st = call("/api/bridge", admin=True)
chk("3-fails-unhealthy", st.get("bridge", {}).get("healthy_count") == 0, st)
code, r = call("/api/bridge/resolve", "POST", {"user": "u1", "port": 443}, admin=True)
chk("all-down-fail-closed", r.get("route") == "blocked", r)

code, _ = call("/api/bridge/remove", "POST", {"label": "ff"}, admin=True)
chk("remove-exit", code == 200, code)
code, _ = call("/api/bridge/remove", "POST", {"label": "ff"}, admin=True)
chk("remove-unknown-404", code == 404, code)

print("RESULT", "PASS" if not fails else "FAIL %s" % fails)
sys.exit(1 if fails else 0)
PYEOF
