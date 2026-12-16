#!/usr/bin/env bash
# Browser/auth acceptance: panel token login flow.
# API part always runs (curl). Browser part runs when a headless Chrome
# is available ($CHROME, google-chrome, chromium, chrome-headless-shell):
# it drives the real page over CDP at a 390x844 mobile viewport, answers
# the panel-token prompt() with the test token (the real UI login flow),
# and asserts an authenticated session + rendered health/settings + a
# 390x844 PNG screenshot.
#
# Why CDP instead of `--screenshot --virtual-time-budget`: the panel page
# calls prompt() when its API calls return 401 (no session yet). A modal
# JS dialog blocks headless Chrome's screenshot/virtual-time machinery
# forever, so the old invocation hung until the CI step timeout killed
# it (reproduced locally: exit 124, no PNG; a bare prompt() page hangs
# the same way, a no-token panel screenshots in ~1s).
#
# SKIP is printed only when no Chrome binary exists at all. When Chrome
# is present but the browser test fails, times out, or produces no/empty
# screenshot, that is an explicit FAIL with diagnostics (Chrome version,
# wall-clock duration, exit code, stderr tail) -- never a SKIP.
set -u
cd "$(dirname "$0")/.." || exit 1
BIN="${GG_BIN:-rust/target/release/grandgetta}"
PORT="${GG_PORT:-18798}"
TOKEN="test-token-$$"
BROWSER_TIMEOUT="${GG_BROWSER_TIMEOUT:-60}"
if [ ! -x "$BIN" ]; then
  # An explicitly configured GG_BIN (CI sets it) that is missing means the
  # build step failed -- that is a FAIL, never a SKIP that hides it. Only
  # the unconfigured local default may SKIP with "build first".
  if [ -n "${GG_BIN:-}" ]; then
    echo "FAIL browser-auth -- GG_BIN=$BIN is set but not executable (build missing?)"
    exit 1
  fi
  echo "SKIP browser-auth -- binary $BIN missing (build first)"
  exit 0
fi
WORK="$(mktemp -d "${TMPDIR:-/tmp}/gg-browser-auth.XXXXXX")" || exit 1
GAK_PANEL_TOKEN="$TOKEN" "$BIN" serve --bind 127.0.0.1 --port "$PORT" --root ui >"$WORK/panel.log" 2>&1 &
PID=$!
cleanup() {
  kill "$PID" 2>/dev/null
  # Reap any Chrome left behind by a wall-timeout kill of the driver.
  pkill -f "$WORK/profile" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT
base="http://127.0.0.1:$PORT"
fail=0
ready=0
for _ in $(seq 1 50); do
  if curl -sf --max-time 2 "$base/api/health" >/dev/null 2>&1; then ready=1; break; fi
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.2
done
if [ "$ready" != 1 ]; then
  echo "FAIL panel-start -- panel did not answer /api/health on $base; log tail:"
  tail -n 5 "$WORK/panel.log" 2>/dev/null
  exit 1
fi
code=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$base/api/settings")
[ "$code" = 401 ] && echo "PASS auth-required -- /api/settings without token = 401" || { echo "FAIL auth-required -- got $code"; fail=1; }
code=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: text/plain' -d '{}' "$base/api/settings/reset")
[ "$code" = 401 ] || [ "$code" = 415 ] && echo "PASS reset-csrf -- non-JSON reset refused ($code)" || { echo "FAIL reset-csrf -- got $code"; fail=1; }
session=$(curl -s --max-time 10 -X POST -H 'Content-Type: application/json' -d "{\"token\":\"$TOKEN\"}" "$base/api/login" | sed -n 's/.*"session_token":"\([^"]*\)".*/\1/p')
[ -n "$session" ] && echo "PASS login-session -- session token issued" || { echo "FAIL login-session"; fail=1; }
code=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $session" "$base/api/settings")
[ "$code" = 200 ] && echo "PASS session-bearer -- settings with session = 200" || { echo "FAIL session-bearer -- got $code"; fail=1; }
code=$(curl -s --max-time 10 -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $session" -H 'Content-Type: text/plain' -d '{}' "$base/api/settings/reset")
[ "$code" = 415 ] && echo "PASS reset-json-required -- authenticated non-JSON reset = 415" || { echo "FAIL reset-json-required -- got $code"; fail=1; }

# ---------- browser part: real login + mobile viewport via CDP ----------
CHROME="${CHROME:-}"
if [ -z "$CHROME" ]; then
  for cand in google-chrome chromium chromium-browser chrome-headless-shell; do
    if command -v "$cand" >/dev/null 2>&1; then CHROME="$(command -v "$cand")"; break; fi
  done
fi
if [ -z "$CHROME" ]; then
  echo "SKIP mobile-viewport -- no headless Chrome available"
  exit $fail
fi
if [ ! -x "$CHROME" ]; then
  echo "FAIL mobile-viewport -- CHROME=$CHROME is set but not executable"
  exit 1
fi
chrome_version="$(timeout --kill-after=2 10 "$CHROME" --version 2>&1 | head -n 1)"
echo "browser: $CHROME ($chrome_version)"
if ! command -v python3 >/dev/null 2>&1; then
  echo "FAIL mobile-viewport -- Chrome present ($chrome_version) but python3 missing for the CDP driver"
  exit 1
fi
if ! command -v timeout >/dev/null 2>&1; then
  echo "FAIL mobile-viewport -- Chrome present ($chrome_version) but GNU timeout missing; refusing an unbounded browser run"
  exit 1
fi

cat > "$WORK/cdp_driver.py" <<'PYEOF'
#!/usr/bin/env python3
"""Drive headless Chrome over CDP (--remote-debugging-pipe, stdlib only).

Navigates to the panel, answers the token prompt() with the test token
(real UI login), waits for an authenticated DOM, and captures a
390x844 screenshot. Any failure exits nonzero with diagnostics.
"""
import base64, json, os, shlex, signal, struct, subprocess, sys
import threading, time, traceback

CHROME, BASE, TOKEN, PNG, WORK = sys.argv[1:6]
for name in ("in", "out"):
    os.mkfifo(os.path.join(WORK, name + ".fifo"))
args = [CHROME, "--headless", "--no-sandbox", "--disable-gpu",
        "--disable-dev-shm-usage", "--no-first-run", "--disable-extensions",
        "--no-proxy-server", "--mute-audio", "--window-size=390,844",
        "--user-data-dir=" + os.path.join(WORK, "profile"),
        "--remote-debugging-pipe", "about:blank"]
cmd = "exec " + " ".join(shlex.quote(a) for a in args) + \
      " 3<" + shlex.quote(os.path.join(WORK, "in.fifo")) + \
      " 4>" + shlex.quote(os.path.join(WORK, "out.fifo"))
errlog = open(os.path.join(WORK, "chrome.err"), "wb")
proc = subprocess.Popen(["bash", "-c", cmd], stdin=subprocess.DEVNULL,
                        stdout=errlog, stderr=errlog, start_new_session=True)

def kill_chrome():
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        pass

# Outer wall-timeout sends SIGTERM to this driver; take Chrome with us.
signal.signal(signal.SIGTERM, lambda *_: (kill_chrome(), sys.exit(124)))

wfile = os.fdopen(os.open(os.path.join(WORK, "in.fifo"), os.O_WRONLY), "wb")
rfile = os.fdopen(os.open(os.path.join(WORK, "out.fifo"), os.O_RDONLY), "rb")
lock = threading.Lock(); pending = {}; dialogs = [0]; _id = [0]

def reader():
    # Dialog handling lives in the reader thread: a modal prompt() pauses
    # page JS, so a Runtime.evaluate issued from the main thread would
    # block while the dialog waits unanswered.
    buf = b""
    while True:
        chunk = rfile.read1(65536)
        if not chunk:
            break
        buf += chunk
        while b"\0" in buf:
            msg, buf = buf.split(b"\0", 1)
            if not msg.strip():
                continue
            obj = json.loads(msg)
            if "id" in obj:
                with lock:
                    pending[obj["id"]] = obj
            elif obj.get("method") == "Page.javascriptDialogOpening":
                dialogs[0] += 1
                print("dialog: %s" % obj["params"].get("type"), flush=True)
                with lock:
                    _id[0] += 1
                    mid = _id[0]
                m = {"id": mid, "method": "Page.handleJavaScriptDialog",
                     "params": {"accept": True, "promptText": TOKEN},
                     "sessionId": obj.get("sessionId")}
                wfile.write(json.dumps(m).encode() + b"\0"); wfile.flush()

threading.Thread(target=reader, daemon=True).start()

def send(method, params=None, session=None, wait=15):
    with lock:
        _id[0] += 1
        mid = _id[0]
    m = {"id": mid, "method": method, "params": params or {}}
    if session:
        m["sessionId"] = session
    wfile.write(json.dumps(m).encode() + b"\0"); wfile.flush()
    deadline = time.time() + wait
    while time.time() < deadline:
        with lock:
            if mid in pending:
                resp = pending.pop(mid)
                break
        if proc.poll() is not None:
            raise RuntimeError("chrome exited rc=%s during %s"
                               % (proc.returncode, method))
        time.sleep(0.02)
    else:
        raise TimeoutError("%s did not answer within %ss" % (method, wait))
    if "error" in resp:
        raise RuntimeError("%s failed: %s" % (method, resp["error"]))
    return resp["result"]

def evaluate(sid, expression):
    r = send("Runtime.evaluate",
             {"expression": expression, "returnByValue": True},
             session=sid, wait=10)
    return r.get("result", {}).get("value")

try:
    targets = send("Target.getTargets")["targetInfos"]
    page = next(t for t in targets if t["type"] == "page")
    sid = send("Target.attachToTarget",
               {"targetId": page["targetId"], "flatten": True})["sessionId"]
    send("Page.enable", session=sid)
    send("Runtime.enable", session=sid)
    send("Emulation.setDeviceMetricsOverride",
         {"width": 390, "height": 844, "deviceScaleFactor": 1,
          "mobile": True}, session=sid)
    send("Page.navigate", {"url": BASE + "/"}, session=sid)
    dom = None
    deadline = time.time() + 30
    while time.time() < deadline:
        val = evaluate(sid, "JSON.stringify({"
                       "health:document.getElementById('health')?.textContent,"
                       "settings:document.getElementById('settings-list')"
                       "?.textContent?.slice(0,60),"
                       "session:!!sessionStorage.getItem('gg-session')})")
        if val:
            dom = json.loads(val)
            print("dom: %s" % dom, flush=True)
            if dom.get("session") and dom.get("health") == "سالم":
                break
        time.sleep(0.5)
    if not dom or not dom.get("session"):
        raise AssertionError("no browser session after prompt login; "
                             "dialogs=%d dom=%r" % (dialogs[0], dom))
    if dom.get("health") != "سالم":
        raise AssertionError("panel health not ok in DOM: %r" % dom)
    if not dom.get("settings") or "در دسترس نیست" in dom["settings"] \
            or "در حال بارگذاری" in dom["settings"]:
        raise AssertionError("settings did not load in DOM: %r" % dom)
    if dialogs[0] < 1:
        raise AssertionError("token prompt never appeared; login flow "
                             "was not exercised")
    time.sleep(0.5)
    shot = send("Page.captureScreenshot", {"format": "png"}, session=sid)
    data = base64.b64decode(shot["data"])
    if data[:8] != b"\x89PNG\r\n\x1a\n" or len(data) <= 1000:
        raise AssertionError("screenshot is not a real PNG (%d bytes)"
                             % len(data))
    width, height = struct.unpack(">II", data[16:24])
    if (width, height) != (390, 844):
        raise AssertionError("screenshot is %dx%d, want 390x844"
                             % (width, height))
    with open(PNG, "wb") as fh:
        fh.write(data)
    print("evidence: dialogs=%d session=true health=ok settings-loaded "
          "png=%d bytes %dx%d" % (dialogs[0], len(data), width, height))
except Exception:
    traceback.print_exc()
    errlog.flush()
    try:
        tail = open(os.path.join(WORK, "chrome.err"),
                    errors="replace").read().splitlines()[-15:]
        print("--- chrome stderr tail ---")
        print("\n".join(tail))
    except Exception:
        pass
    kill_chrome()
    sys.exit(1)
try:
    send("Browser.close", wait=5)
except Exception:
    kill_chrome()
try:
    proc.wait(timeout=10)
except Exception:
    kill_chrome(); proc.wait()
print("chrome exit: %s" % proc.returncode)
PYEOF

shot="$WORK/gg-mobile.png"
start_s=$(date +%s)
timeout --kill-after=5 "$BROWSER_TIMEOUT" python3 "$WORK/cdp_driver.py" \
  "$CHROME" "$base" "$TOKEN" "$shot" "$WORK" >"$WORK/browser.log" 2>&1
rc=$?
dur=$(( $(date +%s) - start_s ))
cat "$WORK/browser.log"
if [ "$rc" -eq 0 ] && [ -s "$shot" ]; then
  echo "PASS mobile-viewport -- real prompt login + authenticated 390x844 screenshot (${dur}s, $chrome_version)"
else
  echo "FAIL mobile-viewport -- browser test failed: exit=$rc duration=${dur}s timeout=${BROWSER_TIMEOUT}s chrome='$chrome_version' screenshot=$([ -s "$shot" ] && echo present || echo missing/empty)"
  fail=1
fi
exit $fail
