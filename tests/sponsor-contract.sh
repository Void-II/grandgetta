#!/usr/bin/env bash
# GrandSponsor executable contract (panel-http, loopback only).
#
# Runs the real binary and verifies, over HTTP:
# - formats: public/admin JSON, panel + subscription HTML slots,
#   neutral first-party /note.js + /api/note, configs15 JSON name/title
# - rotation coherence: repeated reads in one window return the same
#   sponsor, and text/link/config-name all belong to that sponsor
#   (window-boundary rotation itself is unit-tested in ads.rs)
# - anti-fake: view/click/report floods stop counting at 120/minute
#   while the sponsor keeps being served
# - privacy: public JSON carries no stats/user/IP/token fields;
#   note.js uses textContent, no-referrer and rel="noopener sponsored"
# - resources: bounded RSS, bounded CPU ticks and no ads.json disk
#   write per public read during the flood
set -uo pipefail
cd "$(dirname "$0")/.." || exit 1
BIN="${GG_BIN:-rust/target/release/grandgetta}"
[ -x "$BIN" ] || { echo "FAIL sponsor-contract -- binary $BIN missing"; exit 1; }
command -v curl >/dev/null 2>&1 || { echo "FAIL sponsor-contract -- curl missing"; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo "FAIL sponsor-contract -- python3 missing"; exit 1; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/gg-sponsor-contract.XXXXXX")" || exit 1
mkdir -p "$WORK/ui"
cp ui/preview.html ui/subscription.html ui/panel.css ui/panel-v27.css \
   ui/sub.css ui/qr.js ui/note.js ui/panel.js ui/session.js "$WORK/ui/"
PORT="${GG_SPONSOR_PORT:-$((24000 + $$ % 10000))}"
TOKEN="sponsor-contract-$$"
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
[ "$ready" = 1 ] || { echo "FAIL sponsor-contract -- panel did not start"; tail -n 5 "$WORK/panel.log"; exit 1; }

GG_BASE="$BASE" GG_TOKEN="$TOKEN" GG_PID="$PID" GG_WORK="$WORK" python3 - <<'PYEOF'
import json, os, sys, time, urllib.request

BASE, TOKEN, PID, WORK = (os.environ[k] for k in
                          ("GG_BASE", "GG_TOKEN", "GG_PID", "GG_WORK"))
SPONSORS = {
    "آوا": ("با حمایت آوا", "https://ava.example.com"),
    "ب": ("با حمایت ب", "https://b.example.com"),
}

def call(path, method="GET", body=None, admin=False):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if admin:
        req.add_header("Authorization", "Bearer " + TOKEN)
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, r.read().decode()

def get_json(path, admin=False):
    _, text = call(path, admin=admin)
    return json.loads(text)

def cpu_ticks():
    try:
        fields = open("/proc/%s/stat" % PID).read().split()
        return int(fields[13]) + int(fields[14])  # utime + stime
    except Exception:
        return None

def rss_kib():
    try:
        for line in open("/proc/%s/status" % PID):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except Exception:
        pass
    return None

failures = []
def check(name, ok, detail=""):
    print("%s sponsor-contract %s%s" % ("PASS" if ok else "FAIL", name,
                                        (" -- " + detail) if detail else ""))
    if not ok:
        failures.append(name)

# Off by default, then admin enables two rotating local sponsors.
check("off-by-default", get_json("/api/note?place=sub") == {"ad": None})
config = {
    "enabled": True, "label": "اسپانسر",
    "link": "https://legacy.example.com",
    "places": {"sub": True, "panel": True, "login": True,
               "config_name": True, "sub_title": True},
    "name_template": "{name} | {text}",
    "rotate_seconds": 3600, "free_quota_gb": 100, "free_days": 30,
    "sponsors": [{"name": n, "text": t, "link": l}
                 for n, (t, l) in SPONSORS.items()],
}
status, _ = call("/api/note/admin", "POST", config, admin=True)
check("admin-save", status == 200)

# Formats + rotation coherence across every place.
public = {}
for place in ("sub", "panel", "login", "config_name", "sub_title"):
    public[place] = get_json("/api/note?place=" + place)["ad"]
first = public["sub"]
name = first.get("sponsor_name")
check("rotation-coherent-places",
      name in SPONSORS
      and all(p == first for p in public.values())
      and first["text"] == SPONSORS[name][0]
      and first["link"] == SPONSORS[name][1]
      and first["label"] == "اسپانسر"
      and first["free_quota_gb"] == 100 and first["free_days"] == 30,
      "sponsor=%r" % name)
again = get_json("/api/note?place=sub")["ad"]
check("rotation-stable-in-window", again == first)

# Privacy: exact public key set, no stats/identity fields.
check("privacy-public-keys",
      set(first) == {"label", "sponsor_name", "text", "link", "image",
                     "free_quota_gb", "free_days"},
      "keys=%s" % sorted(first))

# HTML/JS formats: neutral slots + script, honest label machinery.
_, preview = call("/preview.html")
_, subscription = call("/subscription.html")
_, note_js = call("/note.js")
check("html-neutral-slots",
      'data-gg-slot="panel"' in preview and 'data-gg-slot="login"' in preview
      and 'data-gg-slot="sub"' in subscription
      and 'data-gg-slot="sub_title"' in subscription
      and 'src="/note.js"' in preview and 'src="/note.js"' in subscription
      and "data-ad-place" not in preview + subscription)
check("js-privacy",
      "textContent" in note_js and 'referrerPolicy = "no-referrer"' in note_js
      and 'rel = "noopener sponsored"' in note_js
      and "/api/note/click" in note_js and "/api/note/report" in note_js)

# configs15 JSON format: original config name survives, sponsor text
# and subscription title come from the same rotated sponsor.
configs = get_json("/api/configs15", admin=True)
names = [c.get("name_fa", "") for c in configs.get("configs", [])]
check("configs15-format",
      len(names) == 15
      and all(SPONSORS[name][0] in n and " | " in n for n in names)
      and configs.get("sub_title_ad") == SPONSORS[name][0],
      "first=%r title=%r" % (names[:1], configs.get("sub_title_ad")))

# Click returns the rotated sponsor link, never the legacy link.
_, click_text = call("/api/note/click", "POST", {"place": "sub"})
click = json.loads(click_text)
check("click-sponsor-link",
      click.get("ok") is True and click.get("counted") is True
      and click.get("link") == SPONSORS[name][1], click_text)

# Anti-fake flood + resource bounds. Views already counted above:
# 5 places + 1 repeat = 6; the cap is on the minute total (120).
ads_json = os.path.join(WORK, "ads.json")
mtime_before = os.stat(ads_json).st_mtime_ns
cpu_before, rss_before = cpu_ticks(), rss_kib()
started = time.time()
last_click = last_report = None
for _ in range(130):
    get_json("/api/note?place=sub")
    _, last_click = call("/api/note/click", "POST", {"place": "sub"})
    _, last_report = call("/api/note/report", "POST", {})
elapsed = time.time() - started
cpu_after, rss_after = cpu_ticks(), rss_kib()
mtime_after = os.stat(ads_json).st_mtime_ns
admin = get_json("/api/note/admin", admin=True)["ad"]
check("anti-fake-cap-120",
      admin["views"] == 120 and admin["clicks"] == 120
      and admin["reports"] == 120
      and json.loads(last_click).get("counted") is False
      and json.loads(last_report).get("counted") is False,
      "views=%s clicks=%s reports=%s" % (admin["views"], admin["clicks"],
                                         admin["reports"]))
check("sponsor-still-served-after-cap",
      get_json("/api/note?place=sub")["ad"] == first)
# Disk: counters aggregate in memory and flush at most once/minute,
# so a same-minute flood must not rewrite ads.json per request. A
# minute boundary inside the flood may legitimately flush once.
check("no-disk-write-per-read",
      mtime_after == mtime_before or elapsed >= 55,
      "mtime_changed=%s flood=%.1fs" % (mtime_after != mtime_before, elapsed))
if rss_after is not None:
    check("ram-bounded", rss_after < 16384,
          "rss=%sKiB (before=%sKiB)" % (rss_after, rss_before))
else:
    check("ram-bounded", False, "VmRSS unavailable")
if cpu_before is not None and cpu_after is not None:
    # 390 public requests; 100 ticks = 1 CPU-second on Linux CI.
    check("cpu-bounded", cpu_after - cpu_before <= 100,
          "cpu_ticks_delta=%d flood=%.1fs" % (cpu_after - cpu_before, elapsed))
else:
    check("cpu-bounded", False, "/proc stat unavailable")

print("sponsor-contract: %s" % ("FAIL " + ",".join(failures) if failures else "PASS"))
sys.exit(1 if failures else 0)
PYEOF
