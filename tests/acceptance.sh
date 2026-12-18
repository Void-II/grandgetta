#!/usr/bin/env bash
# Grandgetta — local acceptance checks.
#
#   bash tests/acceptance.sh
#   GG_SOAK_SECS=10 bash tests/acceptance.sh
#
# Every check prints PASS, FAIL, SKIP-MANDATORY or SKIP-OPTIONAL plus
# evidence (reason always printed). Mandatory operational checks/
# groups (browser-auth, engine-traffic, singbox-compat, panel
# crash/soak/load, sing-box crash-restart) that cannot run are
# DEGRADED -- never reported as full success -- and FAIL the run
# under GG_STRICT=1 (CI). Optional skips (no backup passphrase/file,
# offline release check, no repair hook exists) never fail either
# mode. Panel checks are labelled panel-http and prove only loopback
# panel behaviour, never VPN tunnel-traffic (GG-50); only the
# engine/singbox/traffic groups push real tunnel bytes.
# This script is also the group orchestrator: after its own checks it
# runs the browser-auth, traffic-dns, engine-traffic and
# singbox-compat groups, each
# under its own wall-clock timeout. A failing or hanging group never
# prevents the other groups from running (no set -e, per-group exit
# codes are collected); every group's result is printed separately and
# the final exit code is nonzero if any check or group failed.
# Safety: everything runs in a temp dir, the panel binds 127.0.0.1 on a
# high ephemeral port only, and all child processes are killed on exit.
# The only network use is the release-asset check (GitHub), which SKIPs
# when offline. Set GG_OFFLINE=1 to skip it without trying.
#
# Optional environment:
#   GG_BIN              path to a prebuilt grandgetta binary
#   GG_SOAK_SECS        soak duration in seconds (default 60)
#   GG_BACKUP_FILE      encrypted auto-backup file to verify
#   GAK_BACKUP_PASSPHRASE  passphrase for GG_BACKUP_FILE (or, when no file
#                       is given, used to create+verify a temp backup)
#   GG_REPO             GitHub repo for the release check
#                       (default tastk90/grandgetta)
#   GG_OFFLINE=1        skip the release download check (and the
#                       singbox tunnel-traffic leg: degraded, and a
#                       FAIL under GG_STRICT=1)
#   GG_STRICT=1         mandatory operational skip = FAIL (CI mode)
set -uo pipefail
# shellcheck disable=SC1091
. "$(dirname "$0")/strict-lib.sh"
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"

PASS_N=0; FAIL_N=0; SKIP_N=0; SKIP_MANDATORY_N=0; SKIP_OPTIONAL_N=0
pass() { PASS_N=$((PASS_N + 1)); printf 'PASS %s -- %s\n' "$1" "$2"; }
fail() { FAIL_N=$((FAIL_N + 1)); printf 'FAIL %s -- %s\n' "$1" "$2"; printf '::error title=acceptance %s::%s\n' "$1" "$2"; }
# Mandatory operational check that cannot run: degraded locally,
# counted as FAIL under GG_STRICT=1. Reason is always printed.
skip_mandatory() {
  SKIP_N=$((SKIP_N + 1)); SKIP_MANDATORY_N=$((SKIP_MANDATORY_N + 1))
  if gg_strict; then
    FAIL_N=$((FAIL_N + 1))
    printf 'FAIL %s -- GG_STRICT=1: mandatory operational check cannot run: %s\n' "$1" "$2"
    printf '::error title=acceptance %s::GG_STRICT=1 mandatory skip: %s\n' "$1" "$2"
  else
    printf 'SKIP-MANDATORY %s -- %s (DEGRADED: not operational success)\n' "$1" "$2"
  fi
}
# Genuinely optional / not configured: never fails, reason printed.
skip_optional() {
  SKIP_N=$((SKIP_N + 1)); SKIP_OPTIONAL_N=$((SKIP_OPTIONAL_N + 1))
  printf 'SKIP-OPTIONAL %s -- %s\n' "$1" "$2"
}

TMP="$(mktemp -d "${TMPDIR:-/tmp}/grandgetta-acceptance.XXXXXX")" || exit 1
CHILD_PIDS=""
cleanup() {
  local pid
  for pid in $CHILD_PIDS; do kill "$pid" 2>/dev/null || true; done
  for pid in $CHILD_PIDS; do wait "$pid" 2>/dev/null || true; done
  rm -rf "$TMP"
}
trap cleanup EXIT INT TERM
track() { CHILD_PIDS="$CHILD_PIDS $1"; }
untrack_kill() { # pid [signal]
  kill "${2:--TERM}" "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}

# ---------- binary ----------
BIN=""
if [ -n "${GG_BIN:-}" ] && [ -x "${GG_BIN:-}" ]; then
  BIN="$GG_BIN"
elif [ -x rust/target/release/grandgetta ]; then
  BIN="$ROOT/rust/target/release/grandgetta"
elif [ -x ./grandgetta ]; then
  BIN="$ROOT/grandgetta"
else
  CARGO=""
  [ -x "$HOME/.cargo/bin/cargo" ] && CARGO="$HOME/.cargo/bin/cargo"
  [ -z "$CARGO" ] && command -v cargo >/dev/null 2>&1 && CARGO="$(command -v cargo)"
  if [ -n "$CARGO" ]; then
    echo "building grandgetta with $CARGO (no prebuilt binary found)..." >&2
    if "$CARGO" build --release --manifest-path rust/Cargo.toml >"$TMP/cargo.log" 2>&1 \
       && [ -x rust/target/release/grandgetta ]; then
      BIN="$ROOT/rust/target/release/grandgetta"
    else
      fail "binary-build" "cargo build failed; see tail: $(tail -n 3 "$TMP/cargo.log" | tr '\n' ' ')"
    fi
  else
    fail "binary-build" "no prebuilt binary and no cargo at ~/.cargo/bin/cargo or on PATH"
  fi
fi
if [ -z "$BIN" ]; then
  echo "----"
  echo "acceptance: $PASS_N pass, $FAIL_N fail, $SKIP_N skip (binary unavailable, remaining checks not run)"
  exit 1
fi
BIN_VERSION="$("$BIN" version 2>&1 | head -n 1)"
echo "binary: $BIN ($BIN_VERSION)"

have_python3=0; command -v python3 >/dev/null 2>&1 && have_python3=1
have_curl=0; command -v curl >/dev/null 2>&1 && have_curl=1

free_port() {
  if [ "$have_python3" = 1 ]; then
    python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'
  else
    echo $((20000 + $$ % 20000))
  fi
}

health_ok() { # port — PANEL LIVENESS only (detail ok:false with no
  # engine is the honest health verdict, not a dead panel)
  if [ "$have_curl" = 1 ]; then
    curl -sf --max-time 3 "http://127.0.0.1:$1/api/health" 2>/dev/null | grep -q '"panel":"running"'
  elif [ "$have_python3" = 1 ]; then
    python3 - "$1" <<'PYEOF'
import sys, urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:%s/api/health" % sys.argv[1], timeout=3) as r:
        sys.exit(0 if b'"panel":"running"' in r.read() else 1)
except Exception:
    sys.exit(1)
PYEOF
  else
    return 1
  fi
}

PANEL_PID=""; PANEL_PORT=""
start_panel() { # sets PANEL_PID/PANEL_PORT, returns 0 when health answers
  PANEL_PORT="$(free_port)"
  GAK_SETTINGS_FILE="$TMP/settings.env" GAK_PANEL_TOKEN="" \
    "$BIN" serve --bind 127.0.0.1 --port "$PANEL_PORT" --root ui \
    >"$TMP/panel-$PANEL_PORT.log" 2>&1 &
  PANEL_PID=$!
  track "$PANEL_PID"
  local i
  for i in $(seq 1 50); do
    health_ok "$PANEL_PORT" && return 0
    kill -0 "$PANEL_PID" 2>/dev/null || return 1
    sleep 0.1
  done
  return 1
}
stop_panel() { # [signal]
  [ -n "$PANEL_PID" ] && untrack_kill "$PANEL_PID" "${1:--TERM}"
  PANEL_PID=""
}

# ---------- 1. privacy gen: no direct final route without a valid route ----------
# A plain SOCKS link is excluded by privacy mode, leaving zero valid
# outbounds. The generated sing-box config must then fail closed
# (route final resolving to block, or gen refusing to write a config);
# resolving to direct would leak all traffic outside the tunnel.
check_privacy_no_direct() {
  local out="$TMP/gen-privacy-noroute" log="$TMP/gen-privacy.log"
  if ! "$BIN" gen --privacy \
        --link 'socks5://user:pass@127.0.0.1:1080#plain-only' \
        --out-dir "$out" >"$log" 2>&1; then
    if [ ! -f "$out/sing-box.json" ]; then
      pass "privacy-no-direct-final" "gen refused to emit a config with no valid privacy route (fail closed)"
    else
      fail "privacy-no-direct-final" "gen failed but still wrote sing-box.json"
    fi
    return
  fi
  if [ ! -f "$out/sing-box.json" ]; then
    fail "privacy-no-direct-final" "gen exited 0 but wrote no sing-box.json"
    return
  fi
  if [ "$have_python3" = 1 ]; then
    local verdict
    verdict="$(python3 - "$out/sing-box.json" <<'PYEOF'
import json, sys
cfg = json.load(open(sys.argv[1]))
obs = {o.get("tag"): o for o in cfg.get("outbounds", [])}
final = cfg.get("route", {}).get("final")
cur, chain = final, []
while cur in obs and obs[cur].get("type") in ("selector", "urltest"):
    chain.append(cur)
    nxt = obs[cur].get("default")
    if not nxt:
        members = obs[cur].get("outbounds") or [None]
        nxt = members[0]
    cur = nxt
resolved_type = obs.get(cur, {}).get("type", "missing")
print("route.final=%s chain=%s resolved=%s/%s" % (final, ">".join(chain) or "-", cur, resolved_type))
sys.exit(1 if cur == "direct" or resolved_type == "direct" else 0)
PYEOF
)"
    if [ $? -eq 0 ]; then
      pass "privacy-no-direct-final" "$verdict"
    else
      fail "privacy-no-direct-final" "$verdict (traffic would leave directly, outside the tunnel)"
    fi
  else
    if grep -q '"default":"direct"' "$out/sing-box.json" || grep -q '"final":"direct"' "$out/sing-box.json"; then
      fail "privacy-no-direct-final" "sing-box.json routes final/default to direct (grep check, no python3)"
    else
      pass "privacy-no-direct-final" "no direct final/default in sing-box.json (grep check, no python3)"
    fi
  fi
}
check_privacy_no_direct

# ---------- 2. DNS leak: generated config detour assertions ----------
# Privacy + ultra: DNS must detour through ultra (never direct, never
# local, never only layer 1), route final must be ultra, and plain
# DNS/53 + HTTP/80 must be blocked by route rules. Privacy without
# ultra: DNS must detour through proxy.
check_dns_detour() {
  local link='vless://11111111-2222-3333-4444-555555555555@10.0.0.1:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#acc'
  local out_u="$TMP/gen-ultra" out_p="$TMP/gen-privacy"
  if ! "$BIN" gen --privacy --ultra tor --link "$link" --out-dir "$out_u" >"$TMP/gen-ultra.log" 2>&1 \
     || ! "$BIN" gen --privacy --link "$link" --out-dir "$out_p" >"$TMP/gen-privacy2.log" 2>&1; then
    fail "dns-detour" "gen failed: $(tail -n 2 "$TMP/gen-ultra.log" "$TMP/gen-privacy2.log" 2>/dev/null | tr '\n' ' ')"
    return
  fi
  if [ "$have_python3" != 1 ]; then
    skip_mandatory "dns-detour" "python3 not available for JSON detour assertions"
    return
  fi
  local verdict
  verdict="$(python3 - "$out_u/sing-box.json" "$out_p/sing-box.json" <<'PYEOF'
import json, sys
problems = []
ultra = json.load(open(sys.argv[1]))
priv = json.load(open(sys.argv[2]))
for label, cfg, want_detour, want_final in (
        ("ultra", ultra, "ultra", "ultra"),
        ("privacy", priv, "proxy", "proxy")):
    servers = cfg.get("dns", {}).get("servers", [])
    if not servers:
        problems.append("%s: no DNS servers" % label)
    for s in servers:
        if s.get("detour") != want_detour:
            problems.append("%s: dns server %s detour=%s (want %s)"
                            % (label, s.get("tag"), s.get("detour"), want_detour))
        if s.get("address") == "local":
            problems.append("%s: dns server %s uses local resolver" % (label, s.get("tag")))
    if cfg.get("route", {}).get("final") != want_final:
        problems.append("%s: route.final=%s (want %s)"
                        % (label, cfg.get("route", {}).get("final"), want_final))
    blocked = set()
    for rule in cfg.get("route", {}).get("rules", []):
        if rule.get("outbound") == "block":
            for p in rule.get("port", []):
                blocked.add(p)
    for port in (53, 80):
        if port not in blocked:
            problems.append("%s: port %d not blocked by route rules" % (label, port))
if problems:
    print("; ".join(problems))
    sys.exit(1)
print("ultra dns detour=ultra final=ultra; privacy dns detour=proxy final=proxy; ports 53+80 blocked in both")
PYEOF
)"
  if [ $? -eq 0 ]; then
    pass "dns-detour" "$verdict"
  else
    fail "dns-detour" "$verdict"
  fi
}
check_dns_detour

# ---------- 3. secret redaction in checker errors ----------
# A subscription/DoH URL carrying a token must never be echoed back in
# checker output (stdout or stderr), including on fetch errors. The
# token value itself is never printed by this script.
check_secret_redaction() {
  local token="GGFAKESECRET0123456789abcdef"
  local out1 out2
  out1="$("$BIN" checker --timeout 2 --sub "https://127.0.0.1:9/sub?token=$token" 2>&1)"
  out2="$("$BIN" checker --timeout 2 --doh "https://127.0.0.1:9/dns-query?token=$token" 2>&1)"
  case "$out1$out2" in
    *"$token"*)
      fail "secret-redaction" "checker output echoed the fake token from the URL (value redacted here)" ;;
    *)
      pass "secret-redaction" "checker --sub/--doh errors did not echo the fake token" ;;
  esac
}
check_secret_redaction

# ---------- 4. encrypted auto-backup exists / verifies ----------
check_backup() {
  if [ -n "${GG_BACKUP_FILE:-}" ]; then
    if [ ! -f "$GG_BACKUP_FILE" ]; then
      fail "encrypted-backup" "GG_BACKUP_FILE set but file does not exist: $GG_BACKUP_FILE"
      return
    fi
    case "$GG_BACKUP_FILE" in
      *.enc) ;;
      *) fail "encrypted-backup" "GG_BACKUP_FILE is not an encrypted (.enc) backup: $GG_BACKUP_FILE"; return ;;
    esac
    if [ -z "${GAK_BACKUP_PASSPHRASE:-}" ]; then
      skip_optional "encrypted-backup" "GG_BACKUP_FILE exists but GAK_BACKUP_PASSPHRASE not set; cannot verify"
      return
    fi
    if "$BIN" backup verify "$GG_BACKUP_FILE" >"$TMP/backup-verify.log" 2>&1; then
      pass "encrypted-backup" "verified $GG_BACKUP_FILE: $(head -n 1 "$TMP/backup-verify.log")"
    else
      fail "encrypted-backup" "backup verify failed for $GG_BACKUP_FILE: $(head -n 1 "$TMP/backup-verify.log")"
    fi
    return
  fi
  if [ -n "${GAK_BACKUP_PASSPHRASE:-}" ]; then
    # No file given: prove the encrypted-backup machinery end to end on
    # a temp tree (create + verify), without touching real backups.
    mkdir -p "$TMP/backup-src" "$TMP/backup-out"
    echo "acceptance" > "$TMP/backup-src/probe.txt"
    if "$BIN" backup create --include "$TMP/backup-src" --out "$TMP/backup-out" --encrypt \
         >"$TMP/backup-create.log" 2>&1; then
      local enc
      enc="$(ls "$TMP"/backup-out/*.tar.gz.enc 2>/dev/null | head -n 1)"
      if [ -n "$enc" ] && "$BIN" backup verify "$enc" >"$TMP/backup-verify.log" 2>&1; then
        pass "encrypted-backup" "temp encrypted backup created and verified: $(head -n 1 "$TMP/backup-verify.log")"
      else
        fail "encrypted-backup" "temp encrypted backup missing or verify failed: $(head -n 1 "$TMP/backup-verify.log" 2>/dev/null)"
      fi
    else
      fail "encrypted-backup" "backup create --encrypt failed: $(head -n 1 "$TMP/backup-create.log")"
    fi
    return
  fi
  skip_optional "encrypted-backup" "GG_BACKUP_FILE and GAK_BACKUP_PASSPHRASE not set; nothing to verify"
}
check_backup

# ---------- 5. release asset download + checksum (network) ----------
check_release() {
  if [ "${GG_SKIP_RELEASE_CHECK:-0}" = 1 ]; then
    # General CI must not race a release upload: the asset check
    # runs in release-verify.yml after publish instead.
    skip_optional "release-checksum" "GG_SKIP_RELEASE_CHECK=1 (verified post-publish by release-verify workflow)"
    return
  fi
  if [ "${GG_OFFLINE:-0}" = 1 ]; then
    skip_optional "release-checksum" "GG_OFFLINE=1"
    return
  fi
  if [ "$have_curl" != 1 ] || [ "$have_python3" != 1 ]; then
    skip_optional "release-checksum" "curl and python3 are required for the release check"
    return
  fi
  local repo="${GG_REPO:-tastk90/grandgetta}"
  if ! curl -fsSL --max-time 20 -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$repo/releases/latest" \
        -o "$TMP/release.json" 2>"$TMP/release-curl.log"; then
    skip_optional "release-checksum" "cannot reach GitHub releases for $repo (offline or no published release)"
    return
  fi
  local arch want
  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64) want="linux-x86_64" ;;
    aarch64|arm64) want="linux-arm64" ;;
    *) skip_optional "release-checksum" "no release asset mapping for arch $arch"; return ;;
  esac
  local meta tag sums_url asset_url asset_name
  meta="$(python3 - "$TMP/release.json" "$want" <<'PYEOF'
import json, sys
rel = json.load(open(sys.argv[1]))
want = sys.argv[2]
assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
sums = next((u for n, u in assets.items() if n == "SHA256SUMS.txt"), "")
asset = next(((n, u) for n, u in sorted(assets.items()) if n.endswith(want)), ("", ""))
print(rel.get("tag_name", ""))
print(sums)
print(asset[1])
print(asset[0])
PYEOF
)"
  tag="$(printf '%s\n' "$meta" | sed -n 1p)"
  sums_url="$(printf '%s\n' "$meta" | sed -n 2p)"
  asset_url="$(printf '%s\n' "$meta" | sed -n 3p)"
  asset_name="$(printf '%s\n' "$meta" | sed -n 4p)"
  if [ -z "$sums_url" ] || [ -z "$asset_url" ]; then
    # Publish race: release exists but assets are still uploading.
    # Retry a few times before failing (GG_RELEASE_RETRIES, default 6,
    # 20s apart) so a mid-upload check is not a false FAIL.
    local attempt=1
    while [ "$attempt" -le "${GG_RELEASE_RETRIES:-6}" ] && { [ -z "$sums_url" ] || [ -z "$asset_url" ]; }; do
      sleep "${GG_RELEASE_RETRY_SECS:-20}"
      curl -fsSL --max-time 20 -H 'Accept: application/vnd.github+json' \
        "https://api.github.com/repos/$repo/releases/latest" \
        -o "$TMP/release.json" 2>/dev/null || break
      meta="$(python3 - "$TMP/release.json" "$want" <<'PYEOF'
import json, sys
rel = json.load(open(sys.argv[1])); want = sys.argv[2]
assets = {a["name"]: a["browser_download_url"] for a in rel.get("assets", [])}
sums = next((u for n, u in assets.items() if n == "SHA256SUMS.txt"), "")
asset = next(((n, u) for n, u in sorted(assets.items()) if n.endswith(want)), ("", ""))
print(rel.get("tag_name", "")); print(sums); print(asset[1]); print(asset[0])
PYEOF
)"
      tag="$(printf '%s\n' "$meta" | sed -n 1p)"
      sums_url="$(printf '%s\n' "$meta" | sed -n 2p)"
      asset_url="$(printf '%s\n' "$meta" | sed -n 3p)"
      asset_name="$(printf '%s\n' "$meta" | sed -n 4p)"
      attempt=$((attempt + 1))
    done
  fi
  if [ -z "$sums_url" ] || [ -z "$asset_url" ]; then
    fail "release-checksum" "latest release $tag lacks SHA256SUMS.txt or a $want asset (after retries)"
    return
  fi
  mkdir -p "$TMP/release"
  if ! curl -fsSL --max-time 60 "$sums_url" -o "$TMP/release/SHA256SUMS.txt" 2>/dev/null \
     || ! curl -fsSL --max-time 120 "$asset_url" -o "$TMP/release/$asset_name" 2>/dev/null; then
    skip_optional "release-checksum" "download of $tag assets failed (network); checksum not verified"
    return
  fi
  if (cd "$TMP/release" && grep " $asset_name\$" SHA256SUMS.txt | sha256sum -c - >/dev/null 2>&1); then
    pass "release-checksum" "$tag $asset_name matches SHA256SUMS.txt"
  else
    fail "release-checksum" "$tag $asset_name does NOT match SHA256SUMS.txt"
  fi
}
check_release

# ---------- 6. crash / restart: panel, and sing-box when present ----------
check_crash_restart() {
  if [ "$have_curl" != 1 ] && [ "$have_python3" != 1 ]; then
    skip_mandatory "panel-http panel-crash-restart" "neither curl nor python3 available for health checks"
  elif start_panel; then
    local port="$PANEL_PORT"
    stop_panel -9   # simulate a crash, not a clean shutdown
    sleep 0.3
    # Restart on the same port to prove the port is reusable.
    GAK_SETTINGS_FILE="$TMP/settings.env" GAK_PANEL_TOKEN="" \
      "$BIN" serve --bind 127.0.0.1 --port "$port" --root ui \
      >"$TMP/panel-restart.log" 2>&1 &
    PANEL_PID=$!; PANEL_PORT="$port"; track "$PANEL_PID"
    local i ok=0
    for i in $(seq 1 50); do
      health_ok "$port" && { ok=1; break; }
      sleep 0.1
    done
    stop_panel
    if [ "$ok" = 1 ]; then
      pass "panel-http panel-crash-restart" "panel killed with SIGKILL on 127.0.0.1:$port, restarted, /api/health answered (panel-http only, not tunnel-traffic)"
    else
      fail "panel-http panel-crash-restart" "panel did not answer /api/health after SIGKILL + restart on port $port"
    fi
  else
    fail "panel-http panel-crash-restart" "panel did not start: $(tail -n 2 "$TMP"/panel-*.log 2>/dev/null | tr '\n' ' ')"
    stop_panel
  fi

  local sb=""
  if command -v sing-box >/dev/null 2>&1; then sb="$(command -v sing-box)";
  elif [ -x "$HOME/.gak-panel/bin/sing-box" ]; then sb="$HOME/.gak-panel/bin/sing-box"; fi
  if [ -z "$sb" ]; then
    skip_mandatory "singbox-crash-restart" "sing-box binary not on PATH or in ~/.gak-panel/bin; engine crash/restart NOT verified"
    return
  fi
  local sb_port; sb_port="$(free_port)"
  cat > "$TMP/sing-box-min.json" <<EOF
{"log":{"level":"error"},
 "inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":$sb_port}],
 "outbounds":[{"type":"direct","tag":"direct"}],
 "route":{"final":"direct"}}
EOF
  if ! "$sb" check -c "$TMP/sing-box-min.json" >"$TMP/sing-box-check.log" 2>&1; then
    fail "singbox-crash-restart" "sing-box check rejected the minimal config: $(head -n 1 "$TMP/sing-box-check.log")"
    return
  fi
  "$sb" run -c "$TMP/sing-box-min.json" >"$TMP/sing-box.log" 2>&1 &
  local sb_pid=$!; track "$sb_pid"
  sleep 1
  if ! kill -0 "$sb_pid" 2>/dev/null; then
    fail "singbox-crash-restart" "sing-box exited immediately: $(tail -n 1 "$TMP/sing-box.log")"
    return
  fi
  untrack_kill "$sb_pid" -9
  sleep 0.3
  "$sb" run -c "$TMP/sing-box-min.json" >>"$TMP/sing-box.log" 2>&1 &
  sb_pid=$!; track "$sb_pid"
  sleep 1
  if kill -0 "$sb_pid" 2>/dev/null; then
    pass "singbox-crash-restart" "sing-box ($sb) killed with SIGKILL and restarted on 127.0.0.1:$sb_port"
  else
    fail "singbox-crash-restart" "sing-box did not stay up after restart: $(tail -n 1 "$TMP/sing-box.log")"
  fi
  untrack_kill "$sb_pid"
}
check_crash_restart

# ---------- 7. invalid sing-box config repair hook ----------
check_repair_hook() {
  local found
  found="$(grep -RInE 'repair[_-]?sing|sing[_-]?box.*repair|repair.*config' \
            scripts rust/src 2>/dev/null | head -n 1)"
  if [ -z "$found" ]; then
    skip_optional "singbox-config-repair" "no sing-box config repair hook found in scripts/ or rust/src (feature absent, nothing to run)"
    return
  fi
  # A hook exists but has no documented, safe CLI contract this script
  # can invoke blindly (sourcing a script would run its top level).
  skip_optional "singbox-config-repair" "repair hook mentioned at ${found%%:*} but no documented CLI to invoke safely; not run"
}
check_repair_hook

# ---------- 8. soak: panel + health loop for GG_SOAK_SECS ----------
check_soak() {
  local secs="${GG_SOAK_SECS:-60}"
  case "$secs" in
    ''|*[!0-9]*) fail "panel-http soak" "GG_SOAK_SECS must be a positive integer, got: $secs"; return ;;
  esac
  if [ "$secs" -lt 1 ]; then
    fail "panel-http soak" "GG_SOAK_SECS must be >= 1, got: $secs"
    return
  fi
  if [ "$have_curl" != 1 ] && [ "$have_python3" != 1 ]; then
    skip_mandatory "panel-http soak" "neither curl nor python3 available for health checks"
    return
  fi
  if ! start_panel; then
    fail "panel-http soak" "panel did not start for soak"
    stop_panel
    return
  fi
  local start end elapsed ok=0 bad=0
  start="$(date +%s)"
  while [ $(( $(date +%s) - start )) -lt "$secs" ]; do
    if health_ok "$PANEL_PORT"; then ok=$((ok + 1)); else bad=$((bad + 1)); fi
    sleep 1
  done
  end="$(date +%s)"
  elapsed=$((end - start))
  stop_panel
  if [ "$bad" -eq 0 ] && [ "$ok" -gt 0 ]; then
    pass "panel-http soak" "panel health loop ran ${elapsed}s (requested ${secs}s; this is not a 24h soak, panel-http only, not tunnel-traffic), $ok ok, $bad failed"
  else
    fail "panel-http soak" "panel health loop ran ${elapsed}s (requested ${secs}s), $ok ok, $bad failed"
  fi
}
check_soak

# ---------- 9. memory-capped runs at 128/256/512 MB ----------
check_memory_caps() {
  local method="ulimit-v"
  if command -v systemd-run >/dev/null 2>&1 \
     && timeout 10 systemd-run --user --scope -q -p MemoryMax=512M true >/dev/null 2>&1; then
    method="systemd-run MemoryMax"
  fi
  local mb
  for mb in 128 256 512; do
    local ok=0
    if [ "$method" = "systemd-run MemoryMax" ]; then
      if timeout 20 systemd-run --user --scope -q -p "MemoryMax=${mb}M" "$BIN" version >/dev/null 2>&1 \
         && timeout 20 systemd-run --user --scope -q -p "MemoryMax=${mb}M" "$BIN" toggles --json >/dev/null 2>&1; then
        ok=1
      fi
    else
      if ( ulimit -v $((mb * 1024)); "$BIN" version >/dev/null 2>&1 && "$BIN" toggles --json >/dev/null 2>&1 ); then
        ok=1
      fi
    fi
    if [ "$ok" = 1 ]; then
      pass "memory-cap-${mb}mb" "version + toggles ran under $method cap of ${mb}MB"
    else
      fail "memory-cap-${mb}mb" "version/toggles failed under $method cap of ${mb}MB"
    fi
  done
}
check_memory_caps

# ---------- 10. load: 100 concurrent health requests ----------
check_load() {
  if [ "$have_python3" != 1 ]; then
    skip_mandatory "panel-http load-100-health" "python3 not available for concurrent requests"
    return
  fi
  if ! start_panel; then
    fail "panel-http load-100-health" "panel did not start for load test"
    stop_panel
    return
  fi
  local verdict rc
  verdict="$(python3 - "$PANEL_PORT" <<'PYEOF'
import sys, threading, time, urllib.request
port = sys.argv[1]
url = "http://127.0.0.1:%s/api/health" % port
results = []
lock = threading.Lock()
def hit():
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=10) as r:
            ok = r.status == 200 and b'"panel":"running"' in r.read()
    except Exception:
        ok = False
    with lock:
        results.append((ok, (time.time() - t0) * 1000.0))
threads = [threading.Thread(target=hit) for _ in range(100)]
wall0 = time.time()
for t in threads:
    t.start()
for t in threads:
    t.join()
wall = (time.time() - wall0) * 1000.0
ok = sum(1 for good, _ in results if good)
lat = sorted(ms for _, ms in results)
def pct(p):
    return lat[min(len(lat) - 1, int(len(lat) * p))] if lat else 0.0
print("%d/100 ok, wall %.0fms, latency min %.1fms avg %.1fms p95 %.1fms max %.1fms"
      % (ok, wall, lat[0] if lat else 0, sum(lat) / len(lat) if lat else 0, pct(0.95), lat[-1] if lat else 0))
sys.exit(0 if ok == 100 else 1)
PYEOF
)"
  rc=$?
  stop_panel
  if [ "$rc" -eq 0 ]; then
    pass "panel-http load-100-health" "$verdict (panel-http only, not tunnel-traffic)"
  else
    fail "panel-http load-100-health" "$verdict"
  fi
}
check_load

# ---------- 11. test groups: browser-auth / traffic-dns / engine-traffic / singbox-compat ----------
# Each group runs to completion (or its wall-clock timeout) regardless
# of the others' results; a hang in one group is killed by timeout and
# reported as that group's FAIL, never as a silent whole-run abort.
GROUP_FAIL_N=0; GROUP_DEGRADED_N=0; DEGRADED_GROUPS=""
run_group() { # name timeout_secs script
  local name="$1" limit="$2" script="$3" start rc dur log mandatory_skips
  log="$TMP/group-$name.log"
  echo "==== group $name (timeout ${limit}s): bash $script"
  start="$(date +%s)"
  if command -v timeout >/dev/null 2>&1; then
    GG_BIN="$BIN" timeout --kill-after=10 "$limit" bash "$script" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
  else
    echo "WARN group $name -- GNU timeout not available; running unbounded"
    GG_BIN="$BIN" bash "$script" 2>&1 | tee "$log"
    rc=${PIPESTATUS[0]}
  fi
  dur=$(( $(date +%s) - start ))
  group_fail_lines="$(grep -E '^(FAIL|AssertionError|TimeoutError|RuntimeError)' "$log" 2>/dev/null | tail -3 | tr '\n' ' ' | cut -c1-400)"
  # Mandatory-skip detection from the group's own output, so a group
  # script that exits 0 on a mandatory skip can never look like a
  # full PASS here. traffic-dns live-traffic is the one optional leg
  # (needs a server you own); it prints SKIP-OPTIONAL itself.
  mandatory_skips="$(grep -c '^SKIP-MANDATORY' "$log" 2>/dev/null || true)"
  case "$mandatory_skips" in ''|*[!0-9]*) mandatory_skips=0 ;; esac
  if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
    echo "GROUP $name: FAIL (killed by ${limit}s wall timeout, exit $rc, ${dur}s)"
    printf '::error title=acceptance group %s::exit=%s dur=%ss %s\n' "$name" "$rc" "$dur" "$group_fail_lines"
    GROUP_FAIL_N=$((GROUP_FAIL_N + 1))
  elif [ "$rc" -ne 0 ]; then
    echo "GROUP $name: FAIL (exit $rc, ${dur}s)"
    printf '::error title=acceptance group %s::exit=%s dur=%ss %s\n' "$name" "$rc" "$dur" "$group_fail_lines"
    GROUP_FAIL_N=$((GROUP_FAIL_N + 1))
  elif [ "$mandatory_skips" -gt 0 ]; then
    if gg_strict; then
      echo "GROUP $name: FAIL (GG_STRICT=1: $mandatory_skips mandatory operational skip(s), exit 0, ${dur}s)"
      printf '::error title=acceptance group %s::exit=%s dur=%ss %s\n' "$name" "$rc" "$dur" "$group_fail_lines"
      GROUP_FAIL_N=$((GROUP_FAIL_N + 1))
    else
      echo "GROUP $name: DEGRADED-SKIPPED ($mandatory_skips mandatory operational skip(s), exit 0, ${dur}s -- NOT full operational success)"
      GROUP_DEGRADED_N=$((GROUP_DEGRADED_N + 1))
      DEGRADED_GROUPS="$DEGRADED_GROUPS $name"
    fi
  else
    echo "GROUP $name: PASS (exit 0, ${dur}s)"
  fi
}
run_group "browser-auth" "${GG_BROWSER_GROUP_TIMEOUT:-180}" tests/browser-auth.sh
run_group "traffic-dns" "${GG_TRAFFIC_GROUP_TIMEOUT:-180}" tests/traffic-dns.sh
run_group "engine-traffic" "${GG_ENGINE_GROUP_TIMEOUT:-600}" tests/engine-traffic.sh
run_group "singbox-compat" "${GG_SINGBOX_GROUP_TIMEOUT:-300}" tests/singbox-compat.sh

echo "----"
echo "acceptance: $PASS_N pass, $FAIL_N fail, $SKIP_N skip ($SKIP_MANDATORY_N mandatory, $SKIP_OPTIONAL_N optional); groups failed: $GROUP_FAIL_N, groups degraded-skipped: $GROUP_DEGRADED_N"
if [ "$SKIP_MANDATORY_N" -gt 0 ] || [ "$GROUP_DEGRADED_N" -gt 0 ]; then
  echo "acceptance: DEGRADED -- mandatory operational coverage missing (checks:$SKIP_MANDATORY_N groups:${DEGRADED_GROUPS:- none}); this is NOT full operational success (GG_STRICT=1 makes it FAIL)"
fi
[ "$FAIL_N" -eq 0 ] && [ "$GROUP_FAIL_N" -eq 0 ]
