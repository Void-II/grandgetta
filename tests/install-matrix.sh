#!/usr/bin/env bash
# Install auto-detection matrix cell: root | noroot.
# root:   proves install.sh takes the system path (dry-run plan only;
#         a full root install mutates the runner and is out of scope).
# noroot: proves install.sh auto-detects a non-root user, delegates to
#         scripts/gak_user_mode.sh, installs into $GAK_HOME, starts the
#         panel on a high port and answers HTTP — no sudo anywhere.
set -euo pipefail
mode="${1:?usage: install-matrix.sh root|noroot}"
cd "$(dirname "$0")/.."

case "$mode" in
  root)
    [ "$(id -u)" -eq 0 ] || { echo "FAIL root cell: uid=$(id -u), want 0" >&2; exit 1; }
    out="$(GAK_DRY_RUN=1 bash install.sh)"
    echo "$out"
    grep -q '\[dry-run\] Would, in order:' <<<"$out"
    grep -q 'Install base packages' <<<"$out"
    grep -q '\[dry-run\] Nothing was changed\.' <<<"$out"
    echo "PASS root: uid 0 -> system install plan (dry-run, nothing changed)"
    ;;
  noroot)
    [ "$(id -u)" -ne 0 ] || { echo "FAIL noroot cell: running as root" >&2; exit 1; }
    [ -x rust/target/release/grandgetta ] || { echo "FAIL noroot: release binary missing (build first)" >&2; exit 1; }
    export GAK_HOME="$(mktemp -d)/.gak-panel"
    export GAK_PANEL_PORT=18053 GAK_PANEL_BIND=127.0.0.1
    export GAK_NO_SURVIVAL=1 GAK_NO_SINGBOX=1 GAK_NO_DOWNLOAD=1
    # Same entry point a user runs: install.sh must auto-detect uid!=0.
    bash install.sh
    [ -x "$GAK_HOME/bin/grandgetta" ] || { echo "FAIL noroot: binary not installed in $GAK_HOME" >&2; exit 1; }
    grep -q '^panel|' "$GAK_HOME/services.conf" || { echo "FAIL noroot: panel service not registered" >&2; exit 1; }
    bash scripts/gak_user_mode.sh start panel
    trap 'bash scripts/gak_user_mode.sh stop panel >/dev/null 2>&1 || true' EXIT
    ok=0
    for _ in $(seq 1 30); do
      if curl -fsS -o /dev/null "http://127.0.0.1:${GAK_PANEL_PORT}/"; then ok=1; break; fi
      sleep 1
    done
    [ "$ok" -eq 1 ] || { echo "FAIL noroot: panel did not answer on ${GAK_PANEL_PORT}" >&2; tail -20 "$GAK_HOME/logs/panel.log" >&2 || true; exit 1; }
    echo "PASS noroot: uid $(id -u) -> auto-detected, installed in $GAK_HOME, panel HTTP 200 on ${GAK_PANEL_PORT}"
    ;;
  *) echo "usage: install-matrix.sh root|noroot" >&2; exit 2 ;;
esac
