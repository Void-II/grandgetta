#!/usr/bin/env bash
# Grandgetta — one-command local dev/demo.
#
#   bash scripts/dev.sh            build (release) + cargo test + serve
#   bash scripts/dev.sh --no-test  build + serve, skip cargo test
#   GG_DEV_PORT=8899 bash scripts/dev.sh
#
# Builds the Rust core, runs its unit tests, then starts the panel on
# loopback (127.0.0.1:8787 by default) with throwaway settings/users
# files in a temp directory. Your checkout and home directory are never
# used as live state: GAK_SETTINGS_FILE and GAK_USERS_FILE point at the
# temp directory, which is deleted on exit. Ctrl-C stops the panel.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
ROOT="$PWD"
PORT="${GG_DEV_PORT:-8787}"
RUN_TESTS=1
for arg in "$@"; do
  case "$arg" in
    --no-test) RUN_TESTS=0 ;;
    -h|--help)
      sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "dev.sh: unknown argument: $arg (try --help)" >&2
      exit 2
      ;;
  esac
done

BIN="$ROOT/rust/target/release/grandgetta"
if command -v cargo >/dev/null 2>&1; then
  echo "==> Building Rust core (release, zero dependencies)..."
  (cd "$ROOT/rust" && cargo build --release)
  if [ "$RUN_TESTS" -eq 1 ]; then
    echo "==> Running Rust unit tests..."
    (cd "$ROOT/rust" && cargo test)
  fi
elif [ -x "$BIN" ]; then
  echo "==> cargo not found; using existing binary: $BIN" >&2
  echo "    (unit tests skipped — install a Rust toolchain to run them)" >&2
else
  echo "dev.sh: cargo not found and no prebuilt binary at $BIN" >&2
  echo "Install a Rust toolchain (https://rustup.rs), then re-run:" >&2
  echo "  bash scripts/dev.sh" >&2
  exit 1
fi

TMPD="$(mktemp -d "${TMPDIR:-/tmp}/grandgetta-dev.XXXXXX")"
PID=""
cleanup() {
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  rm -rf "$TMPD"
}
trap cleanup EXIT INT TERM

# Throwaway state: demo settings + empty user store, temp dir only.
printf '%s\n' \
  '# Grandgetta dev/demo settings (temporary, deleted on exit)' \
  'GAK_PROFILE=nano' \
  > "$TMPD/settings.env"
printf '%s\n' '{"users":[]}' > "$TMPD/users.json"

echo "==> Starting panel on loopback (temp state: $TMPD)"
echo "    Open: http://127.0.0.1:$PORT"
echo "    Stop: Ctrl-C"
# Empty GAK_PANEL_TOKEN: loopback-only demo, and any token inherited from
# the caller's environment must not leak into the demo. Backup passphrase
# likewise cleared so a real one is never used against temp state.
GAK_SETTINGS_FILE="$TMPD/settings.env" \
GAK_USERS_FILE="$TMPD/users.json" \
GAK_PANEL_TOKEN="" \
GAK_BACKUP_PASSPHRASE="" \
  "$BIN" serve --bind 127.0.0.1 --port "$PORT" --root "$ROOT/ui" &
PID=$!
wait "$PID"
