#!/usr/bin/env bash
# Build matrix: x86_64/ARM64 x glibc/musl. musl assets must be static
# (old-glibc and Alpine/musl servers run those); glibc assets are dynamic.
# Usage: bash tests/compat-matrix.sh [target ...]  (default: all four)
set -euo pipefail
cd "$(dirname "$0")/.."
targets=("$@")
[ ${#targets[@]} -eq 0 ] && targets=(x86_64-unknown-linux-gnu x86_64-unknown-linux-musl aarch64-unknown-linux-gnu aarch64-unknown-linux-musl)
for t in "${targets[@]}"; do
  echo "== $t"
  cargo build --release --manifest-path rust/Cargo.toml --target "$t"
  bin="rust/target/$t/release/grandgetta"
  file "$bin"
  case "$t" in
    *-musl) file "$bin" | grep -Eq 'static|statically linked' || { echo "FAIL: $t is not static"; exit 1; } ;;
    aarch64-*) file "$bin" | grep -q 'ARM aarch64' || { echo "FAIL: $t wrong arch"; exit 1; } ;;
    x86_64-*) file "$bin" | grep -q 'x86-64' || { echo "FAIL: $t wrong arch"; exit 1; } ;;
  esac
done
# Run what this host can run.
host="$(uname -m)"
for t in "${targets[@]}"; do
  case "$host:$t" in
    x86_64:x86_64-*|aarch64:aarch64-*|arm64:aarch64-*)
      "rust/target/$t/release/grandgetta" version ;;
  esac
done
echo "compat-matrix: PASS (${targets[*]})"
