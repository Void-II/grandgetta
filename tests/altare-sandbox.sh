#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
bash -n scripts/altare-sandbox.sh
grep -q "altare-sandbox" docs/fa/altare.md && grep -q "altare-sandbox" docs/en/altare.md
echo "altare-sandbox: PASS"
