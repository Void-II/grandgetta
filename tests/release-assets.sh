#!/usr/bin/env bash
# Install-command <-> release-asset consistency (no network):
# VERSION, Cargo, installer default ref, updater asset names,
# release workflow outputs and pinned doc URLs must all agree.
# A mismatch here is how users get 404s or stale versions.
set -u
cd "$(dirname "$0")/.."
fail=0
chk() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }
VER="$(cat VERSION)"
STABLE="$(cat STABLE_VERSION)"
CORE="$(printf '%s' "$VER" | cut -d. -f1-3)"
chk "cargo-version" "grep -q '^version = \"$CORE\"' rust/Cargo.toml"
chk "installer-default-ref-stable" "grep -q 'REPO_REF=\"\${GAK_REPO_REF:-v$STABLE}\"' install.sh"
chk "installer-source-asset" "grep -q 'grandgetta-\${_ver}-source.tar.gz' install.sh"
chk "updater-source-asset" "grep -q 'grandgetta-{latest}-source.tar.gz' rust/src/update.rs"
chk "workflow-source-asset" "grep -q 'grandgetta-\${ver}-source.tar.gz' .github/workflows/release.yml"
chk "workflow-binaries" "grep -q 'grandgetta-\${ver}-linux-x86_64' .github/workflows/release.yml && grep -q 'grandgetta-\${ver}-linux-arm64' .github/workflows/release.yml"
chk "workflow-manifest-sums" "grep -q 'MANIFEST.json' .github/workflows/release.yml && grep -q 'SHA256SUMS.txt' .github/workflows/release.yml"
chk "workflow-attests-all" "grep -q 'subject-path: \"dist/grandgetta-\*,dist/MANIFEST.json,dist/SHA256SUMS.txt\"' .github/workflows/release.yml"
chk "docs-pinned-install" "! grep -rn 'grandgetta/main/install.sh' docs/en/install.md docs/fa/install.md docs/en/agent-install.md"
chk "docs-version-pinned-stable" "grep -q 'grandgetta/v$STABLE/install.sh' docs/en/install.md && grep -q 'grandgetta/v$STABLE/install.sh' docs/fa/install.md"
chk "readme-badge-stable" "grep -q 'version-v$STABLE-blue' README.md && grep -q 'version-v$STABLE-blue' README.fa_IR.md"
chk "no-unreleased-default-ref" "[ \"$VER\" = \"$STABLE\" ] || ! grep -q \"GAK_REPO_REF:-v$VER\" install.sh"
[ "$fail" = 0 ] && echo "ALL RELEASE-ASSET CHECKS PASSED" || echo "RELEASE-ASSET CHECKS FAILED"
exit "$fail"
