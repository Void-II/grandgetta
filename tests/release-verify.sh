#!/usr/bin/env bash
# Post-publish release verification: latest release must carry
# SHA256SUMS.txt + a linux asset for this arch, and the asset must
# match the checksum. Retries while assets upload (publish race).
# Runs from release-verify.yml after publish, NOT general CI.
set -u
repo="${GG_REPO:-tastk90/grandgetta}"
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) want="linux-x86_64" ;;
  aarch64|arm64) want="linux-arm64" ;;
  *) echo "SKIP release-verify: no asset mapping for $arch"; exit 0 ;;
esac
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
attempt=0
while :; do
  attempt=$((attempt + 1))
  if curl -fsSL --max-time 20 -H 'Accept: application/vnd.github+json' \
       "https://api.github.com/repos/$repo/releases/latest" -o "$tmp/r.json" 2>/dev/null; then
    meta="$(python3 - "$tmp/r.json" "$want" <<'PY'
import json,sys
rel=json.load(open(sys.argv[1])); want=sys.argv[2]
a={x["name"]:x["browser_download_url"] for x in rel.get("assets",[])}
sums=a.get("SHA256SUMS.txt","")
asset=next(((n,u) for n,u in sorted(a.items()) if n.endswith(want)),("",""))
print(rel.get("tag_name","")); print(sums); print(asset[1]); print(asset[0])
PY
)"
    tag="$(printf '%s\n' "$meta"|sed -n 1p)"; sums="$(printf '%s\n' "$meta"|sed -n 2p)"
    url="$(printf '%s\n' "$meta"|sed -n 3p)"; name="$(printf '%s\n' "$meta"|sed -n 4p)"
    if [ -n "$sums" ] && [ -n "$url" ]; then break; fi
    echo "attempt $attempt: $tag assets not complete yet"
  else
    echo "attempt $attempt: release API unreachable"
  fi
  if [ "$attempt" -gt "${GG_RELEASE_RETRIES:-12}" ]; then
    echo "FAIL release-verify: assets incomplete after $attempt attempts"; exit 1
  fi
  sleep "${GG_RELEASE_RETRY_SECS:-20}"
done
curl -fsSL --max-time 60 "$sums" -o "$tmp/SHA256SUMS.txt" || { echo "FAIL download sums"; exit 1; }
curl -fsSL --max-time 120 "$url" -o "$tmp/$name" || { echo "FAIL download asset"; exit 1; }
if (cd "$tmp" && grep " $name\$" SHA256SUMS.txt | sha256sum -c - >/dev/null); then
  echo "PASS release-verify: $tag $name matches SHA256SUMS.txt"
else
  echo "FAIL release-verify: $tag $name checksum mismatch"; exit 1
fi
