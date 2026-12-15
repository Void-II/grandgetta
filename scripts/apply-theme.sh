#!/usr/bin/env bash
# Grandgetta — stock Sanaei UI (no custom theme).
#
# Panel UI decision (2026-12-15, Gak's order): use the ORIGINAL
# Sanaei 3x-ui panel UI exactly as shipped inside 3x-ui, until the
# final Grandgetta UI is designed. The previous custom theme layer
# was removed, so this script deliberately applies NOTHING: no CSS
# injection, no nginx sub_filter, no fork-hook files. It only
# reports the state and warns if an old injection is still around.
set -uo pipefail

echo "Grandgetta panel UI: original Sanaei 3x-ui UI (stock, unchanged)."
echo "No custom theme is applied — ui/gak-theme.css is intentionally empty."

# Warn (never silently delete) about leftovers from the old theme.
for leftover in /etc/nginx/conf.d/gak-panel-theme.conf \
                /usr/local/x-ui/bin/custom/gak-theme.css \
                /etc/x-ui/custom/gak-theme.css \
                /usr/local/share/x-ui/custom/gak-theme.css; do
  if [ -e "$leftover" ]; then
    echo "⚠️ Old theme leftover found: $leftover"
    echo "   Remove it (and reload nginx / restart x-ui) to get the pure stock Sanaei UI."
  fi
done

echo "✅ Nothing to apply. Open the 3x-ui panel — that is the Grandgetta panel UI for now."
exit 0
