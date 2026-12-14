#!/usr/bin/env bash
# Grandgetta — apply the iOS theme to the running panel, three ways (auto-pick):
#   1. Fork hook: if the panel serves a custom-CSS path, drop files there.
#   2. nginx sub_filter: if nginx fronts the panel, inject <link>+<script>
#      (backs up config, nginx -t, auto-rollback on failure).
#   3. Manual: prints exact steps (never silently does nothing).
# Usage: bash scripts/apply-theme.sh [domain]
# Theme files expected in /usr/local/share/gak-panel/ui (install.sh puts them
# there) or ./ui next to this script's repo checkout.
set -uo pipefail
DOMAIN="${1:-${GAK_DOMAIN:-}}"
HERE="$(cd "$(dirname "$0")" && pwd)"
for cand in /usr/local/share/gak-panel/ui "$HERE/../ui" ./ui; do
  [ -f "$cand/gak-theme.css" ] && UI_DIR="$cand" && break
done
[ -n "${UI_DIR:-}" ] || { echo "gak-theme.css not found — run install.sh or from a checkout." >&2; exit 1; }
echo "Theme source: $UI_DIR"

# --- Way 1: fork custom-CSS hook -------------------------------------------
for hook in /usr/local/x-ui/bin/custom /etc/x-ui/custom /usr/local/share/x-ui/custom; do
  if [ -d "$hook" ]; then
    cp -a "$UI_DIR/gak-theme.css" "$UI_DIR/gak-i18n.js" "$hook/"
    echo "✅ Copied theme into fork hook dir: $hook"
    echo "   Restart panel if needed: systemctl restart x-ui"
    exit 0
  fi
done

# --- Way 2: nginx sub_filter injection --------------------------------------
if command -v nginx >/dev/null 2>&1 && [ -d /etc/nginx/conf.d ]; then
  WEBROOT=/var/www/gak-panel
  mkdir -p "$WEBROOT"
  cp -a "$UI_DIR/gak-theme.css" "$UI_DIR/gak-i18n.js" "$UI_DIR/subscription.html" "$WEBROOT/"
  PANEL_PORT=""
  [ -f /etc/x-ui/install-result.env ] && \
    PANEL_PORT="$(grep -E '^XUI_PANEL_PORT=' /etc/x-ui/install-result.env | cut -d= -f2 || true)"
  CONF=/etc/nginx/conf.d/gak-panel-theme.conf
  [ -f "$CONF" ] && cp -a "$CONF" "$CONF.bak.$(date +%F-%H%M%S)"
  cat > "$CONF" <<EOF
# Grandgetta theme injection — serves theme assets and injects them into the
# panel HTML. Panel itself stays on 127.0.0.1:${PANEL_PORT:-PANEL_PORT}.
# Agent: set server_name + TLS (certbot) and confirm the panel base path.
server {
    listen 80;
    server_name ${DOMAIN:-_};
    location /gak-ui/ { alias $WEBROOT/; expires 7d; }
    location / {
        proxy_pass http://127.0.0.1:${PANEL_PORT:-2053};
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header Accept-Encoding "";
        sub_filter_once on;
        sub_filter '</head>' '<link rel="stylesheet" href="/gak-ui/gak-theme.css"><script src="/gak-ui/gak-i18n.js"></script></head>';
    }
}
EOF
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx 2>/dev/null || nginx -s reload
    echo "✅ nginx theme injection live ($CONF). Assets: /gak-ui/"
    echo "   ⚠️ Agent: add TLS for ${DOMAIN:-your domain} (certbot) before sharing the panel URL."
    exit 0
  else
    echo "❌ nginx -t failed — rolling back $CONF" >&2
    LATEST_BAK="$(ls -t "$CONF".bak.* 2>/dev/null | head -1 || true)"
    [ -n "$LATEST_BAK" ] && cp -a "$LATEST_BAK" "$CONF" || rm -f "$CONF"
    nginx -t && systemctl reload nginx 2>/dev/null || true
    echo "Rolled back. Fix nginx config manually; theme files are in $WEBROOT." >&2
    exit 1
  fi
fi

# --- Way 3: manual -----------------------------------------------------------
cat <<EOF
No fork hook and no nginx found. Manual options (pick one):
  A) Install nginx, re-run this script:  apt install -y nginx && bash $0 ${DOMAIN}
  B) Use the Gak fork of 3x-ui (custom-CSS hook), then re-run this script.
  C) Preview only: open ui/preview.html — the panel keeps the stock look
     until A or B. (Say this plainly to the user; do not claim themed.)
Theme files: $UI_DIR/gak-theme.css + gak-i18n.js
EOF
exit 2
