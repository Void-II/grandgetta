#!/usr/bin/env bash
# Grandgetta v1 — one-command automated installer (fork-based on MHSanaei/3x-ui)
#
#   bash install.sh
#   GAK_DRY_RUN=1 bash install.sh          # print the full plan, change NOTHING
#   GAK_BRAND=Gak GAK_TOR_COUNTRY=us GAK_WARP=1 GAK_DOMAIN=example.com bash install.sh
#
# Env options (all optional):
#   GAK_BRAND        config/panel brand                 (default: Gak)
#   GAK_PROFILE      full | lite | nano | ultra-nano    (default: auto by RAM)
#   GAK_TOR_COUNTRY  Tor exit country, or "off"         (default: us)
#   GAK_TOR_STRICT   1 = hard-pin Tor country           (default: 0)
#   GAK_WARP         1 = Cloudflare WARP exit           (default: 0)
#   GAK_MTPROTO      1 = Telegram MTProto proxy (mtg)   (default: 1 in full)
#   GAK_DNS          1 = encrypted DNS service (dnsproxy: local + DoH/DoT)
#   GAK_DNS_PUBLIC   1 = ALSO open plain UDP/53 (open resolver — risky!)
#   GAK_DNS_ADBLOCK  1 = AdGuard blocklist on the DNS service
#   GAK_PROXY        1 = SOCKS5 + HTTP proxy inbounds (auth, via bootstrap)
#   GAK_PRIVACY      1 = Privacy profile: encrypted inbounds only (plain
#                    SOCKS/HTTP off), block HTTP/80 + plain DNS/53, No-Log
#                    (access off, aggregate stats, RAM logs + rotation)
#   GAK_WG           1 = WireGuard inbound (UDP; skipped honestly on NAT)
#   GAK_SOCKS_PORT / GAK_HTTP_PROXY_PORT   (default: 1080 / 2081)
#   GAK_DOMAIN       domain for HTTPS/CDN configs       (default: empty)
#   GAK_FORK_REPO    owner/repo of 3x-ui fork           (default: MHSanaei/3x-ui)
#   GAK_REPO         owner/repo of THIS repo (fetch scripts+ui when curl-piped)
#   GAK_BOOTSTRAP    1 = run bootstrap after install (Rust core default,
#                    Rust core only)
#   GAK_SKIP_PANEL   1 = tuning+exits only              (default: 0)
#   GAK_DRY_RUN      1 = plan only, no root, no changes (default: 0)
#
# Supported: Ubuntu/Debian (apt) ⭐, RHEL-family (dnf), Alpine (apk, best-effort).
# NAT servers (few forwarded TCP ports, no UDP) are detected and reported;
# Hysteria2/WireGuard are then skipped honestly instead of failing late.
set -euo pipefail

# Flags: --dry-run (plan only) | --help
for arg in "$@"; do
  case "$arg" in
    --dry-run) GAK_DRY_RUN=1 ;;
    --help|-h) sed -n '2,32p' "$0"; exit 0 ;;
    *) echo "Unknown argument: $arg (use --dry-run or --help)" >&2; exit 2 ;;
  esac
done

BRAND="${GAK_BRAND:-Gak}"
PROFILE="${GAK_PROFILE:-}"
if [ -z "$PROFILE" ]; then
  _ram="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
  if [ "$_ram" -gt 0 ] && [ "$_ram" -lt 384 ]; then PROFILE="ultra-nano";
  elif [ "$_ram" -gt 0 ] && [ "$_ram" -lt 768 ]; then PROFILE="nano"; else PROFILE="full"; fi
fi
case "$PROFILE" in ultra-nano|nano) TOR_COUNTRY="${GAK_TOR_COUNTRY:-off}"; export GAK_WORKERS="${GAK_WORKERS:-1}";; esac
TOR_COUNTRY="${GAK_TOR_COUNTRY:-$([ "$PROFILE" = ultra-nano ] || [ "$PROFILE" = nano ] && echo off || echo us)}"
TOR_STRICT="${GAK_TOR_STRICT:-0}"
WARP="${GAK_WARP:-0}"
MTPROTO="${GAK_MTPROTO:-$([ "$PROFILE" = full ] && echo 1 || echo 0)}"
DNS_SVC="${GAK_DNS:-$([ "$PROFILE" = full ] && echo 1 || echo 0)}"
DNS_PUBLIC="${GAK_DNS_PUBLIC:-0}"
DNS_ADBLOCK="${GAK_DNS_ADBLOCK:-0}"
PROXY="${GAK_PROXY:-1}"
PRIVACY="${GAK_PRIVACY:-0}"
if [ "$PRIVACY" = 1 ]; then PROXY=0; DNS_PUBLIC=0; fi
SOCKS_PORT="${GAK_SOCKS_PORT:-1080}"
HTTP_PROXY_PORT="${GAK_HTTP_PROXY_PORT:-2081}"
DOMAIN="${GAK_DOMAIN:-}"
FORK_REPO="${GAK_FORK_REPO:-MHSanaei/3x-ui}"
REPO="${GAK_REPO:-}"
BOOTSTRAP="${GAK_BOOTSTRAP:-1}"
SKIP_PANEL="${GAK_SKIP_PANEL:-0}"
DRY_RUN="${GAK_DRY_RUN:-0}"
SUMMARY="/root/gak-panel-summary.txt"
SHARE_DIR="/usr/local/share/gak-panel"

log()  { printf '\n\033[1;36m[Grandgetta]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[Grandgetta] WARN:\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[Grandgetta] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY_RUN" = 1 ]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

# ---------- 0. Preflight: detect everything, decide, report ----------
OS_ID="unknown"; OS_VER=""
if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  OS_ID="$(. /etc/os-release && echo "${ID:-unknown}")"
  OS_VER="$(. /etc/os-release && echo "${VERSION_ID:-}")"
fi
ARCH="$(uname -m)"
PKG="none"
command -v apt-get >/dev/null 2>&1 && PKG="apt"
[ "$PKG" = none ] && command -v dnf >/dev/null 2>&1 && PKG="dnf"
[ "$PKG" = none ] && command -v apk >/dev/null 2>&1 && PKG="apk"
RAM_MB="$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)"
DISK_GB="$(df -BG / 2>/dev/null | awk 'NR==2 {gsub("G","",$4); print $4}' || echo 0)"
HAS_SYSTEMD=0; command -v systemctl >/dev/null 2>&1 && HAS_SYSTEMD=1
UDP_OK="unknown"
# Heuristic only (agent verifies from outside): local UDP socket creation.
{ exec 3<>/dev/udp/127.0.0.1/9; } 2>/dev/null && UDP_OK="local-ok" || UDP_OK="blocked-locally"

log "Preflight — OS: ${OS_ID} ${OS_VER} | arch: ${ARCH} | pkg: ${PKG} | RAM: ${RAM_MB}MB | free disk: ${DISK_GB}GB | systemd: ${HAS_SYSTEMD} | UDP: ${UDP_OK}"
log "Plan — privacy=${PRIVACY} profile=${PROFILE} brand=${BRAND} tor=${TOR_COUNTRY} warp=${WARP} mtproto=${MTPROTO} dns=${DNS_SVC} proxy=${PROXY} domain=${DOMAIN:-none} panel=$([ "$SKIP_PANEL" = 1 ] && echo skip || echo "$FORK_REPO")"
case "$ARCH" in x86_64|aarch64|arm64) ;; *) warn "Arch ${ARCH}: upstream panel binaries may not exist — agent must verify before promising.";; esac
[ "$PKG" = none ] && die "No apt/dnf/apk found. Follow README.md manually with your agent for this distro."
[ "$RAM_MB" -gt 0 ] && [ "$RAM_MB" -lt 400 ] && warn "Very low RAM (${RAM_MB}MB): panel+Tor will be tight; swap will be added."
[ "$DISK_GB" -gt 0 ] && [ "$DISK_GB" -lt 2 ] && warn "Low free disk (${DISK_GB}GB): logs/backups need rotation (enabled below)."

if [ "$DRY_RUN" = 1 ]; then
  cat <<EOF
[dry-run] Would, in order:
  1. Install base packages via ${PKG} (curl jq ufw/firewalld fail2ban qrencode socat cron)
  2. NTP on; BBR+fq sysctl; 1GB swap if RAM<=1200MB and none exists
  3. Install 3x-ui from ${FORK_REPO} non-interactively (random port/path/creds/token)
  4. Tor client exit {${TOR_COUNTRY}} SOCKS 127.0.0.1:9050 (skip if off)
  5. WARP SOCKS 127.0.0.1:40000 (only if GAK_WARP=1; currently ${WARP})
  6. MTProto mtg FakeTLS service (currently ${MTPROTO})
  6b. Encrypted DNS service dnsproxy (currently ${DNS_SVC}; local 5353,
      DoH/DoT when a domain+cert exist, public UDP/53 only if GAK_DNS_PUBLIC=1)
  7. Firewall: SSH + 443 + 8443-8446 + 2053 + 8388 + SOCKS/HTTP proxy + panel
  8. Fetch/copy ui/ + scripts/ to ${SHARE_DIR}; log rotation; backup +
     checker (15m) + autoheal (5m) crons
  9. grandgetta bootstrap (Rust core): inbound matrix (privacy=${PRIVACY}: encrypted
     only, block 80/53, No-Log; else incl. SOCKS5/HTTP proxy ${PROXY})
 10. Write ${SUMMARY} (chmod 600) and print next steps
[dry-run] Nothing was changed.
EOF
  exit 0
fi
if [ "$(id -u)" -ne 0 ]; then
  log "No root detected — switching to no-root user-space install (high ports, no systemd required)."
  exec bash "$(cd "$(dirname "$0")" && pwd)/scripts/gak_user_mode.sh" install
fi

pkg_install() {
  case "$PKG" in
    apt) export DEBIAN_FRONTEND=noninteractive
         apt-get update -qq
         apt-get install -y -qq "$@" >/dev/null ;;
    dnf) dnf install -y -q "$@" >/dev/null ;;
    apk) apk add --no-cache -q "$@" ;;
  esac
}
svc() { # svc enable|restart|is-active <name>
  if [ "$HAS_SYSTEMD" = 1 ]; then systemctl "$1" "$2" >/dev/null 2>&1 || true
  elif command -v rc-service >/dev/null 2>&1; then
    case "$1" in enable) rc-update add "$2" default >/dev/null 2>&1 || true;;
                 restart) rc-service "$2" restart >/dev/null 2>&1 || true;;
                 is-active) rc-service "$2" status >/dev/null 2>&1;; esac
  fi
}

# ---------- 1. Base packages, NTP, swap ----------
log "1/9 Base packages + time sync…"
case "$PKG" in
  apt) pkg_install curl wget unzip socat cron ufw fail2ban qrencode jq ca-certificates gnupg ;;
  dnf) pkg_install curl wget unzip socat cronie firewalld fail2ban qrencode jq ca-certificates gnupg2 || \
       pkg_install curl wget unzip socat cronie jq ca-certificates ;;
  apk) pkg_install curl wget unzip socat dcron fail2ban qrencode jq ca-certificates gnupg || \
       pkg_install curl wget unzip socat jq ca-certificates ;;
esac
timedatectl set-ntp true 2>/dev/null || warn "NTP not enabled (container?) — Reality/TLS need a correct clock; check: date -u"
if [ "$RAM_MB" -le 1200 ] && ! swapon --show 2>/dev/null | grep -q .; then
  log "Low RAM (${RAM_MB}MB) — adding 1GB swap…"
  fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none
  chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile || warn "swap failed (container?) — continuing"
  grep -q '/swapfile' /etc/fstab 2>/dev/null || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# ---------- 2. Network tuning ----------
log "2/9 Network tuning (BBR + fq, buffers, conntrack)…"
mkdir -p /etc/sysctl.d
cat > /etc/sysctl.d/99-gak-panel.conf <<'EOF'
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.somaxconn = 4096
net.ipv4.ip_forward = 1
fs.file-max = 1048576
EOF
sysctl --system >/dev/null 2>&1 || true
[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)" = bbr ] \
  && log "BBR active." || warn "BBR not active (kernel/provider limit) — not a blocker."

# ---------- 3. Panel ----------
PANEL_PORT=""
if [ "$SKIP_PANEL" = 1 ]; then
  log "3/9 Skipping panel install (GAK_SKIP_PANEL=1)."
elif [ "$HAS_SYSTEMD" = 1 ] && systemctl is-active --quiet x-ui 2>/dev/null; then
  log "3/9 3x-ui already running — not reinstalling (credentials preserved)."
else
  log "3/9 Installing 3x-ui from ${FORK_REPO} (non-interactive, random credentials)…"
  TMP_INSTALL="$(mktemp /tmp/gak-3xui-install.XXXXXX.sh)"
  curl -fsSL "https://raw.githubusercontent.com/${FORK_REPO}/master/install.sh" -o "$TMP_INSTALL" \
    || die "Could not download the 3x-ui installer from ${FORK_REPO}."
  XUI_NONINTERACTIVE=1 bash "$TMP_INSTALL" || die "3x-ui installer failed — see output above. SSH untouched."
  rm -f "$TMP_INSTALL"
fi
[ -f /etc/x-ui/install-result.env ] && \
  PANEL_PORT="$(grep -E '^XUI_PANEL_PORT=' /etc/x-ui/install-result.env | cut -d= -f2 || true)"

# ---------- 4. Tor exit ----------
if [ "$TOR_COUNTRY" = off ]; then
  log "4/9 Tor exit disabled."
else
  log "4/9 Tor client exit (country: ${TOR_COUNTRY})…"
  pkg_install tor || warn "Tor package install failed — Tor config will be skipped by bootstrap."
  if command -v tor >/dev/null 2>&1; then
    mkdir -p /etc/tor
    cp -a /etc/tor/torrc "/etc/tor/torrc.bak.$(date +%F-%H%M%S)" 2>/dev/null || true
    cat > /etc/tor/torrc <<EOF
# Grandgetta — Tor CLIENT only (never a relay/exit node)
SocksPort 127.0.0.1:9050
ControlPort 127.0.0.1:9051
CookieAuthentication 1
ExitNodes {${TOR_COUNTRY}}
StrictNodes ${TOR_STRICT}
ClientOnly 1
EOF
    svc enable tor; svc restart tor
    log "Waiting for Tor bootstrap (max ~150s)…"
    for i in $(seq 1 30); do
      if curl -s --max-time 5 --socks5-hostname 127.0.0.1:9050 \
           https://check.torproject.org/api/ip 2>/dev/null | grep -q '"IsTor":true'; then
        log "Tor exit working. Exit IP: $(curl -s --max-time 10 --socks5-hostname 127.0.0.1:9050 https://api.ipify.org || echo '?')"
        break
      fi
      [ "$i" -eq 30 ] && warn "Tor not bootstrapped after 150s — may still come up; check logs."
      sleep 5
    done
  fi
fi

# ---------- 5. WARP exit (optional) ----------
if [ "$WARP" = 1 ]; then
  log "5/9 Cloudflare WARP (SOCKS proxy mode)…"
  if [ "$PKG" != apt ]; then
    warn "WARP auto-install is apt-only here; agent: install warp-cli for ${OS_ID} manually, SOCKS on 127.0.0.1:40000."
  else
    if ! command -v warp-cli >/dev/null 2>&1; then
      curl -fsSL https://pkg.cloudflareclient.com/pubkey.gpg \
        | gpg --yes --dearmor -o /usr/share/keyrings/cloudflare-warp-archive-keyring.gpg
      echo "deb [signed-by=/usr/share/keyrings/cloudflare-warp-archive-keyring.gpg] https://pkg.cloudflareclient.com/ $(lsb_release -cs) main" \
        > /etc/apt/sources.list.d/cloudflare-client.list
      apt-get update -qq && apt-get install -y -qq cloudflare-warp >/dev/null \
        || warn "WARP install failed — skipping WARP, everything else continues."
    fi
    if command -v warp-cli >/dev/null 2>&1; then
      warp-cli --accept-tos registration new >/dev/null 2>&1 || true
      warp-cli --accept-tos mode proxy >/dev/null 2>&1 || true
      warp-cli --accept-tos proxy port 40000 >/dev/null 2>&1 || true
      warp-cli --accept-tos connect >/dev/null 2>&1 || warn "WARP connect failed — check: warp-cli status"
      log "WARP SOCKS expected on 127.0.0.1:40000 — verify trace shows warp=on."
    fi
  fi
else
  log "5/9 WARP skipped (GAK_WARP=1 to enable)."
fi

# ---------- 6. MTProto proxy (mtg, FakeTLS) ----------
MTPROTO_SECRET_FILE="/etc/gak-panel/mtproto.env"
if [ "$MTPROTO" = 1 ] && [ "$HAS_SYSTEMD" = 1 ]; then
  log "6/9 Telegram MTProto proxy (mtg FakeTLS)…"
  mkdir -p /etc/gak-panel
  if [ ! -x /usr/local/bin/mtg ]; then
    case "$ARCH" in
      x86_64) MTG_ARCH="amd64";; aarch64|arm64) MTG_ARCH="arm64";; *) MTG_ARCH="" ;;
    esac
    if [ -n "$MTG_ARCH" ]; then
      MTG_URL="$(curl -fsSL https://api.github.com/repos/9seconds/mtg/releases/latest 2>/dev/null \
        | grep -oE "https://[^\"]*linux-${MTG_ARCH}[^\"]*\.tar\.gz" | head -1 || true)"
      if [ -n "$MTG_URL" ]; then
        TMPD="$(mktemp -d)"
        curl -fsSL "$MTG_URL" -o "$TMPD/mtg.tgz" && tar -xzf "$TMPD/mtg.tgz" -C "$TMPD" \
          && install -m 755 "$(find "$TMPD" -name mtg -type f | head -1)" /usr/local/bin/mtg \
          || warn "mtg download/extract failed — MTProto skipped, rest continues."
        rm -rf "$TMPD"
      else
        warn "Could not resolve mtg release asset — MTProto skipped (agent: install mtg manually)."
      fi
    else
      warn "No mtg binary for arch ${ARCH} — MTProto skipped."
    fi
  fi
  if [ -x /usr/local/bin/mtg ]; then
    if [ ! -f "$MTPROTO_SECRET_FILE" ]; then
      MTG_SECRET="$(/usr/local/bin/mtg generate-secret --hex "${DOMAIN:-www.microsoft.com}" 2>/dev/null || true)"
      [ -n "$MTG_SECRET" ] && printf 'MTG_SECRET=%s\nMTG_PORT=8446\n' "$MTG_SECRET" > "$MTPROTO_SECRET_FILE" \
        && chmod 600 "$MTPROTO_SECRET_FILE"
    fi
    if [ -f "$MTPROTO_SECRET_FILE" ]; then
      # shellcheck disable=SC1090
      . "$MTPROTO_SECRET_FILE"
      cat > /etc/systemd/system/gak-mtproto.service <<EOF
[Unit]
Description=Grandgetta MTProto proxy (mtg FakeTLS)
After=network-online.target
[Service]
ExecStart=/usr/local/bin/mtg simple-run 0.0.0.0:${MTG_PORT:-8446} ${MTG_SECRET}
Restart=always
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
[Install]
WantedBy=multi-user.target
EOF
      systemctl daemon-reload && svc enable gak-mtproto && svc restart gak-mtproto
      log "MTProto on port ${MTG_PORT:-8446}; secret in ${MTPROTO_SECRET_FILE} (root-only)."
    fi
  fi
else
  log "6/9 MTProto skipped (GAK_MTPROTO=${MTPROTO}, systemd=${HAS_SYSTEMD})."
fi


# ---------- 6b. Encrypted DNS (dnsproxy: local + DoH/DoT) ----------
# Default: localhost:5353 for the server/Xray (no DNS leak) and, when a
# domain with a cert exists, public DoH (/dns-query) + DoT (853).
# Plain public UDP/53 is an OPEN RESOLVER (amplification abuse) and is
# only opened when GAK_DNS_PUBLIC=1 is set deliberately.
if [ "$DNS_SVC" = 1 ] && [ "$HAS_SYSTEMD" = 1 ]; then
  log "6b/9 Encrypted DNS service (dnsproxy)…"
  mkdir -p /etc/gak-panel
  if [ ! -x /usr/local/bin/dnsproxy ]; then
    case "$ARCH" in
      x86_64) DNS_ARCH="amd64";; aarch64|arm64) DNS_ARCH="arm64";; *) DNS_ARCH="" ;;
    esac
    if [ -n "$DNS_ARCH" ]; then
      DNS_URL="$(curl -fsSL https://api.github.com/repos/AdguardTeam/dnsproxy/releases/latest 2>/dev/null \
        | grep -oE "https://[^\"]*linux-${DNS_ARCH}[^\"]*\.tar\.gz" | head -1 || true)"
      if [ -n "$DNS_URL" ]; then
        TMPD="$(mktemp -d)"
        curl -fsSL "$DNS_URL" -o "$TMPD/dnsproxy.tgz" && tar -xzf "$TMPD/dnsproxy.tgz" -C "$TMPD" \
          && install -m 755 "$(find "$TMPD" -name dnsproxy -type f | head -1)" /usr/local/bin/dnsproxy \
          || warn "dnsproxy download/extract failed — DNS service skipped, rest continues."
        rm -rf "$TMPD"
      else
        warn "Could not resolve dnsproxy release asset — DNS skipped (agent: install manually)."
      fi
    else
      warn "No dnsproxy binary for arch ${ARCH} — DNS service skipped."
    fi
  fi
  if [ -x /usr/local/bin/dnsproxy ]; then
    DNS_ARGS="-l 127.0.0.1 -p 5353 --cache --cache-size=8192"
    DNS_ARGS="$DNS_ARGS -u https://cloudflare-dns.com/dns-query -u https://dns.google/dns-query -u https://dns.quad9.net/dns-query"
    DNS_ARGS="$DNS_ARGS -b 1.1.1.1 -b 8.8.8.8"
    if [ "$DNS_PUBLIC" = 1 ]; then
      DNS_ARGS="$DNS_ARGS -l 0.0.0.0 -p 53 --ratelimit=50"
      warn "GAK_DNS_PUBLIC=1: plain DNS open on UDP/TCP 53 (open resolver). Monitor abuse; close it if the IP gets flagged."
    fi
    if [ -n "$DOMAIN" ] && [ -f "/etc/letsencrypt/live/${DOMAIN}/fullchain.pem" ]; then
      DNS_ARGS="$DNS_ARGS --https-port=8447 --tls-port=853"
      DNS_ARGS="$DNS_ARGS --tls-crt=/etc/letsencrypt/live/${DOMAIN}/fullchain.pem --tls-key=/etc/letsencrypt/live/${DOMAIN}/privkey.pem"
      log "DNS: DoT on ${DOMAIN}:853, DoH on https://${DOMAIN}:8447/dns-query (front 443 via nginx/CDN if wanted)."
    else
      log "DNS: local 127.0.0.1:5353 only (add a domain+cert for public DoH/DoT — README free domains)."
    fi
    [ "$DNS_ADBLOCK" = 1 ] && log "DNS adblock requested: add --bogus-nxdomain / hosts file per docs/fa/fa/dns-proxy-checker.md (list choice is yours)."
    cat > /etc/systemd/system/gak-dns.service <<EOF
[Unit]
Description=Grandgetta encrypted DNS (dnsproxy)
After=network-online.target
[Service]
ExecStart=/usr/local/bin/dnsproxy ${DNS_ARGS}
Restart=always
RestartSec=3
DynamicUser=yes
NoNewPrivileges=yes
AmbientCapabilities=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload && svc enable gak-dns && svc restart gak-dns
  fi
else
  log "6b/9 DNS service skipped (GAK_DNS=${DNS_SVC}, systemd=${HAS_SYSTEMD})."
fi

# ---------- 7. Firewall (SSH first) ----------
log "7/9 Firewall…"
SSH_PORT="$(ss -tlnp 2>/dev/null | grep -E 'sshd' | grep -oE ':[0-9]+' | head -1 | tr -d ':' || true)"
SSH_PORT="${SSH_PORT:-22}"
PORTS_TCP="443 8443 8444 8445 8446 2053 2083 2087 8388 ${SOCKS_PORT} ${HTTP_PROXY_PORT}"
[ -n "$DOMAIN" ] && PORTS_TCP="$PORTS_TCP 853 8447"
[ "$DNS_PUBLIC" = 1 ] && PORTS_TCP="$PORTS_TCP 53"
if command -v ufw >/dev/null 2>&1; then
  ufw allow "${SSH_PORT}/tcp" >/dev/null
  for p in $PORTS_TCP; do ufw allow "${p}/tcp" >/dev/null; done
  ufw allow 443/udp >/dev/null; ufw allow 8388/udp >/dev/null; ufw allow "${SOCKS_PORT}/udp" >/dev/null
  [ "$DNS_PUBLIC" = 1 ] && ufw allow 53/udp >/dev/null
  [ -n "$PANEL_PORT" ] && ufw allow "${PANEL_PORT}/tcp" >/dev/null
  ufw --force enable >/dev/null
  log "ufw on. SSH ${SSH_PORT} kept open — test a SECOND SSH session before closing this one."
elif command -v firewall-cmd >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="${SSH_PORT}/tcp" >/dev/null || true
  for p in $PORTS_TCP; do firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null || true; done
  firewall-cmd --permanent --add-port=443/udp >/dev/null || true
  [ -n "$PANEL_PORT" ] && firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null || true
  firewall-cmd --reload >/dev/null || true
  log "firewalld configured. SSH ${SSH_PORT} kept open — test a SECOND session."
else
  warn "No ufw/firewalld — agent must open ports manually: SSH ${SSH_PORT}, TCP ${PORTS_TCP}, panel ${PANEL_PORT:-?}, UDP 443."
fi
# fail2ban for SSH (best-effort, never blocks install)
if command -v fail2ban-client >/dev/null 2>&1; then
  mkdir -p /etc/fail2ban/jail.d
  cat > /etc/fail2ban/jail.d/gak-sshd.local <<EOF
[sshd]
enabled = true
port = ${SSH_PORT}
maxretry = 5
bantime = 1h
EOF
  svc enable fail2ban; svc restart fail2ban
fi

# ---------- 8. Theme + scripts + log rotation + backups ----------
log "8/9 Theme, scripts, log rotation…"
mkdir -p "$SHARE_DIR/ui" "$SHARE_DIR/scripts"
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)"
if [ -f "$SRC_DIR/ui/gak-theme.css" ]; then
  cp -a "$SRC_DIR/ui/." "$SHARE_DIR/ui/" 2>/dev/null || true
  cp -a "$SRC_DIR/scripts/." "$SHARE_DIR/scripts/" 2>/dev/null || true
  log "Copied ui/ + scripts/ from local checkout to ${SHARE_DIR}."
  # Rust core = default path for helpers (bootstrap/checker/agent/backup/...).
  # Use a prebuilt binary from the checkout, else build if cargo exists;
  if [ -x "$SRC_DIR/rust/target/release/grandgetta" ]; then
    cp "$SRC_DIR/rust/target/release/grandgetta" "$SHARE_DIR/grandgetta"
  elif [ -f "$SRC_DIR/rust/Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    mkdir -p "$SHARE_DIR/rust"
    cp -a "$SRC_DIR/rust/Cargo.toml" "$SRC_DIR/rust/src" "$SHARE_DIR/rust/" 2>/dev/null || true
    (cd "$SHARE_DIR/rust" && cargo build --release >/dev/null 2>&1 \
      && cp target/release/grandgetta "$SHARE_DIR/grandgetta") \
      || warn "Rust build failed — install cargo or provide a prebuilt grandgetta binary."
  fi
  if [ -x "$SHARE_DIR/grandgetta" ]; then
    chmod +x "$SHARE_DIR/grandgetta"
    ln -sf "$SHARE_DIR/grandgetta" /usr/local/bin/grandgetta 2>/dev/null || true
    log "Rust core installed: $("$SHARE_DIR/grandgetta" version 2>/dev/null || echo grandgetta)"
  else
    warn "No Rust binary (no prebuilt, no cargo) — helpers unavailable until cargo/prebuilt binary is provided."
  fi
elif [ -n "$REPO" ]; then
  for f in ui/gak-theme.css ui/gak-i18n.js ui/preview.html ui/subscription.html \
           scripts/gakctl.sh scripts/healthcheck.sh scripts/apply-theme.sh \
           scripts/autoheal.sh scripts/gak_user_mode.sh; do
    curl -fsSL "https://raw.githubusercontent.com/${REPO}/main/${f}" -o "${SHARE_DIR}/${f}" \
      || warn "Could not fetch ${f} from ${REPO}."
  done
  log "Fetched ui/ + scripts/ from ${REPO}."
else
  warn "No local ui/scripts and GAK_REPO unset — theme/bootstrap not copied. Set GAK_REPO=<owner>/gak-panel or run from a checkout."
fi
chmod +x "$SHARE_DIR/scripts/"*.sh 2>/dev/null || true
if [ -d /etc/logrotate.d ]; then
  cat > /etc/logrotate.d/gak-panel <<'EOF'
/var/log/x-ui/*.log /var/log/gak-panel/*.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
}
EOF
fi
# Weekly backup cron (panel DB + torrc + summary), keeps 4 weeks.
if [ -x "$SHARE_DIR/scripts/gakctl.sh" ]; then
  mkdir -p /var/log/gak-panel
  ( crontab -l 2>/dev/null | grep -vE 'gakctl.sh backup|grandgetta checker --self|autoheal.sh' || true
    echo "17 4 * * 1 bash $SHARE_DIR/scripts/gakctl.sh backup >/dev/null 2>&1 # gakctl.sh backup"
    if [ -x "$SHARE_DIR/grandgetta" ]; then
      echo "*/15 * * * * $SHARE_DIR/grandgetta checker --self --quiet >>/var/log/gak-panel/checker.log 2>&1 # gak checker"
    fi
    echo "*/5 * * * * bash $SHARE_DIR/scripts/autoheal.sh >>/var/log/gak-panel/autoheal.log 2>&1 # gak autoheal"
  ) | crontab - 2>/dev/null || warn "Could not install crons (no crontab?) — set them up manually."
fi

# ---------- 9. Bootstrap inbounds + summary ----------
log "9/9 Inbounds + summary…"
BOOT_RESULT="not run"
if [ "$BOOTSTRAP" = 1 ] && [ -x "$SHARE_DIR/grandgetta" ]; then
  BOOT_CMD=("$SHARE_DIR/grandgetta" bootstrap)
  if GAK_BRAND="$BRAND" GAK_TOR_COUNTRY="$TOR_COUNTRY" GAK_DOMAIN="$DOMAIN" GAK_WARP="$WARP" \
       GAK_PRIVACY="$PRIVACY" GAK_PROXY="$PROXY" GAK_SOCKS_PORT="$SOCKS_PORT" GAK_HTTP_PROXY_PORT="$HTTP_PROXY_PORT" \
       "${BOOT_CMD[@]}"; then
    BOOT_RESULT="done (see output above)"
  else
    BOOT_RESULT="FAILED — re-run: ${BOOT_CMD[*]}"
    warn "Bootstrap failed; panel/exits are installed. Fix per output and re-run (idempotent)."
  fi
elif [ "$BOOTSTRAP" = 1 ]; then
  BOOT_RESULT="skipped — Rust grandgetta binary not present (install cargo or provide a prebuilt binary)"
fi
SERVER_IP="$(curl -s --max-time 5 https://api.ipify.org || hostname -I 2>/dev/null | awk '{print $1}')"
{
  echo "=== ${BRAND} Panel — install summary ($(date -Is)) ==="
  echo "Server:           ${SERVER_IP} (${OS_ID} ${OS_VER}, ${ARCH}, RAM ${RAM_MB}MB)"
  echo "Panel port:       ${PANEL_PORT:-see: x-ui settings}"
  echo "Panel creds/API:  /etc/x-ui/install-result.env (root-only, never share in chat)"
  echo "Tor exit:         ${TOR_COUNTRY} via SOCKS 127.0.0.1:9050 (client only)"
  echo "WARP exit:        $([ "$WARP" = 1 ] && echo '127.0.0.1:40000' || echo off)"
  echo "MTProto:          $([ "$MTPROTO" = 1 ] && echo "port 8446, secret in ${MTPROTO_SECRET_FILE}" || echo off)"
  echo "DNS service:      $([ "$DNS_SVC" = 1 ] && echo "127.0.0.1:5353 (+DoH/DoT with domain; public53=${DNS_PUBLIC})" || echo off)"
  echo "App proxies:      $([ "$PROXY" = 1 ] && echo "SOCKS5 :${SOCKS_PORT} + HTTP :${HTTP_PROXY_PORT} (auth; creds in panel)" || echo off)"
  echo "Checker/autoheal: cron 15m/5m, logs /var/log/gak-panel/ — test: gakctl.sh check"
  echo "Domain:           ${DOMAIN:-none yet — README §5 free domains}"
  echo "Theme/scripts:    ${SHARE_DIR} (ui/gak-theme.css, scripts/gakctl.sh, healthcheck.sh)"
  echo "Bootstrap:        ${BOOT_RESULT}"
  echo ""
  echo "Next: verify README §8 checklist from a real client; deliver subscription"
  echo "+ MTProto links; apply theme (scripts/apply-theme.sh); keep old links alive."
} > "$SUMMARY"
chmod 600 "$SUMMARY"
cat "$SUMMARY"
log "Done. Credentials live in /etc/x-ui/install-result.env — open it yourself, never paste it in chat."
