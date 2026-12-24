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
#   GAK_FORK_REF     pinned 3x-ui release tag           (default: v3.12.0,
#                    installer sha256 baked in; a custom repo/ref needs
#                    GAK_3XUI_INSTALL_SHA256 or the install refuses)
#   GAK_REPO         owner/repo of THIS repo (fetch full tree when curl-piped)
#   GAK_REPO_REF     branch/tag for the curl-pipe tarball   (default: v1.0.9.7, latest stable, pinned)
#   GAK_REPO_SHA256 / GAK_3XUI_INSTALL_SHA256 / GAK_MTG_SHA256 /
#   GAK_DNSPROXY_SHA256   expected sha256 for downloads; mismatch = abort.
#                    Unset = warn unverified (release checksums.txt is
#                    still checked for mtg/dnsproxy when upstream has one)
#   GAK_INSTALL_RUST 1 = install cargo via package manager to build the
#                    Rust core when no prebuilt binary exists (default: 0)
#   GAK_BOOTSTRAP    1 = run bootstrap after install (Rust core default,
#                    Rust core only)
#   GAK_SKIP_PANEL   1 = tuning+exits only              (default: 0)
#   GAK_AUTO_UPDATE  1 = daily self-update cron 04:23 (default: 1;
#                    0 = manual only: grandgetta update check|apply)
#   GAK_DRY_RUN      1 = plan only, no root, no changes (default: 0)
#   GG_PORT          Altare/sandbox allocated public port: becomes the
#                    VPN (Reality) port; panel stays localhost+tunnel.
#                    No systemd running => sandbox mode auto-fallback
#                    (GAK_FORCE_FULL=1 overrides, GAK_HOST=node host)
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
FORK_REF="${GAK_FORK_REF:-v3.12.0}"
# Pinned + verified 2026-12-15: sha256 of install.sh at MHSanaei/3x-ui
# tag v3.12.0, fetched and hashed by us. Fresh installs need no env.
FORK_INSTALL_SHA256="74e7a67841e0390ca98bbcb91c1a931c2824eea0c8c4314214cdf8fafb787ec1"
if [ "$FORK_REPO" != "MHSanaei/3x-ui" ] || [ "$FORK_REF" != "v3.12.0" ]; then
  FORK_INSTALL_SHA256=""
fi
REPO="${GAK_REPO:-}"
# Pinned stable release by default, never the moving main branch.
REPO_REF="${GAK_REPO_REF:-v1.0.9.7}"
INSTALL_RUST="${GAK_INSTALL_RUST:-0}"
BOOTSTRAP="${GAK_BOOTSTRAP:-1}"
SKIP_PANEL="${GAK_SKIP_PANEL:-0}"
DRY_RUN="${GAK_DRY_RUN:-0}"
AUTO_UPDATE="${GAK_AUTO_UPDATE:-1}"
SUMMARY="/root/gak-panel-summary.txt"
SHARE_DIR="/usr/local/share/gak-panel"

log()  { printf '\n\033[1;36m[Grandgetta]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[Grandgetta] WARN:\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[Grandgetta] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }
run()  { if [ "$DRY_RUN" = 1 ]; then printf '  [dry-run] %s\n' "$*"; else "$@"; fi; }

# >>> ufw-rollback-functions (extracted by tests/ufw-rollback.sh)
# UFW setup with honest rollback: a rule is deleted on rollback
# ONLY if this install actually added it. Every rule is checked
# against `ufw show added` BEFORE `ufw allow` runs; a pre-existing
# rule (e.g. an admin's 443/tcp from before Grandgetta) is never
# tracked and therefore never deleted, even though `ufw allow` on
# it succeeds as a no-op. If pre-existence cannot be determined,
# the rule is also not tracked (fail-safe: leaving a rule we added
# is recoverable, deleting someone else's is not).
UFW_ADDED_BY_INSTALL=""
ufw_rule_present() { # rule (e.g. 443/tcp) -> 0 present, 1 absent, 2 unknown
  _urp_rule="$1"; _urp_port="${_urp_rule%/*}"
  _urp_added="$(ufw show added 2>/dev/null)" && _urp_rc=0 || _urp_rc=$?
  if [ "$_urp_rc" = 0 ]; then
    # Exact rule, or a bare-port rule (443 covers 443/tcp).
    if printf '%s\n' "$_urp_added" | grep -Eq "^ufw allow (${_urp_rule}|${_urp_port})([[:space:]]|$)"; then
      return 0
    fi
    return 1
  fi
  # `ufw show added` unavailable: `ufw status` can prove presence
  # but never absence (an inactive ufw lists no rules even when
  # added rules exist), so absence here is "unknown", not "absent".
  if ufw status 2>/dev/null | grep -Eq "^(${_urp_rule}|${_urp_port})([[:space:]]| \(v6\))[[:space:]]+ALLOW"; then
    return 0
  fi
  return 2
}
ufw_allow_tracked() { # rule -> exit status of `ufw allow`
  _uat_rule="$1"; _uat_present=0
  ufw_rule_present "$_uat_rule" || _uat_present=$?
  ufw allow "$_uat_rule" >/dev/null 2>&1 || return 1
  case "$_uat_present" in
    0) ;; # pre-existing: never rolled back
    1) case " $UFW_ADDED_BY_INSTALL " in
         *" $_uat_rule "*) ;; # already tracked (duplicate port)
         *) UFW_ADDED_BY_INSTALL="$UFW_ADDED_BY_INSTALL $_uat_rule" ;;
       esac ;;
    *) warn "could not determine whether ufw rule $_uat_rule pre-existed — rollback will NOT delete it" ;;
  esac
  return 0
}
ufw_rollback_added() { # delete only rules this install added
  for _ura_rule in $UFW_ADDED_BY_INSTALL; do
    ufw delete allow "$_ura_rule" >/dev/null 2>&1 || true
  done
  UFW_ADDED_BY_INSTALL=""
}
ufw_configure() { # ssh_ports ports_tcp ports_udp panel_port
  UFW_ADDED_BY_INSTALL=""
  # SSH rules first and mandatory: if any SSH allow fails, abort
  # BEFORE enabling the firewall (never lock the admin out),
  # rolling back only the rules this install added.
  for _uc_p in $1; do
    if ! ufw_allow_tracked "${_uc_p}/tcp"; then
      warn "ufw allow SSH ${_uc_p}/tcp failed — NOT enabling firewall, rolling back rules added by this install"
      ufw_rollback_added
      die "ufw allow SSH ${_uc_p}/tcp failed — NOT enabling firewall"
    fi
  done
  for _uc_p in $2; do ufw_allow_tracked "${_uc_p}/tcp" || warn "ufw allow ${_uc_p}/tcp failed"; done
  for _uc_p in $3; do ufw_allow_tracked "${_uc_p}/udp" || warn "ufw allow ${_uc_p}/udp failed"; done
  if [ -n "$4" ]; then ufw_allow_tracked "$4/tcp" || warn "ufw allow panel $4/tcp failed"; fi
  if ufw --force enable >/dev/null 2>&1; then
    log "ufw on. SSH ports $1 kept open — test a SECOND SSH session before closing this one."
    return 0
  fi
  warn "ufw enable FAILED — rolling back only rules added by this install (pre-existing rules kept)"
  ufw_rollback_added
  return 1
}
# <<< ufw-rollback-functions

# Download integrity: a pinned sha256 (env) is enforced hard; without one
# we warn loudly instead of silently trusting the network. Release
# assets additionally check upstream checksums.txt when it exists.
verify_sha256() { # file expected label
  if [ -z "$2" ]; then if [ "${GAK_ALLOW_UNVERIFIED:-0}" = 1 ]; then warn "$3 downloaded WITHOUT a pinned sha256 (GAK_ALLOW_UNVERIFIED=1)."; return 0; fi; die "$3 has no pinned sha256 — refusing unverified download (set the GAK_*_SHA256 env, or GAK_ALLOW_UNVERIFIED=1 at your own risk)."; fi
  if ! command -v sha256sum >/dev/null 2>&1; then die "sha256sum missing — cannot verify $3."; fi
  _got="$(sha256sum "$1" | awk '{print $1}')"
  [ "$_got" = "$2" ] || die "$3 sha256 mismatch (expected $2, got $_got) — refusing to use it."
  log "$3 sha256 verified."
}
verify_release_asset() { # file url env_expected label
  if [ -n "$3" ]; then verify_sha256 "$1" "$3" "$4"; return 0; fi
  _base="$(basename "$2")"; _dir="$(dirname "$2")"
  for _sum_name in SHA256SUMS.txt checksums.txt sha256sums.txt SHA256SUMS; do
    if { command -v curl >/dev/null 2>&1 && curl -fsSL --max-time 15 "${_dir}/${_sum_name}" -o "$1.sums" 2>/dev/null; } \
       || { command -v wget >/dev/null 2>&1 && wget -q -T 15 -O "$1.sums" "${_dir}/${_sum_name}" 2>/dev/null; }; then
      _expected="$(grep -E "[[:space:]]\*?${_base}$" "$1.sums" | awk '{print $1}' | head -1 || true)"
      rm -f "$1.sums"
      if [ -n "$_expected" ]; then verify_sha256 "$1" "$_expected" "$4 (upstream ${_sum_name})"; return 0; fi
    fi
  done
  if [ "${GAK_ALLOW_UNVERIFIED:-0}" = 1 ]; then warn "$4 downloaded without checksum (GAK_ALLOW_UNVERIFIED=1)."; return 0; fi
  die "$4 has no upstream checksum — refusing unverified download (pin GAK_*_SHA256, or GAK_ALLOW_UNVERIFIED=1 at your own risk)."
}



# Authenticity beyond SHA256: SHA256SUMS.txt ships in the same release
# as the assets, so matching it proves integrity, not origin. Origin
# is the GitHub build-provenance attestation (Sigstore) generated by
# the release workflow. If the gh CLI is present, verification is
# mandatory and failure refuses the download; without gh we warn
# loudly (weak servers rarely have gh) unless
# GAK_REQUIRE_ATTESTATION=1, which makes a missing gh a hard failure.
verify_attestation() { # file repo label
  if command -v gh >/dev/null 2>&1; then
    _att_out="$(gh attestation verify "$1" --repo "$2" 2>&1)" && _att_rc=0 || _att_rc=$?
    if [ "$_att_rc" = 0 ]; then
      log "$3 attestation verified (build provenance, $2)."
    elif printf '%s' "$_att_out" | grep -qiE 'gh auth login|GH_TOKEN|authentication'; then
      # gh present but not logged in cannot verify at all; that is
      # "unavailable", not a failed attestation.
      if [ "${GAK_REQUIRE_ATTESTATION:-0}" = 1 ]; then
        die "GAK_REQUIRE_ATTESTATION=1 but gh is not authenticated — cannot verify $3 authenticity."
      fi
      warn "$3: gh present but not authenticated, attestation NOT checked (SHA256 only). Run gh auth login or set GAK_REQUIRE_ATTESTATION=1 to enforce origin verification."
    else
      die "$3 attestation verification FAILED for $2 — refusing to use it."
    fi
  elif [ "${GAK_REQUIRE_ATTESTATION:-0}" = 1 ]; then
    die "GAK_REQUIRE_ATTESTATION=1 but gh CLI not found — cannot verify $3 authenticity."
  else
    warn "$3: gh CLI not found, attestation NOT checked (SHA256 only). Install gh or set GAK_REQUIRE_ATTESTATION=1 to enforce origin verification."
  fi
}
# Cross-check MANIFEST.json against SHA256SUMS.txt and the requested
# version: the manifest must be listed in the sums, name this exact
# version, and list the source asset. A sums/manifest disagreement
# means a tampered or mismatched release — refuse.
verify_manifest() { # repo ref ver asset dest_dir
  _m_url="https://github.com/$1/releases/download/$2/MANIFEST.json"
  _m_file="$5/MANIFEST.json"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL "$_m_url" -o "$_m_file" || die "MANIFEST.json unavailable for $1@$2 — refusing unverified source."
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$_m_file" "$_m_url" || die "MANIFEST.json unavailable for $1@$2 — refusing unverified source."
  else die "curl or wget is required."; fi
  verify_release_asset "$_m_file" "$_m_url" "" "Grandgetta MANIFEST.json ($1@$2)"
  grep -qF '"name": "grandgetta"' "$_m_file" || die "MANIFEST.json name mismatch — refusing."
  grep -qF "\"version\": \"$3\"" "$_m_file" || die "MANIFEST.json version != $3 — refusing mismatched release."
  grep -qF "\"name\": \"$4\"" "$_m_file" || die "MANIFEST.json does not list $4 — refusing."
  log "MANIFEST.json cross-checked (name/version/$4 listed, sha256 in SHA256SUMS.txt)."
  verify_attestation "$_m_file" "$1" "Grandgetta MANIFEST.json ($1@$2)"
}

# Fetch the Grandgetta source tree tarball, checksum-mandatory:
# release tags use the attested release asset grandgetta-<ver>-source.tar.gz
# verified against the release SHA256SUMS.txt; branch refs require a
# pinned GAK_REPO_SHA256 (or explicit GAK_ALLOW_UNVERIFIED=1).
fetch_repo_tarball() { # repo dest
  case "$REPO_REF" in
    v[0-9]*.[0-9]*.[0-9]*)
      _ver="${REPO_REF#v}"; _asset="grandgetta-${_ver}-source.tar.gz"
      _url="https://github.com/$1/releases/download/${REPO_REF}/${_asset}"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$_url" -o "$2" || die "Could not download ${_asset} from $1@${REPO_REF}."
      elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$_url" || die "Could not download ${_asset} from $1@${REPO_REF}."
      else die "curl or wget is required."; fi
      verify_release_asset "$2" "$_url" "${GAK_REPO_SHA256:-}" "Grandgetta source tarball ($1@${REPO_REF})"
      verify_manifest "$1" "$REPO_REF" "$_ver" "$_asset" "$(dirname "$2")"
      verify_attestation "$2" "$1" "Grandgetta source tarball ($1@${REPO_REF})"
      ;;
    *)
      _url="https://codeload.github.com/$1/tar.gz/refs/heads/${REPO_REF}"
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$_url" -o "$2" || die "Could not download the repo tarball from $1@${REPO_REF}."
      elif command -v wget >/dev/null 2>&1; then
        wget -qO "$2" "$_url" || die "Could not download the repo tarball from $1@${REPO_REF}."
      else die "curl or wget is required."; fi
      verify_sha256 "$2" "${GAK_REPO_SHA256:-}" "Grandgetta repo tarball ($1@${REPO_REF})"
      ;;
  esac
}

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
# systemd must be RUNNING, not just installed: Altare/proot sandboxes
# ship the systemctl binary with no init behind it, and treating that
# as systemd made the full install die mid-way. GAK_SYSTEMD_RUNNING
# (0|1) overrides detection for tests and unusual hosts.
HAS_SYSTEMD=0
if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
  case "$(systemctl is-system-running 2>/dev/null || true)" in
    running|degraded|starting|initializing|maintenance) HAS_SYSTEMD=1 ;;
  esac
fi
case "${GAK_SYSTEMD_RUNNING:-}" in 0|1) HAS_SYSTEMD="$GAK_SYSTEMD_RUNNING" ;; esac
# Sandbox fallback: root but no init system (Altare proot, containers)
# and no OpenRC either -> user-space/sandbox mode automatically.
# GAK_FORCE_FULL=1 keeps the full path; GG_PORT/GAK_ALLOCATED_PORT is
# the ONE public allocation port and becomes the VPN (Reality) port,
# while the panel stays on localhost for the SSH tunnel.
SANDBOX_FALLBACK=0
if [ "$HAS_SYSTEMD" = 0 ] && ! command -v rc-service >/dev/null 2>&1 \
   && [ "${GAK_FORCE_FULL:-0}" != 1 ]; then
  SANDBOX_FALLBACK=1
fi
ALLOCATED_PORT="${GG_PORT:-${GAK_ALLOCATED_PORT:-}}"
case "$ALLOCATED_PORT" in ''|*[!0-9]*) ALLOCATED_PORT="" ;; esac
if [ -n "$ALLOCATED_PORT" ]; then
  export GAK_REALITY_PORT="$ALLOCATED_PORT"
fi
export GAK_SANDBOX="$SANDBOX_FALLBACK"
UDP_OK="unknown"
# Heuristic only (agent verifies from outside): local UDP socket creation.
{ exec 3<>/dev/udp/127.0.0.1/9; } 2>/dev/null && UDP_OK="local-ok" || UDP_OK="blocked-locally"

log "Preflight — OS: ${OS_ID} ${OS_VER} | arch: ${ARCH} | pkg: ${PKG} | RAM: ${RAM_MB}MB | free disk: ${DISK_GB}GB | systemd: ${HAS_SYSTEMD} | UDP: ${UDP_OK}"
log "Plan — privacy=${PRIVACY} profile=${PROFILE} brand=${BRAND} tor=${TOR_COUNTRY} warp=${WARP} mtproto=${MTPROTO} dns=${DNS_SVC} proxy=${PROXY} domain=${DOMAIN:-none} panel=$([ "$SKIP_PANEL" = 1 ] && echo skip || echo "$FORK_REPO")"
case "$ARCH" in x86_64|aarch64|arm64) ;; *) warn "Arch ${ARCH}: upstream panel binaries may not exist — agent must verify before promising.";; esac
# No-root switch comes BEFORE the package-manager check: a free server
# without root often has no apt/dnf/apk access either, and the user-space
# install needs none of them. Dry-run stays a plan-only report.
if { [ "$(id -u)" -ne 0 ] || [ "$SANDBOX_FALLBACK" = 1 ]; } && [ "$DRY_RUN" != 1 ]; then
  if [ "$(id -u)" -ne 0 ]; then
    log "No root detected — switching to no-root user-space install (high ports, no systemd required)."
  else
    log "No systemd running (sandbox/proot, e.g. Altare) — auto fallback to sandbox mode: direct run, pidfile supervisor, panel on localhost (SSH tunnel), VPN on the allocated port${ALLOCATED_PORT:+ $ALLOCATED_PORT}."
    [ -z "$ALLOCATED_PORT" ] && warn "No GG_PORT given: add an allocation in the provider console (Network) and re-run with GG_PORT=<allocated-port> GAK_HOST=<node-host>, or the VPN config will not be reachable from outside even though sing-box runs."
  fi
  _self_dir="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)"
  if [ -f "$_self_dir/scripts/gak_user_mode.sh" ]; then
    exec bash "$_self_dir/scripts/gak_user_mode.sh" install
  fi
  # curl-pipe install: only install.sh arrived, so fetch the full repo
  # tarball into a directory under HOME (kept, not /tmp: the keepalive
  # cron points at its scripts/gak_user_mode.sh) and run its installer.
  _noroot_repo="${REPO:-tastk90/grandgetta}"
  case "$_noroot_repo" in
    */*/*|*[!A-Za-z0-9_./-]*|'') die "GAK_REPO must be owner/repo (got: ${_noroot_repo})." ;;
  esac
  command -v tar >/dev/null 2>&1 || die "tar is required for the no-root curl-pipe install."
  _noroot_tmp="$(mktemp -d "${HOME:-/tmp}/.grandgetta-install.XXXXXX")" \
    || die "Could not create a temp directory under ${HOME:-/tmp}."
  log "Fetching ${_noroot_repo}@${REPO_REF} into ${_noroot_tmp} …"
  fetch_repo_tarball "$_noroot_repo" "$_noroot_tmp/repo.tgz"
  # Reject unsafe archive paths/symlinks before extraction.
  if tar -tzf "$_noroot_tmp/repo.tgz" | grep -Eq '(^/|(^|/)\.\.(/|$))'; then
    die "Repo tarball contains unsafe paths — refusing to extract."
  fi
  if tar -tvzf "$_noroot_tmp/repo.tgz" | grep -Eq '^[lh]'; then
    die "Repo tarball contains links — refusing to extract."
  fi
  tar -xzf "$_noroot_tmp/repo.tgz" -C "$_noroot_tmp" \
    || die "Could not extract the repo tarball from ${_noroot_repo}."
  _noroot_src="$(find "$_noroot_tmp" -mindepth 1 -maxdepth 1 -type d | head -1)"
  [ -n "$_noroot_src" ] && [ -f "$_noroot_src/scripts/gak_user_mode.sh" ] \
    || die "Repo tarball from ${_noroot_repo} did not contain scripts/gak_user_mode.sh."
  exec bash "$_noroot_src/scripts/gak_user_mode.sh" install
fi
[ "$PKG" = none ] && die "No apt/dnf/apk found. Follow README.md manually with your agent for this distro."
[ "$RAM_MB" -gt 0 ] && [ "$RAM_MB" -lt 400 ] && warn "Very low RAM (${RAM_MB}MB): panel+Tor will be tight; swap will be added."
[ "$DISK_GB" -gt 0 ] && [ "$DISK_GB" -lt 2 ] && warn "Low free disk (${DISK_GB}GB): logs/backups need rotation (enabled below)."

if [ "$DRY_RUN" = 1 ] && [ "$SANDBOX_FALLBACK" = 1 ]; then
  cat <<EOF
[dry-run] Sandbox mode (no systemd running): would auto-fallback to
user-space install — panel on 127.0.0.1:${GAK_PANEL_PORT:-12053} (SSH
tunnel), sing-box Reality on ${ALLOCATED_PORT:-18443 (set GG_PORT=<allocated-port> for Altare)},
pidfile supervisor, auto-start after install. Nothing was changed.
EOF
  exit 0
fi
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
  7. Firewall: SSH + ONLY the enabled services' ports (core 443/8443/
     2053/8388; Tor/WARP/MTProto/CDN/proxy/DNS ports only when enabled)
  8. Fetch/copy ui/ + scripts/ + docs/ + assets/ + config/ to
     ${SHARE_DIR} (curl-pipe: full repo tarball incl. Rust source,
     sha256-verified when pinned); log rotation; backup +
     checker (15m) + autoheal (5m) + daily auto-update (04:23,
     GAK_AUTO_UPDATE=${AUTO_UPDATE:-1}) crons
  9. grandgetta bootstrap (Rust core): inbound matrix (privacy=${PRIVACY}: encrypted
     only, block 80/53, No-Log; else incl. SOCKS5/HTTP proxy ${PROXY})
 10. Write ${SUMMARY} (chmod 600) and print next steps
[dry-run] Nothing was changed.
EOF
  exit 0
fi

# One installer at a time: two concurrent installs interleave file
# copies, service restarts and crontab rewrites.
if command -v flock >/dev/null 2>&1; then
  exec 9>/var/lock/grandgetta-install.lock
  flock -n 9 || die "another Grandgetta install is already running"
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
  # Never hide a required service failure: warn loudly with the
  # command to inspect. is-active keeps its real exit status.
  if [ "$HAS_SYSTEMD" = 1 ]; then
    if [ "$1" = is-active ]; then systemctl is-active --quiet "$2"; return $?; fi
    systemctl "$1" "$2" >/dev/null 2>&1 || warn "service $1 $2 FAILED — check: systemctl status $2"
  elif command -v rc-service >/dev/null 2>&1; then
    case "$1" in enable) rc-update add "$2" default >/dev/null 2>&1 || warn "rc-update add $2 FAILED";;
                 restart) rc-service "$2" restart >/dev/null 2>&1 || warn "rc-service $2 restart FAILED";;
                 is-active) rc-service "$2" status >/dev/null 2>&1; return $?;; esac
  else
    warn "no service manager found — $1 $2 not performed"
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
  if [ -e /swapfile ]; then
    warn "/swapfile already exists but is not active swap — leaving it untouched (not overwriting admin files)"
  elif { fallocate -l 1G /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count=1024 status=none; } \
       && chmod 600 /swapfile && mkswap /swapfile >/dev/null && swapon /swapfile; then
    # fstab only AFTER swap actually works.
    grep -q '/swapfile' /etc/fstab 2>/dev/null || echo '/swapfile none swap sw 0 0' >> /etc/fstab
    log "Swap active and recorded in /etc/fstab."
  else
    warn "swap setup failed (container?) — continuing WITHOUT fstab entry"
    rm -f /swapfile
  fi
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
fs.file-max = 1048576
EOF
# System-wide forwarding only when a feature needs it (WireGuard /
# WARP); a proxy panel alone must not turn the host into a router.
if [ "${GAK_WG:-0}" = 1 ] || [ "$WARP" = 1 ]; then
  echo 'net.ipv4.ip_forward = 1' >> /etc/sysctl.d/99-gak-panel.conf
  log "ip_forward enabled (WireGuard/WARP requested)."
fi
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
  curl -fsSL "https://raw.githubusercontent.com/${FORK_REPO}/${FORK_REF}/install.sh" -o "$TMP_INSTALL" \
    || die "Could not download the 3x-ui installer from ${FORK_REPO}."
  verify_sha256 "$TMP_INSTALL" "${GAK_3XUI_INSTALL_SHA256:-$FORK_INSTALL_SHA256}" "3x-ui installer (${FORK_REPO}@${FORK_REF})"
  # Atomic: upstream deletes the previous x-ui BEFORE extracting its
  # release archive, so a failed extract left no panel at all. Snapshot
  # the previous install first and restore it on any failure; the
  # snapshot is dropped only after the new binary is verified present.
  XUI_ROOTS="${GAK_XUI_ROOTS:-/usr/local/x-ui:/etc/x-ui}"
  XUI_SNAP="$(mktemp -d "${GAK_XUI_SNAP_DIR:-/var/tmp}/gak-xui-snap.XXXXXX")" \
    || die "Could not create x-ui snapshot directory."
  _i=0
  for _root in $(printf '%s' "$XUI_ROOTS" | tr ':' ' '); do
    case "$_root" in /*) ;; *) die "GAK_XUI_ROOTS must be absolute paths.";; esac
    [ "$_root" = / ] && die "GAK_XUI_ROOTS must not contain /."
    _i=$((_i+1))
    if [ -e "$_root" ]; then
      cp -a "$_root" "$XUI_SNAP/$_i" || die "Could not snapshot $_root — previous install untouched, aborting."
      echo "$_root" > "$XUI_SNAP/$_i.path"
    fi
  done
  _xui_restore() {
    _j=0
    for _root in $(printf '%s' "$XUI_ROOTS" | tr ':' ' '); do
      _j=$((_j+1))
      if [ -e "$XUI_SNAP/$_j" ]; then
        rm -rf "$_root" && cp -a "$XUI_SNAP/$_j" "$_root" \
          && log "Restored previous $_root from snapshot."
      fi
    done
  }
  if ! XUI_NONINTERACTIVE=1 bash "$TMP_INSTALL"; then
    _xui_restore; rm -rf "$XUI_SNAP" "$TMP_INSTALL"
    die "3x-ui installer failed — previous installation restored from snapshot. SSH untouched."
  fi
  _xui_bin="${XUI_ROOTS%%:*}/x-ui"
  if [ ! -x "$_xui_bin" ]; then
    _xui_restore; rm -rf "$XUI_SNAP" "$TMP_INSTALL"
    die "3x-ui archive extract produced no $_xui_bin — previous installation restored from snapshot."
  fi
  rm -rf "$XUI_SNAP" "$TMP_INSTALL"
  log "3x-ui installed and binary verified; snapshot dropped."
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
        curl -fsSL "$MTG_URL" -o "$TMPD/mtg.tgz" \
          && verify_release_asset "$TMPD/mtg.tgz" "$MTG_URL" "${GAK_MTG_SHA256:-}" "mtg" \
          && tar -xzf "$TMPD/mtg.tgz" -C "$TMPD" \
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
Restart=on-failure
RestartSec=5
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
        curl -fsSL "$DNS_URL" -o "$TMPD/dnsproxy.tgz" \
          && verify_release_asset "$TMPD/dnsproxy.tgz" "$DNS_URL" "${GAK_DNSPROXY_SHA256:-}" "dnsproxy" \
          && tar -xzf "$TMPD/dnsproxy.tgz" -C "$TMPD" \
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
Restart=on-failure
RestartSec=5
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
# ALL sshd listening ports (admins often run several); opening only
# the first could lock out the others when the firewall enables.
SSH_PORTS="$(ss -tlnp 2>/dev/null | grep -E 'sshd' | grep -oE ':[0-9]+' | tr -d ':' | sort -un | tr '\n' ' ' || true)"
SSH_PORTS="${SSH_PORTS:-22}"
SSH_PORT="$(echo $SSH_PORTS | awk '{print $1}')"
# Only open ports for services that are actually enabled. Opening the
# full matrix unconditionally exposed Tor/WARP/MTProto/CDN/proxy ports
# on installs where those services do not exist.
PORTS_TCP="443 8443 2053 8388"
PORTS_UDP="443 8388"
[ "$TOR_COUNTRY" != off ] && PORTS_TCP="$PORTS_TCP 8444"
[ "$WARP" = 1 ] && PORTS_TCP="$PORTS_TCP 8445"
[ "$MTPROTO" = 1 ] && PORTS_TCP="$PORTS_TCP 8446"
if [ -n "$DOMAIN" ]; then
  PORTS_TCP="$PORTS_TCP 2083 2087"
  [ "$DNS_SVC" = 1 ] && PORTS_TCP="$PORTS_TCP 853 8447"
fi
if [ "$PROXY" = 1 ] && [ "$PRIVACY" != 1 ]; then
  PORTS_TCP="$PORTS_TCP ${SOCKS_PORT} ${HTTP_PROXY_PORT}"
  PORTS_UDP="$PORTS_UDP ${SOCKS_PORT}"
fi
[ "${GAK_WG:-0}" = 1 ] && PORTS_UDP="$PORTS_UDP ${GAK_WG_PORT:-51820}"
if [ "$DNS_PUBLIC" = 1 ]; then PORTS_TCP="$PORTS_TCP 53"; PORTS_UDP="$PORTS_UDP 53"; fi
if command -v ufw >/dev/null 2>&1; then
  # SSH-first, mandatory-SSH, and rollback of only the rules this
  # install added (pre-existing rules survive) live in
  # ufw_configure above. Enable failure stays non-fatal, as before:
  # our rules are rolled back and the install continues.
  ufw_configure "$SSH_PORTS" "$PORTS_TCP" "$PORTS_UDP" "$PANEL_PORT" || true
elif command -v firewall-cmd >/dev/null 2>&1; then
  for p in $SSH_PORTS; do firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || die "firewalld add SSH ${p}/tcp failed — aborting firewall step"; done
  for p in $PORTS_TCP; do firewall-cmd --permanent --add-port="${p}/tcp" >/dev/null 2>&1 || warn "firewalld add ${p}/tcp failed"; done
  for p in $PORTS_UDP; do firewall-cmd --permanent --add-port="${p}/udp" >/dev/null 2>&1 || warn "firewalld add ${p}/udp failed"; done
  if [ -n "$PANEL_PORT" ]; then firewall-cmd --permanent --add-port="${PANEL_PORT}/tcp" >/dev/null 2>&1 || warn "firewalld add panel ${PANEL_PORT}/tcp failed"; fi
  firewall-cmd --reload >/dev/null 2>&1 || warn "firewalld reload FAILED"
  log "firewalld configured. SSH ports ${SSH_PORTS} kept open — test a SECOND session."
else
  warn "No ufw/firewalld — agent must open ports manually: SSH ${SSH_PORT}, TCP ${PORTS_TCP}, panel ${PANEL_PORT:-?}, UDP ${PORTS_UDP}."
fi
# fail2ban for SSH (best-effort, never blocks install)
if command -v fail2ban-client >/dev/null 2>&1; then
  mkdir -p /etc/fail2ban/jail.d
  cat > /etc/fail2ban/jail.d/gak-sshd.local <<EOF
[sshd]
enabled = true
port = ${SSH_PORTS}
maxretry = 5
bantime = 1h
EOF
  svc enable fail2ban; svc restart fail2ban
fi

# ---------- 8. UI (stock Sanaei) + scripts + docs/assets + log rotation + backups ----------
log "8/9 UI (original Sanaei 3x-ui UI, no custom theme), scripts, docs, assets, log rotation…"
mkdir -p "$SHARE_DIR/ui" "$SHARE_DIR/scripts" "$SHARE_DIR/docs" "$SHARE_DIR/assets" "$SHARE_DIR/config"
SRC_DIR="$(cd "$(dirname "$0")" 2>/dev/null && pwd || echo .)"
# Copy the WHOLE product, not just ui+scripts: the standalone status
# pages live in ui/, the intro page in docs/index.html, and config/
# holds the Tor templates — omitting them broke the panel. The panel
# UI itself is the original Sanaei 3x-ui UI; no theme is applied.
copy_tree() { # src_dir
  for d in ui scripts docs assets config; do
    if [ -d "$1/$d" ]; then
      mkdir -p "$SHARE_DIR/$d"
      cp -a "$1/$d/." "$SHARE_DIR/$d/" || die "Could not copy $d/ from $1 — partial install, aborting (re-run to retry)."
    fi
  done
  for f in README.md README.fa_IR.md README.en.md README.ru_RU.md \
           LICENSE.md LICENSE.fa.md CHANGELOG.md CHANGELOG.fa.md \
           CONTRIBUTING.md VERSION llms.txt install.sh; do
    [ -f "$1/$f" ] && cp -a "$1/$f" "$SHARE_DIR/$f" 2>/dev/null || true
  done
}
build_rust_core() { # src_dir
  # Rust core = default path for helpers (bootstrap/checker/agent/backup/...).
  _want_ver="$(cat "$1/VERSION" 2>/dev/null || echo '')"
  if [ -x "$1/rust/target/release/grandgetta" ] \
     && { [ -z "$_want_ver" ] || "$1/rust/target/release/grandgetta" version 2>/dev/null | grep -q "grandgetta ${_want_ver} "; }; then
    cp "$1/rust/target/release/grandgetta" "$SHARE_DIR/.grandgetta.new.$$" \
      && chmod +x "$SHARE_DIR/.grandgetta.new.$$" \
      && mv "$SHARE_DIR/.grandgetta.new.$$" "$SHARE_DIR/grandgetta"
  elif [ -f "$1/rust/Cargo.toml" ]; then
    if ! command -v cargo >/dev/null 2>&1 && [ "$INSTALL_RUST" = 1 ]; then
      log "Installing cargo (GAK_INSTALL_RUST=1) to build the Rust core…"
      pkg_install cargo || warn "cargo install failed."
    fi
    # rustc links via a C compiler driver (cc) even for this
    # zero-dependency crate; bare sandboxes have none and the build
    # dies with "linker `cc` not found". Install gcc first when we
    # can (root install; GAK_NO_PKG_INSTALL=1 opts out).
    if command -v cargo >/dev/null 2>&1 \
       && ! command -v cc >/dev/null 2>&1 && ! command -v gcc >/dev/null 2>&1 \
       && ! command -v clang >/dev/null 2>&1; then
      if [ "${GAK_NO_PKG_INSTALL:-0}" = 1 ]; then
        warn "No C compiler/linker (cc) and GAK_NO_PKG_INSTALL=1 — Rust build will fail. Manual fix: apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y gcc libc6-dev (dnf: gcc glibc-devel; apk: gcc musl-dev), then re-run."
      else
        log "No C compiler/linker (cc) — installing gcc build deps…"
        case "$PKG" in
          apt) pkg_install gcc libc6-dev || warn "gcc install failed — manual fix: apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y gcc libc6-dev, then re-run." ;;
          dnf) pkg_install gcc glibc-devel || warn "gcc install failed — manual fix: dnf install -y gcc glibc-devel, then re-run." ;;
          apk) pkg_install gcc musl-dev || warn "gcc install failed — manual fix: apk add --no-cache gcc musl-dev, then re-run." ;;
          *)   warn "No package manager to install gcc — install a C compiler manually, then re-run." ;;
        esac
      fi
    fi
    if command -v cargo >/dev/null 2>&1; then
      mkdir -p "$SHARE_DIR/rust"
      cp -a "$1/rust/Cargo.toml" "$SHARE_DIR/rust/" 2>/dev/null || true
      [ -f "$1/rust/Cargo.lock" ] && cp -a "$1/rust/Cargo.lock" "$SHARE_DIR/rust/" 2>/dev/null || true
      cp -a "$1/rust/src" "$SHARE_DIR/rust/" 2>/dev/null || true
      _linker=""
      command -v cc >/dev/null 2>&1 || _linker="-C linker=$(command -v gcc || command -v clang || echo cc)"
      (cd "$SHARE_DIR/rust" && RUSTFLAGS="${RUSTFLAGS:-} $_linker" cargo build --release \
        && cp target/release/grandgetta "$SHARE_DIR/grandgetta") \
        || warn "Rust build failed (see cargo output above; missing cc? apt-get install -y gcc libc6-dev) — or provide a prebuilt grandgetta binary."
    fi
  fi
  if [ -x "$SHARE_DIR/grandgetta" ]; then
    chmod +x "$SHARE_DIR/grandgetta"
    ln -sf "$SHARE_DIR/grandgetta" /usr/local/bin/grandgetta 2>/dev/null || true
    log "Rust core installed: $("$SHARE_DIR/grandgetta" version 2>/dev/null || echo grandgetta)"
  else
    warn "No Rust binary (no prebuilt, no cargo) — helpers/bootstrap unavailable. Re-run with GAK_INSTALL_RUST=1 or provide a prebuilt grandgetta binary."
  fi
}
if [ -f "$SRC_DIR/ui/preview.html" ]; then
  copy_tree "$SRC_DIR"
  log "Copied ui/ + scripts/ + docs/ + assets/ + config/ from local checkout to ${SHARE_DIR}."
  build_rust_core "$SRC_DIR"
elif [ -n "$REPO" ]; then
  # curl-pipe install: fetch the FULL repo tarball (ui, scripts, docs,
  # assets, config AND Rust source) instead of a hand-listed subset
  # that silently missed files and could never build the Rust core.
  TMP_REPO="$(mktemp -d)"
  if ( fetch_repo_tarball "$REPO" "$TMP_REPO/repo.tgz" ); then
    if tar -xzf "$TMP_REPO/repo.tgz" -C "$TMP_REPO" 2>/dev/null; then
      REPO_SRC="$(find "$TMP_REPO" -mindepth 1 -maxdepth 1 -type d | head -1)"
      if [ -n "$REPO_SRC" ] && [ -f "$REPO_SRC/ui/preview.html" ]; then
        copy_tree "$REPO_SRC"
        log "Fetched full tree from ${REPO}@${REPO_REF} to ${SHARE_DIR}."
        build_rust_core "$REPO_SRC"
      else
        rm -rf "$TMP_REPO"
        die "Repo tarball from ${REPO} did not contain ui/preview.html — refusing a partial install."
      fi
    else
      rm -rf "$TMP_REPO"
      die "Could not extract repo tarball from ${REPO} — refusing a partial install."
    fi
  else
    # Download OR verification failure: never continue a root install
    # with unverified/missing source and report success.
    rm -rf "$TMP_REPO"
    die "Could not download/verify repo tarball from ${REPO}@${REPO_REF} — refusing a partial install."
  fi
  rm -rf "$TMP_REPO"
else
  warn "No local ui/scripts and GAK_REPO unset — UI/bootstrap not copied. Set GAK_REPO=<owner>/grandgetta or run from a checkout."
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
# Weekly ENCRYPTED backup cron (encrypted_backup defaults ON): gakctl
# runs `grandgetta backup create --encrypt` with the passphrase from
# the root-only env file /etc/gak-panel/backup.env (mode 0600). With no
# passphrase it SKIPS loudly (logged) instead of copying the DB in
# plaintext. Keeps 4 backups; backup dir 0700, files 0600.
BACKUP_ENV_FILE="/etc/gak-panel/backup.env"
( umask 077; mkdir -p /etc/gak-panel /root/gak-backups )
chmod 700 /etc/gak-panel /root/gak-backups 2>/dev/null || true
if [ -n "${GAK_BACKUP_PASSPHRASE:-}" ] && [ ! -f "$BACKUP_ENV_FILE" ]; then
  ( umask 077; printf "GAK_BACKUP_PASSPHRASE='%s'\n" "$(printf '%s' "$GAK_BACKUP_PASSPHRASE" | sed "s/'/'\\\\''/g")" > "$BACKUP_ENV_FILE" )
  chmod 600 "$BACKUP_ENV_FILE"
  log "Backup passphrase stored in $BACKUP_ENV_FILE (root-only, 0600)."
elif [ ! -f "$BACKUP_ENV_FILE" ]; then
  ( umask 077; cat > "$BACKUP_ENV_FILE" <<'EOF_BACKUP_ENV'
# Grandgetta backup passphrase — root-only (mode 0600). Uncomment and
# set a strong passphrase; until then the weekly encrypted backup is
# SKIPPED (logged), never written in plaintext.
#GAK_BACKUP_PASSPHRASE='change-me-strong-passphrase'
# Explicit plaintext opt-out (not recommended): GAK_ENCRYPTED_BACKUP=0
EOF_BACKUP_ENV
  )
  chmod 600 "$BACKUP_ENV_FILE"
  warn "No backup passphrase yet: set GAK_BACKUP_PASSPHRASE in $BACKUP_ENV_FILE (0600) or the weekly encrypted backup will be skipped (no plaintext copy is made)."
fi
chmod 600 "$BACKUP_ENV_FILE" 2>/dev/null || true
if [ -x "$SHARE_DIR/scripts/gakctl.sh" ]; then
  mkdir -p /var/log/gak-panel
  # A crontab READ error (permission/daemon) must not become an
  # empty crontab write that deletes the admin's other entries.
  _cron_existing="$(crontab -l 2>/tmp/gak-crontab-err.$$)" || {
    if grep -qi 'no crontab' /tmp/gak-crontab-err.$$ 2>/dev/null; then _cron_existing=""
    else die "crontab -l failed ($(cat /tmp/gak-crontab-err.$$ 2>/dev/null)) — refusing to overwrite the existing crontab"; fi
  }
  rm -f /tmp/gak-crontab-err.$$
  ( printf '%s\n' "$_cron_existing" | grep -vE 'gakctl.sh backup|grandgetta checker --self|autoheal.sh|grandgetta auto-update' || true
    echo "17 4 * * 1 bash $SHARE_DIR/scripts/gakctl.sh backup >>/var/log/gak-panel/backup.log 2>&1 # gakctl.sh backup"
    if [ -x "$SHARE_DIR/grandgetta" ]; then
      echo "*/15 * * * * $SHARE_DIR/grandgetta checker --self --quiet >>/var/log/gak-panel/checker.log 2>&1 # gak checker"
      # Daily self-update (backup + rollback inside `update apply`;
      # no service restart, so users are never disconnected).
      # Opt out: GAK_AUTO_UPDATE=0, or later: grandgetta update auto off
      if [ "$AUTO_UPDATE" = 1 ]; then
        echo "23 4 * * * $SHARE_DIR/grandgetta update apply --dir $SHARE_DIR >>/var/log/gak-panel/update.log 2>&1 # grandgetta auto-update"
      fi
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
  echo "Backup:           weekly ENCRYPTED (Mon 04:17) to /root/gak-backups; passphrase in /etc/gak-panel/backup.env (0600) — without it the backup is skipped, never plaintext; log /var/log/gak-panel/backup.log"
  echo "Auto-update:      daily 04:23 (GAK_AUTO_UPDATE=${AUTO_UPDATE}); manual: grandgetta update check|apply, off: grandgetta update auto off"
  echo "Domain:           ${DOMAIN:-none yet — README §5 free domains}"
  echo "UI/scripts:       ${SHARE_DIR} (ui/, scripts/, docs/, assets/, config/); panel UI = original Sanaei 3x-ui UI"
  echo "Bootstrap:        ${BOOT_RESULT}"
  echo ""
  echo "Next: verify README §8 checklist from a real client; deliver subscription"
  echo "+ MTProto links; panel UI is the original Sanaei 3x-ui UI (no theme to apply); keep old links alive."
} > "$SUMMARY"
chmod 600 "$SUMMARY"
cat "$SUMMARY"
# Honest final state: a partial install (no UI tree, no Rust binary
# when bootstrap was requested, bootstrap failed) is DEGRADED/FAILED
# with a nonzero exit — never a bare "Done".
if [ ! -f "$SHARE_DIR/ui/preview.html" ]; then
  die "INSTALL DEGRADED: UI tree missing in ${SHARE_DIR} (set GAK_REPO=<owner>/grandgetta or run from a checkout, then re-run)."
fi
if [ "$BOOTSTRAP" = 1 ] && [ ! -x "$SHARE_DIR/grandgetta" ]; then
  die "INSTALL DEGRADED: Rust grandgetta binary missing — bootstrap/helpers unavailable. Re-run with GAK_INSTALL_RUST=1 or provide a prebuilt binary."
fi
case "$BOOT_RESULT" in
  FAILED*) die "INSTALL DEGRADED: bootstrap failed (${BOOT_RESULT}). Panel/exits installed; fix and re-run (idempotent)." ;;
esac
log "Done. Credentials live in /etc/x-ui/install-result.env — open it yourself, never paste it in chat."
