#!/usr/bin/env bash
# Grandgetta — NO-ROOT mode for free servers without root access.
# Everything lives in ~/.gak-panel, all ports >1024, services supervised by
# pidfiles (or systemd --user if available). Honest limits: no BBR/firewall/
# fail2ban (kernel/root features), no port 443 unless the provider forwards
# it, and shared web hosting that kills long-running processes cannot run a
# proxy at all — see docs/fa/free-servers-full.md.
#
#   gak_user_mode.sh install  user-space install (binary+UI, high port, no root)
#   gak_user_mode.sh init     create ~/.gak-panel layout + services.conf template
#   gak_user_mode.sh start|stop|restart|status|logs [name]
# services.conf lines:  name|command...   (binaries you placed in ~/.gak-panel/bin)
set -uo pipefail
BASE="${GAK_HOME:-$HOME/.gak-panel}"
CONF="$BASE/services.conf"

init() {
  mkdir -p "$BASE"/{bin,etc,db,logs,run,backups}
  chmod 700 "$BASE"
  if [ ! -f "$CONF" ]; then
    cat > "$CONF" <<'EOF'
# name|command  — uncomment after placing binaries in ~/.gak-panel/bin
# panel|~/.gak-panel/bin/x-ui run
# tor|tor -f ~/.gak-panel/etc/torrc
# mtproto|~/.gak-panel/bin/mtg run ~/.gak-panel/etc/mtg.toml
# dns|~/.gak-panel/bin/dnsproxy -l 127.0.0.1 -p 15353 -u https://dns.google/dns-query
EOF
  fi
  cat > "$BASE/etc/torrc.example" <<EOF
SocksPort 127.0.0.1:19050
DataDirectory $BASE/db/tor
ExitNodes {us}
StrictNodes 0
EOF
  cat > "$BASE/etc/sing-box-nano.json" <<'EOF'
{"log":{"level":"warn","timestamp":true},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":18443,"users":[{"uuid":"REPLACE_UUID","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"www.microsoft.com","reality":{"enabled":true,"handshake":{"server":"www.microsoft.com","server_port":443},"private_key":"REPLACE_PRIVATE_KEY","short_id":[""]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
EOF
  local self="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
  cat > "$BASE/keepalive.sh" <<EOF
#!/usr/bin/env bash
# Cron-safe keepalive for sleep/idle free servers (no root, no systemd).
export GAK_HOME="$BASE"
exec bash "$self" start
EOF
  chmod +x "$BASE/keepalive.sh" 2>/dev/null || true
  echo "✅ no-root layout ready: $BASE"
  echo "Ports (all >1024): panel 12053 · reality 18443 · mtproto 18446 · socks 11080 · http-proxy 12081 · dns 15353 · tor 19050"
  echo "Next: $0 install (fetches/builds binaries + real sing-box config), then: $0 start"
  if systemctl --user status >/dev/null 2>&1; then
    echo "systemd --user available: prefer user units with Restart=on-failure + loginctl enable-linger (may need admin)."
  else
    echo "No systemd --user: pidfile supervisor will be used; add a cron @reboot line so services survive restarts:"
    echo "  @reboot $0 start"
  fi
}

arch_name() { # uname -m -> release-asset arch (amd64|arm64|armv7) or empty
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l|armv7) echo armv7 ;;
    *) echo "" ;;
  esac
}

dl() { # url outfile — curl or wget, fail on HTTP error
  if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 120 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  else return 1; fi
}

is_elf() { [ "$(head -c 3 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c" ]; }

# Grandgetta binary without root and without assuming cargo exists.
# Lightest first: local build -> PATH -> prebuilt release asset (arch
# matched, ELF + version checked, sha256 if GAK_BIN_SHA256 set) ->
# cargo -> go -> rustup minimal in $HOME (user-space, no root; skip
# with GAK_NO_RUSTUP=1). Only fails after every route is exhausted.
fetch_grandgetta() { # src
  local src="$1" arch ver url tmp
  if [ -x "$src/rust/target/release/grandgetta" ]; then
    cp "$src/rust/target/release/grandgetta" "$BASE/bin/grandgetta"; return 0
  fi
  if command -v grandgetta >/dev/null 2>&1; then
    cp "$(command -v grandgetta)" "$BASE/bin/grandgetta"; return 0
  fi
  arch="$(arch_name)"; ver="$(cat "$src/VERSION" 2>/dev/null || echo '')"
  if [ -n "$arch" ] && [ "${GAK_NO_DOWNLOAD:-0}" != 1 ]; then
    if [ -n "$ver" ]; then
      url="https://github.com/${GAK_REPO:-tastk90/grandgetta}/releases/download/v${ver}/grandgetta-${ver}-linux-${arch}"
    else
      echo "VERSION file missing — cannot pick a verified release asset" >&2; return 1 #
    fi
    tmp="$BASE/bin/.grandgetta.dl"
    echo "Downloading prebuilt grandgetta (${arch})…"
    if dl "$url" "$tmp" && is_elf "$tmp"; then
      # Checksum is mandatory: pinned env wins, else the release
      # SHA256SUMS.txt must list this asset. No checksum = discard
      # (override only with GAK_ALLOW_UNVERIFIED=1, at your own risk).
      _expected="${GAK_BIN_SHA256:-}"
      if [ -z "$_expected" ]; then
        _sums="$BASE/bin/.grandgetta.sums"
        if dl "https://github.com/${GAK_REPO:-tastk90/grandgetta}/releases/download/v${ver}/SHA256SUMS.txt" "$_sums"; then
          _expected="$(grep -E "[[:space:]]\*?grandgetta-${ver}-linux-${arch}$" "$_sums" | awk '{print $1}' | head -1)"
        fi
        rm -f "$_sums"
      fi
      if [ -n "$_expected" ]; then
        echo "${_expected}  $tmp" | sha256sum -c - >/dev/null 2>&1 \
          || { echo "sha256 mismatch for downloaded grandgetta — discarding" >&2; rm -f "$tmp"; }
      elif [ "${GAK_ALLOW_UNVERIFIED:-0}" != 1 ]; then
        echo "No checksum available for grandgetta-${ver}-linux-${arch} — refusing unverified binary (set GAK_ALLOW_UNVERIFIED=1 to override)" >&2
        rm -f "$tmp"
      fi
      if [ -f "$tmp" ]; then
        chmod +x "$tmp"
        if "$tmp" version >/dev/null 2>&1; then mv "$tmp" "$BASE/bin/grandgetta"; return 0; fi
        rm -f "$tmp"
      fi
    else
      rm -f "$tmp"; echo "No prebuilt release asset yet — trying local build routes…" >&2
    fi
  fi
  if [ -f "$src/rust/Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    (cd "$src/rust" && cargo build --release && cp target/release/grandgetta "$BASE/bin/grandgetta") && return 0
  fi
  if [ -f "$src/go/go.mod" ] && command -v go >/dev/null 2>&1; then
    echo "Building the Go core (no cargo found)…"
    (cd "$src/go" && CGO_ENABLED=0 go build -o "$BASE/bin/grandgetta" .) && return 0
  fi
  if [ "${GAK_NO_RUSTUP:-0}" != 1 ] && [ -f "$src/rust/Cargo.toml" ]; then
    echo "Installing Rust user-space (rustup minimal, no root) to build the core…"
    if dl https://sh.rustup.rs "$BASE/.rustup-init.sh" \
       && sh "$BASE/.rustup-init.sh" -y --profile minimal --default-toolchain stable >/dev/null 2>&1; then
      rm -f "$BASE/.rustup-init.sh"
      # shellcheck disable=SC1091
      [ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
      if command -v cargo >/dev/null 2>&1; then
        (cd "$src/rust" && cargo build --release && cp target/release/grandgetta "$BASE/bin/grandgetta") && return 0
      fi
    fi
    rm -f "$BASE/.rustup-init.sh"
  fi
  echo "Could not get a grandgetta binary: no local build, no release asset for this arch, no cargo/go, rustup unavailable or disabled (GAK_NO_RUSTUP=1). Place a binary in $BASE/bin and re-run." >&2
  return 1
}

# Real VPN core without root: official sing-box release binary in
# $BASE/bin + generated UUID/Reality keypair (no REPLACE_* placeholders)
# + client link. Idempotent: an existing real config/keys are kept, so
# reinstalling never changes users' links or disconnects anyone.
# Download failure only warns — the panel still installs.
setup_singbox() {
  [ "${GAK_NO_SINGBOX:-0}" = 1 ] && { echo "sing-box skipped (GAK_NO_SINGBOX=1) — panel only"; return 0; }
  local arch ver url tmp sb="$BASE/bin/sing-box" cfg="$BASE/etc/sing-box.json"
  if [ ! -x "$sb" ]; then
    arch="$(arch_name)"
    [ -n "$arch" ] || { echo "sing-box: unsupported arch $(uname -m) — panel only" >&2; return 0; }
    ver="${GAK_SINGBOX_VERSION:-}"
    if [ -z "$ver" ] && command -v curl >/dev/null 2>&1; then
      ver="$(curl -fsSL --max-time 20 https://api.github.com/repos/SagerNet/sing-box/releases/latest 2>/dev/null \
             | grep -m1 '"tag_name"' | sed 's/.*"v\([^"]*\)".*/\1/')"
    fi
    [ -n "$ver" ] || ver="1.14.9"
    url="https://github.com/SagerNet/sing-box/releases/download/v${ver}/sing-box-${ver}-linux-${arch}.tar.gz"
    tmp="$(mktemp -d)"
    echo "Downloading sing-box v${ver} (${arch}, user-space)…"
    if dl "$url" "$tmp/sb.tgz" && tar -xzf "$tmp/sb.tgz" -C "$tmp" 2>/dev/null; then
      local found; found="$(find "$tmp" -name sing-box -type f | head -1)"
      [ -n "$found" ] && cp "$found" "$sb" && chmod +x "$sb"
    fi
    rm -rf "$tmp"
    if [ ! -x "$sb" ] || ! "$sb" version >/dev/null 2>&1; then
      rm -f "$sb"
      echo "sing-box download failed (no network?) — panel installed, VPN core missing. Re-run install when online." >&2
      return 0
    fi
  fi
  if [ -f "$cfg" ] && ! grep -q 'REPLACE_' "$cfg"; then
    echo "sing-box config already exists — keeping UUID/keys (links unchanged)"
    return 0
  fi
  local uuid keys priv pub sid port="${GAK_REALITY_PORT:-18443}" sni="${GAK_REALITY_SNI:-www.microsoft.com}" host
  uuid="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || "$sb" generate uuid)"
  keys="$("$sb" generate reality-keypair)"
  priv="$(printf '%s\n' "$keys" | awk -F': ' '/PrivateKey/{print $2}')"
  pub="$(printf '%s\n' "$keys" | awk -F': ' '/PublicKey/{print $2}')"
  sid="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  if [ -z "$uuid" ] || [ -z "$priv" ] || [ -z "$pub" ]; then
    echo "sing-box key generation failed — panel installed, VPN core not configured" >&2; return 0
  fi
  cat > "$cfg" <<EOF
{"log":{"level":"warn","timestamp":true},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":${port},"users":[{"uuid":"${uuid}","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"${sni}","reality":{"enabled":true,"handshake":{"server":"${sni}","server_port":443},"private_key":"${priv}","short_id":["${sid}"]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
EOF
  chmod 600 "$cfg"
  if ! "$sb" check -c "$cfg" >/dev/null 2>&1; then
    echo "sing-box config check failed — see $cfg" >&2; return 0
  fi
  host="${GAK_HOST:-}"
  [ -n "$host" ] || host="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || echo YOUR_SERVER_IP)"
  printf 'vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#Grandgetta-NoRoot\n' \
    "$uuid" "$host" "$port" "$sni" "$pub" "$sid" > "$BASE/etc/client-link.txt"
  chmod 600 "$BASE/etc/client-link.txt"
  echo "✅ sing-box Reality ready on port ${port} — client link: $BASE/etc/client-link.txt"
  [ "$host" = "YOUR_SERVER_IP" ] && echo "   (set GAK_HOST=<your server IP/domain> and re-run, or edit the link host by hand)"
  return 0
}

set_service() { # name command — replace or add one services.conf line
  local name="$1" cmd="$2" tmp="$CONF.tmp"
  grep -v "^${name}|" "$CONF" 2>/dev/null > "$tmp" || true
  echo "${name}|${cmd}" >> "$tmp"
  mv "$tmp" "$CONF"; chmod 600 "$CONF"
}

install_user() {
  init
  local panel_file
  local src="$(cd "$(dirname "$0")/.." && pwd)"
  fetch_grandgetta "$src" || return 1
  # The standalone panel uses shared styles and scripts from ui/.
  for panel_file in ui/preview.html ui/subscription.html ui/panel.css ui/panel.js docs/index.html; do
    if [ ! -s "$src/$panel_file" ]; then
      echo "$panel_file missing in $src — aborting install" >&2
      return 1
    fi
  done
  chmod +x "$BASE/bin/grandgetta"
  mkdir -p "$BASE/ui" "$BASE/assets" "$BASE/docs"
  cp -a "$src/ui/." "$BASE/ui/" || return 1
  cp -a "$src/docs/index.html" "$BASE/docs/index.html"
  [ -s "$BASE/docs/index.html" ] || { echo "UI copy failed: $BASE/docs/index.html empty" >&2; return 1; }
  cp -a "$src/assets/grandgetta.webp" "$BASE/assets/" 2>/dev/null || true
  # Real VPN core (sing-box Reality) + tor if the binary exists.
  setup_singbox
  local port="${GAK_PANEL_PORT:-12053}" workers="${GAK_WORKERS:-1}" bind="${GAK_PANEL_BIND:-127.0.0.1}" token="${GAK_PANEL_TOKEN:-}"
  if [ "$bind" != "127.0.0.1" ] && [ "$bind" != "::1" ] && [ "$bind" != "localhost" ] && [ -z "$token" ]; then
    # External panel bind is only safe with a login token: generate one.
    if [ -s "$BASE/etc/panel-token" ]; then token="$(cat "$BASE/etc/panel-token")"
    else token="$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')"; printf '%s' "$token" > "$BASE/etc/panel-token"; chmod 600 "$BASE/etc/panel-token"; fi
    echo "Panel bind $bind: login token saved in $BASE/etc/panel-token (Authorization: Bearer <token>)"
  fi
  set_service panel "GAK_WORKERS=$workers ${token:+GAK_PANEL_TOKEN=$token }$BASE/bin/grandgetta serve --bind $bind --port $port --root $BASE/ui"
  if [ -x "$BASE/bin/sing-box" ] && [ -f "$BASE/etc/sing-box.json" ]; then
    set_service singbox "$BASE/bin/sing-box run -c $BASE/etc/sing-box.json"
  fi
  if command -v tor >/dev/null 2>&1; then
    cp -f "$BASE/etc/torrc.example" "$BASE/etc/torrc" 2>/dev/null || true
    set_service tor "tor -f $BASE/etc/torrc"
  fi
  # Survival without root: systemd --user unit if available, else cron
  # @reboot + 5-min keepalive, else print the exact line to add.
  if [ "${GAK_NO_SURVIVAL:-0}" = 1 ]; then
    echo "Survival setup skipped (GAK_NO_SURVIVAL=1)"
  elif systemctl --user status >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/systemd/user"
    cat > "$HOME/.config/systemd/user/grandgetta-noroot.service" <<EOF
[Unit]
Description=Grandgetta no-root services
After=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
Environment=GAK_HOME=$BASE
ExecStart=/bin/bash $src/scripts/gak_user_mode.sh start
ExecStop=/bin/bash $src/scripts/gak_user_mode.sh stop
[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    systemctl --user enable grandgetta-noroot.service >/dev/null 2>&1 \
      && echo "systemd --user unit enabled (grandgetta-noroot)" \
      || echo "systemd --user unit written but enable failed — run: systemctl --user enable grandgetta-noroot"
  elif command -v crontab >/dev/null 2>&1; then
    ( crontab -l 2>/dev/null | grep -v 'gak_user_mode.sh start' || true
      echo "@reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start # grandgetta no-root"
      echo "*/5 * * * * GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start >/dev/null 2>&1 # grandgetta keepalive"
    ) | crontab - 2>/dev/null && echo "cron @reboot + keepalive installed" || echo "cron not writable — add manually: @reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start"
  else
    echo "No systemd --user and no crontab: services will not survive reboot. Add if your host allows it:"
    echo "  @reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start"
  fi
  echo "No-root install ready. Start: bash $0 start · Panel: http://${bind}:${port}"
  [ -f "$BASE/etc/client-link.txt" ] && echo "VPN client link: $BASE/etc/client-link.txt (Reality port ${GAK_REALITY_PORT:-18443} must be open/forwarded by the provider)"
  return 0
}

each_service() { grep -vE '^\s*(#|$)' "$CONF" 2>/dev/null || true; }

# Pid-reuse guard: pidfiles store "<pid> <starttime>", where starttime is
# field 22 of /proc/<pid>/stat. A bare pid can be recycled by an unrelated
# process after a crash/reboot; comparing starttime makes sure start/
# stop/status only ever act on the process we actually launched.
proc_starttime() { # pid -> starttime or empty
  local stat rest
  stat="$(cat "/proc/$1/stat" 2>/dev/null)" || return 1
  rest="${stat##*) }"          # strip "pid (comm) " — comm may hold spaces
  # shellcheck disable=SC2086
  set -- $rest                 # $1 is now field 3, so field 22 is ${20}
  printf '%s' "${20:-}"
}

pid_of() { # pidfile -> pid field only
  local pid _rest
  read -r pid _rest < "$1" 2>/dev/null || return 1
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  printf '%s' "$pid"
}

pid_alive() { # pidfile -> 0 only if that exact process is still alive
  local pid start cur
  [ -f "$1" ] || return 1
  read -r pid start < "$1" 2>/dev/null || return 1
  case "$pid" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$pid" 2>/dev/null || return 1
  # Legacy pidfiles (pid only, no starttime) cannot be verified against
  # pid reuse, so they are treated as stale rather than trusted.
  [ -n "${start:-}" ] || return 1
  cur="$(proc_starttime "$pid")" || return 1
  [ -n "$cur" ] && [ "$cur" = "$start" ]
}

start_one() {
  local name="$1" cmd="$2" pidf="$BASE/run/$1.pid"
  if pid_alive "$pidf"; then
    echo "$name: already running (pid $(pid_of "$pidf"))"; return 0
  fi
  rm -f "$pidf"   # stale or pid-reused pidfile: never signal that pid
  cmd="${cmd//\~/$HOME}"
  ( cd "$BASE" && GG_PIDF="$pidf" setsid nohup bash -c 'st="$(cat /proc/$$/stat 2>/dev/null)"; st="${st##*) }"; set -- $st; printf "%s %s\n" "$$" "${20:-}" > "$GG_PIDF"; exec env '"$cmd" >>"$BASE/logs/$name.log" 2>&1 & )
  sleep 1
  if pid_alive "$pidf"; then echo "$name: started (pid $(pid_of "$pidf"))"
  else echo "$name: FAILED to start — see $BASE/logs/$name.log" >&2; return 1; fi
}

stop_one() {
  local pidf="$BASE/run/$1.pid" pid
  if pid_alive "$pidf"; then
    pid="$(pid_of "$pidf")"
    kill -- "-$pid" 2>/dev/null || kill "$pid" 2>/dev/null; sleep 1
    # Re-verify before SIGKILL so a pid recycled during the grace
    # second is never killed by mistake.
    if pid_alive "$pidf"; then
      kill -9 -- "-$pid" 2>/dev/null || kill -9 "$pid" 2>/dev/null || true
    fi
    echo "$1: stopped"
  else echo "$1: not running"; fi
  rm -f "$pidf"
}

cmd="${1:-status}"; only="${2:-}"
case "$cmd" in
  init) init ;;
  install) install_user ;;
  start|stop|restart|status)
    [ -f "$CONF" ] || { echo "run: $0 init first" >&2; exit 1; }
    rc=0; found=0
    while IFS='|' read -r name command; do
      [ -z "$name" ] && continue
      [ -n "$only" ] && [ "$only" != "$name" ] && continue
      found=1
      case "$cmd" in
        start) start_one "$name" "$command" || rc=1 ;;
        stop) stop_one "$name" ;;
        restart) stop_one "$name"; start_one "$name" "$command" || rc=1 ;;
        status)
          pidf="$BASE/run/$name.pid"
          if pid_alive "$pidf"
          then echo "$name: running (pid $(pid_of "$pidf"))"
          else echo "$name: stopped"; rc=1; fi ;;
      esac
    done <<EOF
$(each_service)
EOF
    [ "$found" = 1 ] || { echo "no services enabled in $CONF (uncomment lines first)" >&2; rc=1; }
    exit $rc ;;
  logs) tail -n 50 "$BASE/logs/${only:-panel}.log" 2>/dev/null || echo "no log yet" ;;
  *) echo "Usage: $0 {install|init|start|stop|restart|status|logs} [name]" >&2; exit 1 ;;
esac
