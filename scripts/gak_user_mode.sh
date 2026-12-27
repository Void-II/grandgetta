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
  ( umask 077; mkdir -p "$BASE"/{bin,etc,db,logs,run,backups} )
  chmod 700 "$BASE" "$BASE/etc" "$BASE/db" "$BASE/logs" "$BASE/run" "$BASE/backups"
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
# Respect nuclear stop: stay down until explicit nuclear-start/start.
[ -f "$BASE/etc/services-stopped" ] && grep -qx 'all' "$BASE/etc/services-stopped" && exit 0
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

arch_name() { # uname -m -> sing-box asset arch (amd64|arm64|armv7) or empty
  case "$(uname -m)" in
    x86_64|amd64) echo amd64 ;;
    aarch64|arm64) echo arm64 ;;
    armv7l|armv7) echo armv7 ;;
    *) echo "" ;;
  esac
}
grandgetta_arch() { # uname -m -> Grandgetta release-asset arch (x86_64|arm64)
  case "$(uname -m)" in
    x86_64|amd64) echo x86_64 ;;
    aarch64|arm64) echo arm64 ;;
    *) echo "" ;;
  esac
}
# Asset candidates, best first. musl-static is auto-selected when the
# system has no glibc (Alpine/musl, static-only hosts) or when asked;
# otherwise the glibc build is tried first and musl is the fallback.
grandgetta_assets() { # ver arch -> asset names, one per line
  local ver="$1" arch="$2"
  if [ "${GAK_PREFER_MUSL:-0}" = 1 ] || ! ldd --version 2>&1 | grep -qi 'glibc\|gnu libc'; then
    echo "grandgetta-${ver}-linux-${arch}-musl-static"
    echo "grandgetta-${ver}-linux-${arch}"
  else
    echo "grandgetta-${ver}-linux-${arch}"
    echo "grandgetta-${ver}-linux-${arch}-musl-static"
  fi
}

dl() { # url outfile — curl or wget, fail on HTTP error
  if command -v curl >/dev/null 2>&1; then curl -fsSL --max-time 120 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  else return 1; fi
}

is_elf() { [ "$(head -c 3 "$1" 2>/dev/null | od -An -tx1 | tr -d ' \n')" = "7f454c" ]; }

# Rust source build needs a C linker driver (`cc`): rustc links via cc
# even though the crate has zero dependencies and no build.rs (so no
# pkg-config/perl/etc.). Bare sandboxes (Altare Ubuntu) ship cargo via
# rustup fine but have no gcc — the build then dies with
# "linker `cc` not found". Detect that BEFORE building and install the
# compiler with the system package manager when we can (root or sudo);
# GAK_NO_PKG_INSTALL=1 opts out. Sets BUILD_DEPS_HINT to the exact
# manual command when auto-install is impossible.
BUILD_DEPS_HINT=""
have_linker() { command -v cc >/dev/null 2>&1 || command -v gcc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1; }
ensure_build_deps() {
  have_linker && return 0
  local sudo=""
  if [ "$(id -u 2>/dev/null || echo 1)" != 0 ]; then
    if command -v sudo >/dev/null 2>&1; then sudo="sudo"; else
      BUILD_DEPS_HINT="install a C compiler as root, e.g. apt-get update && apt-get install -y gcc libc6-dev"
      echo "No C compiler/linker (cc) and no root/sudo to install one. Manual fix: $BUILD_DEPS_HINT — then re-run." >&2
      return 1
    fi
  fi
  local mgr="" pkgs="" manual=""
  if command -v apt-get >/dev/null 2>&1; then mgr=apt-get; pkgs="gcc libc6-dev"
    manual="apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y gcc libc6-dev"
  elif command -v dnf >/dev/null 2>&1; then mgr=dnf; pkgs="gcc glibc-devel"
    manual="dnf install -y gcc glibc-devel"
  elif command -v yum >/dev/null 2>&1; then mgr=yum; pkgs="gcc glibc-devel"
    manual="yum install -y gcc glibc-devel"
  elif command -v apk >/dev/null 2>&1; then mgr=apk; pkgs="gcc musl-dev"
    manual="apk add --no-cache gcc musl-dev"
  elif command -v pacman >/dev/null 2>&1; then mgr=pacman; pkgs="gcc"
    manual="pacman -Sy --noconfirm --needed gcc"
  fi
  if [ -z "$mgr" ]; then
    BUILD_DEPS_HINT="install a C compiler (gcc) with your package manager"
    echo "No C compiler/linker (cc) and no known package manager (apt-get/dnf/yum/apk/pacman). Manual fix: $BUILD_DEPS_HINT — then re-run." >&2
    return 1
  fi
  BUILD_DEPS_HINT="$manual"
  if [ "${GAK_NO_PKG_INSTALL:-0}" = 1 ]; then
    echo "No C compiler/linker (cc); package install disabled (GAK_NO_PKG_INSTALL=1). Manual fix: $manual — then re-run." >&2
    return 1
  fi
  echo "No C compiler/linker (cc) — installing build deps via $mgr: $pkgs …"
  # shellcheck disable=SC2086
  case "$mgr" in
    apt-get) $sudo apt-get update -qq && DEBIAN_FRONTEND=noninteractive $sudo apt-get install -y -qq $pkgs ;;
    dnf|yum) $sudo "$mgr" install -y -q $pkgs ;;
    apk)     $sudo apk add --no-cache -q $pkgs ;;
    pacman)  $sudo pacman -Sy --noconfirm --needed $pkgs ;;
  esac
  if have_linker; then echo "Build deps installed: $(command -v cc || command -v gcc || command -v clang)"; return 0; fi
  echo "Build-deps install via $mgr did not provide cc. Manual fix: $manual — then re-run." >&2
  return 1
}
build_rust_src() { # src — cargo build with linker check; copies binary to $BASE/bin
  ensure_build_deps || return 1
  local linker_env=""
  if ! command -v cc >/dev/null 2>&1; then
    # gcc/clang present but no cc symlink: point rustc at it directly.
    linker_env="-C linker=$(command -v gcc || command -v clang)"
  fi
  (cd "$1/rust" && RUSTFLAGS="${RUSTFLAGS:-} $linker_env" cargo build --release \
     && cp target/release/grandgetta "$BASE/bin/grandgetta")
}

# Grandgetta binary without root and without assuming cargo exists.
# Lightest first: local build -> PATH -> prebuilt release asset (arch
# matched, ELF + version checked, sha256 if GAK_BIN_SHA256 set) ->
# cargo -> go -> rustup minimal in $HOME (user-space, no root; skip
# with GAK_NO_RUSTUP=1). Only fails after every route is exhausted.
fetch_grandgetta() { # src
  local src="$1" arch ver url tmp
  local want_ver; want_ver="$(cat "$src/VERSION" 2>/dev/null || echo '')"
  # A stale local/PATH binary must not silently install as the new
  # version: only reuse it when its reported version matches VERSION.
  if [ -x "$src/rust/target/release/grandgetta" ] \
     && { [ -z "$want_ver" ] || "$src/rust/target/release/grandgetta" version 2>/dev/null | grep -q "grandgetta ${want_ver} "; }; then
    cp "$src/rust/target/release/grandgetta" "$BASE/bin/.grandgetta.new.$$" \
      && chmod +x "$BASE/bin/.grandgetta.new.$$" \
      && mv "$BASE/bin/.grandgetta.new.$$" "$BASE/bin/grandgetta" && return 0
  elif [ -x "$src/rust/target/release/grandgetta" ]; then
    echo "local grandgetta binary is stale (want ${want_ver}) — not reusing it" >&2
  fi
  if command -v grandgetta >/dev/null 2>&1 \
     && { [ -z "$want_ver" ] || grandgetta version 2>/dev/null | grep -q "grandgetta ${want_ver} "; }; then
    cp "$(command -v grandgetta)" "$BASE/bin/.grandgetta.new.$$" \
      && chmod +x "$BASE/bin/.grandgetta.new.$$" \
      && mv "$BASE/bin/.grandgetta.new.$$" "$BASE/bin/grandgetta" && return 0
  fi
  arch="$(grandgetta_arch)"; ver="$(cat "$src/VERSION" 2>/dev/null || echo '')"
  if [ -n "$arch" ] && [ "${GAK_NO_DOWNLOAD:-0}" != 1 ]; then
    if [ -z "$ver" ]; then
      echo "VERSION file missing — cannot pick a verified release asset" >&2; return 1
    fi
    tmp="$BASE/bin/.grandgetta.dl"
    # Mandatory checksum source, fetched once for all candidates.
    _sums="$BASE/bin/.grandgetta.sums"; rm -f "$_sums"
    dl "https://github.com/${GAK_REPO:-tastk90/grandgetta}/releases/download/v${ver}/SHA256SUMS.txt" "$_sums" || rm -f "$_sums"
    while IFS= read -r asset; do
      url="https://github.com/${GAK_REPO:-tastk90/grandgetta}/releases/download/v${ver}/${asset}"
      echo "Downloading prebuilt grandgetta (${asset})…"
      if dl "$url" "$tmp" && is_elf "$tmp"; then
        _expected="${GAK_BIN_SHA256:-}"
        if [ -z "$_expected" ] && [ -f "$_sums" ]; then
          _expected="$(grep -E "[[:space:]]\*?${asset}$" "$_sums" | awk '{print $1}' | head -1)"
        fi
        if [ -n "$_expected" ]; then
          echo "${_expected}  $tmp" | sha256sum -c - >/dev/null 2>&1 \
            || { echo "sha256 mismatch for ${asset} — discarding" >&2; rm -f "$tmp"; continue; }
        elif [ "${GAK_ALLOW_UNVERIFIED:-0}" != 1 ]; then
          echo "No checksum available for ${asset} — refusing unverified binary (set GAK_ALLOW_UNVERIFIED=1 to override)" >&2
          rm -f "$tmp"; continue
        fi
        chmod +x "$tmp"
        if "$tmp" version >/dev/null 2>&1; then
          rm -f "$_sums"; mv "$tmp" "$BASE/bin/grandgetta"; return 0
        fi
        echo "${asset} does not run on this system — trying next candidate" >&2
        rm -f "$tmp"
      else
        rm -f "$tmp"; echo "No ${asset} asset — trying next candidate…" >&2
      fi
    done <<EOF_ASSETS
$(grandgetta_assets "$ver" "$arch")
EOF_ASSETS
    rm -f "$_sums"
  fi
  if [ -f "$src/rust/Cargo.toml" ] && command -v cargo >/dev/null 2>&1; then
    build_rust_src "$src" && return 0
  fi
  if [ "${GAK_ALLOW_GO_CORE:-0}" = 1 ] && [ -f "$src/go/go.mod" ] && command -v go >/dev/null 2>&1; then
    echo "WARNING: building the EXPERIMENTAL Go core (GAK_ALLOW_GO_CORE=1, no cargo found) — it is PANEL-ONLY: no user management, traffic accounting, backup/bootstrap/checker/agent helpers, and not a security equivalent of the Rust core. Install the Rust core for production." >&2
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
        build_rust_src "$src" && return 0
      fi
    fi
    rm -f "$BASE/.rustup-init.sh"
  fi
  echo "Could not get a grandgetta binary: no local build, no release asset for this arch, and the source build failed or was unavailable.${BUILD_DEPS_HINT:+ Missing build deps — manual fix: $BUILD_DEPS_HINT, then re-run.} Place a binary in $BASE/bin and re-run." >&2
  return 1
}

remove_service() { # name — drop one services.conf line if present
  [ -f "$CONF" ] || return 0
  local tmp="$CONF.tmp.$$"
  grep -v "^$1|" "$CONF" > "$tmp" 2>/dev/null || true
  mv "$tmp" "$CONF"; chmod 600 "$CONF"
}

# Persist public Reality params for the panel (subscription links).
# Derived from client-link.txt so existing installs migrate too.
write_reality_json() {
  [ -f "$BASE/etc/client-link.txt" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  GAK_HOST="${GAK_HOST:-}" GG_PORT="${GG_PORT:-${GAK_ALLOCATED_PORT:-}}" \
  python3 - "$BASE" <<'PYEOF'
import json, os, pathlib, re, sys
base = pathlib.Path(sys.argv[1])
link = (base / "etc/client-link.txt").read_text().strip()
m = re.match(r"vless://[^@]+@([^:/]+):(\d+)\?(.*)", link)
if not m: sys.exit(0)
host, port, qs = m.group(1), int(m.group(2)), dict(
    kv.split("=", 1) for kv in m.group(3).split("#")[0].split("&") if "=" in kv)
host = os.environ.get("GAK_HOST") or host
port = int(os.environ.get("GG_PORT") or port)
out = {"host": host, "port": port, "sni": qs.get("sni", "www.microsoft.com"),
       "public_key": qs.get("pbk", ""), "short_id": qs.get("sid", ""),
       "flow": qs.get("flow", "xtls-rprx-vision")}
f = base / "etc/reality.json"
f.write_text(json.dumps(out) + "\n"); os.chmod(f, 0o600)
PYEOF
}

# Seed panel users from the sing-box inbound when the panel has none
# yet (fresh install initial user + manual users become panel-visible,
# same UUIDs, so existing links keep working). Never overwrites.
seed_panel_users() {
  [ -f "$BASE/etc/sing-box.json" ] || return 0
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$BASE" <<'PYEOF'
import hashlib, json, os, pathlib, secrets, sys
base = pathlib.Path(sys.argv[1])
users_file = base / "users.json"
try:
    existing = json.loads(users_file.read_text()).get("users", [])
except Exception:
    existing = []
if existing: sys.exit(0)
try:
    cfg = json.loads((base / "etc/sing-box.json").read_text())
    inbound = next(i for i in cfg["inbounds"] if i.get("type") == "vless")
except Exception:
    sys.exit(0)
users, tokens = [], []
for n, u in enumerate(inbound.get("users", [])):
    if not u.get("uuid"): continue
    name = u.get("name") or ("default" if n == 0 else f"user{n+1}")
    token = secrets.token_urlsafe(24)
    users.append({"name": name,
                  "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
                  "volume_gb": 0, "used_bytes": 0, "expiry_unix": 0,
                  "disabled": False, "uuid": u["uuid"]})
    tokens.append(f"{name}\t{token}")
if not users: sys.exit(0)
users_file.write_text(json.dumps({"users": users}) + "\n")
os.chmod(users_file, 0o600)
tf = base / "etc/panel-user-tokens.txt"
tf.write_text("\n".join(tokens) + "\n"); os.chmod(tf, 0o600)
print(f"panel users seeded from sing-box inbound: {len(users)} (tokens in {tf})")
PYEOF
}


# Foreign TCP listener on a port (sshd etc), via /proc/net/tcp{,6}
# (bare sandbox has no ss). Prints "name (pid N)" or nothing.
# Our own sing-box (pidfile / cmdline with our config) excluded.
foreign_listener() { # port
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$BASE" "$1" <<'PYEOF'
import os, pathlib, sys
base, port = sys.argv[1], int(sys.argv[2])
sb_pid = None
try:
    sb_pid = int(pathlib.Path(base, "run/singbox.pid").read_text().split()[0])
except Exception:
    pass
inodes = set()
for f in ("/proc/net/tcp", "/proc/net/tcp6"):
    try:
        lines = pathlib.Path(f).read_text().splitlines()[1:]
    except Exception:
        continue
    for line in lines:
        c = line.split()
        if len(c) < 10 or c[3] != "0A":
            continue
        if int(c[1].rsplit(":", 1)[1], 16) == port:
            inodes.add(c[9])
for inode in inodes:
    want = f"socket:[{inode}]"
    owner = None
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            fds = os.listdir(f"/proc/{pid}/fd")
        except Exception:
            continue
        for fd in fds:
            try:
                if os.readlink(f"/proc/{pid}/fd/{fd}") == want:
                    owner = int(pid)
                    break
            except Exception:
                continue
        if owner:
            break
    if owner is None:
        print("an unknown process")
        sys.exit(0)
    try:
        cmd = pathlib.Path(f"/proc/{owner}/cmdline").read_bytes() \
            .replace(b"\0", b" ").decode(errors="replace")
    except Exception:
        cmd = ""
    if owner == sb_pid or ("sing-box" in cmd and f"{base}/etc/sing-box.json" in cmd):
        continue
    try:
        comm = pathlib.Path(f"/proc/{owner}/comm").read_text().strip()
    except Exception:
        comm = ""
    print(f"{comm or 'unknown'} (pid {owner})")
    sys.exit(0)
PYEOF
}

# Explicit GG_PORT on (re)install overwrites the saved primary
# Reality port EVERYWHERE state stores it: sing-box.json
# reality-in listen_port (JSON edit — pretty-printed configs have
# a space after the colon, the old sed silently no-opped),
# client-link.txt, etc/reality.json, ui/inbounds/state.json
# primary, ui/sub-settings.json port (only if it pointed at the
# old primary port). Prints "old -> new" or nothing.
apply_gg_port() { # want_port
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$BASE" "$1" <<'PYEOF'
import json, os, pathlib, re, sys
base, want = pathlib.Path(sys.argv[1]), int(sys.argv[2])
def load(p):
    try:
        return json.loads(p.read_text())
    except Exception:
        return None
def save(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data) + "\n")
    os.chmod(p, 0o600)
old = None
cfgp = base / "etc/sing-box.json"
cfg = load(cfgp)
if cfg:
    for ib in cfg.get("inbounds", []):
        if ib.get("tag") == "reality-in" or ib.get("type") == "vless":
            old = ib.get("listen_port")
            ib["listen_port"] = want
            break
    if old is not None:
        save(cfgp, cfg)
linkp = base / "etc/client-link.txt"
if linkp.exists():
    link = linkp.read_text()
    new = re.sub(r"(@[^:/]+):\d+([?#])", rf"\g<1>:{want}\g<2>", link, count=1)
    host = os.environ.get("GAK_HOST", "")
    if host:
        new = re.sub(r"(@)[^:/]+(:\d+[?#])", rf"\g<1>{host}\g<2>", new, count=1)
    if new != link:
        linkp.write_text(new)
        os.chmod(linkp, 0o600)
statep = base / "ui/inbounds/state.json"
state = load(statep)
if state:
    for ib in state.get("inbounds", []):
        if ib.get("primary") or ib.get("id") == "primary":
            if old is None:
                old = ib.get("port")
            ib["port"] = want
    save(statep, state)
subp = base / "ui/sub-settings.json"
sub = load(subp)
if sub and old is not None and sub.get("port") == old:
    sub["port"] = want
    save(subp, sub)
if old is not None and int(old) != want:
    print(f"{int(old)} -> {want}")
PYEOF
}

# Real VPN core without root: official sing-box release binary in
# $BASE/bin + generated UUID/Reality keypair (no REPLACE_* placeholders)
# + client link. Idempotent: an existing real config/keys are kept, so
# reinstalling never changes users' links or disconnects anyone.
# Download failure only warns — the panel still installs.
setup_singbox() ( umask 077; setup_singbox_inner "$@" )
setup_singbox_inner() {
  [ "${GAK_NO_SINGBOX:-0}" = 1 ] && { echo "sing-box skipped (GAK_NO_SINGBOX=1) — panel only"; remove_service singbox; return 0; }
  local arch ver url tmp quarantined sb="$BASE/bin/sing-box" cfg="$BASE/etc/sing-box.json"
  if [ ! -x "$sb" ]; then
    arch="$(arch_name)"
    [ -n "$arch" ] || { echo "sing-box: unsupported arch $(uname -m) — panel only" >&2; remove_service singbox; return 0; }
    # Pinned by default (never silently "latest"): upgrades are an
    # explicit operator choice via GAK_SINGBOX_VERSION.
    ver="${GAK_SINGBOX_VERSION:-1.14.9}"
    url="https://github.com/SagerNet/sing-box/releases/download/v${ver}/sing-box-${ver}-linux-${arch}.tar.gz"
    tmp="$(mktemp -d)"
    echo "Downloading sing-box v${ver} (${arch}, user-space)…"
    if dl "$url" "$tmp/sb.tgz"; then
      if [ -n "${GAK_SINGBOX_SHA256:-}" ]; then
        echo "${GAK_SINGBOX_SHA256}  $tmp/sb.tgz" | sha256sum -c - >/dev/null 2>&1 \
          || { echo "sing-box sha256 mismatch — refusing unverified core" >&2; rm -rf "$tmp"; remove_service singbox; return 0; }
      else
        echo "WARNING: sing-box v${ver} downloaded WITHOUT a pinned sha256 (set GAK_SINGBOX_SHA256 to enforce); TLS to GitHub is the only integrity check" >&2
      fi
    fi
    if [ -f "$tmp/sb.tgz" ] && tar -xzf "$tmp/sb.tgz" -C "$tmp" 2>/dev/null; then
      local found; found="$(find "$tmp" -name sing-box -type f | head -1)"
      [ -n "$found" ] && cp "$found" "$sb" && chmod +x "$sb"
    fi
    rm -rf "$tmp"
    if [ ! -x "$sb" ] || ! "$sb" version >/dev/null 2>&1; then
      rm -f "$sb"
      echo "sing-box download failed (no network?) — panel installed, VPN core missing (panel only). Re-run install when online." >&2
      remove_service singbox; return 0
    fi
  fi
  # Always validate an existing config on (re)install: a config that
  # sing-box itself rejects must not be kept just because it exists.
  if [ -f "$cfg" ]; then
    if ! grep -q 'REPLACE_' "$cfg" && "$sb" check -c "$cfg" >/dev/null 2>&1; then
      chmod 600 "$cfg"
      # Altare/sandbox fix ("config created but won't connect"): the
      # ONE allocated public port must be the Reality port. When
      # GG_PORT is given explicitly, move listen_port + client link
      # to it, keeping UUID/keys so only the port in the link changes.
      local want_port="${GG_PORT:-${GAK_ALLOCATED_PORT:-}}"
      case "$want_port" in ''|*[!0-9]*) want_port="" ;; esac
      if [ -n "$want_port" ]; then
        local holder; holder="$(foreign_listener "$want_port")"
        if [ -n "$holder" ]; then
          echo "ERROR: GG_PORT=${want_port} is already held by ${holder} — GG_PORT must be an Altare allocation port, not your SSH port. Nothing changed; re-run with the correct GG_PORT." >&2
          return 1
        fi
        cp -a "$cfg" "$cfg.bak-port" 2>/dev/null || true
        local moved; moved="$(apply_gg_port "$want_port")"
        if "$sb" check -c "$cfg" >/dev/null 2>&1; then
          [ -n "$moved" ] && echo "sing-box Reality port moved ${moved} (explicit GG_PORT overwrites saved primary port; UUID/keys kept, re-copy the client link)"
        else
          cp -a "$cfg.bak-port" "$cfg" 2>/dev/null || true
          echo "WARNING: port move to ${want_port} failed sing-box check — kept previous config" >&2
        fi
      fi
      echo "sing-box config already exists and passes sing-box check — keeping UUID/keys"
      write_reality_json
      seed_panel_users
      return 0
    fi
    quarantined="${cfg}.invalid-$(date +%Y%m%d%H%M%S)-$$"
    mv "$cfg" "$quarantined" && chmod 600 "$quarantined"
    echo "sing-box existing config is INVALID (failed sing-box check or has REPLACE_ placeholders) — quarantined to $quarantined, regenerating" >&2
  fi
  local uuid keys priv pub sid port="${GG_PORT:-${GAK_ALLOCATED_PORT:-${GAK_REALITY_PORT:-18443}}}" sni="${GAK_REALITY_SNI:-www.microsoft.com}" host
  case "$port" in ''|*[!0-9]*) port=18443 ;; esac
  local holder2; holder2="$(foreign_listener "$port")"
  if [ -n "$holder2" ]; then
    echo "ERROR: GG_PORT=${port} is already held by ${holder2} — GG_PORT must be an Altare allocation port, not your SSH port. Nothing changed; re-run with the correct GG_PORT." >&2
    return 1
  fi
  uuid="$(cat /proc/sys/kernel/random/uuid 2>/dev/null || "$sb" generate uuid)"
  keys="$("$sb" generate reality-keypair)"
  priv="$(printf '%s\n' "$keys" | awk -F': ' '/PrivateKey/{print $2}')"
  pub="$(printf '%s\n' "$keys" | awk -F': ' '/PublicKey/{print $2}')"
  sid="$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
  if [ -z "$uuid" ] || [ -z "$priv" ] || [ -z "$pub" ]; then
    echo "sing-box key generation failed — panel installed, VPN core not configured (panel only)" >&2; remove_service singbox; return 0
  fi
  cat > "$cfg" <<EOF
{"log":{"level":"warn","timestamp":true},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":${port},"users":[{"uuid":"${uuid}","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"${sni}","reality":{"enabled":true,"handshake":{"server":"${sni}","server_port":443},"private_key":"${priv}","short_id":["${sid}"]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}
EOF
  chmod 600 "$cfg"
  if ! "$sb" check -c "$cfg" >/dev/null 2>&1; then
    quarantined="${cfg}.invalid-$(date +%Y%m%d%H%M%S)-$$"
    mv "$cfg" "$quarantined" && chmod 600 "$quarantined"
    rm -f "$BASE/etc/client-link.txt"
    remove_service singbox
    echo "sing-box generated config FAILED sing-box check — quarantined to $quarantined; panel installed, VPN core NOT configured (panel only). Fix and re-run install." >&2
    return 0
  fi
  host="${GAK_HOST:-}"
  [ -n "$host" ] || host="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || echo YOUR_SERVER_IP)"
  printf 'vless://%s@%s:%s?encryption=none&flow=xtls-rprx-vision&security=reality&sni=%s&fp=chrome&pbk=%s&sid=%s&type=tcp#Grandgetta-NoRoot\n' \
    "$uuid" "$host" "$port" "$sni" "$pub" "$sid" > "$BASE/etc/client-link.txt"
  chmod 600 "$BASE/etc/client-link.txt"
  write_reality_json
  seed_panel_users
  echo "✅ sing-box Reality ready on port ${port} — client link: $BASE/etc/client-link.txt"
  [ "$host" = "YOUR_SERVER_IP" ] && echo "   (set GAK_HOST=<your server IP/domain> and re-run, or edit the link host by hand)"
  return 0
}

set_service() { # name command — replace or add one services.conf line
  local name="$1" cmd="$2" tmp="$CONF.tmp.$$"
  grep -v "^${name}|" "$CONF" 2>/dev/null > "$tmp" || true
  echo "${name}|${cmd}" >> "$tmp"
  mv "$tmp" "$CONF"; chmod 600 "$CONF"
}


# Psiphon: official ConsoleClient binary (x86_64 only upstream; no
# releases/checksums published, so pin commit + recorded SHA-256).
# The panel generates the config and manages the process; the
# installer only fetches the binary. GAK_NO_PSIPHON=1 skips.
setup_psiphon() {
  [ "${GAK_NO_PSIPHON:-0}" = 1 ] && { echo "psiphon skipped (GAK_NO_PSIPHON=1)"; return 0; }
  if [ -x "$BASE/bin/psiphon-tunnel-core" ]; then
    echo "psiphon binary present (panel manages config/process; add a Psiphon outbound in the panel)"
    return 0
  fi
  case "$(uname -m)" in
    x86_64|amd64) ;;
    *) echo "psiphon: no official linux/$(uname -m) binary (x86_64 only upstream). Build ConsoleClient from source or place a binary at $BASE/bin/psiphon-tunnel-core" >&2; return 0 ;;
  esac
  local commit="5ef8dc79dc7cb19b0db998bbe6c595e856f49439"
  local want="1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb"
  local url="https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/${commit}/linux/psiphon-tunnel-core-x86_64"
  echo "Downloading official Psiphon binary (pinned commit ${commit})…"
  local tmp="$BASE/bin/.psiphon-download.$$"
  if curl -fsSL --max-time 180 -o "$tmp" "$url" 2>/dev/null; then
    local got; got="$(sha256sum "$tmp" 2>/dev/null | awk '{print $1}')"
    if [ "$got" = "$want" ]; then
      chmod +x "$tmp" && mv "$tmp" "$BASE/bin/psiphon-tunnel-core"
      echo "psiphon binary installed + SHA-256 verified (add a Psiphon outbound in the panel; region selectable there)"
    else
      rm -f "$tmp"
      echo "psiphon download SHA-256 mismatch (got $got) — refusing unverified binary; panel will retry on outbound creation" >&2
    fi
  else
    rm -f "$tmp"
    echo "psiphon download failed (network?) — panel will retry when you add a Psiphon outbound" >&2
  fi
}

# Tor: auto-install via package manager in sandbox/root installs
# when missing (GAK_NO_PKG_INSTALL=1 / GAK_NO_TOR=1 opt out).
ensure_tor() {
  [ "${GAK_NO_TOR:-0}" = 1 ] && return 0
  command -v tor >/dev/null 2>&1 && return 0
  [ -x "$BASE/bin/tor" ] && return 0
  [ "${GAK_NO_PKG_INSTALL:-0}" = 1 ] && return 0
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing tor via apt-get…"
    apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq tor >/dev/null 2>&1 \
      && echo "tor installed" \
      || echo "tor install failed — panel will retry when you add a Tor outbound, or place tor at $BASE/bin/tor" >&2
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y tor >/dev/null 2>&1 && echo "tor installed" \
      || echo "tor install failed — place tor at $BASE/bin/tor" >&2
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache tor >/dev/null 2>&1 && echo "tor installed" \
      || echo "tor install failed — place tor at $BASE/bin/tor" >&2
  fi
}

# openssl: self-signed certs for TLS inbounds (WS/gRPC/Trojan/
# AnyTLS/Hysteria2/TUIC). Usually already on Ubuntu.
ensure_openssl() {
  command -v openssl >/dev/null 2>&1 && return 0
  [ "${GAK_NO_PKG_INSTALL:-0}" = 1 ] && return 0
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update -qq >/dev/null 2>&1 || true
    DEBIAN_FRONTEND=noninteractive apt-get install -y -qq openssl >/dev/null 2>&1 \
      && echo "openssl installed" \
      || echo "openssl install failed — TLS inbounds need it (apt-get install -y openssl)" >&2
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y openssl >/dev/null 2>&1 || echo "openssl install failed — TLS inbounds need it" >&2
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache openssl >/dev/null 2>&1 || echo "openssl install failed — TLS inbounds need it" >&2
  fi
}

install_user() {
  init
  local panel_file
  local src="$(cd "$(dirname "$0")/.." && pwd)"
  fetch_grandgetta "$src" || return 1
  # The standalone panel uses shared styles and scripts from ui/.
  for panel_file in ui/preview.html ui/subscription.html ui/panel.css ui/panel-v27.css ui/sub.css ui/qr.js ui/note.js ui/panel.js ui/session.js docs/index.html; do
    if [ ! -s "$src/$panel_file" ]; then
      echo "$panel_file missing in $src — aborting install" >&2
      return 1
    fi
  done
  chmod +x "$BASE/bin/grandgetta"
  # Stable copies so service env/restart commands survive the
  # versioned install tree being replaced on reinstall.
  cp -f "$src/scripts/gak_user_mode.sh" "$BASE/gak_user_mode.sh" 2>/dev/null || true
  cat > "$BASE/restart-singbox.sh" <<EOF
#!/usr/bin/env bash
export GAK_HOME="$BASE"
exec bash "$BASE/gak_user_mode.sh" restart singbox
EOF
  chmod +x "$BASE/gak_user_mode.sh" "$BASE/restart-singbox.sh" 2>/dev/null || true
  # SSH automation API wrapper (JSON in/out, no web exposure):
  #   ~/.gak-panel/bin/gak-api users list
  cat > "$BASE/bin/gak-api" <<EOF
#!/usr/bin/env bash
exec "$BASE/bin/grandgetta" api "\$@"
EOF
  chmod +x "$BASE/bin/gak-api" 2>/dev/null || true
  mkdir -p "$BASE/ui" "$BASE/assets" "$BASE/docs"
  cp -a "$src/ui/." "$BASE/ui/" || return 1
  cp -a "$src/docs/index.html" "$BASE/docs/index.html"
  [ -s "$BASE/docs/index.html" ] || { echo "UI copy failed: $BASE/docs/index.html empty" >&2; return 1; }
  cp -a "$src/assets/grandgetta.webp" "$BASE/assets/" 2>/dev/null || true
  # Real VPN core (sing-box Reality) + tor/psiphon exit binaries.
  setup_singbox
  if [ "${GAK_SANDBOX:-0}" = 1 ] || [ -n "${GG_PORT:-${GAK_ALLOCATED_PORT:-}}" ]; then
    ensure_tor
    ensure_openssl
    setup_psiphon
  fi
  local port="${GAK_PANEL_PORT:-12053}" workers="${GAK_WORKERS:-1}" bind="${GAK_PANEL_BIND:-127.0.0.1}" token="${GAK_PANEL_TOKEN:-}"
  if [ "$bind" != "127.0.0.1" ] && [ "$bind" != "::1" ] && [ "$bind" != "localhost" ] && [ -z "$token" ]; then
    # External panel bind is only safe with a login token: generate one.
    if [ -s "$BASE/etc/panel-token" ]; then token="$(cat "$BASE/etc/panel-token")"
    else token="$(od -An -N18 -tx1 /dev/urandom | tr -d ' \n')"; printf '%s' "$token" > "$BASE/etc/panel-token"; chmod 600 "$BASE/etc/panel-token"; fi
    echo "Panel bind $bind: login token saved in $BASE/etc/panel-token (Authorization: Bearer <token>)"
  fi
  # Sandbox wiring: panel users/outbounds sync natively into
  # sing-box (see rust/src/sandbox.rs). On for sandbox installs
  # (GAK_SANDBOX=1 or an allocated GG_PORT); plain no-root installs
  # keep the old behavior unless they opt in with GAK_SANDBOX=1.
  local sandbox_env=""
  if [ "${GAK_SANDBOX:-0}" = 1 ] || [ -n "${GG_PORT:-${GAK_ALLOCATED_PORT:-}}" ]; then
    sandbox_env="GAK_SANDBOX=1 GAK_HOME=$BASE GAK_SINGBOX_CONFIG=$BASE/etc/sing-box.json GAK_SINGBOX_BIN=$BASE/bin/sing-box GAK_SINGBOX_RESTART_CMD=$BASE/restart-singbox.sh GAK_ENGINE_PORT=${GG_PORT:-${GAK_ALLOCATED_PORT:-18443}} ${GAK_HOST:+GAK_PUBLIC_HOST=$GAK_HOST } "
    echo "sandbox mode: panel users + outbound (SOCKS/HTTP/Tor/WARP/Psiphon/Firefox) sync into sing-box"
  fi
  set_service panel "GAK_WORKERS=$workers ${token:+GAK_PANEL_TOKEN=$token }${sandbox_env}$BASE/bin/grandgetta serve --bind $bind --port $port --root $BASE/ui"
  if [ -x "$BASE/bin/sing-box" ] && [ -f "$BASE/etc/sing-box.json" ] \
     && "$BASE/bin/sing-box" check -c "$BASE/etc/sing-box.json" >/dev/null 2>&1; then
    set_service singbox "$BASE/bin/sing-box run -c $BASE/etc/sing-box.json"
  else
    remove_service singbox
    echo "sing-box service NOT registered (no valid config) — panel only" >&2
  fi
  # Tor exit: local daemon, SOCKS5 on loopback 19050. Registered
  # only when a tor binary exists (PATH or $BASE/bin/tor); the panel
  # Tor exit then points at 127.0.0.1:19050. torrc is preserved on
  # reinstall; GAK_TOR_COUNTRY=tr pins the exit country.
  local tor_bin="$(command -v tor 2>/dev/null || true)"
  [ -z "$tor_bin" ] && [ -x "$BASE/bin/tor" ] && tor_bin="$BASE/bin/tor"
  if [ -n "$tor_bin" ]; then
    if [ ! -f "$BASE/etc/torrc" ]; then
      mkdir -p "$BASE/db/tor"
      {
        echo "SocksPort 127.0.0.1:19050"
        echo "ControlPort 127.0.0.1:19051"
        echo "CookieAuthentication 1"
        echo "DataDirectory $BASE/db/tor"
        echo "ClientOnly 1"
        echo "PublishServerDescriptor 0"
        echo "CircuitBuildTimeout 20"
        echo "LearnCircuitBuildTimeout 1"
        echo "NewCircuitPeriod 15"
        echo "MaxCircuitDirtiness 1800"
        echo "NumEntryGuards 2"
        echo "UseEntryGuards 1"
        echo "EnforceDistinctSubnets 1"
        echo "UseMicrodescriptors 1"
        echo "ClientPreferIPv6ORPort 0"
        echo "DormantCanceledByStartup 1"
        echo "DormantTimeoutEnabled 0"
        echo "SocksTimeout 60"
        if [ -n "${GAK_TOR_COUNTRY:-}" ]; then
          echo "ExitNodes {${GAK_TOR_COUNTRY}}"
          echo "StrictNodes 1"
        fi
      } > "$BASE/etc/torrc"
      chmod 600 "$BASE/etc/torrc"
    fi
    if [ "${GAK_SANDBOX:-0}" = 1 ] || [ -n "${GG_PORT:-${GAK_ALLOCATED_PORT:-}}" ]; then
      # Sandbox: the PANEL manages Tor instances (torrc-panel,
      # same 19050/19051 ports). A services.conf tor row too
      # double-runs it: nuclear-start starts etc/torrc, panel
      # autostart then bind-fails (or vice versa) — "tor: FAILED
      # to start". Remove the row; etc/torrc stays as fallback.
      remove_service tor
      echo "tor binary found; panel manages Tor instances in sandbox mode (no duplicate tor service row)"
    else
      set_service tor "$tor_bin -f $BASE/etc/torrc"
      echo "tor service registered (SOCKS5 127.0.0.1:19050; add a Tor exit in the panel and activate it)"
    fi
  else
    remove_service tor
    echo "tor binary not found — add a Tor outbound in the panel (it auto-installs via apt when possible) or place tor at $BASE/bin/tor"
  fi
  # Psiphon exit: official binary auto-downloaded above; the panel
  # generates the config (region selectable) and manages the
  # process, so no services.conf entry (that would double-run it).
  remove_service psiphon
  if [ -x "$BASE/bin/psiphon-tunnel-core" ]; then
    echo "psiphon ready: add a Psiphon outbound in the panel (Outbounds > Add > Psiphon), pick region, Activate"
  else
    echo "psiphon binary not present yet: adding a Psiphon outbound in the panel downloads it (x86_64)"
  fi
  # Survival without root: systemd --user unit if available, else cron
  # @reboot + 5-min keepalive, else print the exact line to add.
  if [ "${GAK_NO_SURVIVAL:-0}" = 1 ]; then
    echo "Survival setup skipped (GAK_NO_SURVIVAL=1)"
  elif systemctl --user status >/dev/null 2>&1; then
    mkdir -p "$HOME/.config/systemd/user"
    # Real supervision, not a fire-and-forget unit: a long-running
    # supervisor (Type=simple) that pidfile-checks every service and
    # restarts dead ones; systemd restarts the supervisor itself.
    cat > "$HOME/.config/systemd/user/grandgetta-noroot.service" <<EOF
[Unit]
Description=Grandgetta no-root services supervisor
After=network.target
[Service]
Type=simple
Environment=GAK_HOME=$BASE
ExecStart=/bin/bash $src/scripts/gak_user_mode.sh supervise
Restart=on-failure
RestartSec=5
TimeoutStopSec=15
[Install]
WantedBy=default.target
EOF
    chmod 600 "$HOME/.config/systemd/user/grandgetta-noroot.service"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
    if systemctl --user enable grandgetta-noroot.service >/dev/null 2>&1; then
      echo "systemd --user unit enabled (grandgetta-noroot, Restart=on-failure)"
      systemctl --user restart grandgetta-noroot.service >/dev/null 2>&1 \
        && echo "systemd --user supervisor started (grandgetta-noroot)" \
        || echo "supervisor unit enabled but start failed — run: systemctl --user start grandgetta-noroot"
    else
      echo "systemd --user unit written but enable failed — run: systemctl --user enable --now grandgetta-noroot"
    fi
  elif command -v crontab >/dev/null 2>&1; then
    ( crontab -l 2>/dev/null | grep -v 'gak_user_mode.sh start' || true
      echo "@reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start # grandgetta no-root"
      echo "*/5 * * * * GAK_HOME=$BASE bash $BASE/keepalive.sh >/dev/null 2>&1 # grandgetta keepalive"
    ) | crontab - 2>/dev/null && echo "cron @reboot + keepalive installed" || echo "cron not writable — add manually: @reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start"
  else
    echo "No systemd --user and no crontab: services will not survive reboot. Add if your host allows it:"
    echo "  @reboot GAK_HOME=$BASE bash $src/scripts/gak_user_mode.sh start"
  fi
  echo "No-root install ready. Start: bash $0 start · Panel: http://${bind}:${port}"
  [ -f "$BASE/etc/client-link.txt" ] && echo "VPN client link: $BASE/etc/client-link.txt (Reality port ${GG_PORT:-${GAK_REALITY_PORT:-18443}} must be open/forwarded by the provider)"
  if [ "${GAK_SANDBOX:-0}" = 1 ]; then
    # Sandbox (Altare): start now, panel via SSH tunnel, VPN on the
    # allocated port. sing-box running != reachable: the config port
    # MUST equal the allocation port or clients time out.
    echo "Sandbox mode: starting services now…"
    # Sync WITH the restart command in env, then RESTART (not
    # start): on upgrade singbox/panel may already be running the
    # old binary/config, and `start` would leave them untouched —
    # alias users + traffic controller would exist on disk only.
    GAK_HOME="$BASE" GAK_SANDBOX=1 \
      GAK_SINGBOX_CONFIG="$BASE/etc/sing-box.json" \
      GAK_SINGBOX_BIN="$BASE/bin/sing-box" \
      GAK_SINGBOX_RESTART_CMD="$BASE/restart-singbox.sh" \
      GAK_ENGINE_PORT="${GG_PORT:-${GAK_ALLOCATED_PORT:-18443}}" \
      ${GAK_HOST:+GAK_PUBLIC_HOST="$GAK_HOST"} \
      "$BASE/bin/grandgetta" sandbox-sync --root "$BASE/ui" || true
    bash "$0" restart singbox || echo "WARNING: singbox restart failed — run: bash $0 restart singbox ; bash $0 logs singbox" >&2
    bash "$0" restart panel || echo "WARNING: panel restart failed — run: bash $0 restart panel ; bash $0 logs panel" >&2
    bash "$0" status || true
    echo "Panel (SSH tunnel): ssh -L ${port}:127.0.0.1:${port} root@<node-host> -p <ssh-port>  then http://127.0.0.1:${port}"
    echo "Config won't connect? 1) allocation port in console Network == port in client link (GG_PORT) 2) bash $0 status 3) bash $0 logs singbox 4) re-copy link after any port change"
  fi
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
  # Serialize start/stop per service: keepalive cron + supervisor
  # racing both saw "not running" and spawned duplicates.
  if command -v flock >/dev/null 2>&1; then
    ( flock -w 15 9 || { echo "$1: start lock busy" >&2; exit 1; }
      start_one_locked "$@" ) 9>"$BASE/run/.$1.lock"
    return $?
  fi
  start_one_locked "$@"
}
start_one_locked() {
  local name="$1" cmd="$2" pidf="$BASE/run/$1.pid"
  if pid_alive "$pidf"; then
    echo "$name: already running (pid $(pid_of "$pidf"))"; return 0
  fi
  rm -f "$pidf"   # stale or pid-reused pidfile: never signal that pid
  cmd="${cmd//\~/$HOME}"
  # disown + explicit fd close: without it the flock subshell stays
  # alive holding the start lock for the daemon's whole life, and
  # every later stop/restart reports "lock busy" (sandbox mode).
  ( cd "$BASE" || exit 1; GG_PIDF="$pidf" setsid nohup bash -c 'st="$(cat /proc/$$/stat 2>/dev/null)"; st="${st##*) }"; set -- $st; printf "%s %s\n" "$$" "${20:-}" > "$GG_PIDF"; exec env '"$cmd" </dev/null >>"$BASE/logs/$name.log" 2>&1 9>&- & disown 2>/dev/null || true ) 9>&-
  sleep 1
  if pid_alive "$pidf"; then echo "$name: started (pid $(pid_of "$pidf"))"
  else echo "$name: FAILED to start — see $BASE/logs/$name.log" >&2; return 1; fi
}

stop_one() {
  if command -v flock >/dev/null 2>&1; then
    ( flock -w 15 9 || { echo "$1: stop lock busy" >&2; exit 1; }
      stop_one_locked "$@" ) 9>"$BASE/run/.$1.lock"
    return $?
  fi
  stop_one_locked "$@"
}
stop_one_locked() {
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
  # Stale sing-box sweep: a previous sing-box whose pidfile was
  # lost/replaced can keep holding allocation ports (UDP bind
  # "address already in use" on every start, even after the
  # offending inbound is deleted). Kill any process running OUR
  # config, then wait for it to actually exit (ports free).
  if [ "$1" = singbox ]; then
    local p cmdline tries=0
    for p in /proc/[0-9]*/cmdline; do
      [ -r "$p" ] || continue
      cmdline="$(tr '\0' ' ' < "$p" 2>/dev/null)"
      case "$cmdline" in
        *"sing-box run -c $BASE/etc/sing-box.json"*)
          local spid="${p#/proc/}"; spid="${spid%%/*}"
          echo "singbox: killing stale process $spid holding ports"
          kill "$spid" 2>/dev/null || true ;;
      esac
    done
    while [ $tries -lt 50 ]; do
      local alive=0
      for p in /proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        cmdline="$(tr '\0' ' ' < "$p" 2>/dev/null)"
        case "$cmdline" in
          *"sing-box run -c $BASE/etc/sing-box.json"*) alive=1 ;;
        esac
      done
      [ "$alive" = 0 ] && break
      tries=$((tries+1)); sleep 0.1
      [ $tries = 25 ] && for p in /proc/[0-9]*/cmdline; do
        [ -r "$p" ] || continue
        cmdline="$(tr '\0' ' ' < "$p" 2>/dev/null)"
        case "$cmdline" in
          *"sing-box run -c $BASE/etc/sing-box.json"*)
            local kpid="${p#/proc/}"; kill -9 "${kpid%%/*}" 2>/dev/null || true ;;
        esac
      done
    done
  fi
}

stop_all() {
  local name command
  while IFS='|' read -r name command; do
    [ -n "$name" ] && stop_one "$name"
  done <<EOF
$(each_service)
EOF
}

# ---- Nuclear stop/start/restart ----
# Force-kill (SIGKILL) every process running OUR binaries/configs
# (sing-box with $BASE/etc/sing-box.json, tor with $BASE/etc/torrc*,
# psiphon-tunnel-core with $BASE/etc/psiphon*.config) including
# stale orphans with lost pidfiles, clear pidfiles/locks, wait for
# death (ports free). Never a blanket pkill: unrelated user
# sing-box/tor/psiphon processes are untouched. The stopped flag
# ($BASE/etc/services-stopped, one name per line or "all") stops
# panel self-heal/autostart, keepalive and supervise from
# resurrecting nuked services until an explicit start.
STOPPED_FLAG="$BASE/etc/services-stopped"
nuclear_log() {
  mkdir -p "$BASE/logs" 2>/dev/null || true
  printf '%s [info] [services] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date)" "$*" \
    >> "$BASE/logs/panel-events.log" 2>/dev/null || true
  echo "$*"
}
is_stopped_flag() { # name -> 0 if flag covers it
  [ -f "$STOPPED_FLAG" ] || return 1
  grep -qx 'all' "$STOPPED_FLAG" 2>/dev/null && return 0
  grep -qx "$1" "$STOPPED_FLAG" 2>/dev/null
}
set_stopped_flag() { mkdir -p "$BASE/etc"; printf '%s\n' "$1" > "$STOPPED_FLAG"; }
clear_stopped_flag() { rm -f "$STOPPED_FLAG"; }

nuclear_sweep() {
  local p cmdline pid killed=0 tries=0
  for p in /proc/[0-9]*/cmdline; do
    [ -r "$p" ] || continue
    cmdline="$(tr '\0' ' ' < "$p" 2>/dev/null)"
    case "$cmdline" in
      *"sing-box"*" run "*"$BASE/etc/sing-box.json"*|\
      *"$BASE/bin/cloudflared"*" tunnel "*|\
      *"psiphon-tunnel-core"*"$BASE/etc/psiphon"*|\
      *"tor -f $BASE/etc/torrc"*|*"/tor -f $BASE/etc/torrc"*)
        pid="${p#/proc/}"; pid="${pid%%/*}"
        [ "$pid" = "$$" ] && continue
        nuclear_log "nuclear: SIGKILL pid=$pid cmd=$(printf '%s' "$cmdline" | cut -c1-160)"
        kill -9 "$pid" 2>/dev/null && killed=$((killed+1)) ;;
    esac
  done
  rm -f "$BASE"/run/singbox.pid "$BASE"/run/cloudflared.pid "$BASE"/run/tor*.pid "$BASE"/run/psiphon*.pid \
        "$BASE"/run/.tor*.lock "$BASE"/run/.psiphon*.lock "$BASE"/run/.singbox.lock 2>/dev/null || true
  # Wait until no our-process remains (ports actually free).
  while [ $tries -lt 50 ]; do
    local alive=0
    for p in /proc/[0-9]*/cmdline; do
      [ -r "$p" ] || continue
      cmdline="$(tr '\0' ' ' < "$p" 2>/dev/null)"
      case "$cmdline" in
        *"sing-box"*" run "*"$BASE/etc/sing-box.json"*|\
        *"$BASE/bin/cloudflared"*" tunnel "*|\
        *"psiphon-tunnel-core"*"$BASE/etc/psiphon"*|\
        *"tor -f $BASE/etc/torrc"*|*"/tor -f $BASE/etc/torrc"*)
          # Zombies hold no ports; ignore them.
          pid="${p#/proc/}"; pid="${pid%%/*}"
          if [ -r "/proc/$pid/stat" ]; then
            local st; st="$(cat "/proc/$pid/stat" 2>/dev/null)"; st="${st##*) }"
            case "$st" in Z*) ;; *) alive=1 ;; esac
          fi ;;
      esac
    done
    [ "$alive" = 0 ] && break
    tries=$((tries+1)); sleep 0.1
  done
  nuclear_log "nuclear sweep: killed $killed process(es)"
}

start_all() {
  local name command rc=0
  while IFS='|' read -r name command; do
    [ -n "$name" ] && { start_one "$name" "$command" || rc=1; }
  done <<EOF
$(each_service)
EOF
  return $rc
}

nuclear_stop() {
  set_stopped_flag all
  # Graceful stop of configured services (incl. panel) first,
  # then SIGKILL sweep for stale/orphan leftovers.
  stop_all
  nuclear_sweep
  nuclear_log "nuclear stop complete: everything down, self-heal suppressed until nuclear-start/start"
}
nuclear_start() {
  nuclear_sweep
  clear_stopped_flag
  start_all
  nuclear_log "nuclear start complete (Tor/Psiphon bootstrap via panel autostart)"
}
nuclear_restart() {
  set_stopped_flag all
  stop_all
  nuclear_sweep
  clear_stopped_flag
  start_all
  nuclear_log "nuclear restart complete (Tor/Psiphon bootstrap via panel autostart)"
}

# Long-running watchdog: pidfile-check every configured service and
# restart the dead ones (min 30s between restarts of the same service,
# so a crash-looping config surfaces in the log instead of storming).
# Run directly, from cron @reboot, or as the systemd --user unit above
# (Type=simple, Restart=on-failure). SIGTERM/SIGINT stops all services.
supervise() {
  [ -f "$CONF" ] || { echo "run: $0 init first" >&2; return 1; }
  local interval="${GAK_SUPERVISE_INTERVAL:-10}" name command now
  declare -A last_restart=() seen_alive=()
  trap 'echo "supervisor stopping — stopping services"; stop_all; exit 0' TERM INT
  echo "Grandgetta supervisor: checking services every ${interval}s (pidfile check, restart dead)"
  while true; do
    while IFS='|' read -r name command; do
      [ -z "$name" ] && continue
      # Nuclear/per-service stop: do not resurrect until Start.
      if is_stopped_flag "$name"; then continue; fi
      if pid_alive "$BASE/run/$name.pid"; then seen_alive[$name]=1; continue; fi
      now="$(date +%s)"
      # A service that was up and then died restarts immediately; the
      # 30s cooldown only spaces restarts of a crash-looping service
      # that never stayed up between checks.
      if [ "${seen_alive[$name]:-0}" != 1 ] && [ $((now - ${last_restart[$name]:-0})) -lt 30 ]; then
        echo "$(date -Is) $name still down, restarted <30s ago — waiting (check $BASE/logs/$name.log)"
        continue
      fi
      echo "$(date -Is) $name is DEAD (pidfile check) — restarting"
      seen_alive[$name]=0
      last_restart[$name]="$now"
      start_one "$name" "$command" || echo "$(date -Is) $name restart FAILED — see $BASE/logs/$name.log" >&2
    done <<EOF
$(each_service)
EOF
    sleep "$interval" &
    wait $! 2>/dev/null || true   # wait so SIGTERM trap fires promptly
  done
}

cmd="${1:-status}"; only="${2:-}"
case "$cmd" in
  init) init ;;
  install) install_user ;;
  supervise) supervise ;;
  nuclear-stop) nuclear_stop ;;
  nuclear-start) nuclear_start ;;
  nuclear-restart) nuclear_restart ;;
  start|stop|restart|status)
    # Stopping everything must also stop the supervisor unit, or it
    # would (correctly, by design) restart the services we just stopped.
    if [ -z "$only" ] && { [ "$cmd" = stop ] || [ "$cmd" = restart ]; } \
       && systemctl --user is-active --quiet grandgetta-noroot.service 2>/dev/null; then
      echo "stopping systemd --user supervisor (grandgetta-noroot) first"
      systemctl --user stop grandgetta-noroot.service 2>/dev/null || true
      [ "$cmd" = restart ] && echo "note: supervisor stopped; re-enable with: systemctl --user start grandgetta-noroot"
    fi
    [ -f "$CONF" ] || { echo "run: $0 init first" >&2; exit 1; }
    # Explicit CLI start/restart clears the stopped flag (manual
    # intent); explicit stop sets it so self-heal/keepalive/
    # supervise do not resurrect. Keepalive uses keepalive.sh,
    # which checks the flag before calling start.
    if [ "$cmd" = start ] || [ "$cmd" = restart ]; then
      if [ -z "$only" ]; then clear_stopped_flag
      elif [ -f "$STOPPED_FLAG" ]; then
        grep -vx "$only" "$STOPPED_FLAG" > "$STOPPED_FLAG.tmp" 2>/dev/null || true
        # "all" with one service started: keep the rest stopped
        # is panel-side logic; CLI start of one named service
        # after nuclear-stop should not free everything else.
        if grep -qx 'all' "$STOPPED_FLAG" 2>/dev/null; then
          printf 'singbox\ntor\npsiphon\n' | grep -vx "$only" > "$STOPPED_FLAG.tmp" || true
        fi
        if [ -s "$STOPPED_FLAG.tmp" ]; then mv "$STOPPED_FLAG.tmp" "$STOPPED_FLAG"
        else rm -f "$STOPPED_FLAG.tmp" "$STOPPED_FLAG"; fi
      fi
    elif [ "$cmd" = stop ]; then
      if [ -z "$only" ]; then set_stopped_flag all
      else
        mkdir -p "$BASE/etc"
        grep -qx "$only" "$STOPPED_FLAG" 2>/dev/null || echo "$only" >> "$STOPPED_FLAG"
      fi
    fi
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
  *) echo "Usage: $0 {install|init|start|stop|restart|status|supervise|logs|nuclear-stop|nuclear-start|nuclear-restart} [name]" >&2; exit 1 ;;
esac
