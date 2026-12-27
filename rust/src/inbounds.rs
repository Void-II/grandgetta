//! Multi-inbound management (sandbox): several allocation ports,
//! several protocols, one user set. The original Reality inbound
//! migrates as the primary inbound (same port/keys/users); extra
//! inbounds are panel-generated sing-box inbounds tagged `in-<id>`.
//! Every panel identity (main + outbound aliases) is synced into
//! every enabled inbound, so auth_user routing/traffic works the
//! same regardless of which inbound a client came through.
//!
//! TLS inbounds use a self-signed cert (openssl, persisted in
//! etc/certs and reused across restarts/reinstalls). Subs PIN it:
//! Xray-style links carry pinSHA256 (no allowInsecure), sing-box
//! subs embed the cert PEM with insecure:false, Clash sets
//! skip-cert-verify:false + fingerprint. AnyTLS/Hysteria2/TUIC
//! share links have no standard pin parameter, so their links
//! keep insecure=1 alongside pinSHA256 (their sing-box/Clash
//! entries are pinned properly). Hysteria2/TUIC
//! need a UDP allocation port; the panel only claims "listening"
//! (local socket), never that UDP is forwarded.

use crate::helpers::{obj, parse_json, percent_encode, yaml_dquote, J};
use crate::helpers::write_secret_file;
use crate::{crypto, panel_log};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static OP_LOCK: Mutex<()> = Mutex::new(());

pub const PROTOCOLS: &[&str] = &[
    "vless-reality", "vless-ws", "vless-grpc", "vmess-ws",
    "vmess-tcp", "trojan", "shadowsocks", "anytls", "hysteria2",
    "tuic",
];

pub fn is_udp(protocol: &str) -> bool {
    matches!(protocol, "hysteria2" | "tuic")
}
/// Actual transports sing-box binds for a protocol. Shadowsocks
/// binds BOTH TCP and UDP (classifying it TCP-only let TUIC share
/// its port -> "listen udp ... bind: address already in use" and
/// singbox down). AnyTLS is TCP. Hysteria2/TUIC are UDP-only.
pub fn transports(protocol: &str) -> &'static [&'static str] {
    match protocol {
        "hysteria2" | "tuic" => &["udp"],
        "shadowsocks" => &["tcp", "udp"],
        _ => &["tcp"],
    }
}
/// First enabled inbound conflicting with (protocol, port), if any.
fn port_conflict<'a>(others: &'a [J], protocol: &str, port: u16)
    -> Option<(&'a J, &'static str)>
{
    for o in others {
        if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(true) { continue; }
        if o.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16 != port { continue; }
        let op = o.get("protocol").map(|v| v.as_str()).unwrap_or("");
        for t in transports(protocol) {
            if transports(op).contains(t) { return Some((o, t)); }
        }
    }
    None
}
fn needs_cert(protocol: &str) -> bool {
    matches!(protocol, "vless-ws" | "vless-grpc" | "vmess-ws"
        | "trojan" | "anytls" | "hysteria2" | "tuic")
}
pub fn tag(inbound: &J) -> String {
    if inbound.get("primary").map(|v| v.as_bool()).unwrap_or(false) {
        "reality-in".into()
    } else {
        format!("in-{}", inbound.get("id").map(|v| v.as_str()).unwrap_or("x"))
    }
}

fn state_path(root: &Path) -> PathBuf { root.join("inbounds/state.json") }
fn read_json(p: &Path) -> Option<J> {
    std::fs::read_to_string(p).ok().and_then(|t| parse_json(&t).ok())
}
fn save(root: &Path, state: &J) {
    let path = state_path(root);
    if let Some(d) = path.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = write_secret_file(&path, &state.render());
}
pub fn list(state: &J) -> Vec<J> {
    state.get("inbounds").map(|v| v.as_arr().to_vec()).unwrap_or_default()
}
pub fn find<'a>(ins: &'a [J], id: &str) -> Option<&'a J> {
    ins.iter().find(|i| i.get("id").map(|v| v.as_str()) == Some(id))
}

fn b64url(data: &[u8]) -> String {
    crypto::b64(data).replace('+', "-").replace('/', "_")
        .trim_end_matches('=').to_string()
}
fn reality_keypair() -> (String, String) {
    let mut privb = [0u8; 32];
    privb.copy_from_slice(&crypto::rand_bytes(32));
    privb[0] &= 248; privb[31] &= 127; privb[31] |= 64;
    let mut base = [0u8; 32]; base[0] = 9;
    (b64url(&privb), b64url(&crypto::x25519(&privb, &base)))
}
fn short_id() -> String {
    crypto::rand_bytes(4).iter().map(|b| format!("{b:02x}")).collect()
}

/// Shadowsocks-2022 per-user password: deterministic from the
/// user's UUID so links and server config always agree.
pub fn ss_user_password(uuid: &str) -> String {
    let h = crypto::sha256_hex(format!("ss2022|{uuid}").as_bytes());
    let bytes: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    crypto::b64(&bytes)
}

fn cert_paths(root: &Path, id: &str) -> (PathBuf, PathBuf) {
    let dir = panel_log::base_dir(root).join("etc/certs");
    (dir.join(format!("{id}.crt")), dir.join(format!("{id}.key")))
}

/// Self-signed cert via openssl (present on Ubuntu sandbox;
/// installer ensures it). Real error text on failure.
fn ensure_cert(root: &Path, id: &str, sni: &str) -> Result<(), String> {
    let (crt, key) = cert_paths(root, id);
    if crt.exists() && key.exists() { return Ok(()); }
    if let Some(d) = crt.parent() {
        std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
    }
    let out = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "ec",
               "-pkeyopt", "ec_paramgen_curve:prime256v1",
               "-keyout", &key.display().to_string(),
               "-out", &crt.display().to_string(),
               "-days", "3650", "-nodes",
               "-subj", &format!("/CN={sni}"),
               "-addext", &format!("subjectAltName=DNS:{sni}")])
        .output()
        .map_err(|e| format!("openssl not available for self-signed cert: {e}"))?;
    if !out.status.success() {
        return Err(format!("openssl cert generation failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key,
            std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

/// (PEM, SHA256 hex fingerprint of DER) for an existing cert.
fn read_cert_info(root: &Path, id: &str) -> Option<(String, String)> {
    let (crt, _) = cert_paths(root, id);
    let pem = std::fs::read_to_string(&crt).ok()?;
    let b64: String = pem.lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>().join("");
    let der = crypto::b64_decode(&b64)?;
    Some((pem, crypto::sha256_hex(&der)))
}

/// Ensure the cert exists and stamp fingerprint+PEM onto the
/// record so link/sub generation (which has no root) can pin it.
/// Cert files live in etc/certs and are reused, never rotated
/// implicitly — pins stay valid across restarts/reinstalls.
pub fn enrich_cert(root: &Path, inbound: &mut J) {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    if !needs_cert(protocol) { return; }
    let id = inbound.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
    let sni = inbound.get("sni").map(|v| v.as_str())
        .unwrap_or("www.microsoft.com").to_string();
    if ensure_cert(root, &id, &sni).is_ok() {
        if let Some((pem, fp)) = read_cert_info(root, &id) {
            inbound.set("cert_pem", J::s(&pem));
            inbound.set("cert_fingerprint", J::s(&fp));
        }
    }
}

fn blank(id: &str, name: &str, protocol: &str, port: u16) -> J {
    obj(vec![
        ("id", J::s(id)), ("name", J::s(name)),
        ("protocol", J::s(protocol)), ("port", J::Num(port as f64)),
        ("enabled", J::Bool(true)), ("in_sub", J::Bool(true)),
        ("primary", J::Bool(false)),
        ("sni", J::s("www.microsoft.com")),
        ("path", J::s("")), ("service_name", J::s("")),
        ("private_key", J::s("")), ("public_key", J::s("")),
        ("short_id", J::s("")), ("password", J::s("")),
        ("obfs_password", J::s("")),
        ("cert_fingerprint", J::s("")), ("cert_pem", J::s("")),
        ("created_at", J::Num(crypto::now_s() as f64)),
    ])
}

/// Load inbound state, migrating the existing Reality inbound as
/// primary on first run (port/SNI/keys from etc/reality.json +
/// the live sing-box config; nothing about it changes).
pub fn load(root: &Path) -> J {
    if let Some(s) = read_json(&state_path(root)) {
        if !list(&s).is_empty() { return s; }
    }
    let base = panel_log::base_dir(root);
    let r = read_json(&base.join("etc/reality.json")).unwrap_or_else(|| obj(vec![]));
    let cfg = read_json(&base.join("etc/sing-box.json")).unwrap_or_else(|| obj(vec![]));
    let existing = cfg.get("inbounds")
        .and_then(|v| v.as_arr().iter()
            .find(|i| i.get("type").map(|t| t.as_str()) == Some("vless"))
            .cloned())
        .unwrap_or_else(|| obj(vec![]));
    let reality = existing.get("tls")
        .and_then(|t| t.get("reality").cloned())
        .unwrap_or_else(|| obj(vec![]));
    let port = existing.get("listen_port").map(|v| v.as_f64()).unwrap_or(0.0);
    let port = if port > 0.0 { port as u16 }
        else { r.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16 };
    let mut primary = blank("primary", "Reality", "vless-reality", port);
    primary.set("primary", J::Bool(true));
    let sni = existing.get("tls")
        .and_then(|t| t.get("server_name").map(|v| v.as_str().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r.get("sni").map(|v| v.as_str())
            .unwrap_or("www.microsoft.com").to_string());
    primary.set("sni", J::s(&sni));
    primary.set("private_key", J::s(
        reality.get("private_key").map(|v| v.as_str()).unwrap_or("")));
    primary.set("public_key", J::s(
        r.get("public_key").map(|v| v.as_str()).unwrap_or("")));
    let sid = reality.get("short_id")
        .and_then(|v| v.as_arr().first().map(|x| x.as_str().to_string()))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r.get("short_id").map(|v| v.as_str())
            .unwrap_or("").to_string());
    primary.set("short_id", J::s(&sid));
    let state = obj(vec![
        ("version", J::Num(1.0)),
        ("inbounds", J::Arr(vec![primary])),
    ]);
    save(root, &state);
    panel_log::info(root, "inbound",
        "migrated existing Reality inbound as primary inbound");
    state
}

/// Local socket check: is something listening on this port?
/// TCP: /proc/net/tcp{,6} state 0A. UDP: bound socket present.
/// Says nothing about Altare forwarding (esp. UDP).
pub fn listening(port: u16, udp: bool) -> bool {
    let hex = format!(":{port:04X}");
    let files: &[&str] = if udp {
        &["/proc/net/udp", "/proc/net/udp6"]
    } else {
        &["/proc/net/tcp", "/proc/net/tcp6"]
    };
    for f in files {
        if let Ok(text) = std::fs::read_to_string(f) {
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() > 3 && cols[1].ends_with(&hex)
                    && (udp || cols[3] == "0A") {
                    return true;
                }
            }
        }
    }
    false
}

/// Parse one /proc/net/{tcp,udp}{,6} body: (port, inode) of
/// LISTEN (tcp state 0A) / bound (udp) sockets. TIME_WAIT and
/// other states ignored. Pure, fixture-tested.
pub fn parse_proc_net(text: &str, udp: bool) -> Vec<(u16, u64)> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split_whitespace().collect();
        if c.len() < 10 { continue; }
        if !udp && c[3] != "0A" { continue; }
        let Some(hex) = c[1].rsplit(':').next() else { continue };
        let Ok(port) = u16::from_str_radix(hex, 16) else { continue };
        let inode = c[9].parse::<u64>().unwrap_or(0);
        out.push((port, inode));
    }
    out
}
fn inode_owner(inode: u64) -> Option<(i32, String, String)> {
    if inode == 0 { return None; }
    let want = format!("socket:[{inode}]");
    for e in std::fs::read_dir("/proc").ok()?.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<i32>() else { continue };
        let Ok(fds) = std::fs::read_dir(e.path().join("fd")) else { continue };
        for fd in fds.flatten() {
            if std::fs::read_link(fd.path())
                .map(|t| t.to_string_lossy() == want).unwrap_or(false) {
                let comm = std::fs::read_to_string(e.path().join("comm"))
                    .unwrap_or_default().trim().to_string();
                let cmd = std::fs::read(e.path().join("cmdline"))
                    .map(|b| String::from_utf8_lossy(&b)
                        .replace('\0', " ").trim().to_string())
                    .unwrap_or_default();
                return Some((pid, comm, cmd));
            }
        }
    }
    None
}
/// Foreign (non-Grandgetta) process listening on port/transport,
/// as "sshd (pid 123)". Our own sing-box (pidfile or cmdline with
/// our config path) is excluded — it legitimately holds inbound
/// ports across restarts/edits. None = free or only ours.
pub fn foreign_listener(root: &Path, port: u16, udp: bool)
    -> Option<String>
{
    let files: &[&str] = if udp {
        &["/proc/net/udp", "/proc/net/udp6"]
    } else {
        &["/proc/net/tcp", "/proc/net/tcp6"]
    };
    let base = panel_log::base_dir(root);
    let cfg = format!("{}/etc/sing-box.json", base.display());
    let sb_pid = std::fs::read_to_string(base.join("run/singbox.pid"))
        .ok().and_then(|t| t.split_whitespace().next()
            .and_then(|p| p.parse::<i32>().ok()));
    for f in files {
        let Ok(text) = std::fs::read_to_string(f) else { continue };
        for (p, inode) in parse_proc_net(&text, udp) {
            if p != port { continue; }
            match inode_owner(inode) {
                Some((pid, comm, cmd)) => {
                    if Some(pid) == sb_pid
                        || (cmd.contains("sing-box") && cmd.contains(&cfg)) {
                        continue;
                    }
                    let name = if comm.is_empty() {
                        cmd.split_whitespace().next().unwrap_or("unknown")
                            .rsplit('/').next().unwrap_or("unknown").to_string()
                    } else { comm };
                    return Some(format!("{name} (pid {pid})"));
                }
                // Listening socket we cannot attribute (other
                // netns / no permission): still occupied.
                None => return Some("an unknown process".into()),
            }
        }
    }
    None
}
/// Refuse (409) when a foreign process holds any transport this
/// protocol binds. Catches GG_PORT = SSH port before sing-box
/// bind-fails and rollback has to save the day.
pub fn foreign_conflict(root: &Path, protocol: &str, port: u16)
    -> Option<String>
{
    for t in transports(protocol) {
        if let Some(holder) = foreign_listener(root, port, *t == "udp") {
            return Some(format!(
                "port {port}/{t} is already held by {holder} —                  inbounds need an Altare allocation port, not your                  SSH port or another service's port. Pick a free                  allocation port."));
        }
    }
    None
}

fn public(root: &Path, inbound: &J) -> J {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    let port = inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    let enabled = inbound.get("enabled").map(|v| v.as_bool()).unwrap_or(true);
    let mut o = inbound.clone();
    // Secrets never leave the panel API.
    for k in ["private_key", "password", "obfs_password", "cert_pem"] {
        o.set(k, J::s(""));
    }
    if needs_cert(protocol)
        && o.get("cert_fingerprint").map(|v| v.as_str()).unwrap_or("").is_empty() {
        if let Some((_, fp)) = read_cert_info(root,
            inbound.get("id").map(|v| v.as_str()).unwrap_or("")) {
            o.set("cert_fingerprint", J::s(&fp));
        }
    }
    o.set("cert_pinned", J::Bool(needs_cert(protocol)
        && !o.get("cert_fingerprint").map(|v| v.as_str()).unwrap_or("").is_empty()));
    o.set("udp", J::Bool(is_udp(protocol)));
    o.set("transports", J::s(&transports(protocol).join("+")));
    o.set("self_signed", J::Bool(needs_cert(protocol)));
    o.set("listening", J::Bool(enabled && port > 0
        && listening(port, is_udp(protocol))));
    o
}

pub fn status_json(root: &Path) -> String {
    let state = load(root);
    obj(vec![
        ("ok", J::Bool(true)),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
        ("inbounds", J::Arr(list(&state).iter()
            .map(|i| public(root, i)).collect())),
        ("protocols", J::Arr(PROTOCOLS.iter().map(|p| J::s(p)).collect())),
    ]).render()
}

fn reserved_ports(root: &Path) -> Vec<u16> {
    let mut v = vec![12053u16, 19050, 19051, 19081, 19090];
    let outs = crate::outbounds::list(&crate::outbounds::load(root));
    for o in &outs {
        for k in ["port", "control_port"] {
            let p = o.get(k).map(|x| x.as_f64()).unwrap_or(0.0) as u16;
            if p > 0 { v.push(p); }
        }
    }
    v
}

fn validate(root: &Path, j: &J, existing: Option<&J>, others: &[J])
    -> Result<J, (u16, String)>
{
    let err = |m: &str| (400u16, m.to_string());
    let name = j.get("name").map(|v| v.as_str().trim()).unwrap_or("");
    // Char count, not bytes: emoji names must not hit the cap early.
    if name.is_empty() || name.chars().count() > 64
        || name.chars().any(|c| c.is_control()) {
        return Err(err("inbound name required (max 64 chars)"));
    }
    let protocol = match existing {
        Some(e) => e.get("protocol").map(|v| v.as_str()).unwrap_or("").to_string(),
        None => j.get("protocol").map(|v| v.as_str().trim()).unwrap_or("").to_string(),
    };
    if !PROTOCOLS.contains(&protocol.as_str()) {
        return Err(err(&format!("protocol must be one of {}", PROTOCOLS.join("|"))));
    }
    let port = j.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    if port < 1.0 || port > 65535.0 || port.fract() != 0.0 {
        return Err(err("port must be 1..65535 (the Altare allocation port)"));
    }
    let port = port as u16;
    if reserved_ports(root).contains(&port) {
        return Err(err(&format!(
            "port {port} conflicts with a panel/loopback service")));
    }
    // Same port may host one TCP + one UDP inbound, never two
    // binding the same transport (Shadowsocks binds both).
    let new_enabled = j.get("enabled").map(|v| v.as_bool())
        .or_else(|| existing.and_then(|e| e.get("enabled"))
            .map(|v| v.as_bool())).unwrap_or(true);
    if new_enabled {
        if let Some((o, t)) = port_conflict(others, &protocol, port) {
            return Err((409, format!(
                "port {port}/{t} conflict: '{name}' ({protocol}) and \
                 '{}' ({}) both bind {port}/{t} — one allocation port \
                 hosts at most one TCP + one UDP inbound. Give one a \
                 different allocation port, or disable/delete '{}'",
                o.get("name").map(|v| v.as_str()).unwrap_or("?"),
                o.get("protocol").map(|v| v.as_str()).unwrap_or("?"),
                o.get("name").map(|v| v.as_str()).unwrap_or("?"))));
        }
    }
    if new_enabled {
        if let Some(msg) = foreign_conflict(root, &protocol, port) {
            return Err((409, msg));
        }
    }
    let sni = j.get("sni").map(|v| v.as_str().trim()).unwrap_or("");
    let sni = if sni.is_empty() { "www.microsoft.com" } else { sni };
    if !crate::outbounds::valid_host(sni) {
        return Err(err("sni must be a hostname"));
    }
    let mut o = existing.cloned()
        .unwrap_or_else(|| blank("", name, &protocol, port));
    o.set("name", J::s(name));
    o.set("protocol", J::s(&protocol));
    o.set("port", J::Num(port as f64));
    o.set("sni", J::s(sni));
    if let Some(v) = j.get("enabled") { o.set("enabled", J::Bool(v.as_bool())); }
    if let Some(v) = j.get("in_sub") { o.set("in_sub", J::Bool(v.as_bool())); }
    if let Some(v) = j.get("path") {
        let p = v.as_str().trim();
        if !p.is_empty() && (!p.starts_with('/') || p.len() > 128
            || p.chars().any(|c| c.is_whitespace())) {
            return Err(err("ws path must start with / and contain no spaces"));
        }
        o.set("path", J::s(p));
    }
    if let Some(v) = j.get("service_name") {
        let s = v.as_str().trim();
        if s.len() > 64 || s.chars().any(|c| c.is_whitespace()) {
            return Err(err("grpc service name: max 64, no spaces"));
        }
        o.set("service_name", J::s(s));
    }
    Ok(o)
}

/// Fill generated secrets/defaults for a new inbound.
fn provision(root: &Path, o: &mut J) -> Result<(), (u16, String)> {
    let protocol = o.get("protocol").map(|v| v.as_str()).unwrap_or("").to_string();
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
    let sni = o.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com").to_string();
    match protocol.as_str() {
        "vless-reality" => {
            if o.get("private_key").map(|v| v.as_str()).unwrap_or("").is_empty() {
                let (privk, pubk) = reality_keypair();
                o.set("private_key", J::s(&privk));
                o.set("public_key", J::s(&pubk));
                o.set("short_id", J::s(&short_id()));
            }
        }
        "vless-ws" | "vmess-ws" => {
            if o.get("path").map(|v| v.as_str()).unwrap_or("").is_empty() {
                o.set("path", J::s(&format!("/ws-{}", crypto::token_urlsafe(6))));
            }
        }
        "vless-grpc" => {
            if o.get("service_name").map(|v| v.as_str()).unwrap_or("").is_empty() {
                o.set("service_name",
                    J::s(&format!("grpc-{}", crypto::token_urlsafe(6))));
            }
        }
        "shadowsocks" => {
            if o.get("password").map(|v| v.as_str()).unwrap_or("").is_empty() {
                o.set("password", J::s(&crypto::b64(&crypto::rand_bytes(16))));
            }
        }
        "hysteria2" => {
            if o.get("obfs_password").map(|v| v.as_str()).unwrap_or("").is_empty() {
                o.set("obfs_password", J::s(&crypto::token_urlsafe(18)));
            }
        }
        _ => {}
    }
    if needs_cert(&protocol) {
        ensure_cert(root, &id, &sni).map_err(|e| (500u16, e))?;
        enrich_cert(root, o);
    }
    Ok(())
}

fn new_id(name: &str, ins: &[J]) -> String {
    // Internal id/tag stays ASCII-safe/deterministic (emoji-only
    // names fall back to "inbound", then inbound-2, ...); the
    // display name keeps its emoji.
    let slug = crate::outbounds::slug(name);
    let base = if slug.is_empty() { "inbound".to_string() } else { slug };
    let mut id = base.clone();
    let mut n = 2;
    while find(ins, &id).is_some() || id == "primary" {
        id = format!("{base}-{n}"); n += 1;
    }
    id
}

pub fn api(root: &Path, method: &str, path: &str, body: &str)
    -> Result<String, (u16, String)>
{
    let _guard = OP_LOCK.lock().unwrap();
    // Snapshot for apply-or-revert: a mutation whose sync fails
    // (check/bind/restart) must not stay in state poisoning every
    // later sync; singbox keeps the previous working config.
    let prev_state = if method == "POST" { Some(load(root)) } else { None };
    let result = api_inner(root, method, path, body);
    // Delete/disable are RECOVERY actions: never revert them, or a
    // poisoned inbound could never be removed while singbox is
    // down. Only create/edit/enable revert on sync failure.
    let recovery = path == "/api/inbounds/delete"
        || (path == "/api/inbounds/toggle"
            && parse_json(body).ok()
                .and_then(|j| j.get("enabled").map(|v| v.as_bool()))
                == Some(false));
    if let (Ok(_), Some(prev)) = (&result, &prev_state) {
        if crate::sandbox::enabled() {
            if let Err(e) = crate::sandbox::sync(root) {
                if recovery {
                    panel_log::error(root, "inbound", &format!(
                        "inbound delete/disable kept, sync still failing: {e}"));
                    return Ok(status_json(root));
                }
                save(root, prev);
                let _ = crate::sandbox::sync(root);
                panel_log::error(root, "inbound", &format!(
                    "inbound change REVERTED, singbox kept on previous config: {e}"));
                return Err((500, format!(
                    "inbound change reverted; singbox kept running on \
                     the previous config. Error: {e}")));
            }
        }
    }
    result
}

fn api_inner(root: &Path, method: &str, path: &str, body: &str)
    -> Result<String, (u16, String)>
{
    match (method, path) {
        ("GET", "/api/inbounds") => Ok(status_json(root)),
        ("POST", "/api/inbounds") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let mut state = load(root);
            let mut ins = list(&state);
            let id_req = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            if id_req.is_empty() {
                if ins.len() >= 32 {
                    return Err((400, "max 32 inbounds".into()));
                }
                let mut o = validate(root, &j, None, &ins)?;
                let id = new_id(o.get("name").map(|v| v.as_str()).unwrap_or(""), &ins);
                o.set("id", J::s(&id));
                provision(root, &mut o)?;
                panel_log::info(root, "inbound", &format!(
                    "created '{}' ({}) port {} id={id}",
                    o.get("name").map(|v| v.as_str()).unwrap_or(""),
                    o.get("protocol").map(|v| v.as_str()).unwrap_or(""),
                    o.get("port").map(|v| v.as_f64()).unwrap_or(0.0)));
                ins.push(o);
            } else {
                let idx = ins.iter().position(|i|
                    i.get("id").map(|v| v.as_str()) == Some(id_req))
                    .ok_or((404u16, "no such inbound id".to_string()))?;
                let others: Vec<J> = ins.iter().enumerate()
                    .filter(|(i, _)| *i != idx).map(|(_, v)| v.clone()).collect();
                let mut o = validate(root, &j, Some(&ins[idx]), &others)?;
                provision(root, &mut o)?;
                panel_log::info(root, "inbound",
                    &format!("edited '{}' id={id_req}",
                        o.get("name").map(|v| v.as_str()).unwrap_or("")));
                ins[idx] = o;
            }
            state.set("inbounds", J::Arr(ins));
            save(root, &state);
            Ok(status_json(root))
        }
        ("POST", "/api/inbounds/delete") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let id = j.get("id").map(|v| v.as_str()).unwrap_or("");
            let mut state = load(root);
            let ins = list(&state);
            let target = find(&ins, id)
                .ok_or((404u16, "no such inbound id".to_string()))?;
            if target.get("primary").map(|v| v.as_bool()).unwrap_or(false) {
                return Err((400,
                    "the primary Reality inbound cannot be deleted (disable it instead)".into()));
            }
            let kept: Vec<J> = ins.into_iter()
                .filter(|i| i.get("id").map(|v| v.as_str()) != Some(id)).collect();
            state.set("inbounds", J::Arr(kept));
            save(root, &state);
            panel_log::info(root, "inbound", &format!("deleted id={id}"));
            Ok(status_json(root))
        }
        ("POST", "/api/inbounds/toggle") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let id = j.get("id").map(|v| v.as_str()).unwrap_or("");
            let mut state = load(root);
            let mut ins = list(&state);
            let idx = ins.iter().position(|i|
                i.get("id").map(|v| v.as_str()) == Some(id))
                .ok_or((404u16, "no such inbound id".to_string()))?;
            let en = j.get("enabled").map(|v| v.as_bool())
                .unwrap_or(!ins[idx].get("enabled")
                    .map(|v| v.as_bool()).unwrap_or(false));
            if en {
                let others: Vec<J> = ins.iter().enumerate()
                    .filter(|(i, _)| *i != idx).map(|(_, v)| v.clone()).collect();
                let proto = ins[idx].get("protocol")
                    .map(|v| v.as_str()).unwrap_or("").to_string();
                let port = ins[idx].get("port")
                    .map(|v| v.as_f64()).unwrap_or(0.0) as u16;
                if let Some(msg) = foreign_conflict(root, &proto, port) {
                    return Err((409, format!("cannot enable: {msg}")));
                }
                if let Some((o, t)) = port_conflict(&others, &proto, port) {
                    return Err((409, format!(
                        "cannot enable: port {port}/{t} already used by \
                         inbound '{}' ({}): change one allocation port \
                         or disable the other first",
                        o.get("name").map(|v| v.as_str()).unwrap_or("?"),
                        o.get("protocol").map(|v| v.as_str()).unwrap_or("?"))));
                }
            }
            ins[idx].set("enabled", J::Bool(en));
            state.set("inbounds", J::Arr(ins));
            save(root, &state);
            panel_log::info(root, "inbound",
                &format!("id={id} enabled={en}"));
            Ok(status_json(root))
        }
        _ => Err((404, "unknown inbounds endpoint".into())),
    }
}

/// sing-box inbound JSON for one panel inbound + identities.
/// `manual_users` are operator users preserved on the primary.
pub fn inbound_json(root: &Path, inbound: &J,
                    idents: &[(String, String, String)],
                    manual_users: &[J]) -> Result<J, String> {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    let port = inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    let sni = inbound.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com");
    let id = inbound.get("id").map(|v| v.as_str()).unwrap_or("");
    let mut users: Vec<J> = manual_users.to_vec();
    for (name, uuid, _) in idents {
        users.push(match protocol {
            "vless-reality" => obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid)),
                ("flow", J::s("xtls-rprx-vision"))]),
            "vless-ws" | "vless-grpc" => obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid))]),
            "vmess-ws" | "vmess-tcp" => obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid)),
                ("alterId", J::Num(0.0))]),
            "trojan" | "anytls" | "hysteria2" => obj(vec![
                ("name", J::s(name)), ("password", J::s(uuid))]),
            "tuic" => obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid)),
                ("password", J::s(uuid))]),
            "shadowsocks" => obj(vec![
                ("name", J::s(name)),
                ("password", J::s(&ss_user_password(uuid)))]),
            _ => return Err(format!("unknown inbound protocol: {protocol}")),
        });
    }
    let tls_cert = |alpn: Option<&str>| -> Result<J, String> {
        ensure_cert(root, id, sni)?;
        let (crt, key) = cert_paths(root, id);
        let mut t = obj(vec![
            ("enabled", J::Bool(true)),
            ("server_name", J::s(sni)),
            ("certificate_path", J::s(&crt.display().to_string())),
            ("key_path", J::s(&key.display().to_string())),
        ]);
        if let Some(a) = alpn {
            t.set("alpn", J::Arr(vec![J::s(a)]));
        }
        Ok(t)
    };
    let mut ib = obj(vec![
        ("tag", J::s(&tag(inbound))),
        ("listen", J::s("::")),
        ("listen_port", J::Num(port as f64)),
        ("users", J::Arr(users)),
    ]);
    match protocol {
        "vless-reality" => {
            ib.set("type", J::s("vless"));
            ib.set("tls", obj(vec![
                ("enabled", J::Bool(true)),
                ("server_name", J::s(sni)),
                ("reality", obj(vec![
                    ("enabled", J::Bool(true)),
                    ("handshake", obj(vec![
                        ("server", J::s(sni)),
                        ("server_port", J::Num(443.0)),
                    ])),
                    ("private_key", J::s(inbound.get("private_key")
                        .map(|v| v.as_str()).unwrap_or(""))),
                    ("short_id", J::Arr(vec![J::s(inbound.get("short_id")
                        .map(|v| v.as_str()).unwrap_or(""))])),
                ])),
            ]));
        }
        "vless-ws" => {
            ib.set("type", J::s("vless"));
            ib.set("tls", tls_cert(None)?);
            ib.set("transport", obj(vec![
                ("type", J::s("ws")),
                ("path", J::s(inbound.get("path")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("/ws"))),
            ]));
        }
        "vless-grpc" => {
            ib.set("type", J::s("vless"));
            ib.set("tls", tls_cert(Some("h2"))?);
            ib.set("transport", obj(vec![
                ("type", J::s("grpc")),
                ("service_name", J::s(inbound.get("service_name")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("grpc"))),
            ]));
        }
        "vmess-ws" => {
            ib.set("type", J::s("vmess"));
            ib.set("tls", tls_cert(None)?);
            ib.set("transport", obj(vec![
                ("type", J::s("ws")),
                ("path", J::s(inbound.get("path")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("/ws"))),
            ]));
        }
        "vmess-tcp" => {
            ib.set("type", J::s("vmess"));
        }
        "trojan" => {
            ib.set("type", J::s("trojan"));
            ib.set("tls", tls_cert(None)?);
        }
        "shadowsocks" => {
            ib.set("type", J::s("shadowsocks"));
            ib.set("method", J::s("2022-blake3-aes-128-gcm"));
            ib.set("password", J::s(inbound.get("password")
                .map(|v| v.as_str()).unwrap_or("")));
        }
        "anytls" => {
            ib.set("type", J::s("anytls"));
            ib.set("tls", tls_cert(None)?);
        }
        "hysteria2" => {
            ib.set("type", J::s("hysteria2"));
            ib.set("tls", tls_cert(Some("h3"))?);
            let obfs = inbound.get("obfs_password")
                .map(|v| v.as_str()).unwrap_or("");
            if !obfs.is_empty() {
                ib.set("obfs", obj(vec![
                    ("type", J::s("salamander")),
                    ("password", J::s(obfs)),
                ]));
            }
        }
        "tuic" => {
            ib.set("type", J::s("tuic"));
            ib.set("congestion_control", J::s("bbr"));
            ib.set("tls", tls_cert(Some("h3"))?);
        }
        _ => return Err(format!("unknown inbound protocol: {protocol}")),
    }
    Ok(ib)
}

fn urlenc(s: &str) -> String { percent_encode(s) }

/// Inverse of percent_encode for the vmess JSON `ps` field (the
/// remark arrives already encoded for fragment use; vmess carries
/// it raw inside base64 JSON).
fn percent_decode_remark(s: &str) -> String {
    crate::crypto::url_decode(s)
}

/// Share link for one identity on one inbound. `sni`/`fingerprint`
/// overrides apply to Reality variant links.
pub fn link(inbound: &J, host: &str, uuid: &str, remark: &str,
            sni_override: &str, fingerprint: &str) -> String {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    let port = inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    let sni = if sni_override.is_empty() {
        inbound.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com")
    } else { sni_override };
    // Fragment is percent-encoded UTF-8: clients decode it back to
    // the exact emoji remark; raw emoji/space/# would corrupt it.
    let remark = &percent_encode(remark);
    // Cert pinning replaces allowInsecure where the link format
    // supports it (Xray-style vless/vmess/trojan). AnyTLS/Hy2/TUIC
    // links have no standard pin parameter: they carry pinSHA256
    // for clients that read it AND keep insecure=1 (documented);
    // their sing-box/Clash sub entries are pinned properly.
    let pin = inbound.get("cert_fingerprint").map(|v| v.as_str()).unwrap_or("");
    let pin_q = if pin.is_empty() { String::new() }
        else { format!("&pinSHA256={pin}") };
    match protocol {
        "vless-reality" => format!(
            "vless://{uuid}@{host}:{port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={sni}&fp={fingerprint}&pbk={}&sid={}&type=tcp#{remark}",
            inbound.get("public_key").map(|v| v.as_str()).unwrap_or(""),
            inbound.get("short_id").map(|v| v.as_str()).unwrap_or("")),
        "vless-ws" => format!(
            "vless://{uuid}@{host}:{port}?encryption=none&security=tls&sni={sni}&fp={fingerprint}&type=ws&path={}&host={sni}{pin_q}#{remark}",
            urlenc(inbound.get("path").map(|v| v.as_str())
                .filter(|p| !p.is_empty()).unwrap_or("/ws"))),
        "vless-grpc" => format!(
            "vless://{uuid}@{host}:{port}?encryption=none&security=tls&sni={sni}&fp={fingerprint}&type=grpc&serviceName={}{pin_q}#{remark}",
            urlenc(inbound.get("service_name").map(|v| v.as_str())
                .filter(|p| !p.is_empty()).unwrap_or("grpc"))),
        "vmess-ws" | "vmess-tcp" => {
            let ws = protocol == "vmess-ws";
            let mut j = obj(vec![
                ("v", J::s("2")), ("ps", J::s(&percent_decode_remark(remark))),
                ("add", J::s(host)), ("port", J::s(&port.to_string())),
                ("id", J::s(uuid)), ("aid", J::s("0")),
                ("scy", J::s("auto")),
                ("net", J::s(if ws { "ws" } else { "tcp" })),
                ("type", J::s("none")),
                ("host", J::s(if ws { sni } else { "" })),
                ("path", J::s(if ws { inbound.get("path")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("/ws") } else { "" })),
                ("tls", J::s(if ws { "tls" } else { "" })),
                ("sni", J::s(if ws { sni } else { "" })),
                ("fp", J::s(fingerprint)),
            ]);
            if ws && !pin.is_empty() { j.set("pinSHA256", J::s(pin)); }
            format!("vmess://{}", crypto::b64(j.render().as_bytes()))
        }
        "trojan" => format!(
            "trojan://{uuid}@{host}:{port}?security=tls&sni={sni}&fp={fingerprint}{pin_q}&type=tcp#{remark}"),
        "shadowsocks" => format!(
            "ss://2022-blake3-aes-128-gcm:{}:{}@{host}:{port}#{remark}",
            urlenc(inbound.get("password").map(|v| v.as_str()).unwrap_or("")),
            urlenc(&ss_user_password(uuid))),
        "anytls" => format!(
            "anytls://{uuid}@{host}:{port}?sni={sni}&fp={fingerprint}{pin_q}&insecure=1#{remark}"),
        "hysteria2" => {
            let obfs = inbound.get("obfs_password")
                .map(|v| v.as_str()).unwrap_or("");
            let obfs_q = if obfs.is_empty() { String::new() } else {
                format!("&obfs=salamander&obfs-password={}", urlenc(obfs))
            };
            format!("hysteria2://{uuid}@{host}:{port}?sni={sni}{pin_q}&insecure=1{obfs_q}#{remark}")
        }
        "tuic" => format!(
            "tuic://{uuid}:{uuid}@{host}:{port}?sni={sni}&congestion_control=bbr&udp_relay_mode=native{pin_q}&insecure=1&alpn=h3#{remark}"),
        _ => String::new(),
    }
}

/// sing-box client outbound JSON for one link.
pub fn client_outbound(inbound: &J, host: &str, uuid: &str,
                       remark: &str, sni_override: &str,
                       fingerprint: &str) -> J {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    let port = inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    let sni = if sni_override.is_empty() {
        inbound.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com")
    } else { sni_override };
    let cert_pem = inbound.get("cert_pem").map(|v| v.as_str()).unwrap_or("");
    let tls = |alpn: Option<&str>| {
        // Pinned: embed the self-signed cert, insecure:false.
        // No PEM on record (pre-pinning state) = legacy insecure.
        let mut t = obj(vec![
            ("enabled", J::Bool(true)),
            ("server_name", J::s(sni)),
            ("insecure", J::Bool(cert_pem.is_empty())),
            ("utls", obj(vec![("enabled", J::Bool(true)),
                              ("fingerprint", J::s(fingerprint))])),
        ]);
        if !cert_pem.is_empty() {
            t.set("certificate", J::Arr(cert_pem.lines()
                .map(|l| J::s(l)).collect()));
        }
        if let Some(a) = alpn { t.set("alpn", J::Arr(vec![J::s(a)])); }
        t
    };
    let mut o = obj(vec![
        ("tag", J::s(remark)),
        ("server", J::s(host)),
        ("server_port", J::Num(port)),
    ]);
    match protocol {
        "vless-reality" => {
            o.set("type", J::s("vless"));
            o.set("uuid", J::s(uuid));
            o.set("flow", J::s("xtls-rprx-vision"));
            o.set("tls", obj(vec![
                ("enabled", J::Bool(true)),
                ("server_name", J::s(sni)),
                ("utls", obj(vec![("enabled", J::Bool(true)),
                                  ("fingerprint", J::s(fingerprint))])),
                ("reality", obj(vec![
                    ("enabled", J::Bool(true)),
                    ("public_key", J::s(inbound.get("public_key")
                        .map(|v| v.as_str()).unwrap_or(""))),
                    ("short_id", J::s(inbound.get("short_id")
                        .map(|v| v.as_str()).unwrap_or(""))),
                ])),
            ]));
        }
        "vless-ws" => {
            o.set("type", J::s("vless"));
            o.set("uuid", J::s(uuid));
            o.set("tls", tls(None));
            o.set("transport", obj(vec![
                ("type", J::s("ws")),
                ("path", J::s(inbound.get("path")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("/ws"))),
                ("headers", obj(vec![("Host", J::s(sni))])),
            ]));
        }
        "vless-grpc" => {
            o.set("type", J::s("vless"));
            o.set("uuid", J::s(uuid));
            o.set("tls", tls(Some("h2")));
            o.set("transport", obj(vec![
                ("type", J::s("grpc")),
                ("service_name", J::s(inbound.get("service_name")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("grpc"))),
            ]));
        }
        "vmess-ws" => {
            o.set("type", J::s("vmess"));
            o.set("uuid", J::s(uuid));
            o.set("security", J::s("auto"));
            o.set("alter_id", J::Num(0.0));
            o.set("tls", tls(None));
            o.set("transport", obj(vec![
                ("type", J::s("ws")),
                ("path", J::s(inbound.get("path")
                    .map(|v| v.as_str()).filter(|p| !p.is_empty())
                    .unwrap_or("/ws"))),
                ("headers", obj(vec![("Host", J::s(sni))])),
            ]));
        }
        "vmess-tcp" => {
            o.set("type", J::s("vmess"));
            o.set("uuid", J::s(uuid));
            o.set("security", J::s("auto"));
            o.set("alter_id", J::Num(0.0));
        }
        "trojan" => {
            o.set("type", J::s("trojan"));
            o.set("password", J::s(uuid));
            o.set("tls", tls(None));
        }
        "shadowsocks" => {
            o.set("type", J::s("shadowsocks"));
            o.set("method", J::s("2022-blake3-aes-128-gcm"));
            o.set("password", J::s(&format!("{}:{}",
                inbound.get("password").map(|v| v.as_str()).unwrap_or(""),
                ss_user_password(uuid))));
        }
        "anytls" => {
            o.set("type", J::s("anytls"));
            o.set("password", J::s(uuid));
            o.set("tls", tls(None));
        }
        "hysteria2" => {
            o.set("type", J::s("hysteria2"));
            o.set("password", J::s(uuid));
            o.set("tls", tls(Some("h3")));
            let obfs = inbound.get("obfs_password")
                .map(|v| v.as_str()).unwrap_or("");
            if !obfs.is_empty() {
                o.set("obfs", obj(vec![
                    ("type", J::s("salamander")),
                    ("password", J::s(obfs)),
                ]));
            }
        }
        "tuic" => {
            o.set("type", J::s("tuic"));
            o.set("uuid", J::s(uuid));
            o.set("password", J::s(uuid));
            o.set("congestion_control", J::s("bbr"));
            o.set("udp_relay_mode", J::s("native"));
            o.set("tls", tls(Some("h3")));
        }
        _ => { o.set("type", J::s("direct")); }
    }
    o
}

/// Clash/mihomo proxy YAML block for one link.
pub fn clash_proxy(inbound: &J, host: &str, uuid: &str,
                   remark: &str, sni_override: &str,
                   fingerprint: &str) -> String {
    let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
    let port = inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    let sni = if sni_override.is_empty() {
        inbound.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com")
    } else { sni_override };
    let head = format!("  - name: {}\n", yaml_dquote(remark));
    // Pinned: skip-cert-verify:false + SHA256 fingerprint
    // (colon-separated hex, mihomo format). No fingerprint on
    // record = legacy skip-cert-verify:true.
    let fp_hex = inbound.get("cert_fingerprint").map(|v| v.as_str()).unwrap_or("");
    let (skip, fp_line) = if fp_hex.len() == 64 {
        let colon: Vec<String> = (0..32)
            .map(|i| fp_hex[i * 2..i * 2 + 2].to_string()).collect();
        ("false", format!("    fingerprint: {}\n", colon.join(":")))
    } else { ("true", String::new()) };
    match protocol {
        "vless-reality" => format!(
            "{head}    type: vless\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    network: tcp\n    tls: true\n    udp: true\n    flow: xtls-rprx-vision\n    servername: {sni}\n    client-fingerprint: {fingerprint}\n    reality-opts:\n      public-key: {}\n      short-id: \"{}\"\n",
            inbound.get("public_key").map(|v| v.as_str()).unwrap_or(""),
            inbound.get("short_id").map(|v| v.as_str()).unwrap_or("")),
        "vless-ws" => format!(
            "{head}    type: vless\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    network: ws\n    tls: true\n    udp: true\n    servername: {sni}\n    client-fingerprint: {fingerprint}\n    skip-cert-verify: {skip}\n{fp_line}    ws-opts:\n      path: \"{}\"\n      headers:\n        Host: {sni}\n",
            inbound.get("path").map(|v| v.as_str())
                .filter(|p| !p.is_empty()).unwrap_or("/ws")),
        "vless-grpc" => format!(
            "{head}    type: vless\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    network: grpc\n    tls: true\n    udp: true\n    servername: {sni}\n    client-fingerprint: {fingerprint}\n    skip-cert-verify: {skip}\n{fp_line}    grpc-opts:\n      grpc-service-name: \"{}\"\n",
            inbound.get("service_name").map(|v| v.as_str())
                .filter(|p| !p.is_empty()).unwrap_or("grpc")),
        "vmess-ws" => format!(
            "{head}    type: vmess\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    alterId: 0\n    cipher: auto\n    network: ws\n    tls: true\n    udp: true\n    servername: {sni}\n    client-fingerprint: {fingerprint}\n    skip-cert-verify: {skip}\n{fp_line}    ws-opts:\n      path: \"{}\"\n      headers:\n        Host: {sni}\n",
            inbound.get("path").map(|v| v.as_str())
                .filter(|p| !p.is_empty()).unwrap_or("/ws")),
        "vmess-tcp" => format!(
            "{head}    type: vmess\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    alterId: 0\n    cipher: auto\n    network: tcp\n    udp: true\n"),
        "trojan" => format!(
            "{head}    type: trojan\n    server: {host}\n    port: {port}\n    password: {uuid}\n    udp: true\n    sni: {sni}\n    client-fingerprint: {fingerprint}\n    skip-cert-verify: {skip}\n{fp_line}"),
        "shadowsocks" => format!(
            "{head}    type: ss\n    server: {host}\n    port: {port}\n    cipher: 2022-blake3-aes-128-gcm\n    password: \"{}:{}\"\n    udp: true\n",
            inbound.get("password").map(|v| v.as_str()).unwrap_or(""),
            ss_user_password(uuid)),
        "anytls" => format!(
            "{head}    type: anytls\n    server: {host}\n    port: {port}\n    password: {uuid}\n    udp: true\n    sni: {sni}\n    client-fingerprint: {fingerprint}\n    skip-cert-verify: {skip}\n{fp_line}"),
        "hysteria2" => {
            let obfs = inbound.get("obfs_password")
                .map(|v| v.as_str()).unwrap_or("");
            let obfs_y = if obfs.is_empty() { String::new() } else {
                format!("    obfs: salamander\n    obfs-password: \"{obfs}\"\n")
            };
            format!("{head}    type: hysteria2\n    server: {host}\n    port: {port}\n    password: {uuid}\n    sni: {sni}\n    skip-cert-verify: {skip}\n{fp_line}{obfs_y}")
        }
        "tuic" => format!(
            "{head}    type: tuic\n    server: {host}\n    port: {port}\n    uuid: {uuid}\n    password: {uuid}\n    sni: {sni}\n    congestion-controller: bbr\n    udp-relay-mode: native\n    alpn: [h3]\n    skip-cert-verify: {skip}\n{fp_line}"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("gg-in-test-{}-{tag}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        root
    }

    #[test]
    fn primary_migration_and_crud_validation() {
        let root = tmp_root("mig");
        let base = panel_log::base_dir(&root);
        std::fs::write(base.join("etc/reality.json"),
            r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab"}"#).unwrap();
        std::fs::write(base.join("etc/sing-box.json"),
            r#"{"inbounds":[{"type":"vless","tag":"reality-in","listen_port":28443,"users":[],"tls":{"server_name":"www.microsoft.com","reality":{"private_key":"PRIV","short_id":["ab"]}}}]}"#).unwrap();
        let state = load(&root);
        let ins = list(&state);
        assert_eq!(ins.len(), 1);
        assert_eq!(ins[0].get("port").unwrap().as_f64(), 28443.0);
        assert_eq!(ins[0].get("private_key").unwrap().as_str(), "PRIV");
        assert_eq!(ins[0].get("public_key").unwrap().as_str(), "PBK");
        // secrets masked in API status
        assert!(!status_json(&root).contains("PRIV"));
        // add hysteria2 on same port as primary: UDP+TCP coexist
        let out = api(&root, "POST", "/api/inbounds",
            r#"{"name":"Hy2","protocol":"hysteria2","port":28443}"#).unwrap();
        assert!(out.contains("\"udp\":true"), "{out}");
        assert!(out.contains("\"self_signed\":true"), "{out}");
        // duplicate TCP port rejected
        assert_eq!(api(&root, "POST", "/api/inbounds",
            r#"{"name":"Trojan","protocol":"trojan","port":28443}"#)
            .unwrap_err().0, 409);
        // UDP+UDP same port rejected, naming the conflict (TUIC
        // after Hysteria2 on 25591 = Mahdi's bind failure)
        let e = api(&root, "POST", "/api/inbounds",
            r#"{"name":"Tuic","protocol":"tuic","port":28443}"#).unwrap_err();
        assert_eq!(e.0, 409);
        assert!(e.1.contains("28443/udp") && e.1.contains("Hy2"), "{}", e.1);
        // Shadowsocks binds TCP+UDP: TUIC on its port rejected too
        api(&root, "POST", "/api/inbounds",
            r#"{"name":"SS","protocol":"shadowsocks","port":28444}"#).unwrap();
        assert_eq!(api(&root, "POST", "/api/inbounds",
            r#"{"name":"Tuic2","protocol":"tuic","port":28444}"#)
            .unwrap_err().0, 409);
        // disabled UDP inbound does not block; enabling it later
        // against an enabled UDP inbound is rejected at toggle
        api(&root, "POST", "/api/inbounds",
            r#"{"name":"TuicOff","protocol":"tuic","port":28443,"enabled":false}"#).unwrap();
        let e = api(&root, "POST", "/api/inbounds/toggle",
            r#"{"id":"tuicoff","enabled":true}"#).unwrap_err();
        assert_eq!(e.0, 409);
        assert!(e.1.contains("Hy2"), "{}", e.1);
        // reserved panel port rejected
        assert!(api(&root, "POST", "/api/inbounds",
            r#"{"name":"X","protocol":"trojan","port":12053}"#).is_err());
        // primary cannot be deleted
        assert!(api(&root, "POST", "/api/inbounds/delete",
            r#"{"id":"primary"}"#).is_err());
        // reality extra inbound gets own keypair
        api(&root, "POST", "/api/inbounds",
            r#"{"name":"Reality2","protocol":"vless-reality","port":29001,"sni":"www.apple.com"}"#).unwrap();
        let ins = list(&load(&root));
        let r2 = find(&ins, "reality2").unwrap();
        assert_eq!(r2.get("public_key").unwrap().as_str().len(), 43);
        assert_ne!(r2.get("private_key").unwrap().as_str(), "PRIV");
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn inbound_json_and_links_per_protocol() {
        let root = tmp_root("proto");
        let idents = vec![("ali".to_string(),
            "bbbbbbbb-2222-4222-8222-222222222222".to_string(),
            "direct".to_string())];
        let mut port = 29100u16;
        for protocol in PROTOCOLS {
            port += 1;
            let mut ib = blank(&format!("t-{protocol}"), protocol, protocol, port);
            provision(&root, &mut ib).unwrap();
            let json = inbound_json(&root, &ib, &idents, &[]).unwrap();
            assert_eq!(json.get("listen_port").unwrap().as_f64(), port as f64);
            assert_eq!(json.get("users").unwrap().as_arr().len(), 1);
            let link = link(&ib, "node.example.com",
                "bbbbbbbb-2222-4222-8222-222222222222", "R", "", "chrome");
            if !protocol.starts_with("vmess") {
                assert!(link.contains("node.example.com"), "{protocol}: {link}");
            }
            if protocol.starts_with("vmess") {
                assert!(link.starts_with("vmess://"), "{link}");
            } else {
                assert!(link.ends_with("#R"), "{protocol}: {link}");
            }
            let client = client_outbound(&ib, "node.example.com",
                "bbbbbbbb-2222-4222-8222-222222222222", "R", "", "chrome");
            assert!(client.get("type").is_some());
            assert!(!clash_proxy(&ib, "node.example.com",
                "bbbbbbbb-2222-4222-8222-222222222222", "R", "", "chrome")
                .is_empty(), "{protocol}");
        }
        // self-signed trojan link is cert-pinned, no allowInsecure
        let mut ib = blank("t-trojan", "T", "trojan", 29200);
        provision(&root, &mut ib).unwrap();
        let l = link(&ib, "h", "u", "R", "", "chrome");
        assert!(l.contains("pinSHA256="), "{l}");
        assert!(!l.contains("allowInsecure"), "{l}");
        assert!(!l.contains("insecure=1"), "{l}");
        let fp = ib.get("cert_fingerprint").unwrap().as_str();
        assert_eq!(fp.len(), 64);
        assert!(l.contains(fp), "{l}");
        // sing-box client embeds cert, insecure:false
        let c = client_outbound(&ib, "h", "u", "R", "", "chrome");
        let tls = c.get("tls").unwrap();
        assert_eq!(tls.get("insecure").unwrap().as_bool(), false);
        assert!(tls.get("certificate").unwrap().render()
            .contains("BEGIN CERTIFICATE"));
        // clash pinned
        let y = clash_proxy(&ib, "h", "u", "R", "", "chrome");
        assert!(y.contains("skip-cert-verify: false"), "{y}");
        assert!(y.contains("fingerprint: "), "{y}");
        // vmess-ws link decodes to JSON with pin + alterId 0
        let mut vm = blank("t-vmess", "VM", "vmess-ws", 29201);
        provision(&root, &mut vm).unwrap();
        let vl = link(&vm, "node.example.com",
            "bbbbbbbb-2222-4222-8222-222222222222", "VM R", "", "chrome");
        let decoded = crypto::b64_decode(vl.strip_prefix("vmess://").unwrap())
            .unwrap();
        let vj = parse_json(&String::from_utf8(decoded).unwrap()).unwrap();
        assert_eq!(vj.get("net").unwrap().as_str(), "ws");
        assert_eq!(vj.get("aid").unwrap().as_str(), "0");
        assert_eq!(vj.get("ps").unwrap().as_str(), "VM R");
        assert_eq!(vj.get("pinSHA256").unwrap().as_str().len(), 64);
        std::env::remove_var("GAK_HOME");
    }
    #[test]
    fn proc_net_parse_and_foreign_listener() {
        // LISTEN 25291 (0x62CB), TIME_WAIT 25338 ignored, UDP bound.
        let tcp = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:62CB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1 x\n\
   1: 00000000:6302 00000000:0000 06 00000000:00000000 00:00000000 00000000     0        0 222 1 x\n";
        assert_eq!(parse_proc_net(tcp, false), vec![(25291, 111)]);
        let root = tmp_root("foreign");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let holder = foreign_listener(&root, port, false)
            .expect("our own test listener is foreign to grandgetta");
        assert!(holder.contains("pid"), "{holder}");
        let msg = foreign_conflict(&root, "vless-reality", port).unwrap();
        assert!(msg.contains("SSH port"), "{msg}");
        drop(listener);
        std::env::remove_var("GAK_HOME");
    }
}
