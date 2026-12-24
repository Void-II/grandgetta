//! Sandbox (Altare / no-systemd) native panel <-> sing-box sync.
//!
//! In sandbox mode the panel and the sing-box Reality inbound live in
//! the same user-space tree (~/.gak-panel). This module is the wiring
//! that was missing: panel users and the selected panel outbound
//! (proxy SOCKS/HTTP, or a GrandBridge exit: Firefox/Tor/WARP/
//! Psiphon/SSH/VPNGate/HTTP/SOCKS5) are merged into the EXISTING
//! sing-box config, preserving the Reality inbound (TLS, listen,
//! allocation port), manually-added users and unrelated config.
//! The merged config is validated with `sing-box check` before an
//! atomic replace, and singbox is restarted only when the config
//! actually changed. Fail-closed: a selected-but-unhealthy exit
//! routes to `blocked`, never silently direct.
//!
//! Enabled only when GAK_SANDBOX=1 (set by the sandbox installer in
//! the panel service env); root/full installs are untouched.
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::helpers::{obj, parse_json, write_secret_file, J};

static SYNC_LOCK: Mutex<()> = Mutex::new(());

pub fn enabled() -> bool {
    matches!(std::env::var("GAK_SANDBOX").unwrap_or_default().as_str(),
             "1" | "true" | "yes")
}

fn base(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_HOME") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    root.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| root.to_path_buf())
}
fn cfg_path(root: &Path) -> PathBuf {
    for k in ["GAK_SINGBOX_CONFIG", "GAK_ENGINE_SINGBOX_CONFIG"] {
        if let Ok(p) = std::env::var(k) {
            if !p.is_empty() { return PathBuf::from(p); }
        }
    }
    base(root).join("etc/sing-box.json")
}
fn sb_bin(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_SINGBOX_BIN") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    base(root).join("bin/sing-box")
}
fn state_path(root: &Path) -> PathBuf { base(root).join("etc/sandbox-sync-state.json") }
fn users_file(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_USERS_FILE") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    base(root).join("users.json")
}
fn load_json(p: &Path) -> Option<J> {
    std::fs::read_to_string(p).ok().and_then(|s| parse_json(&s).ok())
}
fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn load_users(root: &Path) -> Result<Vec<J>, String> {
    let f = users_file(root);
    if crate::storage::mode(&f) == crate::storage::Mode::Sqlite {
        let conn = crate::storage::Conn::open(&crate::storage::db_path(&f))?;
        return conn.all();
    }
    match std::fs::read_to_string(&f) {
        Ok(t) => crate::helpers::parse_users_json(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("users file unreadable: {e}")),
    }
}

fn user_active(u: &J, now: u64) -> bool {
    if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) { return false; }
    if u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty() { return false; }
    let exp = u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
    if exp > 0 && exp < now { return false; }
    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    if cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0)
        >= cap * 1073741824.0 { return false; }
    true
}

/// Parse a WireGuard client config (WARP wgcf profile, Mozilla VPN
/// export, any standard wg-quick file) into sing-box outbound fields.
pub fn parse_wg_config(text: &str) -> Result<J, String> {
    let (mut privk, mut addr, mut pubk, mut endpoint, mut psk, mut reserved) =
        (String::new(), Vec::new(), String::new(), String::new(), String::new(), Vec::new());
    let mut section = "";
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') { section = line; continue; }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match (section, k.as_str()) {
            ("[Interface]", "privatekey") => privk = v.to_string(),
            ("[Interface]", "address") =>
                addr = v.split(',').map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()).collect(),
            ("[Peer]", "publickey") => pubk = v.to_string(),
            ("[Peer]", "endpoint") => endpoint = v.to_string(),
            ("[Peer]", "presharedkey") => psk = v.to_string(),
            ("[Peer]", "reserved") =>
                reserved = v.split(',').filter_map(|s| s.trim().parse::<f64>().ok()).collect(),
            _ => {}
        }
    }
    if privk.is_empty() || pubk.is_empty() || endpoint.is_empty() || addr.is_empty() {
        return Err("wireguard config needs Interface PrivateKey+Address and Peer PublicKey+Endpoint".into());
    }
    let (host, port) = split_endpoint(&endpoint)
        .ok_or("wireguard Endpoint must be host:port")?;
    // sing-box >= 1.11: WireGuard is an endpoint, not an outbound.
    let mut peer = obj(vec![
        ("address", J::s(&host)), ("port", J::Num(port as f64)),
        ("public_key", J::s(&pubk)),
        ("allowed_ips", J::Arr(vec![J::s("0.0.0.0/0"), J::s("::/0")])),
        ("persistent_keepalive_interval", J::Num(25.0)),
    ]);
    if !psk.is_empty() { peer.set("pre_shared_key", J::s(&psk)); }
    if reserved.len() == 3 {
        peer.set("reserved", J::Arr(reserved.iter().map(|n| J::Num(*n)).collect()));
    }
    Ok(obj(vec![
        ("type", J::s("wireguard")), ("tag", J::s("proxy-out")),
        ("mtu", J::Num(1280.0)),
        ("address", J::Arr(addr.iter().map(|a| J::s(a)).collect())),
        ("private_key", J::s(&privk)),
        ("peers", J::Arr(vec![peer])),
    ]))
}

fn split_endpoint(ep: &str) -> Option<(String, u16)> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = ep.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

fn socks_outbound(host: &str, port: f64, user: &str, pass: &str) -> J {
    let mut o = obj(vec![
        ("type", J::s("socks")), ("tag", J::s("proxy-out")),
        ("server", J::s(host)), ("server_port", J::Num(port)),
        ("version", J::s("5")),
    ]);
    if !user.is_empty() {
        o.set("username", J::s(user));
        o.set("password", J::s(pass));
    }
    o
}
fn http_outbound(host: &str, port: f64, user: &str, pass: &str) -> J {
    let mut o = obj(vec![
        ("type", J::s("http")), ("tag", J::s("proxy-out")),
        ("server", J::s(host)), ("server_port", J::Num(port)),
    ]);
    if !user.is_empty() {
        o.set("username", J::s(user));
        o.set("password", J::s(pass));
    }
    o
}

/// Outbound for one GrandBridge exit record. WireGuard fields (WARP /
/// Firefox import) win; kind=http is an HTTP proxy; every other kind
/// (firefox/tor/psiphon/ssh/vpngate/socks5/warp-adapter) is a local
/// SOCKS5 adapter endpoint.
pub fn exit_outbound(e: &J) -> Result<J, String> {
    if let Some(wg) = e.get("wg_config").map(|v| v.as_str()).filter(|s| !s.is_empty()) {
        return parse_wg_config(wg);
    }
    let host = e.get("host").map(|v| v.as_str()).unwrap_or("");
    let port = e.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    if host.is_empty() || !(1.0..=65535.0).contains(&port) {
        return Err("exit needs host:port (local adapter) or a WireGuard config".into());
    }
    let user = e.get("username").map(|v| v.as_str()).unwrap_or("");
    let pass = e.get("password").map(|v| v.as_str()).unwrap_or("");
    Ok(if e.get("kind").map(|v| v.as_str()) == Some("http") {
        http_outbound(host, port, user, pass)
    } else {
        socks_outbound(host, port, user, pass)
    })
}

pub struct Outcome {
    pub configured: bool,
    pub changed: bool,
    pub restarted: bool,
    pub active_users: usize,
    pub outbound: String,
}
impl Outcome {
    pub fn json(&self) -> J {
        obj(vec![
            ("configured", J::Bool(self.configured)),
            ("changed", J::Bool(self.changed)),
            ("restarted", J::Bool(self.restarted)),
            ("active_users", J::Num(self.active_users as f64)),
            ("outbound", J::s(&self.outbound)),
        ])
    }
}

/// Pure merge: panel users + selected outbound into an existing
/// sing-box config. Returns (new_config, new_managed_state, outbound_label).
pub fn merge_config(cfg: &J, users: &[J], proxy: &J, bridge: &J,
                    managed: &J, now: u64) -> Result<(J, J, String), String> {
    let mut cfg = cfg.clone();
    let inbounds = cfg.get_mut("inbounds")
        .ok_or("sing-box config has no inbounds")?;
    let inbound = match inbounds {
        J::Arr(a) => a.iter_mut()
            .find(|i| i.get("type").map(|v| v.as_str()) == Some("vless"))
            .ok_or("sing-box config has no VLESS inbound")?,
        _ => return Err("sing-box inbounds is not an array".into()),
    };
    let active: Vec<&J> = users.iter().filter(|u| user_active(u, now)).collect();
    let panel_uuids: Vec<&str> = active.iter()
        .map(|u| u.get("uuid").map(|v| v.as_str()).unwrap_or("")).collect();
    let panel_names: Vec<&str> = active.iter()
        .map(|u| u.get("name").map(|v| v.as_str()).unwrap_or("")).collect();
    let managed_uuids: Vec<String> = managed.get("managed_uuids")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
    let existing: Vec<J> = inbound.get("users")
        .map(|v| v.as_arr().to_vec()).unwrap_or_default();
    // Keep manual users (never panel-managed); a same-name panel user
    // takes over the manual one; managed-but-inactive users drop out
    // (disable / expiry / cap / delete).
    let mut merged: Vec<J> = existing.into_iter().filter(|u| {
        let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
        let name = u.get("name").map(|v| v.as_str()).unwrap_or("");
        !managed_uuids.iter().any(|m| m == uuid)
            && !panel_uuids.contains(&uuid)
            && !panel_names.contains(&name)
    }).collect();
    for u in &active {
        merged.push(obj(vec![
            ("name", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
            ("uuid", J::s(u.get("uuid").map(|v| v.as_str()).unwrap_or(""))),
            ("flow", J::s("xtls-rprx-vision")),
        ]));
    }
    inbound.set("users", J::Arr(merged));

    // ---- outbound selection: active bridge exit > panel proxy > direct
    let mut managed_outbound = managed.get("managed_outbound")
        .map(|v| v.as_bool()).unwrap_or(false);
    let mut label = "direct".to_string();
    let mut new_out: Option<Option<J>> = None; // Some(None)=direct, Some(Some)=proxy-out
    let bridge_on = bridge.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
    let active_label = bridge.get("active_label")
        .map(|v| v.as_str()).unwrap_or("").to_string();
    if bridge_on && !active_label.is_empty() {
        let exit = bridge.get("exits").and_then(|v| v.as_arr().iter()
            .find(|e| e.get("label").map(|x| x.as_str()) == Some(active_label.as_str())));
        match exit {
            Some(e) if e.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                && e.get("healthy").map(|v| v.as_bool()).unwrap_or(false) => {
                let kind = e.get("kind").map(|v| v.as_str()).unwrap_or("");
                new_out = Some(Some(exit_outbound(e)?));
                label = format!("{kind}:{active_label}");
            }
            // Selected but missing/disabled/unhealthy: fail closed.
            _ => {
                new_out = Some(Some(obj(vec![
                    ("type", J::s("block")), ("tag", J::s("proxy-out"))])));
                label = format!("blocked:{active_label}");
            }
        }
        managed_outbound = true;
    } else if proxy.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
        && !proxy.get("host").map(|v| v.as_str()).unwrap_or("").is_empty() {
        let host = proxy.get("host").map(|v| v.as_str()).unwrap_or("");
        let port = proxy.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
        let user = proxy.get("username").map(|v| v.as_str()).unwrap_or("");
        let pass = proxy.get("password").map(|v| v.as_str()).unwrap_or("");
        let kind = if proxy.get("protocol").map(|v| v.as_str()) == Some("http") {
            new_out = Some(Some(http_outbound(host, port, user, pass))); "http"
        } else {
            new_out = Some(Some(socks_outbound(host, port, user, pass))); "socks"
        };
        label = format!("proxy:{kind}");
        managed_outbound = true;
    } else if managed_outbound {
        new_out = Some(None);
        managed_outbound = false;
    }
    if let Some(out) = new_out {
        let mut outs: Vec<J> = cfg.get("outbounds")
            .map(|v| v.as_arr().iter()
                .filter(|o| o.get("tag").map(|t| t.as_str()) != Some("proxy-out"))
                .cloned().collect())
            .unwrap_or_default();
        if !outs.iter().any(|o| o.get("tag").map(|t| t.as_str()) == Some("direct")) {
            outs.push(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]));
        }
        // WireGuard lives in endpoints[] (sing-box >= 1.11); every
        // other outbound type lives in outbounds[]. Exactly one
        // proxy-out across both, route.final points at it.
        let mut endpoints: Vec<J> = cfg.get("endpoints")
            .map(|v| v.as_arr().iter()
                .filter(|o| o.get("tag").map(|t| t.as_str()) != Some("proxy-out"))
                .cloned().collect())
            .unwrap_or_default();
        let final_tag = if out.is_some() { "proxy-out" } else { "direct" };
        if let Some(o) = out {
            if o.get("type").map(|v| v.as_str()) == Some("wireguard") {
                endpoints.push(o);
            } else {
                outs.push(o);
            }
        }
        cfg.set("outbounds", J::Arr(outs));
        if endpoints.is_empty() {
            if let J::Obj(m) = &mut cfg { m.retain(|(k, _)| k != "endpoints"); }
        } else {
            cfg.set("endpoints", J::Arr(endpoints));
        }
        let mut route = cfg.get("route").cloned().unwrap_or_else(|| obj(vec![]));
        route.set("final", J::s(final_tag));
        cfg.set("route", route);
    } else {
        // Manual outbound untouched; report what route.final says.
        label = cfg.get("route").and_then(|r| r.get("final"))
            .map(|v| v.as_str().to_string()).unwrap_or_else(|| "direct".into());
    }
    let new_managed = obj(vec![
        ("managed_uuids", J::Arr(panel_uuids.iter().map(|u| J::s(u)).collect())),
        ("managed_outbound", J::Bool(managed_outbound)),
        ("outbound", J::s(&label)),
        ("synced_at", J::Num(now as f64)),
    ]);
    Ok((cfg, new_managed, label))
}

fn restart_singbox(root: &Path) -> Result<bool, String> {
    let cmd = std::env::var("GAK_SINGBOX_RESTART_CMD").unwrap_or_default();
    if cmd.is_empty() { return Ok(false); }
    let out = Command::new("sh").arg("-c").arg(&cmd)
        .env("GAK_HOME", base(root))
        .output().map_err(|e| format!("restart command failed to run: {e}"))?;
    if out.status.success() { Ok(true) } else {
        Err(format!("singbox restart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Full sync against the live files. No-op (configured=false) when
/// sandbox mode is off.
pub fn sync(root: &Path) -> Result<Outcome, String> {
    if !enabled() {
        return Ok(Outcome { configured: false, changed: false, restarted: false,
                            active_users: 0, outbound: String::new() });
    }
    let _guard = SYNC_LOCK.lock().unwrap();
    let cfg_file = cfg_path(root);
    let cfg_text = std::fs::read_to_string(&cfg_file)
        .map_err(|e| format!("sing-box config unreadable ({}): {e}", cfg_file.display()))?;
    let cfg = parse_json(&cfg_text).map_err(|e| format!("sing-box config invalid JSON: {e}"))?;
    let users = load_users(root)?;
    let proxy = load_json(&root.join("proxy/state.json")).unwrap_or_else(|| obj(vec![]));
    let bridge = load_json(&root.join("bridge/state.json")).unwrap_or_else(|| obj(vec![]));
    let managed = load_json(&state_path(root)).unwrap_or_else(|| obj(vec![]));
    let now = now_s();
    let active = users.iter().filter(|u| user_active(u, now)).count();
    let (merged, new_managed, label) = merge_config(&cfg, &users, &proxy, &bridge, &managed, now)?;
    let new_text = format!("{}\n", merged.render());
    let old_norm = format!("{}\n", cfg.render());
    if new_text == old_norm {
        let _ = write_secret_file(&state_path(root), &new_managed.render());
        return Ok(Outcome { configured: true, changed: false, restarted: false,
                            active_users: active, outbound: label });
    }
    // Validate before replacing: sing-box check on a staged copy.
    let bin = sb_bin(root);
    if bin.exists() {
        let staged = cfg_file.with_extension("json.check");
        write_secret_file(&staged, &new_text)?;
        let chk = Command::new(&bin).args(["check", "-c"])
            .arg(&staged).output();
        let _ = std::fs::remove_file(&staged);
        match chk {
            Ok(o) if o.status.success() => {}
            Ok(o) => return Err(format!("sing-box check failed, keeping old config: {}",
                String::from_utf8_lossy(&o.stderr).trim())),
            Err(e) => return Err(format!("sing-box check could not run: {e}")),
        }
    }
    if let Ok(old) = std::fs::read_to_string(&cfg_file) {
        let _ = write_secret_file(
            &cfg_file.with_file_name("sing-box.json.bak-sandbox-sync"), &old);
    }
    write_secret_file(&cfg_file, &new_text)?;
    write_secret_file(&state_path(root), &new_managed.render())?;
    let restarted = restart_singbox(root)?;
    Ok(Outcome { configured: true, changed: true, restarted,
                 active_users: active, outbound: label })
}

/// (name, uuid) pairs currently in the sing-box VLESS inbound —
/// used to reject UUID duplicates against manual users too.
pub fn inbound_uuids(root: &Path) -> Vec<(String, String)> {
    let Some(cfg) = load_json(&cfg_path(root)) else { return Vec::new() };
    let Some(inbounds) = cfg.get("inbounds") else { return Vec::new() };
    for i in inbounds.as_arr() {
        if i.get("type").map(|v| v.as_str()) == Some("vless") {
            return i.get("users").map(|u| u.as_arr().iter().map(|x| (
                x.get("name").map(|v| v.as_str()).unwrap_or("").to_string(),
                x.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string(),
            )).collect()).unwrap_or_default();
        }
    }
    Vec::new()
}

/// Periodic expiry/cap enforcement for serve mode.
pub fn background(root: PathBuf) {
    if !enabled() { return; }
    loop {
        std::thread::sleep(Duration::from_secs(60));
        match sync(&root) {
            Ok(o) if o.changed =>
                eprintln!("sandbox sync: config updated ({} panel users, outbound {})",
                          o.active_users, o.outbound),
            Ok(_) => {}
            Err(e) => eprintln!("sandbox sync error: {e}"),
        }
    }
}

/// Reality client link for one panel user, from etc/reality.json
/// (installer-persisted public params) or the client-link.txt
/// template. None when sandbox mode is off or params are unknown.
pub fn reality_link(root: &Path, user: &J) -> Option<String> {
    if !enabled() { return None; }
    let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("");
    if uuid.is_empty() { return None; }
    let name = user.get("name").map(|v| v.as_str()).unwrap_or("user");
    let remark: String = format!("Grandgetta-{name}").chars()
        .map(|c| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
    if let Some(r) = load_json(&base(root).join("etc/reality.json")) {
        let host = std::env::var("GAK_PUBLIC_HOST").ok().filter(|s| !s.is_empty())
            .unwrap_or_else(|| r.get("host").map(|v| v.as_str()).unwrap_or("").to_string());
        let port = std::env::var("GAK_ENGINE_PORT").ok()
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or_else(|| r.get("port").map(|v| v.as_f64()).unwrap_or(0.0));
        let sni = r.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com");
        let pbk = r.get("public_key").map(|v| v.as_str()).unwrap_or("");
        let sid = r.get("short_id").map(|v| v.as_str()).unwrap_or("");
        if !host.is_empty() && port > 0.0 && !pbk.is_empty() {
            return Some(format!(
                "vless://{uuid}@{host}:{}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={sni}&fp=chrome&pbk={pbk}&sid={sid}&type=tcp#{remark}",
                port as u64));
        }
    }
    // Fallback: derive from the installer client-link template.
    let tpl = std::fs::read_to_string(base(root).join("etc/client-link.txt")).ok()?;
    let tpl = tpl.trim();
    let at = tpl.find('@')?;
    let rest = &tpl[at..];
    let rest = rest.split('#').next().unwrap_or(rest);
    Some(format!("vless://{uuid}{rest}#{remark}"))
}

/// Real exit test for any outbound shape: temp sing-box with a
/// loopback mixed inbound + this outbound, curl through it to the
/// exit-check API. Returns exit ip/country/isp/hosting.
pub fn test_outbound(root: &Path, outbound: &J) -> Result<J, String> {
    let bin = sb_bin(root);
    if !bin.exists() {
        return Err(format!("sing-box binary not found at {}", bin.display()));
    }
    // Pick a free loopback port.
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("test port: {e}"))?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(19099);
    drop(listener);
    let cfg = obj(vec![
        ("log", obj(vec![("level", J::s("error"))])),
        ("inbounds", J::Arr(vec![obj(vec![
            ("type", J::s("mixed")), ("tag", J::s("test-in")),
            ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(port as f64)),
        ])])),
        ("route", obj(vec![("final", J::s("proxy-out"))])),
    ]);
    let mut cfg = cfg;
    if outbound.get("type").map(|v| v.as_str()) == Some("wireguard") {
        cfg.set("endpoints", J::Arr(vec![outbound.clone()]));
        cfg.set("outbounds", J::Arr(vec![
            obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])]));
    } else {
        cfg.set("outbounds", J::Arr(vec![outbound.clone()]));
    }
    let dir = base(root).join("etc");
    let _ = std::fs::create_dir_all(&dir);
    let cfg_file = dir.join(format!(".outbound-test-{}.json", std::process::id()));
    write_secret_file(&cfg_file, &cfg.render())?;
    let chk = Command::new(&bin).args(["check", "-c"]).arg(&cfg_file).output();
    if let Ok(o) = &chk {
        if !o.status.success() {
            let _ = std::fs::remove_file(&cfg_file);
            return Err(format!("sing-box check failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()));
        }
    }
    let mut child = Command::new(&bin).args(["run", "-c"]).arg(&cfg_file)
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .spawn().map_err(|e| format!("sing-box test run: {e}"))?;
    // Wait for the mixed inbound, then curl through it (socks5h:
    // DNS resolved at the exit).
    let mut result = Err("exit test timed out".to_string());
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() { continue; }
        let out = Command::new("curl")
            .args(["-fsS", "--max-time", "20", "-x",
                   &format!("socks5h://127.0.0.1:{port}"),
                   "https://api.ipapi.is/"])
            .output();
        result = match out {
            Ok(o) if o.status.success() => {
                match crate::vpngate::parse_exit(&String::from_utf8_lossy(&o.stdout)) {
                    Some((ip, isp, hosting, country)) => Ok(obj(vec![
                        ("exit_ip", J::s(&ip)), ("exit_country", J::s(&country)),
                        ("isp", J::s(&isp)), ("hosting", J::Bool(hosting)),
                    ])),
                    // ipapi.is free quota exhausted etc: fall back to
                    // a plain exit-IP check (country/ISP unknown).
                    None => {
                        let fb = Command::new("curl")
                            .args(["-fsS", "--max-time", "20", "-x",
                                   &format!("socks5h://127.0.0.1:{port}"),
                                   "https://api.ipify.org?format=json"])
                            .output();
                        match fb {
                            Ok(o2) if o2.status.success() => {
                                let ip = parse_json(&String::from_utf8_lossy(&o2.stdout))
                                    .ok().and_then(|j| j.get("ip")
                                        .map(|v| v.as_str().to_string()))
                                    .unwrap_or_default();
                                if ip.is_empty() {
                                    Err("exit check returned invalid data".into())
                                } else {
                                    Ok(obj(vec![
                                        ("exit_ip", J::s(&ip)),
                                        ("exit_country", J::s("")),
                                        ("isp", J::s("")),
                                        ("hosting", J::Bool(true)),
                                    ]))
                                }
                            }
                            _ => Err("exit check returned invalid data".into()),
                        }
                    }
                }
            }
            Ok(o) => Err(format!(
                "exit test failed (curl exit {:?}): outbound unreachable, wrong credentials, UDP egress blocked (WireGuard/WARP), or adapter not bootstrapped (Tor/Psiphon)",
                o.status.code())),
            Err(e) => Err(format!("curl failed: {e}")),
        };
        break;
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_file);
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg0() -> J {
        parse_json(r#"{"log":{"level":"warn"},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":28443,"users":[{"name":"manual","uuid":"aaaaaaaa-1111-4111-8111-111111111111","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"www.microsoft.com","reality":{"enabled":true,"private_key":"PRIV","short_id":["ab"]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#).unwrap()
    }
    fn user(name: &str, uuid: &str, disabled: bool, exp: f64) -> J {
        obj(vec![("name", J::s(name)), ("uuid", J::s(uuid)),
                 ("disabled", J::Bool(disabled)), ("expiry_unix", J::Num(exp)),
                 ("volume_gb", J::Num(50.0)), ("used_bytes", J::Num(0.0))])
    }
    fn names(cfg: &J) -> Vec<String> {
        cfg.get("inbounds").unwrap().as_arr()[0].get("users").unwrap()
            .as_arr().iter().map(|u| u.get("name").unwrap().as_str().to_string()).collect()
    }

    #[test]
    fn merge_preserves_reality_and_manual_adds_panel() {
        let users = vec![user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0),
                         user("off", "cccccccc-3333-4333-8333-333333333333", true, 9999999999.0),
                         user("old", "dddddddd-4444-4444-8444-444444444444", false, 100.0)];
        let (cfg, managed, label) = merge_config(&cfg0(), &users, &obj(vec![]),
            &obj(vec![]), &obj(vec![]), 1000).unwrap();
        assert_eq!(names(&cfg), vec!["manual", "ali"]);
        let inbound = &cfg.get("inbounds").unwrap().as_arr()[0];
        assert_eq!(inbound.get("listen_port").unwrap().as_f64(), 28443.0);
        assert_eq!(inbound.get("tls").unwrap().get("reality").unwrap()
            .get("private_key").unwrap().as_str(), "PRIV");
        assert_eq!(label, "direct");
        // delete ali from panel -> managed tracking removes her, manual stays
        let (cfg2, _, _) = merge_config(&cfg, &[], &obj(vec![]), &obj(vec![]),
            &managed, 1000).unwrap();
        assert_eq!(names(&cfg2), vec!["manual"]);
    }

    #[test]
    fn same_name_panel_user_takes_over_manual() {
        let users = vec![user("manual", "eeeeeeee-5555-4555-8555-555555555555", false, 9999999999.0)];
        let (cfg, _, _) = merge_config(&cfg0(), &users, &obj(vec![]),
            &obj(vec![]), &obj(vec![]), 1000).unwrap();
        assert_eq!(names(&cfg), vec!["manual"]);
        let u = &cfg.get("inbounds").unwrap().as_arr()[0]
            .get("users").unwrap().as_arr()[0];
        assert_eq!(u.get("uuid").unwrap().as_str(),
                   "eeeeeeee-5555-4555-8555-555555555555");
    }

    #[test]
    fn proxy_socks_and_http_route_then_disable_direct() {
        let proxy = parse_json(r#"{"enabled":true,"protocol":"socks5","host":"p.example.com","port":1080,"username":"u","password":"pw"}"#).unwrap();
        let (cfg, managed, label) = merge_config(&cfg0(), &[], &proxy,
            &obj(vec![]), &obj(vec![]), 1000).unwrap();
        assert_eq!(label, "proxy:socks");
        assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "proxy-out");
        let out = cfg.get("outbounds").unwrap().as_arr().iter()
            .find(|o| o.get("tag").unwrap().as_str() == "proxy-out").unwrap();
        assert_eq!(out.get("type").unwrap().as_str(), "socks");
        assert_eq!(out.get("version").unwrap().as_str(), "5");
        let proxy_http = parse_json(r#"{"enabled":true,"protocol":"http","host":"h.example.com","port":8080}"#).unwrap();
        let (cfg, managed, label) = merge_config(&cfg, &[], &proxy_http,
            &obj(vec![]), &managed, 1000).unwrap();
        assert_eq!(label, "proxy:http");
        let (cfg, _, label) = merge_config(&cfg, &[], &obj(vec![]),
            &obj(vec![]), &managed, 1000).unwrap();
        assert_eq!(label, "direct");
        assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "direct");
        assert!(!cfg.get("outbounds").unwrap().as_arr().iter()
            .any(|o| o.get("tag").unwrap().as_str() == "proxy-out"));
    }

    #[test]
    fn bridge_exit_types_and_fail_closed() {
        for (kind, want) in [("tor", "socks"), ("psiphon", "socks"),
                             ("firefox", "socks"), ("http", "http"),
                             ("socks5", "socks")] {
            let bridge = parse_json(&format!(
                r#"{{"enabled":true,"active_label":"x","exits":[{{"kind":"{kind}","label":"x","host":"127.0.0.1","port":19050,"enabled":true,"healthy":true}}]}}"#)).unwrap();
            let (cfg, _, label) = merge_config(&cfg0(), &[], &obj(vec![]),
                &bridge, &obj(vec![]), 1000).unwrap();
            assert_eq!(label, format!("{kind}:x"));
            let out = cfg.get("outbounds").unwrap().as_arr().iter()
                .find(|o| o.get("tag").unwrap().as_str() == "proxy-out").unwrap();
            assert_eq!(out.get("type").unwrap().as_str(), want, "{kind}");
        }
        // unhealthy selected exit -> blocked, never direct
        let bridge = parse_json(r#"{"enabled":true,"active_label":"x","exits":[{"kind":"tor","label":"x","host":"127.0.0.1","port":19050,"enabled":true,"healthy":false}]}"#).unwrap();
        let (cfg, _, label) = merge_config(&cfg0(), &[], &obj(vec![]),
            &bridge, &obj(vec![]), 1000).unwrap();
        assert_eq!(label, "blocked:x");
        assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "proxy-out");
    }

    #[test]
    fn uuid_swap_removes_old_uuid() {
        let users = vec![user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0)];
        let (cfg, managed, _) = merge_config(&cfg0(), &users, &obj(vec![]),
            &obj(vec![]), &obj(vec![]), 1000).unwrap();
        let users2 = vec![user("ali", "99999999-9999-4999-8999-999999999999", false, 9999999999.0)];
        let (cfg2, _, _) = merge_config(&cfg, &users2, &obj(vec![]),
            &obj(vec![]), &managed, 1000).unwrap();
        let uuids: Vec<&str> = cfg2.get("inbounds").unwrap().as_arr()[0]
            .get("users").unwrap().as_arr().iter()
            .map(|u| u.get("uuid").unwrap().as_str()).collect();
        assert!(uuids.contains(&"99999999-9999-4999-8999-999999999999"));
        assert!(!uuids.contains(&"bbbbbbbb-2222-4222-8222-222222222222"));
        assert_eq!(names(&cfg2), vec!["manual", "ali"]);
    }

    #[test]
    fn wg_config_import_warp_and_firefox() {
        let wg = "[Interface]\nPrivateKey = PRIVKEY=\nAddress = 172.16.0.2/32, 2606:4700:110::2/128\nDNS = 1.1.1.1\n[Peer]\nPublicKey = PUBKEY=\nEndpoint = engage.cloudflareclient.com:2408\nAllowedIPs = 0.0.0.0/0, ::/0\nReserved = 1, 2, 3\n";
        let out = parse_wg_config(wg).unwrap();
        assert_eq!(out.get("type").unwrap().as_str(), "wireguard");
        let peer = &out.get("peers").unwrap().as_arr()[0];
        assert_eq!(peer.get("address").unwrap().as_str(), "engage.cloudflareclient.com");
        assert_eq!(peer.get("port").unwrap().as_f64(), 2408.0);
        assert_eq!(out.get("address").unwrap().as_arr().len(), 2);
        assert_eq!(peer.get("reserved").unwrap().as_arr().len(), 3);
        assert!(parse_wg_config("[Interface]\nPrivateKey = x\n").is_err());
        // via bridge exit (warp kind with wg_config)
        let bridge = obj(vec![
            ("enabled", J::Bool(true)), ("active_label", J::s("warp1")),
            ("exits", J::Arr(vec![obj(vec![
                ("kind", J::s("warp")), ("label", J::s("warp1")),
                ("host", J::s("")), ("port", J::Num(0.0)),
                ("enabled", J::Bool(true)), ("healthy", J::Bool(true)),
                ("wg_config", J::s(wg)),
            ])])),
        ]);
        let (cfg, _, label) = merge_config(&cfg0(), &[], &obj(vec![]),
            &bridge, &obj(vec![]), 1000).unwrap();
        assert_eq!(label, "warp:warp1");
        let out = cfg.get("endpoints").unwrap().as_arr().iter()
            .find(|o| o.get("tag").unwrap().as_str() == "proxy-out").unwrap();
        assert_eq!(out.get("type").unwrap().as_str(), "wireguard");
        assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "proxy-out");
    }
}
