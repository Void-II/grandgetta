//! GrandBridge — standard upstream exit manager (ultra-optimized).
//!
//! Every connection source (Firefox VPN, WebRTC adapter, Tor,
//! WARP, SSH, VPNGate, HTTP proxy, SOCKS5) becomes one standard
//! "exit" record; the admin assigns exits per user group and the
//! resolver picks deterministically per user (stable IP) with
//! capability truth enforced: UDP never lands on a TCP-only exit
//! (Firefox/Tor), non-web ports never land on Firefox, DNS is
//! remote-only, quota-exhausted and unhealthy exits are skipped,
//! and when nothing qualifies the route is Blocked — never a
//! silent Direct fall-back (fail-closed), unless the admin
//! explicitly enabled allow_direct.
//!
//! Ultra-optimized core: one exit = 32 bytes, the whole 64-exit
//! table + precomputed candidate masks is ~2.6 KB, the resolve
//! hot path is bitmask AND + popcount with zero heap allocation,
//! no threads and no async runtime. OFF by default: a disabled
//! module costs zero RAM/CPU and resolves Blocked.
//!
//! Honest scope: this manages and health-probes exits and
//! resolves the exit for a user/group; routing real user config
//! traffic through the chosen exit is NOT wired yet
//! (routing = "not_routed_to_configs_yet", same as VPNGate and
//! the proxy outbound). Firefox sharing terms and quota, and a
//! live WebRTC/WARP adapter, still need real-world verification.
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::helpers::{obj, parse_json, J};

/// Serializes state writes (enable/add/probe/remove races).
static OP_LOCK: Mutex<()> = Mutex::new(());

pub const MAX_EXITS: usize = 64;
pub const CAP_TCP: u8 = 1;
pub const CAP_UDP: u8 = 2;
pub const CAP_DNS_REMOTE: u8 = 4; // DNS resolved at upstream, never locally
pub const CAP_WEB_PORTS_ONLY: u8 = 8;

#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Kind {
    Firefox = 0,
    WebRtc = 1,
    Tor = 2,
    Warp = 3,
    Ssh = 4,
    VpnGate = 5,
    Http = 6,
    Socks5 = 7,
    Direct = 8,
}

impl Kind {
    pub fn parse(s: &str) -> Option<Kind> {
        Some(match s {
            "firefox" => Kind::Firefox,
            "webrtc" => Kind::WebRtc,
            "tor" => Kind::Tor,
            "warp" => Kind::Warp,
            "ssh" => Kind::Ssh,
            "vpngate" => Kind::VpnGate,
            "http" => Kind::Http,
            "socks5" => Kind::Socks5,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Firefox => "firefox",
            Kind::WebRtc => "webrtc",
            Kind::Tor => "tor",
            Kind::Warp => "warp",
            Kind::Ssh => "ssh",
            Kind::VpnGate => "vpngate",
            Kind::Http => "http",
            Kind::Socks5 => "socks5",
            Kind::Direct => "direct",
        }
    }
    /// Capability truth table (verified limits, not marketing):
    /// Firefox VPN client = SOCKS5 CONNECT only, TCP, web ports
    /// 80/443/8080/8443, no UDP ASSOCIATE, hostname DNS remote.
    /// Tor = TCP only. SSH -D = SOCKS TCP only. WebRTC adapter
    /// is experimental/old (uProxy) — TCP via its SOCKS bridge.
    pub fn caps(self) -> u8 {
        match self {
            Kind::Firefox => CAP_TCP | CAP_DNS_REMOTE | CAP_WEB_PORTS_ONLY,
            Kind::WebRtc | Kind::Tor | Kind::Ssh | Kind::Http => {
                CAP_TCP | CAP_DNS_REMOTE
            }
            Kind::Warp | Kind::VpnGate | Kind::Socks5 => {
                CAP_TCP | CAP_UDP | CAP_DNS_REMOTE
            }
            Kind::Direct => 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Exit {
    pub kind: Kind,
    pub caps: u8,
    pub healthy: bool,
    pub enabled: bool,
    // IPv4-mapped / IPv6 upstream endpoint bytes (routing table
    // slot; host string lives in persisted state until routing
    // is wired, so the hot path never touches the heap).
    #[allow(dead_code)]
    pub addr: [u8; 16],
    pub port: u16,
    pub group: u16, // 0 = all groups
    pub quota_left_mb: u32,
    pub fails: u8,
    _pad: [u8; 3],
}
const EMPTY: Exit = Exit {
    kind: Kind::Direct,
    caps: 0,
    healthy: false,
    enabled: false,
    addr: [0; 16],
    port: 0,
    group: 0,
    quota_left_mb: 0,
    fails: 0,
    _pad: [0; 3],
};

pub struct Bridge {
    pub exits: [Exit; MAX_EXITS],
    pub count: u8,
    pub module_on: bool,
    pub allow_direct: bool,
    // Precomputed candidate masks (cold-path maintained;
    // hot path = AND + popcount, zero allocation).
    m_ok: u64,      // enabled+healthy+quota+TCP+remote-DNS
    m_udp: u64,     // subset with UDP
    m_webonly: u64, // subset restricted to web ports
    m_group: [u64; 64], // per-group subset (group 0 in every mask)
}

pub enum Route<'a> {
    Upstream(&'a Exit),
    Blocked, // never silently Direct
}

impl Default for Bridge {
    fn default() -> Self {
        Self::new()
    }
}

impl Bridge {
    pub fn new() -> Self {
        Bridge {
            exits: [EMPTY; MAX_EXITS],
            count: 0,
            module_on: false,
            allow_direct: false,
            m_ok: 0,
            m_udp: 0,
            m_webonly: 0,
            m_group: [0; 64],
        }
    }
    pub fn add(&mut self, e: Exit) -> bool {
        if (self.count as usize) >= MAX_EXITS {
            return false;
        }
        self.exits[self.count as usize] = e;
        self.count += 1;
        self.rebuild_masks();
        true
    }
    fn rebuild_masks(&mut self) {
        self.m_ok = 0;
        self.m_udp = 0;
        self.m_webonly = 0;
        self.m_group = [0; 64];
        for i in 0..self.count as usize {
            let e = &self.exits[i];
            let bit = 1u64 << i;
            if !e.enabled || !e.healthy || e.quota_left_mb == 0 {
                continue;
            }
            if e.caps & CAP_TCP == 0 || e.caps & CAP_DNS_REMOTE == 0 {
                continue;
            }
            self.m_ok |= bit;
            if e.caps & CAP_UDP != 0 {
                self.m_udp |= bit;
            }
            if e.caps & CAP_WEB_PORTS_ONLY != 0 {
                self.m_webonly |= bit;
            }
            if e.group == 0 {
                for g in self.m_group.iter_mut() {
                    *g |= bit;
                }
            } else if (e.group as usize) < 64 {
                self.m_group[e.group as usize] |= bit;
            }
        }
    }
    /// Hot path: bitmask ops over <=64 fixed records, zero
    /// allocation. Deterministic per-user pick among healthy
    /// exits of the user's group, so a user keeps one exit
    /// (stable IP) until it fails.
    pub fn resolve(&self, user_hash: u64, group: u16, need_udp: bool, port: u16) -> Route<'_> {
        if !self.module_on {
            return Route::Blocked;
        }
        let mut m = self.m_ok & self.m_group[(group as usize) & 63];
        if need_udp {
            m &= self.m_udp;
        }
        if !matches!(port, 80 | 443 | 8080 | 8443) {
            m &= !self.m_webonly;
        }
        let n = m.count_ones() as u64;
        if n == 0 {
            return Route::Blocked;
        }
        let mut k = user_hash % n;
        while k > 0 {
            m &= m - 1;
            k -= 1;
        }
        Route::Upstream(&self.exits[m.trailing_zeros() as usize])
    }
    // Core health API for the routing layer; the HTTP probe
    // path updates persisted state today.
    #[allow(dead_code)]
    pub fn report_fail(&mut self, idx: usize) {
        let e = &mut self.exits[idx];
        e.fails = e.fails.saturating_add(1);
        if e.fails >= 3 {
            e.healthy = false;
            self.rebuild_masks();
        }
    }
    #[allow(dead_code)]
    pub fn report_ok(&mut self, idx: usize) {
        self.exits[idx].fails = 0;
        self.exits[idx].healthy = true;
        self.rebuild_masks();
    }
}

// ---------- persisted admin state (0600, like proxy) ----------

fn dir(root: &Path) -> PathBuf {
    root.join("bridge")
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)
}

fn default_state() -> J {
    obj(vec![
        ("enabled", J::Bool(false)), // OFF by default
        ("allow_direct", J::Bool(false)),
        ("exits", J::Arr(Vec::new())),
    ])
}

fn load_state(root: &Path) -> J {
    std::fs::read_to_string(dir(root).join("state.json"))
        .ok()
        .and_then(|s| parse_json(&s).ok())
        .filter(|j| j.get("exits").is_some())
        .unwrap_or_else(default_state)
}

fn save_state(root: &Path, state: &J) {
    let d = dir(root);
    let _ = std::fs::create_dir_all(&d);
    let _ = write_private(&d.join("state.json"), state.render().as_bytes());
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        && !h.starts_with(['.', '-'])
}

fn valid_label(s: &str) -> bool {
    !s.is_empty() && s.chars().count() <= 48 && !s.chars().any(|c| c.is_control())
}

/// Real health probe: TCP connect to the exit endpoint (the
/// local adapter/proxy the admin runs, e.g. Firefox client
/// SOCKS5 on 127.0.0.1). 3s cap; no traffic is sent.
fn probe(host: &str, port: u16) -> Result<f64, String> {
    let started = Instant::now();
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve failed: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err("resolve returned no address".into());
    }
    let mut last = String::new();
    for a in &addrs {
        match TcpStream::connect_timeout(a, Duration::from_secs(3)) {
            Ok(_) => return Ok(started.elapsed().as_secs_f64() * 1000.0),
            Err(e) => last = e.to_string(),
        }
    }
    Err(format!("connect failed: {last}"))
}

fn exit_json(e: &J) -> J {
    let kind = Kind::parse(e.get("kind").map(|v| v.as_str()).unwrap_or(""))
        .unwrap_or(Kind::Direct);
    let caps = kind.caps();
    let mut out = e.clone();
    out.set("caps_tcp", J::Bool(caps & CAP_TCP != 0));
    out.set("caps_udp", J::Bool(caps & CAP_UDP != 0));
    out.set("caps_dns_remote", J::Bool(caps & CAP_DNS_REMOTE != 0));
    out.set("caps_web_ports_only", J::Bool(caps & CAP_WEB_PORTS_ONLY != 0));
    out
}

pub fn status_json(root: &Path) -> String {
    let state = load_state(root);
    let exits: Vec<J> = state
        .get("exits")
        .map(|v| v.as_arr().iter().map(exit_json).collect())
        .unwrap_or_default();
    let healthy = exits
        .iter()
        .filter(|e| {
            e.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                && e.get("healthy").map(|v| v.as_bool()).unwrap_or(false)
        })
        .count();
    obj(vec![
        ("ok", J::Bool(true)),
        (
            "bridge",
            obj(vec![
                (
                    "enabled",
                    J::Bool(state.get("enabled").map(|v| v.as_bool()).unwrap_or(false)),
                ),
                (
                    "allow_direct",
                    J::Bool(
                        state
                            .get("allow_direct")
                            .map(|v| v.as_bool())
                            .unwrap_or(false),
                    ),
                ),
                ("exits", J::Arr(exits)),
                ("healthy_count", J::Num(healthy as f64)),
                ("max_exits", J::Num(MAX_EXITS as f64)),
                ("exit_record_bytes", J::Num(32.0)),
                // Honest scope, same law as VPNGate/proxy:
                ("kill_switch", J::Bool(false)),
                ("kill_switch_proven", J::Bool(false)),
                ("scope", J::s("exit_manager_not_routed")),
                ("routing", J::s("not_routed_to_configs_yet")),
                ("dns", J::s("remote_only_by_capability")),
            ]),
        ),
    ])
    .render()
}

fn build_bridge(state: &J) -> (Bridge, Vec<String>) {
    let mut b = Bridge::new();
    b.module_on = state.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
    b.allow_direct = state
        .get("allow_direct")
        .map(|v| v.as_bool())
        .unwrap_or(false);
    let mut labels = Vec::new();
    if let Some(arr) = state.get("exits") {
        for e in arr.as_arr().iter().take(MAX_EXITS) {
            let kind = Kind::parse(e.get("kind").map(|v| v.as_str()).unwrap_or(""))
                .unwrap_or(Kind::Direct);
            labels.push(
                e.get("label")
                    .map(|v| v.as_str().to_string())
                    .unwrap_or_default(),
            );
            b.add(Exit {
                kind,
                caps: kind.caps(),
                healthy: e.get("healthy").map(|v| v.as_bool()).unwrap_or(false),
                enabled: e.get("enabled").map(|v| v.as_bool()).unwrap_or(false),
                addr: [0; 16],
                port: e.get("port").map(|v| v.as_f64() as u16).unwrap_or(0),
                group: e.get("group").map(|v| v.as_f64() as u16).unwrap_or(0),
                quota_left_mb: e
                    .get("quota_mb")
                    .map(|v| v.as_f64() as u32)
                    .unwrap_or(0),
                fails: e.get("fails").map(|v| v.as_f64() as u8).unwrap_or(0),
                _pad: [0; 3],
            });
        }
    }
    (b, labels)
}

fn fnv1a(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for byte in s.bytes() {
        h ^= byte as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

fn resolve_api(root: &Path, body: &str) -> Result<String, (u16, String)> {
    let j = parse_json(body).map_err(|e| (400u16, e))?;
    let user = j.get("user").map(|v| v.as_str()).unwrap_or("");
    if user.is_empty() || user.chars().any(|c| c.is_control()) {
        return Err((400, "user is required".into()));
    }
    let group = j.get("group").map(|v| v.as_f64()).unwrap_or(0.0);
    if !(0.0..64.0).contains(&group) {
        return Err((400, "group must be 0-63 (0 = all groups)".into()));
    }
    let port = j.get("port").map(|v| v.as_f64()).unwrap_or(443.0);
    if !(1.0..=65535.0).contains(&port) {
        return Err((400, "port must be 1-65535".into()));
    }
    let need_udp = j.get("udp").map(|v| v.as_bool()).unwrap_or(false);
    let state = load_state(root);
    let (b, labels) = build_bridge(&state);
    match b.resolve(fnv1a(user), group as u16, need_udp, port as u16) {
        Route::Upstream(e) => {
            // Recover the label by matching the chosen slot.
            let idx = b
                .exits
                .iter()
                .position(|x| std::ptr::eq(x, e))
                .unwrap_or(0);
            Ok(obj(vec![
                ("ok", J::Bool(true)),
                ("route", J::s("upstream")),
                ("label", J::s(labels.get(idx).map(|s| s.as_str()).unwrap_or(""))),
                ("kind", J::s(e.kind.name())),
                ("port", J::Num(e.port as f64)),
                ("group", J::Num(e.group as f64)),
                ("routing", J::s("not_routed_to_configs_yet")),
            ])
            .render())
        }
        Route::Blocked => Ok(obj(vec![
            ("ok", J::Bool(true)),
            ("route", J::s("blocked")),
            (
                "reason",
                J::s(if !b.module_on {
                    "module_off"
                } else {
                    "no_healthy_exit_fail_closed"
                }),
            ),
            ("allow_direct", J::Bool(b.allow_direct)),
            ("routing", J::s("not_routed_to_configs_yet")),
        ])
        .render()),
    }
}

fn add_exit(root: &Path, body: &str) -> Result<String, (u16, String)> {
    let j = parse_json(body).map_err(|e| (400u16, e))?;
    let kind_s = j.get("kind").map(|v| v.as_str().trim()).unwrap_or("");
    let kind = Kind::parse(kind_s).ok_or((
        400u16,
        "kind must be firefox|webrtc|tor|warp|ssh|vpngate|http|socks5".to_string(),
    ))?;
    let label = j.get("label").map(|v| v.as_str().trim()).unwrap_or("");
    if !valid_label(label) {
        return Err((400, "label is required (max 48 chars)".into()));
    }
    let host = j.get("host").map(|v| v.as_str().trim()).unwrap_or("");
    if !valid_host(host) {
        return Err((400, "host is invalid".into()));
    }
    let port = j.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    if !(1.0..=65535.0).contains(&port) {
        return Err((400, "port must be 1-65535".into()));
    }
    let group = j.get("group").map(|v| v.as_f64()).unwrap_or(0.0);
    if !(0.0..64.0).contains(&group) {
        return Err((400, "group must be 0-63 (0 = all groups)".into()));
    }
    let quota = j.get("quota_mb").map(|v| v.as_f64()).unwrap_or(50_000.0);
    if !(0.0..=4_000_000_000.0).contains(&quota) {
        return Err((400, "quota_mb out of range".into()));
    }
    let enabled = j.get("enabled").map(|v| v.as_bool()).unwrap_or(true);
    // Real probe before the exit can ever be selected.
    let (healthy, probe_ms, last_error) = match probe(host, port as u16) {
        Ok(ms) => (true, ms, String::new()),
        Err(e) => (false, 0.0, e),
    };
    let mut state = load_state(root);
    let mut exits: Vec<J> = state
        .get("exits")
        .map(|v| v.as_arr().to_vec())
        .unwrap_or_default();
    exits.retain(|e| e.get("label").map(|v| v.as_str()) != Some(label));
    if exits.len() >= MAX_EXITS {
        return Err((400, "max 64 exits".into()));
    }
    exits.push(obj(vec![
        ("kind", J::s(kind.name())),
        ("label", J::s(label)),
        ("host", J::s(host)),
        ("port", J::Num(port)),
        ("group", J::Num(group)),
        ("quota_mb", J::Num(quota)),
        ("enabled", J::Bool(enabled)),
        ("healthy", J::Bool(healthy)),
        ("fails", J::Num(if healthy { 0.0 } else { 1.0 })),
        ("probe_ms", J::Num(probe_ms)),
        ("last_error", J::s(&last_error)),
    ]));
    state.set("exits", J::Arr(exits));
    save_state(root, &state);
    Ok(status_json(root))
}

fn probe_api(root: &Path, body: &str) -> Result<String, (u16, String)> {
    let j = if body.trim().is_empty() {
        obj(vec![])
    } else {
        parse_json(body).map_err(|e| (400u16, e))?
    };
    let only = j.get("label").map(|v| v.as_str().trim().to_string());
    let mut state = load_state(root);
    let mut exits: Vec<J> = state
        .get("exits")
        .map(|v| v.as_arr().to_vec())
        .unwrap_or_default();
    let mut touched = 0usize;
    for e in exits.iter_mut() {
        if let Some(l) = &only {
            if e.get("label").map(|v| v.as_str()) != Some(l.as_str()) {
                continue;
            }
        }
        touched += 1;
        let host = e.get("host").map(|v| v.as_str().to_string()).unwrap_or_default();
        let port = e.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
        match probe(&host, port) {
            Ok(ms) => {
                e.set("healthy", J::Bool(true));
                e.set("fails", J::Num(0.0));
                e.set("probe_ms", J::Num(ms));
                e.set("last_error", J::s(""));
            }
            Err(err) => {
                let fails = e.get("fails").map(|v| v.as_f64()).unwrap_or(0.0) + 1.0;
                e.set("fails", J::Num(fails));
                if fails >= 3.0 {
                    e.set("healthy", J::Bool(false));
                }
                e.set("last_error", J::s(&err));
            }
        }
    }
    if touched == 0 {
        return Err((404, "no such exit label".into()));
    }
    state.set("exits", J::Arr(exits));
    save_state(root, &state);
    Ok(status_json(root))
}

pub fn api(root: &Path, method: &str, path: &str, body: &str) -> Result<String, (u16, String)> {
    let _guard = if method == "GET" {
        None
    } else {
        Some(OP_LOCK.lock().unwrap())
    };
    match (method, path) {
        ("GET", "/api/bridge") => Ok(status_json(root)),
        ("POST", "/api/bridge/admin") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let mut state = load_state(root);
            if let Some(v) = j.get("enabled") {
                state.set("enabled", J::Bool(v.as_bool()));
            }
            if let Some(v) = j.get("allow_direct") {
                state.set("allow_direct", J::Bool(v.as_bool()));
            }
            save_state(root, &state);
            Ok(status_json(root))
        }
        ("POST", "/api/bridge/exit") => add_exit(root, body),
        ("POST", "/api/bridge/probe") => probe_api(root, body),
        ("POST", "/api/bridge/resolve") => resolve_api(root, body),
        ("POST", "/api/bridge/remove") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let label = j.get("label").map(|v| v.as_str().trim()).unwrap_or("");
            let mut state = load_state(root);
            let mut exits: Vec<J> = state
                .get("exits")
                .map(|v| v.as_arr().to_vec())
                .unwrap_or_default();
            let before = exits.len();
            exits.retain(|e| e.get("label").map(|v| v.as_str()) != Some(label));
            if exits.len() == before {
                return Err((404, "no such exit label".into()));
            }
            state.set("exits", J::Arr(exits));
            save_state(root, &state);
            Ok(status_json(root))
        }
        _ => Err((404, "unknown bridge endpoint".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(kind: Kind, group: u16) -> Exit {
        Exit {
            kind,
            caps: kind.caps(),
            healthy: true,
            enabled: true,
            addr: [127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            port: 1080,
            group,
            quota_left_mb: 50_000,
            fails: 0,
            _pad: [0; 3],
        }
    }

    fn sample() -> Bridge {
        let mut b = Bridge::new();
        b.add(mk(Kind::Firefox, 0));
        b.add(mk(Kind::Tor, 0));
        b.add(mk(Kind::Warp, 1));
        b.add(mk(Kind::Socks5, 0));
        b.add(mk(Kind::WebRtc, 0));
        b
    }

    #[test]
    fn exit_record_stays_32_bytes() {
        assert_eq!(std::mem::size_of::<Exit>(), 32);
        assert!(std::mem::size_of::<Bridge>() <= 4096);
    }

    #[test]
    fn capability_truth_table() {
        assert_eq!(Kind::Firefox.caps() & CAP_UDP, 0);
        assert_ne!(Kind::Firefox.caps() & CAP_WEB_PORTS_ONLY, 0);
        assert_eq!(Kind::Tor.caps() & CAP_UDP, 0);
        assert_eq!(Kind::Ssh.caps() & CAP_UDP, 0);
        assert_ne!(Kind::Warp.caps() & CAP_UDP, 0);
        assert_ne!(Kind::Socks5.caps() & CAP_UDP, 0);
        for k in [
            Kind::Firefox, Kind::WebRtc, Kind::Tor, Kind::Warp,
            Kind::Ssh, Kind::VpnGate, Kind::Http, Kind::Socks5,
        ] {
            assert_ne!(k.caps() & CAP_TCP, 0, "{}", k.name());
            assert_ne!(k.caps() & CAP_DNS_REMOTE, 0, "{}", k.name());
            assert_eq!(Kind::parse(k.name()), Some(k));
        }
        assert_eq!(Kind::parse("direct"), None);
        assert_eq!(Kind::parse("bogus"), None);
    }

    #[test]
    fn default_off_and_fail_closed() {
        let mut b = sample();
        assert!(matches!(b.resolve(42, 0, false, 443), Route::Blocked));
        b.module_on = true;
        assert!(matches!(b.resolve(42, 0, false, 443), Route::Upstream(_)));
        for i in 0..b.count as usize {
            b.exits[i].healthy = false;
        }
        b.rebuild_masks();
        assert!(matches!(b.resolve(42, 0, false, 443), Route::Blocked));
        // Quota exhausted everywhere -> still Blocked, never Direct.
        for i in 0..b.count as usize {
            b.exits[i].healthy = true;
            b.exits[i].quota_left_mb = 0;
        }
        b.rebuild_masks();
        assert!(matches!(b.resolve(42, 0, false, 443), Route::Blocked));
    }

    #[test]
    fn udp_and_web_port_and_group_rules() {
        let mut b = sample();
        b.module_on = true;
        for u in 0..500u64 {
            match b.resolve(u, 0, true, 53) {
                Route::Upstream(e) => assert_ne!(e.caps & CAP_UDP, 0),
                Route::Blocked => panic!("udp should route via socks5"),
            }
            match b.resolve(u, 0, false, 22) {
                Route::Upstream(e) => assert_ne!(e.kind, Kind::Firefox),
                Route::Blocked => panic!("tcp/22 should route"),
            }
            // Group-1 WARP never serves group 2.
            if let Route::Upstream(e) = b.resolve(u, 2, true, 53) {
                assert_ne!(e.kind, Kind::Warp);
            }
        }
    }

    #[test]
    fn stable_per_user_and_health_recovery() {
        let mut b = sample();
        b.module_on = true;
        let a = match b.resolve(777, 0, false, 443) {
            Route::Upstream(e) => e.kind,
            _ => Kind::Direct,
        };
        let c = match b.resolve(777, 0, false, 443) {
            Route::Upstream(e) => e.kind,
            _ => Kind::Direct,
        };
        assert_eq!(a, c);
        b.report_fail(0);
        b.report_fail(0);
        assert!(b.exits[0].healthy);
        b.report_fail(0);
        assert!(!b.exits[0].healthy);
        b.report_ok(0);
        assert!(b.exits[0].healthy);
    }

    #[test]
    fn api_state_probe_and_resolve() {
        // Real loopback listener = a live local adapter endpoint.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let root = std::env::temp_dir().join(format!("gg-bridge-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();

        // Default OFF: resolve is Blocked even before any exit.
        let out = api(&root, "POST", "/api/bridge/resolve",
                      "{\"user\":\"u1\",\"port\":443}").unwrap();
        assert!(out.contains("\"route\":\"blocked\""), "{out}");
        assert!(out.contains("module_off"), "{out}");

        // Invalid kind / host / port are rejected.
        for bad in [
            "{\"kind\":\"bogus\",\"label\":\"x\",\"host\":\"127.0.0.1\",\"port\":1080}",
            "{\"kind\":\"tor\",\"label\":\"x\",\"host\":\"ho st\",\"port\":9050}",
            "{\"kind\":\"tor\",\"label\":\"x\",\"host\":\"127.0.0.1\",\"port\":0}",
            "{\"kind\":\"tor\",\"label\":\"\",\"host\":\"127.0.0.1\",\"port\":9050}",
            "{\"kind\":\"tor\",\"label\":\"x\",\"host\":\"127.0.0.1\",\"port\":9050,\"group\":64}",
        ] {
            assert!(api(&root, "POST", "/api/bridge/exit", bad).is_err(), "{bad}");
        }

        // Add a live Firefox exit (probed healthy) and enable.
        let body = format!(
            "{{\"kind\":\"firefox\",\"label\":\"ff\",\"host\":\"127.0.0.1\",\"port\":{port}}}"
        );
        let out = api(&root, "POST", "/api/bridge/exit", &body).unwrap();
        assert!(out.contains("\"healthy\":true"), "{out}");
        assert!(out.contains("\"caps_web_ports_only\":true"), "{out}");
        assert!(out.contains("not_routed_to_configs_yet"), "{out}");
        api(&root, "POST", "/api/bridge/admin", "{\"enabled\":true}").unwrap();

        // Web port routes to Firefox; UDP and ssh port fail closed.
        let out = api(&root, "POST", "/api/bridge/resolve",
                      "{\"user\":\"u1\",\"port\":443}").unwrap();
        assert!(out.contains("\"route\":\"upstream\""), "{out}");
        assert!(out.contains("\"label\":\"ff\""), "{out}");
        for req in ["{\"user\":\"u1\",\"port\":53,\"udp\":true}",
                    "{\"user\":\"u1\",\"port\":22}"] {
            let out = api(&root, "POST", "/api/bridge/resolve", req).unwrap();
            assert!(out.contains("\"route\":\"blocked\""), "{req} -> {out}");
            assert!(out.contains("no_healthy_exit_fail_closed"), "{out}");
        }

        // Kill the adapter: 3 probes -> unhealthy -> Blocked.
        drop(listener);
        for _ in 0..3 {
            api(&root, "POST", "/api/bridge/probe", "{\"label\":\"ff\"}").unwrap();
        }
        let out = api(&root, "GET", "/api/bridge", "").unwrap();
        assert!(out.contains("\"healthy\":false"), "{out}");
        assert!(out.contains("\"healthy_count\":0"), "{out}");
        let out = api(&root, "POST", "/api/bridge/resolve",
                      "{\"user\":\"u1\",\"port\":443}").unwrap();
        assert!(out.contains("\"route\":\"blocked\""), "{out}");

        // Remove + unknown label.
        api(&root, "POST", "/api/bridge/remove", "{\"label\":\"ff\"}").unwrap();
        assert!(api(&root, "POST", "/api/bridge/remove",
                    "{\"label\":\"ff\"}").is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}
