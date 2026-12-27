//! Sandbox (Altare / no-systemd) native panel <-> sing-box sync,
//! per-user outbound routing, and per-user traffic accounting.
//!
//! Panel users (plus per-outbound alias users for multi-link subs)
//! are merged into the EXISTING sing-box Reality inbound; every
//! enabled panel outbound becomes a sing-box outbound/endpoint
//! tagged `out-<id>`; route rules match `auth_user` so each user
//! exits via their assigned outbound (default: the active one).
//! Fail-closed: an assigned/active outbound that is disabled,
//! missing or unhealthy routes to `blocked`, never silently direct.
//! The merged config is validated with `sing-box check` before an
//! atomic replace; singbox restarts only on change.
//!
//! Traffic: official sing-box has no v2ray_api, but ships
//! with_clash_api. We inject a loopback clash_api controller and
//! poll /connections: each connection carries upload/download bytes
//! and its matched rule (`auth_user=<name> => ...`), which
//! attributes bytes to the panel user (alias names fold to the base
//! user). Per-connection deltas are folded into used/up/down bytes
//! and last-seen, persisted, and quota caps remove the user via
//! sync. Connections that open and close entirely between polls
//! (2s) can be missed — that bound is reported, not hidden, and
//! unattributed bytes are tracked separately, never invented.
//!
//! Enabled only when GAK_SANDBOX=1 (set by the sandbox installer).
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::helpers::{obj, parse_json, percent_encode, write_secret_file, J};
use crate::outbounds;
use crate::panel_log;

static SYNC_LOCK: Mutex<()> = Mutex::new(());

pub fn enabled() -> bool {
 matches!(std::env::var("GAK_SANDBOX").unwrap_or_default().as_str(),
             "1" | "true" | "yes")
}

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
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
    // Panel root is ui/ inside ~/.gak-panel; users live beside it.
    // (GAK_USERS_FILE overrides; root-mode installs keep their file.)
 let beside = base(root).join("users.json");
 if beside.exists() || enabled() { return beside; }
 root.join("users.json")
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

pub fn user_active(u: &J, now: u64) -> bool {
 if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) { return false; }
 if u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty() { return false; }
 let exp = u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
 if exp > 0 && exp < now { return false; }
 let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
 if cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0)
        >= cap * 1073741824.0 { return false; }
 true
}

/// One WireGuard peer, normalized.
struct WgPeer {
 public_key: String,
 preshared_key: String,
 endpoint: String,
 allowed_ips: Vec<String>,
 reserved: Vec<f64>,
 keepalive: Option<String>,
}
/// A WireGuard client config, normalized + validated. `awg`
/// carries AmneziaWG obfuscation params (canonical name, value)
/// in canonical order; non-empty = AWG profile, which runs via
/// the wireproxy-awg helper (crate::awg), never as a plain
/// sing-box WireGuard endpoint.
struct WgConfig {
 private_key: String,
 address: Vec<String>,
 dns: Vec<String>,
 mtu: Option<f64>,
 awg: Vec<(String, String)>,
 peers: Vec<WgPeer>,
}

/// Canonical AmneziaWG [Interface]/[Device] parameter names in
/// emit order, keyed by the alphanumeric-lowercase form.
pub const AWG_PARAMS: &[(&str, &str)] = &[
    ("jc", "Jc"), ("jmin", "Jmin"), ("jmax", "Jmax"),
    ("s1", "S1"), ("s2", "S2"), ("s3", "S3"), ("s4", "S4"),
    ("h1", "H1"), ("h2", "H2"), ("h3", "H3"), ("h4", "H4"),
    ("i1", "I1"), ("i2", "I2"), ("i3", "I3"), ("i4", "I4"),
    ("i5", "I5"),
    ("headerprotectionkey", "HeaderProtectionKey"),
    ("contentpaddingaddition", "ContentPaddingAddition"),
    ("rekeyaftertime", "RekeyAfterTime"),
    ("rekeytimeout", "RekeyTimeout"),
    ("rejectaftertime", "RejectAfterTime"),
    ("keepalivetimeout", "KeepaliveTimeout"),
    ("maxhandshakeattempts", "MaxHandshakeAttempts"),
    ("randomtrailers", "RandomTrailers"),
    ("disablecookies", "DisableCookies"),
];
pub fn awg_canonical_name(key_alnum_lower: &str) -> Option<&'static str> {
    AWG_PARAMS.iter().find(|(k, _)| *k == key_alnum_lower).map(|(_, v)| *v)
}

/// Strip whitespace, BOM, surrounding quotes/backticks and a
/// trailing comma/semicolon from a pasted value. Never echoes the
/// value back in errors (keys are secrets).
fn clean_wg_value(v: &str) -> String {
 let mut s = v.trim().trim_start_matches('\u{feff}').trim();
 loop {
 let t = s.trim().trim_end_matches([',', ';']).trim();
 let unq = t.strip_prefix('"').and_then(|x| x.strip_suffix('"'))
            .or_else(|| t.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
            .or_else(|| t.strip_prefix('`').and_then(|x| x.strip_suffix('`')));
 match unq {
 Some(inner) if inner != s => s = inner,
            _ => { s = t; break; }
        }
    }
 s.trim().to_string()
}

/// Validate one WireGuard key: exactly 44 chars of standard
/// base64 ending in '=', decoding to 32 bytes, canonical form.
/// Returns the cleaned key. Error names the field and the
/// expected format, never the value.
pub fn validate_wg_key(field: &str, raw: &str) -> Result<String, String> {
 let key: String = clean_wg_value(raw).chars()
        .filter(|c| !c.is_whitespace()).collect();
 let ok = key.len() == 44
        && key.ends_with('=')
        && !key[..43].contains('=')
        && key.bytes().all(|b| b.is_ascii_alphanumeric()
            || matches!(b, b'+' | b'/' | b'='))
        && crate::crypto::b64_decode(&key)
            .map(|d| d.len() == 32 && crate::crypto::b64(&d) == key)
            .unwrap_or(false);
 if ok { return Ok(key); }
 Err(format!(
        "WireGuard {field} is invalid: expected a 44-character base64 key \
 ending in '=' (32 bytes) — paste only the value after \
         '{field} =' or paste the whole .conf file"))
}

fn clean_wg_list(field: &str, v: &str, cidr: bool) -> Result<Vec<String>, String> {
 let mut out = Vec::new();
 for item in clean_wg_value(v).split(',') {
 let item = clean_wg_value(item);
 if item.is_empty() { continue; }
 if cidr {
 let (addr, prefix) = match item.split_once('/') {
 Some((a, p)) => (a.to_string(), Some(p.to_string())),
 None => (item.clone(), None),
            };
 let v6 = addr.contains(':');
 let ip_ok = if v6 {
 addr.parse::<std::net::Ipv6Addr>().is_ok()
            } else {
 addr.parse::<std::net::Ipv4Addr>().is_ok()
            };
 let max = if v6 { 128 } else { 32 };
 let pfx_ok = prefix.as_deref()
                .map(|p| p.parse::<u32>().map(|n| n <= max).unwrap_or(false))
                .unwrap_or(true);
 if !ip_ok || !pfx_ok {
 return Err(format!(
                    "WireGuard {field} is invalid: expected IP/CIDR entries \
 like 10.0.0.2/32 or 0.0.0.0/0"));
            }
 out.push(match prefix {
 Some(p) => format!("{addr}/{p}"),
 None => format!("{addr}/{max}"),
            });
        } else {
 out.push(item);
        }
    }
 Ok(out)
}

/// Parse + validate a WireGuard client config (WARP wgcf profile,
/// Mozilla VPN export, any wg-quick file). Forgiving about paste
/// artifacts: quoted values, stray whitespace, literal \n, missing
/// section headers, `key: value` lines, comments. Strict about
/// keys: PrivateKey/PublicKey/PresharedKey must be real 44-char
/// base64 keys, checked here so a malformed paste is rejected at
/// save time with the field named — never as a sing-box FATAL
/// ("decode private key: illegal base64") at test/restart time.
fn awg_range(field: &str, v: &str) -> Result<(u64, u64), String> {
    let err = || format!(
        "AmneziaWG {field} is invalid: expected a number or range like 15-25");
    match v.split_once('-') {
        Some((a, b)) => {
            let (a, b): (u64, u64) = (a.trim().parse().map_err(|_| err())?,
                                      b.trim().parse().map_err(|_| err())?);
            if a > b { return Err(err()); }
            Ok((a, b))
        }
        None => { let n: u64 = v.trim().parse().map_err(|_| err())?; Ok((n, n)) }
    }
}

/// Validate AmneziaWG params the way the engine requires (values
/// the engine would reject at startup are save-time errors here,
/// field named, value never echoed for the key). Returns the
/// params normalized (canonical names/order, on/off booleans,
/// validated HeaderProtectionKey).
fn validate_awg(raw: &[(String, String)])
    -> Result<Vec<(String, String)>, String> {
    let get = |name: &str| raw.iter().rev()
        .find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    let mut out: Vec<(String, String)> = Vec::new();
    let num = |name: &str| -> Result<Option<u64>, String> {
        match get(name) {
            None => Ok(None),
            Some(v) => {
                let (a, b) = awg_range(name, v)?;
                if a != b {
                    return Err(format!(
                        "AmneziaWG {name} is invalid: expected a single number"));
                }
                Ok(Some(a))
            }
        }
    };
    let jc = num("Jc")?;
    if let Some(n) = jc { if n > 128 {
        return Err("AmneziaWG Jc is invalid: expected 0-128".into()); } }
    let (jmin, jmax) = (num("Jmin")?, num("Jmax")?);
    if let Some(n) = jmax { if n > 1280 {
        return Err("AmneziaWG Jmax is invalid: expected at most 1280".into()); } }
    if let (Some(a), Some(b)) = (jmin, jmax) { if a > b {
        return Err("AmneziaWG Jmin must not exceed Jmax".into()); } }
    let s: Vec<Option<u64>> = ["S1", "S2", "S3", "S4"].iter()
        .map(|n| num(n)).collect::<Result<_, _>>()?;
    if let (Some(s1), Some(s2)) = (s[0], s[1]) {
        if s1 + 56 == s2 {
            return Err("AmneziaWG S1/S2 are invalid: S1 + 56 must differ \
                        from S2 (handshake packets would be the same size)".into());
        }
    }
    // H1-H4 ranges must not overlap; unset counts as the plain
    // WireGuard default 1/2/3/4 (the engine rejects overlaps).
    let mut hs: Vec<(u64, u64)> = Vec::new();
    for (i, name) in ["H1", "H2", "H3", "H4"].iter().enumerate() {
        match get(name) {
            Some(v) => hs.push(awg_range(name, v)?),
            None => hs.push((i as u64 + 1, i as u64 + 1)),
        }
    }
    for i in 0..4 { for j in i + 1..4 {
        if hs[i].0 <= hs[j].1 && hs[j].0 <= hs[i].1 {
            return Err(format!(
                "AmneziaWG H{} and H{} ranges overlap — H1-H4 must be \
                 non-overlapping (unset counts as 1/2/3/4)", i + 1, j + 1));
        }
    } }
    if let Some(k) = get("HeaderProtectionKey") {
        validate_wg_key("HeaderProtectionKey", k)?;
        if s.iter().any(|v| v.map(|n| n < 12).unwrap_or(true)) {
            return Err("AmneziaWG HeaderProtectionKey requires S1, S2, S3 \
                        and S4 all set to at least 12".into());
        }
    }
    for (name, _) in AWG_PARAMS.iter().map(|(_, c)| (*c, ())) {
        let Some(v) = get(name) else { continue };
        let v = match name {
            "HeaderProtectionKey" => validate_wg_key(name, v)?,
            "RandomTrailers" | "DisableCookies" => match
                v.trim().to_ascii_lowercase().as_str() {
                "on" | "true" | "yes" | "1" => "on".to_string(),
                "off" | "false" | "no" | "0" => "off".to_string(),
                _ => return Err(format!(
                    "AmneziaWG {name} is invalid: expected on or off")),
            },
            "I1" | "I2" | "I3" | "I4" | "I5" => {
                if v.trim().is_empty() || v.chars().any(|c| c.is_control()) {
                    return Err(format!(
                        "AmneziaWG {name} is invalid: expected a tag \
                         sequence like <r 148>"));
                }
                v.trim().to_string()
            }
            "ContentPaddingAddition" | "RekeyAfterTime" | "RekeyTimeout"
            | "RejectAfterTime" | "KeepaliveTimeout"
            | "MaxHandshakeAttempts" | "H1" | "H2" | "H3" | "H4" => {
                let (a, b) = awg_range(name, v)?;
                if a == b { a.to_string() } else { format!("{a}-{b}") }
            }
            _ => { // Jc/Jmin/Jmax/S1-S4 already range-checked above
                let (a, _) = awg_range(name, v)?;
                a.to_string()
            }
        };
        out.push((name.to_string(), v));
    }
    Ok(out)
}

fn parse_wg(text: &str) -> Result<WgConfig, String> {
 let owned;
 let text = if !text.contains('\n') && text.contains("\\n") {
 owned = text.replace("\\n", "\n");
        &owned
    } else { text };
 let (mut privk, mut addr, mut dns, mut mtu) =
        (String::new(), Vec::new(), Vec::new(), None);
 let mut peers: Vec<WgPeer> = Vec::new();
 let mut awg_raw: Vec<(String, String)> = Vec::new();
 let mut section = String::new();
 let new_peer = |peers: &mut Vec<WgPeer>| {
 peers.push(WgPeer { public_key: String::new(),
 preshared_key: String::new(), endpoint: String::new(),
 allowed_ips: Vec::new(), reserved: Vec::new(),
 keepalive: None });
    };
 for raw in text.lines() {
 let mut line = raw.trim().trim_start_matches('\u{feff}').trim();
 if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
 continue;
        }
        // Inline comment: " #..." / " ;..." (values never contain them).
 for pat in [" #", "\t#", " ;", "\t;"] {
 if let Some(i) = line.find(pat) { line = line[..i].trim(); }
        }
 if line.starts_with('[') {
 section = line.trim_matches(['[', ']']).trim()
                .to_ascii_lowercase();
 if section == "peer" { new_peer(&mut peers); }
 continue;
        }
        // Split on the first '=' (or ':' for YAML-ish pastes); the
        // value itself may end in base64 '=' padding.
 let (k, v) = match line.split_once('=') {
 Some((k, v)) => (k, v),
 None => match line.split_once(':') {
 Some((k, v)) => (k, v),
 None => continue,
            },
        };
 let key: String = k.trim().to_ascii_lowercase().chars()
            .filter(|c| c.is_ascii_alphanumeric()).collect();
 let v = clean_wg_value(v);
 let peer_field = matches!(key.as_str(),
            "publickey" | "presharedkey" | "endpoint" | "allowedips"
            | "reserved" | "persistentkeepalive");
 if peer_field && peers.is_empty() { new_peer(&mut peers); }
 match key.as_str() {
            "privatekey" => privk = v,
            "address" => addr = clean_wg_list("Address", &v, true)?,
            "dns" => dns = clean_wg_list("DNS", &v, false)?,
            "mtu" => {
 let n: f64 = v.parse().map_err(|_| {
                    "WireGuard MTU is invalid: expected a number like 1280"
                        .to_string() })?;
 if !(576.0..=9000.0).contains(&n) {
 return Err("WireGuard MTU is invalid: expected 576-9000 \
                                (1280 is typical)".into());
                }
 mtu = Some(n);
            }
            "publickey" => peers.last_mut().unwrap().public_key = v,
            "presharedkey" => peers.last_mut().unwrap().preshared_key = v,
            "endpoint" => peers.last_mut().unwrap().endpoint = v,
            "allowedips" =>
 peers.last_mut().unwrap().allowed_ips =
 clean_wg_list("AllowedIPs", &v, true)?,
            "reserved" => {
 let mut r = Vec::new();
 for item in v.split(',') {
 let n: f64 = clean_wg_value(item).parse().map_err(|_| {
                        "WireGuard Reserved is invalid: expected three \
 bytes like 1, 2, 3".to_string() })?;
 if !(0.0..=255.0).contains(&n) || n.fract() != 0.0 {
 return Err("WireGuard Reserved is invalid: expected \
 three bytes like 1, 2, 3".into());
                    }
 r.push(n);
                }
 if r.len() != 3 {
 return Err("WireGuard Reserved is invalid: expected \
 three bytes like 1, 2, 3".into());
                }
 peers.last_mut().unwrap().reserved = r;
            }
            "persistentkeepalive" => {
                // AWG 3.x accepts a range (15-25); plain WG a number.
 let (a, b) = awg_range("PersistentKeepalive", &v)
                    .map_err(|_| "WireGuard PersistentKeepalive is invalid: \
 expected seconds like 25".to_string())?;
 if b > 3600 {
 return Err("WireGuard PersistentKeepalive is invalid: \
 expected 0-3600 seconds".into());
                }
 peers.last_mut().unwrap().keepalive = Some(
                    if a == b { a.to_string() } else { format!("{a}-{b}") });
            }
            _ => {
                // AmneziaWG obfuscation params ([Interface] or
                // [Device]): kept, validated, and routed to the
                // awg helper — never silently dropped (dropping
                // them would dial the AWG server as plain WG).
                if let Some(canon) = awg_canonical_name(&key) {
                    awg_raw.push((canon.to_string(), v));
                }
                // ListenPort/Table/PostUp/...: not needed
            }
        }
 let _ = &section;
    }
 let mut missing: Vec<&str> = Vec::new();
 if privk.is_empty() { missing.push("PrivateKey"); }
 if addr.is_empty() { missing.push("Address"); }
 if peers.is_empty()
        || peers.iter().any(|p| p.public_key.is_empty()) {
 missing.push("PublicKey");
    }
 if peers.is_empty() || peers.iter().any(|p| p.endpoint.is_empty()) {
 missing.push("Endpoint");
    }
 if !missing.is_empty() {
 return Err(format!(
            "WireGuard config is missing {} — paste the whole .conf file \
             ([Interface] PrivateKey/Address + [Peer] PublicKey/Endpoint)",
 missing.join(", ")));
    }
 let private_key = validate_wg_key("PrivateKey", &privk)?;
 for p in peers.iter_mut() {
 p.public_key = validate_wg_key("PublicKey", &p.public_key)?;
 if !p.preshared_key.is_empty() {
 p.preshared_key =
 validate_wg_key("PresharedKey", &p.preshared_key)?;
        }
 let (host, port) = split_endpoint(&p.endpoint).ok_or(
            "WireGuard Endpoint is invalid: expected host:port \
 like example.com:51820")?;
 if host.is_empty() || host.chars().any(|c| c.is_whitespace())
            || port == 0 {
 return Err("WireGuard Endpoint is invalid: expected host:port \
 like example.com:51820".into());
        }
 p.endpoint = if host.contains(':') {
 format!("[{host}]:{port}")
        } else {
 format!("{host}:{port}")
        };
 if p.allowed_ips.is_empty() {
 p.allowed_ips = vec!["0.0.0.0/0".into(), "::/0".into()];
        }
    }
 let awg = validate_awg(&awg_raw)?;
 Ok(WgConfig { private_key, address: addr, dns, mtu, awg, peers })
}

/// Canonical wg-quick text for a validated config (what we store,
/// so quote/whitespace paste artifacts never reach sing-box).
pub fn normalize_wg_config(text: &str) -> Result<String, String> {
 let c = parse_wg(text)?;
 let mut s = format!("[Interface]\nPrivateKey = {}\nAddress = {}\n",
 c.private_key, c.address.join(", "));
 if !c.dns.is_empty() {
 s += &format!("DNS = {}\n", c.dns.join(", "));
    }
 if let Some(m) = c.mtu {
 s += &format!("MTU = {}\n", m as u64);
    }
 for (k, v) in &c.awg {
 s += &format!("{k} = {v}\n");
    }
 for p in &c.peers {
 s += &format!("\n[Peer]\nPublicKey = {}\n", p.public_key);
 if !p.preshared_key.is_empty() {
 s += &format!("PresharedKey = {}\n", p.preshared_key);
        }
 s += &format!("Endpoint = {}\nAllowedIPs = {}\n",
 p.endpoint, p.allowed_ips.join(", "));
 if p.reserved.len() == 3 {
 s += &format!("Reserved = {}, {}, {}\n",
 p.reserved[0] as u64, p.reserved[1] as u64,
 p.reserved[2] as u64);
        }
 if let Some(k) = &p.keepalive {
 s += &format!("PersistentKeepalive = {k}\n");
        }
    }
 Ok(s)
}

/// Actionable error for a stored WireGuard config, if invalid.
/// Used to surface pre-validation records (created before this
/// check existed) as unhealthy with the fix, not a sing-box FATAL.
pub fn wg_config_error(text: &str) -> Option<String> {
 if text.trim().is_empty() {
 return Some("WireGuard config is missing — edit this outbound and \
 paste the whole .conf file".into());
    }
 normalize_wg_config(text).err()
        .map(|e| format!("{e} — edit this outbound and re-paste the config"))
}

/// Parse a WireGuard client config into sing-box endpoint fields.
/// Tag is set by the caller.
/// True when a profile config carries AmneziaWG params (and is
/// valid). Invalid configs read as plain here; wg_config_error
/// surfaces the real problem.
pub fn wg_is_awg(text: &str) -> bool {
    parse_wg(text).map(|c| !c.awg.is_empty()).unwrap_or(false)
}

pub fn parse_wg_config(text: &str) -> Result<J, String> {
 let c = parse_wg(text)?;
 if !c.awg.is_empty() {
    // Never dial an AWG server as plain WireGuard: sing-box has
    // no AWG params. AWG profiles run via the wireproxy-awg
    // helper's loopback SOCKS (crate::awg).
 return Err("AmneziaWG profile: runs via the awg helper,              not a sing-box WireGuard endpoint".into());
 }
    // sing-box >= 1.11: WireGuard is an endpoint, not an outbound.
 let peers: Vec<J> = c.peers.iter().map(|p| {
 let (host, port) = split_endpoint(&p.endpoint).unwrap();
 let mut peer = obj(vec![
            ("address", J::s(&host)), ("port", J::Num(port as f64)),
            ("public_key", J::s(&p.public_key)),
            ("allowed_ips", J::Arr(p.allowed_ips.iter()
                .map(|a| J::s(a)).collect())),
            ("persistent_keepalive_interval",
 J::Num(p.keepalive.as_deref()
     .and_then(|k| k.split('-').next())
     .and_then(|k| k.parse().ok()).unwrap_or(25.0))),
        ]);
 if !p.preshared_key.is_empty() {
 peer.set("pre_shared_key", J::s(&p.preshared_key));
        }
 if p.reserved.len() == 3 {
 peer.set("reserved",
 J::Arr(p.reserved.iter().map(|n| J::Num(*n)).collect()));
        }
 peer
    }).collect();
 Ok(obj(vec![
        ("type", J::s("wireguard")), ("tag", J::s("proxy-out")),
        ("mtu", J::Num(c.mtu.unwrap_or(1280.0))),
        ("address", J::Arr(c.address.iter().map(|a| J::s(a)).collect())),
        ("private_key", J::s(&c.private_key)),
        ("peers", J::Arr(peers)),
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

fn proxy_outbound(ty: &str, tag: &str, host: &str, port: f64, user: &str, pass: &str) -> J {
 let mut o = obj(vec![
        ("type", J::s(ty)), ("tag", J::s(tag)),
        ("server", J::s(host)), ("server_port", J::Num(port)),
    ]);
 if ty == "socks" { o.set("version", J::s("5")); }
 if !user.is_empty() {
 o.set("username", J::s(user));
 o.set("password", J::s(pass));
    }
 o
}

pub const URLTEST_URL: &str = "https://www.gstatic.com/generate_204";

/// All sing-box objects for one outbound record: normally one;
/// a multi-profile WireGuard outbound yields one endpoint per
/// profile (`<tag>-p1..pN`) plus a urltest group carrying the
/// outbound's own tag, so route rules/assignments are unchanged.
/// urltest picks the fastest-pinging alive profile for each NEW
/// connection; interrupt_exist_connections=false means a live
/// connection keeps its profile (and exit IP) until it ends,
/// then the next connection re-picks.
/// sing-box object for one WG/AWG profile: plain WG = endpoint;
/// AWG = SOCKS outbound to the profile's wireproxy-awg helper on
/// loopback (helper down = connection refused = fail-closed).
pub fn profile_part(o: &J, i: usize, name: &str, cfg: &str, ptag: &str)
    -> Result<J, String> {
    if wg_is_awg(cfg) {
        // Validate (params/keys) even though sing-box never sees it.
        normalize_wg_config(cfg)
            .map_err(|e| format!("profile '{name}': {e}"))?;
        return Ok(proxy_outbound("socks", ptag, "127.0.0.1",
            crate::awg::profile_port(o, i) as f64, "", ""));
    }
    let mut ep = parse_wg_config(cfg)
        .map_err(|e| format!("profile '{name}': {e}"))?;
    ep.set("tag", J::s(ptag));
    Ok(ep)
}

/// True when every profile is AWG (UDP has no path: the helper's
/// SOCKS is TCP-only, so UDP must be blocked, never direct).
pub fn outbound_all_awg(o: &J) -> bool {
    let profs = outbounds::profiles(o);
    !profs.is_empty() && profs.iter().all(|(_, c)| wg_is_awg(c))
}
pub fn outbound_has_awg(o: &J) -> bool {
    outbounds::profiles(o).iter().any(|(_, c)| wg_is_awg(c))
}

pub fn outbound_parts(o: &J) -> Result<Vec<J>, String> {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 let profs = outbounds::profiles(o);
 if matches!(ty, "warp" | "wireguard" | "firefox") && profs.len() > 1 {
 let tag = outbounds::tag(o);
 let mut parts: Vec<J> = Vec::new();
 let mut tags: Vec<J> = Vec::new();
 for (i, (name, cfg)) in profs.iter().enumerate() {
 let ptag = format!("{tag}-p{}", i + 1);
 tags.push(J::s(&ptag));
 parts.push(profile_part(o, i, name, cfg, &ptag)?);
        }
 parts.push(obj(vec![
            ("type", J::s("urltest")), ("tag", J::s(&tag)),
            ("outbounds", J::Arr(tags)),
            ("url", J::s(URLTEST_URL)),
            ("interval", J::s("30s")),
            ("tolerance", J::Num(50.0)),
            ("idle_timeout", J::s("5m")),
            ("interrupt_exist_connections", J::Bool(false)),
        ]));
 return Ok(parts);
    }
 Ok(vec![outbound_json(o)?])
}

/// sing-box outbound/endpoint JSON for one unified outbound record.
/// Multi-profile WireGuard returns just the urltest group (use
/// outbound_parts for config generation).
pub fn outbound_json(o: &J) -> Result<J, String> {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 let tag = outbounds::tag(o);
 // VLESS encryption / xhttp: sing-box cannot run these; route
 // via the Xray helper's authenticated loopback SOCKS (TCP +
 // UDP ASSOCIATE). Helper down = refused = fail-closed.
 if crate::xray::needs_xray(o) {
 let (user, pass) = crate::xray::socks_auth(o);
 return Ok(proxy_outbound("socks", &tag, "127.0.0.1",
 crate::xray::helper_port(o) as f64, &user, &pass));
    }
 match ty {
        "direct" => Ok(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])),
        "warp" | "wireguard" => {
 if outbounds::profiles(o).len() > 1 {
 return Ok(outbound_parts(o)?.pop().unwrap());
            }
 let profs = outbounds::profiles(o);
 let (pname, wg) = profs.first()
     .map(|(n, c)| (n.as_str(), c.as_str())).unwrap_or(("", ""));
 profile_part(o, 0, pname, wg, &tag)
        }
        "firefox" if !outbounds::profiles(o).is_empty() => {
 if outbounds::profiles(o).len() > 1 {
 return Ok(outbound_parts(o)?.pop().unwrap());
            }
 let profs = outbounds::profiles(o);
 let (pname, wg) = profs.first()
     .map(|(n, c)| (n.as_str(), c.as_str())).unwrap_or(("", ""));
 profile_part(o, 0, pname, wg, &tag)
        }
        // v1.6.0 proxy outbounds (vless/vmess/trojan/shadowsocks/
        // hysteria2/tuic/anytls) -> sing-box outbound JSON.
        // pin_sha256 is a certificate fingerprint: sing-box cannot
        // enforce it (its pin is SPKI-based), so a pinned
        // self-signed server connects with insecure=true and the
        // pin is kept for link re-export — documented, never
        // silently claimed as enforced. SPKI pins
        // (certificate_public_key_sha256) ARE enforced.
        "vless" | "vmess" | "trojan" | "shadowsocks"
        | "hysteria2" | "tuic" | "anytls" => {
            let host = o.get("host").map(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| o.get("server").map(|v| v.as_str()))
                .unwrap_or("");
            let port = o.get("port").map(|v| v.as_f64())
                .unwrap_or(0.0);
            if host.is_empty() || !(1.0..=65535.0).contains(&port) {
                return Err(format!("outbound '{}' needs host:port",
                    o.get("name").map(|v| v.as_str()).unwrap_or("")));
            }
            let get = |k: &str| o.get(k).map(|v| v.as_str())
                .unwrap_or("").to_string();
            let mut out = obj(vec![
                ("type", J::s(ty)), ("tag", J::s(&tag)),
                ("server", J::s(host)),
                ("server_port", J::Num(port)),
            ]);
            match ty {
                "vless" | "vmess" | "tuic" => {
                    out.set("uuid", J::s(&get("uuid")));
                }
                _ => {}
            }
            match ty {
                "trojan" | "shadowsocks" | "hysteria2" | "tuic"
                | "anytls" => {
                    out.set("password", J::s(&get("password")));
                }
                _ => {}
            }
            if ty == "vless" {
                let flow = get("flow");
                if !flow.is_empty() { out.set("flow", J::s(&flow)); }
            }
            if ty == "vmess" {
                let cipher = get("cipher");
                out.set("security", J::s(if cipher.is_empty() {
                    "auto" } else { &cipher }));
                let alter = o.get("alter_id").map(|v| v.as_f64())
                    .unwrap_or(0.0);
                out.set("alter_id", J::Num(alter));
            }
            if matches!(ty, "vless" | "vmess") {
                let pe = get("packet_encoding");
                if !pe.is_empty() {
                    out.set("packet_encoding", J::s(&pe));
                }
            }
            if ty == "shadowsocks" {
                out.set("method", J::s(&get("method")));
            }
            if ty == "hysteria2" {
                let obfs = get("obfs");
                if !obfs.is_empty() {
                    out.set("obfs", obj(vec![
                        ("type", J::s(&obfs)),
                        ("password", J::s(&get("obfs_password"))),
                    ]));
                }
                let up = o.get("up_mbps").map(|v| v.as_f64())
                    .unwrap_or(0.0);
                let down = o.get("down_mbps").map(|v| v.as_f64())
                    .unwrap_or(0.0);
                if up > 0.0 { out.set("up_mbps", J::Num(up)); }
                if down > 0.0 { out.set("down_mbps", J::Num(down)); }
            }
            if ty == "tuic" {
                let cc = get("congestion_control");
                out.set("congestion_control",
                        J::s(if cc.is_empty() { "cubic" } else { &cc }));
                let udp = get("udp_relay_mode");
                out.set("udp_relay_mode",
                        J::s(if udp.is_empty() { "native" } else { &udp }));
                if o.get("reduce_rtt").map(|v| v.as_bool())
                    .unwrap_or(false) {
                    out.set("zero_rtt_handshake", J::Bool(true));
                }
            }
            // TLS: explicit for hy2/tuic/anytls; security-driven
            // for vless/vmess/trojan; never for shadowsocks.
            let security = get("security");
            let want_tls = match ty {
                "hysteria2" | "tuic" | "anytls" => true,
                "shadowsocks" => false,
                "trojan" => security != "none",
                _ => security == "tls" || security == "reality"
                    || (ty == "vless" && security.is_empty()),
            };
            if want_tls {
                let sni = {
                    let s = get("sni");
                    if s.is_empty() { host.to_string() } else { s }
                };
                let mut tls = obj(vec![
                    ("enabled", J::Bool(true)),
                    ("server_name", J::s(&sni)),
                ]);
                if ty == "tuic" && o.get("disable_sni")
                    .map(|v| v.as_bool()).unwrap_or(false) {
                    tls.set("disable_sni", J::Bool(true));
                }
                let alpn = get("alpn");
                let alpn: Vec<J> = if !alpn.is_empty() {
                    alpn.split(',').map(|t| J::s(t.trim())).collect()
                } else if ty == "tuic" {
                    vec![J::s("h3")]
                } else if ty == "hysteria2" {
                    vec![J::s("h3")]
                } else { Vec::new() };
                if !alpn.is_empty() { tls.set("alpn", J::Arr(alpn)); }
                let spki = o.get("certificate_public_key_sha256")
                    .cloned().filter(|v| matches!(v, J::Arr(a)
                        if !a.is_empty()));
                let pin = get("pin_sha256");
                let insecure = o.get("allow_insecure")
                    .map(|v| v.as_bool()).unwrap_or(false)
                    || (!pin.is_empty() && spki.is_none());
                if insecure { tls.set("insecure", J::Bool(true)); }
                if let Some(spki) = spki {
                    tls.set("certificate_public_key_sha256", spki);
                }
                // uTLS only on TCP-TLS kinds (not QUIC).
                if matches!(ty, "vless" | "vmess" | "trojan"
                            | "anytls") {
                    let fp = get("fingerprint");
                    let fp = if fp.is_empty()
                        && matches!(ty, "vless" | "vmess" | "trojan") {
                        "chrome".to_string()
                    } else { fp };
                    if !fp.is_empty() {
                        tls.set("utls", obj(vec![
                            ("enabled", J::Bool(true)),
                            ("fingerprint", J::s(&fp)),
                        ]));
                    }
                }
                if security == "reality" {
                    tls.set("reality", obj(vec![
                        ("enabled", J::Bool(true)),
                        ("public_key", J::s(&get("public_key"))),
                        ("short_id", J::s(&get("short_id"))),
                    ]));
                }
                out.set("tls", tls);
            }
            if matches!(ty, "vless" | "vmess" | "trojan") {
                match get("transport").as_str() {
                    "ws" | "httpupgrade" => {
                        let tr_ty = get("transport");
                        let mut tr = obj(vec![
                            ("type", J::s(&tr_ty)),
                            ("path", J::s(&{
                                let p = get("path");
                                if p.is_empty() { "/ws".to_string() }
                                else { p }
                            })),
                        ]);
                        let wh = get("ws_host");
                        if tr_ty == "ws" {
                            if !wh.is_empty() {
                                tr.set("headers", obj(vec![
                                    ("Host", J::s(&wh))]));
                            }
                        } else if !wh.is_empty() {
                            tr.set("host", J::s(&wh));
                        }
                        out.set("transport", tr);
                    }
                    "grpc" => out.set("transport", obj(vec![
                        ("type", J::s("grpc")),
                        ("service_name", J::s(&{
                            let s = get("service_name");
                            if s.is_empty() { "grpc".to_string() }
                            else { s }
                        })),
                    ])),
                    _ => {}
                }
            }
            Ok(out)
        }
        "socks" | "http" | "tor" | "psiphon" | "firefox" => {
 let host = o.get("host").map(|v| v.as_str()).unwrap_or("");
 let port = o.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
 if host.is_empty() || !(1.0..=65535.0).contains(&port) {
 return Err(format!("outbound '{}' needs host:port",
 o.get("name").map(|v| v.as_str()).unwrap_or("")));
            }
 let mut out = proxy_outbound(
 if ty == "http" { "http" } else { "socks" }, &tag, host, port,
 o.get("username").map(|v| v.as_str()).unwrap_or(""),
 o.get("password").map(|v| v.as_str()).unwrap_or(""));
 if ty == "http" && o.get("security").map(|v| v.as_str()) == Some("tls") {
 let sni = o.get("sni").map(|v| v.as_str())
     .filter(|s| !s.is_empty()).unwrap_or(host);
 let mut tls = obj(vec![("enabled", J::Bool(true)),
                        ("server_name", J::s(sni))]);
 if o.get("allow_insecure").map(|v| v.as_bool()).unwrap_or(false) {
 tls.set("insecure", J::Bool(true));
 }
 out.set("tls", tls);
 }
 Ok(out)
        }
        _ => Err(format!("unknown outbound type: {ty}")),
    }
}

/// Legacy GrandBridge exit -> outbound (bridge test endpoint).
pub fn exit_outbound(e: &J) -> Result<J, String> {
 let kind = e.get("kind").map(|v| v.as_str()).unwrap_or("");
 let mut o = e.clone();
 o.set("id", J::s("proxy-out"));
 o.set("name", J::s(e.get("label").map(|v| v.as_str()).unwrap_or("exit")));
 o.set("type", J::s(match kind {
        "socks5" | "ssh" | "vpngate" | "webrtc" => "socks",
 k => k,
    }));
 let mut out = outbound_json(&o)?;
 out.set("tag", J::s("proxy-out"));
 Ok(out)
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

/// Inbound identities for one panel user: (auth_user name, uuid,
/// outbound_id). Main identity + one alias per extra sub outbound.
fn identities(user: &J, outs: &[J], active: &str) -> Vec<(String, String, String)> {
 let name = user.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string();
 let assigned = user.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
 let main_id = if !assigned.is_empty() && outbounds::find(outs, assigned).is_some() {
 assigned.to_string()
    } else { active.to_string() };
 let mut v = vec![(name.clone(), uuid.clone(), main_id.clone())];
 for id in user.get("sub_outbounds")
        .map(|x| x.as_arr().iter().map(|i| i.as_str().to_string()).collect::<Vec<_>>())
        .unwrap_or_default() {
 if id == main_id { continue; }
 if let Some(o) = outbounds::find(outs, &id) {
 v.push((outbounds::alias_name(&name, o),
 outbounds::alias_uuid(&uuid, &id), id));
        }
    }
 v
}

/// Route target tag for an outbound id: usable -> its tag,
/// otherwise fail-closed `blocked`.
fn target_tag(outs: &[J], id: &str) -> String {
 match outbounds::find(outs, id) {
 Some(o) if outbounds::usable(o) => outbounds::tag(o),
        _ => "blocked".into(),
    }
}

/// Pure merge: panel users + unified outbounds into an existing
/// sing-box config. `clash` = (port, secret) to inject, or None.
/// Returns (new_config, new_managed_state, active_label).
pub fn merge_config(cfg: &J, users: &[J], ob_state: &J,
 managed: &J, now: u64, clash: Option<(u16, &str)>) -> Result<(J, J, String), String> {
 merge_config_rules(cfg, users, ob_state, &[], managed, now, clash)
}

/// merge_config + panel routing rules (Routes tab). Rule order:
/// DNS hijack, routing rules, per-user auth_user, manual rules,
/// route.final. A routing rule therefore overrides the user's
/// assigned outbound for matching traffic; each rule is emitted
/// per inbound identity (auth_user) so traffic attribution by
/// rule string keeps working.
pub fn merge_config_rules(cfg: &J, users: &[J], ob_state: &J,
 route_rules: &[J],
 managed: &J, now: u64, clash: Option<(u16, &str)>)
    -> Result<(J, J, String), String> {
 merge_config_full(None, cfg, users, ob_state, route_rules, &[],
 managed, now, clash)
}

/// Full merge incl. panel inbounds: every identity syncs into
/// every enabled inbound; manual inbounds and manual users on
/// the primary are preserved; disabled inbounds are omitted.
pub fn merge_config_full(root: Option<&Path>, cfg: &J, users: &[J],
 ob_state: &J, route_rules: &[J], inbounds: &[J],
 managed: &J, now: u64, clash: Option<(u16, &str)>)
    -> Result<(J, J, String), String> {
 let mut cfg = cfg.clone();
 let outs = outbounds::list(ob_state);
 let active = outbounds::active_id(ob_state);
 let active_label = outbounds::find(&outs, &active)
        .map(|o| format!("{}:{}", o.get("type").map(|v| v.as_str()).unwrap_or(""),
 o.get("name").map(|v| v.as_str()).unwrap_or("")))
        .unwrap_or_else(|| "direct".into());

    // ---- inbound users (main + aliases), manual users preserved
 let active_users: Vec<&J> = users.iter().filter(|u| user_active(u, now)).collect();
 let mut idents: Vec<(String, String, String)> = Vec::new();
 for u in &active_users { idents.extend(identities(u, &outs, &active)); }
 let panel_uuids: Vec<&str> = idents.iter().map(|i| i.1.as_str()).collect();
 let panel_names: Vec<&str> = idents.iter().map(|i| i.0.as_str()).collect();
 let managed_uuids: Vec<String> = managed.get("managed_uuids")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
 if inbounds.is_empty() {
        // Legacy single-inbound merge (tests / no inbound state).
 let inbounds_arr = cfg.get_mut("inbounds")
            .ok_or("sing-box config has no inbounds")?;
 let inbound = match inbounds_arr {
 J::Arr(a) => a.iter_mut()
                .find(|i| i.get("type").map(|v| v.as_str()) == Some("vless"))
                .ok_or("sing-box config has no VLESS inbound")?,
            _ => return Err("sing-box inbounds is not an array".into()),
        };
 let existing: Vec<J> = inbound.get("users")
            .map(|v| v.as_arr().to_vec()).unwrap_or_default();
 let mut merged: Vec<J> = existing.into_iter().filter(|u| {
 let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
 let name = u.get("name").map(|v| v.as_str()).unwrap_or("");
            !managed_uuids.iter().any(|m| m == uuid)
                && !panel_uuids.contains(&uuid)
                && !panel_names.contains(&name)
        }).collect();
 for (name, uuid, _) in &idents {
 merged.push(obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid)),
                ("flow", J::s("xtls-rprx-vision")),
            ]));
        }
 inbound.set("users", J::Arr(merged));
    } else {
 let root = root.ok_or("inbound merge needs panel root")?;
 let managed_tags: Vec<String> = inbounds.iter()
            .map(|i| crate::inbounds::tag(i)).collect();
 let existing: Vec<J> = cfg.get("inbounds")
            .map(|v| v.as_arr().to_vec()).unwrap_or_default();
        // Manual users live on the primary Reality inbound.
 let manual_users: Vec<J> = existing.iter()
            .find(|i| i.get("tag").map(|t| t.as_str()) == Some("reality-in")
                || i.get("type").map(|t| t.as_str()) == Some("vless"))
            .and_then(|i| i.get("users").map(|v| v.as_arr().to_vec()))
            .unwrap_or_default()
            .into_iter().filter(|u| {
 let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
 let name = u.get("name").map(|v| v.as_str()).unwrap_or("");
                !managed_uuids.iter().any(|m| m == uuid)
                    && !panel_uuids.contains(&uuid)
                    && !panel_names.contains(&name)
            }).collect();
        // Panel-generated inbounds live in the in-* tag namespace
        // (+ reality-in primary). Filtering only by CURRENT state
        // tags treated a DELETED inbound as "manual" and kept it
        // in the config forever (deleted TUIC/Hysteria2 still
        // binding UDP, singbox down). Drop the whole namespace;
        // only truly manual tags survive.
 let mut new_inbounds: Vec<J> = existing.into_iter()
            .filter(|i| {
 let t = i.get("tag").map(|t| t.as_str()).unwrap_or("");
                !managed_tags.contains(&t.to_string())
                    && !t.starts_with("in-") && t != "reality-in"
            })
            .collect();
        // Pre-existing poisoned state (two enabled inbounds binding
        // the same transport+port, e.g. Shadowsocks+TUIC): refuse
        // to write a config singbox cannot start; old config stays.
        {
 let enabled: Vec<&J> = inbounds.iter()
                .filter(|i| i.get("enabled").map(|v| v.as_bool())
                    .unwrap_or(true)).collect();
 for (a, x) in enabled.iter().enumerate() {
 for y in enabled.iter().skip(a + 1) {
 let px = x.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
 let py = y.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
 if px < 1.0 || px != py { continue; }
 let tx = crate::inbounds::transports(
 x.get("protocol").map(|v| v.as_str()).unwrap_or(""));
 let ty = crate::inbounds::transports(
 y.get("protocol").map(|v| v.as_str()).unwrap_or(""));
 if let Some(t) = tx.iter().find(|t| ty.contains(t)) {
 return Err(format!(
                            "inbounds '{}' ({}) and '{}' ({}) both bind \
 port {}/{t}: change one allocation port or \
 disable one; keeping previous sing-box config",
 x.get("name").map(|v| v.as_str()).unwrap_or("?"),
 x.get("protocol").map(|v| v.as_str()).unwrap_or("?"),
 y.get("name").map(|v| v.as_str()).unwrap_or("?"),
 y.get("protocol").map(|v| v.as_str()).unwrap_or("?"),
 px as u16));
                    }
                }
            }
        }
 for inbound in inbounds {
 if !inbound.get("enabled").map(|v| v.as_bool()).unwrap_or(true) {
 continue;
            }
 if inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) < 1.0 {
 return Err(format!("inbound '{}' has no port",
 inbound.get("name").map(|v| v.as_str()).unwrap_or("")));
            }
 let manual = if inbound.get("primary")
                .map(|v| v.as_bool()).unwrap_or(false) {
 manual_users.as_slice()
            } else { &[] };
 new_inbounds.push(crate::inbounds::inbound_json(
 root, inbound, &idents, manual).map_err(|e| format!(
                "inbound '{}': {e}",
 inbound.get("name").map(|v| v.as_str()).unwrap_or("")))?);
        }
 if new_inbounds.is_empty() {
 return Err("all inbounds disabled: enable at least one".into());
        }
 cfg.set("inbounds", J::Arr(new_inbounds));
    }

    // ---- outbounds/endpoints: managed tags replaced, manual kept
 let is_managed_tag = |t: &str| t == "proxy-out" || t.starts_with("out-");
 let mut new_outs: Vec<J> = cfg.get("outbounds")
        .map(|v| v.as_arr().iter()
            .filter(|o| !is_managed_tag(o.get("tag").map(|t| t.as_str()).unwrap_or("")))
            .cloned().collect())
        .unwrap_or_default();
 let mut endpoints: Vec<J> = cfg.get("endpoints")
        .map(|v| v.as_arr().iter()
            .filter(|o| !is_managed_tag(o.get("tag").map(|t| t.as_str()).unwrap_or("")))
            .cloned().collect())
        .unwrap_or_default();
 if !new_outs.iter().any(|o| o.get("tag").map(|t| t.as_str()) == Some("direct")) {
 new_outs.push(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]));
    }
 if !new_outs.iter().any(|o| o.get("tag").map(|t| t.as_str()) == Some("blocked")) {
 new_outs.push(obj(vec![("type", J::s("block")), ("tag", J::s("blocked"))]));
    }
 for o in &outs {
 if o.get("type").map(|v| v.as_str()) == Some("direct") { continue; }
 if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) { continue; }
        // Even unhealthy enabled outbounds are written (health is a
        // routing decision, below); a malformed one is a hard error
        // with the outbound named, never a silent skip.
 let parts = outbound_parts(o).map_err(|e| format!(
            "outbound '{}': {e}", o.get("name").map(|v| v.as_str()).unwrap_or("")))?;
 for json in parts {
 if json.get("type").map(|v| v.as_str()) == Some("wireguard") {
 endpoints.push(json);
            } else {
 new_outs.push(json);
            }
        }
    }
 cfg.set("outbounds", J::Arr(new_outs));
 if endpoints.is_empty() {
 if let J::Obj(m) = &mut cfg { m.retain(|(k, _)| k != "endpoints"); }
    } else {
 cfg.set("endpoints", J::Arr(endpoints));
    }

    // ---- route: DNS, routing rules, auth_user, manual kept
 let mut route = cfg.get("route").cloned().unwrap_or_else(|| obj(vec![]));
    // Previously generated routing rules are tracked by exact
    // render in managed state so re-merge replaces, never
    // duplicates, and operator manual rules survive.
 let managed_rule_keys: Vec<String> = managed.get("managed_rules")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
 let manual_rules: Vec<J> = route.get("rules")
        .map(|v| v.as_arr().iter()
            .filter(|r| r.get("auth_user").is_none()
                && r.get("action").map(|a| a.as_str()) != Some("hijack-dns")
                && !managed_rule_keys.contains(&r.render()))
            .cloned().collect())
        .unwrap_or_default();
    // Build panel routing rules (enabled only). Target resolves
    // fail-closed: deleted/disabled/unhealthy outbound -> blocked.
 let mut panel_rules: Vec<J> = Vec::new();
 for rule in route_rules {
 if !rule.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
 continue;
        }
 let mt = rule.get("match_type").map(|v| v.as_str()).unwrap_or("");
 let value = rule.get("value").map(|v| v.as_str()).unwrap_or("");
 let ob_id = rule.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
 let target = if ob_id == "blocked" { "blocked".to_string() }
 else { target_tag(&outs, ob_id) };
 let mut base_rule = obj(vec![("outbound", J::s(&target))]);
 match mt {
            "domain_suffix" => base_rule.set("domain_suffix",
 J::Arr(vec![J::s(value)])),
            "domain_keyword" => base_rule.set("domain_keyword",
 J::Arr(vec![J::s(value)])),
            "ip_cidr" => base_rule.set("ip_cidr",
 J::Arr(vec![J::s(value)])),
            "port" => {
 if value.contains(':') {
 base_rule.set("port_range", J::Arr(vec![J::s(value)]));
                } else if let Ok(p) = value.parse::<f64>() {
 base_rule.set("port", J::Num(p));
                } else { continue; }
            }
            _ => continue,
        }
 if idents.is_empty() {
 panel_rules.push(base_rule);
        } else {
 for (name, _, _) in &idents {
 let mut r = base_rule.clone();
 r.set("auth_user", J::Arr(vec![J::s(name)]));
 panel_rules.push(r);
            }
        }
    }
 let panel_rule_keys: Vec<String> =
 panel_rules.iter().map(|r| r.render()).collect();
    // DNS first: client DNS (UDP/TCP 53) must not be routed into
    // a SOCKS exit — Tor/Psiphon have no UDP, so queries timed
    // out and every lookup felt like a slow tunnel. Hijack to
    // sing-box DNS (DoH below, direct from the sandbox).
 let mut rules: Vec<J> = vec![obj(vec![
        ("port", J::Num(53.0)),
        ("action", J::s("hijack-dns")),
    ])];
 rules.extend(panel_rules);
    // AWG-only outbound: helper SOCKS is TCP-only, so UDP for
    // those identities is blocked explicitly (fail-closed,
    // logged by sing-box as blocked) — never direct, never a
    // silent SOCKS UDP-associate failure loop. DNS already
    // hijacked above; panel routing rules above still win.
 for (name, _, ob_id) in &idents {
 if let Some(o) = outbounds::find(&outs, ob_id) {
 if outbound_all_awg(o) && outbounds::usable(o) {
 rules.push(obj(vec![
                ("auth_user", J::Arr(vec![J::s(name)])),
                ("network", J::s("udp")),
                ("outbound", J::s("blocked")),
            ]));
        }
    }
 }
 if idents.is_empty() {
 if let Some(o) = outbounds::find(&outs, &active) {
 if outbound_all_awg(o) && outbounds::usable(o) {
 rules.push(obj(vec![
                ("network", J::s("udp")),
                ("outbound", J::s("blocked")),
            ]));
        }
    }
 }
 rules.extend(idents.iter().map(|(name, _, ob_id)| obj(vec![
        ("auth_user", J::Arr(vec![J::s(name)])),
        ("outbound", J::s(&target_tag(&outs, ob_id))),
    ])));
 rules.extend(manual_rules);
 route.set("rules", J::Arr(rules));
 route.set("final", J::s(&target_tag(&outs, &active)));
 route.set("default_domain_resolver", J::s("dns-doh"));
 cfg.set("route", route);

    // Encrypted DNS from the sandbox (not via the exit): fast,
    // and domain destinations still resolve at the SOCKS exit
    // (sing-box passes the domain through), so exit-side
    // resolution is unchanged for actual connections.
 cfg.set("dns", obj(vec![
        ("servers", J::Arr(vec![obj(vec![
            ("type", J::s("https")), ("tag", J::s("dns-doh")),
            ("server", J::s("1.1.1.1")),
            ("tls", obj(vec![("server_name", J::s("cloudflare-dns.com"))])),
        ])])),
        ("final", J::s("dns-doh")),
        ("strategy", J::s("ipv4_only")),
    ]));

    // ---- clash_api for traffic accounting (loopback + secret)
 if let Some((port, secret)) = clash {
 let mut exp = cfg.get("experimental").cloned().unwrap_or_else(|| obj(vec![]));
 exp.set("clash_api", obj(vec![
            ("external_controller", J::s(&format!("127.0.0.1:{port}"))),
            ("secret", J::s(secret)),
        ]));
 cfg.set("experimental", exp);
    }

 let mut new_managed = obj(vec![
        ("managed_uuids", J::Arr(panel_uuids.iter().map(|u| J::s(u)).collect())),
        ("managed_outbound", J::Bool(true)),
        ("outbound", J::s(&active_label)),
        ("active_id", J::s(&active)),
        ("managed_rules", J::Arr(panel_rule_keys.iter()
            .map(|k| J::s(k)).collect())),
        ("synced_at", J::Num(now as f64)),
    ]);
 if let Some(h) = managed.get("applied_hash") {
 new_managed.set("applied_hash", h.clone());
    }
 Ok((cfg, new_managed, active_label))
}

fn clash_port() -> u16 {
 std::env::var("GAK_CLASH_API_PORT").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(19090)
}
fn clash_secret(root: &Path) -> String {
 let p = base(root).join("etc/clash-secret.txt");
 if let Ok(s) = std::fs::read_to_string(&p) {
 let s = s.trim().to_string();
 if !s.is_empty() { return s; }
    }
 let s = crate::crypto::token_urlsafe(24);
 let _ = std::fs::create_dir_all(base(root).join("etc"));
 let _ = write_secret_file(&p, &s);
 s
}

pub fn singbox_running(root: &Path) -> bool {
    // No pidfile = not managed here (harness/panel-only): assume up
    // so we never force restarts we cannot verify.
 let pidf = base(root).join("run/singbox.pid");
 let Ok(text) = std::fs::read_to_string(&pidf) else { return true };
 let Some(pid) = text.split_whitespace().next()
        .and_then(|p| p.parse::<i32>().ok()) else { return false };
 match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
 Ok(stat) => !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'),
 Err(_) => false,
    }
}

fn singbox_log_tail(root: &Path) -> String {
 let text = std::fs::read_to_string(
 panel_log::log_dir(root).join("singbox.log")).unwrap_or_default();
 let lines: Vec<&str> = text.lines().rev().take(3).collect();
 lines.into_iter().rev()
        .map(|l| if l.chars().count() > 220 {
 format!("{}…", l.chars().take(220).collect::<String>())
        } else { l.to_string() })
        .collect::<Vec<_>>().join(" | ")
}

fn restart_singbox(root: &Path) -> Result<bool, String> {
 if crate::services::is_stopped(root, "singbox") {
 panel_log::info(root, "sync",
            "singbox stopped by operator: config written, not restarting");
 return Ok(false);
    }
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


/// Regenerate etc/client-link.txt (+ etc/reality.json,
/// etc/panel-user-links.txt) from the CURRENT primary Reality
/// inbound and a UUID that is actually in it.
///
/// Regression (2026-12-25, nl-ams05): installer only wrote
/// client-link.txt on fresh generation; after reinstall + panel
/// user sync the seed/manual UUID was gone from the inbound but
/// the file still carried it -> sing-box "unknown UUID", client
/// ping timeout, while panel/sub links worked. Sync must refresh
/// this artifact every time, including no-change syncs (the
/// stale-file case is exactly a no-change config).
/// Choice order: keep existing link UUID if still in inbound
/// (manual user preserved), else first active panel user, else
/// first inbound user, else a clear comment (never a dead link).
pub fn refresh_link_artifacts(root: &Path, cfg: &J, users: &[J], now: u64) {
    let base = base(root);
    let Some(primary) = cfg.get("inbounds")
        .and_then(|v| v.as_arr().iter()
            .find(|i| i.get("tag").map(|t| t.as_str()) == Some("reality-in"))
            .or_else(|| v.as_arr().iter().find(|i|
                i.get("type").map(|t| t.as_str()) == Some("vless")
                && i.get("tls").and_then(|t| t.get("reality")).is_some()))
            .cloned())
    else { return };
    let port = primary.get("listen_port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    if port == 0 { return; }
    let tls = primary.get("tls").cloned().unwrap_or_else(|| obj(vec![]));
    let reality = tls.get("reality").cloned().unwrap_or_else(|| obj(vec![]));
    let sni = tls.get("server_name").map(|v| v.as_str().to_string())
        .filter(|x| !x.is_empty())
        .or_else(|| reality.get("handshake")
            .and_then(|h| h.get("server")).map(|v| v.as_str().to_string()))
        .unwrap_or_else(|| "www.microsoft.com".into());
    let sid = reality.get("short_id")
        .and_then(|v| v.as_arr().first().map(|x| x.as_str().to_string()))
        .unwrap_or_default();
    // Public key derived from the inbound private key so a stale
    // reality.json/client-link can never disagree with sing-box.
    let pbk = {
        let privk = reality.get("private_key").map(|v| v.as_str()).unwrap_or("");
        let derived = crate::crypto::b64_decode(privk)
            .filter(|b| b.len() == 32)
            .map(|b| {
                let mut scalar = [0u8; 32];
                scalar.copy_from_slice(&b);
                let mut base_pt = [0u8; 32]; base_pt[0] = 9;
                crate::crypto::b64(&crate::crypto::x25519(&scalar, &base_pt))
                    .replace('+', "-").replace('/', "_")
                    .trim_end_matches('=').to_string()
            })
            .unwrap_or_default();
        if !derived.is_empty() { derived } else {
            load_json(&base.join("etc/reality.json"))
                .and_then(|r| r.get("public_key").map(|v| v.as_str().to_string()))
                .unwrap_or_default()
        }
    };
    let inbound_users: Vec<(String, String)> = primary.get("users")
        .map(|u| u.as_arr().iter().map(|x| (
            x.get("name").map(|v| v.as_str()).unwrap_or("").to_string(),
            x.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string(),
        )).filter(|(_, u)| !u.is_empty()).collect())
        .unwrap_or_default();
    let in_inbound = |uuid: &str| inbound_users.iter().any(|(_, u)| u == uuid);
    // Host: env (installer GAK_HOST) > sub-settings > reality.json
    // > existing link. Port/SNI always from the live inbound.
    let eff = outbounds::effective_params(root);
    let old_link = std::fs::read_to_string(base.join("etc/client-link.txt"))
        .unwrap_or_default();
    let old_uuid = old_link.trim().strip_prefix("vless://")
        .and_then(|r| r.split('@').next()).unwrap_or("").to_string();
    let old_host = old_link.trim().split('@').nth(1)
        .and_then(|r| r.split(':').next()).unwrap_or("").to_string();
    let host = std::env::var("GAK_PUBLIC_HOST").ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| if !eff.host.is_empty() { eff.host.clone() }
            else { old_host.clone() });
    if host.is_empty() { return; }
    let fingerprint = if eff.fingerprint.is_empty() {
        "chrome".to_string() } else { eff.fingerprint.clone() };
    let make_link = |uuid: &str, remark: &str| format!(
        "vless://{uuid}@{host}:{port}?encryption=none&flow=xtls-rprx-vision&security=reality&sni={sni}&fp={fingerprint}&pbk={pbk}&sid={sid}&type=tcp#{}",
        percent_encode(remark));
    let chosen: Option<(String, String)> =
        if in_inbound(&old_uuid) {
            Some((old_uuid.clone(), "Grandgetta-NoRoot".into()))
        } else if let Some(u) = users.iter()
            .filter(|u| user_active(u, now))
            .find(|u| in_inbound(u.get("uuid").map(|v| v.as_str()).unwrap_or(""))) {
            Some((u.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string(),
                  format!("Grandgetta-{}",
                      u.get("name").map(|v| v.as_str()).unwrap_or("user"))))
        } else {
            inbound_users.first().map(|(n, u)| (u.clone(),
                if n.is_empty() { "Grandgetta-NoRoot".into() }
                else { format!("Grandgetta-{n}") }))
        };
    let _ = std::fs::create_dir_all(base.join("etc"));
    match &chosen {
        Some((uuid, remark)) => {
            let link = make_link(uuid, remark);
            if old_link.trim() != link {
                if write_secret_file(&base.join("etc/client-link.txt"),
                        &format!("{link}\n")).is_ok() {
                    panel_log::info(root, "sync",
                        "client-link.txt regenerated from current primary Reality inbound (stale UUID/host/port cannot survive sync)");
                }
            }
        }
        None => {
            let _ = write_secret_file(&base.join("etc/client-link.txt"),
                "# no valid user in the Reality inbound yet — add/enable a panel user, then re-copy from the panel subscription\n");
        }
    }
    // reality.json mirrors the live primary (sub links read it).
    let mut r = load_json(&base.join("etc/reality.json"))
        .unwrap_or_else(|| obj(vec![]));
    r.set("host", J::s(&host));
    r.set("port", J::Num(port as f64));
    r.set("sni", J::s(&sni));
    if !pbk.is_empty() { r.set("public_key", J::s(&pbk)); }
    if !sid.is_empty() { r.set("short_id", J::s(&sid)); }
    r.set("flow", J::s("xtls-rprx-vision"));
    let _ = write_secret_file(&base.join("etc/reality.json"),
        &format!("{}\n", r.render()));
    // panel-user-links.txt: one main link per active panel user,
    // regenerated (never appended) so deleted/rotated users vanish.
    let mut lines: Vec<String> = Vec::new();
    for u in users.iter().filter(|u| user_active(u, now)) {
        let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
        if uuid.is_empty() || !in_inbound(uuid) { continue; }
        let name = u.get("name").map(|v| v.as_str()).unwrap_or("user");
        lines.push(format!("{name} {}",
            make_link(uuid, &format!("Grandgetta-{name}"))));
    }
    let _ = write_secret_file(&base.join("etc/panel-user-links.txt"),
        &if lines.is_empty() { String::new() }
         else { format!("{}\n", lines.join("\n")) });
}

/// Full sync against the live files. No-op when sandbox mode is off.
pub fn sync(root: &Path) -> Result<Outcome, String> {
 if !enabled() {
 return Ok(Outcome { configured: false, changed: false, restarted: false,
 active_users: 0, outbound: String::new() });
    }
 let _guard = SYNC_LOCK.lock().unwrap();
 sync_locked(root)
}

fn sync_locked(root: &Path) -> Result<Outcome, String> {
 sync_locked_force(root, false)
}

/// Sync, optionally forcing a singbox restart even when the disk
/// config already matches (running process may predate it).
fn sync_locked_force(root: &Path, force_restart: bool) -> Result<Outcome, String> {
 let cfg_file = cfg_path(root);
 let cfg_text = std::fs::read_to_string(&cfg_file)
        .map_err(|e| format!("sing-box config unreadable ({}): {e}", cfg_file.display()))?;
 let cfg = parse_json(&cfg_text).map_err(|e| format!("sing-box config invalid JSON: {e}"))?;
 let users = load_users(root)?;
 let ob_state = outbounds::load(root);
 crate::exitsvc::cleanup_orphans(root, &outbounds::list(&ob_state));
 crate::awg::cleanup_orphans(root, &outbounds::list(&ob_state));
 crate::xray::cleanup_orphans(root, &outbounds::list(&ob_state));
 let route_rules = outbounds::load_rules(root);
 for rule in &route_rules {
 if !rule.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
 continue;
        }
 let ob_id = rule.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
 if ob_id == "blocked" { continue; }
 let outs = outbounds::list(&ob_state);
 match outbounds::find(&outs, ob_id) {
 Some(o) if outbounds::usable(o) => {}
 Some(o) => panel_log::error(root, "route", &format!(
                "rule {} {} -> '{}' is disabled/unhealthy: matching traffic BLOCKED (fail-closed)",
 rule.get("match_type").map(|v| v.as_str()).unwrap_or(""),
 rule.get("value").map(|v| v.as_str()).unwrap_or(""),
 o.get("name").map(|v| v.as_str()).unwrap_or(ob_id))),
 None => panel_log::error(root, "route", &format!(
                "rule {} {} -> deleted outbound '{ob_id}': matching traffic BLOCKED (fail-closed)",
 rule.get("match_type").map(|v| v.as_str()).unwrap_or(""),
 rule.get("value").map(|v| v.as_str()).unwrap_or(""))),
        }
    }
 let managed = load_json(&state_path(root)).unwrap_or_else(|| obj(vec![]));
 let now = now_s();
 let active = users.iter().filter(|u| user_active(u, now)).count();
 let secret = clash_secret(root);
 let inbound_list = crate::inbounds::list(&crate::inbounds::load(root));
 let (merged, new_managed, label) = merge_config_full(
 Some(root), &cfg, &users, &ob_state, &route_rules,
        &inbound_list, &managed, now,
 Some((clash_port(), &secret)))?;
 let new_text = format!("{}\n", merged.render());
 let old_norm = format!("{}\n", cfg.render());
    // Applied = the RUNNING singbox was restarted with this exact
    // config. Disk==merged alone proves nothing: the installer
    // one-shot sync writes the config without a restart command,
    // and `start` leaves an already-running singbox on the old
    // config (alias users + clash_api missing at runtime while
    // every later sync reported no-change). Track the hash of the
    // last config we successfully restarted singbox with; any
    // mismatch (incl. pre-1.1.1 state with no hash) forces a
    // restart once.
 let new_hash = crate::crypto::sha256_hex(new_text.as_bytes());
 let applied_hash = managed.get("applied_hash")
        .map(|v| v.as_str().to_string()).unwrap_or_default();
 let disk_changed = new_text != old_norm;
    // Singbox down (stale/dead process, bad previous start) with a
    // config that checks clean: restart even if hash says no
    // change — delete/disable must always bring singbox back.
 let singbox_down = !std::env::var("GAK_SINGBOX_RESTART_CMD")
        .unwrap_or_default().is_empty() && !singbox_running(root)
        && !crate::services::is_stopped(root, "singbox");
 // Foreign-listener pre-flight: a port held by sshd/another
 // service (classic GG_PORT = SSH port) must refuse HERE with a
 // clear message, keeping the old config — not bind-fail inside
 // sing-box and rely on rollback. Our sing-box is excluded.
 if disk_changed || force_restart || singbox_down {
 for ib in &inbound_list {
 if !ib.get("enabled").map(|v| v.as_bool()).unwrap_or(true) { continue; }
 let proto = ib.get("protocol").map(|v| v.as_str()).unwrap_or("");
 let port = ib.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
 if port == 0 { continue; }
 if let Some(msg) = crate::inbounds::foreign_conflict(root, proto, port) {
 let e = format!("sync refused, keeping old config: inbound '{}' {msg}",
     ib.get("name").map(|v| v.as_str()).unwrap_or("?"));
 panel_log::error(root, "sync", &e);
 return Err(e);
 }
 }
 }
 if !disk_changed && !force_restart && !singbox_down
        && applied_hash == new_hash {
        // Config unchanged, but link artifacts can still be stale
        // (reinstall / user rotation) — refresh them anyway.
 refresh_link_artifacts(root, &merged, &users, now);
 let _ = write_secret_file(&state_path(root), &new_managed.render());
 return Ok(Outcome { configured: true, changed: false, restarted: false,
 active_users: active, outbound: label });
    }
 let mut new_managed = new_managed;
 let bin = sb_bin(root);
 if !bin.exists()
        && !std::env::var("GAK_SINGBOX_RESTART_CMD").unwrap_or_default().is_empty() {
 let e = format!("sing-box binary not found at {}; refusing to \
 apply unvalidated config, keeping old config", bin.display());
 panel_log::error(root, "sync", &e);
 return Err(e);
    }
 if bin.exists() {
 let staged = cfg_file.with_extension("json.check");
 write_secret_file(&staged, &new_text)?;
 let chk = Command::new(&bin).args(["check", "-c"]).arg(&staged).output();
 let _ = std::fs::remove_file(&staged);
 match chk {
 Ok(o) if o.status.success() => {}
 Ok(o) => {
 let e = format!("sing-box check failed, keeping old config: {}",
 String::from_utf8_lossy(&o.stderr).trim());
 panel_log::error(root, "sync", &e);
 return Err(e);
            }
 Err(e) => return Err(format!("sing-box check could not run: {e}")),
        }
    }
 let prev_text = std::fs::read_to_string(&cfg_file).unwrap_or_default();
 if disk_changed {
 if !prev_text.is_empty() {
 let _ = write_secret_file(
                &cfg_file.with_file_name("sing-box.json.bak-sandbox-sync"),
                &prev_text);
        }
 write_secret_file(&cfg_file, &new_text)?;
    }
 let restarted = match restart_singbox(root) {
 Ok(r) => r,
 Err(e) => {
            // ROLLBACK: a config that passes `sing-box check` can
            // still fail at runtime (e.g. UDP bind conflict).
            // Never leave singbox down on a bad config: restore
            // the previous working config and restart with it.
 let tail = singbox_log_tail(root);
 let mut msg = format!(
                "singbox restart FAILED with new config: {e}");
 if !tail.is_empty() { msg.push_str(&format!(" | singbox.log: {tail}")); }
 if disk_changed && !prev_text.is_empty() {
 let _ = write_secret_file(&cfg_file, &prev_text);
 match restart_singbox(root) {
 Ok(_) => msg.push_str(
                        " | ROLLED BACK to previous config, singbox restarted"),
 Err(e2) => msg.push_str(&format!(
                        " | ROLLBACK restart also failed: {e2}")),
                }
            }
 panel_log::error(root, "sync", &msg);
 return Err(msg);
        }
    };
 if restarted {
 new_managed.set("applied_hash", J::s(&new_hash));
    } else {
 panel_log::error(root, "sync",
            "config written but singbox NOT restarted (no GAK_SINGBOX_RESTART_CMD): \
 running singbox may still use the old config (alias links / traffic \
 counting inactive until singbox restarts)");
    }
 refresh_link_artifacts(root, &merged, &users, now);
 write_secret_file(&state_path(root), &new_managed.render())?;
 panel_log::info(root, "sync", &format!(
        "config updated: {active} panel users, active outbound {label}, restarted={restarted}"));
 Ok(Outcome { configured: true, changed: true, restarted,
 active_users: active, outbound: label })
}

/// (name, uuid) pairs currently in the sing-box VLESS inbound.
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

/// Reality client link for one panel user (main link, honoring sub
/// settings). None when sandbox mode is off or params unknown.
pub fn reality_link(root: &Path, user: &J) -> Option<String> {
 if !enabled() { return None; }
 if let Some(l) = outbounds::user_links(root, user).into_iter().next() {
 return Some(l.link);
    }
    // Fallback: derive from the installer client-link template.
 let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("");
 if uuid.is_empty() { return None; }
 let name = user.get("name").map(|v| v.as_str()).unwrap_or("user");
 let remark = percent_encode(&format!("Grandgetta-{name}"));
 let tpl = std::fs::read_to_string(base(root).join("etc/client-link.txt")).ok()?;
 let tpl = tpl.trim();
 let at = tpl.find('@')?;
 let rest = &tpl[at..];
 let rest = rest.split('#').next().unwrap_or(rest);
 Some(format!("vless://{uuid}{rest}#{remark}"))
}

// ---------------- traffic accounting (clash_api) ----------------

fn traffic_state_path(root: &Path) -> PathBuf {
 base(root).join("etc/traffic-state.json")
}

/// Full attribution parse: conn_id -> (user, up, down).
pub fn parse_connections_full(payload: &J, known_users: &[String])
    -> BTreeMap<String, (String, u64, u64)> {
 let mut out = BTreeMap::new();
 for c in payload.get("connections").map(|v| v.as_arr()).unwrap_or(&[]) {
 let id = c.get("id").map(|v| v.as_str()).unwrap_or("");
 if id.is_empty() { continue; }
 let up = c.get("upload").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let down = c.get("download").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let rule = c.get("rule").map(|v| v.as_str()).unwrap_or("");
 let user = rule.strip_prefix("auth_user=")
            .and_then(|r| r.split_whitespace().next())
            .map(|name| {
 if known_users.iter().any(|k| k == name) {
 name.to_string()
                } else if let Some((base_name, _)) = name.rsplit_once('@') {
 if known_users.iter().any(|k| k == base_name) {
 base_name.to_string()
                    } else { String::new() }
                } else { String::new() }
            })
            .unwrap_or_default();
 out.insert(id.to_string(), (user, up, down));
    }
 out
}

/// Per-outbound attribution parse: conn_id -> (outbound_id, up,
/// down). The matched rule ends in `route(out-<id>)` (or
/// `route(direct)` / `route(blocked)`); the clash `chains` array
/// (last = final outbound tag) is the fallback. Empty id =
/// unattributed (never invented).
pub fn parse_connections_outbounds(payload: &J)
    -> BTreeMap<String, (String, u64, u64)> {
 let mut out = BTreeMap::new();
 for c in payload.get("connections").map(|v| v.as_arr()).unwrap_or(&[]) {
 let id = c.get("id").map(|v| v.as_str()).unwrap_or("");
 if id.is_empty() { continue; }
 let up = c.get("upload").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let down = c.get("download").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let rule = c.get("rule").map(|v| v.as_str()).unwrap_or("");
 let mut tag = rule.rsplit("route(").next()
            .filter(|_| rule.contains("route("))
            .map(|r| r.trim_end_matches(')').trim().to_string())
            .unwrap_or_default();
 if tag.is_empty() {
 if let Some(chains) = c.get("chains") {
 let arr = chains.as_arr();
 if let Some(last) = arr.last() { tag = last.as_str().to_string(); }
            }
        }
 let oid = if tag == "direct" { "direct".to_string() }
            else if let Some(rest) = tag.strip_prefix("out-") {
                rest.to_string()
            } else { String::new() };
 out.insert(id.to_string(), (oid, up, down));
    }
 out
}

/// Fold per-connection deltas into per-outbound (up, down).
/// Pure; same counter-reset handling as fold_deltas.
pub fn fold_outbound_deltas(prev: &BTreeMap<String, (String, u64, u64)>,
 cur: &BTreeMap<String, (String, u64, u64)>)
    -> BTreeMap<String, (u64, u64)> {
 let mut per: BTreeMap<String, (u64, u64)> = BTreeMap::new();
 for (id, (oid, up, down)) in cur {
 if oid.is_empty() { continue; }
 let (pup, pdown) = prev.get(id)
            .filter(|(po, _, _)| po == oid)
            .map(|(_, u, d)| (*u, *d)).unwrap_or((0, 0));
 let dup = if up >= &pup { up - pup } else { *up };
 let ddown = if down >= &pdown { down - pdown } else { *down };
 if dup == 0 && ddown == 0 { continue; }
 let e = per.entry(oid.clone()).or_insert((0, 0));
 e.0 += dup; e.1 += ddown;
    }
 per
}

/// Per-outbound data since panel start, from traffic-state:
/// outbound_id -> (up, down, open_connections). Totals reset
/// when the panel restarts (poll_traffic stamps panel_pid);
/// bytes from connections that opened+closed between polls are
/// in the global reconciliation, NOT attributed per outbound.
pub fn outbound_traffic(root: &Path)
    -> (BTreeMap<String, (u64, u64, u64)>, u64) {
 let state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
 let mut out: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
 if let Some(J::Obj(m)) = state.get("outbound_totals") {
 for (oid, v) in m {
 let a = v.as_arr();
 if a.len() >= 2 {
 out.insert(oid.clone(), (
 a[0].as_f64().max(0.0) as u64,
 a[1].as_f64().max(0.0) as u64, 0));
            }
        }
    }
 if let Some(J::Obj(m)) = state.get("outbound_open") {
 for (oid, v) in m {
 out.entry(oid.clone()).or_insert((0, 0, 0)).2 =
                v.as_f64().max(0.0) as u64;
        }
    }
 let since = state.get("outbound_since_unix")
        .map(|v| v.as_f64().max(0.0) as u64).unwrap_or(0);
 (out, since)
}

/// Delta fold: given previous per-connection totals and current,
/// return per-user (up, down) deltas + unattributed delta. Pure.
pub fn fold_deltas(prev: &BTreeMap<String, (String, u64, u64)>,
 cur: &BTreeMap<String, (String, u64, u64)>)
    -> (BTreeMap<String, (u64, u64)>, (u64, u64)) {
 let mut per_user: BTreeMap<String, (u64, u64)> = BTreeMap::new();
 let mut unattributed = (0u64, 0u64);
 for (id, (user, up, down)) in cur {
 let (pup, pdown) = prev.get(id)
            .map(|(_, u, d)| (*u, *d)).unwrap_or((0, 0));
        // Counter reset (sing-box restart reuses no ids, but be safe).
 let dup = if up >= &pup { up - pup } else { *up };
 let ddown = if down >= &pdown { down - pdown } else { *down };
 if dup == 0 && ddown == 0 { continue; }
 if user.is_empty() {
 unattributed.0 += dup;
 unattributed.1 += ddown;
        } else {
 let e = per_user.entry(user.clone()).or_insert((0, 0));
 e.0 += dup;
 e.1 += ddown;
        }
    }
    (per_user, unattributed)
}

fn clash_get(root: &Path) -> Result<J, String> {
 let port = clash_port();
 let secret = clash_secret(root);
 let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("clash_api 127.0.0.1:{port} unreachable (singbox running with new config?): {e}"))?;
 s.set_read_timeout(Some(Duration::from_secs(5))).ok();
 let req = format!(
        "GET /connections HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\n\r\n");
 s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
 let mut raw = String::new();
 s.read_to_string(&mut raw).map_err(|e| e.to_string())?;
 let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    // HTTP/1.0: no chunking. Body may still be chunked by some
    // builds; strip chunk-size lines if JSON parse fails.
 parse_json(body).or_else(|_| {
 let joined: String = body.lines()
            .filter(|l| !(l.len() <= 8 && l.chars().all(|c| c.is_ascii_hexdigit())))
            .collect();
 parse_json(&joined)
    }).map_err(|e| format!("clash_api bad response: {e}"))
}

/// Per-tag delay via clash_api /proxies/<tag>/delay.
/// Err((true, _)) = clash_api unreachable (caller may fall back);
/// Err((false, _)) = reachable but this tag failed/timed out.
pub fn clash_delay(root: &Path, tag: &str) -> Result<f64, (bool, String)> {
 let port = clash_port();
 let secret = clash_secret(root);
 let enc = |s: &str| s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~'
            => (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect::<String>();
 let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| (true, format!("clash_api unreachable: {e}")))?;
 s.set_read_timeout(Some(Duration::from_secs(8))).ok();
 let req = format!(
        "GET /proxies/{}/delay?timeout=5000&url={} HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\n\r\n",
        enc(tag), enc(URLTEST_URL));
 s.write_all(req.as_bytes()).map_err(|e| (true, e.to_string()))?;
 let mut raw = String::new();
 s.read_to_string(&mut raw).map_err(|e| (true, e.to_string()))?;
 let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
 let j = parse_json(body).map_err(|_| (false,
        format!("clash_api delay bad response: {}", body.trim())))?;
 match j.get("delay") {
 Some(d) => Ok(d.as_f64()),
 None => Err((false, j.get("message").map(|v| v.as_str().to_string())
            .unwrap_or_else(|| "delay test failed".into()))),
    }
}

fn store_users(root: &Path, users: &[J]) -> Result<(), String> {
 let f = users_file(root);
 let _lock = crate::helpers::lock_file_for(&f)?;
 let body = obj(vec![("users", J::Arr(users.to_vec()))]).render();
 let tmp = f.with_extension(format!("json.tmp.{}", std::process::id()));
 write_secret_file(&tmp, &body)?;
 std::fs::rename(&tmp, &f).map_err(|e| {
 let _ = std::fs::remove_file(&tmp);
 e.to_string()
    })
}

/// One accounting poll. Returns (users_updated, capped_names).
pub fn poll_traffic(root: &Path) -> Result<(usize, Vec<String>), String> {
 if !enabled() { return Ok((0, Vec::new())); }
 let payload = clash_get(root)?;
 let mut users = load_users(root)?;
 let known: Vec<String> = users.iter()
        .map(|u| u.get("name").map(|v| v.as_str()).unwrap_or("").to_string()).collect();
 let cur = parse_connections_full(&payload, &known);
 let state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
 let mut prev: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
 if let Some(conns) = state.get("conns") {
 if let J::Obj(m) = conns {
 for (id, v) in m {
 let a = v.as_arr();
 if a.len() == 3 {
 prev.insert(id.clone(), (
 a[0].as_str().to_string(),
 a[1].as_f64().max(0.0) as u64,
 a[2].as_f64().max(0.0) as u64));
                }
            }
        }
    }
 let (mut deltas, mut unattributed) = fold_deltas(&prev, &cur);
    // Reconcile with clash_api global totals: bytes from
    // connections that closed between polls are in the totals but
    // in no per-connection delta. When exactly one panel user was
    // active this interval, the remainder is theirs (exact);
    // otherwise it lands in unattributed, never invented per-user.
 let total_up = payload.get("uploadTotal").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let total_down = payload.get("downloadTotal").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let prev_total_up = state.get("total_up").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 let prev_total_down = state.get("total_down").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
 if prev_total_up > 0 || prev_total_down > 0 || !prev.is_empty() {
 let g_up = total_up.saturating_sub(prev_total_up);
 let g_down = total_down.saturating_sub(prev_total_down);
 let a_up: u64 = deltas.values().map(|v| v.0).sum::<u64>() + unattributed.0;
 let a_down: u64 = deltas.values().map(|v| v.1).sum::<u64>() + unattributed.1;
 let rem_up = g_up.saturating_sub(a_up);
 let rem_down = g_down.saturating_sub(a_down);
 if rem_up > 0 || rem_down > 0 {
 let mut active_users: Vec<String> = deltas.keys().cloned().collect();
 for (u, _, _) in prev.values().chain(cur.values()) {
 if !u.is_empty() && !active_users.contains(u) {
 active_users.push(u.clone());
                }
            }
 if active_users.is_empty() {
                // All connections opened+closed between polls.
                // With a single active panel user the remainder
                // can only be theirs.
 let actives: Vec<String> = users.iter()
                    .filter(|u| user_active(u, now_s()))
                    .map(|u| u.get("name").map(|v| v.as_str()).unwrap_or("").to_string())
                    .collect();
 if actives.len() == 1 { active_users = actives; }
            }
 if active_users.len() == 1 {
 let e = deltas.entry(active_users[0].clone()).or_insert((0, 0));
 e.0 += rem_up;
 e.1 += rem_down;
            } else {
 unattributed.0 += rem_up;
 unattributed.1 += rem_down;
            }
        }
    }
 let now = now_s();
 let mut capped = Vec::new();
 let mut updated = 0usize;
 if !deltas.is_empty() {
 let f = users_file(root);
 if crate::storage::mode(&f) == crate::storage::Mode::Sqlite {
 let conn = crate::storage::Conn::open(&crate::storage::db_path(&f))?;
 for (name, (up, down)) in &deltas {
 if let Some((used, is_capped)) =
 conn.add_traffic(name, *up as f64, *down as f64, now as f64)? {
 updated += 1;
 let _ = used;
 if is_capped { capped.push(name.clone()); }
                }
            }
        } else {
 for u in users.iter_mut() {
 let name = u.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 if let Some((up, down)) = deltas.get(&name) {
 let total_up = u.get("up_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + *up as f64;
 let total_down = u.get("down_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + *down as f64;
 u.set("up_bytes", J::Num(total_up));
 u.set("down_bytes", J::Num(total_down));
 u.set("used_bytes", J::Num(total_up + total_down));
 u.set("last_seen_unix", J::Num(now as f64));
 updated += 1;
 let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
 if cap > 0.0 && total_up + total_down >= cap * 1073741824.0 {
 capped.push(name);
                    }
                }
            }
 if updated > 0 { store_users(root, &users)?; }
        }
    }
    // Persist connection baselines + unattributed totals.
 let prev_un_up = state.get("unattributed_up").map(|v| v.as_f64()).unwrap_or(0.0);
 let prev_un_down = state.get("unattributed_down").map(|v| v.as_f64()).unwrap_or(0.0);
 // Per-outbound data (since panel start): fold connection
 // deltas by outbound tag. Reset when panel pid changes.
 let cur_out = parse_connections_outbounds(&payload);
 let same_panel = state.get("panel_pid")
        .map(|v| v.as_f64() as u32) == Some(std::process::id());
 let mut prev_out: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
 if same_panel {
 if let Some(J::Obj(m)) = state.get("conns_out") {
 for (id, v) in m {
 let a = v.as_arr();
 if a.len() == 3 {
 prev_out.insert(id.clone(), (
 a[0].as_str().to_string(),
 a[1].as_f64().max(0.0) as u64,
 a[2].as_f64().max(0.0) as u64));
                }
            }
        }
    }
 let ob_deltas = fold_outbound_deltas(&prev_out, &cur_out);
 let mut ob_totals: BTreeMap<String, (u64, u64)> = BTreeMap::new();
 if same_panel {
 if let Some(J::Obj(m)) = state.get("outbound_totals") {
 for (oid, v) in m {
 let a = v.as_arr();
 if a.len() >= 2 {
 ob_totals.insert(oid.clone(), (
 a[0].as_f64().max(0.0) as u64,
 a[1].as_f64().max(0.0) as u64));
                }
            }
        }
    }
 for (oid, (up, down)) in &ob_deltas {
 let e = ob_totals.entry(oid.clone()).or_insert((0, 0));
 e.0 += up; e.1 += down;
    }
 let mut ob_open: BTreeMap<String, u64> = BTreeMap::new();
 for (oid, _, _) in cur_out.values() {
 if !oid.is_empty() { *ob_open.entry(oid.clone()).or_insert(0) += 1; }
    }
 let ob_since = if same_panel {
 state.get("outbound_since_unix").map(|v| v.as_f64()).unwrap_or(now as f64)
    } else { now as f64 };
 let conns = J::Obj(cur.iter().map(|(id, (u, up, down))| (
 id.clone(),
 J::Arr(vec![J::s(u), J::Num(*up as f64), J::Num(*down as f64)]),
    )).collect());
 let seen_total = state.get("connections_seen_total")
        .map(|v| v.as_f64()).unwrap_or(0.0)
        + cur.keys().filter(|id| !prev.contains_key(*id)).count() as f64;
 let new_state = obj(vec![
        ("conns", conns),
        ("controller_reachable", J::Bool(true)),
        ("connections_seen_total", J::Num(seen_total)),
        ("last_poll_attempt_unix", J::Num(now as f64)),
        ("unattributed_up", J::Num(prev_un_up + unattributed.0 as f64)),
        ("unattributed_down", J::Num(prev_un_down + unattributed.1 as f64)),
        ("open_connections", J::Num(cur.len() as f64)),
        ("total_up", J::Num(payload.get("uploadTotal").map(|v| v.as_f64()).unwrap_or(0.0))),
        ("total_down", J::Num(payload.get("downloadTotal").map(|v| v.as_f64()).unwrap_or(0.0))),
        ("last_poll_unix", J::Num(now as f64)),
        ("last_error", J::s("")),
        ("panel_pid", J::Num(std::process::id() as f64)),
        ("outbound_since_unix", J::Num(ob_since)),
        ("outbound_totals", J::Obj(ob_totals.iter().map(|(oid, (up, down))| (
 oid.clone(), J::Arr(vec![J::Num(*up as f64), J::Num(*down as f64)]))
            ).collect())),
        ("outbound_open", J::Obj(ob_open.iter().map(|(oid, n)| (
 oid.clone(), J::Num(*n as f64))).collect())),
        ("conns_out", J::Obj(cur_out.iter().map(|(id, (oid, up, down))| (
 id.clone(),
 J::Arr(vec![J::s(oid), J::Num(*up as f64), J::Num(*down as f64)]),
    )).collect())),
    ]);
 let _ = std::fs::create_dir_all(base(root).join("etc"));
 write_secret_file(&traffic_state_path(root), &new_state.render())?;
 for name in &capped {
 panel_log::info(root, "traffic",
            &format!("user '{name}' reached volume cap; removing from inbound"));
    }
 if !capped.is_empty() {
        // Enforce now: sync drops over-cap users from the inbound.
 let _guard = SYNC_LOCK.lock().unwrap();
 if let Err(e) = sync_locked(root) {
 panel_log::error(root, "traffic", &format!("cap enforcement sync: {e}"));
        }
    }
 Ok((updated, capped))
}

/// Persist a poll failure so the UI shows WHY traffic is 0
/// instead of a silent zero (controller unreachable = running
/// singbox predates the merged config, or singbox is down).
pub fn record_poll_error(root: &Path, err: &str) {
 let mut state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
 state.set("controller_reachable", J::Bool(false));
 state.set("last_error", J::s(err));
 state.set("last_poll_attempt_unix", J::Num(now_s() as f64));
 let _ = std::fs::create_dir_all(base(root).join("etc"));
 let _ = write_secret_file(&traffic_state_path(root), &state.render());
}

pub fn traffic_status(root: &Path) -> String {
 let state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
 obj(vec![
        ("ok", J::Bool(true)),
        ("enabled", J::Bool(enabled())),
        ("method", J::s("clash_api /connections, auth_user attribution, 1s poll + global-total reconciliation")),
        ("clash_api_port", J::Num(clash_port() as f64)),
        ("open_connections", state.get("open_connections").cloned().unwrap_or(J::Num(0.0))),
        ("unattributed_up", state.get("unattributed_up").cloned().unwrap_or(J::Num(0.0))),
        ("unattributed_down", state.get("unattributed_down").cloned().unwrap_or(J::Num(0.0))),
        ("last_poll_unix", state.get("last_poll_unix").cloned().unwrap_or(J::Num(0.0))),
        ("last_poll_attempt_unix", state.get("last_poll_attempt_unix").cloned().unwrap_or(J::Num(0.0))),
        ("controller_reachable", state.get("controller_reachable").cloned().unwrap_or(J::Bool(false))),
        ("connections_seen_total", state.get("connections_seen_total").cloned().unwrap_or(J::Num(0.0))),
        ("last_error", state.get("last_error").cloned().unwrap_or(J::s(""))),
        ("note", J::s("connections that open and close entirely between polls may be missed; unattributed = manual/non-panel users")),
    ]).render()
}

/// Background: traffic poll every 2s, expiry/cap sync every 60s.
pub fn background(root: PathBuf) {
 if !enabled() { return; }
 let poll_secs: u64 = std::env::var("GAK_TRAFFIC_POLL_SECS").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(1).clamp(1, 60);
 let mut tick = 0u64;
 let mut last_err = String::new();
 let mut last_heal = 0u64;
    // Nuclear stop persists across panel restarts: stay down
    // until an explicit Start (Services page / nuclear-start).
 if crate::services::is_stopped(&root, "all") {
 panel_log::info(&root, "services",
            "services-stopped flag set (nuclear stop): skipping startup sync/autostart");
    }
    // First sync on panel start: applies any config the installer
    // wrote without restarting singbox (upgrade path).
 match if crate::services::is_stopped(&root, "singbox") {
 Ok(Outcome { configured: true, changed: false, restarted: false,
 active_users: 0, outbound: String::new() })
    } else { sync(&root) } {
 Ok(o) if o.changed => panel_log::info(&root, "sync", &format!(
            "startup sync: {} panel users, outbound {}, restarted={}",
 o.active_users, o.outbound, o.restarted)),
 Ok(_) => {}
 Err(e) => panel_log::error(&root, "sync", &format!("startup sync: {e}")),
    }
    // Autostart enabled Tor/Psiphon instances: panel start must
    // bring exits up without a Test click (fail-closed meanwhile).
 outbounds::autostart_services(&root, true);
 loop {
 std::thread::sleep(Duration::from_secs(poll_secs));
 tick += poll_secs;
 if crate::services::is_stopped(&root, "all") {
            // Nuked: no traffic poll spam, no self-heal, no sync.
 continue;
        }
 match poll_traffic(&root) {
 Ok(_) => { last_err.clear(); }
 Err(e) => {
 record_poll_error(&root, &e);
 if e != last_err {
 panel_log::error(&root, "traffic", &e);
 last_err = e.clone();
                }
                // Controller unreachable: running singbox may
                // predate the merged config. Force one restart
                // (throttled) instead of counting zero forever.
 let now = now_s();
 if e.contains("unreachable") && now.saturating_sub(last_heal) >= 60
                    && !crate::services::is_stopped(&root, "singbox") {
 last_heal = now;
 panel_log::info(&root, "traffic",
                        "clash_api unreachable; forcing singbox restart with merged config");
 let _guard = SYNC_LOCK.lock().unwrap();
 if let Err(e2) = sync_locked_force(&root, true) {
 panel_log::error(&root, "sync",
                            &format!("self-heal restart: {e2}"));
                    }
                }
            }
        }
 if tick >= 60 {
 tick = 0;
            // Self-heal dead tor/psiphon instances (backoff inside;
            // stopped-flag instances are skipped there).
 outbounds::autostart_services(&root, false);
 if !singbox_running(&root)
                && !crate::services::is_stopped(&root, "singbox") {
 panel_log::error(&root, "sync",
                    "singbox is DOWN; forcing restart with current config");
 let _guard = SYNC_LOCK.lock().unwrap();
 if let Err(e) = sync_locked_force(&root, true) {
 panel_log::error(&root, "sync",
                        &format!("singbox self-heal restart: {e}"));
                }
            }
 match if crate::services::is_stopped(&root, "singbox") {
 Ok(Outcome { configured: true, changed: false, restarted: false,
 active_users: 0, outbound: String::new() })
            } else { sync(&root) } {
 Ok(o) if o.changed => panel_log::info(&root, "sync", &format!(
                    "periodic sync: {} panel users, outbound {}",
 o.active_users, o.outbound)),
 Ok(_) => {}
 Err(e) => panel_log::error(&root, "sync", &e),
            }
        }
    }
}

/// Real exit test for any outbound shape: temp sing-box with a
/// loopback mixed inbound + this outbound, curl through it to the
/// exit-check API. Returns exit ip/country/isp/hosting.
pub fn test_outbound(root: &Path, outbound: &J) -> Result<J, String> {
 let bin = sb_bin(root);
 if !bin.exists() {
 return Err(format!("sing-box binary not found at {}", bin.display()));
    }
 let tag = outbound.get("tag").map(|v| v.as_str()).unwrap_or("proxy-out").to_string();
 let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("test port: {e}"))?;
 let port = listener.local_addr().map(|a| a.port()).unwrap_or(19099);
 drop(listener);
 let mut cfg = obj(vec![
        ("log", obj(vec![("level", J::s("error"))])),
        ("inbounds", J::Arr(vec![obj(vec![
            ("type", J::s("mixed")), ("tag", J::s("test-in")),
            ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(port as f64)),
        ])])),
        ("route", obj(vec![("final", J::s(&tag))])),
    ]);
 if outbound.get("type").map(|v| v.as_str()) == Some("wireguard") {
 cfg.set("endpoints", J::Arr(vec![outbound.clone()]));
 cfg.set("outbounds", J::Arr(vec![
 obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])]));
    } else if tag == "direct" {
 cfg.set("outbounds", J::Arr(vec![outbound.clone()]));
    } else {
 cfg.set("outbounds", J::Arr(vec![outbound.clone(),
 obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])]));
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
 let log_file = dir.join(format!(".outbound-test-{}.log", std::process::id()));
 let logf = std::fs::File::create(&log_file).ok();
 let mut child = Command::new(&bin).args(["run", "-c"]).arg(&cfg_file)
        .stdout(Stdio::null())
        .stderr(logf.map(Stdio::from).unwrap_or_else(Stdio::null))
        .spawn().map_err(|e| format!("sing-box test run: {e}"))?;
 let mut result = Err("exit test timed out".to_string());
 for _ in 0..20 {
 std::thread::sleep(Duration::from_millis(500));
 if TcpStream::connect(("127.0.0.1", port)).is_err() { continue; }
 result = exit_check_via(port, &log_file);
 break;
    }
 let _ = child.kill();
 let _ = child.wait();
 let _ = std::fs::remove_file(&cfg_file);
 let _ = std::fs::remove_file(&log_file);
 result
}

/// Try several IP-echo endpoints through the test proxy. A single
/// echo service refusing the exit (403/429, common for WARP exits
/// on ipapi.is) must not mark a working tunnel unhealthy: if any
/// endpoint answers with an IP the tunnel works; if endpoints
/// answer HTTP errors but none gives an IP, the tunnel reached
/// the internet and only the echo services refused (Ok with a
/// `note`, no exit_ip). Transport failure everywhere is a real
/// tunnel failure with per-endpoint detail.
fn exit_check_via(port: u16, log_file: &Path) -> Result<J, String> {
 let endpoints: [(&str, &str); 5] = [
        ("ipapi.is", "https://api.ipapi.is/"),
        ("ipify", "https://api.ipify.org?format=json"),
        ("icanhazip", "https://icanhazip.com/"),
        ("ifconfig.me", "https://ifconfig.me/ip"),
        ("ipify64", "https://api64.ipify.org?format=json"),
    ];
 let mut attempts: Vec<String> = Vec::new();
 let mut http_refused: Vec<String> = Vec::new();
 for (name, url) in endpoints {
 let out = Command::new("curl")
            .args(["-sS", "--max-time", "15", "--noproxy", "", "-x",
                   &format!("socks5h://127.0.0.1:{port}"),
                   "-w", "\n%{http_code}", url])
            .output();
 match out {
 Ok(o) => {
 let text = String::from_utf8_lossy(&o.stdout).to_string();
 let (body, code) = match text.rsplit_once('\n') {
 Some((b, c)) => (b.to_string(), c.trim().to_string()),
 None => (text.clone(), String::new()),
                };
 if code == "200" {
 if let Some((ip, isp, hosting, country)) =
 crate::vpngate::parse_exit(&body) {
 return Ok(obj(vec![
                            ("exit_ip", J::s(&ip)), ("exit_country", J::s(&country)),
                            ("isp", J::s(&isp)), ("hosting", J::Bool(hosting)),
                        ]));
                    }
 if let Ok(j) = parse_json(&body) {
 if let Some(ip) = j.get("ip").map(|v| v.as_str()) {
 if !ip.is_empty() {
 return Ok(obj(vec![
                                    ("exit_ip", J::s(ip)), ("exit_country", J::s("")),
                                    ("isp", J::s("")), ("hosting", J::Bool(true)),
                                ]));
                            }
                        }
                    }
 let plain = body.trim();
 if plain.parse::<std::net::IpAddr>().is_ok() {
 return Ok(obj(vec![
                            ("exit_ip", J::s(plain)), ("exit_country", J::s("")),
                            ("isp", J::s("")), ("hosting", J::Bool(true)),
                        ]));
                    }
 attempts.push(format!("{name}: HTTP 200 but unparsable body"));
                } else if !code.is_empty() && code != "000" {
 http_refused.push(format!("{name} HTTP {code}"));
 attempts.push(format!("{name}: HTTP {code}"));
                } else {
 attempts.push(format!("{name}: curl exit {:?} {}",
 o.status.code(),
 String::from_utf8_lossy(&o.stderr).trim()));
                }
            }
 Err(e) => attempts.push(format!("{name}: curl failed: {e}")),
        }
    }
 if !http_refused.is_empty() {
 return Ok(obj(vec![
            ("exit_ip", J::s("")), ("exit_country", J::s("")),
            ("isp", J::s("")), ("hosting", J::Bool(true)),
            ("note", J::s(&format!(
                "tunnel reached the internet but IP-echo services refused this exit ({}); tunnel itself works",
 http_refused.join(", ")))),
        ]));
    }
 let sb_log = std::fs::read_to_string(log_file).unwrap_or_default();
 let tail: Vec<&str> = sb_log.lines().rev().take(3).collect();
 Err(format!("exit test failed on all endpoints [{}] | sing-box: {}",
 attempts.join("; "),
 tail.into_iter().rev().collect::<Vec<_>>().join(" | ")))
}

use std::process::Stdio;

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
 fn ob_state(outs: Vec<J>, active: &str) -> J {
 obj(vec![("active_id", J::s(active)), ("outbounds", J::Arr(outs))])
    }
 fn direct_ob() -> J {
 obj(vec![("id", J::s("direct")), ("name", J::s("Direct")),
                 ("type", J::s("direct")), ("enabled", J::Bool(true)),
                 ("healthy", J::Bool(true))])
    }
 fn socks_ob(id: &str, healthy: bool) -> J {
 obj(vec![("id", J::s(id)), ("name", J::s(id)), ("type", J::s("socks")),
                 ("enabled", J::Bool(true)), ("healthy", J::Bool(healthy)),
                 ("host", J::s("p.example.com")), ("port", J::Num(1080.0)),
                 ("username", J::s("")), ("password", J::s(""))])
    }
 fn names(cfg: &J) -> Vec<String> {
 cfg.get("inbounds").unwrap().as_arr()[0].get("users").unwrap()
            .as_arr().iter().map(|u| u.get("name").unwrap().as_str().to_string()).collect()
    }

    #[test]
 fn merge_drops_deleted_panel_inbounds() {
        // Regression (Mahdi): TUIC+Hysteria2 deleted in panel but
        // stayed in sing-box.json binding UDP -> singbox down.
        // Deleted in-* inbounds must vanish; manual tags survive.
 let dir = std::env::temp_dir()
            .join(format!("gg-merge-del-{}", std::process::id()));
 let root = dir.join("ui");
 std::fs::create_dir_all(&root).unwrap();
 let mut cfg = cfg0();
 let mut ins = cfg.get("inbounds").unwrap().as_arr().to_vec();
 ins.push(parse_json(r#"{"type":"tuic","tag":"in-tuic","listen_port":25591,"users":[]}"#).unwrap());
 ins.push(parse_json(r#"{"type":"hysteria2","tag":"in-hy2","listen_port":25591,"users":[]}"#).unwrap());
 ins.push(parse_json(r#"{"type":"mixed","tag":"manual-in","listen_port":11080}"#).unwrap());
 cfg.set("inbounds", J::Arr(ins));
 let primary = obj(vec![
            ("id", J::s("primary")), ("name", J::s("Reality")),
            ("protocol", J::s("vless-reality")), ("port", J::Num(28443.0)),
            ("enabled", J::Bool(true)), ("primary", J::Bool(true)),
            ("sni", J::s("www.microsoft.com")),
            ("private_key", J::s("PRIV")), ("short_id", J::s("ab"))]);
 let state = ob_state(vec![direct_ob()], "direct");
 let (merged, _, _) = merge_config_full(Some(&root), &cfg, &[],
            &state, &[], &[primary], &obj(vec![]), 1000, None).unwrap();
 let tags: Vec<&str> = merged.get("inbounds").unwrap().as_arr()
            .iter().map(|i| i.get("tag").unwrap().as_str()).collect();
 assert!(!tags.contains(&"in-tuic"), "{tags:?}");
 assert!(!tags.contains(&"in-hy2"), "{tags:?}");
 assert!(tags.contains(&"manual-in"), "{tags:?}");
 assert!(tags.contains(&"reality-in"), "{tags:?}");
 let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
 fn merge_preserves_reality_manual_and_clash() {
 let users = vec![user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0),
 user("off", "cccccccc-3333-4333-8333-333333333333", true, 9999999999.0)];
 let state = ob_state(vec![direct_ob()], "direct");
 let (cfg, managed, label) = merge_config(&cfg0(), &users, &state,
            &obj(vec![]), 1000, Some((19090, "sek"))).unwrap();
 assert_eq!(names(&cfg), vec!["manual", "ali"]);
 assert_eq!(label, "direct:Direct");
 let clash = cfg.get("experimental").unwrap().get("clash_api").unwrap();
 assert_eq!(clash.get("external_controller").unwrap().as_str(), "127.0.0.1:19090");
 assert_eq!(clash.get("secret").unwrap().as_str(), "sek");
 let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        // DNS hijack first (never into a SOCKS exit), then auth_user.
 assert_eq!(rules[0].get("action").unwrap().as_str(), "hijack-dns");
 assert_eq!(rules[0].get("port").unwrap().as_f64(), 53.0);
 assert_eq!(rules[1].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
 assert_eq!(rules[1].get("outbound").unwrap().as_str(), "direct");
 assert_eq!(cfg.get("dns").unwrap().get("final").unwrap().as_str(), "dns-doh");
        // re-merge does not duplicate the managed DNS rule
 let (cfg_again, _, _) = merge_config(&cfg, &users, &state,
            &managed, 1000, Some((19090, "sek"))).unwrap();
 let rules_again = cfg_again.get("route").unwrap()
            .get("rules").unwrap().as_arr();
 assert_eq!(rules_again.iter()
            .filter(|r| r.get("action").map(|a| a.as_str()) == Some("hijack-dns"))
            .count(), 1);
        // delete ali -> managed tracking removes her, manual stays
 let (cfg2, _, _) = merge_config(&cfg, &[], &state, &managed, 1000, None).unwrap();
 assert_eq!(names(&cfg2), vec!["manual"]);
    }

    #[test]
 fn per_user_outbound_assignment_and_fail_closed() {
 let mut ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0);
 ali.set("outbound_id", J::s("socks1"));
 ali.set("sub_outbounds", J::Arr(vec![J::s("direct")]));
 let bob = user("bob", "dddddddd-4444-4444-8444-444444444444", false, 9999999999.0);
 let state = ob_state(vec![direct_ob(), socks_ob("socks1", true)], "direct");
 let (cfg, _, _) = merge_config(&cfg0(), &[ali.clone(), bob.clone()],
            &state, &obj(vec![]), 1000, None).unwrap();
 assert_eq!(names(&cfg), vec!["manual", "ali", "ali@direct", "bob"]);
 let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
 let rule_for = |n: &str| rules.iter()
            .find(|r| r.get("auth_user").map(|a| a.as_arr()[0].as_str()) == Some(n))
            .unwrap().get("outbound").unwrap().as_str().to_string();
 assert_eq!(rule_for("ali"), "out-socks1");
 assert_eq!(rule_for("ali@direct"), "direct");
 assert_eq!(rule_for("bob"), "direct");
 assert!(cfg.get("outbounds").unwrap().as_arr().iter()
            .any(|o| o.get("tag").unwrap().as_str() == "out-socks1"));
        // socks unhealthy -> ali blocked, never direct
 let state2 = ob_state(vec![direct_ob(), socks_ob("socks1", false)], "socks1");
 let (cfg2, _, _) = merge_config(&cfg, &[ali, bob], &state2,
            &obj(vec![]), 1000, None).unwrap();
 let rules2 = cfg2.get("route").unwrap().get("rules").unwrap().as_arr();
 let ali_rule = rules2.iter()
            .find(|r| r.get("auth_user").map(|a| a.as_arr()[0].as_str()) == Some("ali"))
            .unwrap();
 assert_eq!(ali_rule.get("outbound").unwrap().as_str(), "blocked");
 assert_eq!(cfg2.get("route").unwrap().get("final").unwrap().as_str(), "blocked");
    }

    #[test]
 fn routing_rules_precedence_and_fail_closed() {
 let mut ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0);
 ali.set("outbound_id", J::s("socks1"));
 let tor = obj(vec![("id", J::s("tor-nl")), ("name", J::s("Tor NL")),
            ("type", J::s("tor")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)), ("host", J::s("127.0.0.1")),
            ("port", J::Num(19210.0)), ("region", J::s("NL"))]);
 let state = ob_state(vec![direct_ob(), socks_ob("socks1", true), tor],
                             "socks1");
 let rule = |mt: &str, v: &str, ob: &str, en: bool| obj(vec![
            ("id", J::s("r")), ("match_type", J::s(mt)),
            ("value", J::s(v)), ("outbound_id", J::s(ob)),
            ("enabled", J::Bool(en))]);
 let rules_in = vec![
 rule("domain_suffix", "example.com", "tor-nl", true),
 rule("ip_cidr", "203.0.113.0/24", "gone", true),
 rule("port", "8000:9000", "direct", false),
        ];
 let (cfg, managed, _) = merge_config_rules(&cfg0(), &[ali.clone()],
            &state, &rules_in, &obj(vec![]), 1000, None).unwrap();
 let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        // DNS, domain rule (auth_user ali -> tor), cidr rule
        // (deleted outbound -> blocked), then ali assignment.
 assert_eq!(rules[0].get("action").unwrap().as_str(), "hijack-dns");
 assert_eq!(rules[1].get("domain_suffix").unwrap().as_arr()[0].as_str(),
                   "example.com");
 assert_eq!(rules[1].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
 assert_eq!(rules[1].get("outbound").unwrap().as_str(), "out-tor-nl");
 assert_eq!(rules[2].get("ip_cidr").unwrap().as_arr()[0].as_str(),
                   "203.0.113.0/24");
 assert_eq!(rules[2].get("outbound").unwrap().as_str(), "blocked");
 assert_eq!(rules[3].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
 assert_eq!(rules[3].get("outbound").unwrap().as_str(), "out-socks1");
 assert_eq!(rules.len(), 4); // disabled port rule absent
        // Re-merge: generated rules replaced, not duplicated.
 let (cfg2, _, _) = merge_config_rules(&cfg, &[ali], &state,
            &rules_in, &managed, 1000, None).unwrap();
 assert_eq!(cfg2.get("route").unwrap().get("rules").unwrap()
            .as_arr().len(), 4);
    }

    #[test]
 fn wg_outbound_goes_to_endpoints_with_tag() {
 let (privk, pubk) = crate::crypto::wg_keypair();
 let wg = format!("[Interface]\nPrivateKey = {privk}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = engage.cloudflareclient.com:2408\nReserved = 1, 2, 3\n");
 let warp = obj(vec![("id", J::s("warp1")), ("name", J::s("WARP")),
            ("type", J::s("warp")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)), ("wg_config", J::s(&wg))]);
 let state = ob_state(vec![direct_ob(), warp], "warp1");
 let (cfg, _, label) = merge_config(&cfg0(), &[], &state,
            &obj(vec![]), 1000, None).unwrap();
 assert_eq!(label, "warp:WARP");
 let ep = &cfg.get("endpoints").unwrap().as_arr()[0];
 assert_eq!(ep.get("tag").unwrap().as_str(), "out-warp1");
 assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "out-warp1");
 assert!(parse_wg_config("[Interface]\nPrivateKey = x\n").is_err());
    }

    #[test]
 fn multi_profile_wg_urltest_group_keeps_connections() {
 let (privk, pubk) = crate::crypto::wg_keypair();
 let conf = |host: &str| format!(
            "[Interface]\nPrivateKey = {privk}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = {host}:51820\n");
 let proton = obj(vec![
            ("id", J::s("proton")), ("name", J::s("Proton")),
            ("type", J::s("wireguard")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)),
            ("profiles", J::Arr(vec![
 obj(vec![("name", J::s("NL-1")), ("wg_config", J::s(&conf("nl.example.com")))]),
 obj(vec![("name", J::s("DE-1")), ("wg_config", J::s(&conf("de.example.com")))]),
            ]))]);
 let state = ob_state(vec![direct_ob(), proton], "proton");
 let (cfg, _, _) = merge_config(&cfg0(), &[], &state,
            &obj(vec![]), 1000, None).unwrap();
 let eps = cfg.get("endpoints").unwrap().as_arr();
 assert_eq!(eps.len(), 2);
 assert_eq!(eps[0].get("tag").unwrap().as_str(), "out-proton-p1");
 assert_eq!(eps[1].get("tag").unwrap().as_str(), "out-proton-p2");
 let group = cfg.get("outbounds").unwrap().as_arr().iter()
            .find(|o| o.get("tag").map(|v| v.as_str()) == Some("out-proton"))
            .expect("urltest group carries outbound tag");
 assert_eq!(group.get("type").unwrap().as_str(), "urltest");
 assert_eq!(group.get("interrupt_exist_connections").unwrap().as_bool(), false,
            "live connection must keep its profile/IP");
 assert_eq!(group.get("interval").unwrap().as_str(), "30s");
 let members: Vec<&str> = group.get("outbounds").unwrap().as_arr()
            .iter().map(|v| v.as_str()).collect();
 assert_eq!(members, vec!["out-proton-p1", "out-proton-p2"]);
 assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(),
            "out-proton", "route target unchanged");
    }

    #[test]
 fn merge_preserves_applied_hash() {
        // applied_hash (last config singbox was restarted with)
        // must survive merges so sync can tell disk==merged but
        // not-yet-applied (installer upgrade path) apart.
 let managed = obj(vec![("applied_hash", J::s("abc123"))]);
 let state = ob_state(vec![direct_ob()], "direct");
 let (_, new_managed, _) = merge_config(&cfg0(), &[], &state,
            &managed, 1000, Some((19090, "sek"))).unwrap();
 assert_eq!(new_managed.get("applied_hash").unwrap().as_str(), "abc123");
    }

    #[test]
 fn outbound_attribution_and_fold() {
 let payload = parse_json(r#"{"connections":[
            {"id":"c1","upload":100,"download":1000,"rule":"auth_user=ali => route(out-tor-nl)"},
            {"id":"c2","upload":50,"download":500,"rule":"domain_suffix=example.com => route(out-psiphon-us)"},
            {"id":"c3","upload":10,"download":20,"rule":"auth_user=ali => route(direct)"},
            {"id":"c4","upload":7,"download":8,"chains":["out-warp1"]},
            {"id":"c5","upload":1,"download":2,"rule":"ip_is_private => route(blocked)"}
        ]}"#).unwrap();
 let cur = parse_connections_outbounds(&payload);
 assert_eq!(cur["c1"].0, "tor-nl");
 assert_eq!(cur["c2"].0, "psiphon-us");
 assert_eq!(cur["c3"].0, "direct");
 assert_eq!(cur["c4"].0, "warp1");
 assert_eq!(cur["c5"].0, "");
 let deltas = fold_outbound_deltas(&BTreeMap::new(), &cur);
 assert_eq!(deltas["tor-nl"], (100, 1000));
 assert_eq!(deltas["psiphon-us"], (50, 500));
 // Next poll: c1 grows, c2 closed (absent), no double count.
 let payload2 = parse_json(r#"{"connections":[
            {"id":"c1","upload":130,"download":2000,"rule":"auth_user=ali => route(out-tor-nl)"}
        ]}"#).unwrap();
 let cur2 = parse_connections_outbounds(&payload2);
 let d2 = fold_outbound_deltas(&cur, &cur2);
 assert_eq!(d2["tor-nl"], (30, 1000));
 assert!(!d2.contains_key("psiphon-us"));
    }

    #[test]
 fn wg_key_validation_and_paste_normalization() {
 let (privk, pubk) = crate::crypto::wg_keypair();
 let (_, psk) = crate::crypto::wg_keypair();
 assert_eq!(privk.len(), 44);
        // Valid keys pass; quoted/whitespace paste artifacts trim.
 assert_eq!(validate_wg_key("PrivateKey", &privk).unwrap(), privk);
 assert_eq!(validate_wg_key("PrivateKey",
            &format!("  \"{privk}\"  ")).unwrap(), privk);
 assert_eq!(validate_wg_key("PublicKey",
            &format!("'{pubk}',")).unwrap(), pubk);
        // Garbage rejected naming the field, never echoing value.
 for bad in ["", "x", "PRIVKEY=", "<paste key here>",
                    "!!!!aaaa!!!!aaaa!!!!aaaa!!!!aaaa!!!!aaaaaaa="] {
 let e = validate_wg_key("PrivateKey", bad).unwrap_err();
 assert!(e.contains("PrivateKey") && e.contains("44-character"),
                "{e}");
 if bad.len() > 3 { assert!(!e.contains(bad), "{e}"); }
        }
        // Full .conf paste: quotes, comments, DNS/MTU/AllowedIPs/
        // PresharedKey/PersistentKeepalive all parsed.
 let conf = format!(
            "# my config\n[Interface]\nPrivateKey = \"{privk}\"\n\
 Address = 10.0.0.2/32, fd00::2/128\nDNS = 1.1.1.1\n\
 MTU = 1420\n\n[Peer]\nPublicKey = {pubk} # server\n\
 PresharedKey = {psk}\nEndpoint = example.com:51820\n\
 AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n");
 let canon = normalize_wg_config(&conf).unwrap();
 assert!(canon.contains(&format!("PrivateKey = {privk}")), "{canon}");
 assert!(!canon.contains('"'), "{canon}");
 let ep = parse_wg_config(&conf).unwrap();
 assert_eq!(ep.get("private_key").unwrap().as_str(), privk);
 assert_eq!(ep.get("mtu").unwrap().as_f64(), 1420.0);
 let peer = &ep.get("peers").unwrap().as_arr()[0];
 assert_eq!(peer.get("public_key").unwrap().as_str(), pubk);
 assert_eq!(peer.get("pre_shared_key").unwrap().as_str(), psk);
 assert_eq!(peer.get("allowed_ips").unwrap().as_arr().len(), 2);
        // Sectionless / literal-\\n paste also parses.
 let flat = format!(
            "PrivateKey = {privk}\\nAddress = 10.0.0.2/32\\n\
 PublicKey = {pubk}\\nEndpoint = example.com:51820");
 assert!(normalize_wg_config(&flat).is_ok());
        // Bad private key in a full config: field named, no FATAL text.
 let bad = conf.replace(&privk, "\"not-a-key\"");
 let e = normalize_wg_config(&bad).unwrap_err();
 assert!(e.contains("PrivateKey") && !e.contains("not-a-key"), "{e}");
 assert!(wg_config_error(&bad).unwrap().contains("edit this outbound"));
 assert!(wg_config_error(&conf).is_none());
        // Missing fields named.
 let e = normalize_wg_config("[Interface]\nAddress = 10.0.0.2/32\n")
            .unwrap_err();
 assert!(e.contains("PrivateKey") && e.contains("Endpoint"), "{e}");
    }


    #[test]
    fn stale_client_link_uuid_regenerated_on_sync() {
        // Regression 2026-12-25: client-link.txt carried a UUID no
        // longer in the inbound -> "unknown UUID" / ping timeout.
        let dir = std::env::temp_dir()
            .join(format!("gg-stale-link-{}-{}", std::process::id(),
                crate::crypto::token_urlsafe(6)));
        let root = dir.join("ui");
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        let (privk, pubk) = crate::crypto::wg_keypair();
        let mut cfg = cfg0();
        // Real private key so pbk derivation is exercised.
        let mut ins = cfg.get("inbounds").unwrap().as_arr().to_vec();
        let mut tls = ins[0].get("tls").unwrap().clone();
        let mut reality = tls.get("reality").unwrap().clone();
        reality.set("private_key", J::s(&privk));
        tls.set("reality", reality);
        ins[0].set("tls", tls);
        ins[0].set("listen_port", J::Num(28253.0));
        cfg.set("inbounds", J::Arr(ins));
        let ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222",
            false, 9999999999.0);
        let state = ob_state(vec![direct_ob()], "direct");
        let (merged, _, _) = merge_config(&cfg, &[ali.clone()],
            &state, &obj(vec![]), 1000, None).unwrap();
        // Stale artifacts: dead UUID, wrong host/port/sni/pbk.
        std::fs::write(dir.join("etc/client-link.txt"),
            "vless://99999999-9999-4999-8999-999999999999@old.example:11111?encryption=none&flow=xtls-rprx-vision&security=reality&sni=old.example&fp=chrome&pbk=STALE&sid=zz&type=tcp#Grandgetta-NoRoot\n").unwrap();
        std::fs::write(dir.join("etc/reality.json"),
            "{\"host\":\"old.example\",\"port\":11111,\"sni\":\"old.example\",\"public_key\":\"STALE\",\"short_id\":\"zz\"}\n").unwrap();
        std::env::set_var("GAK_PUBLIC_HOST", "nl-ams05.altare.global");
        refresh_link_artifacts(&root, &merged, &[ali], 1000);
        std::env::remove_var("GAK_PUBLIC_HOST");
        let link = std::fs::read_to_string(
            dir.join("etc/client-link.txt")).unwrap();
        let uuid = link.trim().strip_prefix("vless://").unwrap()
            .split('@').next().unwrap().to_string();
        let inbound_uuids: Vec<String> = merged.get("inbounds").unwrap()
            .as_arr()[0].get("users").unwrap().as_arr().iter()
            .map(|u| u.get("uuid").unwrap().as_str().to_string()).collect();
        assert!(inbound_uuids.contains(&uuid),
            "link uuid {uuid} must be in inbound {inbound_uuids:?}");
        assert!(link.contains("@nl-ams05.altare.global:28253?"), "{link}");
        assert!(link.contains("sni=www.microsoft.com"), "{link}");
        assert!(link.contains(&format!("pbk={}",
            pubk.replace('+', "-").replace('/', "_")
                .trim_end_matches('='))), "{link}");
        assert!(!link.contains("STALE") && !link.contains("old.example"));
        let r = load_json(&dir.join("etc/reality.json")).unwrap();
        assert_eq!(r.get("host").unwrap().as_str(), "nl-ams05.altare.global");
        assert_eq!(r.get("port").unwrap().as_f64(), 28253.0);
        let pul = std::fs::read_to_string(
            dir.join("etc/panel-user-links.txt")).unwrap();
        assert!(pul.contains("ali vless://bbbbbbbb-"), "{pul}");
        // No valid user -> clear comment, never a dead link.
        let empty = merge_config(&cfg0(), &[], &state,
            &obj(vec![]), 1000, None).unwrap().0;
        let mut ins2 = empty.get("inbounds").unwrap().as_arr().to_vec();
        ins2[0].set("users", J::Arr(vec![]));
        let mut empty2 = empty.clone();
        empty2.set("inbounds", J::Arr(ins2));
        std::env::set_var("GAK_PUBLIC_HOST", "nl-ams05.altare.global");
        refresh_link_artifacts(&root, &empty2, &[], 1000);
        std::env::remove_var("GAK_PUBLIC_HOST");
        let link2 = std::fs::read_to_string(
            dir.join("etc/client-link.txt")).unwrap();
        assert!(link2.starts_with("# no valid user"), "{link2}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
 fn traffic_parse_and_fold() {
 let payload = parse_json(r#"{"connections":[
            {"id":"c1","upload":100,"download":1000,"rule":"auth_user=ali => route(out-socks1)"},
            {"id":"c2","upload":50,"download":500,"rule":"auth_user=ali@warp-de => route(out-warp-de)"},
            {"id":"c3","upload":7,"download":70,"rule":"final => route(direct)"}
        ],"downloadTotal":1570,"uploadTotal":157}"#).unwrap();
 let known = vec!["ali".to_string()];
 let cur = parse_connections_full(&payload, &known);
 assert_eq!(cur["c1"].0, "ali");
 assert_eq!(cur["c2"].0, "ali"); // alias folds to base user
 assert_eq!(cur["c3"].0, "");
 let (deltas, un) = fold_deltas(&BTreeMap::new(), &cur);
 assert_eq!(deltas["ali"], (150, 1500));
 assert_eq!(un, (7, 70));
        // second poll: c1 grows, c2 closed (no negative), c3 same
 let payload2 = parse_json(r#"{"connections":[
            {"id":"c1","upload":130,"download":2000,"rule":"auth_user=ali => route(out-socks1)"},
            {"id":"c3","upload":7,"download":70,"rule":"final => route(direct)"}
        ]}"#).unwrap();
 let cur2 = parse_connections_full(&payload2, &known);
 let (deltas2, un2) = fold_deltas(&cur, &cur2);
 assert_eq!(deltas2["ali"], (30, 1000));
 assert_eq!(un2, (0, 0));
    }

    const AWG_PRIV: &str = "uCTIK+56CPyCvwJxmU5dBfuyJvPuSXAq1FzHdnIxe1Q=";
    const AWG_PUB: &str = "QP+A67Z2UBrMgvNIdHv8gPel5URWNLS4B3ZQ2hQIZlg=";
    fn awg_conf() -> String {
        format!("[Interface]\nPrivateKey = {AWG_PRIV}\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\nS3 = 20\nS4 = 12\nH1 = 100000-100500\nH2 = 200000-200500\nH3 = 300000-300500\nH4 = 400000-400500\nI1 = <r 148>\n\n[Peer]\nPublicKey = {AWG_PUB}\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 15-25\n")
    }
    fn plain_conf() -> String {
        format!("[Interface]\nPrivateKey = {AWG_PRIV}\nAddress = 10.9.0.2/32\n\n[Peer]\nPublicKey = {AWG_PUB}\nEndpoint = plain.example.com:51820\nAllowedIPs = 0.0.0.0/0\n")
    }

    #[test]
    fn awg_params_preserved_and_validated() {
        let canon = normalize_wg_config(&awg_conf()).unwrap();
        assert!(wg_is_awg(&canon));
        for frag in ["Jc = 4", "S3 = 20", "H1 = 100000-100500",
                     "I1 = <r 148>", "PersistentKeepalive = 15-25"] {
            assert!(canon.contains(frag), "{frag} missing in {canon}");
        }
        // Idempotent: stored form re-normalizes byte-exact.
        assert_eq!(normalize_wg_config(&canon).unwrap(), canon);
        // Plain WG untouched.
        assert!(!wg_is_awg(&normalize_wg_config(&plain_conf()).unwrap()));
        // Overlapping H ranges rejected, field named.
        let bad = awg_conf().replace("H2 = 200000-200500", "H2 = 100200");
        let e = normalize_wg_config(&bad).unwrap_err();
        assert!(e.contains("overlap"), "{e}");
        // S1+56 == S2 rejected.
        let bad = awg_conf().replace("S2 = 18", "S2 = 71");
        assert!(normalize_wg_config(&bad).unwrap_err().contains("S1"));
        // HeaderProtectionKey needs S1-S4 >= 12.
        let bad = format!("{}HeaderProtectionKey = {AWG_PUB}\n",
            awg_conf().replace("S4 = 12", "S4 = 4"));
        assert!(normalize_wg_config(&bad).unwrap_err()
            .contains("HeaderProtectionKey"));
        // AWG never becomes a plain sing-box endpoint.
        assert!(parse_wg_config(&canon).unwrap_err().contains("awg helper"));
    }

    #[test]
    fn mixed_wg_awg_parts_and_udp_block() {
        let o = obj(vec![
            ("id", J::s("mix")), ("name", J::s("Mix")),
            ("type", J::s("wireguard")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)),
            ("awg_ports", J::Arr(vec![J::Num(0.0), J::Num(19855.0)])),
            ("profiles", J::Arr(vec![
                obj(vec![("name", J::s("plain")),
                         ("wg_config", J::s(&plain_conf()))]),
                obj(vec![("name", J::s("awg")),
                         ("wg_config", J::s(&awg_conf()))]),
            ])),
        ]);
        let parts = outbound_parts(&o).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].get("type").unwrap().as_str(), "wireguard");
        assert_eq!(parts[1].get("type").unwrap().as_str(), "socks");
        assert_eq!(parts[1].get("server_port").unwrap().as_f64(), 19855.0);
        assert_eq!(parts[2].get("type").unwrap().as_str(), "urltest");
        assert!(!outbound_all_awg(&o));
        assert!(outbound_has_awg(&o));
        // Single AWG profile -> socks to helper.
        let single = obj(vec![
            ("id", J::s("awg1")), ("name", J::s("AWG")),
            ("type", J::s("wireguard")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)),
            ("awg_ports", J::Arr(vec![J::Num(19856.0)])),
            ("profiles", J::Arr(vec![
                obj(vec![("name", J::s("awg")),
                         ("wg_config", J::s(&awg_conf()))]),
            ])),
        ]);
        let out = outbound_json(&single).unwrap();
        assert_eq!(out.get("type").unwrap().as_str(), "socks");
        assert!(outbound_all_awg(&single));
    }

    #[test]
    fn merge_awg_outbound_socks_and_udp_block() {
        let mut ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222",
                           false, 9999999999.0);
        ali.set("outbound_id", J::s("awg1"));
        let awg_ob = obj(vec![
            ("id", J::s("awg1")), ("name", J::s("AWG")),
            ("type", J::s("wireguard")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)),
            ("awg_ports", J::Arr(vec![J::Num(19857.0)])),
            ("profiles", J::Arr(vec![obj(vec![
                ("name", J::s("awg")), ("wg_config", J::s(&awg_conf()))])])),
        ]);
        let state = ob_state(vec![direct_ob(), awg_ob], "direct");
        let (cfg, _, _) = merge_config(&cfg0(), &[ali], &state,
            &obj(vec![]), 1000, None).unwrap();
        let outs = cfg.get("outbounds").unwrap().as_arr();
        let awg_out = outs.iter()
            .find(|o| o.get("tag").map(|t| t.as_str()) == Some("out-awg1"))
            .unwrap();
        assert_eq!(awg_out.get("type").unwrap().as_str(), "socks");
        assert_eq!(awg_out.get("server_port").unwrap().as_f64(), 19857.0);
        // No AWG params leak into sing-box config.
        assert!(!cfg.render().contains("Jc"));
        let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        let udp = rules.iter().find(|r|
            r.get("network").map(|n| n.as_str()) == Some("udp")).unwrap();
        assert_eq!(udp.get("outbound").unwrap().as_str(), "blocked");
        assert_eq!(udp.get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
    }
}
