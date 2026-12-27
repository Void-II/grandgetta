//! Grandgetta v1.0.5 — Rust core. Fast, low-RAM replacement for the
//! shell agent logic.
//!
//! Optimized: static toggle registry (zero allocation to build it),
//! `&'static str` choices, env read only for the 43 known keys,
//! allocation-free parsing, pre-sized JSON buffers, a fixed 4-thread
//! panel server with a small static-file cache.
//!
//! Commands:
//!   grandgetta toggles [--json]     resolve all 43 toggles from env
//!   grandgetta intake --budget 0 --users 5 --goal personal [--root] [--domain]
//!   grandgetta plan [--privacy] [--ultra tor|two-server|auto]
//!   grandgetta cdn --uuid U --host H   CDN configs (origin IP absent)
//!   grandgetta check host:port      TCP reachability + latency
//!   grandgetta guard cap USED CAP   per-user cap decision
//!   grandgetta serve [--port 8787] [--root ui]   panel HTTP server
//!   grandgetta version
mod carrier;
mod stealth;
mod ipv4tunnel;
mod ipv6tunnel;
mod crypto;
mod helpers;
mod service;
mod update;
mod traffic;
mod vpngate;
mod proxy;
mod sandbox;
mod ads;
mod rescue;
mod bridge;
mod metrics;
mod storage;
mod panel_log;
mod outbounds;
mod exitsvc;
mod inbounds;
mod services;
mod api_cli;
mod cloudflared;
mod awg;
mod xray;
mod sharelinks;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Public release version. Cargo.toml carries the SemVer core
/// (1.0.9); the public four-part version lives here and in VERSION.
pub(crate) const VERSION: &str = "1.6.1";
static START: OnceLock<Instant> = OnceLock::new();
static MEM_TOTAL_KB: OnceLock<u64> = OnceLock::new();
/// Exact live stats from /proc: process RSS, CPU ticks, system memory, load.
fn system_json() -> String {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rss_kb = status.lines().find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        .unwrap_or(0);
    // Runtime is auto-detected from the effective uid, never a manual
    // panel choice: the same unified panel serves root and no-root,
    // only capability labels differ.
    let euid = status.lines().find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(2).and_then(|v| v.parse::<i64>().ok()))
        .unwrap_or(-1);
    let root = euid == 0;
    let runtime = if root { "root" } else { "noroot" };
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb = |key: &str| mem.lines().find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())).unwrap_or(0);
    let mem_total = *MEM_TOTAL_KB.get_or_init(|| kb("MemTotal:"));
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let load1 = load.split_whitespace().next().unwrap_or("0");
    let up = START.get_or_init(Instant::now).elapsed().as_secs();
    format!("{{\"ok\":true,\"core\":\"rust\",\"version\":\"{VERSION}\",\"runtime\":\"{runtime}\",\"euid\":{euid},\"capabilities\":{{\"low_ports\":{root},\"firewall\":{root},\"systemd\":{root},\"package_install\":{root},\"high_port\":true,\"user_folder\":{}}},\"rss_kb\":{rss_kb},\"rss_mb\":{:.2},\"mem_total_kb\":{},\"mem_available_kb\":{},\"load1\":{load1},\"uptime_s\":{up}}}",
        !root, rss_kb as f64 / 1024.0, mem_total, kb("MemAvailable:"))
}

// ---------- toggles ----------
#[derive(Clone, Copy, Debug, PartialEq)]
enum Val { Bool(bool), Choice(&'static str) }
struct Spec { name: &'static str, env: &'static str, def: Option<Val>, choices: Option<&'static [&'static str]> }
const fn b(name: &'static str, env: &'static str, def: Option<bool>) -> Spec {
    Spec { name, env, def: match def { Some(v) => Some(Val::Bool(v)), None => None }, choices: None }
}
const fn c(name: &'static str, env: &'static str, def: &'static str, choices: &'static [&'static str]) -> Spec {
    Spec { name, env, def: Some(Val::Choice(def)), choices: Some(choices) }
}
/// Static registry: built at compile time, zero runtime allocation.
static REGISTRY: [Spec; 43] = [
    b("privacy", "GAK_PRIVACY", Some(false)),
    b("block_http", "GAK_BLOCK_HTTP", None),
    b("dns_encrypted_only", "GAK_DNS_ENCRYPTED_ONLY", None),
    b("no_log", "GAK_NO_LOG", None),
    c("ultra", "GAK_ULTRA", "off", &["off", "tor", "two-server", "auto"]),
    b("ultra_fail_closed", "GAK_ULTRA_FAIL_CLOSED", Some(true)),
    b("ultra_healthcheck", "GAK_ULTRA_HEALTHCHECK", Some(true)),
    c("core", "GAK_CORE", "auto", &["auto", "sing-box", "xray"]),
    b("smart", "GAK_SMART", Some(true)),
    b("padding", "GAK_PADDING", Some(false)),
    b("sni_rotation", "GAK_SNI_ROTATION", Some(false)),
    b("fingerprint_random", "GAK_FP_RANDOM", Some(false)),
    b("leak_test", "GAK_LEAK_TEST", Some(true)),
    b("integrity_hash", "GAK_INTEGRITY_HASH", Some(true)),
    b("kill_switch", "GAK_KILL_SWITCH", Some(true)),
    b("per_user_cap", "GAK_PER_USER_CAP", Some(true)),
    b("rate_limit", "GAK_RATE_LIMIT", Some(true)),
    b("encrypted_backup", "GAK_ENCRYPTED_BACKUP", Some(true)),
    b("auto_backup", "GAK_AUTO_BACKUP", Some(true)),
    b("update_rollback", "GAK_UPDATE_ROLLBACK", Some(true)),
    b("auto_update", "GAK_AUTO_UPDATE", Some(true)), // daily self-update, ON by default (installer cron 04:23)
    b("cdn_fronting", "GAK_CDN_FRONTING", Some(true)),
    b("clean_ip_scan", "GAK_CLEAN_IP_SCAN", Some(true)),
    b("fragment", "GAK_FRAGMENT", Some(false)),
    b("backup_failover", "GAK_BACKUP_FAILOVER", Some(true)),
    b("ip_rotation", "GAK_IP_ROTATION", Some(false)),
    b("proto_reality", "GAK_PROTO_REALITY", Some(true)),
    b("proto_xhttp", "GAK_PROTO_XHTTP", Some(true)),
    b("proto_grpc", "GAK_PROTO_GRPC", Some(true)),
    b("proto_trojan", "GAK_PROTO_TROJAN", Some(true)),
    b("proto_ss2022", "GAK_PROTO_SS2022", Some(true)),
    b("proto_hysteria2", "GAK_PROTO_HYSTERIA2", Some(true)),
    b("proto_wireguard", "GAK_PROTO_WIREGUARD", Some(true)),
    b("proto_tuic", "GAK_PROTO_TUIC", Some(true)),
    b("proto_mtproto", "GAK_PROTO_MTPROTO", Some(true)),
    b("proto_socks", "GAK_PROTO_SOCKS", Some(true)),
    b("proto_http_proxy", "GAK_PROTO_HTTP_PROXY", Some(true)),
    b("proto_cdn", "GAK_PROTO_CDN", Some(true)),
    b("proto_warp", "GAK_PROTO_WARP", Some(true)),
    b("proto_tor_exit", "GAK_PROTO_TOR_EXIT", Some(true)),
    b("proto_stealth", "GAK_PROTO_STEALTH", Some(false)), // WireGuard over WSS/443, opt-in
    b("ipv4_tunnel", "GAK_IPV4_TUNNEL", Some(false)), // IPv4 egress for IPv6-only nodes (auto=warp), opt-in
    b("ipv6_tunnel", "GAK_IPV6_TUNNEL", Some(false)), // IPv6 egress for IPv4-only nodes (auto=warp, broker=6in4), opt-in
];
fn parse(spec: &Spec, raw: &str) -> Result<Val, String> {
    let raw = raw.trim();
    if let Some(choices) = spec.choices {
        choices.iter().find(|ch| ch.eq_ignore_ascii_case(raw))
            .map(|ch| Val::Choice(ch))
            .ok_or_else(|| format!("{}: {raw:?} not in {choices:?}", spec.name))
    } else if ["1", "true", "yes", "on", "y"].iter().any(|v| v.eq_ignore_ascii_case(raw)) {
        Ok(Val::Bool(true))
    } else if raw.is_empty() || ["0", "false", "no", "off", "n"].iter().any(|v| v.eq_ignore_ascii_case(raw)) {
        Ok(Val::Bool(false))
    } else {
        Err(format!("{}: not a boolean: {raw:?}", spec.name))
    }
}
/// `env` is a lookup so production reads only the 43 known keys
/// instead of collecting the whole process environment.
fn resolve(env: &dyn Fn(&str) -> Option<String>, overrides: &HashMap<String, String>)
    -> Result<Vec<(&'static str, Val)>, String> {
    for k in overrides.keys() {
        if !REGISTRY.iter().any(|s| s.name == k) { return Err(format!("unknown toggle(s): [{k}]")); }
    }
    let mut out: Vec<(&'static str, Val)> = Vec::with_capacity(REGISTRY.len());
    let mut explicit: u64 = 0; // bitmask over registry indices
    for (i, spec) in REGISTRY.iter().enumerate() {
        let v = if let Some(raw) = overrides.get(spec.name) {
            explicit |= 1 << i; parse(spec, raw)?
        } else if let Some(raw) = env(spec.env) {
            explicit |= 1 << i; parse(spec, &raw)?
        } else {
            spec.def.unwrap_or(Val::Choice("__follow_privacy__"))
        };
        out.push((spec.name, v));
    }
    let privacy = matches!(get(&out, "privacy"), Some(Val::Bool(true)));
    for (i, (name, v)) in out.iter_mut().enumerate() {
        if *v == Val::Choice("__follow_privacy__") { *v = Val::Bool(privacy); }
        if privacy && (*name == "proto_socks" || *name == "proto_http_proxy")
            && explicit & (1 << i) == 0 { *v = Val::Bool(false); }
    }
    Ok(out)
}
fn get<'a>(t: &'a [(&'static str, Val)], name: &str) -> Option<&'a Val> {
    t.iter().find(|(n, _)| *n == name).map(|(_, v)| v)
}
fn resolve_env() -> Result<Vec<(&'static str, Val)>, String> {
    // GG-59: panel state lives in the in-memory store, not env.
    resolve(&|k| settings_store_get(k), &HashMap::new())
}

// ---------- JSON helpers (write into pre-sized buffers) ----------
fn esc_into(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch { '\\' => out.push_str("\\\\"), '"' => out.push_str("\\\""),
                   '\n' => out.push_str("\\n"), '\r' => out.push_str("\\r"),
                   '\t' => out.push_str("\\t"),
                   c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                   _ => out.push(ch) }
    }
}
fn json_list_into(out: &mut String, items: &[&str]) {
    out.push('[');
    for (i, s) in items.iter().enumerate() {
        if i > 0 { out.push(','); }
        out.push('"'); esc_into(out, s); out.push('"');
    }
    out.push(']');
}
fn toggles_json(t: &[(&'static str, Val)]) -> String {
    let mut s = String::with_capacity(1024);
    s.push('{');
    for (i, (n, v)) in t.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push('"'); s.push_str(n); s.push_str("\":");
        match v {
            Val::Bool(x) => s.push_str(if *x { "true" } else { "false" }),
            Val::Choice(x) => { s.push('"'); s.push_str(x); s.push('"'); }
        }
    }
    s.push('}');
    s
}

// ---------- settings (complete: 43 toggles + every non-toggle field) ----------
// The UI settings page must cover ALL configuration, not only toggles.
// Non-secret fields only: secrets (panel token, proxy password, WG key,
// signing key, backup passphrase) are NEVER accepted or returned here.
#[derive(Clone, Copy, PartialEq)]
enum Kind { Text, Bool, Num, Port, Country, Host, HostPort, Prefix, Choice(&'static [&'static str]) }
struct Field { name: &'static str, env: &'static str, kind: Kind }
const fn f(name: &'static str, env: &'static str, kind: Kind) -> Field { Field { name, env, kind } }
static FIELDS: &[Field] = &[
    f("profile", "GAK_PROFILE", Kind::Choice(&["", "full", "lite", "nano", "ultra-nano"])),
    f("brand", "GAK_BRAND", Kind::Text),
    f("domain", "GAK_DOMAIN", Kind::Host),
    f("site_name", "GAK_SITE_NAME", Kind::Text),
    f("site_domain", "GAK_SITE_DOMAIN", Kind::Host),
    f("support_id", "GAK_SUPPORT_ID", Kind::Text),
    f("powered_by_required", "GAK_POWERED_BY_REQUIRED", Kind::Bool),
    f("user_gb", "GAK_USER_GB", Kind::Num),
    f("user_days", "GAK_USER_DAYS", Kind::Num),
    f("budget_monthly_usd", "GAK_BUDGET_MONTHLY_USD", Kind::Num),
    f("budget_ram_mb", "GAK_BUDGET_RAM_MB", Kind::Num),
    f("budget_traffic_gb", "GAK_BUDGET_TRAFFIC_GB", Kind::Num),
    f("dns_service", "GAK_DNS", Kind::Bool),
    f("dns_adblock", "GAK_DNS_ADBLOCK", Kind::Bool),
    f("dns_public", "GAK_DNS_PUBLIC", Kind::Bool),
    f("proxy", "GAK_PROXY", Kind::Bool),
    f("socks_port", "GAK_SOCKS_PORT", Kind::Port),
    f("http_proxy_port", "GAK_HTTP_PROXY_PORT", Kind::Port),
    f("mtg_domain", "GAK_MTG_DOMAIN", Kind::Host),
    f("wg_port", "GAK_WG_PORT", Kind::Port),
    f("warp", "GAK_WARP", Kind::Bool),
    f("tor_country", "GAK_TOR_COUNTRY", Kind::Country),
    f("tor_strict", "GAK_TOR_STRICT", Kind::Bool),
    f("reality_dest", "GAK_REALITY_DEST", Kind::HostPort),
    f("panel_port", "GAK_PANEL_PORT", Kind::Port),
    f("workers", "GAK_WORKERS", Kind::Num),
    f("auto_backup_interval_hours", "GAK_AUTO_BACKUP_INTERVAL_HOURS", Kind::Num),
    f("auto_backup_keep", "GAK_AUTO_BACKUP_KEEP", Kind::Num),
    f("auto_backup_retention_days", "GAK_AUTO_BACKUP_RETENTION_DAYS", Kind::Num),
    f("auto_backup_compression", "GAK_AUTO_BACKUP_COMPRESSION", Kind::Choice(&["", "auto", "zstd", "xz", "gzip"])),
    f("auto_backup_max_delay_hours", "GAK_AUTO_BACKUP_MAX_DELAY_HOURS", Kind::Num),
    f("auto_backup_idle_load", "GAK_AUTO_BACKUP_IDLE_LOAD", Kind::Num),
    f("auto_backup_dir", "GAK_AUTO_BACKUP_DIR", Kind::Text),
    f("auto_backup_destination", "GAK_AUTO_BACKUP_DESTINATION", Kind::Choice(&["", "local", "drive", "s3", "webdav"])),
    f("auto_backup_drive_folder_id", "GAK_AUTO_BACKUP_DRIVE_FOLDER_ID", Kind::Text),
    f("auto_backup_s3_endpoint", "GAK_AUTO_BACKUP_S3_ENDPOINT", Kind::Text),
    f("auto_backup_s3_bucket", "GAK_AUTO_BACKUP_S3_BUCKET", Kind::Text),
    f("auto_backup_s3_region", "GAK_AUTO_BACKUP_S3_REGION", Kind::Text),
    f("auto_backup_s3_prefix", "GAK_AUTO_BACKUP_S3_PREFIX", Kind::Text),
    f("auto_backup_webdav_url", "GAK_AUTO_BACKUP_WEBDAV_URL", Kind::Text),
    f("auto_backup_webdav_user", "GAK_AUTO_BACKUP_WEBDAV_USER", Kind::Text),
    f("ipv4_tunnel_engine", "GAK_IPV4_TUNNEL_ENGINE", Kind::Choice(&["", "auto", "warp", "jool", "tayga"])),
    f("nat64_prefix", "GAK_NAT64_PREFIX", Kind::Prefix),
    f("ipv6_tunnel_engine", "GAK_IPV6_TUNNEL_ENGINE", Kind::Choice(&["", "auto", "warp", "broker"])),
    f("ipv6_broker_server", "GAK_IPV6_BROKER_SERVER", Kind::Host),
    f("ipv6_broker_prefix", "GAK_IPV6_BROKER_PREFIX", Kind::Prefix),
];
fn settings_path(root: &Path) -> PathBuf {
    match std::env::var("GAK_SETTINGS_FILE") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => root.join("../settings.env"),
    }
}
/// GG-61: the environment the process was STARTED with (systemd
/// unit / shell export) is the admin's original configuration.
/// Panel save/reset must never destroy it: reset restores these
/// values, and unsetting a panel value falls back to them.
static ORIGINAL_ENV: OnceLock<HashMap<String, Option<String>>> = OnceLock::new();
fn original_env() -> &'static HashMap<String, Option<String>> {
    ORIGINAL_ENV.get_or_init(|| {
        let mut m = HashMap::new();
        for spec in &REGISTRY { m.insert(spec.env.to_string(), std::env::var(spec.env).ok()); }
        for field in FIELDS { m.insert(field.env.to_string(), std::env::var(field.env).ok()); }
        m
    })
}
/// GG-59: in-memory settings store. The process environment is
/// initial input only (seed); panel load/save/reset update this
/// store and never mutate env (set_var is process-global, racy
/// with helper threads, and leaks panel state into children).
static SETTINGS_STORE: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
fn settings_store() -> &'static Mutex<HashMap<String, String>> {
    SETTINGS_STORE.get_or_init(|| Mutex::new(
        original_env().iter()
            .filter_map(|(k, v)| v.clone().map(|v| (k.clone(), v)))
            .collect()))
}
fn settings_store_get(key: &str) -> Option<String> {
    settings_store().lock().unwrap().get(key).cloned()
}
fn settings_store_set(key: &str, value: Option<String>) {
    let mut m = settings_store().lock().unwrap();
    match value { Some(v) => { m.insert(key.to_string(), v); }
                  None => { m.remove(key); } }
}
/// Pure reset plan: every known key returns to its original value
/// (Some) or is removed only if it was never in the original env.
fn reset_env_plan(originals: &HashMap<String, Option<String>>)
    -> Vec<(String, Option<String>)> {
    let mut keys: Vec<&str> = REGISTRY.iter().map(|s| s.env)
        .chain(FIELDS.iter().map(|x| x.env)).collect();
    keys.sort(); keys.dedup();
    keys.into_iter().map(|k| (k.to_string(),
        originals.get(k).cloned().unwrap_or(None))).collect()
}
fn env_restore_original(key: &str) {
    // GG-59: restore in the store only; env is never mutated.
    settings_store_set(key, original_env().get(key).cloned().flatten());
}
/// Load saved settings.env into the process env (real env wins), so a
/// panel restart keeps what the UI saved.
/// GG-57: an existing-but-unreadable or malformed settings file is
/// an ERROR, never silently "no settings" — starting with defaults
/// while the admin believes saved settings are live is worse than
/// refusing to start with a clear message. Missing file is fine.
fn load_settings_file(root: &Path) -> Result<usize, String> {
    load_settings_file_from(&settings_path(root))
}
fn load_settings_file_from(path: &Path) -> Result<usize, String> {
    let originals = original_env();
    let path = path.to_path_buf();
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(format!("settings file {} unreadable: {e}", path.display())),
    };
    // Validate everything before applying anything (no half-load).
    let mut to_apply: Vec<(String, String)> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("settings file {} line {}: malformed (expected KEY=value)",
                path.display(), n + 1));
        };
        let k = k.trim();
        let v = v.trim().trim_start_matches('\'').trim_end_matches('\'').replace("'\\''", "'");
        if let Some(spec) = REGISTRY.iter().find(|s| s.env == k) {
            parse(spec, &v).map_err(|e| format!("settings file {} line {}: {e}",
                path.display(), n + 1))?;
        } else if let Some(field) = FIELDS.iter().find(|x| x.env == k) {
            validate_field(field, &v).map_err(|e| format!(
                "settings file {} line {}: {e}", path.display(), n + 1))?;
        } else {
            eprintln!("WARNING: settings file {} line {}: unknown key {k} ignored",
                path.display(), n + 1);
            continue;
        }
        to_apply.push((k.to_string(), v));
    }
    let mut applied = 0;
    for (k, v) in to_apply {
        // Real (original) environment wins over the saved file.
        if matches!(originals.get(&k), Some(Some(_))) { continue; }
        settings_store_set(&k, Some(v));
        applied += 1;
    }
    Ok(applied)
}
fn field_value(field: &Field) -> String {
    settings_store_get(field.env).unwrap_or_default()
}
static SETTINGS_LOCK: Mutex<()> = Mutex::new(());
fn settings_json() -> Result<String, String> {
    // GG-60: hold the settings lock for the whole snapshot so a
    // concurrent save/reset cannot produce a mixed old/new view
    // (toggles from before, fields from after).
    let _guard = SETTINGS_LOCK.lock().unwrap();
    let toggles = resolve_env()?;
    let mut s = String::with_capacity(2048);
    s.push_str("{\"ok\":true,\"toggles\":");
    s.push_str(&toggles_json(&toggles));
    s.push_str(",\"fields\":{");
    for (i, field) in FIELDS.iter().enumerate() {
        if i > 0 { s.push(','); }
        s.push('"'); s.push_str(field.name); s.push_str("\":");
        let v = field_value(field);
        if field.kind == Kind::Bool {
            s.push_str(if ["1", "true", "yes", "on"].iter().any(|x| x.eq_ignore_ascii_case(v.trim())) { "true" } else { "false" });
        } else {
            s.push('"'); esc_into(&mut s, &v); s.push('"');
        }
    }
    s.push_str("},\"secrets\":\"never stored here: set GAK_PANEL_TOKEN / proxy password / WG key on the server only\"}");
    Ok(s)
}
/// Minimal flat-JSON object parser: {"k":"v","b":true,"n":12} only.
fn parse_flat_json(body: &str) -> Result<Vec<(String, String)>, String> {
    let b = body.trim().as_bytes();
    let mut i = 0usize;
    let mut out = Vec::new();
    let skip = |i: &mut usize| { while *i < b.len() && b[*i].is_ascii_whitespace() { *i += 1; } };
    let string = |i: &mut usize| -> Result<String, String> {
        if b.get(*i) != Some(&b'"') { return Err("expected string".into()); }
        *i += 1;
        let mut s = String::new();
        loop {
            match b.get(*i) {
                None => return Err("unterminated string".into()),
                Some(b'"') => { *i += 1; return Ok(s); }
                Some(b'\\') => {
                    *i += 1;
                    match b.get(*i) {
                        Some(b'n') => s.push('\n'), Some(b't') => s.push('\t'),
                        Some(b'r') => s.push('\r'), Some(b'u') => {
                            let hex = body.get(*i + 1..*i + 5).ok_or("bad \\u")?;
                            let cp = u32::from_str_radix(hex, 16).map_err(|_| "bad \\u")?;
                            s.push(char::from_u32(cp).ok_or("bad \\u")?);
                            *i += 4;
                        }
                        Some(c) => s.push(*c as char),
                        None => return Err("bad escape".into()),
                    }
                    *i += 1;
                }
                Some(_) => {
                    let ch = body[*i..].chars().next().ok_or("bad utf8")?;
                    s.push(ch); *i += ch.len_utf8();
                }
            }
        }
    };
    skip(&mut i);
    if b.get(i) != Some(&b'{') { return Err("expected {".into()); }
    i += 1; skip(&mut i);
    if b.get(i) == Some(&b'}') { return Ok(out); }
    loop {
        skip(&mut i);
        let key = string(&mut i)?;
        skip(&mut i);
        if b.get(i) != Some(&b':') { return Err("expected :".into()); }
        i += 1; skip(&mut i);
        let val = if b.get(i) == Some(&b'"') { string(&mut i)? } else {
            let start = i;
            while i < b.len() && !matches!(b[i], b',' | b'}') && !b[i].is_ascii_whitespace() { i += 1; }
            let raw = &body[start..i];
            if raw == "null" { String::new() }
            else if raw == "true" || raw == "false" || raw.parse::<f64>().is_ok() { raw.to_string() }
            else { return Err(format!("bad value for {key}")); }
        };
        out.push((key, val));
        skip(&mut i);
        match b.get(i) {
            Some(b',') => { i += 1; }
            Some(b'}') => { break; }
            _ => return Err("expected , or }".into()),
        }
    }
    Ok(out)
}
/// GG-62: hostname/IP validation for structured config values
/// (domains end up in cert paths, SNI, generated configs — free
/// text with spaces/quotes/slashes is not acceptable there).
fn valid_host(v: &str) -> bool {
    if v.parse::<std::net::IpAddr>().is_ok() { return true; }
    if v.len() > 253 || v.starts_with('.') || v.ends_with('.') || !v.contains('.') {
        return false;
    }
    v.split('.').all(|label| {
        !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    }) && v.rsplit('.').next().map(|tld| {
        tld.len() >= 2 && tld.chars().all(|c| c.is_ascii_alphabetic())
    }).unwrap_or(false)
}
fn validate_field(field: &Field, raw: &str) -> Result<String, String> {
    let v = raw.trim();
    if v.is_empty() { return Ok(String::new()); } // empty = unset / auto
    match field.kind {
        Kind::Bool => {
            if ["1", "true", "yes", "on"].iter().any(|x| x.eq_ignore_ascii_case(v)) { Ok("1".into()) }
            else if ["0", "false", "no", "off"].iter().any(|x| x.eq_ignore_ascii_case(v)) { Ok("0".into()) }
            else { Err(format!("{}: not a boolean", field.name)) }
        }
        Kind::Num => {
            let n: f64 = v.parse().map_err(|_| format!("{}: not a number", field.name))?;
            if !n.is_finite() || n < 0.0 { return Err(format!("{}: must be >= 0", field.name)); }
            // GG-62: structured numeric fields get real bounds, not
            // "any non-negative float" (1e308 GB, 0.5 workers...).
            if n > 1e9 { return Err(format!("{}: unreasonably large", field.name)); }
            if matches!(field.name, "workers" | "user_days" | "budget_ram_mb" | "auto_backup_interval_hours" | "auto_backup_keep" | "auto_backup_retention_days" | "auto_backup_max_delay_hours")
                && n.fract() != 0.0 {
                return Err(format!("{}: must be a whole number", field.name));
            }
            if field.name == "workers" && !(1.0..=8.0).contains(&n) {
                return Err("workers: must be 1-8".into());
            }
            if field.name == "auto_backup_interval_hours" && !(1.0..=8760.0).contains(&n) {
                return Err("auto_backup_interval_hours: must be 1-8760".into());
            }
            if field.name == "auto_backup_keep" && !(1.0..=365.0).contains(&n) {
                return Err("auto_backup_keep: must be 1-365".into());
            }
            if field.name == "auto_backup_retention_days" && !(1.0..=3650.0).contains(&n) {
                return Err("auto_backup_retention_days: must be 1-3650".into());
            }
            if field.name == "auto_backup_max_delay_hours" && !(0.0..=168.0).contains(&n) {
                return Err("auto_backup_max_delay_hours: must be 0-168".into());
            }
            if field.name == "auto_backup_idle_load" && !(0.0..=64.0).contains(&n) {
                return Err("auto_backup_idle_load: must be 0-64".into());
            }
            if field.name == "user_days" && n > 36500.0 {
                return Err("user_days: must be <= 36500".into());
            }
            Ok(v.to_string())
        }
        Kind::Host => {
            if valid_host(v) { Ok(v.to_ascii_lowercase()) }
            else { Err(format!("{}: not a valid hostname/IP", field.name)) }
        }
        Kind::HostPort => {
            let ok = v.rsplit_once(':').map(|(h, p)| {
                valid_host(h) && p.parse::<u32>().map(|p| (1..=65535).contains(&p)).unwrap_or(false)
            }).unwrap_or(false);
            if ok { Ok(v.to_string()) }
            else { Err(format!("{}: must be host:port (e.g. www.microsoft.com:443)", field.name)) }
        }
        Kind::Prefix => {
            let ok = v.split_once('/').map(|(addr, len)| {
                match (addr.parse::<std::net::IpAddr>(), len.parse::<u32>()) {
                    (Ok(std::net::IpAddr::V4(_)), Ok(l)) => l <= 32,
                    (Ok(std::net::IpAddr::V6(_)), Ok(l)) => l <= 128,
                    _ => false,
                }
            }).unwrap_or(false);
            if ok { Ok(v.to_string()) }
            else { Err(format!("{}: must be an IP prefix (e.g. 64:ff9b::/96)", field.name)) }
        }
        Kind::Port => {
            let p: u32 = v.parse().map_err(|_| format!("{}: not a port", field.name))?;
            if !(1..=65535).contains(&p) { return Err(format!("{}: port 1-65535", field.name)); }
            Ok(p.to_string())
        }
        Kind::Country => {
            let low = v.to_ascii_lowercase();
            if low == "off" || (low.len() == 2 && low.chars().all(|c| c.is_ascii_alphabetic())) { Ok(low) }
            else { Err(format!("{}: 2-letter country code or off", field.name)) }
        }
        Kind::Choice(choices) => choices.iter().find(|c| c.eq_ignore_ascii_case(v))
            .map(|c| c.to_string())
            .ok_or_else(|| format!("{}: not in {choices:?}", field.name)),
        Kind::Text => {
            if v.chars().count() > 128 || v.chars().any(|c| c.is_control()) {
                return Err(format!("{}: too long or control characters", field.name));
            }
            Ok(v.to_string())
        }
    }
}
fn env_quote(v: &str) -> String { format!("'{}'", v.replace('\'', "'\\''")) }
/// Validate + persist settings (toggles + fields) to settings.env
/// atomically, mode 0600. Unknown/secret keys are rejected, never saved.
fn save_settings(root: &Path, body: &str) -> Result<usize, String> {
    // Serialize concurrent saves in-process AND cross-process (two
    // panel processes, Rust + Go cores): the merge is read-modify-
    // write, so without the file lock one save silently drops the
    // other's keys. Atomic rename keeps the file itself untorn.
    let _ = original_env(); // snapshot before any mutation (GG-61)
    let _guard = SETTINGS_LOCK.lock().unwrap();
    let _file_lock = helpers::lock_file_for(&settings_path(root))?;
    let pairs = parse_flat_json(body)?;
    if pairs.is_empty() { return Err("empty settings".into()); }
    let mut lines: Vec<(String, String)> = Vec::new(); // (env key, value)
    for (key, raw) in &pairs {
        if let Some(spec) = REGISTRY.iter().find(|s| s.name == key) {
            let v = parse(spec, raw)?;
            lines.push((spec.env.to_string(), match v {
                Val::Bool(x) => if x { "1".into() } else { "0".into() },
                Val::Choice(x) => x.to_string(),
            }));
        } else if let Some(field) = FIELDS.iter().find(|x| x.name == key) {
            lines.push((field.env.to_string(), validate_field(field, raw)?));
        } else {
            return Err(format!("unknown setting: {key} (secrets are never accepted here)"));
        }
    }
    let path = settings_path(root);
    if let Some(dir) = path.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    // Merge with what is already saved: a partial save (simple mode shows
    // only some settings) must never wipe the rest. Empty value = unset.
    let mut merged: Vec<(String, String)> = Vec::new();
    // An existing-but-unreadable settings file must abort the save:
    // treating it as empty silently wipes every previously saved key.
    let existing = match std::fs::read_to_string(&path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("existing settings unreadable ({e}); refusing to overwrite")),
    };
    if let Some(existing) = existing {
        for line in existing.lines() {
            if let Some((k, v)) = line.trim().split_once('=') {
                let v = v.trim().trim_start_matches('\'').trim_end_matches('\'').replace("'\\''", "'");
                merged.push((k.to_string(), v));
            }
        }
    }
    for (k, v) in &lines {
        merged.retain(|(ek, _)| ek != k);
        if !v.is_empty() { merged.push((k.clone(), v.clone())); }
    }
    let mut text = String::from("# Grandgetta settings — saved from the panel UI. No secrets in this file.\n");
    for (k, v) in &merged {
        text.push_str(&format!("{k}={}\n", env_quote(v)));
    }
    helpers::write_secret_file(&path, &text)?;
    for (k, v) in &lines {
        // Unset = back to the admin's original env value, not
        // deletion of it (GG-61).
        if v.is_empty() { env_restore_original(k); }
        else { settings_store_set(k, Some(v.clone())); }
    }
    Ok(lines.len())
}
fn reset_settings(root: &Path) -> Result<(), String> {
    let originals = original_env().clone();
    let _guard = SETTINGS_LOCK.lock().unwrap();
    let _file_lock = helpers::lock_file_for(&settings_path(root))?;
    let path = settings_path(root);
    match std::fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    // GG-61: reset removes PANEL-saved settings only; the admin's
    // original environment is restored, not deleted.
    for (k, v) in reset_env_plan(&originals) {
        settings_store_set(&k, v);
    }
    Ok(())
}

// ---------- intake ----------
fn intake(budget: f64, users: u32, root: bool, domain: bool, goal: &str) -> String {
    let (profile, cost, ram) = if goal == "selling" || users > 30 { ("selling", "10-60", 2048) }
        else if budget >= 10.0 { ("antifilter", "5-25", 2048) }
        else if budget > 0.0 { ("balanced", "0-10", 1024) }
        else { ("economic", "0-5", 512) };
    let mut risks: [&str; 3] = ["", "", ""]; let mut nr = 0;
    if profile == "economic" { risks[nr] = "free server may be deleted: enable encrypted backup"; nr += 1; }
    if profile == "selling" { risks[nr] = "legal/abuse responsibility: set caps and terms"; nr += 1; }
    if !root { risks[nr] = "no root: user mode, ports >1024, no direct 443/Hysteria2"; nr += 1; }
    let mut steps: [&str; 2] = ["", ""]; let mut ns = 0;
    if !domain { steps[ns] = "get a free domain (DuckDNS/deSEC) for CDN/DoH"; ns += 1; }
    if !root { steps[ns] = "use scripts/gak_user_mode.sh"; ns += 1; }
    let mut s = String::with_capacity(384);
    s.push_str("{\"profile\":\""); s.push_str(profile);
    s.push_str("\",\"cost_band_usd\":\""); s.push_str(cost);
    s.push_str("\",\"ram_need_mb\":"); s.push_str(&ram.to_string());
    s.push_str(",\"risks\":"); json_list_into(&mut s, &risks[..nr]);
    s.push_str(",\"steps\":"); json_list_into(&mut s, &steps[..ns]);
    s.push('}');
    s
}

// ---------- plan: privacy + multilayer + ip_shield ----------
fn plan(privacy: bool, ultra: &str) -> String {
    let layer2 = match ultra {
        "tor" => "\"tor\"",
        "two-server" => "\"second-server\"",
        "auto" => "\"auto(tor|second-server, fastest healthy)\"",
        _ => "null",
    };
    let p = if privacy { "true" } else { "false" };
    let mut s = String::with_capacity(512);
    s.push_str("{\"privacy\":"); s.push_str(p);
    s.push_str(",\"encrypted_inbounds_only\":"); s.push_str(p);
    s.push_str(",\"block_http_80\":"); s.push_str(p);
    s.push_str(",\"dns\":\"");
    s.push_str(if privacy { "doh/dot-only, plain 53 blocked" } else { "default" });
    s.push_str("\",\"no_log\":"); s.push_str(p);
    s.push_str(",\"ultra\":\""); esc_into(&mut s, ultra);
    s.push_str("\",\"layer2\":"); s.push_str(layer2);
    s.push_str(",\"fail_closed\":"); s.push_str(if ultra != "off" { "true" } else { "false" });
    s.push_str(",\"cdn_fronting\":true,\"clean_ip_scan\":true,\
\"honest\":\"single-server owner sees user IP, destination, time/volume; HTTPS content unreadable; multi-layer hides destination too\"}");
    s
}

// ---------- CDN configs (mirror of ip_shield.cdn_configs) ----------
fn cdn_configs(uuid: &str, host: &str) -> Vec<String> {
    const IPS: [&str; 8] = ["104.17.148.22", "172.67.74.226", "104.18.32.1", "188.114.96.1",
                            "104.19.16.1", "104.20.8.1", "104.24.1.1", "104.26.1.1"];
    const PORTS: [u16; 5] = [443, 8443, 2053, 2083, 2087];
    const FP: [&str; 3] = ["chrome", "firefox", "safari"];
    let mut out = Vec::with_capacity(9);
    for (i, ip) in IPS.iter().enumerate() {
        out.push(format!("vless://{uuid}@{ip}:{}?encryption=none&security=tls&sni={host}&fp={}&type=ws&host={host}&path=%2F#CDN%20{}%20%7C%20Cloudflare",
            PORTS[i % 5], FP[i % 3], i + 1));
    }
    out.push(format!("vless://{uuid}@{host}:443?encryption=none&security=tls&sni={host}&fp=chrome&type=ws&host={host}&path=%2F#CDN%20%7C%20Cloudflare"));
    out
}

// ---------- guard ----------
#[cfg(test)]
fn cap_decision(used: f64, cap: f64) -> &'static str {
    if cap <= 0.0 { "no-cap" } else if used >= cap { "cut" }
    else if used >= cap * 0.9 { "warn" } else { "ok" }
}

// ---------- checker ----------
fn tcp_check(target: &str) -> String {
    let start = Instant::now();
    let addr = target.to_socket_addrs().ok().and_then(|mut a| a.next());
    let mut s = String::with_capacity(128);
    s.push_str("{\"target\":\""); esc_into(&mut s, target); s.push('"');
    match addr {
        Some(a) => match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(_) => { s.push_str(",\"ok\":true,\"ms\":"); s.push_str(&start.elapsed().as_millis().to_string()); }
            Err(e) => { s.push_str(",\"ok\":false,\"error\":\""); esc_into(&mut s, &e.to_string()); s.push('"'); }
        },
        None => s.push_str(",\"ok\":false,\"error\":\"dns\""),
    }
    // GG-50: label the scope — TCP reachability is not a working tunnel.
    s.push_str(",\"scope\":\"tcp_only\",\"tunnel_verified\":false}");
    s
}

// ---------- panel HTTP server (std only, fixed pool + static cache) ----------
type CachedAsset = (Arc<Vec<u8>>, Option<Arc<Vec<u8>>>, String);
type Cache = Arc<Mutex<HashMap<String, (std::time::SystemTime, Arc<Vec<u8>>, Option<Arc<Vec<u8>>>, String)>>>;
// --- gzip (DEFLATE fixed-Huffman, std only): static UI is font-heavy;
// compressing once and caching the Arc cuts wire bytes ~30-70% with
// zero per-request CPU after the first hit. ---
fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 { crc = (crc >> 1) ^ (0xEDB8_8320 & (0u32.wrapping_sub(crc & 1))); }
    }
    !crc
}
struct BitWriter { out: Vec<u8>, acc: u32, n: u32 }
impl BitWriter {
    fn bits(&mut self, v: u32, n: u32) { // LSB-first (DEFLATE scalar fields)
        self.acc |= v << self.n; self.n += n;
        while self.n >= 8 { self.out.push(self.acc as u8); self.acc >>= 8; self.n -= 8; }
    }
    fn code(&mut self, v: u32, n: u32) { // Huffman codes are MSB-first
        self.bits(v.reverse_bits() >> (32 - n), n);
    }
    fn lit(&mut self, s: u16) {
        match s {
            0..=143 => self.code(0x30 + s as u32, 8),
            144..=255 => self.code(0x190 + (s as u32 - 144), 9),
            256..=279 => self.code(s as u32 - 256, 7),
            _ => self.code(0xC0 + (s as u32 - 280), 8),
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 { self.out.push(self.acc as u8); }
        self.out
    }
}
const LEN_BASE: [u16; 29] = [3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258];
const LEN_EXTRA: [u32; 29] = [0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0];
const DIST_BASE: [u16; 30] = [1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577];
const DIST_EXTRA: [u32; 30] = [0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13];
fn gzip(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter { out: Vec::with_capacity(data.len() / 2 + 64), acc: 0, n: 0 };
    w.out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
    w.bits(1, 1); w.bits(1, 2); // final block, fixed Huffman
    // LZ77 with hash chains (bounded: 16 candidates) + lazy matching:
    // single-candidate greedy left most of the font CSS uncompressed.
    let mut table = vec![usize::MAX; 1 << 15];
    let mut prev = vec![usize::MAX; data.len()];
    let hash = |d: &[u8], i: usize| -> usize {
        (((d[i] as usize) << 10) ^ ((d[i + 1] as usize) << 5) ^ d[i + 2] as usize) & 0x7FFF
    };
    let find = |table: &[usize], prev: &[usize], i: usize| -> (usize, usize) {
        if i + 3 > data.len() { return (0, 0); }
        let (mut best_len, mut best_dist) = (0usize, 0usize);
        let mut cand = table[hash(data, i)];
        let mut tries = 0;
        while cand != usize::MAX && cand < i && i - cand <= 32768 && tries < 16 {
            let max = (data.len() - i).min(258);
            let mut l = 0;
            while l < max && data[cand + l] == data[i + l] { l += 1; }
            if l >= 3 && l > best_len { best_len = l; best_dist = i - cand; if l >= 258 { break; } }
            cand = prev[cand];
            tries += 1;
        }
        (best_len, best_dist)
    };
    let mut i = 0;
    while i < data.len() {
        let (mut best_len, best_dist) = find(&table, &prev, i);
        if i + 3 <= data.len() {
            let h = hash(data, i);
            prev[i] = table[h];
            table[h] = i;
        }
        // Lazy: a longer match starting one byte later wins.
        if (3..258).contains(&best_len) && i + 1 < data.len() {
            let (next_len, _) = find(&table, &prev, i + 1);
            if next_len > best_len { best_len = 0; }
        }
        if best_len >= 3 {
            let li = (0..29).rev().find(|&k| LEN_BASE[k] as usize <= best_len).unwrap();
            w.lit(257 + li as u16);
            if LEN_EXTRA[li] > 0 { w.bits((best_len - LEN_BASE[li] as usize) as u32, LEN_EXTRA[li]); }
            let di = (0..30).rev().find(|&k| DIST_BASE[k] as usize <= best_dist).unwrap();
            w.code(di as u32, 5);
            if DIST_EXTRA[di] > 0 { w.bits((best_dist - DIST_BASE[di] as usize) as u32, DIST_EXTRA[di]); }
            // Index positions inside the match too (bounded: every byte
            // is cheap and keeps later matches long).
            let end = i + best_len;
            let mut j = i + 1;
            while j + 3 <= data.len() && j < end {
                let h = hash(data, j);
                prev[j] = table[h];
                table[h] = j;
                j += 1;
            }
            i = end;
        } else {
            w.lit(data[i] as u16);
            i += 1;
        }
    }
    w.lit(256);
    let mut out = w.finish();
    out.extend_from_slice(&crc32(data).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}
/// Case-insensitive header lookup without allocating a lowercased copy.
fn header<'a>(req: &'a str, name: &str) -> Option<&'a str> {
    req.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
    })
}
fn is_loopback_bind(bind: &str) -> bool {
    matches!(bind.trim(), "127.0.0.1" | "::1" | "[::1]" | "localhost")
}
fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut diff = (a.len() ^ b.len()) as u32;
    for i in 0..a.len().max(b.len()) {
        diff |= (a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0)) as u32;
    }
    diff == 0
}
/// Panel login: `Authorization: Bearer <GAK_PANEL_TOKEN>` or
/// `X-Grandgetta-Token: <token>`. Token comes from the environment only,
/// never a CLI flag (which would leak via the process list).
fn header_lines(req: &str) -> impl Iterator<Item = &str> {
    // Headers only: a fake header line inside the body must never count.
    req.split("\r\n\r\n").next().unwrap_or(req).lines().skip(1)
}
fn json_content_type(req: &str) -> bool {
    header_lines(req).any(|l| {
        let Some((k, v)) = l.split_once(':') else { return false };
        if !k.trim().eq_ignore_ascii_case("content-type") { return false; }
        let media = v.split(';').next().unwrap_or("").trim();
        media.eq_ignore_ascii_case("application/json")
    })
}
fn host_allowed(req: &str) -> bool {
    // DNS-rebinding guard for the no-token loopback panel: only exact
    // loopback Host values may reach it. A prefix match would let
    // attacker domains such as 127.evil.example through, and a
    // duplicate Host header is ambiguous, so both are rejected.
    let mut hosts = header_lines(req).filter_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case("host") { Some(v.trim().to_ascii_lowercase()) } else { None }
    });
    let Some(h) = hosts.next() else { return false };
    if hosts.next().is_some() { return false; }
    let name = if let Some(rest) = h.strip_prefix('[') {
        // Bracketed IPv6, optionally with :port.
        match rest.split_once(']') {
            Some((addr, "")) => addr,
            Some((addr, port)) if port.starts_with(':')
                && port[1..].bytes().all(|b| b.is_ascii_digit()) && port.len() > 1 => addr,
            _ => return false,
        }
    } else {
        match h.rsplit_once(':') {
            Some((n, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => n,
            _ => h.as_str(),
        }
    };
    if matches!(name, "localhost" | "::1") { return true; }
    // Numeric IPv4 in 127.0.0.0/8 only; hostnames never qualify.
    let parts: Vec<&str> = name.split('.').collect();
    parts.len() == 4
        && parts[0] == "127"
        && parts.iter().all(|p| !p.is_empty() && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false))
}
fn bearer_token(req: &str) -> Option<String> {
    for line in header_lines(req) {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.trim().eq_ignore_ascii_case("authorization") {
                if let Some(bearer) = value.strip_prefix("Bearer ").or_else(|| value.strip_prefix("bearer ")) {
                    return Some(bearer.trim().to_string());
                }
            } else if name.trim().eq_ignore_ascii_case("x-grandgetta-token") {
                return Some(value.to_string());
            }
        }
    }
    None
}
/// Per-session tokens issued by POST /api/login after the panel token
/// is presented once. The browser stores only the random session
/// token (12h expiry), never the long-lived GAK_PANEL_TOKEN.
static SESSIONS: OnceLock<Mutex<HashMap<String, Instant>>> = OnceLock::new();
fn sessions() -> &'static Mutex<HashMap<String, Instant>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn issue_session() -> String {
    let tok = crypto::token_urlsafe(32);
    let mut map = sessions().lock().unwrap();
    map.retain(|_, exp| *exp > Instant::now());
    // Bounded session storage: evict earliest-expiring beyond the cap.
    while map.len() >= 64 {
        if let Some(old) = map.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) {
            map.remove(&old);
        } else { break; }
    }
    map.insert(tok.clone(), Instant::now() + Duration::from_secs(12 * 3600));
    tok
}
fn revoke_session(tok: &str) { sessions().lock().unwrap().remove(tok); }
// Login rate limit: max 10 failed attempts per peer IP per 5 minutes.
static LOGIN_FAILS: OnceLock<Mutex<HashMap<String, Vec<Instant>>>> = OnceLock::new();
fn login_fails() -> &'static Mutex<HashMap<String, Vec<Instant>>> {
    LOGIN_FAILS.get_or_init(|| Mutex::new(HashMap::new()))
}
fn login_blocked(peer: &str) -> bool {
    let mut map = login_fails().lock().unwrap();
    let now = Instant::now();
    map.retain(|_, v| { v.retain(|t| now.duration_since(*t) < Duration::from_secs(300)); !v.is_empty() });
    map.get(peer).map(|v| v.len() >= 10).unwrap_or(false)
}
fn login_failed(peer: &str) {
    login_fails().lock().unwrap().entry(peer.to_string()).or_default().push(Instant::now());
}
fn login_succeeded(peer: &str) { login_fails().lock().unwrap().remove(peer); }
fn session_valid(tok: &str) -> bool {
    let mut map = sessions().lock().unwrap();
    match map.get(tok) {
        Some(exp) if *exp > Instant::now() => true,
        Some(_) => { map.remove(tok); false }
        None => false,
    }
}
fn authorized(req: &str, token: &str) -> bool {
    if token.is_empty() { return true; }
    match bearer_token(req) {
        Some(t) => ct_eq(&t, token) || session_valid(&t),
        None => false,
    }
}
// ---------- real health (panel vs core, honest unknowns) ----------
static HEALTH_CACHE: Mutex<Option<(Instant, String)>> = Mutex::new(None);
static HEALTH_COMPUTE: Mutex<()> = Mutex::new(());
fn proc_running(name: &str) -> bool {
    let Ok(rd) = std::fs::read_dir("/proc") else { return false };
    for e in rd.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        if !fname.chars().all(|c| c.is_ascii_digit()) { continue; }
        if let Ok(cmd) = std::fs::read(e.path().join("cmdline")) {
            let text = String::from_utf8_lossy(&cmd).replace('\0', " ");
            let first = text.split_whitespace().next().unwrap_or("");
            if first.rsplit('/').next() == Some(name) { return true; }
        }
    }
    false
}
/// Pure health verdict: (ok, status). healthy only when engine is
/// running AND config is valid AND dns+outbound pass; unavailable
/// when the engine is down or config invalid; degraded otherwise
/// (unknowns, DNS/outbound failure with a running engine).
fn health_status(core: &str, config: &str, dns_ok: bool, outbound_ok: bool)
    -> (bool, &'static str) {
    if core != "running" || config == "invalid" {
        (false, "unavailable")
    } else if config == "valid" && dns_ok && outbound_ok {
        (true, "healthy")
    } else {
        (false, "degraded")
    }
}
/// GG-49: where the sing-box config actually lives. Rootless
/// generation writes ~/.gak-panel/etc/sing-box.json (see
/// scripts/gak_user_mode.sh); the old health default
/// ~/.gak-panel/sing-box.json never existed there, so config was
/// permanently "unknown". Env overrides from BOTH naming schemes
/// (health GAK_SINGBOX_CONFIG, engine-sync GAK_ENGINE_SINGBOX_CONFIG)
/// are honored, then the real rootless paths.
fn singbox_config_candidates(home: &str, env_cfg: Option<String>,
                             engine_cfg: Option<String>) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    for c in [env_cfg, engine_cfg].into_iter().flatten() {
        if !c.trim().is_empty() { out.push(PathBuf::from(c)); }
    }
    if !home.is_empty() {
        out.push(PathBuf::from(format!("{home}/.gak-panel/etc/sing-box.json")));
        out.push(PathBuf::from(format!("{home}/.gak-panel/sing-box.json")));
        out.push(PathBuf::from(format!("{home}/.gak-panel/etc/sing-box-nano.json")));
    }
    out.dedup();
    out
}
/// GG-51: health computation runs slow external checks (engine
/// `check`, DNS, outbound TCP). Concurrent probes must NOT queue
/// behind the compute lock holding panel worker threads — they
/// get the stale cache, or an honest "computing" degraded body,
/// immediately. Only the first probe computes.
fn health_json_cached(cache: &Mutex<Option<(Instant, String)>>,
                      compute_lock: &Mutex<()>, busy_body: &str,
                      compute: impl FnOnce() -> String) -> String {
    if let Some((t, body)) = cache.lock().unwrap().as_ref() {
        if t.elapsed() < Duration::from_secs(10) { return body.clone(); }
    }
    let _compute = match compute_lock.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::WouldBlock) => {
            if let Some((_, body)) = cache.lock().unwrap().as_ref() {
                return body.clone(); // stale beats blocking
            }
            return busy_body.to_string();
        }
        Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
    };
    if let Some((t, body)) = cache.lock().unwrap().as_ref() {
        if t.elapsed() < Duration::from_secs(10) { return body.clone(); }
    }
    let body = compute();
    *cache.lock().unwrap() = Some((Instant::now(), body.clone()));
    body
}
const HEALTH_BUSY_BODY: &str = "{\"ok\":false,\"status\":\"degraded\",\"panel\":\"running\",\"core\":\"unknown\",\"engine_running\":false,\"config\":\"unknown\",\"config_saved\":\"unknown\",\"config_applied\":\"unknown\",\"config_verified\":\"unknown\",\"accepting_connections\":\"unknown\",\"real_traffic\":\"not_verified\",\"detail\":\"health check already in progress\"}";
/// GG-48: the unauthenticated probe must not claim ok:true — the
/// panel answering proves only that the panel process is alive.
const PUBLIC_HEALTH_BODY: &str = "{\"ok\":false,\"status\":\"unknown\",\"panel\":\"running\",\"detail\":\"authenticated health check required for engine status\"}";
fn health_json() -> String {
    health_json_cached(&HEALTH_CACHE, &HEALTH_COMPUTE, HEALTH_BUSY_BODY, compute_health_json)
}
fn compute_health_json() -> String {
    let singbox = proc_running("sing-box");
    let xray = proc_running("xray");
    let core_state = if singbox || xray { "running" } else { "not_running" };
    // Config validity only when a config + binary are actually present.
    let home = std::env::var("HOME").unwrap_or_default();
    let cfg_path = singbox_config_candidates(&home,
            std::env::var("GAK_SINGBOX_CONFIG").ok(),
            std::env::var("GAK_ENGINE_SINGBOX_CONFIG").ok())
        .into_iter().find(|p| p.exists())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let config_state = if cfg_path.is_empty() { "unknown_no_config" }
        else {
            let home_bin = format!("{home}/.gak-panel/bin/sing-box");
            let bin = ["sing-box", home_bin.as_str()]
                .iter().find(|b| std::process::Command::new("timeout")
                    .args(["3", b, "check", "-c", &cfg_path])
                    .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                    .status().map(|st| st.code() != Some(127)).unwrap_or(false))
                .map(|b| b.to_string());
            match bin {
                Some(b) => {
                    let ok = std::process::Command::new("timeout")
                        .args(["3", b.as_str(), "check", "-c", &cfg_path])
                        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                        .status().map(|st| st.success()).unwrap_or(false);
                    if ok { "valid" } else { "invalid" }
                }
                None => "unknown_no_binary",
            }
        };
    let dns_ok = ("one.one.one.one", 443).to_socket_addrs()
        .map(|mut a| a.next().is_some()).unwrap_or(false);
    let outbound_ok = "1.1.1.1:443".parse::<std::net::SocketAddr>().ok()
        .and_then(|a| TcpStream::connect_timeout(&a, Duration::from_secs(2)).ok())
        .is_some();
    // A live panel process is NOT a healthy VPN. ok=true requires
    // every layer we can actually check to pass: engine running,
    // config present+valid, DNS and outbound TCP working. Anything
    // unknown or broken is degraded/unavailable, explicitly — the
    // old `ok = config != invalid` reported ok:true with no engine
    // at all. Layers this probe cannot prove (accepting client
    // connections, real proxied traffic, privacy/leak state,
    // accounting) are named as unknown, never implied by ok.
    let (ok, status) = health_status(core_state, config_state, dns_ok, outbound_ok);
    // GG-54: saved / applied / verified are separate states. A
    // config file on disk is "saved"; sing-box check passing is
    // "verified"; whether the RUNNING engine loaded this exact
    // config is "applied" — unproven here, so unknown, never
    // implied by the other two.
    let config_saved = if cfg_path.is_empty() { "false" } else { "true" };
    let config_verified = match config_state {
        "valid" => "true", "invalid" => "false", _ => "\"unknown\"",
    };
    format!(
        "{{\"ok\":{ok},\"status\":\"{status}\",\"panel\":\"running\",\"core\":\"{core_state}\",\"engine_running\":{},\"sing_box\":{singbox},\"xray\":{xray},\"config\":\"{config_state}\",\"config_saved\":{config_saved},\"config_applied\":\"unknown\",\"config_verified\":{config_verified},\"accepting_connections\":\"unknown\",\"real_traffic\":\"not_verified\",\"privacy_verified\":\"unknown\",\"accounting_operational\":\"unknown\",\"dns\":{},\"outbound_tcp\":{},\"version\":\"{VERSION}\"}}",
        singbox || xray,
        if dns_ok { "\"ok\"" } else { "\"fail\"" },
        if outbound_ok { "\"ok\"" } else { "\"fail\"" })
}

// ---------- standalone users (create/delete/disable/cap/expiry) ----------
static USERS_LOCK: Mutex<()> = Mutex::new(());
pub(crate) fn users_path(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_USERS_FILE") { return PathBuf::from(p); }
    root.parent().map(|d| d.join("users.json")).unwrap_or_else(|| root.join("users.json"))
}

// ---- Scale path (1M users must not crash) ----
// Read path never builds a JSON tree: a chunked streaming scanner
// extracts compact 80-byte records (names packed in one arena, no
// per-user String allocations, uuid/raw-token strings dropped after
// validation), cached by (path,len,mtime). Token lookup binary-
// searches a sorted u32 index (4 B/user) instead of a HashMap that
// duplicated every 32-byte token. List responses are paginated.
#[derive(Clone)]
struct UserRec { token: [u8;32], volume_gb: f64,
    used_bytes: f64, up_bytes: f64, down_bytes: f64,
    name_off: u32, expiry_unix: u32, name_len: u16, flags: u8 }
impl UserRec {
    fn disabled(&self) -> bool { self.flags & 1 != 0 }
    fn has_token(&self) -> bool { self.flags & 2 != 0 }
    fn name<'a>(&self, arena: &'a str) -> &'a str {
        &arena[self.name_off as usize..self.name_off as usize + self.name_len as usize]
    }
}
struct UsersSnap { recs: Arc<Vec<UserRec>>, names: Arc<str>,
    by_token: Arc<Vec<u32>>,
    by_token_raw: Arc<HashMap<Box<str>, u32>> }
impl UsersSnap {
    fn clone_snap(&self) -> UsersSnap { UsersSnap { recs: self.recs.clone(),
        names: self.names.clone(), by_token: self.by_token.clone(),
        by_token_raw: self.by_token_raw.clone() } }
    fn find_token(&self, h: &[u8;32]) -> Option<u32> {
        self.by_token.binary_search_by(|&i| self.recs[i as usize].token.cmp(h))
            .ok().map(|p| self.by_token[p])
    }
}
struct UsersCache { path: PathBuf, len: u64,
    mtime: std::time::SystemTime, snap: UsersSnap }
static USERS_CACHE: Mutex<Option<UsersCache>> = Mutex::new(None);
fn hex32(s: &str) -> Option<[u8;32]> {
    let b = s.as_bytes(); if b.len() != 64 { return None; }
    let v = |c: u8| match c { b'0'..=b'9' => Some(c-b'0'),
        b'a'..=b'f' => Some(c-b'a'+10), b'A'..=b'F' => Some(c-b'A'+10),
        _ => None };
    let mut o = [0u8;32];
    for i in 0..32 { o[i] = (v(b[2*i])? << 4) | v(b[2*i+1])?; }
    Some(o)
}
struct Scan { r: std::io::BufReader<std::fs::File>, peeked: Option<u8> }
impl Scan {
    fn next(&mut self) -> Option<u8> {
        if let Some(b) = self.peeked.take() { return Some(b); }
        let mut b = [0u8;1];
        match self.r.read(&mut b) { Ok(1) => Some(b[0]), _ => None }
    }
    fn peek(&mut self) -> Option<u8> {
        if self.peeked.is_none() { self.peeked = self.next(); }
        self.peeked
    }
    fn ws(&mut self) { while matches!(self.peek(), Some(b' '|b'\t'|b'\n'|b'\r')) { self.next(); } }
    fn expect(&mut self, c: u8) -> Result<(), String> {
        self.ws(); if self.next() == Some(c) { Ok(()) }
        else { Err(format!("users json: expected {}", c as char)) }
    }
    fn string(&mut self) -> Result<String, String> {
        self.ws(); if self.next() != Some(b'"') { return Err("users json: string".into()); }
        let mut out: Vec<u8> = Vec::new();
        loop { match self.next() {
            None => return Err("users json: unterminated string".into()),
            Some(b'"') => break,
            Some(b'\\') => match self.next() {
                Some(b'n') => out.push(b'\n'), Some(b't') => out.push(b'\t'),
                Some(b'r') => out.push(b'\r'), Some(b'b') => out.push(8),
                Some(b'f') => out.push(12), Some(b'/') => out.push(b'/'),
                Some(b'\\') => out.push(b'\\'), Some(b'"') => out.push(b'"'),
                Some(b'u') => {
                    let h = self.hex4()?; let mut cp = h as u32;
                    if (0xd800..0xdc00).contains(&cp)
                        && self.next() == Some(b'\\') && self.next() == Some(b'u') {
                        let lo = self.hex4()? as u32;
                        cp = 0x10000 + ((cp-0xd800)<<10) + lo.saturating_sub(0xdc00);
                    }
                    let mut buf = [0u8;4];
                    out.extend_from_slice(char::from_u32(cp).unwrap_or('\u{fffd}')
                        .encode_utf8(&mut buf).as_bytes());
                }
                _ => return Err("users json: bad escape".into()),
            },
            Some(b) => out.push(b),
        } }
        String::from_utf8(out).map_err(|_| "users json: utf8".to_string())
    }
    fn hex4(&mut self) -> Result<u16, String> {
        let mut v = 0u16;
        for _ in 0..4 { let c = self.next().ok_or("users json: \\u")?;
            let d = match c { b'0'..=b'9' => c-b'0', b'a'..=b'f' => c-b'a'+10,
                b'A'..=b'F' => c-b'A'+10, _ => return Err("users json: \\u".into()) };
            v = (v<<4) | d as u16; }
        Ok(v)
    }
    fn literal(&mut self, lit: &str) -> Result<(), String> {
        for &c in lit.as_bytes() { if self.next() != Some(c) {
            return Err("users json: literal".into()); } }
        Ok(())
    }
    fn skip(&mut self, depth: u32) -> Result<(), String> {
        if depth > 64 { return Err("users json: too deep".into()); }
        self.ws();
        match self.peek() {
            Some(b'"') => { self.string()?; }
            Some(b'{') => { self.next(); self.ws();
                if self.peek() == Some(b'}') { self.next(); return Ok(()); }
                loop { self.string()?; self.expect(b':')?; self.skip(depth+1)?;
                    self.ws(); match self.next() { Some(b',') => {},
                        Some(b'}') => break, _ => return Err("users json: }".into()) } } }
            Some(b'[') => { self.next(); self.ws();
                if self.peek() == Some(b']') { self.next(); return Ok(()); }
                loop { self.skip(depth+1)?; self.ws();
                    match self.next() { Some(b',') => {},
                        Some(b']') => break, _ => return Err("users json: ]".into()) } } }
            Some(b't') => self.literal("true")?,
            Some(b'f') => self.literal("false")?,
            Some(b'n') => self.literal("null")?,
            Some(_) => { self.number()?; }
            None => return Err("users json: eof".into()),
        }
        Ok(())
    }
    fn number(&mut self) -> Result<f64, String> {
        self.ws(); let mut t = String::new();
        while matches!(self.peek(), Some(c) if c.is_ascii_digit()
            || matches!(c, b'-'|b'+'|b'.'|b'e'|b'E')) {
            t.push(self.next().unwrap() as char); }
        t.parse::<f64>().map_err(|_| "users json: number".to_string())
    }
    fn boolean(&mut self) -> Result<bool, String> {
        self.ws();
        match self.peek() { Some(b't') => { self.literal("true")?; Ok(true) }
            Some(b'f') => { self.literal("false")?; Ok(false) }
            _ => { self.skip(0)?; Ok(false) } }
    }
    fn user(&mut self, arena: &mut String, uuids: &mut Vec<Box<str>>,
            raw: &mut RawTokens, idx: u32) -> Result<UserRec, String> {
        self.expect(b'{')?;
        let mut u = UserRec { token: [0;32], volume_gb: 0.0,
            used_bytes: 0.0, up_bytes: 0.0, down_bytes: 0.0,
            name_off: arena.len() as u32, expiry_unix: 0, name_len: 0, flags: 0 };
        let mut uuid: Box<str> = "".into();
        self.ws();
        if self.peek() == Some(b'}') { self.next(); uuids.push(uuid); return Ok(u); }
        loop {
            let k = self.string()?; self.expect(b':')?;
            match k.as_str() {
                "name" => { let n = self.string()?;
                    if n.len() > u16::MAX as usize { return Err("users json: name too long".into()); }
                    u.name_off = arena.len() as u32; u.name_len = n.len() as u16;
                    arena.push_str(&n); }
                "uuid" => uuid = self.string()?.into_boxed_str(),
                "token_sha256" => { let t = self.string()?;
                    u.flags |= 2;
                    match hex32(&t) { Some(h) => u.token = h,
                        None => raw.push((idx, t.into_boxed_str())) } }
                "volume_gb" => u.volume_gb = self.number().unwrap_or(0.0),
                "used_bytes" => u.used_bytes = self.number().unwrap_or(0.0),
                "up_bytes" => u.up_bytes = self.number().unwrap_or(0.0),
                "down_bytes" => u.down_bytes = self.number().unwrap_or(0.0),
                "expiry_unix" => { let v = self.number().unwrap_or(0.0);
                    u.expiry_unix = if v <= 0.0 { 0 } else if v >= u32::MAX as f64 { u32::MAX } else { v as u32 }; }
                "disabled" => if self.boolean()? { u.flags |= 1; },
                _ => self.skip(0)?,
            }
            self.ws();
            match self.next() { Some(b',') => {}, Some(b'}') => break,
                _ => return Err("users json: user }".into()) }
        }
        uuids.push(uuid);
        Ok(u)
    }
}
type RawTokens = Vec<(u32, Box<str>)>;
type StreamedUsers = (Vec<UserRec>, String, RawTokens, Vec<Box<str>>);
fn stream_users(path: &Path) -> Result<(Vec<UserRec>, String, RawTokens), String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut sc = Scan { r: std::io::BufReader::with_capacity(65536, f),
        peeked: None };
    sc.expect(b'{')?;
    let mut users: Option<StreamedUsers> = None;
    sc.ws();
    if sc.peek() != Some(b'}') {
        loop {
            let k = sc.string()?; sc.expect(b':')?;
            if k == "users" {
                sc.expect(b'[')?;
                // Reserve from file size (~200B/user) capped: avoids
                // repeated doubling copies at 1M without over-alloc.
                let est = std::fs::metadata(path).map(|m| (m.len()/160) as usize)
                    .unwrap_or(0).min(2_000_000);
                let mut v = Vec::with_capacity(est);
                let mut arena = String::with_capacity(est.saturating_mul(8));
                let mut raw: RawTokens = Vec::new();
                let mut uuids: Vec<Box<str>> = Vec::with_capacity(est);
                sc.ws();
                if sc.peek() == Some(b']') { sc.next(); }
                else { loop { let i = v.len() as u32;
                    v.push(sc.user(&mut arena, &mut uuids, &mut raw, i)?); sc.ws();
                    match sc.next() { Some(b',') => {},
                        Some(b']') => break,
                        _ => return Err("users json: ]".into()) } } }
                users = Some((v, arena, raw, uuids));
            } else { sc.skip(0)?; }
            sc.ws();
            match sc.next() { Some(b',') => {}, Some(b'}') => break,
                _ => return Err("users json: top }".into()) }
        }
    }
    let (mut users, mut arena, raw, uuids) =
        users.ok_or("users file: missing users[] array")?;
    if users.iter().any(|u| u.name_len == 0) {
        return Err("users file: entry with empty name".into()); }
    // Exact duplicate check by sorting indices (no extra strings).
    let mut idx: Vec<u32> = (0..users.len() as u32).collect();
    idx.sort_unstable_by(|&a, &b| users[a as usize].name(&arena).cmp(users[b as usize].name(&arena)));
    if idx.windows(2).any(|w| users[w[0] as usize].name(&arena) == users[w[1] as usize].name(&arena)) {
        return Err("users file: duplicate user name".into()); }
    idx.retain(|&i| !uuids[i as usize].is_empty());
    idx.sort_unstable_by(|&a, &b| uuids[a as usize].cmp(&uuids[b as usize]));
    if idx.windows(2).any(|w| uuids[w[0] as usize] == uuids[w[1] as usize]) {
        return Err("users file: duplicate uuid".into()); }
    drop(uuids); // validation only; never retained in the cache
    users.shrink_to_fit(); arena.shrink_to_fit();
    Ok((users, arena, raw))
}
fn load_users_snap(root: &Path) -> Result<UsersSnap, String> {
    let path = users_path(root);
    let meta = std::fs::metadata(&path).ok();
    let (len, mtime) = meta.as_ref().map(|m| (m.len(),
        m.modified().unwrap_or(std::time::UNIX_EPOCH)))
        .unwrap_or((0, std::time::UNIX_EPOCH));
    if let Ok(g) = USERS_CACHE.lock() {
        if let Some(c) = g.as_ref() {
            if c.path == path && c.len == len && c.mtime == mtime {
                return Ok(c.snap.clone_snap());
            }
        }
    }
    let (recs, arena, raw) = if meta.is_none() {
        if let Some(q) = helpers::users_recovery_required(&path) {
            return Err(format!("users file missing but quarantined corrupt copy exists at {} — recovery required, refusing to start empty", q.display()));
        }
        (Vec::new(), String::new(), Vec::new())
    } else {
        match stream_users(&path) {
            Ok(u) => u,
            Err(e) => {
                let q = path.with_extension(format!("json.corrupt.{}",
                    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs()).unwrap_or(0)));
                let _ = std::fs::rename(&path, &q);
                return Err(format!("users file corrupt ({e}); quarantined to {}", q.display()));
            }
        }
    };
    let raw_idx: std::collections::HashSet<u32> = raw.iter().map(|(i, _)| *i).collect();
    let mut by_token: Vec<u32> = recs.iter().enumerate()
        .filter(|(i, u)| u.has_token() && !raw_idx.contains(&(*i as u32)))
        .map(|(i, _)| i as u32).collect();
    by_token.sort_unstable_by(|&a, &b| recs[a as usize].token.cmp(&recs[b as usize].token));
    by_token.shrink_to_fit();
    let by_token_raw: HashMap<Box<str>, u32> =
        raw.into_iter().map(|(i, t)| (t, i)).collect();
    let snap = UsersSnap { recs: Arc::new(recs), names: Arc::from(arena),
        by_token: Arc::new(by_token), by_token_raw: Arc::new(by_token_raw) };
    if let Ok(mut g) = USERS_CACHE.lock() {
        *g = Some(UsersCache { path, len, mtime, snap: snap.clone_snap() });
    }
    Ok(snap)
}
fn rec_public(u: &UserRec, arena: &str) -> helpers::J {
    helpers::obj(vec![
        ("name", helpers::J::s(u.name(arena))),
        ("volume_gb", helpers::J::Num(u.volume_gb)),
        ("used_bytes", helpers::J::Num(u.used_bytes)),
        ("up_bytes", helpers::J::Num(u.up_bytes)),
        ("down_bytes", helpers::J::Num(u.down_bytes)),
        ("expiry_unix", helpers::J::Num(u.expiry_unix as f64)),
        ("disabled", helpers::J::Bool(u.disabled())),
    ])
}
/// Corrupt user storage must never be silently treated as "no users"
/// (the next store would erase every account). On parse failure the
/// file is quarantined aside and an error is returned.
pub(crate) fn load_users_checked(root: &Path) -> Result<Vec<helpers::J>, String> {
    let path = users_path(root);
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Persistent recovery state: a quarantined corrupt file
            // means the DB existed and broke — never fresh-empty.
            if let Some(q) = helpers::users_recovery_required(&path) {
                return Err(format!(
                    "users file missing but quarantined corrupt copy exists at {} — recovery required, refusing to start empty",
                    q.display()));
            }
            return Ok(Vec::new());
        }
        Err(e) => return Err(format!("users file unreadable: {e}")),
    };
    match helpers::parse_users_json(&text) {
        Ok(u) => Ok(u),
        Err(_) => {
            let q = path.with_extension(format!("json.corrupt.{}",
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs()).unwrap_or(0)));
            let _ = std::fs::rename(&path, &q);
            Err(format!("users file corrupt; quarantined to {}", q.display()))
        }
    }
}
fn store_users(root: &Path, users: &[helpers::J]) -> Result<(), String> {
    let path = users_path(root);
    if let Some(dir) = path.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    // Streaming write: never clone/render the whole DB in memory.
    let tmp = path.with_extension(format!("json.tmp.{}-{}", std::process::id(), crypto::token_urlsafe(6)));
    {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
        let f = opts.open(&tmp).map_err(|e| e.to_string())?;
        let mut w = std::io::BufWriter::with_capacity(65536, f);
        let staged = (|| -> Result<(), String> {
            w.write_all(b"{\"users\":[ ").map_err(|e| e.to_string())?;
            for (i, u) in users.iter().enumerate() {
                if i > 0 { w.write_all(b",").map_err(|e| e.to_string())?; }
                w.write_all(u.render().as_bytes()).map_err(|e| e.to_string())?;
            }
            w.write_all(b"]}").map_err(|e| e.to_string())?;
            w.flush().map_err(|e| e.to_string())
        })();
        if let Err(e) = staged { let _ = std::fs::remove_file(&tmp); return Err(e); }
    }
    std::fs::rename(&tmp, &path).map_err(|e| { let _ = std::fs::remove_file(&tmp); e.to_string() })?;
    if let Ok(mut g) = USERS_CACHE.lock() { *g = None; }
    Ok(())
}
pub(crate) fn user_public(u: &helpers::J) -> helpers::J {
    let mut out = helpers::obj(vec![
        ("name", u.get("name").cloned().unwrap_or(helpers::J::Null)),
        ("volume_gb", u.get("volume_gb").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("used_bytes", u.get("used_bytes").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("up_bytes", u.get("up_bytes").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("down_bytes", u.get("down_bytes").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("expiry_unix", u.get("expiry_unix").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("disabled", u.get("disabled").cloned().unwrap_or(helpers::J::Bool(false))),
        ("uuid", u.get("uuid").cloned().unwrap_or(helpers::J::s(""))),
        ("last_seen_unix", u.get("last_seen_unix").cloned().unwrap_or(helpers::J::Num(0.0))),
        ("outbound_id", u.get("outbound_id").cloned().unwrap_or(helpers::J::s(""))),
        ("sub_enabled", u.get("sub_enabled").cloned().unwrap_or(helpers::J::Bool(true))),
        ("sub_outbounds", u.get("sub_outbounds").cloned()
            .unwrap_or(helpers::J::Arr(Vec::new()))),
    ]);
    // GrandRescue: a rescued user sees honestly that they are on the
    // backup server (and which primary they came from).
    if u.get("rescued").map(|v| v.as_bool()).unwrap_or(false) {
        out.set("rescued", helpers::J::Bool(true));
        out.set("rescue_from",
            u.get("rescue_from").cloned().unwrap_or(helpers::J::s("")));
    }
    out
}
/// Canonical UUID (8-4-4-4-12 hex), normalized to lowercase.
fn valid_uuid(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_lowercase();
    let parts: Vec<&str> = s.split('-').collect();
    if parts.len() != 5 { return None; }
    let lens = [8usize, 4, 4, 4, 12];
    if parts.iter().zip(lens).any(|(p, l)|
        p.len() != l || !p.chars().all(|c| c.is_ascii_hexdigit())) { return None; }
    Some(s)
}
/// Resolve the requested UUID for create/edit: empty = random,
/// invalid = clear error, duplicate (panel or manual sing-box user,
/// other than `except_name`) = rejected.
fn resolve_uuid(root: &Path, users: &[helpers::J], except_name: &str,
                requested: &str) -> Result<String, (u16, String)> {
    let err = |m: String| (400u16, m);
    if requested.trim().is_empty() { return Ok(crypto::uuid4()); }
    let uuid = valid_uuid(requested)
        .ok_or_else(|| err("uuid must be canonical 8-4-4-4-12 hex".into()))?;
    if users.iter().any(|u| u.get("name").map(|v| v.as_str()) != Some(except_name)
        && u.get("uuid").map(|v| v.as_str().to_ascii_lowercase()) == Some(uuid.clone())) {
        return Err(err("uuid already used by another panel user".into()));
    }
    if sandbox::inbound_uuids(root).iter().any(|(n, u)|
        n != except_name && u.to_ascii_lowercase() == uuid) {
        return Err(err("uuid already used by a manual sing-box user".into()));
    }
    Ok(uuid)
}
pub(crate) fn user_expired(u: &helpers::J) -> bool {
    let exp = u.get("expiry_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
    exp > 0 && exp < std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
fn user_by_token(root: &Path, tok: &str) -> Option<helpers::J> {
    // Local users first; GrandRescue rescued users only while the
    // backup's failover is active (rescue.rs enforces caps/consent).
    local_user_by_token(root, tok).or_else(|| rescue::rescued_user(root, tok))
}
fn local_user_by_token(root: &Path, tok: &str) -> Option<helpers::J> {
    if tok.is_empty() { return None; }
    let hash = crypto::sha256_hex(tok.as_bytes());
    if storage::mode(&users_path(root)) == storage::Mode::Sqlite {
        let conn = storage::Conn::open(&storage::db_path(&users_path(root))).ok()?;
        let u = conn.by_token_hash(&hash).ok()??;
        return Some(u).filter(|u| {
            !u.get("disabled").map(|v| v.as_bool()).unwrap_or(false)
            && !user_expired(u)
            && { let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
                 cap <= 0.0 || u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0)
                     < cap * 1073741824.0 } });
    }
    let snap = load_users_snap(root).ok()?;
    let idx = hex32(&hash).and_then(|h| snap.find_token(&h))
        .or_else(|| snap.by_token_raw.get(hash.as_str()).copied())?;
    let u = &snap.recs[idx as usize];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if u.disabled() || (u.expiry_unix > 0 && (u.expiry_unix as u64) < now)
        || (u.volume_gb > 0.0 && u.used_bytes >= u.volume_gb * 1073741824.0) {
        return None;
    }
    Some(rec_public(u, &snap.names))
}

/// Dual-purpose subscription link: GET /sub/<token>.
/// Browser (Accept: text/html) -> redirect to the subscription page
/// with the token in the fragment. App (Hiddify/v2rayNG/...) -> raw
/// base64 config links. The old copy button copied
/// subscription.html#token=... which apps fetched as an HTML page
/// ("unable to determine config format") because the fragment never
/// reaches the server.
fn sub_user(root: &Path, tok: &str) -> Option<helpers::J> {
    if tok.is_empty() || tok.len() > 128 { return None; }
    let hash = crypto::sha256_hex(tok.as_bytes());
    let u = if storage::mode(&users_path(root)) == storage::Mode::Sqlite {
        storage::Conn::open(&storage::db_path(&users_path(root))).ok()?
            .by_token_hash(&hash).ok()??
    } else {
        load_users_checked(root).ok()?.into_iter()
            .find(|u| u.get("token_sha256").map(|v| v.as_str()) == Some(hash.as_str()))?
    };
    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false)
        || u.get("sub_enabled").map(|v| !v.as_bool()).unwrap_or(false)
        || user_expired(&u)
        || (cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0) >= cap * 1073741824.0)
        || u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty() {
        return None;
    }
    Some(u)
}
pub(crate) fn sub_eligible(u: &helpers::J) -> bool {
    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    !(u.get("disabled").map(|v| v.as_bool()).unwrap_or(false)
        || u.get("sub_enabled").map(|v| !v.as_bool()).unwrap_or(false)
        || user_expired(u)
        || (cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64())
            .unwrap_or(0.0) >= cap * 1073741824.0)
        || u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty())
}
/// Canonical UUID path segment (8-4-4-4-12 hex), else None so
/// other single-segment paths keep their existing handling.
fn uuid_path_segment(path: &str) -> Option<String> {
    let seg = path.strip_prefix('/')?;
    if seg.contains('/') || seg.len() != 36 { return None; }
    let ok = seg.chars().enumerate().all(|(i, c)| match i {
        8 | 13 | 18 | 23 => c == '-',
        _ => c.is_ascii_hexdigit(),
    });
    ok.then(|| seg.to_ascii_lowercase())
}
/// GET /<uuid> subscription: same body/headers/eligibility as
/// /sub/<token>, credential is the user's UUID itself.
fn sub_user_by_uuid(root: &Path, uuid: &str) -> Option<helpers::J> {
    let u = if storage::mode(&users_path(root)) == storage::Mode::Sqlite {
        storage::Conn::open(&storage::db_path(&users_path(root))).ok()?
            .by_uuid(uuid).ok()??
    } else {
        load_users_checked(root).ok()?.into_iter()
            .find(|u| u.get("uuid").map(|v| v.as_str().to_ascii_lowercase())
                .as_deref() == Some(uuid))?
    };
    sub_eligible(&u).then_some(u)
}
fn sub_raw_body(root: &Path, u: &helpers::J, host: &str) -> String {
    sub_raw_body_fmt(root, u, host, "")
}
pub(crate) fn sub_raw_body_fmt(root: &Path, u: &helpers::J, host: &str, format: &str) -> String {
    // Sandbox: subscription = Reality link(s) honoring sub settings
    // (host/port/SNI/fingerprint/flow/remark/format/outbounds).
    if sandbox::enabled() {
        if let Some(body) = outbounds::sub_body(root, u, format) {
            return body;
        }
    }
    if let Some(link) = sandbox::reality_link(root, u) {
        return crypto::b64(format!("{link}\n").as_bytes());
    }
    let port: u16 = std::env::var("GAK_ENGINE_PORT").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(10443);
    let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
    let name = u.get("name").map(|v| v.as_str()).unwrap_or("user");
    let remark = helpers::percent_encode(&format!("Grandgetta-{name}"));
    let link = format!("vless://{uuid}@{host}:{port}?encryption=none&security=none&type=tcp#{remark}");
    crypto::b64(format!("{link}\n").as_bytes())
}
fn sub_host(req: &str) -> String {
    let raw = header(req, "host").unwrap_or("").trim();
    let host = if let Some(rest) = raw.strip_prefix('[') {
        rest.split(']').next().map(|h| format!("[{h}]")).unwrap_or_default()
    } else { raw.split(':').next().unwrap_or("").to_string() };
    let ok = !host.is_empty() && host.len() <= 255
        && host.chars().all(|c| c.is_alphanumeric() || "-.[]:".contains(c));
    if ok { host } else { "127.0.0.1".to_string() }
}
/// Per-user subscription/outbound controls: assigned outbound,
/// sub enable/disable, extra sub outbounds (alias links).
fn apply_user_sub_settings(u: &mut helpers::J, j: &helpers::J)
    -> Result<(), (u16, String)> {
    let err = |m: &str| (400u16, m.to_string());
    if let Some(v) = j.get("outbound_id") {
        u.set("outbound_id", helpers::J::s(v.as_str().trim()));
    }
    if let Some(v) = j.get("sub_enabled") {
        match v { helpers::J::Bool(b) => u.set("sub_enabled", helpers::J::Bool(*b)),
                  _ => return Err(err("sub_enabled must be a boolean")) }
    }
    if let Some(v) = j.get("sub_outbounds") {
        let mut ids: Vec<helpers::J> = Vec::new();
        for x in v.as_arr() {
            let id = x.as_str().trim();
            if !id.is_empty() && !ids.iter().any(|y| y.as_str() == id) {
                ids.push(helpers::J::s(id));
            }
        }
        // No small artificial cap (was 16): 512 is only a sanity
        // bound against pathological payloads.
        if ids.len() > 512 { return Err(err("max 512 sub outbounds")); }
        u.set("sub_outbounds", helpers::J::Arr(ids));
    }
    Ok(())
}

/// Shared user edit (panel + SSH API): expiry/traffic/enable/sub
/// controls. Only fields present in `j` change. `days` sets expiry
/// to now+days (0 = never expires); `expiry_unix` sets it directly;
/// `reset_used:true` zeroes used/up/down; `used_bytes` sets used.
fn apply_user_edit(u: &mut helpers::J, j: &helpers::J)
    -> Result<(), (u16, String)> {
    let err = |m: &str| (400u16, m.to_string());
    let num = |k: &str| -> Result<Option<f64>, (u16, String)> {
        match j.get(k) {
            None => Ok(None),
            Some(helpers::J::Num(n)) if n.is_finite() && *n >= 0.0 => Ok(Some(*n)),
            _ => Err(err("volume_gb/days/expiry_unix/used_bytes must be numbers >= 0")),
        }
    };
    if let Some(v) = num("volume_gb")? { u.set("volume_gb", helpers::J::Num(v)); }
    if let Some(v) = num("expiry_unix")? { u.set("expiry_unix", helpers::J::Num(v)); }
    if let Some(days) = num("days")? {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        u.set("expiry_unix", helpers::J::Num(if days > 0.0 {
            (now + (days * 86400.0) as u64) as f64 } else { 0.0 }));
    }
    if let Some(v) = num("used_bytes")? { u.set("used_bytes", helpers::J::Num(v)); }
    if matches!(j.get("reset_used"), Some(helpers::J::Bool(true))) {
        u.set("used_bytes", helpers::J::Num(0.0));
        u.set("up_bytes", helpers::J::Num(0.0));
        u.set("down_bytes", helpers::J::Num(0.0));
    }
    if let Some(v) = j.get("disabled") {
        match v { helpers::J::Bool(b) => {
                u.set("disabled", helpers::J::Bool(*b));
                u.set("engine_cut_pending", helpers::J::Bool(*b));
            } _ => return Err(err("disabled must be a boolean")) }
    }
    apply_user_sub_settings(u, j)
}
pub(crate) fn users_api(root: &Path, method: &str, path: &str, body: &str) -> Result<String, (u16, String)> {
    if storage::mode(&users_path(root)) == storage::Mode::Sqlite {
        return users_api_sqlite(root, method, path, body);
    }
    let _guard = USERS_LOCK.lock().unwrap();
    // Cross-process lock: engine-sync rewrites the same file.
    let _file_lock = helpers::lock_file_for(&users_path(root))
        .map_err(|e| (503u16, e))?;
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, q), None => (path, "") };
    if method == "GET" && path == "/api/users" && sandbox::enabled() {
        // Sandbox installs are small; serve full records so traffic
        // (up/down/last-seen), outbound assignment and sub controls
        // are visible. Large root installs keep the snapshot path.
        let users = load_users_checked(root).map_err(|e| (500u16, e))?;
        let page: Vec<_> = users.iter().map(user_public).collect();
        return Ok(helpers::obj(vec![
            ("users", helpers::J::Arr(page)),
            ("total", helpers::J::Num(users.len() as f64)),
            ("offset", helpers::J::Num(0.0)),
            ("limit", helpers::J::Num(users.len() as f64))]).render());
    }
    if method == "GET" && path == "/api/users" {
        let snap = load_users_snap(root).map_err(|e| (500u16, e))?;
        let qnum = |k: &str, d: usize| query.split('&').find_map(|kv| {
            kv.split_once('=').filter(|(a, _)| *a == k)
                .and_then(|(_, v)| v.parse::<usize>().ok()) }).unwrap_or(d);
        let total = snap.recs.len();
        let offset = qnum("offset", 0).min(total);
        let limit = qnum("limit", 1000).clamp(1, 10000);
        let end = (offset + limit).min(total);
        let page: Vec<_> = snap.recs[offset..end].iter().map(|u| rec_public(u, &snap.names)).collect();
        return Ok(helpers::obj(vec![
            ("users", helpers::J::Arr(page)),
            ("total", helpers::J::Num(total as f64)),
            ("offset", helpers::J::Num(offset as f64)),
            ("limit", helpers::J::Num(limit as f64))]).render());
    }
    let mut users = load_users_checked(root).map_err(|e| (500u16, e))?;
    let err = |m: &str| (400u16, m.to_string());
    if method == "GET" && path == "/api/users/uuid" {
        let name = query.split('&').find_map(|kv| kv.split_once('=')
            .filter(|(a, _)| *a == "name").map(|(_, v)| crypto::url_decode(v)))
            .unwrap_or_default();
        let u = users.iter().find(|u| u.get("name").map(|v| v.as_str()) == Some(&name))
            .ok_or_else(|| err("no such user"))?;
        return Ok(helpers::obj(vec![
            ("ok", helpers::J::Bool(true)), ("name", helpers::J::s(&name)),
            ("uuid", u.get("uuid").cloned().unwrap_or(helpers::J::s(""))),
            ("reality_link", helpers::J::s(
                &sandbox::reality_link(root, u).unwrap_or_default())),
        ]).render());
    }
    if method == "POST" && path == "/api/users/uuid" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let idx = users.iter().position(|u| u.get("name").map(|v| v.as_str()) == Some(&name))
            .ok_or_else(|| err("no such user"))?;
        let uuid = resolve_uuid(root, &users, &name,
            j.get("uuid").map(|v| v.as_str()).unwrap_or(""))?;
        users[idx].set("uuid", helpers::J::s(&uuid));
        store_users(root, &users).map_err(|e| (500, e))?;
        let link = sandbox::reality_link(root, &users[idx]).unwrap_or_default();
        return Ok(helpers::obj(vec![
            ("ok", helpers::J::Bool(true)), ("name", helpers::J::s(&name)),
            ("uuid", helpers::J::s(&uuid)), ("reality_link", helpers::J::s(&link)),
            ("note", helpers::J::s("uuid changed; the old link stops working")),
        ]).render());
    }
    if method == "POST" && path == "/api/users/edit" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let idx = users.iter().position(|u| u.get("name").map(|v| v.as_str()) == Some(&name))
            .ok_or_else(|| err("no such user"))?;
        if let Some(req) = j.get("uuid") {
            let uuid = resolve_uuid(root, &users, &name, req.as_str())?;
            users[idx].set("uuid", helpers::J::s(&uuid));
        }
        apply_user_edit(&mut users[idx], &j)?;
        store_users(root, &users).map_err(|e| (500, e))?;
        panel_log::info(root, "user", &format!("user '{name}' edited"));
        return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
            ("user", user_public(&users[idx]))]).render());
    }
    if method == "POST" && path == "/api/users/sub-settings" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let idx = users.iter().position(|u| u.get("name").map(|v| v.as_str()) == Some(&name))
            .ok_or_else(|| err("no such user"))?;
        apply_user_sub_settings(&mut users[idx], &j)?;
        store_users(root, &users).map_err(|e| (500, e))?;
        panel_log::info(root, "sub", &format!("user '{name}' sub/outbound settings updated"));
        return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
            ("user", user_public(&users[idx]))]).render());
    }
    match (method, path) {
        ("POST", "/api/users") => {
            let j = helpers::parse_json(body).map_err(|e| err(&e))?;
            let name = j.get("name").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
            if name.is_empty() || name.chars().count() > 64
                || name.contains(">>>")
                || name.chars().any(|c| c.is_control() || "<>\"'`".contains(c)) {
                return Err(err("name required (max 64 chars)"));
            }
            if users.iter().any(|u| u.get("name").map(|v| v.as_str()) == Some(&name)) {
                return Err(err("user already exists"));
            }
            let num = |k: &str| -> Result<f64, (u16, String)> {
                match j.get(k) {
                    None => Ok(0.0),
                    Some(helpers::J::Num(n)) if n.is_finite() && *n >= 0.0 && *n <= 1e6 => Ok(*n),
                    _ => Err(err("volume_gb/days must be numbers >= 0")),
                }
            };
            let volume_gb = num("volume_gb")?;
            let days = num("days")?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let token = crypto::token_urlsafe(24);
            let uuid = resolve_uuid(root, &users, &name,
                j.get("uuid").map(|v| v.as_str()).unwrap_or(""))?;
            let mut new_user = helpers::obj(vec![
                ("name", helpers::J::s(&name)),
                ("token_sha256", helpers::J::s(&crypto::sha256_hex(token.as_bytes()))),
                ("volume_gb", helpers::J::Num(volume_gb)),
                ("used_bytes", helpers::J::Num(0.0)),
                ("expiry_unix", helpers::J::Num(if days > 0.0 {
                    (now + (days * 86400.0) as u64) as f64 } else { 0.0 })),
                ("disabled", helpers::J::Bool(false)),
                ("uuid", helpers::J::s(&uuid)),
            ]);
            apply_user_sub_settings(&mut new_user, &j)?;
            if matches!(j.get("disabled"), Some(helpers::J::Bool(true))) {
                new_user.set("disabled", helpers::J::Bool(true));
            }
            users.push(new_user);
            store_users(root, &users).map_err(|e| (500, e))?;
            // Token shown exactly once, at creation.
            Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
                ("name", helpers::J::s(&name)), ("token", helpers::J::s(&token)),
                ("uuid", helpers::J::s(&uuid)),
                ("note", helpers::J::s("token shown once; store it now"))]).render())
        }
        ("POST", "/api/users/disable") | ("POST", "/api/users/delete")
        | ("POST", "/api/users/usage") | ("POST", "/api/users/sub-link") => {
            let j = helpers::parse_json(body).map_err(|e| err(&e))?;
            let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
            let idx = users.iter().position(|u| u.get("name").map(|v| v.as_str()) == Some(&name))
                .ok_or_else(|| err("no such user"))?;
            if path.ends_with("/sub-link") {
                // Only the token hash is stored, so a fresh link means
                // rotating the token: the old link stops working.
                let token = crypto::token_urlsafe(24);
                users[idx].set("token_sha256", helpers::J::s(&crypto::sha256_hex(token.as_bytes())));
                store_users(root, &users).map_err(|e| (500, e))?;
                return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
                    ("name", helpers::J::s(&name)),
                    ("sub_path", helpers::J::s(&format!("/sub/{token}"))),
                    ("uuid_sub_path", helpers::J::s(&format!("/{}",
                        users[idx].get("uuid").map(|v| v.as_str()).unwrap_or("")))),
                    ("note", helpers::J::s("new subscription link; the old link no longer works"))]).render());
            }
            if path.ends_with("/delete") {
                users.remove(idx);
                store_users(root, &users).map_err(|e| (500, e))?;
                return Ok("{\"ok\":true,\"deleted\":true}".into());
            }
            if path.ends_with("/disable") {
                let dis = match j.get("disabled") {
                    None => true,
                    Some(helpers::J::Bool(b)) => *b,
                    _ => return Err(err("disabled must be a boolean")),
                };
                users[idx].set("disabled", helpers::J::Bool(dis));
                // Manual disable also needs existing connections cut
                // (next engine-sync with a restart cmd); re-enable
                // cancels any pending cut.
                users[idx].set("engine_cut_pending", helpers::J::Bool(dis));
                store_users(root, &users).map_err(|e| (500, e))?;
                return Ok(format!("{{\"ok\":true,\"disabled\":{dis}}}"));
            }
            // usage: aggregate bytes only; cap enforced by disabling.
            let add = match j.get("add_bytes") {
                Some(helpers::J::Num(n)) if n.is_finite() && *n >= 0.0 => *n,
                _ => return Err(err("add_bytes must be a number >= 0")),
            };
            let used = users[idx].get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + add;
            users[idx].set("used_bytes", helpers::J::Num(used));
            let cap_gb = users[idx].get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
            let capped = cap_gb > 0.0 && used >= cap_gb * 1073741824.0;
            if capped { users[idx].set("disabled", helpers::J::Bool(true)); }
            let expired = user_expired(&users[idx]);
            store_users(root, &users).map_err(|e| (500, e))?;
            Ok(format!("{{\"ok\":true,\"used_bytes\":{used},\"cap_reached\":{capped},\"expired\":{expired}}}"))
        }
        _ => Err((404, "unknown users endpoint".into())),
    }
}

/// SQLite users API: same shapes as JSON mode, single-row writes,
/// no whole-file rewrite, no global lock (WAL + busy_timeout).
fn users_api_sqlite(root: &Path, method: &str, path: &str, body: &str) -> Result<String, (u16, String)> {
    let conn = storage::Conn::open(&storage::db_path(&users_path(root))).map_err(|e| (500u16, e))?;
    let (path, query) = match path.split_once('?') { Some((p, q)) => (p, q), None => (path, "") };
    let err = |m: &str| (400u16, m.to_string());
    if method == "GET" && path == "/api/users" {
        let qnum = |k: &str, d: usize| query.split('&').find_map(|kv| {
            kv.split_once('=').filter(|(a, _)| *a == k)
                .and_then(|(_, v)| v.parse::<usize>().ok()) }).unwrap_or(d);
        let total = conn.count().map_err(|e| (500, e))? as usize;
        let offset = qnum("offset", 0).min(total);
        let limit = qnum("limit", 1000).clamp(1, 10000);
        let page: Vec<_> = conn.page(offset, limit).map_err(|e| (500, e))?
            .iter().map(user_public).collect();
        return Ok(helpers::obj(vec![("users", helpers::J::Arr(page)),
            ("total", helpers::J::Num(total as f64)),
            ("offset", helpers::J::Num(offset as f64)),
            ("limit", helpers::J::Num(limit as f64))]).render());
    }
    if method == "GET" && path == "/api/users/uuid" {
        let name = query.split('&').find_map(|kv| kv.split_once('=')
            .filter(|(a, _)| *a == "name").map(|(_, v)| crypto::url_decode(v)))
            .unwrap_or_default();
        let u = conn.by_name(&name).map_err(|e| (500, e))?
            .ok_or_else(|| err("no such user"))?;
        return Ok(helpers::obj(vec![
            ("ok", helpers::J::Bool(true)), ("name", helpers::J::s(&name)),
            ("uuid", u.get("uuid").cloned().unwrap_or(helpers::J::s(""))),
            ("reality_link", helpers::J::s(
                &sandbox::reality_link(root, &u).unwrap_or_default())),
        ]).render());
    }
    if method == "POST" && path == "/api/users/uuid" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let mut u = conn.by_name(&name).map_err(|e| (500, e))?
            .ok_or_else(|| err("no such user"))?;
        let all = conn.all().map_err(|e| (500, e))?;
        let uuid = resolve_uuid(root, &all, &name,
            j.get("uuid").map(|v| v.as_str()).unwrap_or(""))?;
        if !conn.set_uuid(&name, &uuid).map_err(|e| (500, e))? {
            return Err(err("no such user"));
        }
        u.set("uuid", helpers::J::s(&uuid));
        let link = sandbox::reality_link(root, &u).unwrap_or_default();
        return Ok(helpers::obj(vec![
            ("ok", helpers::J::Bool(true)), ("name", helpers::J::s(&name)),
            ("uuid", helpers::J::s(&uuid)), ("reality_link", helpers::J::s(&link)),
            ("note", helpers::J::s("uuid changed; the old link stops working")),
        ]).render());
    }
    if method == "POST" && path == "/api/users/edit" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let mut u = conn.by_name(&name).map_err(|e| (500, e))?
            .ok_or_else(|| err("no such user"))?;
        if let Some(req) = j.get("uuid") {
            let all = conn.all().map_err(|e| (500, e))?;
            let uuid = resolve_uuid(root, &all, &name, req.as_str())?;
            u.set("uuid", helpers::J::s(&uuid));
        }
        apply_user_edit(&mut u, &j)?;
        if !conn.update_row(&u).map_err(|e| (500, e))? {
            return Err(err("no such user"));
        }
        panel_log::info(root, "user", &format!("user '{name}' edited"));
        return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
            ("user", user_public(&u))]).render());
    }
    if method == "POST" && path == "/api/users/sub-settings" {
        let j = helpers::parse_json(body).map_err(|e| err(&e))?;
        let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        let mut u = conn.by_name(&name).map_err(|e| (500, e))?
            .ok_or_else(|| err("no such user"))?;
        apply_user_sub_settings(&mut u, &j)?;
        let fields: Vec<(String, helpers::J)> = ["outbound_id", "sub_enabled", "sub_outbounds"]
            .iter().filter_map(|k| u.get(k).map(|v| (k.to_string(), v.clone()))).collect();
        if !conn.update_extra(&name, &fields).map_err(|e| (500, e))? {
            return Err(err("no such user"));
        }
        panel_log::info(root, "sub", &format!("user '{name}' sub/outbound settings updated"));
        return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
            ("user", user_public(&u))]).render());
    }
    match (method, path) {
        ("POST", "/api/users") => {
            let j = helpers::parse_json(body).map_err(|e| err(&e))?;
            let name = j.get("name").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
            if name.is_empty() || name.chars().count() > 64 || name.contains(">>>")
                || name.chars().any(|c| c.is_control() || "<>\"'`".contains(c)) {
                return Err(err("name required (max 64 chars)"));
            }
            if conn.by_name(&name).map_err(|e| (500, e))?.is_some() {
                return Err(err("user already exists"));
            }
            let num = |k: &str| -> Result<f64, (u16, String)> {
                match j.get(k) { None => Ok(0.0),
                    Some(helpers::J::Num(n)) if n.is_finite() && *n >= 0.0 && *n <= 1e6 => Ok(*n),
                    _ => Err(err("volume_gb/days must be numbers >= 0")) } };
            let volume_gb = num("volume_gb")?; let days = num("days")?;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs()).unwrap_or(0);
            let token = crypto::token_urlsafe(24);
            let all = conn.all().map_err(|e| (500, e))?;
            let uuid = resolve_uuid(root, &all, &name,
                j.get("uuid").map(|v| v.as_str()).unwrap_or(""))?;
            let mut new_user = helpers::obj(vec![
                ("name", helpers::J::s(&name)),
                ("token_sha256", helpers::J::s(&crypto::sha256_hex(token.as_bytes()))),
                ("volume_gb", helpers::J::Num(volume_gb)),
                ("used_bytes", helpers::J::Num(0.0)),
                ("expiry_unix", helpers::J::Num(if days > 0.0 { (now + (days * 86400.0) as u64) as f64 } else { 0.0 })),
                ("disabled", helpers::J::Bool(false)),
                ("uuid", helpers::J::s(&uuid)),
            ]);
            apply_user_sub_settings(&mut new_user, &j)?;
            if matches!(j.get("disabled"), Some(helpers::J::Bool(true))) {
                new_user.set("disabled", helpers::J::Bool(true));
            }
            conn.insert(&new_user).map_err(|e| (500, e))?;
            Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
                ("name", helpers::J::s(&name)), ("token", helpers::J::s(&token)),
                ("uuid", helpers::J::s(&uuid)),
                ("note", helpers::J::s("token shown once; store it now"))]).render())
        }
        ("POST", "/api/users/disable") | ("POST", "/api/users/delete")
        | ("POST", "/api/users/usage") | ("POST", "/api/users/sub-link") => {
            let j = helpers::parse_json(body).map_err(|e| err(&e))?;
            let name = j.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
            if path.ends_with("/sub-link") {
                let token = crypto::token_urlsafe(24);
                if !conn.set_token_hash(&name, &crypto::sha256_hex(token.as_bytes()))
                    .map_err(|e| (500, e))? { return Err(err("no such user")); }
                let uuid = conn.by_name(&name).ok().flatten()
                    .and_then(|u| u.get("uuid").map(|v| v.as_str().to_string()))
                    .unwrap_or_default();
                return Ok(helpers::obj(vec![("ok", helpers::J::Bool(true)),
                    ("name", helpers::J::s(&name)),
                    ("sub_path", helpers::J::s(&format!("/sub/{token}"))),
                    ("uuid_sub_path", helpers::J::s(&format!("/{uuid}"))),
                    ("note", helpers::J::s("new subscription link; the old link no longer works"))]).render());
            }
            if path.ends_with("/delete") {
                if !conn.delete(&name).map_err(|e| (500, e))? { return Err(err("no such user")); }
                return Ok("{\"ok\":true,\"deleted\":true}".into());
            }
            if path.ends_with("/disable") {
                let dis = match j.get("disabled") { None => true,
                    Some(helpers::J::Bool(b)) => *b,
                    _ => return Err(err("disabled must be a boolean")) };
                if !conn.set_disabled(&name, dis).map_err(|e| (500, e))? { return Err(err("no such user")); }
                return Ok(format!("{{\"ok\":true,\"disabled\":{dis}}}"));
            }
            let add = match j.get("add_bytes") {
                Some(helpers::J::Num(n)) if n.is_finite() && *n >= 0.0 => *n,
                _ => return Err(err("add_bytes must be a number >= 0")) };
            match conn.add_usage(&name, add).map_err(|e| (500, e))? {
                Some((used, capped, expired)) =>
                    Ok(format!("{{\"ok\":true,\"used_bytes\":{used},\"cap_reached\":{capped},\"expired\":{expired}}}")),
                None => Err(err("no such user")),
            }
        }
        _ => Err((404, "unknown users endpoint".into())),
    }
}
fn storage_cli(args: &[String]) -> i32 {
    let root = PathBuf::from(arg(args, "--root").unwrap_or("ui"));
    let json = arg(args, "--users-file").map(PathBuf::from).unwrap_or_else(|| users_path(&root));
    let run = |r: Result<String, String>| match r {
        Ok(out) => { println!("{out}"); 0 } Err(e) => { eprintln!("storage: {e}"); 1 } };
    match args.get(1).map(|s| s.as_str()) {
        Some("status") => { println!("{}", storage::status(&json)); 0 }
        Some("migrate") => run((|| {
            let users = match std::fs::read_to_string(&json) {
                Ok(t) => helpers::parse_users_json(&t)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(e.to_string()),
            };
            storage::migrate(&json, &users)
        })()),
        Some("rollback") => run(storage::rollback(&json)),
        Some("bench") => storage_bench(args),
        _ => { eprintln!("usage: grandgetta api help | storage status|migrate|rollback|bench [--users-file F] [--sizes 1000,10000,100000,1000000]"); 2 }
    }
}
/// Isolated synthetic benchmark: seeds SQLite directly (streaming
/// inserts, bounded RAM), measures auth lookup, page, single edit.
fn storage_bench(args: &[String]) -> i32 {
    let sizes: Vec<usize> = arg(args, "--sizes").unwrap_or("1000,10000,100000")
        .split(',').filter_map(|v| v.trim().parse().ok()).collect();
    for n in sizes {
        let dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(format!(".gg-bench-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        if std::fs::create_dir_all(&dir).is_err() { return 1; }
        let db = dir.join("users.db");
        let t0 = Instant::now();
        let conn = match storage::Conn::open(&db) { Ok(c) => c, Err(e) => { eprintln!("{e}"); return 1; } };
        if conn.exec("BEGIN").is_err() { return 1; }
        for i in 0..n {
            let u = helpers::obj(vec![("name", helpers::J::s(&format!("user{i}"))),
                ("token_sha256", helpers::J::s(&crypto::sha256_hex(format!("tok{i}").as_bytes()))),
                ("volume_gb", helpers::J::Num(100.0)), ("used_bytes", helpers::J::Num(0.0)),
                ("expiry_unix", helpers::J::Num(0.0)), ("disabled", helpers::J::Bool(false)),
                ("uuid", helpers::J::s(&format!("00000000-0000-4000-8000-{i:012}")))]);
            if conn.insert(&u).is_err() { return 1; }
        }
        if conn.exec("COMMIT").is_err() { return 1; }
        let seed_s = t0.elapsed().as_secs_f64();
        let hash = crypto::sha256_hex(format!("tok{}", n - 1).as_bytes());
        let t = Instant::now(); let mut hits = 0;
        for _ in 0..100 { if conn.by_token_hash(&hash).ok().flatten().is_some() { hits += 1; } }
        let auth_ms = t.elapsed().as_secs_f64() * 10.0;
        let t = Instant::now(); let page = conn.page(n.saturating_sub(100), 100).map(|p| p.len()).unwrap_or(0);
        let page_ms = t.elapsed().as_secs_f64() * 1000.0;
        let t = Instant::now(); let _ = conn.add_usage(&format!("user{}", n - 1), 1.0);
        let edit_ms = t.elapsed().as_secs_f64() * 1000.0;
        let rss_kb = std::fs::read_to_string("/proc/self/status").ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))).unwrap_or(0);
        let _ = conn.exec("PRAGMA wal_checkpoint(TRUNCATE)");
        let db_bytes = std::fs::metadata(&db).map(|m| m.len()).unwrap_or(0);
        println!("{{\"users\":{n},\"seed_s\":{seed_s:.2},\"auth_ms\":{auth_ms:.3},\"auth_hits\":{hits},\"page100_ms\":{page_ms:.3},\"page_rows\":{page},\"edit_ms\":{edit_ms:.3},\"db_bytes\":{db_bytes},\"rss_kb\":{rss_kb}}}");
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
    }
    0
}
/// GG-54/64: saving settings is NOT applying them. The response
/// states saved/applied/verified separately; applied stays false
/// until restart/reinstall, verified stays unknown until a real
/// engine check passes.
fn settings_saved_response(saved: usize, reset: bool) -> String {
    format!("{{\"ok\":true,\"saved\":{saved},\"reset\":{reset},\"file\":\"settings.env\",\"config_saved\":true,\"config_applied\":false,\"config_verified\":\"unknown\",\"restart_required\":true,\"note\":\"saved to settings.env only; NOT applied yet — core/install settings apply on restart or reinstall\"}}")
}
/// GG-54/64: a user edit is saved to users.json; engine config
/// regeneration only WRITES the config file — the running engine
/// has not reloaded it (panel edits never restart the engine),
/// so applied is "pending_engine_reload", never true, and
/// verified stays unknown until traffic/accounting prove it.
/// Sandbox sync result appended to a panel mutation response:
/// applied=true only when the merged config was written (and singbox
/// restarted if it changed); errors are reported, never hidden.
pub(crate) fn sandbox_sync_response(j: &str, sync: &Result<sandbox::Outcome, String>) -> String {
    // Strip exactly one closing brace (nested objects end in "}}").
    let base = j.strip_suffix('}').unwrap_or(j);
    match sync {
        Ok(o) => format!(
            "{base},\"config_saved\":true,\"config_written\":{},\"config_applied\":{},\"config_verified\":\"sing-box check\",\"sandbox_sync\":{}}}",
            o.changed, o.configured, o.json().render()),
        Err(e) => {
            let mut m = format!(
                "{base},\"config_saved\":true,\"config_written\":false,\"config_applied\":false,\"sandbox_sync_error\":\"");
            esc_into(&mut m, e);
            m.push_str("\"}");
            m
        }
    }
}
fn users_regen_response(j: &str, regen: &Result<bool, String>) -> String {
    let base = j.trim_end_matches('}');
    match regen {
        Ok(true) => format!("{base},\"config_saved\":true,\"config_written\":true,\"config_applied\":\"pending_engine_reload\",\"config_verified\":\"unknown\"}}"),
        Ok(false) => format!("{base},\"config_saved\":true,\"config_written\":false,\"config_applied\":\"not_configured\",\"config_verified\":\"unknown\"}}"),
        Err(e) => {
            let mut m = format!("{base},\"config_saved\":true,\"config_written\":false,\"config_applied\":false,\"config_verified\":\"unknown\",\"engine_error\":\"");
            esc_into(&mut m, e);
            m.push_str("\"}");
            m
        }
    }
}

// ---------- auto-backup scheduler ----------
// Runs inside `serve`: every minute it re-reads the live settings
// store (UI toggle applies without restart) and, when due, creates
// an ENCRYPTED backup via the same verified path as
// `grandgetta backup create --encrypt --keep N`. No passphrase in
// GAK_BACKUP_PASSPHRASE = no backup and never a plaintext fallback.
fn auto_backup_due(last_unix: Option<u64>, now_unix: u64, interval_hours: u64) -> bool {
    match last_unix {
        None => true,
        Some(last) => now_unix.saturating_sub(last) >= interval_hours.saturating_mul(3600),
    }
}
/// Idle-aware daily schedule: due backups defer while the server is
/// busy (1-min load per core above threshold) so compression never
/// fights user traffic — but never past interval + max_delay, after
/// which the backup runs regardless of load. First backup (no
/// previous) runs immediately. Unknown load = run (fail-open to
/// having a backup).
fn auto_backup_should_run(last_unix: Option<u64>, now_unix: u64, interval_hours: u64,
                          max_delay_hours: u64, load_per_core: Option<f64>,
                          idle_threshold: f64) -> bool {
    if !auto_backup_due(last_unix, now_unix, interval_hours) { return false; }
    let Some(last) = last_unix else { return true };
    let overdue = now_unix.saturating_sub(last)
        >= interval_hours.saturating_add(max_delay_hours).saturating_mul(3600);
    if overdue { return true; }
    match load_per_core {
        None => true,
        Some(l) => l <= idle_threshold,
    }
}
fn load_per_core() -> Option<f64> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    let load1: f64 = raw.split_whitespace().next()?.parse().ok()?;
    let cores = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1) as f64;
    Some(load1 / cores.max(1.0))
}
fn auto_backup_latest_unix(dir: &Path) -> Option<u64> {
    std::fs::read_dir(dir).ok()?.flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("gak-backup-")
            && e.file_name().to_string_lossy().ends_with(".enc"))
        .filter_map(|e| e.metadata().ok()?.modified().ok()?
            .duration_since(std::time::UNIX_EPOCH).ok().map(|d| d.as_secs()))
        .max()
}

fn auto_backup_latest_path(dir: &Path) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().map(|n| {
            let n = n.to_string_lossy();
            n.starts_with("gak-backup-") && n.ends_with(".enc")
        }).unwrap_or(false))
        .max_by_key(|p| p.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH))
}
fn curl_config_escape(v: &str) -> String { v.replace('\\', "\\\\").replace('"', "\\\"") }
fn run_curl(args: &[String], config: &str) -> Result<String, String> {
    use std::io::Write as _;
    let mut child = std::process::Command::new("curl")
        .args(["-fsS", "--max-time", "600", "-K", "-"]).args(args)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped()).spawn()
        .map_err(|e| format!("curl unavailable for backup upload: {e}"))?;
    child.stdin.take().unwrap().write_all(config.as_bytes())
        .map_err(|e| format!("curl config: {e}"))?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) }
    else { Err(format!("backup upload failed: {}", String::from_utf8_lossy(&out.stderr).trim())) }
}
fn env_secret(name: &str) -> Result<String, String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
        .ok_or_else(|| format!("{name} not set on server; encrypted backup kept locally, upload skipped"))
}
fn setting(name: &str) -> String { settings_store_get(name).unwrap_or_default().trim().to_string() }
fn url_encode(s: &str) -> String {
    s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' =>
            (b as char).to_string(),
        _ => format!("%{b:02X}"),
    }).collect()
}
fn utc_date_stamp(now: u64) -> (String, String) {
    // Reuse the backup stamp algorithm shape via civil conversion.
    let days = (now / 86400) as i64; let rem = now % 86400;
    let z = days + 719468; let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (format!("{y:04}{m:02}{d:02}"),
     format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60))
}
/// Upload an already-ENCRYPTED (.enc) archive to the user's own
/// destination. Plaintext is never uploaded: non-.enc is refused.
/// Credentials come from server env only, never panel settings.
fn auto_backup_upload(file: &Path) -> Result<String, String> {
    let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if !name.ends_with(".enc") { return Err("refusing to upload a non-encrypted backup".into()); }
    let dest = setting("GAK_AUTO_BACKUP_DESTINATION");
    let dest = if dest.is_empty() { "local".to_string() } else { dest.to_ascii_lowercase() };
    match dest.as_str() {
        "local" => Ok("local".into()),
        "webdav" => {
            let base = setting("GAK_AUTO_BACKUP_WEBDAV_URL");
            if !base.starts_with("https://") { return Err("WebDAV URL must start with https://".into()); }
            let user = setting("GAK_AUTO_BACKUP_WEBDAV_USER");
            let pass = env_secret("GAK_WEBDAV_PASSWORD")?;
            let url = format!("{}/{}", base.trim_end_matches('/'), url_encode(&name));
            let config = format!("user = \"{}:{}\"\n", curl_config_escape(&user), curl_config_escape(&pass));
            run_curl(&["-T".into(), file.to_string_lossy().into_owned(), url], &config)?;
            Ok("webdav".into())
        }
        "s3" => {
            let endpoint = setting("GAK_AUTO_BACKUP_S3_ENDPOINT");
            let bucket = setting("GAK_AUTO_BACKUP_S3_BUCKET");
            let region = { let r = setting("GAK_AUTO_BACKUP_S3_REGION");
                if r.is_empty() { "us-east-1".to_string() } else { r } };
            if !endpoint.starts_with("https://") || bucket.is_empty() {
                return Err("S3 needs an https:// endpoint and a bucket".into());
            }
            let access = env_secret("GAK_S3_ACCESS_KEY")?;
            let secret = env_secret("GAK_S3_SECRET_KEY")?;
            let prefix = setting("GAK_AUTO_BACKUP_S3_PREFIX").trim_matches('/').to_string();
            let key = if prefix.is_empty() { name.clone() } else { format!("{prefix}/{name}") };
            let host = endpoint.trim_start_matches("https://").trim_end_matches('/').to_string();
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs()).unwrap_or(0);
            let (date, amzdate) = utc_date_stamp(now);
            let (payload_hash, _) = helpers::sha256_file_hex(file, None)?;
            let canonical = format!("PUT\n/{}/{}\n\nhost:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n\nhost;x-amz-content-sha256;x-amz-date\n{}",
                url_encode(&bucket), url_encode(&key), host, payload_hash, amzdate, payload_hash);
            // Sign with the real timestamp, not midnight.
            let scope = format!("{date}/{region}/s3/aws4_request");
            let hex = |h: &str| -> Vec<u8> { (0..h.len() / 2)
                .filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect() };
            let to_sign = format!("AWS4-HMAC-SHA256\n{amzdate}\n{scope}\n{}",
                helpers::sha256_hex(canonical.as_bytes()));
            let k1 = hex(&helpers::hmac_sha256_hex(format!("AWS4{secret}").as_bytes(), date.as_bytes()));
            let k2 = hex(&helpers::hmac_sha256_hex(&k1, region.as_bytes()));
            let k3 = hex(&helpers::hmac_sha256_hex(&k2, b"s3"));
            let k4 = hex(&helpers::hmac_sha256_hex(&k3, b"aws4_request"));
            let signature = helpers::hmac_sha256_hex(&k4, to_sign.as_bytes());
            let auth = format!("AWS4-HMAC-SHA256 Credential={access}/{scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature={signature}");
            let url = format!("{}/{}/{}", endpoint.trim_end_matches('/'), url_encode(&bucket), url_encode(&key));
            let config = format!("header = \"Authorization: {}\"\nheader = \"x-amz-content-sha256: {}\"\nheader = \"x-amz-date: {}\"\n",
                curl_config_escape(&auth), payload_hash, amzdate);
            run_curl(&["-T".into(), file.to_string_lossy().into_owned(), url], &config)?;
            Ok("s3".into())
        }
        "drive" => {
            let client_id = env_secret("GAK_DRIVE_CLIENT_ID")?;
            let client_secret = env_secret("GAK_DRIVE_CLIENT_SECRET")?;
            let refresh = env_secret("GAK_DRIVE_REFRESH_TOKEN")?;
            let form = format!("client_id={}&client_secret={}&refresh_token={}&grant_type=refresh_token",
                url_encode(&client_id), url_encode(&client_secret), url_encode(&refresh));
            let token_json = run_curl(&["-X".into(), "POST".into(),
                "https://oauth2.googleapis.com/token".into()],
                &format!("data = \"{}\"\nheader = \"Content-Type: application/x-www-form-urlencoded\"\n",
                    curl_config_escape(&form)))?;
            let access = helpers::parse_json(&token_json).ok()
                .and_then(|j| j.get("access_token").map(|v| v.as_str().to_string()))
                .filter(|v| !v.is_empty())
                .ok_or("Google Drive token refresh failed; encrypted backup kept locally")?;
            let folder = setting("GAK_AUTO_BACKUP_DRIVE_FOLDER_ID");
            let metadata = if folder.is_empty() {
                format!("{{\"name\":\"{name}\"}}")
            } else {
                format!("{{\"name\":\"{name}\",\"parents\":[\"{folder}\"]}}")
            };
            let config = format!("header = \"Authorization: Bearer {}\"\n", curl_config_escape(&access));
            run_curl(&["-X".into(), "POST".into(),
                "-F".into(), format!("metadata={metadata};type=application/json;charset=UTF-8"),
                "-F".into(), format!("file=@{};type=application/octet-stream", file.display()),
                "https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart".into()],
                &config)?;
            Ok("drive".into())
        }
        other => Err(format!("unknown auto-backup destination: {other}")),
    }
}
fn auto_backup_upload_pending(dir: &Path) -> Result<bool, String> {
    let Some(latest) = auto_backup_latest_path(dir) else { return Ok(false) };
    let marker = dir.join(".last-uploaded");
    let done = std::fs::read_to_string(&marker).unwrap_or_default();
    let name = latest.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if done.trim() == name { return Ok(false); }
    let dest = auto_backup_upload(&latest)?;
    if dest != "local" {
        std::fs::write(&marker, &name).map_err(|e| e.to_string())?;
        eprintln!("auto-backup: encrypted backup uploaded to {dest}");
    }
    Ok(true)
}
fn auto_backup_once(root: &Path) -> Result<bool, String> {
    let toggles = resolve_env()?;
    if !matches!(get(&toggles, "auto_backup"), Some(Val::Bool(true))) { return Ok(false); }
    if std::env::var("GAK_BACKUP_PASSPHRASE").map(|v| v.is_empty()).unwrap_or(true) {
        return Err("GAK_BACKUP_PASSPHRASE not set; auto-backup skipped (no plaintext fallback)".into());
    }
    let interval: u64 = settings_store_get("GAK_AUTO_BACKUP_INTERVAL_HOURS")
        .and_then(|v| v.parse().ok()).filter(|n| (1..=8760).contains(n)).unwrap_or(24);
    let keep: u64 = settings_store_get("GAK_AUTO_BACKUP_KEEP")
        .and_then(|v| v.parse().ok()).filter(|n| (1..=365).contains(n)).unwrap_or(30);
    let retention_days: u64 = settings_store_get("GAK_AUTO_BACKUP_RETENTION_DAYS")
        .and_then(|v| v.parse().ok()).filter(|n| (1..=3650).contains(n)).unwrap_or(30);
    let compression = settings_store_get("GAK_AUTO_BACKUP_COMPRESSION")
        .filter(|v| matches!(v.trim(), "auto"|"zstd"|"xz"|"gzip"))
        .unwrap_or_else(|| "auto".into());
    let dir = settings_store_get("GAK_AUTO_BACKUP_DIR")
        .filter(|v| !v.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| root.parent().map(|d| d.join("gak-backups"))
            .unwrap_or_else(|| PathBuf::from("gak-backups")));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    let max_delay: u64 = settings_store_get("GAK_AUTO_BACKUP_MAX_DELAY_HOURS")
        .and_then(|v| v.parse().ok()).filter(|n| (0..=168).contains(n)).unwrap_or(6);
    let idle_load: f64 = settings_store_get("GAK_AUTO_BACKUP_IDLE_LOAD")
        .and_then(|v| v.parse().ok()).filter(|n: &f64| (0.0..=64.0).contains(n)).unwrap_or(1.0);
    if !auto_backup_should_run(auto_backup_latest_unix(&dir), now, interval,
                               max_delay, load_per_core(), idle_load) {
        // Not due yet, or due but server busy: defer to a quiet
        // moment (bounded by max_delay). Uploads still proceed.
        return auto_backup_upload_pending(&dir);
    }
    let mut args: Vec<String> = vec!["backup".into(), "create".into(), "--encrypt".into(),
        "--keep".into(), keep.to_string(), "--retention-days".into(), retention_days.to_string(),
        "--compression".into(), compression, "--out".into(), dir.to_string_lossy().into_owned(),
        "--include".into()];
    let mut includes: Vec<PathBuf> = vec![users_path(root), settings_path(root)];
    for p in ["/etc/x-ui", "/etc/gak-panel", "/etc/tor/torrc", "/etc/haproxy"] {
        includes.push(PathBuf::from(p));
    }
    if let Ok(home) = std::env::var("HOME") { includes.push(PathBuf::from(home).join(".gak-panel")); }
    let mut seen = std::collections::HashSet::new();
    for p in includes.into_iter().filter(|p| p.exists()) {
        if seen.insert(p.clone()) { args.push(p.to_string_lossy().into_owned()); }
    }
    if args.last().map(|a| a == "--include").unwrap_or(false) {
        return Err("auto-backup: no panel files found to back up".into());
    }
    match helpers::backup_run(&args) {
        0 => { auto_backup_upload_pending(&dir)?; Ok(true) }
        code => Err(format!("auto-backup failed (exit {code}); previous backups kept")),
    }
}
fn auto_backup_background(root: PathBuf) {
    let mut warned = String::new();
    loop {
        match auto_backup_once(&root) {
            Ok(true) => { warned.clear(); eprintln!("auto-backup: encrypted backup created"); }
            Ok(false) => {}
            Err(e) => if e != warned { eprintln!("{e}"); warned = e; },
        }
        std::thread::sleep(Duration::from_secs(60));
    }
}
fn serve(bind: &str, port: u16, root: PathBuf) -> std::io::Result<()> {
    let _ = START.get_or_init(Instant::now);
    let token = std::env::var("GAK_PANEL_TOKEN").unwrap_or_default();
    // Fail closed: a panel reachable from the network must have a login.
    // Loopback without a token stays allowed for local use / reverse proxy.
    if !is_loopback_bind(bind) && !token.is_empty() && token.len() < 16 {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            "GAK_PANEL_TOKEN is too short for a network-reachable panel (min 16 chars)"));
    }
    if !is_loopback_bind(bind) {
        eprintln!("WARNING: panel on {bind} speaks plain HTTP; tokens are visible on-path.                    Put it behind an HTTPS reverse proxy or bind 127.0.0.1.");
    }
    if !is_loopback_bind(bind) && token.is_empty() {
        return Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied,
            "refusing to serve the panel on a non-loopback address without login: \
             set GAK_PANEL_TOKEN (then send Authorization: Bearer <token>) or use --bind 127.0.0.1"));
    }
    if token.is_empty() {
        // F-01: loopback + no token trusts the Host header. Behind a
        // reverse proxy that rewrites Host to a loopback value this
        // is unauthenticated admin — warn loudly, every start.
        eprintln!("WARNING: no GAK_PANEL_TOKEN set — anyone who can reach this panel (including via a reverse proxy that rewrites Host to loopback) has full admin access. Set GAK_PANEL_TOKEN before exposing it in any way.");
    }
    load_settings_file(&root).map_err(|e| std::io::Error::new(
        std::io::ErrorKind::InvalidData, e))?;
    let listener = TcpListener::bind((bind, port))?;
    println!("Grandgetta panel (Rust) v{VERSION} on http://{bind}:{port} root={} auth={}",
        root.display(), if token.is_empty() { "off (loopback only)" } else { "token" });
    let token = Arc::new(token);
    let root = Arc::new(root);
    let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
    {   // GrandRescue health/sync loop; idle-cheap while off.
        let root = root.clone();
        std::thread::spawn(move || rescue::background((*root).clone()));
    }
    {   // Wake proxies + idle-sleep monitor for Tor/Psiphon.
        let root = root.clone();
        std::thread::spawn(move || outbounds::wake_background((*root).clone()));
    }
    {   // Sandbox expiry/cap enforcement; no-op unless GAK_SANDBOX=1.
        let root = root.clone();
        std::thread::spawn(move || sandbox::background((*root).clone()));
    }
    {   // Cloudflare Tunnel supervisor: autostart if enabled,
        // crash restart with backoff; idle-cheap while off.
        let root = root.clone();
        std::thread::spawn(move || cloudflared::background((*root).clone()));
    }
    {   // Auto-backup scheduler; idle-cheap while off / not due.
        let root = root.clone();
        std::thread::spawn(move || auto_backup_background((*root).clone()));
    }
    // Bounded queue + profile-sized pool: weak servers stay alive under load.
    let workers = std::env::var("GAK_WORKERS").ok().and_then(|v| v.parse::<usize>().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get().min(4)).unwrap_or(2))
        .clamp(1, 8);
    // Explicit connection cap: queue beyond this sheds with 503 +
    // Retry-After instead of growing RAM/threads (backpressure).
    let queue_cap = std::env::var("GAK_QUEUE").ok().and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(128).clamp(8, 1024);
    metrics::WORKERS.store(workers as u64, std::sync::atomic::Ordering::Relaxed);
    metrics::QUEUE_CAP.store(queue_cap as u64, std::sync::atomic::Ordering::Relaxed);
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(queue_cap);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers { // fixed pool: no thread spawn / stack churn per request
        let (rx, root, cache, token) = (rx.clone(), root.clone(), cache.clone(), token.clone());
        std::thread::spawn(move || loop {
            let stream = { rx.lock().unwrap().recv() };
            match stream {
                Ok(mut s) => { let peer = s.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
                    metrics::begin(); let t0 = Instant::now();
                    let _ = handle(&mut s, &root, &cache, &token, &peer);
                    metrics::finish(t0.elapsed().as_micros() as u64); }
                Err(_) => break,
            }
        });
    }
    for s in listener.incoming().flatten() {
        {
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            if let Err(e) = tx.try_send(s) { // queue full: shed load, never grow RAM
                let mut s = match e { mpsc::TrySendError::Full(s) | mpsc::TrySendError::Disconnected(s) => s };
                metrics::shed();
                let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy");
            }
        }
    }
    Ok(())
}
fn cached(cache: &Cache, key: &str, path: &Path)
    -> Option<CachedAsset> {
    // Revalidate by mtime so a UI update is served without a panel restart.
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    if let Some((t, hit, gz, etag)) = cache.lock().unwrap().get(key) {
        if *t == mtime { return Some((hit.clone(), gz.clone(), etag.clone())); }
    }
    let bytes = std::fs::read(path).ok()?;
    // ETag from mtime+len: repeat visits revalidate with a 304 instead
    // of re-downloading the font-heavy CSS/JS.
    let stamp = mtime.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    let etag = format!("\"{stamp:x}-{:x}\"", bytes.len());
    // Compress once, cache forever (per mtime): text assets only.
    let gz = if bytes.len() > 1024
        && (key.ends_with(".css") || key.ends_with(".js") || key.ends_with(".html")) {
        let c = gzip(&bytes);
        (c.len() < bytes.len()).then(|| Arc::new(c))
    } else { None };
    let arc = Arc::new(bytes);
    let mut map = cache.lock().unwrap();
    if arc.len() <= 256 * 1024 && (map.len() < 24 || map.contains_key(key)) {
        map.insert(key.to_string(), (mtime, arc.clone(), gz.clone(), etag.clone()));
    }
    Some((arc, gz, etag))
}
fn handle(s: &mut TcpStream, root: &Path, cache: &Cache, token: &str, peer: &str) -> std::io::Result<()> {
    let mut raw: Vec<u8> = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(10);
    let (head_end, content_len) = loop {
        if Instant::now() > deadline { break (raw.len(), 0usize); } // slowloris bound
        let n = s.read(&mut buf)?;
        if n == 0 { break (raw.len(), 0usize); }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > 1048576 + 16384 { break (raw.len(), 0usize); }
        // Byte scan only: no lossy-UTF8 or lowercase allocation per read.
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = std::str::from_utf8(&raw[..pos]).unwrap_or("");
            let clen = header(head, "content-length")
                .and_then(|v| v.parse::<usize>().ok()).unwrap_or(0);
            if clen > 1048576 || raw.len() >= pos + 4 + clen { break (pos, clen); }
        }
    };
    let req_owned = String::from_utf8_lossy(&raw).into_owned();
    let req = req_owned.as_str();
    let body = req.get(head_end + 4..head_end + 4 + content_len).unwrap_or("");
    let method = req.split_whitespace().next().unwrap_or("GET");
    // Header/path/method limits before any routing.
    let reject: Option<(&str, &[u8])> =
        if head_end > 16384 { Some(("431 Request Header Fields Too Large", b"{\"error\":\"headers too large\"}")) }
        else if req.split_whitespace().nth(1).map(|p| p.len()).unwrap_or(0) > 2048 {
            Some(("414 URI Too Long", b"{\"error\":\"uri too long\"}")) }
        else if !matches!(method, "GET" | "HEAD" | "POST") {
            Some(("405 Method Not Allowed", b"{\"error\":\"method not allowed\"}")) }
        else if req.lines().skip(1).filter(|l| l.split(':').next()
            .map(|k| k.trim().eq_ignore_ascii_case("content-length")).unwrap_or(false)).count() > 1 {
            Some(("400 Bad Request", b"{\"error\":\"duplicate content-length\"}")) }
        else if content_len > if req.split_whitespace().nth(1)
            .map(|p| p.starts_with("/api/outbounds/import")).unwrap_or(false)
            { 1048576 } else { 65536 } {
            Some(("413 Payload Too Large", b"{\"error\":\"payload too large\"}")) }
        else { None };
    if let Some((code, msg)) = reject {
        let head = format!("HTTP/1.1 {code}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n", msg.len());
        s.write_all(head.as_bytes())?;
        s.write_all(msg)?;
        return Ok(());
    }
    if token.is_empty() && !host_allowed(req) {
        let msg = b"{\"error\":\"host not allowed\"}";
        let head = format!("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", msg.len());
        s.write_all(head.as_bytes())?;
        s.write_all(msg)?;
        return Ok(());
    }
    let head_only = method == "HEAD";
    let path = req.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/");
    // Everything except the health probe needs the token when one is set:
    // admin UI, system/toggles/configs15 APIs and static files alike.
    let mut extra_hdr = String::new(); // ETag / Content-Encoding for static UI
    let (code, ctype, body, cache_hdr): (&str, &str, Arc<Vec<u8>>, &str) =
        if method == "POST" && path == "/api/logout" {
        if let Some(t) = bearer_token(req) { revoke_session(&t); }
        ("200 OK", "application/json", Arc::new(b"{\"ok\":true}".to_vec()), "no-store")
    } else if method == "POST" && path == "/api/login" && login_blocked(peer) {
        ("429 Too Many Requests", "application/json",
         Arc::new(b"{\"error\":\"too many login attempts, retry in 5 minutes\"}".to_vec()), "no-store")
    } else if method == "POST" && path == "/api/login" {
        // Exchange the panel token (JSON body, CSRF-safe content type)
        // for a random per-session token. Wrong token = 401, no hint.
        let json_ct = json_content_type(req);
        if !json_ct {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else if token.is_empty() {
            ("200 OK", "application/json",
             Arc::new(b"{\"ok\":true,\"auth\":\"off (loopback only)\"}".to_vec()), "no-store")
        } else {
            let presented = helpers::parse_json(body).ok()
                .and_then(|j| j.get("token").map(|v| v.as_str().to_string()))
                .unwrap_or_default();
            if ct_eq(&presented, token) {
                login_succeeded(peer);
                let session = issue_session();
                ("200 OK", "application/json", Arc::new(format!(
                    "{{\"ok\":true,\"session_token\":\"{session}\",\"expires_in\":43200}}"
                ).into_bytes()), "no-store")
            } else {
                login_failed(peer);
                ("401 Unauthorized", "application/json",
                 Arc::new(b"{\"error\":\"unauthorized\"}".to_vec()), "no-store")
            }
        }
    } else if (method == "GET" || head_only)
        && (path.starts_with("/sub/") || uuid_path_segment(path).is_some()) {
        // Dual-purpose subscription link (see sub_user). Token in the
        // path is the credential apps need; browsers get redirected
        // to the page with the token moved into the fragment.
        let tok = path.trim_start_matches("/sub/");
        let uuid_seg = uuid_path_segment(path);
        let wants_html = uuid_seg.is_none() && header(req, "accept")
            .map(|a| a.contains("text/html")).unwrap_or(false);
        match match &uuid_seg {
            Some(u) => sub_user_by_uuid(root, u),
            None => sub_user(root, tok),
        } {
            Some(_) if wants_html => {
                extra_hdr = format!("Location: /subscription.html#token={tok}\r\n");
                ("302 Found", "text/html", Arc::new(b"redirecting".to_vec()), "no-store")
            }
            Some(u) => {
                let total = (u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0) * 1073741824.0) as u64;
                let used = u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let exp = u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let up = u.get("up_bytes").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let down = u.get("down_bytes").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
                let _ = used;
                extra_hdr = format!("Subscription-Userinfo: upload={up}; download={down}; total={total}; expire={exp}\r\nProfile-Title: Grandgetta\r\nProfile-Update-Interval: 12\r\n");
                let target = req.split_whitespace().nth(1).unwrap_or("");
                let fmt = target.split('?').nth(1).unwrap_or("")
                    .split('&').find_map(|kv| kv.split_once('=')
                        .filter(|(a, _)| *a == "format").map(|(_, v)| v.to_string()))
                    .unwrap_or_default();
                ("200 OK", "text/plain", Arc::new(sub_raw_body_fmt(root, &u, &sub_host(req), &fmt).into_bytes()), "no-store")
            }
            None if uuid_seg.is_some() => ("404 Not Found", "text/plain",
                Arc::new(b"not found".to_vec()), "no-store"),
            None => ("403 Forbidden", "text/plain",
                Arc::new(b"subscription invalid, expired, disabled or out of volume".to_vec()), "no-store"),
        }
    } else if !matches!(path, "/api/health" | "/" | "/admin" | "/panel.js" | "/session.js" | "/panel.css" | "/panel-v27.css" | "/preview.html" | "/subscription.html" | "/note.js" | "/ads.js" | "/qr.js" | "/sub.css" | "/api/note" | "/api/note/click" | "/api/note/report" | "/api/note/pic" | "/api/ads" | "/api/ads/click" | "/api/ads/report" | "/api/ads/pic" | "/api/rescue/pair" | "/api/rescue/sync" | "/api/rescue/ping" | "/api/rescue/revoke-peer")
        && !authorized(req, token)
        && !(matches!(path, "/api/configs15" | "/api/me")
             && bearer_token(req).and_then(|t| user_by_token(root, &t)).is_some()) {
        // Admin token/session = full access. A user token reaches only
        // its own usage (/api/me) and the public configs15 profile.
        ("401 Unauthorized", "application/json",
         Arc::new(b"{\"error\":\"unauthorized: send Authorization: Bearer <GAK_PANEL_TOKEN>\"}".to_vec()), "no-store")
    } else if path == "/api/me" {
        match bearer_token(req).and_then(|t| user_by_token(root, &t)) {
            Some(u) => ("200 OK", "application/json",
                Arc::new(user_public(&u).render().into_bytes()), "no-store"),
            None => ("401 Unauthorized", "application/json",
                Arc::new(b"{\"error\":\"unauthorized\"}".to_vec()), "no-store"),
        }
    } else if path == "/api/users" || path.starts_with("/api/users/") {
        let json_ct = json_content_type(req);
        if method == "POST" && !json_ct {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            match users_api(root, method, req.split_whitespace().nth(1).unwrap_or(path), body) {
                Ok(j) => {
                    // Saved != applied: if engine config regeneration
                    // fails, say so in the response instead of a bare
                    // ok:true (the edit IS saved; the engine just has
                    // not picked it up yet).
                    if method == "POST" {
                        let uname = helpers::parse_json(body).ok()
                            .and_then(|j| j.get("name").map(|v| v.as_str().to_string()))
                            .unwrap_or_default();
                        panel_log::info(root, "user",
                            &format!("POST {path} user='{uname}' ok"));
                    }
                    let j = if method == "POST" && sandbox::enabled() {
                        sandbox_sync_response(&j, &sandbox::sync(root))
                    } else if method == "POST" {
                        users_regen_response(&j, &traffic::regen_from_env(&users_path(root)))
                    } else { j };
                    ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store")
                }
                Err((code, e)) => {
                    let mut m = String::with_capacity(160);
                    m.push_str("{\"error\":\""); esc_into(&mut m, &e); m.push_str("\"}");
                    (if code == 404 { "404 Not Found" } else if code == 500 {
                        "500 Internal Server Error" } else if code == 503 {
                        "503 Service Unavailable" } else { "400 Bad Request" },
                     "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if path == "/api/outbounds" || path.starts_with("/api/outbounds/")
        || path == "/api/routes" || path.starts_with("/api/routes/")
        || path == "/api/inbounds" || path.starts_with("/api/inbounds/")
        || path == "/api/sub-settings" || path == "/api/logs"
        || path == "/api/services" || path.starts_with("/api/services/")
        || path == "/api/cloudflared"
        || path == "/api/traffic" {
        if method == "POST" && !json_content_type(req) {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            let target = req.split_whitespace().nth(1).unwrap_or(path);
            let query = target.split('?').nth(1).unwrap_or("");
            let result = if path == "/api/cloudflared" {
                cloudflared::api(root, method, body)
            } else if path.starts_with("/api/services") {
                services::api(root, method, path, body)
            } else if path.starts_with("/api/inbounds") {
                inbounds::api(root, method, path, body)
            } else if path.starts_with("/api/routes") {
                outbounds::routes_api(root, method, path, body)
            } else if path.starts_with("/api/outbounds") {
                outbounds::api(root, method, path, body)
            } else if path == "/api/sub-settings" {
                outbounds::sub_settings_api(root, method, body)
            } else if path == "/api/logs" {
                panel_log::api(root, query)
            } else {
                Ok(sandbox::traffic_status(root))
            };
            match result {
                Ok(j) => {
                    // No sync after service actions: sync would
                    // restart a singbox the operator just nuked.
                    let j = if method == "POST" && sandbox::enabled()
                        && path != "/api/logs"
                        && !path.starts_with("/api/services")
                        && path != "/api/cloudflared" {
                        sandbox_sync_response(&j, &sandbox::sync(root))
                    } else { j };
                    ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store")
                }
                Err((code, e)) => {
                    // Still sync: an activated-but-unhealthy outbound
                    // must fail closed in the running config.
                    if method == "POST" && sandbox::enabled()
                        && !path.starts_with("/api/services")
                        && path != "/api/cloudflared" {
                        let _ = sandbox::sync(root);
                    }
                    panel_log::error(root, "outbound", &format!("{method} {path}: {e}"));
                    let mut m = String::from("{\"error\":\"");
                    esc_into(&mut m, &e); m.push_str("\"}");
                    (if code == 404 { "404 Not Found" }
                     else if code == 409 { "409 Conflict" }
                     else if code == 502 { "502 Bad Gateway" }
                     else if code == 500 { "500 Internal Server Error" }
                     else { "400 Bad Request" },
                     "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if path == "/api/vpngate" || path.starts_with("/api/vpngate/")
        || path == "/api/proxy" || path.starts_with("/api/proxy/")
        || path == "/api/bridge" || path.starts_with("/api/bridge/") {
        if method == "POST" && !json_content_type(req) {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            match if path.starts_with("/api/bridge") {
                bridge::api(root, method, path, body)
            } else if path.starts_with("/api/proxy") {
                proxy::api(root, method, path, body)
            } else {
                vpngate::api(root, method, path, body)
            } {
                Ok(j) => {
                    let j = if method == "POST" && sandbox::enabled()
                        && !path.starts_with("/api/bridge/test") {
                        sandbox_sync_response(&j, &sandbox::sync(root))
                    } else { j };
                    ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store")
                }
                Err((code, e)) => {
                    let mut m = String::from("{\"error\":\"");
                    esc_into(&mut m, &e); m.push_str("\"}");
                    (if code == 404 { "404 Not Found" } else { "400 Bad Request" },
                     "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if path == "/api/note/pic" || path == "/api/ads/pic" {
        // Sponsor image, locally hosted by default (ads::pic):
        // visitors load it from this origin, never from the image
        // host, unless the admin explicitly opted into external.
        match ads::pic(root) {
            Ok((bytes, kind)) => ("200 OK", kind, Arc::new(bytes),
                "public, max-age=86400"),
            Err((code, e)) => {
                let mut m = String::from("{\"error\":\"");
                esc_into(&mut m, &e); m.push_str("\"}");
                (if code == 404 { "404 Not Found" } else { "502 Bad Gateway" },
                 "application/json", Arc::new(m.into_bytes()), "no-store")
            }
        }
    } else if path == "/api/ads" || path.starts_with("/api/ads/")
        || path == "/api/note" || path.starts_with("/api/note/") {
        // Neutral first-party names (/api/note, /note.js, gg-note-*
        // classes) so ad-blockers do not false-positive the owner's
        // clearly-labelled sponsor; /api/ads stays as an alias.
        // Owner ads: public read/click, admin config needs panel auth
        // (the auth gate above already 401s /api/ads/admin).
        if method == "POST" && !json_content_type(req) {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            let target = req.split_whitespace().nth(1).unwrap_or("");
            let query = target.split('?').nth(1).unwrap_or("");
            match ads::api(root, method, &path.replacen("/api/note", "/api/ads", 1), query, body, authorized(req, token)) {
                Ok(j) => ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store"),
                Err((code, e)) => {
                    let mut m = String::from("{\"error\":\"");
                    esc_into(&mut m, &e); m.push_str("\"}");
                    (if code == 404 { "404 Not Found" } else if code == 503 {
                        "503 Service Unavailable" } else if code == 500 {
                        "500 Internal Server Error" } else { "400 Bad Request" },
                     "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if path == "/api/rescue" || path.starts_with("/api/rescue/") {
        if method == "POST" && !json_content_type(req) {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            let ts = header(req, "x-gg-rescue-ts")
                .and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
            let nonce = header(req, "x-gg-rescue-nonce");
            let sig = header(req, "x-gg-rescue-sig");
            match rescue::api(root, method, path, body,
                              authorized(req, token), ts, nonce, sig) {
                Ok(j) => ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store"),
                Err((code, e)) => {
                    let mut m = String::from("{\"error\":\"");
                    esc_into(&mut m, &e); m.push_str("\"}");
                    (if code == 404 { "404 Not Found" }
                     else if code == 401 { "401 Unauthorized" }
                     else if code == 403 { "403 Forbidden" }
                     else if code == 502 { "502 Bad Gateway" }
                     else if code == 503 { "503 Service Unavailable" }
                     else if code == 500 { "500 Internal Server Error" }
                     else { "400 Bad Request" },
                     "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if method == "POST" && (path == "/api/settings" || path == "/api/settings/reset") {
        // JSON content-type required: blocks cross-site form CSRF on loopback.
        let json_ct = json_content_type(req);
        if !json_ct {
            ("415 Unsupported Media Type", "application/json",
             Arc::new(b"{\"error\":\"send Content-Type: application/json\"}".to_vec()), "no-store")
        } else {
            let result = if path == "/api/settings/reset" {
                reset_settings(root).map(|()| 0usize)
            } else { save_settings(root, body) };
            match result {
                Ok(n) => ("200 OK", "application/json", Arc::new(
                    settings_saved_response(n, path == "/api/settings/reset").into_bytes()), "no-store"),
                Err(e) => {
                    let mut m = String::with_capacity(160);
                    m.push_str("{\"error\":\""); esc_into(&mut m, &e); m.push_str("\"}");
                    ("400 Bad Request", "application/json", Arc::new(m.into_bytes()), "no-store")
                }
            }
        }
    } else if method != "GET" && !head_only {
        ("405 Method Not Allowed", "text/plain", Arc::new(b"method not allowed".to_vec()), "no-store")
    } else if path == "/api/settings" {
        match settings_json() {
            Ok(j) => ("200 OK", "application/json", Arc::new(j.into_bytes()), "no-store"),
            Err(e) => {
                let mut m = String::with_capacity(128);
                m.push_str("{\"error\":\""); esc_into(&mut m, &e); m.push_str("\"}");
                ("500 Internal Server Error", "application/json", Arc::new(m.into_bytes()), "no-store")
            }
        }
    } else if path == "/api/configs15" {
        // Owner ad in config names/remarks + subscription title,
        // only when the admin enabled those places (ads.rs).
        let mut profile = helpers::configs15_json();
        if let Some(helpers::J::Arr(configs)) = profile.get_mut("configs") {
            for c in configs.iter_mut() {
                let name = c.get("name_fa").map(|v| v.as_str().to_string()).unwrap_or_default();
                if !name.is_empty() {
                    c.set("name_fa", helpers::J::s(&ads::decorate_name(root, &name)));
                }
            }
        }
        if let Some(title) = ads::sub_title(root) {
            profile.set("sub_title_ad", helpers::J::s(&title));
        }
        ("200 OK", "application/json", Arc::new(profile.render().into_bytes()), "no-store")
    } else if path == "/api/carrier" {
        // Auto carrier detection from signals already at hand: ?asn= /
        // ?org= / ?ptr= or an X-Client-ASN header set by the reverse
        // proxy (e.g. Cloudflare Worker request.cf.asn). No third-party
        // IP lookup, nothing logged.
        let target = req.split_whitespace().nth(1).unwrap_or("");
        let query = target.split('?').nth(1).unwrap_or("");
        let q = |k: &str| query.split('&').find_map(|p| p.strip_prefix(k)
            .and_then(|v| v.strip_prefix('='))).map(|v| v.replace('+', " "));
        let hdr_asn = req.lines().find_map(|l| {
            let (k, v) = l.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("x-client-asn") { v.trim().parse::<u32>().ok() } else { None }
        });
        let asn = q("asn").and_then(|v| v.trim().trim_start_matches("AS").parse::<u32>().ok()).or(hdr_asn);
        let d = carrier::detect(asn, q("org").as_deref(), q("ptr").as_deref());
        ("200 OK", "application/json", Arc::new(carrier::detection_json(&d).into_bytes()), "no-store")
    } else if path == "/api/configs" {
        ("200 OK", "application/json", Arc::new(helpers::configs_json().render().into_bytes()), "no-store")
    } else if path == "/api/toggles" {
        match resolve_env() {
            Ok(t) => ("200 OK", "application/json", Arc::new(toggles_json(&t).into_bytes()), "no-store"),
            Err(e) => {
                let mut m = String::with_capacity(128);
                m.push_str("{\"error\":\""); esc_into(&mut m, &e); m.push_str("\"}");
                ("500 Internal Server Error", "application/json", Arc::new(m.into_bytes()), "no-store")
            }
        }
    } else if path == "/api/metrics" {
        let up = START.get().map(|t| t.elapsed().as_secs()).unwrap_or(0);
        ("200 OK", "application/json", Arc::new(metrics::json(up).into_bytes()), "no-store")
    } else if path == "/api/system" {
        ("200 OK", "application/json", Arc::new(system_json().into_bytes()), "no-store")
    } else if path == "/api/health" {
        // Public probe reveals nothing about the deployment; detail
        // (core/config/dns/version) requires admin auth.
        if authorized(req, token) {
            ("200 OK", "application/json", Arc::new(health_json().into_bytes()), "no-store")
        } else {
            ("200 OK", "application/json", Arc::new(PUBLIC_HEALTH_BODY.as_bytes().to_vec()), "no-store")
        }
    } else {
        let rel = if path == "/" || path == "/admin" { "preview.html" } else if path == "/ads.js" { "note.js" } else { path.trim_start_matches('/') };
        // This server serves Grandgetta's standalone dashboard and subscription UI.
        let (key, file) = if let Some(asset) = rel.strip_prefix("assets/") {
            (rel.to_string(), root.join("../assets").join(asset))
        } else {
            (rel.to_string(), root.join(rel))
        };
        if rel.contains("..") || rel.contains('\\') || rel.matches('/').count() > 1 {
            ("403 Forbidden", "text/plain", Arc::new(b"forbidden".to_vec()), "no-store")
        } else {
            match cached(cache, &key, &file) {
                Some((bytes, gz, etag)) => {
                    if header(req, "if-none-match") == Some(etag.as_str()) {
                        extra_hdr = format!("ETag: {etag}\r\n");
                        ("304 Not Modified", mime(rel), Arc::new(Vec::new()), "private, no-cache")
                    } else if let (Some(gz), true) = (gz,
                        header(req, "accept-encoding")
                            .map(|v| v.split(',').any(|p| p.trim().eq_ignore_ascii_case("gzip")))
                            .unwrap_or(false)) {
                        extra_hdr = format!("ETag: {etag}\r\nContent-Encoding: gzip\r\nVary: Accept-Encoding\r\n");
                        ("200 OK", mime(rel), gz, "private, no-cache")
                    } else {
                        extra_hdr = format!("ETag: {etag}\r\nVary: Accept-Encoding\r\n");
                        ("200 OK", mime(rel), bytes, "private, no-cache")
                    }
                }
                None => ("404 Not Found", "text/plain", Arc::new(b"not found".to_vec()), "no-store"),
            }
        }
    };
    let mut head = Vec::with_capacity(256);
    let charset = if ctype.starts_with("text/") || ctype == "application/json" { "; charset=utf-8" } else { "" };
    let _ = write!(head, "HTTP/1.1 {code}\r\nContent-Type: {ctype}{charset}\r\nContent-Length: {}\r\nCache-Control: {cache_hdr}\r\n{extra_hdr}X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; font-src 'self' data:; img-src 'self' data: https:; connect-src 'self'; frame-ancestors 'none'\r\nConnection: close\r\n\r\n", body.len());
    s.write_all(&head)?;
    if !head_only { s.write_all(&body)?; }
    Ok(())
}
fn mime(p: &str) -> &'static str {
    if p.ends_with(".html") { "text/html" } else if p.ends_with(".css") { "text/css" }
    else if p.ends_with(".js") { "text/javascript" } else if p.ends_with(".png") { "image/png" }
    else if p.ends_with(".webp") { "image/webp" } else if p.ends_with(".svg") { "image/svg+xml" }
    else if p.ends_with(".ico") { "image/x-icon" } else if p.ends_with(".json") { "application/json" }
    else { "text/plain" }
}

// ---------- CLI ----------
fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let code = match cmd {
        "version" | "--version" | "-V" => { println!("grandgetta {VERSION} (rust core)"); 0 }
        "update" => update::run(&args),
        "engine-sync" => traffic::run(&args),
        "storage" => storage_cli(&args),
        "service" => service::run(&args, serve),
        "carrier" => carrier::run(&args),
        "stealth" => stealth::run(&args),
        "ipv4-tunnel" => ipv4tunnel::run(&args),
        "ipv6-tunnel" => ipv6tunnel::run(&args),
        "settings" => {
            if let Err(e) = load_settings_file(Path::new("ui")) {
                eprintln!("error: {e}"); std::process::exit(1);
            }
            match settings_json() {
                Ok(j) => { println!("{j}"); 0 }
                Err(e) => { eprintln!("error: {e}"); 1 }
            }
        }
        "toggles" => match resolve_env() {
            Ok(t) => {
                let stdout = std::io::stdout();
                let mut out = std::io::BufWriter::new(stdout.lock());
                if args.iter().any(|a| a == "--json") { let _ = writeln!(out, "{}", toggles_json(&t)); }
                else { for (n, v) in &t { let _ = writeln!(out, "{n}={}", match v { Val::Bool(x) => if *x { "true" } else { "false" }, Val::Choice(x) => x }); } }
                0
            }
            Err(e) => { eprintln!("error: {e}"); 1 }
        }
        "intake" => {
            let budget = arg(&args, "--budget").map(|v| v.parse::<f64>());
            let users = arg(&args, "--users").map(|v| v.parse::<u32>());
            if matches!(budget, Some(Err(_))) || matches!(users, Some(Err(_))) {
                eprintln!("usage: grandgetta intake --budget <number> --users <count>"); 2
            } else {
            println!("{}", intake(
                budget.and_then(|v| v.ok()).unwrap_or(0.0),
                users.and_then(|v| v.ok()).unwrap_or(1),
                args.iter().any(|a| a == "--root"),
                args.iter().any(|a| a == "--domain"),
                arg(&args, "--goal").unwrap_or("personal")));
            0 }
        }
        "plan" => {
            let ultra = arg(&args, "--ultra").unwrap_or("off");
            if !["off", "tor", "two-server", "auto"].contains(&ultra) {
                eprintln!("usage: grandgetta plan [--privacy] [--ultra off|tor|two-server|auto]"); 2
            } else {
                println!("{}", plan(args.iter().any(|a| a == "--privacy"), ultra));
                0
            }
        }
        "cdn" => {
            let uuid = arg(&args, "--uuid").unwrap_or("");
            let host = arg(&args, "--host").unwrap_or("");
            let valid = |v: &str| !v.is_empty() && v.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
            if !valid(uuid) || !valid(host) { eprintln!("usage: grandgetta cdn --uuid U --host H (letters, digits, - . _ only)"); 2 }
            else {
                let stdout = std::io::stdout();
                let mut out = std::io::BufWriter::new(stdout.lock());
                for c in cdn_configs(uuid, host) { let _ = writeln!(out, "{c}"); }
                0
            }
        }
        "check" => {
            match args.get(1) {
                Some(t) if t.rsplit(':').next().and_then(|p| p.parse::<u16>().ok()).is_some() => {
                    let out = tcp_check(t);
                    let ok = out.contains("\"ok\":true");
                    println!("{out}");
                    if ok { 0 } else { 1 }
                }
                _ => { eprintln!("usage: grandgetta check host:port"); 2 }
            }
        }
        "api" => api_cli::run(&args),
        "sandbox-sync" => {
            // One-shot panel -> sing-box merge (installer / manual).
            let root = PathBuf::from(arg(&args, "--root").unwrap_or("ui"));
            std::env::set_var("GAK_SANDBOX", "1");
            match sandbox::sync(&root) {
                Ok(o) => { println!("{}", o.json().render()); 0 }
                Err(e) => { eprintln!("sandbox-sync: {e}"); 1 }
            }
        }
        "serve" => {
            let port: u16 = match arg(&args, "--port").map(|v| v.parse()) {
                Some(Ok(p)) => p, Some(Err(_)) => { eprintln!("usage: grandgetta serve [--bind IP] [--port 8787] [--root ui]"); std::process::exit(2); }
                None => 8787 };
            let bind = arg(&args, "--bind").unwrap_or("127.0.0.1");
            let root = PathBuf::from(arg(&args, "--root").unwrap_or("ui"));
            match serve(bind, port, root) { Ok(()) => 0, Err(e) => { eprintln!("serve: {e}"); 1 } }
        }
        other => match helpers::run(other, &args) {
            Some(code) => code,
            None => {
                let help = format!("Grandgetta v{VERSION} (Rust core)\ncommands: toggles [--json] | settings | intake | intake-full | smart | probe | free-server | exits | privacy | multilayer | ip-shield | plan | cdn | check | checker | gen | bootstrap [--plan] | agent | apply | backup | configs | configs15 | carrier detect|order|profiles | stealth [--domain D] | ipv4-tunnel [--engine auto|warp|jool|tayga] [--script|--json|--client] | ipv6-tunnel [--engine auto|warp|broker] [--script|--json|--client] | api help | storage status|migrate|rollback|bench [--users-file F] [--sizes 1000,10000] | engine-sync [--users-file F] [--xray-config F] [--singbox-config F] [--xray-bin B] [--api 127.0.0.1:10085] [--port N] [--no-query] | update [check|apply|auto on|off|status] | shared-hosting [--wsgi] | guard cap|rate|padding|sni|fingerprint|kill-switch|leak | fingerprint | serve [--bind IP] [--port N] [--root DIR] | service [--bind IP] [--port N] [--root DIR] (Windows Service) | version");
                if ["help", "--help", "-h"].contains(&other) { println!("{help}"); 0 }
                else { eprintln!("unknown command: {other}\n{help}"); 2 }
            }
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| map.get(k).cloned()
    }
    #[test] fn registry_has_43() { assert_eq!(REGISTRY.len(), 43); }
    #[test] fn auto_backup_schedule_due_logic() {
        assert!(auto_backup_due(None, 1_000, 24));
        assert!(!auto_backup_due(Some(1_000), 1_000 + 23 * 3600, 24));
        assert!(auto_backup_due(Some(1_000), 1_000 + 24 * 3600, 24));
        assert!(!auto_backup_due(Some(2_000), 1_000, 24));
    }
    #[test] fn auto_backup_idle_aware_defer_and_max_delay() {
        let day = 24 * 3600;
        // Due + idle -> run; due + busy -> defer.
        assert!(auto_backup_should_run(Some(0), day, 24, 6, Some(0.2), 1.0));
        assert!(!auto_backup_should_run(Some(0), day, 24, 6, Some(3.0), 1.0));
        // Busy but past max delay (24h + 6h) -> run regardless.
        assert!(auto_backup_should_run(Some(0), day + 6 * 3600, 24, 6, Some(9.0), 1.0));
        // Not due -> never run, even idle. First backup -> run.
        assert!(!auto_backup_should_run(Some(0), day - 60, 24, 6, Some(0.0), 1.0));
        assert!(auto_backup_should_run(None, 0, 24, 6, Some(9.0), 1.0));
        // Unknown load -> run when due.
        assert!(auto_backup_should_run(Some(0), day, 24, 6, None, 1.0));
    }
    #[test] fn auto_backup_upload_refuses_plaintext() {
        assert!(auto_backup_upload(Path::new("/tmp/gak-backup-x.tar.gz")).is_err());
        assert_eq!(utc_date_stamp(0), ("19700101".into(), "19700101T000000Z".into()));
        assert_eq!(url_encode("a b/c"), "a%20b/c");
    }
    #[test] fn settings_fields_complete_and_secret_free() {
        assert_eq!(FIELDS.len(), 46);
        for x in FIELDS {
            assert!(!x.env.contains("TOKEN") && !x.env.contains("PASS")
                && !x.env.contains("SECRET") && !x.env.contains("KEY"), "{}", x.env);
        }
    }
    #[test] fn settings_validation() {
        let port = FIELDS.iter().find(|x| x.name == "socks_port").unwrap();
        assert_eq!(validate_field(port, "1080").unwrap(), "1080");
        assert!(validate_field(port, "70000").is_err());
        assert!(validate_field(port, "abc").is_err());
        let cc = FIELDS.iter().find(|x| x.name == "tor_country").unwrap();
        assert_eq!(validate_field(cc, "TR").unwrap(), "tr");
        assert!(validate_field(cc, "turkey").is_err());
        let prof = FIELDS.iter().find(|x| x.name == "profile").unwrap();
        assert_eq!(validate_field(prof, "ultra-nano").unwrap(), "ultra-nano");
        assert!(validate_field(prof, "huge").is_err());
        let gb = FIELDS.iter().find(|x| x.name == "user_gb").unwrap();
        assert!(validate_field(gb, "-5").is_err());
        assert!(validate_field(gb, "NaN").is_err());
    }
    static SETTINGS_FILE_TEST_LOCK: Mutex<()> = Mutex::new(());
    #[test] fn flat_json_and_unknown_setting_rejected() {
        let _serial = SETTINGS_FILE_TEST_LOCK.lock().unwrap();
        let pairs = parse_flat_json("{\"privacy\":true,\"user_gb\":10,\"brand\":\"Gak\" }").unwrap();
        assert_eq!(pairs.len(), 3);
        assert!(parse_flat_json("not json").is_err());
        let dir = std::env::temp_dir().join("gak-settings-test");
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_SETTINGS_FILE", dir.join("settings.env"));
        assert!(save_settings(&root, "{\"panel_token\":\"x\"}").is_err());
        save_settings(&root, "{\"privacy\":true,\"user_gb\":10}").unwrap();
        save_settings(&root, "{\"brand\":\"Gak\"}").unwrap(); // partial save merges
        let text = std::fs::read_to_string(dir.join("settings.env")).unwrap();
        assert!(text.contains("GAK_PRIVACY='1'") && text.contains("GAK_USER_GB='10'")
            && text.contains("GAK_BRAND='Gak'"), "{text}");
        reset_settings(&root).unwrap();
        assert!(!dir.join("settings.env").exists());
        std::env::remove_var("GAK_SETTINGS_FILE");
    }
    #[test] fn gg59_save_reset_do_not_mutate_env() {
        let _serial = SETTINGS_FILE_TEST_LOCK.lock().unwrap();
        let dir = std::env::temp_dir().join("gak-gg59-test");
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_SETTINGS_FILE", dir.join("settings.env"));
        let env_before = std::env::var("GAK_BRAND").ok();
        save_settings(&root, "{\"brand\":\"StoreOnly\"}").unwrap();
        assert_eq!(std::env::var("GAK_BRAND").ok(), env_before,
            "GG-59: save must not mutate process env");
        assert!(settings_json().unwrap().contains("StoreOnly"));
        reset_settings(&root).unwrap();
        assert_eq!(std::env::var("GAK_BRAND").ok(), env_before,
            "GG-59: reset must not mutate process env");
        assert!(!settings_json().unwrap().contains("StoreOnly"));
        std::env::remove_var("GAK_SETTINGS_FILE");
    }
    #[test] fn privacy_children_follow() {
        let t = resolve(&env_of(&[("GAK_PRIVACY", "1")]), &HashMap::new()).unwrap();
        assert_eq!(get(&t, "block_http"), Some(&Val::Bool(true)));
        assert_eq!(get(&t, "proto_socks"), Some(&Val::Bool(false)));
    }
    #[test] fn child_can_turn_off() {
        let t = resolve(&env_of(&[("GAK_PRIVACY", "1"), ("GAK_BLOCK_HTTP", "0")]), &HashMap::new()).unwrap();
        assert_eq!(get(&t, "block_http"), Some(&Val::Bool(false)));
        assert_eq!(get(&t, "dns_encrypted_only"), Some(&Val::Bool(true)));
    }
    #[test] fn unknown_toggle_errors() {
        let mut o = HashMap::new(); o.insert("nope".into(), "1".into());
        assert!(resolve(&env_of(&[]), &o).is_err());
    }
    #[test] fn bad_choice_errors() {
        assert!(resolve(&env_of(&[("GAK_ULTRA", "mars")]), &HashMap::new()).is_err());
    }
    #[test] fn choice_case_insensitive() {
        let t = resolve(&env_of(&[("GAK_ULTRA", "TOR")]), &HashMap::new()).unwrap();
        assert_eq!(get(&t, "ultra"), Some(&Val::Choice("tor")));
    }
    #[test] fn intake_profiles() {
        assert!(intake(0.0, 5, true, false, "personal").contains("economic"));
        assert!(intake(0.0, 50, true, true, "selling").contains("selling"));
        assert!(intake(20.0, 5, true, true, "personal").contains("antifilter"));
    }
    #[test] fn cdn_hides_origin() {
        let c = cdn_configs("uuid-1", "cdn.example.com");
        assert_eq!(c.len(), 9);
        assert!(c.iter().all(|x| x.contains("cdn.example.com")));
    }
    #[test] fn cap_decisions() {
        assert_eq!(cap_decision(10.0, 100.0), "ok");
        assert_eq!(cap_decision(95.0, 100.0), "warn");
        assert_eq!(cap_decision(100.0, 100.0), "cut");
    }
    #[test] fn plan_fail_closed() {
        assert!(plan(true, "tor").contains("\"fail_closed\":true"));
        assert!(plan(false, "off").contains("\"fail_closed\":false"));
    }
    #[test] fn panel_auth_and_loopback() {
        // Per-session token: issued randomly, authorizes, panel token
        // itself is not the session token.
        let session = issue_session();
        assert!(session.len() >= 32 && session != "s3cret");
        assert!(authorized(&format!("GET / HTTP/1.1\r\nAuthorization: Bearer {session}\r\n"), "s3cret"));
        assert!(!session_valid("not-a-session"));
        assert!(is_loopback_bind("127.0.0.1") && is_loopback_bind("::1"));
        assert!(!is_loopback_bind("0.0.0.0") && !is_loopback_bind("::"));
        assert!(authorized("GET / HTTP/1.1\r\nAuthorization: Bearer s3cret\r\n", "s3cret"));
        assert!(authorized("GET / HTTP/1.1\r\nX-Grandgetta-Token: s3cret\r\n", "s3cret"));
        assert!(!authorized("GET / HTTP/1.1\r\nAuthorization: Bearer wrong\r\n", "s3cret"));
        assert!(!authorized("GET / HTTP/1.1\r\n", "s3cret"));
        assert!(authorized("GET / HTTP/1.1\r\n", "")); // loopback, no token set
    }
    #[test] fn toggles_json_valid_shape() {
        let t = resolve(&env_of(&[]), &HashMap::new()).unwrap();
        let j = toggles_json(&t);
        assert!(j.starts_with("{\"privacy\":false"));
        assert!(j.contains("\"ultra\":\"off\""));
        assert!(j.ends_with('}'));
    }
    #[test] fn users_cap_expiry_disable() {
        let dir = std::env::temp_dir().join(format!("gg-users-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let created = users_api(&root, "POST", "/api/users",
            "{\"name\":\"ali\",\"volume_gb\":0.000001,\"days\":30}").unwrap();
        assert!(created.contains("\"token\""));
        let tok = helpers::parse_json(&created).unwrap()
            .get("token").unwrap().as_str().to_string();
        assert!(user_by_token(&root, &tok).is_some());
        // 2 KB > ~1 KB cap -> cap reached + disabled.
        let usage = users_api(&root, "POST", "/api/users/usage",
            "{\"name\":\"ali\",\"add_bytes\":2048}").unwrap();
        assert!(usage.contains("\"cap_reached\":true"), "{usage}");
        assert!(user_by_token(&root, &tok).is_none(), "capped user must lose access");
        let list = users_api(&root, "GET", "/api/users", "").unwrap();
        assert!(!list.contains("token_sha256"), "hash must not leak: {list}");
        assert!(list.contains("\"total\":1"), "{list}");
        let page = users_api(&root, "GET", "/api/users?offset=1&limit=10", "").unwrap();
        assert!(page.contains("\"users\":[]"), "{page}");
        users_api(&root, "POST", "/api/users/delete", "{\"name\":\"ali\"}").unwrap();
        assert!(users_api(&root, "GET", "/api/users", "").unwrap().contains("\"users\":[]"));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn settings_concurrent_saves() {
        let dir = std::env::temp_dir().join(format!("gg-settings-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let mut handles = Vec::new();
        for i in 0..8 {
            let r = root.clone();
            handles.push(std::thread::spawn(move || {
                save_settings(&r, &format!("{{\"workers\":{}}}", (i % 8) + 1))
            }));
        }
        for h in handles { assert!(h.join().unwrap().is_ok()); }
        let text = std::fs::read_to_string(settings_path(&root)).unwrap();
        assert!(text.contains("GAK_WORKERS="), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn rebinding_and_csrf_guards() {
        assert!(host_allowed("GET / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n\r\n"));
        assert!(!host_allowed("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"));
        assert!(!host_allowed("GET / HTTP/1.1\r\n\r\n"));
        // DNS-rebinding bypasses: attacker domains that merely start
        // with a loopback-looking prefix must be rejected.
        assert!(!host_allowed("GET / HTTP/1.1\r\nHost: 127.evil.example\r\n\r\n"));
        assert!(!host_allowed("GET / HTTP/1.1\r\nHost: 127.0.0.1.evil.example:8787\r\n\r\n"));
        assert!(!host_allowed("GET / HTTP/1.1\r\nHost: 127.0.0.1:8787\r\nHost: evil.example\r\n\r\n"));
        assert!(host_allowed("GET / HTTP/1.1\r\nHost: 127.0.0.2:8787\r\n\r\n"));
        assert!(host_allowed("GET / HTTP/1.1\r\nHost: [::1]:8787\r\n\r\n"));
        assert!(!host_allowed("GET / HTTP/1.1\r\nHost: 127.0.0.999\r\n\r\n"));
        assert!(json_content_type("POST / HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\n\r\n{}"));
        // Safelisted text/plain smuggling the substring must fail.
        assert!(!json_content_type("POST / HTTP/1.1\r\nContent-Type: text/plain; x=application/json\r\n\r\n{}"));
        // Fake header inside the body must not count.
        assert!(!json_content_type("POST / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\nContent-Type: application/json"));
        assert!(bearer_token("GET / HTTP/1.1\r\n\r\nAuthorization: Bearer secret").is_none());
    }
    #[test] fn login_rate_limit_and_session_revoke() {
        let peer = "203.0.113.99";
        for _ in 0..10 { login_failed(peer); }
        assert!(login_blocked(peer));
        login_succeeded(peer);
        assert!(!login_blocked(peer));
        let tok = issue_session();
        assert!(session_valid(&tok));
        revoke_session(&tok);
        assert!(!session_valid(&tok));
    }

    #[test] fn users_pagination_and_token_index() {
        let dir = std::env::temp_dir().join(format!("gg-users-page-{}-{}",
            std::process::id(), crypto::token_urlsafe(4)));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let mut body = String::from("{\"users\":[");
        for i in 0..2500 {
            if i > 0 { body.push(','); }
            body.push_str(&format!("{{\"name\":\"u{i}\",\"token_sha256\":\"{}\",\"volume_gb\":0,\"used_bytes\":{i},\"expiry_unix\":0,\"disabled\":false,\"uuid\":\"uuid-{i}\",\"extra\":{{\"nested\":[1,2]}}}}",
                crypto::sha256_hex(format!("tok{i}").as_bytes())));
        }
        body.push_str("]}");
        std::fs::write(dir.join("users.json"), &body).unwrap();
        let page = users_api(&root, "GET", "/api/users?offset=2490&limit=5", "").unwrap();
        assert!(page.contains("\"total\":2500"), "{page}");
        assert!(page.contains("\"name\":\"u2494\"") && !page.contains("\"name\":\"u2495\""), "{page}");
        // Default page is bounded, never the whole DB.
        let def = users_api(&root, "GET", "/api/users", "").unwrap();
        assert!(def.contains("\"limit\":1000") && !def.contains("\"name\":\"u1500\""));
        // Sorted-index binary search finds the last user; wrong token does not.
        assert!(std::mem::size_of::<UserRec>() <= 80, "UserRec grew: {}", std::mem::size_of::<UserRec>());
        assert!(user_by_token(&root, "tok2499").is_some());
        assert!(user_by_token(&root, "tok9999").is_none());
        // External rewrite (engine-sync) invalidates by len/mtime.
        std::fs::write(dir.join("users.json"),
            "{\"users\":[{\"name\":\"solo\",\"token_sha256\":\"x\",\"uuid\":\"u1\"}]}").unwrap();
        let after = users_api(&root, "GET", "/api/users", "").unwrap();
        assert!(after.contains("\"total\":1") && after.contains("solo"), "{after}");
        // Duplicate names are rejected by the streaming loader.
        std::fs::write(dir.join("users.json"),
            "{\"users\":[{\"name\":\"a\"},{\"name\":\"a\"}]}").unwrap();
        assert!(load_users_snap(&root).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn corrupt_users_quarantined() {
        let dir = std::env::temp_dir().join(format!("gg-corrupt-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(users_path(&root), "not json").unwrap();
        assert!(load_users_checked(&root).is_err());
        assert!(!users_path(&root).exists(), "corrupt file quarantined");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn health_shape_honest() {
        let j = health_json();
        for k in ["\"panel\":\"running\"", "\"core\":", "\"config\":", "\"dns\":", "\"outbound_tcp\":",
                  "\"status\":", "\"engine_running\":", "\"accepting_connections\":\"unknown\"",
                  "\"real_traffic\":\"not_verified\"", "\"privacy_verified\":\"unknown\"",
                  "\"accounting_operational\":\"unknown\""] {
            assert!(j.contains(k), "missing {k} in {j}");
        }
        // No engine in the test environment must never read ok:true
        // merely because the panel process is alive.
        if j.contains("\"core\":\"not_running\"") {
            assert!(j.contains("\"ok\":false"), "dead engine reported healthy: {j}");
            assert!(j.contains("\"status\":\"unavailable\""), "{j}");
        }
    }
    #[test] fn structured_fields_validated_not_free_text() {
        // GG-62: domain / reality dest / prefixes are structured.
        let domain = FIELDS.iter().find(|x| x.name == "domain").unwrap();
        assert!(validate_field(domain, "panel.example.com").is_ok());
        assert!(validate_field(domain, "bad domain!").is_err());
        assert!(validate_field(domain, "a..b").is_err());
        let dest = FIELDS.iter().find(|x| x.name == "reality_dest").unwrap();
        assert!(validate_field(dest, "www.microsoft.com:443").is_ok());
        assert!(validate_field(dest, "www.microsoft.com").is_err());
        assert!(validate_field(dest, "www.microsoft.com:99999").is_err());
    }
    #[test] fn tcp_check_labels_tcp_only_scope() {
        // GG-50/63: ephemeral port (no fixed-port collision), and the
        // result must say TCP-only / tunnel not verified.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let out = tcp_check(&format!("127.0.0.1:{port}"));
        assert!(out.contains("\"ok\":true"), "{out}");
        assert!(out.contains("\"scope\":\"tcp_only\""), "{out}");
        assert!(out.contains("\"tunnel_verified\":false"), "{out}");
    }
    #[test] fn health_candidates_match_rootless_generation() {
        // GG-49: rootless generation writes etc/sing-box.json.
        let c = singbox_config_candidates("/home/u", None, None);
        assert_eq!(c[0], PathBuf::from("/home/u/.gak-panel/etc/sing-box.json"));
        let c = singbox_config_candidates("/home/u",
            None, Some("/x/engine.json".into()));
        assert_eq!(c[0], PathBuf::from("/x/engine.json"),
            "engine-sync env name must be honored by health too");
        let c = singbox_config_candidates("/home/u",
            Some("/x/health.json".into()), Some("/x/engine.json".into()));
        assert_eq!(c[0], PathBuf::from("/x/health.json"));
    }
    #[test] fn health_probe_never_blocks_behind_compute() {
        // GG-51: while one probe computes (slow external checks),
        // another returns immediately with the busy body.
        let cache: Mutex<Option<(Instant, String)>> = Mutex::new(None);
        let lock = Mutex::new(());
        let _held = lock.lock().unwrap();
        let t = Instant::now();
        let body = health_json_cached(&cache, &lock, HEALTH_BUSY_BODY,
            || panic!("must not compute while another probe holds the lock"));
        assert!(t.elapsed() < Duration::from_secs(1));
        assert!(body.contains("\"ok\":false"), "{body}");
        drop(_held);
        // Stale cache beats the busy body.
        *cache.lock().unwrap() = Some((Instant::now() - Duration::from_secs(60),
            "{\"ok\":true,\"stale\":true}".into()));
        let _held = lock.lock().unwrap();
        let body = health_json_cached(&cache, &lock, HEALTH_BUSY_BODY,
            || panic!("must not compute"));
        assert!(body.contains("stale"), "{body}");
    }
    #[test] fn public_health_never_claims_ok() {
        assert!(PUBLIC_HEALTH_BODY.contains("\"ok\":false"));
        assert!(PUBLIC_HEALTH_BODY.contains("\"status\":\"unknown\""));
    }
    #[test] fn saved_is_not_applied_in_responses() {
        let r = settings_saved_response(3, false);
        assert!(r.contains("\"config_saved\":true"), "{r}");
        assert!(r.contains("\"config_applied\":false"), "{r}");
        assert!(r.contains("\"config_verified\":\"unknown\""), "{r}");
        let u = users_regen_response("{\"ok\":true}", &Ok(true));
        assert!(u.contains("\"config_written\":true"), "{u}");
        assert!(u.contains("\"config_applied\":\"pending_engine_reload\""), "{u}");
        assert!(!u.contains("\"config_applied\":true"), "{u}");
        let u = users_regen_response("{\"ok\":true}", &Err("boom".into()));
        assert!(u.contains("\"config_applied\":false") && u.contains("boom"), "{u}");
    }
    #[test] fn reset_restores_original_env_plan() {
        // GG-61: admin's original env survives reset; panel-only
        // keys are removed.
        let mut originals: HashMap<String, Option<String>> = HashMap::new();
        originals.insert("GAK_BRAND".into(), Some("AdminBrand".into()));
        originals.insert("GAK_PRIVACY".into(), None);
        let plan = reset_env_plan(&originals);
        assert!(plan.contains(&("GAK_BRAND".to_string(), Some("AdminBrand".to_string()))));
        assert!(plan.contains(&("GAK_PRIVACY".to_string(), None)));
    }
    #[test] fn settings_load_malformed_is_error_not_defaults() {
        // GG-57: existing-but-broken settings file must error.
        let dir = std::env::temp_dir().join(format!("gg-load-test-{}-{}",
            std::process::id(), crypto::token_urlsafe(6)));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        // Missing file: fine.
        assert_eq!(load_settings_file_from(&dir.join("settings.env")).unwrap(), 0);
        std::fs::write(dir.join("settings.env"), "NOT A SETTING LINE\n").unwrap();
        assert!(load_settings_file_from(&dir.join("settings.env")).is_err());
        std::fs::write(dir.join("settings.env"), "GAK_WORKERS='99'\n").unwrap();
        assert!(load_settings_file_from(&dir.join("settings.env")).is_err(), "invalid saved value must error");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn user_uuid_settings() {
        let dir = std::env::temp_dir().join(format!("gg-uuid-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let created = users_api(&root, "POST", "/api/users",
            r#"{"name":"ali","volume_gb":50,"days":30,"uuid":"AAAAAAAA-1111-4111-8111-111111111111"}"#).unwrap();
        assert!(created.contains("aaaaaaaa-1111-4111-8111-111111111111"), "{created}");
        // duplicate + invalid rejected
        assert!(users_api(&root, "POST", "/api/users",
            r#"{"name":"bob","uuid":"aaaaaaaa-1111-4111-8111-111111111111"}"#).is_err());
        assert!(users_api(&root, "POST", "/api/users/uuid",
            r#"{"name":"ali","uuid":"not-a-uuid"}"#).is_err());
        // custom change + regenerate
        let changed = users_api(&root, "POST", "/api/users/uuid",
            r#"{"name":"ali","uuid":"BBBBBBBB-2222-4222-8222-222222222222"}"#).unwrap();
        assert!(changed.contains("bbbbbbbb-2222-4222-8222-222222222222"));
        let regen = users_api(&root, "POST", "/api/users/uuid",
            r#"{"name":"ali"}"#).unwrap();
        assert!(!regen.contains("bbbbbbbb-2222-4222-8222-222222222222"));
        let got = users_api(&root, "GET", "/api/users/uuid?name=ali", "").unwrap();
        assert!(got.contains("\"uuid\":\""));
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn serve_port_collision_is_explicit_error() {
        // GG-63: binding an occupied port fails loudly (ephemeral
        // port first, so the test itself never collides).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = std::env::temp_dir().join(format!("gg-serve-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let err = serve("127.0.0.1", port, root).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse, "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn settings_snapshot_never_mixed_old_new() {
        // GG-59/60: paired fields saved together must always be
        // read together (same token), never one old + one new.
        let dir = std::env::temp_dir().join(format!("gg-snap-test-{}-{}",
            std::process::id(), crypto::token_urlsafe(6)));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        save_settings(&root, "{\"site_name\":\"tok0\",\"support_id\":\"tok0\"}").unwrap();
        let r2 = root.clone();
        let writer = std::thread::spawn(move || {
            for i in 1..40 {
                save_settings(&r2, &format!(
                    "{{\"site_name\":\"tok{i}\",\"support_id\":\"tok{i}\"}}")).unwrap();
            }
        });
        for _ in 0..200 {
            let j = helpers::parse_json(&settings_json().unwrap()).unwrap();
            let fields = j.get("fields").unwrap();
            let a = fields.get("site_name").unwrap().as_str();
            let b = fields.get("support_id").unwrap().as_str();
            // A concurrent reset in another test may clear both
            // together; a mixed pair is the failure.
            assert_eq!(a, b, "mixed snapshot: site_name={a} support_id={b}");
        }
        writer.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn gzip_static_ui() {
        // Repetitive text (like panel.js) must shrink hard; header,
        // CRC32 and ISIZE trailer must be exact for browsers.
        let data = "grandgetta panel ".repeat(400).into_bytes();
        let gz = gzip(&data);
        assert_eq!(&gz[..3], &[0x1f, 0x8b, 8]);
        assert!(gz.len() < data.len() / 4, "{} vs {}", gz.len(), data.len());
        let n = gz.len();
        assert_eq!(u32::from_le_bytes(gz[n - 8..n - 4].try_into().unwrap()), crc32(&data));
        assert_eq!(u32::from_le_bytes(gz[n - 4..].try_into().unwrap()), data.len() as u32);
        // Incompressible-ish input still produces a valid frame.
        let rnd: Vec<u8> = (0..5000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
        assert_eq!(&gzip(&rnd)[..3], &[0x1f, 0x8b, 8]);
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926); // standard check value
    }
    #[test] fn header_lookup_case_insensitive() {
        let req = "GET / HTTP/1.1\r\nHost: x\r\nAccept-Encoding: br, GZIP\r\nIf-None-Match: \"abc\"\r\n\r\n";
        assert_eq!(header(req, "accept-encoding"), Some("br, GZIP"));
        assert_eq!(header(req, "if-none-match"), Some("\"abc\""));
        assert_eq!(header(req, "x-missing"), None);
    }
    #[test] fn health_status_layers() {
        assert_eq!(health_status("running", "valid", true, true), (true, "healthy"));
        assert_eq!(health_status("not_running", "valid", true, true), (false, "unavailable"));
        assert_eq!(health_status("running", "invalid", true, true), (false, "unavailable"));
        assert_eq!(health_status("running", "unknown_no_config", true, true), (false, "degraded"));
        assert_eq!(health_status("running", "valid", false, true), (false, "degraded"));
        assert_eq!(health_status("running", "valid", true, false), (false, "degraded"));
    }

    #[test] fn uuid_sub_path_lookup_and_eligibility() {
        let dir = std::env::temp_dir().join(format!(
            "gg-uuidsub-{}-{}", std::process::id(), crypto::token_urlsafe(6)));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let uuid = "aaaaaaaa-1111-4111-8111-111111111111";
        users_api(&root, "POST", "/api/users", &format!(
            r#"{{"name":"ali","volume_gb":50,"days":30,"uuid":"{uuid}"}}"#))
            .unwrap();
        // Valid (case-insensitive segment), unknown, malformed.
        assert_eq!(uuid_path_segment(&format!("/{uuid}")).as_deref(),
                   Some(uuid));
        assert!(uuid_path_segment("/panel.js").is_none());
        assert!(uuid_path_segment(&format!("/{uuid}/extra")).is_none());
        let u = sub_user_by_uuid(&root, uuid).expect("valid uuid sub");
        assert_eq!(u.get("name").unwrap().as_str(), "ali");
        assert!(sub_user_by_uuid(&root,
            "bbbbbbbb-2222-4222-8222-222222222222").is_none());
        // Same body as token sub path (format plumbing shared).
        let body = sub_raw_body_fmt(&root, &u, "127.0.0.1", "");
        assert!(!body.is_empty());
        // Disabled, sub-off, expired: all ineligible like token sub.
        let users_file = dir.join("users.json");
        let orig = std::fs::read_to_string(&users_file).unwrap();
        for patch in [r#""disabled":true"#, r#""sub_enabled":false"#] {
            let mut doc = helpers::parse_json(&orig).unwrap();
            let mut users = doc.get("users").unwrap().as_arr().to_vec();
            let (k, v) = patch.split_once(':').unwrap();
            users[0].set(k.trim_matches('"'),
                         helpers::J::Bool(v == "true"));
            doc.set("users", helpers::J::Arr(users));
            std::fs::write(&users_file, doc.render()).unwrap();
            assert!(sub_user_by_uuid(&root, uuid).is_none(), "{patch}");
        }
        let mut doc = helpers::parse_json(&orig).unwrap();
        let mut users = doc.get("users").unwrap().as_arr().to_vec();
        users[0].set("expiry_unix", helpers::J::Num(1.0));
        doc.set("users", helpers::J::Arr(users));
        std::fs::write(&users_file, doc.render()).unwrap();
        assert!(sub_user_by_uuid(&root, uuid).is_none(), "expired");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
