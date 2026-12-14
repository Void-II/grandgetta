//! Grandgetta v1.0.1 — Rust core. Fast, low-RAM replacement for the
//! shell agent logic.
//!
//! Optimized: static toggle registry (zero allocation to build it),
//! `&'static str` choices, env read only for the 38 known keys,
//! allocation-free parsing, pre-sized JSON buffers, a fixed 4-thread
//! panel server with a small static-file cache.
//!
//! Commands:
//!   grandgetta toggles [--json]     resolve all 38 toggles from env
//!   grandgetta intake --budget 0 --users 5 --goal personal [--root] [--domain]
//!   grandgetta plan [--privacy] [--ultra tor|two-server|auto]
//!   grandgetta cdn --uuid U --host H   CDN configs (origin IP absent)
//!   grandgetta check host:port      TCP reachability + latency
//!   grandgetta guard cap USED CAP   per-user cap decision
//!   grandgetta serve [--port 8787] [--root ui]   panel HTTP server
//!   grandgetta version
mod helpers;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const VERSION: &str = env!("CARGO_PKG_VERSION");
static START: OnceLock<Instant> = OnceLock::new();
static MEM_TOTAL_KB: OnceLock<u64> = OnceLock::new();
static HEALTH_BODY: &[u8] = b"{\"ok\":true,\"core\":\"rust\"}";
/// Exact live stats from /proc: process RSS, CPU ticks, system memory, load.
fn system_json() -> String {
    let rss_kb = std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("VmRSS:"))
            .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())))
        .unwrap_or(0);
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb = |key: &str| mem.lines().find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok())).unwrap_or(0);
    let mem_total = *MEM_TOTAL_KB.get_or_init(|| kb("MemTotal:"));
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let load1 = load.split_whitespace().next().unwrap_or("0");
    let up = START.get_or_init(Instant::now).elapsed().as_secs();
    format!("{{\"ok\":true,\"core\":\"rust\",\"version\":\"{VERSION}\",\"rss_kb\":{rss_kb},\"rss_mb\":{:.2},\"mem_total_kb\":{},\"mem_available_kb\":{},\"load1\":{load1},\"uptime_s\":{up}}}",
        rss_kb as f64 / 1024.0, mem_total, kb("MemAvailable:"))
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
static REGISTRY: [Spec; 38] = [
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
    b("update_rollback", "GAK_UPDATE_ROLLBACK", Some(true)),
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
/// `env` is a lookup so production reads only the 38 known keys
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
    resolve(&|k| std::env::var(k).ok(), &HashMap::new())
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
    s.push('}');
    s
}

// ---------- panel HTTP server (std only, fixed pool + static cache) ----------
type Cache = Arc<Mutex<HashMap<String, (std::time::SystemTime, Arc<Vec<u8>>)>>>;
fn serve(bind: &str, port: u16, root: PathBuf) -> std::io::Result<()> {
    let _ = START.get_or_init(Instant::now);
    let listener = TcpListener::bind((bind, port))?;
    println!("Grandgetta panel (Rust) v{VERSION} on http://{bind}:{port} root={}", root.display());
    if bind == "0.0.0.0" || bind == "::" {
        eprintln!("warning: panel has no built-in login; keep it behind a firewall/reverse proxy or use --bind 127.0.0.1");
    }
    let root = Arc::new(root);
    let cache: Cache = Arc::new(Mutex::new(HashMap::new()));
    // Bounded queue + profile-sized pool: weak servers stay alive under load.
    let workers = std::env::var("GAK_WORKERS").ok().and_then(|v| v.parse::<usize>().ok())
        .unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get().min(4)).unwrap_or(2))
        .clamp(1, 8);
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(128);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers { // fixed pool: no thread spawn / stack churn per request
        let (rx, root, cache) = (rx.clone(), root.clone(), cache.clone());
        std::thread::spawn(move || loop {
            let stream = { rx.lock().unwrap().recv() };
            match stream {
                Ok(mut s) => { let _ = handle(&mut s, &root, &cache); }
                Err(_) => break,
            }
        });
    }
    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let _ = s.set_nodelay(true);
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
            if let Err(e) = tx.try_send(s) { // queue full: shed load, never grow RAM
                let mut s = match e { mpsc::TrySendError::Full(s) | mpsc::TrySendError::Disconnected(s) => s };
                let _ = s.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbusy");
            }
        }
    }
    Ok(())
}
fn cached(cache: &Cache, key: &str, path: &Path) -> Option<Arc<Vec<u8>>> {
    // Revalidate by mtime so a UI update is served without a panel restart.
    let mtime = std::fs::metadata(path).ok()?.modified().ok()?;
    if let Some((t, hit)) = cache.lock().unwrap().get(key) {
        if *t == mtime { return Some(hit.clone()); }
    }
    let bytes = std::fs::read(path).ok()?;
    let arc = Arc::new(bytes);
    let mut map = cache.lock().unwrap();
    if arc.len() <= 256 * 1024 && (map.len() < 24 || map.contains_key(key)) {
        map.insert(key.to_string(), (mtime, arc.clone()));
    }
    Some(arc)
}
fn handle(s: &mut TcpStream, root: &Path, cache: &Cache) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = s.read(&mut buf)?;
    let req = std::str::from_utf8(&buf[..n]).unwrap_or("");
    let method = req.split_whitespace().next().unwrap_or("GET");
    let head_only = method == "HEAD";
    let path = req.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/");
    let (code, ctype, body, cache_hdr): (&str, &str, Arc<Vec<u8>>, &str) = if method != "GET" && !head_only {
        ("405 Method Not Allowed", "text/plain", Arc::new(b"method not allowed".to_vec()), "no-store")
    } else if path == "/api/configs15" {
        ("200 OK", "application/json", Arc::new(helpers::configs15_json().render().into_bytes()), "no-store")
    } else if path == "/api/toggles" {
        match resolve_env() {
            Ok(t) => ("200 OK", "application/json", Arc::new(toggles_json(&t).into_bytes()), "no-store"),
            Err(e) => {
                let mut m = String::with_capacity(128);
                m.push_str("{\"error\":\""); esc_into(&mut m, &e); m.push_str("\"}");
                ("500 Internal Server Error", "application/json", Arc::new(m.into_bytes()), "no-store")
            }
        }
    } else if path == "/api/system" {
        ("200 OK", "application/json", Arc::new(system_json().into_bytes()), "no-store")
    } else if path == "/api/health" {
        ("200 OK", "application/json", Arc::new(HEALTH_BODY.to_vec()), "no-store")
    } else {
        let rel = if path == "/" || path == "/admin" { "preview.html" } else { path.trim_start_matches('/') };
        // Admin panel (preview.html) is distinct; the exact DLN Liquid
        // Circle UI has ONE source (docs/index.html) served for the
        // subscription route — no 179 KB copies in ui/.
        let (key, file) = if rel == "subscription.html" && root.join("../docs/index.html").exists() {
            (rel.to_string(), root.join("../docs/index.html"))
        } else if let Some(asset) = rel.strip_prefix("assets/") {
            (rel.to_string(), root.join("../assets").join(asset))
        } else {
            (rel.to_string(), root.join(rel))
        };
        if rel.contains("..") || rel.contains('\\') || rel.matches('/').count() > 1 {
            ("403 Forbidden", "text/plain", Arc::new(b"forbidden".to_vec()), "no-store")
        } else {
            match cached(cache, &key, &file) {
                Some(bytes) => ("200 OK", mime(rel), bytes, "public, max-age=3600"),
                None => ("404 Not Found", "text/plain", Arc::new(b"not found".to_vec()), "no-store"),
            }
        }
    };
    let mut head = Vec::with_capacity(256);
    let charset = if ctype.starts_with("text/") || ctype == "application/json" { "; charset=utf-8" } else { "" };
    let _ = write!(head, "HTTP/1.1 {code}\r\nContent-Type: {ctype}{charset}\r\nContent-Length: {}\r\nCache-Control: {cache_hdr}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n", body.len());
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
        "version" => { println!("grandgetta {VERSION} (rust core)"); 0 }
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
        "serve" => {
            let port: u16 = match arg(&args, "--port").map(|v| v.parse()) {
                Some(Ok(p)) => p, Some(Err(_)) => { eprintln!("usage: grandgetta serve [--bind IP] [--port 8787] [--root ui]"); std::process::exit(2); }
                None => 8787 };
            let bind = arg(&args, "--bind").unwrap_or("0.0.0.0");
            let root = PathBuf::from(arg(&args, "--root").unwrap_or("ui"));
            match serve(bind, port, root) { Ok(()) => 0, Err(e) => { eprintln!("serve: {e}"); 1 } }
        }
        other => match helpers::run(other, &args) {
            Some(code) => code,
            None => {
                let help = format!("Grandgetta v{VERSION} (Rust core)\ncommands: toggles [--json] | intake | intake-full | smart | probe | free-server | exits | privacy | multilayer | ip-shield | plan | cdn | check | checker | gen | bootstrap [--plan] | agent | apply | backup | configs15 | shared-hosting [--wsgi] | guard cap|rate|padding|sni|fingerprint|kill-switch|leak | fingerprint | serve [--bind IP] [--port N] [--root DIR] | version");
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
    #[test] fn registry_has_38() { assert_eq!(REGISTRY.len(), 38); }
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
    #[test] fn toggles_json_valid_shape() {
        let t = resolve(&env_of(&[]), &HashMap::new()).unwrap();
        let j = toggles_json(&t);
        assert!(j.starts_with("{\"privacy\":false"));
        assert!(j.contains("\"ultra\":\"off\""));
        assert!(j.ends_with('}'));
    }
}
