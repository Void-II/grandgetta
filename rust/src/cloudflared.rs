//! Cloudflare Tunnel (cloudflared) reverse proxy: expose a local
//! WS inbound through Cloudflare's edge so clients connect to
//! <hostname>:443 instead of the (ISP-throttled) sandbox IP.
//!
//! Modes:
//! - quick: no account. `cloudflared tunnel --url
//!   https://127.0.0.1:<target> --no-tls-verify` — the WS inbound
//!   is TLS with a self-signed cert, so the origin is https and
//!   cert verification is off on the loopback hop only; clients
//!   see Cloudflare's real cert at the edge. The assigned
//!   https://*.trycloudflare.com URL is parsed from the log.
//!   Quick-tunnel hostnames change on every restart.
//! - token: admin creates the tunnel in the CF dashboard, pastes
//!   the tunnel token + public hostname here, and points the
//!   dashboard ingress at https://localhost:<target> with
//!   "No TLS Verify" on. Token travels via TUNNEL_TOKEN env,
//!   never argv (argv is world-readable in /proc).
//!
//! Managed like the other sandbox services: pidfile + log under
//! ~/.gak-panel, autostart + crash restart with backoff from the
//! panel supervisor thread, nuclear stop/start includes it, and
//! the services stopped-flag suppresses resurrection.
//! Config: ~/.gak-panel/cloudflared.json (0600, holds the token).
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

use crate::helpers::{obj, parse_json, write_secret_file, J};
use crate::panel_log;

/// Official cloudflare/cloudflared release, pinned with the
/// SHA-256 checksums published in the release notes. Bump both
/// together; a mismatch refuses to run the binary.
pub const CLOUDFLARED_VERSION: &str = "2026.12.2";
const SHA256_AMD64: &str =
    "758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2";
const SHA256_ARM64: &str =
    "4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947";

static OP_LOCK: Mutex<()> = Mutex::new(());

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
fn config_path(root: &Path) -> PathBuf { base(root).join("cloudflared.json") }
fn pid_path(root: &Path) -> PathBuf { base(root).join("run/cloudflared.pid") }
fn log_path(root: &Path) -> PathBuf {
    panel_log::log_dir(root).join("cloudflared.log")
}
pub fn bin_path(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_CLOUDFLARED_BIN") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    base(root).join("bin/cloudflared")
}

// ---------------- config ----------------

pub fn load_config(root: &Path) -> J {
    let mut cfg = std::fs::read_to_string(config_path(root)).ok()
        .and_then(|s| parse_json(&s).ok())
        .unwrap_or_else(|| obj(vec![]));
    if cfg.get("enabled").is_none() { cfg.set("enabled", J::Bool(false)); }
    if cfg.get("mode").map(|v| v.as_str()).unwrap_or("").is_empty() {
        cfg.set("mode", J::s("quick"));
    }
    for k in ["token", "hostname"] {
        if cfg.get(k).is_none() { cfg.set(k, J::s("")); }
    }
    if cfg.get("target_port").is_none() { cfg.set("target_port", J::Num(0.0)); }
    cfg
}

fn save_config(root: &Path, cfg: &J) -> Result<(), String> {
    let _ = std::fs::create_dir_all(base(root));
    write_secret_file(&config_path(root), &cfg.render())
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253 && h.contains('.')
        && h.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        && !h.starts_with(['-', '.']) && !h.ends_with(['-', '.'])
        && !h.contains("..")
}

/// WS inbounds eligible as tunnel target: (port, protocol, name).
pub fn ws_inbounds(root: &Path) -> Vec<(u16, String, String)> {
    let state = crate::inbounds::load(root);
    crate::inbounds::list(&state).into_iter()
        .filter(|i| i.get("enabled").map(|v| v.as_bool()).unwrap_or(false))
        .filter_map(|i| {
            let proto = i.get("protocol").map(|v| v.as_str()).unwrap_or("");
            let port = i.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
            if is_ws_protocol(proto) && port > 0 {
                Some((port, proto.to_string(),
                      i.get("name").map(|v| v.as_str()).unwrap_or("").to_string()))
            } else { None }
        }).collect()
}

pub fn is_ws_protocol(protocol: &str) -> bool {
    protocol.ends_with("-ws")
}

/// Validate a (merged) config; resolves target_port 0 to the
/// first enabled WS inbound. Errors name the exact problem.
fn validate(root: &Path, cfg: &mut J) -> Result<(), (u16, String)> {
    let mode = cfg.get("mode").map(|v| v.as_str()).unwrap_or("quick").to_string();
    if !matches!(mode.as_str(), "quick" | "token") {
        return Err((400, "mode must be quick|token".into()));
    }
    let ws = ws_inbounds(root);
    let mut target = cfg.get("target_port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    if target == 0 {
        match ws.first() {
            Some((p, _, _)) => {
                target = *p;
                cfg.set("target_port", J::Num(target as f64));
            }
            None => return Err((400,
                "no enabled WS inbound to tunnel: add a vless-ws (or other *-ws) \
                 inbound first, then enable the tunnel".into())),
        }
    } else if !ws.iter().any(|(p, _, _)| *p == target) {
        let have: Vec<String> = ws.iter()
            .map(|(p, proto, name)| format!("{name} ({proto}:{p})")).collect();
        return Err((400, format!(
            "target_port {target} is not an enabled WS inbound{}",
            if have.is_empty() {
                "; no enabled WS inbounds exist — add one first".to_string()
            } else { format!("; enabled WS inbounds: {}", have.join(", ")) })));
    }
    if mode == "token" {
        if cfg.get("token").map(|v| v.as_str()).unwrap_or("").is_empty() {
            return Err((400,
                "token mode needs the tunnel token from the Cloudflare dashboard \
                 (Zero Trust > Networks > Tunnels > your tunnel > token)".into()));
        }
        let host = cfg.get("hostname").map(|v| v.as_str()).unwrap_or("");
        if !valid_hostname(host) {
            return Err((400, format!(
                "token mode needs the public hostname configured on the tunnel \
                 (e.g. cf.example.com); got '{host}'")));
        }
    }
    Ok(())
}

// ---------------- binary ----------------

fn arch_asset() -> Result<(&'static str, &'static str), String> {
    let a = Command::new("uname").arg("-m").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    match a.as_str() {
        "x86_64" | "amd64" => Ok(("cloudflared-linux-amd64", SHA256_AMD64)),
        "aarch64" | "arm64" => Ok(("cloudflared-linux-arm64", SHA256_ARM64)),
        _ => Err(format!(
            "no official cloudflared linux/{a} binary in the pinned release; \
             place a binary at bin/cloudflared manually and retry")),
    }
}

/// Download the pinned official binary on first enable and verify
/// its published SHA-256. An existing bin/cloudflared (admin- or
/// harness-placed) is used as-is.
pub fn ensure_binary(root: &Path) -> Result<PathBuf, String> {
    let bin = bin_path(root);
    if bin.exists() { return Ok(bin); }
    let (asset, sha) = arch_asset()?;
    let url = format!(
        "https://github.com/cloudflare/cloudflared/releases/download/{CLOUDFLARED_VERSION}/{asset}");
    panel_log::info(root, "cloudflared",
        &format!("downloading official cloudflared {CLOUDFLARED_VERSION} {url}"));
    let dir = base(root).join("bin");
    let _ = std::fs::create_dir_all(&dir);
    let tmp = dir.join(".cloudflared-download");
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(&tmp).arg(&url).output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("cloudflared download failed (curl exit {:?}): {}",
            out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let (hash, _) = crate::crypto::sha256_file_hex(&tmp, None)
        .map_err(|e| format!("hash downloaded cloudflared binary: {e}"))?;
    if hash != sha {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "cloudflared SHA-256 mismatch (got {hash}, pinned {sha} for \
             {CLOUDFLARED_VERSION}/{asset}) — refusing to run it"));
    }
    std::fs::rename(&tmp, &bin).map_err(|e| e.to_string())?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&bin,
            std::fs::Permissions::from_mode(0o755));
    }
    panel_log::info(root, "cloudflared",
        "binary downloaded and SHA-256 verified");
    Ok(bin)
}

fn binary_version(root: &Path) -> String {
    let bin = bin_path(root);
    if !bin.exists() { return String::new(); }
    Command::new(&bin).arg("--version").output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim()
            .lines().next().unwrap_or("").to_string())
        .unwrap_or_default()
}

// ---------------- process ----------------

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 { return false; }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'),
        Err(_) => false,
    }
}
pub fn pid(root: &Path) -> Option<i32> {
    std::fs::read_to_string(pid_path(root)).ok()
        .and_then(|s| s.split_whitespace().next()
            .and_then(|p| p.parse().ok()))
        .filter(|p| pid_alive(*p))
}
pub fn running(root: &Path) -> bool { pid(root).is_some() }

/// Last trycloudflare URL in the log (quick mode). The log is
/// rotated on each start, so this is the current tunnel's URL;
/// last-wins also covers supervisor restarts appending to it.
pub fn parse_quick_url(log: &str) -> Option<String> {
    let mut found = None;
    for token in log.split(|c: char| c.is_whitespace() || c == '|' || c == '"') {
        let t = token.trim_matches(|c| c == '.' || c == ',' || c == ')');
        if let Some(rest) = t.strip_prefix("https://") {
            if rest.ends_with(".trycloudflare.com")
                && rest[..rest.len() - ".trycloudflare.com".len()]
                    .chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                found = Some(t.to_string());
            }
        }
    }
    found
}

fn quick_url(root: &Path) -> Option<String> {
    let log = std::fs::read_to_string(log_path(root)).unwrap_or_default();
    parse_quick_url(&log)
}

/// Public hostname clients should use right now, if known:
/// token mode = configured hostname; quick = parsed URL host.
/// Only while enabled+running — a dead tunnel must not leak
/// into subs.
pub fn active_hostname(root: &Path) -> Option<(String, u16)> {
    let cfg = load_config(root);
    if !cfg.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
        || !running(root) {
        return None;
    }
    let target = cfg.get("target_port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    if target == 0 { return None; }
    let host = match cfg.get("mode").map(|v| v.as_str()).unwrap_or("quick") {
        "token" => {
            let h = cfg.get("hostname").map(|v| v.as_str()).unwrap_or("");
            if valid_hostname(h) { h.to_string() } else { return None; }
        }
        _ => quick_url(root)?
            .strip_prefix("https://")?.to_string(),
    };
    Some((host, target))
}

fn spawn(root: &Path, cfg: &J) -> Result<i32, String> {
    let bin = ensure_binary(root)?;
    let mode = cfg.get("mode").map(|v| v.as_str()).unwrap_or("quick");
    let target = cfg.get("target_port").map(|v| v.as_f64()).unwrap_or(0.0) as u16;
    // http2 transport: QUIC needs UDP egress the sandbox may not
    // have; http2 rides plain TCP like everything else here.
    let mut args: Vec<String> = vec![
        "tunnel".into(), "--no-autoupdate".into(),
        "--protocol".into(), "http2".into(),
    ];
    let mut cmd = Command::new(&bin);
    if mode == "token" {
        args.push("run".into());
        cmd.env("TUNNEL_TOKEN",
                cfg.get("token").map(|v| v.as_str()).unwrap_or(""));
    } else {
        // Origin is the TLS WS inbound (self-signed): https +
        // no-tls-verify on the loopback hop. (Plain http:// here
        // would speak cleartext to a TLS port and never connect.)
        args.push("--url".into());
        args.push(format!("https://127.0.0.1:{target}"));
        args.push("--no-tls-verify".into());
    }
    let _ = std::fs::create_dir_all(base(root).join("run"));
    let _ = std::fs::create_dir_all(panel_log::log_dir(root));
    let log = log_path(root);
    if std::fs::metadata(&log).map(|m| m.len()).unwrap_or(0) > 2 * 1024 * 1024 {
        let _ = std::fs::rename(&log,
            panel_log::log_dir(root).join("cloudflared.log.1"));
    }
    let out = std::fs::OpenOptions::new().create(true).append(true)
        .open(&log).map_err(|e| format!("open cloudflared log: {e}"))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = cmd.args(&args)
        .stdout(Stdio::from(out)).stderr(Stdio::from(err))
        .stdin(Stdio::null())
        .spawn().map_err(|e| format!("start cloudflared ({}): {e}", bin.display()))?;
    let pid = child.id() as i32;
    std::mem::forget(child); // pidfile is our handle, like exitsvc
    write_secret_file(&pid_path(root),
        &format!("{pid} {}", crate::crypto::now_s()))?;
    panel_log::info(root, "cloudflared", &format!(
        "started pid={pid} mode={mode} target=127.0.0.1:{target}"));
    Ok(pid)
}

pub fn stop(root: &Path) {
    if let Some(pid) = pid(root) {
        let _ = Command::new("kill").arg(pid.to_string()).output();
        for _ in 0..30 {
            if !pid_alive(pid) { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        if pid_alive(pid) {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
        panel_log::info(root, "cloudflared", &format!("stopped pid={pid}"));
    }
    let _ = std::fs::remove_file(pid_path(root));
}

/// Start if enabled and not already running (supervisor + enable
/// + nuclear-start share this). Respects the services stopped
/// flag so a nuclear stop is never resurrected by self-heal.
pub fn ensure_running(root: &Path) -> Result<Option<i32>, String> {
    let _guard = OP_LOCK.lock().unwrap();
    let cfg = load_config(root);
    if !cfg.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
        return Ok(None);
    }
    if crate::services::is_stopped(root, "cloudflared") {
        return Ok(None);
    }
    if let Some(pid) = pid(root) { return Ok(Some(pid)); }
    spawn(root, &cfg).map(Some)
}

/// Panel supervisor: autostart on panel start, crash restart
/// with backoff (5s doubling to 60s, reset after 60s stable).
pub fn background(root: PathBuf) {
    let mut backoff = 5u64;
    let mut started: Option<std::time::Instant> = None;
    loop {
        let cfg = load_config(&root);
        let enabled = cfg.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
        if enabled && !crate::services::is_stopped(&root, "cloudflared") {
            if running(&root) {
                if started.map(|t| t.elapsed().as_secs() >= 60).unwrap_or(false) {
                    backoff = 5;
                }
                std::thread::sleep(Duration::from_secs(10));
                continue;
            }
            match ensure_running(&root) {
                Ok(Some(_)) => {
                    started = Some(std::time::Instant::now());
                    std::thread::sleep(Duration::from_secs(10));
                    continue;
                }
                Ok(None) => {}
                Err(e) => panel_log::error(&root, "cloudflared",
                    &format!("start failed: {e}; retry in {backoff}s")),
            }
            std::thread::sleep(Duration::from_secs(backoff));
            backoff = (backoff * 2).min(60);
        } else {
            started = None;
            backoff = 5;
            std::thread::sleep(Duration::from_secs(10));
        }
    }
}

// ---------------- status / actions ----------------

pub fn status(root: &Path, secrets: bool) -> J {
    let cfg = load_config(root);
    let mode = cfg.get("mode").map(|v| v.as_str()).unwrap_or("quick").to_string();
    let run_pid = pid(root);
    let url = if mode == "quick" {
        quick_url(root).unwrap_or_default()
    } else {
        let h = cfg.get("hostname").map(|v| v.as_str()).unwrap_or("");
        if h.is_empty() { String::new() } else { format!("https://{h}") }
    };
    let hostname = if mode == "token" {
        cfg.get("hostname").map(|v| v.as_str()).unwrap_or("").to_string()
    } else {
        url.strip_prefix("https://").unwrap_or("").to_string()
    };
    let token = cfg.get("token").map(|v| v.as_str()).unwrap_or("");
    obj(vec![
        ("ok", J::Bool(true)),
        ("enabled", cfg.get("enabled").cloned().unwrap_or(J::Bool(false))),
        ("running", J::Bool(run_pid.is_some())),
        ("pid", J::Num(run_pid.unwrap_or(0) as f64)),
        ("mode", J::s(&mode)),
        ("hostname", J::s(&hostname)),
        ("url", J::s(&url)),
        ("target_port", cfg.get("target_port").cloned().unwrap_or(J::Num(0.0))),
        ("version", J::s(&binary_version(root))),
        ("pinned_version", J::s(CLOUDFLARED_VERSION)),
        ("binary_present", J::Bool(bin_path(root).exists())),
        ("has_token", J::Bool(!token.is_empty())),
        ("token", J::s(if secrets { token } else if token.is_empty() { "" } else { "__SAVED__" })),
        ("ws_inbounds", J::Arr(ws_inbounds(root).into_iter()
            .map(|(port, proto, name)| obj(vec![
                ("port", J::Num(port as f64)),
                ("protocol", J::s(&proto)),
                ("name", J::s(&name)),
            ])).collect())),
        ("stopped_flag", J::Bool(crate::services::is_stopped(root, "cloudflared"))),
    ])
}

/// Merge a partial config object (set/enable payload). Token
/// "__SAVED__"/"" keeps the stored token; clear_token wipes it.
fn merge_config(root: &Path, patch: &J) -> Result<J, (u16, String)> {
    let mut cfg = load_config(root);
    if let J::Obj(m) = patch {
        for (k, v) in m {
            match k.as_str() {
                "enabled" => cfg.set("enabled", J::Bool(v.as_bool())),
                "mode" => cfg.set("mode", J::s(v.as_str().trim())),
                "hostname" => cfg.set("hostname",
                    J::s(v.as_str().trim().trim_start_matches("https://")
                        .trim_end_matches('/'))),
                "target_port" => cfg.set("target_port",
                    J::Num(v.as_f64())),
                "token" => {
                    let t = v.as_str().trim();
                    if !t.is_empty() && t != "__SAVED__" {
                        cfg.set("token", J::s(t));
                    }
                }
                "clear_token" => {
                    if v.as_bool() { cfg.set("token", J::s("")); }
                }
                other => return Err((400, format!(
                    "unknown cloudflared field: {other}"))),
            }
        }
    }
    Ok(cfg)
}

/// Apply config + lifecycle. action: status|set|enable|disable|restart.
/// set/enable accept a partial config patch; enable validates,
/// downloads the binary on first use, and starts the tunnel.
/// Config changes while running restart the tunnel to apply.
pub fn apply(root: &Path, action: &str, patch: &J)
    -> Result<J, (u16, String)> {
    match action {
        "status" => Ok(status(root, false)),
        "set" | "enable" => {
            let mut cfg = merge_config(root, patch)?;
            if action == "enable" { cfg.set("enabled", J::Bool(true)); }
            let enabled = cfg.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
            if enabled { validate(root, &mut cfg)?; }
            save_config(root, &cfg).map_err(|e| (500, e))?;
            if enabled {
                // Apply immediately: restart with the new config.
                let _guard = OP_LOCK.lock().unwrap();
                stop(root);
                spawn(root, &cfg).map_err(|e| (502, e))?;
            } else if action == "set" && running(root) {
                stop(root);
            }
            Ok(status(root, false))
        }
        "disable" => {
            let mut cfg = load_config(root);
            cfg.set("enabled", J::Bool(false));
            save_config(root, &cfg).map_err(|e| (500, e))?;
            stop(root);
            panel_log::info(root, "cloudflared", "disabled");
            Ok(status(root, false))
        }
        "restart" => {
            let mut cfg = load_config(root);
            if !cfg.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
                return Err((400, "cloudflared is disabled; enable it first".into()));
            }
            validate(root, &mut cfg)?;
            save_config(root, &cfg).map_err(|e| (500, e))?;
            let _guard = OP_LOCK.lock().unwrap();
            stop(root);
            spawn(root, &cfg).map_err(|e| (502, e))?;
            Ok(status(root, false))
        }
        _ => Err((400, format!(
            "usage: cloudflared status|enable|disable|restart|set"))),
    }
}

/// Panel HTTP API: GET /api/cloudflared, POST {action, ...config}.
pub fn api(root: &Path, method: &str, body: &str)
    -> Result<String, (u16, String)> {
    match method {
        "GET" => Ok(status(root, false).render()),
        "POST" => {
            let req = parse_json(body)
                .map_err(|e| (400, format!("bad JSON: {e}")))?;
            let action = req.get("action").map(|v| v.as_str())
                .unwrap_or("set").to_string();
            let mut patch = req.clone();
            patch.set("action", J::Null);
            if let J::Obj(m) = &mut patch { m.retain(|(k, _)| k != "action"); }
            apply(root, &action, &patch).map(|j| j.render())
        }
        _ => Err((404, format!("no cloudflared route {method}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("gg-cf-test-{}-{tag}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        root
    }

    #[test]
    fn quick_url_parse_last_wins() {
        let log = "INF Requesting new quick Tunnel\n\
            INF |  https://old-name-1234.trycloudflare.com  |\n\
            INF Registered tunnel connection\n\
            INF |  https://new-name-5678.trycloudflare.com  |\n\
            INF not a url https://evil.example.com https://x.trycloudflare.com.evil.com\n";
        assert_eq!(parse_quick_url(log).as_deref(),
            Some("https://new-name-5678.trycloudflare.com"));
        assert_eq!(parse_quick_url("no url here"), None);
        assert_eq!(parse_quick_url("https://a.trycloudflare.com."), 
            Some("https://a.trycloudflare.com".into()));
    }

    #[test]
    fn hostname_validation() {
        assert!(valid_hostname("cf.example.com"));
        assert!(valid_hostname("a-b.c-d.example.co.uk"));
        assert!(!valid_hostname(""));
        assert!(!valid_hostname("localhost"));
        assert!(!valid_hostname("-bad.example.com"));
        assert!(!valid_hostname("bad..example.com"));
        assert!(!valid_hostname("exa mple.com"));
        assert!(!valid_hostname("https://cf.example.com"));
    }

    #[test]
    fn config_merge_keeps_token_and_validates() {
        let root = tmp_root("merge");
        // No WS inbound yet: enable must fail naming the problem.
        let e = apply(&root, "enable", &obj(vec![])).unwrap_err();
        assert!(e.1.contains("WS inbound"), "{}", e.1);
        // Seed a WS inbound + token config without enabling.
        std::fs::create_dir_all(root.join("inbounds")).unwrap();
        std::fs::write(root.join("inbounds/state.json"),
            r#"{"inbounds":[{"id":"ws1","name":"WS","protocol":"vless-ws","port":28444,"enabled":true,"in_sub":true,"path":"/ws-x"}]}"#).unwrap();
        let st = apply(&root, "set", &parse_json(
            r#"{"mode":"token","token":"tok-secret","hostname":"https://cf.example.com/","target_port":28444}"#).unwrap()).unwrap();
        assert_eq!(st.get("hostname").unwrap().as_str(), "cf.example.com");
        assert_eq!(st.get("token").unwrap().as_str(), "__SAVED__");
        assert!(!st.render().contains("tok-secret"));
        assert_eq!(status(&root, true).get("token").unwrap().as_str(),
            "tok-secret");
        // Blank/__SAVED__ token keeps the stored one.
        apply(&root, "set", &parse_json(r#"{"token":"__SAVED__"}"#).unwrap()).unwrap();
        assert_eq!(status(&root, true).get("token").unwrap().as_str(),
            "tok-secret");
        // Bad target port + bad mode + unknown field rejected.
        assert!(apply(&root, "set",
            &parse_json(r#"{"enabled":true,"target_port":9999}"#).unwrap()).is_err());
        assert!(apply(&root, "set",
            &parse_json(r#"{"mode":"bogus","enabled":true}"#).unwrap()).is_err());
        assert!(apply(&root, "set",
            &parse_json(r#"{"nope":1}"#).unwrap()).is_err());
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn stub_binary_lifecycle_and_url() {
        let root = tmp_root("stub");
        let base = base(&root);
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::create_dir_all(root.join("inbounds")).unwrap();
        std::fs::write(root.join("inbounds/state.json"),
            r#"{"inbounds":[{"id":"ws1","name":"WS","protocol":"vless-ws","port":28444,"enabled":true,"in_sub":true,"path":"/ws-x"}]}"#).unwrap();
        // Fake cloudflared: prints version / quick URL, then sleeps.
        let stub = base.join("bin/cloudflared");
        std::fs::write(&stub, "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo 'cloudflared version 2026.12.2 (built stub)'; exit 0; fi\n\
            echo 'INF Requesting new quick Tunnel on trycloudflare.com...'\n\
            echo 'INF |  https://stub-tunnel-1234.trycloudflare.com  |'\n\
            echo \"ARGS: $@\" >> \"$(dirname \"$0\")/../stub-args.log\"\n\
            exec sleep 60\n").unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub,
                std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let st = apply(&root, "enable", &obj(vec![])).unwrap();
        assert_eq!(st.get("enabled").unwrap().as_bool(), true);
        assert_eq!(st.get("running").unwrap().as_bool(), true);
        assert_eq!(st.get("target_port").unwrap().as_f64(), 28444.0);
        // URL appears once the stub writes it.
        let mut url = String::new();
        for _ in 0..50 {
            url = status(&root, false).get("url").unwrap().as_str().to_string();
            if !url.is_empty() { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert_eq!(url, "https://stub-tunnel-1234.trycloudflare.com");
        assert_eq!(active_hostname(&root),
            Some(("stub-tunnel-1234.trycloudflare.com".into(), 28444)));
        assert!(status(&root, false).get("version").unwrap().as_str()
            .contains("2026.12.2"));
        let args = std::fs::read_to_string(base.join("stub-args.log")).unwrap();
        assert!(args.contains("--url https://127.0.0.1:28444"), "{args}");
        assert!(args.contains("--no-tls-verify"), "{args}");
        // Restart keeps it running; disable stops + hides hostname.
        let st = apply(&root, "restart", &obj(vec![])).unwrap();
        assert_eq!(st.get("running").unwrap().as_bool(), true);
        let st = apply(&root, "disable", &obj(vec![])).unwrap();
        assert_eq!(st.get("running").unwrap().as_bool(), false);
        assert_eq!(active_hostname(&root), None);
        std::env::remove_var("GAK_HOME");
    }
    #[test]
    fn cf_sub_variant_only_while_running() {
        let root = tmp_root("subvar");
        let base = base(&root);
        std::fs::create_dir_all(base.join("bin")).unwrap();
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::create_dir_all(root.join("inbounds")).unwrap();
        std::fs::write(base.join("etc/reality.json"),
            r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab"}"#).unwrap();
        std::fs::write(root.join("inbounds/state.json"),
            r#"{"inbounds":[{"id":"ws1","name":"WS","protocol":"vless-ws","port":28444,"enabled":true,"in_sub":true,"path":"/ws-x","sni":"www.microsoft.com"}]}"#).unwrap();
        let stub = base.join("bin/cloudflared");
        std::fs::write(&stub, "#!/bin/sh\n\
            if [ \"$1\" = \"--version\" ]; then echo 'cloudflared version 2026.12.2 (built stub)'; exit 0; fi\n\
            echo 'INF |  https://stub-tunnel-1234.trycloudflare.com  |'\n\
            exec sleep 60\n").unwrap();
        #[cfg(unix)] {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&stub,
                std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let user = parse_json(
            r#"{"name":"ali","uuid":"bbbbbbbb-2222-4222-8222-222222222222","outbound_id":"direct"}"#).unwrap();
        // Tunnel off: exactly the direct WS link, no CF variant.
        let links = crate::outbounds::user_links(&root, &user);
        assert_eq!(links.len(), 1);
        assert!(links[0].link.contains("node.example.com:28444"), "{}", links[0].link);
        // Enable + wait for URL: CF variant appears in every format.
        apply(&root, "enable", &obj(vec![])).unwrap();
        for _ in 0..50 {
            if active_hostname(&root).is_some() { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        let plain = crate::outbounds::sub_body(&root, &user, "plain").unwrap();
        assert!(plain.contains(
            "vless://bbbbbbbb-2222-4222-8222-222222222222@stub-tunnel-1234.trycloudflare.com:443"),
            "{plain}");
        assert!(plain.contains("sni=stub-tunnel-1234.trycloudflare.com"), "{plain}");
        assert!(plain.contains("host=stub-tunnel-1234.trycloudflare.com"), "{plain}");
        assert!(plain.contains("path=%2Fws-x"), "{plain}");
        let cf_line = plain.lines().find(|l| l.contains("trycloudflare")).unwrap();
        assert!(!cf_line.contains("allowInsecure"), "{cf_line}");
        assert!(cf_line.contains("%C2%B7%20CF"), "{cf_line}"); // "· CF" remark
        let singbox = crate::outbounds::sub_body(&root, &user, "singbox").unwrap();
        assert!(singbox.contains("stub-tunnel-1234.trycloudflare.com"), "{singbox}");
        assert!(singbox.contains("\"insecure\":false"), "{singbox}");
        let clash = crate::outbounds::sub_body(&root, &user, "clash").unwrap();
        assert!(clash.contains("skip-cert-verify: false"), "{clash}");
        let b64 = crate::outbounds::sub_body(&root, &user, "base64").unwrap();
        assert!(!b64.contains("trycloudflare")); // encoded, not raw
        // Disable: variant disappears again.
        apply(&root, "disable", &obj(vec![])).unwrap();
        let plain = crate::outbounds::sub_body(&root, &user, "plain").unwrap();
        assert!(!plain.contains("trycloudflare"), "{plain}");
        std::env::remove_var("GAK_HOME");
    }
}
