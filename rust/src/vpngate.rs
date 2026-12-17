//! VPNGate residential exit, managed from the panel.
//! Fetches the public volunteer list, connects OpenVPN with
//! --route-nopull, verifies the exit (hosting=false + country
//! match) before ever labelling it residential, health-checks
//! and auto-replaces a dead volunteer. No fake states: if
//! openvpn/curl are missing and cannot be auto-installed
//! (root + package manager, only on explicit panel enable),
//! status says needs_openvpn / needs_curl with the reason.
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::helpers::{obj, parse_json, J};

static WATCHING: AtomicBool = AtomicBool::new(false);
const LIST_URL: &str = "https://www.vpngate.net/api/iphone/";
const MAX_ATTEMPTS: usize = 5;

#[derive(Clone, Debug, PartialEq)]
pub struct Server {
    pub hostname: String,
    pub ip: String,
    pub score: i64,
    pub ping: i64,
    pub speed: i64,
    pub country_long: String,
    pub country_short: String,
    pub config_b64: String,
}

pub fn parse_list(csv: &str) -> Vec<Server> {
    let mut out = Vec::new();
    for line in csv.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with('#')
            || line.starts_with("HostName") { continue; }
        // Message column may contain commas; config is last field,
        // first 13 columns are comma-free in the VPNGate feed.
        let parts: Vec<&str> = line.split(',').collect();
        if parts.len() < 15 { continue; }
        let n = parts.len();
        let num = |i: usize| parts[i].trim().parse::<i64>().unwrap_or(0);
        out.push(Server {
            hostname: parts[0].trim().into(),
            ip: parts[1].trim().into(),
            score: num(2), ping: num(3), speed: num(4),
            country_long: parts[5].trim().into(),
            country_short: parts[6].trim().to_ascii_uppercase(),
            config_b64: parts[n - 1].trim().into(),
        });
    }
    out
}

pub fn select<'a>(servers: &'a [Server], country: &str) -> Vec<&'a Server> {
    let mut v: Vec<&Server> = servers.iter()
        .filter(|s| s.country_short == country && !s.config_b64.is_empty())
        .collect();
    v.sort_by(|a, b| b.score.cmp(&a.score)
        .then(b.speed.cmp(&a.speed))
        .then(a.ping.cmp(&b.ping)));
    v
}

pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter().enumerate() { table[*c as usize] = i as u8; }
    let mut out = Vec::new();
    let mut acc: u32 = 0;
    let mut bits = 0;
    for &c in s.as_bytes() {
        if c == b'=' { break; }
        if c.is_ascii_whitespace() { continue; }
        let v = table[c as usize];
        if v == 255 { return None; }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    Some(out)
}

/// Strip directives that execute code or hijack routing; the
/// volunteer config is untrusted input.
pub fn sanitize_config(text: &str) -> String {
    const DROP: &[&str] = &[
        "script-security", "up", "down", "route-up", "route-pre-down",
        "plugin", "management", "auth-user-pass", "log", "log-append",
        "status", "writepid", "daemon", "cd", "chroot", "user", "group",
        "redirect-gateway", "route", "dhcp-option", "block-outside-dns",
    ];
    let mut out = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let t = line.trim();
        if t.starts_with('<') && !t.starts_with("</") { in_block = true; }
        if in_block {
            out.push_str(line); out.push('\n');
            if t.starts_with("</") { in_block = false; }
            continue;
        }
        let key = t.split_whitespace().next().unwrap_or("")
            .trim_start_matches('-').to_ascii_lowercase();
        if DROP.contains(&key.as_str()) { continue; }
        out.push_str(line); out.push('\n');
    }
    out
}

/// Residential only when verified: hosting=false AND the exit
/// country is the selected country.
pub fn is_residential(hosting: bool, exit_country: &str, selected: &str) -> bool {
    !hosting && exit_country.eq_ignore_ascii_case(selected)
}

fn which(name: &str) -> Option<PathBuf> {
    for p in [format!("./bin/{name}"), format!("/usr/sbin/{name}"),
              format!("/usr/bin/{name}"), format!("/sbin/{name}")] {
        let p = PathBuf::from(p);
        if p.exists() { return Some(p); }
    }
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).map(|d| d.join(name)).find(|p| p.exists())
    })
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").map(|s| {
        s.lines().any(|l| l.starts_with("Uid:")
            && l.split_whitespace().nth(1) == Some("0"))
    }).unwrap_or(false)
}

/// One-click auto-install, only on explicit panel enable and
/// only as root. Returns a human reason when it cannot.
fn ensure_tool(name: &str) -> Result<PathBuf, String> {
    if let Some(p) = which(name) { return Ok(p); }
    if !is_root() {
        return Err(format!("needs_{name}: {name} is not installed and the panel is not root, so it cannot auto-install it"));
    }
    let (mgr, args): (&str, &[&str]) = if which("apt-get").is_some() {
        ("apt-get", &["install", "-y", name])
    } else if which("apk").is_some() {
        ("apk", &["add", "--no-cache", name])
    } else if which("dnf").is_some() {
        ("dnf", &["install", "-y", name])
    } else {
        return Err(format!("needs_{name}: no apt-get/apk/dnf found to auto-install {name}"));
    };
    if mgr == "apt-get" {
        let _ = Command::new(mgr).arg("update")
            .stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = Command::new(mgr).args(args)
        .stdout(Stdio::null()).stderr(Stdio::null()).status();
    which(name).ok_or_else(|| format!("needs_{name}: auto-install via {mgr} did not provide {name}"))
}

fn dir(root: &Path) -> PathBuf { root.join("vpngate") }

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path,
            std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

fn save_state(root: &Path, state: &J) {
    let d = dir(root);
    let _ = std::fs::create_dir_all(&d);
    let _ = write_private(&d.join("state.json"), state.render().as_bytes());
}

fn load_state(root: &Path) -> J {
    std::fs::read_to_string(dir(root).join("state.json"))
        .ok().and_then(|s| parse_json(&s).ok())
        .unwrap_or_else(|| obj(vec![("enabled", J::Bool(false))]))
}

fn fetch_list(curl: &Path) -> Result<Vec<Server>, String> {
    let out = Command::new(curl)
        .args(["-fsSL", "--max-time", "30", LIST_URL])
        .output().map_err(|e| format!("fetch failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("VPNGate list fetch failed (curl exit {:?})",
            out.status.code()));
    }
    let servers = parse_list(&String::from_utf8_lossy(&out.stdout));
    if servers.is_empty() { return Err("VPNGate list was empty".into()); }
    Ok(servers)
}

fn pid_alive(root: &Path) -> Option<u32> {
    let pid: u32 = std::fs::read_to_string(dir(root).join("openvpn.pid"))
        .ok()?.trim().parse().ok()?;
    if Path::new(&format!("/proc/{pid}")).exists() { Some(pid) } else { None }
}

fn stop(root: &Path) {
    if let Some(pid) = pid_alive(root) {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    let _ = std::fs::remove_file(dir(root).join("openvpn.pid"));
}

/// Verify exit through the tunnel interface. Returns
/// (exit_ip, isp, hosting, country_code).
fn verify_exit(curl: &Path, tun: &str) -> Option<(String, String, bool, String)> {
    let out = Command::new(curl)
        .args(["-fsS", "--max-time", "15", "--interface", tun,
               "http://ip-api.com/json/?fields=status,countryCode,isp,org,hosting,proxy,query"])
        .output().ok()?;
    if !out.status.success() { return None; }
    let j = parse_json(&String::from_utf8_lossy(&out.stdout)).ok()?;
    if j.get("status").map(|v| v.as_str()) != Some("success") { return None; }
    let hosting = j.get("hosting").map(|v| v.as_bool()).unwrap_or(true);
    Some((
        j.get("query").map(|v| v.as_str().to_string()).unwrap_or_default(),
        j.get("isp").map(|v| v.as_str().to_string()).unwrap_or_default(),
        hosting,
        j.get("countryCode").map(|v| v.as_str().to_string()).unwrap_or_default(),
    ))
}

fn tun_device() -> Option<String> {
    std::fs::read_dir("/sys/class/net").ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .find(|n| n.starts_with("tun") || n.starts_with("tap"))
}

/// Connect to the best volunteer for `country`, verifying the
/// exit; tries the next volunteer when verification fails.
fn connect(root: &Path, country: &str) -> Result<J, String> {
    let curl = ensure_tool("curl")?;
    let openvpn = ensure_tool("openvpn")?;
    let servers = fetch_list(&curl)?;
    let candidates = select(&servers, country);
    if candidates.is_empty() {
        return Err(format!("no VPNGate volunteer for country {country} right now"));
    }
    let d = dir(root);
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    write_private(&d.join("auth.txt"), b"vpn\nvpn\n")
        .map_err(|e| e.to_string())?;
    let mut last_err = String::new();
    for (attempt, srv) in candidates.iter().take(MAX_ATTEMPTS).enumerate() {
        stop(root);
        let raw = match b64_decode(&srv.config_b64)
            .and_then(|b| String::from_utf8(b).ok()) {
            Some(t) => t,
            None => { last_err = format!("{}: bad config", srv.hostname); continue; }
        };
        let cfg = sanitize_config(&raw);
        let cfg_path = d.join("current.ovpn");
        if write_private(&cfg_path, cfg.as_bytes()).is_err() {
            return Err("cannot write vpngate/current.ovpn".into());
        }
        let log = std::fs::File::create(d.join("openvpn.log"))
            .map_err(|e| e.to_string())?;
        let child = Command::new(&openvpn)
            .args(["--config", cfg_path.to_str().unwrap_or(""),
                   "--route-nopull",
                   "--auth-user-pass", d.join("auth.txt").to_str().unwrap_or(""),
                   "--writepid", d.join("openvpn.pid").to_str().unwrap_or(""),
                   "--connect-timeout", "20", "--verb", "3"])
            .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::from(log))
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => { last_err = format!("openvpn spawn: {e}"); continue; }
        };
        // Wait for tun + verified exit (up to ~30s).
        let mut verified = None;
        for _ in 0..30 {
            std::thread::sleep(Duration::from_secs(1));
            if let Ok(Some(_)) = child.try_wait() { break; }
            if let Some(tun) = tun_device() {
                if let Some(v) = verify_exit(&curl, &tun) {
                    verified = Some((tun, v));
                    break;
                }
            }
        }
        match verified {
            Some((tun, (exit_ip, isp, hosting, exit_country))) => {
                let residential = is_residential(hosting, &exit_country, country);
                let state = obj(vec![
                    ("enabled", J::Bool(true)),
                    ("country", J::s(country)),
                    ("hostname", J::s(&srv.hostname)),
                    ("server_ip", J::s(&srv.ip)),
                    ("tun", J::s(&tun)),
                    ("exit_ip", J::s(&exit_ip)),
                    ("isp", J::s(&isp)),
                    ("hosting", J::Bool(hosting)),
                    ("exit_country", J::s(&exit_country)),
                    ("residential", J::Bool(residential)),
                    ("attempts", J::Num((attempt + 1) as f64)),
                    ("kill_switch", J::Bool(true)),
                    ("scope", J::s("selected_residential_configs_only")),
                    ("routing", J::s("tun_only_never_direct")),
                    ("dns", J::s("through_tun_only")),
                    ("note", J::s(if residential {
                        "verified residential exit (hosting=false, country match)"
                    } else {
                        "connected but NOT verified residential; do not label residential"
                    })),
                ]);
                save_state(root, &state);
                // Detach: openvpn keeps running via pid file.
                std::mem::forget(child);
                return Ok(state);
            }
            None => {
                last_err = format!("{}: tunnel/exit verification failed", srv.hostname);
                let _ = child.kill();
                stop(root);
            }
        }
    }
    Err(format!("all {MAX_ATTEMPTS} volunteers failed; last: {last_err}"))
}

fn watch(root: PathBuf) {
    if WATCHING.swap(true, Ordering::SeqCst) { return; }
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(60));
        let state = load_state(&root);
        if !state.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
            WATCHING.store(false, Ordering::SeqCst);
            break;
        }
        let country = state.get("country")
            .map(|v| v.as_str().to_string()).unwrap_or_default();
        let healthy = pid_alive(&root).is_some()
            && which("curl").and_then(|c| tun_device()
                .and_then(|t| verify_exit(&c, &t))).is_some();
        if !healthy && country.len() == 2 {
            // Dead volunteer: auto-replace with the next one.
            match connect(&root, &country) {
                Ok(_) => {}
                Err(e) => {
                    // Kill-switch: replacement failed -> auto-disable.
                    // Selected residential configs stay blocked, they
                    // must never fall back to a direct exit.
                    stop(&root);
                    let mut s = state.clone();
                    s.set("enabled", J::Bool(false));
                    s.set("auto_disabled", J::Bool(true));
                    s.set("kill_switch", J::Bool(true));
                    s.set("routing", J::s("blocked_never_direct"));
                    s.set("last_error", J::s(&e));
                    s.set("residential", J::Bool(false));
                    save_state(&root, &s);
                }
            }
        }
    });
}

pub fn status_json(root: &Path) -> String {
    let mut state = load_state(root);
    let running = pid_alive(root).is_some();
    state.set("running", J::Bool(running));
    state.set("openvpn_installed", J::Bool(which("openvpn").is_some()));
    state.set("curl_installed", J::Bool(which("curl").is_some()));
    if !running {
        state.set("residential", J::Bool(false));
    }
    obj(vec![("ok", J::Bool(true)), ("vpngate", state)]).render()
}

pub fn api(root: &Path, method: &str, path: &str, body: &str)
    -> Result<String, (u16, String)> {
    match (method, path) {
        ("GET", "/api/vpngate") => Ok(status_json(root)),
        ("POST", "/api/vpngate/enable") | ("POST", "/api/vpngate/refresh") => {
            let j = parse_json(body).map_err(|e| (400u16, e))?;
            let country = j.get("country").map(|v| v.as_str().trim()
                .to_ascii_uppercase()).unwrap_or_default();
            if country.len() != 2 || !country.chars().all(|c| c.is_ascii_alphabetic()) {
                return Err((400, "country must be a 2-letter code, e.g. JP".into()));
            }
            // Connect in background: panel stays responsive;
            // status endpoint reports the verified result.
            save_state(root, &obj(vec![
                ("enabled", J::Bool(true)),
                ("country", J::s(&country)),
                ("connecting", J::Bool(true)),
                ("kill_switch", J::Bool(true)),
                ("scope", J::s("selected_residential_configs_only")),
                ("routing", J::s("blocked_until_verified_never_direct")),
                ("dns", J::s("through_tun_only")),
                ("residential", J::Bool(false)),
            ]));
            let root2 = root.to_path_buf();
            std::thread::spawn(move || {
                match connect(&root2, &country) {
                    Ok(_) => watch(root2.clone()),
                    Err(e) => save_state(&root2, &obj(vec![
                        ("enabled", J::Bool(false)),
                        ("auto_disabled", J::Bool(true)),
                        ("kill_switch", J::Bool(true)),
                        ("routing", J::s("blocked_never_direct")),
                        ("country", J::s(&country)),
                        ("connecting", J::Bool(false)),
                        ("residential", J::Bool(false)),
                        ("last_error", J::s(&e)),
                    ])),
                }
            });
            Ok(status_json(root))
        }
        ("POST", "/api/vpngate/disable") => {
            stop(root);
            save_state(root, &obj(vec![("enabled", J::Bool(false)),
                ("residential", J::Bool(false))]));
            Ok(status_json(root))
        }
        _ => Err((404, "unknown vpngate endpoint".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n\
vpn1,1.2.3.4,100,20,5000000,Japan,JP,10,100,5,1000,2weeks,op,,Y2xpZW50Cg==\n\
vpn2,5.6.7.8,200,10,9000000,Japan,JP,3,100,5,1000,2weeks,op,hello, world,Y2xpZW50Cg==\n\
vpn3,9.9.9.9,300,5,1000,Korea,KP,1,100,5,1000,2weeks,op,,Y2xpZW50Cg==\n";

    #[test]
    fn parse_and_select() {
        let s = parse_list(FIXTURE);
        assert_eq!(s.len(), 3);
        let jp = select(&s, "JP");
        assert_eq!(jp.len(), 2);
        assert_eq!(jp[0].hostname, "vpn2"); // higher score first
        assert!(select(&s, "US").is_empty());
    }

    #[test]
    fn base64_and_sanitize() {
        assert_eq!(b64_decode("Y2xpZW50Cg==").unwrap(), b"client\n");
        assert!(b64_decode("!!!").is_none());
        let cfg = "client\nscript-security 2\nup /tmp/evil.sh\nplugin x.so\n\
                   redirect-gateway def1\nremote 1.2.3.4 1194\n<ca>\nCERT\n</ca>\n";
        let clean = sanitize_config(cfg);
        assert!(!clean.contains("script-security"));
        assert!(!clean.contains("evil.sh"));
        assert!(!clean.contains("plugin"));
        assert!(!clean.contains("redirect-gateway"));
        assert!(clean.contains("remote 1.2.3.4 1194"));
        assert!(clean.contains("CERT"));
    }

    #[test]
    fn residential_label_rules() {
        assert!(is_residential(false, "JP", "JP"));
        assert!(!is_residential(true, "JP", "JP"));   // hosting
        assert!(!is_residential(false, "KR", "JP"));  // wrong country
    }
}
