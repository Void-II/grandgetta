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
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use crate::helpers::{obj, parse_json, J};

static WATCHING: AtomicBool = AtomicBool::new(false);
const LIST_URL: &str = "https://www.vpngate.net/api/iphone/";
const MAX_ATTEMPTS: usize = 5;
/// Dedicated interface name: never guess "some tun/tap" — another
/// VPN's interface must never be mistaken for ours (audit F1).
pub const TUN_DEV: &str = "gg-vpngate0";
/// Serializes enable/disable/refresh/watch reconnect (audit F4).
static OP_LOCK: Mutex<()> = Mutex::new(());
/// Bumped on every enable/disable; a connect that finishes after
/// a newer operation started must not resurrect stale state.
static GENERATION: AtomicU64 = AtomicU64::new(0);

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

/// Allowlist sanitizer: the volunteer config is untrusted input.
/// Only known-safe client directives survive; everything else
/// (scripts, plugins, management, routing, dev, unknown keys)
/// is dropped. Inline blocks limited to ca/cert/key/tls-*.
pub fn sanitize_config(text: &str) -> String {
    const ALLOW: &[&str] = &[
        "client", "proto", "remote", "resolv-retry", "nobind",
        "persist-key", "persist-tun", "cipher", "data-ciphers",
        "auth", "remote-cert-tls", "tls-version-min", "key-direction",
        "connect-retry", "connect-timeout", "verb", "mute",
        "reneg-sec", "explicit-exit-notify", "float", "tun-mtu",
        "mssfix", "sndbuf", "rcvbuf", "fast-io", "comp-lzo",
        "compress", "allow-compression", "server-poll-timeout",
        "hand-window", "tran-window", "inactive", "ping",
        "ping-restart", "keepalive", "auth-nocache", "tls-client",
        "ns-cert-type", "verify-x509-name", "remote-random",
    ];
    const BLOCKS: &[&str] = &["<ca>", "<cert>", "<key>", "<tls-auth>", "<tls-crypt>", "<tls-crypt-v2>"];
    let mut out = String::new();
    let mut in_block = false;
    for line in text.lines() {
        let t = line.trim();
        if in_block {
            out.push_str(line); out.push('\n');
            if t.starts_with("</") { in_block = false; }
            continue;
        }
        if t.starts_with('<') {
            if BLOCKS.contains(&t.to_ascii_lowercase().as_str()) {
                in_block = true;
                out.push_str(line); out.push('\n');
            }
            continue;
        }
        let key = t.split_whitespace().next().unwrap_or("")
            .trim_start_matches('-').to_ascii_lowercase();
        if ALLOW.contains(&key.as_str()) {
            out.push_str(line); out.push('\n');
        }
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
    // Permissions BEFORE any secret byte is written (audit F6):
    // create with 0600, and tighten an existing file first.
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
    let mut f = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(bytes)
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

/// Process start-time (field 22 of /proc/<pid>/stat): with the
/// pid it uniquely identifies one process incarnation, so a
/// recycled pid is never killed (audit F7).
fn proc_starttime(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm may contain spaces/parens; fields after last ')'.
    let rest = stat.rsplit(')').next()?;
    rest.split_whitespace().nth(19).map(|v| v.to_string())
}

fn pid_file(root: &Path) -> PathBuf { dir(root).join("openvpn.pid") }

/// Only OUR openvpn counts: cmdline must name openvpn and our
/// config, and the recorded start-time must still match.
fn pid_alive(root: &Path) -> Option<u32> {
    let raw = std::fs::read_to_string(pid_file(root)).ok()?;
    let mut it = raw.split_whitespace();
    let pid: u32 = it.next()?.parse().ok()?;
    let recorded_start = it.next().map(|v| v.to_string());
    let cmdline = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let cmd = String::from_utf8_lossy(&cmdline).replace('\0', " ");
    if !cmd.contains("openvpn") || !cmd.contains("current.ovpn") {
        return None;
    }
    if let Some(start) = recorded_start {
        if proc_starttime(pid).as_deref() != Some(start.as_str()) {
            return None;
        }
    }
    Some(pid)
}

fn record_pid(root: &Path, pid: u32) {
    let start = proc_starttime(pid).unwrap_or_default();
    let _ = write_private(&pid_file(root), format!("{pid} {start}\n").as_bytes());
}

fn stop(root: &Path) {
    if let Some(pid) = pid_alive(root) {
        let _ = Command::new("kill").arg(pid.to_string()).status();
    }
    let _ = std::fs::remove_file(pid_file(root));
}

/// Parse an ipapi.is response. hosting = is_datacenter (or a
/// hosting company type); fail-closed on missing fields.
pub fn parse_exit(json: &str) -> Option<(String, String, bool, String)> {
    let j = parse_json(json).ok()?;
    let ip = j.get("ip").map(|v| v.as_str().to_string()).unwrap_or_default();
    if ip.is_empty() { return None; }
    let loc = j.get("location").cloned().unwrap_or(J::Null);
    let country = loc.get("country_code")
        .map(|v| v.as_str().to_string()).unwrap_or_default();
    if country.is_empty() { return None; }
    let company = j.get("company").cloned().unwrap_or(J::Null);
    let ctype = company.get("type").map(|v| v.as_str()).unwrap_or("");
    let hosting = j.get("is_datacenter").map(|v| v.as_bool()).unwrap_or(true)
        || ctype.eq_ignore_ascii_case("hosting");
    let isp = company.get("name").map(|v| v.as_str().to_string())
        .unwrap_or_default();
    Some((ip, isp, hosting, country))
}

/// Verify exit through OUR tunnel interface over HTTPS only
/// (audit F2: plain HTTP let the volunteer forge the answer).
/// Returns (exit_ip, isp, hosting, country_code).
fn verify_exit(curl: &Path, tun: &str) -> Option<(String, String, bool, String)> {
    if tun != TUN_DEV { return None; }
    let out = Command::new(curl)
        .args(["-fsS", "--max-time", "15", "--interface", tun,
               "https://api.ipapi.is/"])
        .output().ok()?;
    if !out.status.success() { return None; }
    parse_exit(&String::from_utf8_lossy(&out.stdout))
}

fn tun_device() -> Option<String> {
    // Exact dedicated name only — never another VPN's tun/tap.
    if Path::new(&format!("/sys/class/net/{TUN_DEV}")).exists() {
        Some(TUN_DEV.to_string())
    } else { None }
}

/// Connect to the best volunteer for `country`, verifying the
/// exit; tries the next volunteer when verification fails.
fn connect(root: &Path, country: &str, generation: u64) -> Result<J, String> {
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
                   "--dev", TUN_DEV, "--dev-type", "tun",
                   "--route-nopull",
                   "--auth-user-pass", d.join("auth.txt").to_str().unwrap_or(""),
                   "--connect-timeout", "20", "--verb", "3"])
            .stdout(Stdio::from(log.try_clone().map_err(|e| e.to_string())?))
            .stderr(Stdio::from(log))
            .spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(e) => { last_err = format!("openvpn spawn: {e}"); continue; }
        };
        record_pid(root, child.id());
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
                    // Honest (audit F3): no engine routing is
                    // wired to this tunnel yet, so no kill-switch
                    // or never-direct claim is made.
                    ("kill_switch", J::Bool(false)),
                    ("kill_switch_proven", J::Bool(false)),
                    ("scope", J::s("panel_exit_only_not_routed")),
                    ("routing", J::s("not_routed_to_configs_yet")),
                    ("dns", J::s("not_routed_to_configs_yet")),
                    ("note", J::s(if residential {
                        "verified residential exit (hosting=false, country match)"
                    } else {
                        "connected but NOT verified residential; do not label residential"
                    })),
                ]);
                if GENERATION.load(Ordering::SeqCst) != generation {
                    let _ = child.kill();
                    stop(root);
                    return Err("superseded by a newer operation".into());
                }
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
        let _guard = OP_LOCK.lock().unwrap();
        let healthy = pid_alive(&root).is_some()
            && which("curl").and_then(|c| tun_device()
                .and_then(|t| verify_exit(&c, &t))).is_some();
        if !healthy && country.len() == 2 {
            // Dead volunteer: auto-replace with the next one.
            match connect(&root, &country, GENERATION.load(Ordering::SeqCst)) {
                Ok(_) => {}
                Err(e) => {
                    // Kill-switch: replacement failed -> auto-disable.
                    // Selected residential configs stay blocked, they
                    // must never fall back to a direct exit.
                    stop(&root);
                    let mut s = state.clone();
                    s.set("enabled", J::Bool(false));
                    s.set("auto_disabled", J::Bool(true));
                    s.set("kill_switch", J::Bool(false));
                    s.set("routing", J::s("not_routed_to_configs_yet"));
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
            let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            save_state(root, &obj(vec![
                ("enabled", J::Bool(true)),
                ("country", J::s(&country)),
                ("connecting", J::Bool(true)),
                ("kill_switch", J::Bool(false)),
                ("kill_switch_proven", J::Bool(false)),
                ("scope", J::s("panel_exit_only_not_routed")),
                ("routing", J::s("not_routed_to_configs_yet")),
                ("dns", J::s("not_routed_to_configs_yet")),
                ("residential", J::Bool(false)),
            ]));
            let root2 = root.to_path_buf();
            std::thread::spawn(move || {
                let _guard = OP_LOCK.lock().unwrap();
                match connect(&root2, &country, generation) {
                    Ok(_) => watch(root2.clone()),
                    Err(e) => if GENERATION.load(Ordering::SeqCst) == generation {
                        save_state(&root2, &obj(vec![
                        ("enabled", J::Bool(false)),
                        ("auto_disabled", J::Bool(true)),
                        ("kill_switch", J::Bool(false)),
                        ("routing", J::s("not_routed_to_configs_yet")),
                        ("country", J::s(&country)),
                        ("connecting", J::Bool(false)),
                        ("residential", J::Bool(false)),
                        ("last_error", J::s(&e)),
                    ])) },
                }
            });
            Ok(status_json(root))
        }
        ("POST", "/api/vpngate/disable") => {
            GENERATION.fetch_add(1, Ordering::SeqCst);
            let _guard = OP_LOCK.lock().unwrap();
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
    fn sanitize_allowlist_drops_unknown_and_dev() {
        let cfg = "client\ndev tun9\ndev-type tap\nunknown-evil x\n                   tls-crypt-v2 /etc/passwd\nremote 1.2.3.4 1194\n                   <tls-auth>\nKEY\n</tls-auth>\n<evil>\nX\n</evil>\n";
        let clean = sanitize_config(cfg);
        assert!(!clean.contains("tun9") && !clean.contains("tap"));
        assert!(!clean.contains("unknown-evil"));
        assert!(!clean.contains("/etc/passwd"));
        assert!(!clean.contains("<evil>"));
        assert!(clean.contains("remote 1.2.3.4 1194"));
        assert!(clean.contains("KEY"));
    }

    #[test]
    fn exit_parser_https_shape_fail_closed() {
        let ok = parse_exit(r#"{"ip":"1.2.3.4","is_datacenter":false,
            "location":{"country_code":"JP"},
            "company":{"name":"Home ISP","type":"isp"}}"#).unwrap();
        assert_eq!(ok, ("1.2.3.4".into(), "Home ISP".into(), false, "JP".into()));
        let dc = parse_exit(r#"{"ip":"1.2.3.4","is_datacenter":true,
            "location":{"country_code":"JP"},"company":{"type":"hosting"}}"#).unwrap();
        assert!(dc.2);
        assert!(parse_exit("{}").is_none());
        assert!(parse_exit("not json").is_none());
    }

    #[test]
    fn write_private_is_0600_and_pid_identity() {
        let d = std::env::temp_dir().join(format!("gg-vg-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("auth.txt");
        std::fs::write(&f, "old").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        write_private(&f, b"vpn\nvpn\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // A pid file pointing at THIS test process (not openvpn)
        // must never be treated as our tunnel or killed.
        let root = d.clone();
        std::fs::create_dir_all(dir(&root)).unwrap();
        std::fs::write(pid_file(&root), format!("{} 1\n", std::process::id())).unwrap();
        assert_eq!(pid_alive(&root), None);
        stop(&root); // must not kill the test process
    }

    #[test]
    fn residential_label_rules() {
        assert!(is_residential(false, "JP", "JP"));
        assert!(!is_residential(true, "JP", "JP"));   // hosting
        assert!(!is_residential(false, "KR", "JP"));  // wrong country
    }
}
