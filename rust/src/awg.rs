//! AmneziaWG outbound profiles: link import + managed helper.
//!
//! AWG profiles live inside the multi-profile WireGuard outbound
//! (a profile whose .conf carries Jc/Jmin/... params). Upstream
//! sing-box has no AWG params, so each AWG profile runs a pinned
//! wireproxy-awg helper (userspace amneziawg-go + netstack, no
//! TUN/kernel) exposing loopback SOCKS5; sing-box points a socks
//! outbound at it, urltest-grouped with plain WG endpoints.
//! Helper down / handshake fail = SOCKS refused = fail-closed.
//! The helper's SOCKS is TCP-only (upstream TODO): UDP for
//! AWG-only outbounds is blocked in routing (sandbox merge),
//! never direct.
//!
//! Link import accepts awg:// wg:// amneziawg:// wireguard://
//! in both dialects in the wild: query style
//! (awg://<priv>@host:port?publickey=&address=&jc=...#Name,
//! Throne wg://host:port?private_key=&enable_amnezia=true&...,
//! Shadowrocket wg://host:port?publicKey=&privateKey=&ip=&obfs=)
//! and base64/base64url-of-.conf payloads.
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::helpers::{write_secret_file, J};
use crate::panel_log;

/// Pinned wireproxy-awg release (artem-russkikh/wireproxy-awg,
/// ISC). SHA-256 of the release tarballs as published in the
/// release checksums.txt, verified again on download.
pub const WIREPROXY_VERSION: &str = "v1.0.18";
const SHA256_AMD64: &str =
    "6b9c6d10308cfe8b593b694473ae1feba9f6d91e81db01ea4f9f6a03ec673084";
const SHA256_ARM64: &str =
    "ee05ae8426b78947832c95c39596d5e778f4d485e8208683264c08064f82e7a3";
pub const AWG_PORT_BASE: u16 = 19810;

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
pub fn bin_path(root: &Path) -> PathBuf { base(root).join("bin/wireproxy-awg") }
fn run_dir(root: &Path) -> PathBuf { base(root).join("run") }

/// Service/instance name for one AWG profile helper.
pub fn instance_name(outbound_id: &str, profile_idx: usize) -> String {
    format!("awg-{outbound_id}-p{}", profile_idx + 1)
}

/// Loopback SOCKS port for an AWG profile: the allocated
/// `awg_ports[i]` when present, else a deterministic fallback in
/// the AWG pool (assign_instance_ports normally allocates and
/// persists unique ports on load; the fallback keeps pure config
/// generation and the helper in agreement before that runs).
pub fn profile_port(o: &J, i: usize) -> u16 {
    if let Some(p) = o.get("awg_ports").map(|v| v.as_arr())
        .and_then(|a| a.get(i)).map(|v| v.as_f64() as u16)
        .filter(|p| *p > 0) {
        return p;
    }
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("x");
    let h = crate::crypto::sha256_hex(format!("{id}:{i}").as_bytes());
    let n = u16::from_str_radix(&h[..4], 16).unwrap_or(0) % 400;
    AWG_PORT_BASE + n
}

// ---------------- link parsing ----------------

pub fn is_link(text: &str) -> bool {
    let t = text.trim().to_ascii_lowercase();
    ["awg://", "wg://", "amneziawg://", "wireguard://"]
        .iter().any(|s| t.starts_with(s))
}

/// Percent-decode preserving '+' (base64 keys contain it; the
/// generic url_decode would turn it into a space).
fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                o.push(v); i += 3; continue;
            }
        }
        o.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn alnum_lower(s: &str) -> String {
    s.to_ascii_lowercase().chars()
        .filter(|c| c.is_ascii_alphanumeric()).collect()
}

/// Parse one awg/wg link into (name, normalized .conf). Errors
/// name the missing/invalid field, never echo key values.
pub fn parse_link(text: &str) -> Result<(String, String), String> {
    let text = text.trim();
    let (scheme, rest) = text.split_once("://")
        .ok_or("not an awg:// / wg:// link")?;
    if !matches!(scheme.to_ascii_lowercase().as_str(),
                 "awg" | "wg" | "amneziawg" | "wireguard") {
        return Err(format!("unsupported link scheme '{scheme}://' \
                            (expected awg:// or wg://)"));
    }
    let (rest, frag) = match rest.split_once('#') {
        Some((r, f)) => (r, pct(f)),
        None => (rest, String::new()),
    };
    let name = frag.trim().to_string();
    // Base64-of-.conf dialect: payload has no '@' and no '?',
    // decodes to a config with [Interface].
    if !rest.contains('@') && !rest.contains('?') {
        let payload = pct(rest.trim());
        if let Some(bytes) = crate::crypto::b64_decode(&payload) {
            if let Ok(conf) = String::from_utf8(bytes) {
                if conf.contains("[Interface]") || conf.contains("PrivateKey") {
                    let canon = crate::sandbox::normalize_wg_config(&conf)
                        .map_err(|e| format!("{scheme}:// link: {e}"))?;
                    return Ok((name, canon));
                }
            }
        }
        return Err(format!(
            "{scheme}:// link: payload is neither a query-style link \
             nor base64 of a .conf file"));
    }
    let (authority, query) = match rest.split_once('?') {
        Some((a, q)) => (a, q),
        None => (rest, ""),
    };
    let mut params: Vec<(String, String)> = Vec::new();
    for pair in query.split('&') {
        if pair.is_empty() { continue; }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        params.push((alnum_lower(&pct(k)), pct(v)));
    }
    let get = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| params.iter()
            .find(|(pk, _)| pk == k).map(|(_, v)| v.clone()))
            .filter(|v| !v.trim().is_empty())
    };
    // Authority: [privkey@]host:port (privkey URL-encoded).
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(pct(u)), h),
        None => (None, authority),
    };
    let hostport = pct(hostport);
    let (host, port) = if let Some(r) = hostport.strip_prefix('[') {
        let (h, p) = r.split_once("]:")
            .ok_or("awg/wg link: endpoint must be host:port")?;
        (h.to_string(), p.parse::<u16>()
            .map_err(|_| "awg/wg link: endpoint port is invalid")?)
    } else {
        let (h, p) = hostport.rsplit_once(':')
            .ok_or("awg/wg link: endpoint must be host:port")?;
        (h.to_string(), p.parse::<u16>()
            .map_err(|_| "awg/wg link: endpoint port is invalid")?)
    };
    if host.is_empty() || port == 0
        || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("awg/wg link: endpoint must be host:port".into());
    }
    let endpoint = if host.contains(':') {
        format!("[{host}]:{port}")
    } else { format!("{host}:{port}") };
    let private_key = userinfo
        .or_else(|| get(&["privatekey", "privkey", "secretkey"]))
        .ok_or("awg/wg link: missing private key \
                (before '@' or private_key=)")?;
    let public_key = get(&["publickey", "pubkey", "peerpublickey"])
        .ok_or("awg/wg link: missing publickey")?;
    let address = get(&["address", "localaddress", "ip", "addresses"])
        .ok_or("awg/wg link: missing address")?;
    let mut conf = format!(
        "[Interface]\nPrivateKey = {}\nAddress = {}\n",
        private_key.trim(), address.trim());
    if let Some(dns) = get(&["dns"]) {
        conf += &format!("DNS = {}\n", dns.trim());
    }
    if let Some(mtu) = get(&["mtu"]) {
        conf += &format!("MTU = {}\n", mtu.trim());
    }
    // AWG params, canonical names; obfs/enable_amnezia markers
    // alone (no params) still parse — the params decide.
    for (lower, canon) in crate::sandbox::AWG_PARAMS {
        if let Some(v) = get(&[lower]) {
            conf += &format!("{canon} = {}\n", v.trim());
        }
    }
    conf += &format!("\n[Peer]\nPublicKey = {}\n", public_key.trim());
    if let Some(psk) = get(&["presharedkey", "psk"]) {
        conf += &format!("PresharedKey = {}\n", psk.trim());
    }
    conf += &format!("Endpoint = {endpoint}\n");
    let allowed = get(&["allowedips", "allowedip"])
        .unwrap_or_else(|| "0.0.0.0/0, ::/0".into());
    conf += &format!("AllowedIPs = {}\n", allowed.trim());
    if let Some(k) = get(&["keepalive", "persistentkeepalive"]) {
        conf += &format!("PersistentKeepalive = {}\n", k.trim());
    }
    if let Some(r) = get(&["reserved"]) {
        conf += &format!("Reserved = {}\n", r.trim());
    }
    let canon = crate::sandbox::normalize_wg_config(&conf)
        .map_err(|e| format!("{scheme}:// link: {e}"))?;
    Ok((name, canon))
}

/// Expand pasted profile text into (name, normalized .conf)
/// entries: one or more links (one per line), or a single .conf.
/// Empty name = caller assigns the default profile name.
pub fn expand_profile_text(text: &str)
    -> Result<Vec<(String, String)>, String> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim())
        .filter(|l| !l.is_empty()).collect();
    if !lines.is_empty() && lines.iter().all(|l| is_link(l)) {
        let mut out = Vec::new();
        for l in lines {
            out.push(parse_link(l)?);
        }
        return Ok(out);
    }
    Ok(vec![(String::new(),
             crate::sandbox::normalize_wg_config(text)?)])
}

// ---------------- helper binary ----------------

fn arch_asset() -> Result<(&'static str, &'static str), String> {
    let a = Command::new("uname").arg("-m").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    match a.as_str() {
        "x86_64" | "amd64" => Ok(("wireproxy_linux_amd64.tar.gz", SHA256_AMD64)),
        "aarch64" | "arm64" => Ok(("wireproxy_linux_arm64.tar.gz", SHA256_ARM64)),
        _ => Err(format!(
            "no wireproxy-awg linux/{a} binary in the pinned release; \
             place a binary at bin/wireproxy-awg manually and retry")),
    }
}

/// Download the pinned wireproxy-awg release tarball on first
/// AWG use, verify its published SHA-256, extract `wireproxy`.
/// An existing bin/wireproxy-awg (admin-placed) is used as-is.
pub fn ensure_binary(root: &Path) -> Result<PathBuf, String> {
    let bin = bin_path(root);
    if bin.exists() { return Ok(bin); }
    let (asset, sha) = arch_asset()?;
    let url = format!(
        "https://github.com/artem-russkikh/wireproxy-awg/releases/download/{WIREPROXY_VERSION}/{asset}");
    panel_log::info(root, "awg", &format!(
        "downloading wireproxy-awg {WIREPROXY_VERSION} {url}"));
    let dir = base(root).join("bin");
    let _ = std::fs::create_dir_all(&dir);
    let tmp = dir.join(".wireproxy-awg-download.tar.gz");
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(&tmp).arg(&url).output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "wireproxy-awg download failed (curl exit {:?}): {}",
            out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let (hash, _) = crate::crypto::sha256_file_hex(&tmp, None)
        .map_err(|e| format!("hash downloaded wireproxy-awg: {e}"))?;
    if hash != sha {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "wireproxy-awg SHA-256 mismatch (got {hash}, pinned {sha} \
             for {WIREPROXY_VERSION}/{asset}) — refusing to run it"));
    }
    let extract_dir = dir.join(".wireproxy-awg-extract");
    let _ = std::fs::remove_dir_all(&extract_dir);
    let _ = std::fs::create_dir_all(&extract_dir);
    let out = Command::new("tar")
        .arg("-xzf").arg(&tmp).arg("-C").arg(&extract_dir)
        .output().map_err(|e| format!("tar failed: {e}"))?;
    let _ = std::fs::remove_file(&tmp);
    if !out.status.success() {
        return Err(format!(
            "wireproxy-awg extract failed (tar exit {:?}): {}",
            out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let extracted = extract_dir.join("wireproxy");
    if !extracted.exists() {
        return Err("wireproxy-awg tarball has no wireproxy binary".into());
    }
    std::fs::rename(&extracted, &bin).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_dir_all(&extract_dir);
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&bin,
            std::fs::Permissions::from_mode(0o755));
    }
    panel_log::info(root, "awg",
        "wireproxy-awg downloaded and SHA-256 verified");
    Ok(bin)
}

// ---------------- helper processes ----------------

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 { return false; }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'),
        Err(_) => false,
    }
}
pub fn pid(root: &Path, name: &str) -> Option<i32> {
    std::fs::read_to_string(run_dir(root).join(format!("{name}.pid"))).ok()
        .and_then(|s| s.split_whitespace().next()
            .and_then(|p| p.parse().ok()))
        .filter(|p| pid_alive(*p))
}
pub fn running(root: &Path, name: &str) -> bool { pid(root, name).is_some() }

fn config_path(root: &Path, name: &str) -> PathBuf {
    base(root).join(format!("etc/{name}.conf"))
}

/// wireproxy config for one AWG profile: the normalized profile
/// .conf verbatim + a loopback SOCKS5 section. Pure (tested).
pub fn helper_config(profile_conf: &str, socks_port: u16) -> String {
    format!("{}\n[Socks5]\nBindAddress = 127.0.0.1:{socks_port}\n",
            profile_conf.trim_end())
}

fn stop(root: &Path, name: &str) {
    if let Some(pid) = pid(root, name) {
        let _ = Command::new("kill").arg(pid.to_string()).output();
        for _ in 0..20 {
            if !pid_alive(pid) { break; }
            std::thread::sleep(Duration::from_millis(100));
        }
        if pid_alive(pid) {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
        }
        panel_log::info(root, "awg", &format!("stopped {name} pid={pid}"));
    }
    let _ = std::fs::remove_file(run_dir(root).join(format!("{name}.pid")));
}

/// Stop every AWG helper of one outbound (delete/disable/edit).
pub fn stop_outbound(root: &Path, o: &J) {
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
    for i in 0..crate::outbounds::profiles(o).len().max(1) {
        stop(root, &instance_name(id, i));
    }
    // Sweep stale higher indices from a previously longer list.
    if let Ok(entries) = std::fs::read_dir(run_dir(root)) {
        let prefix = format!("awg-{id}-p");
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if fname.starts_with(&prefix) && fname.ends_with(".pid") {
                stop(root, fname.trim_end_matches(".pid"));
            }
        }
    }
}

pub fn stop_service(root: &Path, name: &str) { stop(root, name); }

/// Kill AWG helpers with no enabled AWG profile behind them.
pub fn cleanup_orphans(root: &Path, outs: &[J]) {
    let mut expected: Vec<String> = Vec::new();
    for o in outs {
        if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
        for (i, (_, cfg)) in crate::outbounds::profiles(o).iter().enumerate() {
            if crate::sandbox::wg_is_awg(cfg) {
                expected.push(instance_name(id, i));
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(run_dir(root)) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let Some(name) = fname.strip_suffix(".pid") else { continue };
            if name.starts_with("awg-")
                && !expected.iter().any(|x| x == name)
                && running(root, name) {
                panel_log::info(root, "awg", &format!(
                    "stopping orphan {name} (no enabled AWG profile)"));
                stop(root, name);
            }
        }
    }
}

fn log_tail(root: &Path, name: &str, n: usize) -> String {
    let tail = std::fs::read_to_string(
        panel_log::log_dir(root).join(format!("{name}.log")))
        .unwrap_or_default();
    let lines: Vec<&str> = tail.lines().rev().take(n).collect();
    lines.into_iter().rev()
        .map(|l| if l.chars().count() > 220 {
            format!("{}…", l.chars().take(220).collect::<String>())
        } else { l.to_string() })
        .collect::<Vec<_>>().join(" | ")
}

fn spawn(root: &Path, name: &str, bin: &Path) -> Result<i32, String> {
    stop(root, name);
    let _ = std::fs::create_dir_all(run_dir(root));
    let _ = std::fs::create_dir_all(panel_log::log_dir(root));
    let log_file = panel_log::log_dir(root).join(format!("{name}.log"));
    if std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0)
        > 2 * 1024 * 1024 {
        let _ = std::fs::rename(&log_file,
            panel_log::log_dir(root).join(format!("{name}.log.1")));
    }
    let out = std::fs::OpenOptions::new().create(true).append(true)
        .open(&log_file).map_err(|e| format!("open {name} log: {e}"))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = Command::new(bin)
        .arg("-c").arg(config_path(root, name))
        .stdout(Stdio::from(out)).stderr(Stdio::from(err))
        .stdin(Stdio::null())
        .spawn().map_err(|e| format!("start {name} ({}): {e}", bin.display()))?;
    let pid = child.id() as i32;
    std::mem::forget(child); // pidfile is our handle, like exitsvc
    write_secret_file(&run_dir(root).join(format!("{name}.pid")),
        &format!("{pid} {}", crate::crypto::now_s()))?;
    panel_log::info(root, "awg", &format!("started {name} pid={pid}"));
    Ok(pid)
}

/// Ensure one AWG profile helper is running with the current
/// profile config and proves egress with a real SOCKS CONNECT
/// (listener-up alone proves nothing: wireproxy binds SOCKS
/// before the AWG handshake completes). Restarts the helper
/// when the generated config changed.
pub fn ensure_profile(root: &Path, o: &J, i: usize)
    -> Result<String, String> {
    let profs = crate::outbounds::profiles(o);
    let (pname, cfg) = profs.get(i)
        .ok_or_else(|| format!("no profile at index {i}"))?;
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
    let name = instance_name(id, i);
    if crate::services::is_stopped(root, &name) {
        return Err(format!("{name} is stopped (services stop flag)"));
    }
    let bin = ensure_binary(root)?;
    let port = profile_port(o, i);
    let want = helper_config(cfg, port);
    let cpath = config_path(root, &name);
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    let changed = std::fs::read_to_string(&cpath)
        .map(|cur| cur != want).unwrap_or(true);
    if changed {
        write_secret_file(&cpath, &want)?;
    }
    if changed || !running(root, &name) {
        // Config-test first: a bad profile fails here with the
        // helper's own message, not as a dead SOCKS port.
        let out = Command::new(&bin).arg("-n").arg("-c").arg(&cpath)
            .output().map_err(|e| format!("wireproxy-awg configtest: {e}"))?;
        if !out.status.success() {
            let msg = format!("{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr));
            let msg = msg.trim().lines().last().unwrap_or("config invalid")
                .chars().take(220).collect::<String>();
            return Err(format!(
                "profile '{pname}': wireproxy-awg rejected the config: {msg}"));
        }
        spawn(root, &name, &bin)?;
    }
    // Prove the tunnel: SOCKS CONNECT through the helper.
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    while std::time::Instant::now() < deadline {
        if !running(root, &name) {
            return Err(format!(
                "profile '{pname}': {name} exited during startup; \
                 last log lines: {}", log_tail(root, &name, 5)));
        }
        match crate::exitsvc::socks_connect_check(port, "example.com", 80) {
            Ok(()) => return Ok(format!(
                "{name} tunnel up (SOCKS CONNECT ok on 127.0.0.1:{port})")),
            Err(e) => last = e,
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Err(format!(
        "profile '{pname}': AWG tunnel did not establish within 30s \
         (UDP egress blocked, wrong AWG params, or server down): {last}; \
         last log lines: {}", log_tail(root, &name, 5)))
}

/// Ensure every AWG profile helper of an outbound. Ok when at
/// least one AWG profile proves egress (urltest handles the
/// rest); Err with per-profile reasons when none does.
pub fn ensure_outbound(root: &Path, o: &J) -> Result<String, String> {
    let profs = crate::outbounds::profiles(o);
    let mut oks: Vec<String> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    for (i, (pname, cfg)) in profs.iter().enumerate() {
        if !crate::sandbox::wg_is_awg(cfg) { continue; }
        match ensure_profile(root, o, i) {
            Ok(m) => oks.push(m),
            Err(e) => errs.push(format!("{pname}: {e}")),
        }
    }
    if oks.is_empty() {
        Err(errs.join("; "))
    } else if errs.is_empty() {
        Ok(oks.join("; "))
    } else {
        Ok(format!("{} ({} AWG profile(s) down: {})",
                   oks.join("; "), errs.len(), errs.join("; ")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated test keys only (valid 44-char base64, 32 bytes).
    const PRIV: &str = "uCTIK+56CPyCvwJxmU5dBfuyJvPuSXAq1FzHdnIxe1Q=";
    const PUB: &str = "QP+A67Z2UBrMgvNIdHv8gPel5URWNLS4B3ZQ2hQIZlg=";
    fn enc(s: &str) -> String {
        s.replace('+', "%2B").replace('/', "%2F").replace('=', "%3D")
    }

    #[test]
    fn query_link_parses() {
        let link = format!(
            "awg://{}@wg.example.com:51820?publickey={}&address=10.8.0.2%2F32&mtu=1280&keepalive=25&jc=4&jmin=40&jmax=70&s1=15&s2=18&s3=20&s4=12&h1=100000-100500&h2=200000-200500&h3=300000-300500&h4=400000-400500#Germany%20AWG",
            enc(PRIV), enc(PUB));
        let (name, conf) = parse_link(&link).unwrap();
        assert_eq!(name, "Germany AWG");
        assert!(crate::sandbox::wg_is_awg(&conf));
        assert!(conf.contains("Jc = 4"));
        assert!(conf.contains("H1 = 100000-100500"));
        assert!(conf.contains("Endpoint = wg.example.com:51820"));
        assert!(conf.contains("PersistentKeepalive = 25"));
    }

    #[test]
    fn throne_and_shadowrocket_links_parse() {
        let throne = format!(
            "wg://wg.example.com:51820?private_key={}&local_address=10.8.0.2%2F32&public_key={}&enable_amnezia=true&jc=5&jmin=50&jmax=100&s1=20&s2=30&h1=111&h2=222&h3=333&h4=444#Throne",
            enc(PRIV), enc(PUB));
        let (name, conf) = parse_link(&throne).unwrap();
        assert_eq!(name, "Throne");
        assert!(crate::sandbox::wg_is_awg(&conf));
        let sr = format!(
            "wg://wg.example.com:51820?publicKey={}&privateKey={}&ip=10.8.0.2%2F32&obfs=amnezia&jc=5&jmin=50&jmax=100&s1=20&s2=30&h1=111&h2=222&h3=333&h4=444",
            enc(PUB), enc(PRIV));
        let (_, conf) = parse_link(&sr).unwrap();
        assert!(crate::sandbox::wg_is_awg(&conf));
    }

    #[test]
    fn base64_conf_link_parses() {
        let conf = format!(
            "[Interface]\nPrivateKey = {PRIV}\nAddress = 10.8.0.2/32\nJc = 4\nJmin = 40\nJmax = 70\nS1 = 15\nS2 = 18\nH1 = 1111\nH2 = 2222\nH3 = 3333\nH4 = 4444\n\n[Peer]\nPublicKey = {PUB}\nEndpoint = wg.example.com:51820\nAllowedIPs = 0.0.0.0/0\n");
        let b64 = crate::crypto::b64(conf.as_bytes())
            .replace('+', "-").replace('/', "_")
            .trim_end_matches('=').to_string();
        let (name, out) = parse_link(&format!("awg://{b64}#Base64%20AWG"))
            .unwrap();
        assert_eq!(name, "Base64 AWG");
        assert!(crate::sandbox::wg_is_awg(&out));
        assert!(out.contains("Jc = 4"));
    }

    #[test]
    fn plain_wg_link_is_not_awg() {
        let link = format!(
            "wg://{}@wg.example.com:51820?publickey={}&address=10.8.0.2%2F32#Plain",
            enc(PRIV), enc(PUB));
        let (_, conf) = parse_link(&link).unwrap();
        assert!(!crate::sandbox::wg_is_awg(&conf));
    }

    #[test]
    fn bad_link_errors_do_not_echo_keys() {
        let link = format!(
            "awg://{}@wg.example.com:51820?address=10.8.0.2%2F32",
            enc(PRIV));
        let e = parse_link(&link).unwrap_err();
        assert!(e.contains("publickey"), "{e}");
        assert!(!e.contains(PRIV));
        let e = parse_link("awg://not-base64!!!").unwrap_err();
        assert!(!e.contains(PRIV));
    }

    #[test]
    fn expand_multiple_links() {
        let l1 = format!("wg://{}@a.example.com:51820?publickey={}&address=10.8.0.2%2F32#A",
                         enc(PRIV), enc(PUB));
        let l2 = format!("awg://{}@b.example.com:51820?publickey={}&address=10.8.0.3%2F32&jc=4&jmin=40&jmax=70&s1=15&s2=18&h1=1111&h2=2222&h3=3333&h4=4444#B",
                         enc(PRIV), enc(PUB));
        let out = expand_profile_text(&format!("{l1}\n{l2}")).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, "A");
        assert!(!crate::sandbox::wg_is_awg(&out[0].1));
        assert!(crate::sandbox::wg_is_awg(&out[1].1));
    }

    #[test]
    fn helper_config_shape() {
        let c = helper_config("[Interface]\nPrivateKey = x\n", 19810);
        assert!(c.contains("[Socks5]\nBindAddress = 127.0.0.1:19810"));
    }
}
