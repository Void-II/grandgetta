//! Xray-core helper for outbounds sing-box cannot run: VLESS
//! with Xray encryption (`mlkem768x25519plus...`, encryption !=
//! none) and XHTTP/SplitHTTP transport (vless/vmess/trojan).
//!
//! Same managed-helper pattern as AWG (crate::awg): one pinned
//! official Xray-core process per such outbound, exposing an
//! authenticated loopback SOCKS5 (TCP + UDP ASSOCIATE); sing-box
//! points a socks outbound at it. Helper down / server down =
//! SOCKS refused or CONNECT failed = fail-closed, never direct.
//! UDP rides SOCKS UDP ASSOCIATE into the VLESS/VMess/Trojan
//! outbound; if the path fails, UDP is dropped by the helper,
//! not leaked.
//!
//! TLS note: Xray >= 26 removed `allowInsecure`. A record with
//! allow_insecure and no cert pin therefore runs with verified
//! TLS in the helper (valid-cert servers keep working; a
//! self-signed server needs pin_sha256, which the helper
//! enforces as pinnedPeerCertSha256 — stronger than sing-box,
//! which cannot enforce cert-fingerprint pins at all).
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::helpers::{obj, parse_json, write_secret_file, J};
use crate::panel_log;

/// Pinned official Xray-core release (XTLS/Xray-core, MPL-2.0).
/// SHA-256 of the release zips as published in the release
/// `.dgst` files, verified again on download.
pub const XRAY_VERSION: &str = "v26.12.22";
const SHA256_AMD64: &str =
    "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e";
const SHA256_ARM64: &str =
    "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6";
pub const XRAY_PORT_BASE: u16 = 20220;

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
pub fn bin_path(root: &Path) -> PathBuf { base(root).join("bin/xray") }
fn run_dir(root: &Path) -> PathBuf { base(root).join("run") }

fn g<'a>(o: &'a J, k: &str) -> &'a str {
    o.get(k).map(|v| v.as_str()).unwrap_or("")
}

/// True when this outbound must run through the Xray helper:
/// VLESS encryption other than none, or XHTTP transport.
pub fn needs_xray(o: &J) -> bool {
    let ty = g(o, "type");
    if ty == "vless" {
        let enc = g(o, "encryption").trim();
        if !enc.is_empty() && enc != "none" { return true; }
    }
    matches!(ty, "vless" | "vmess" | "trojan")
        && matches!(g(o, "transport"), "xhttp" | "splithttp")
}

/// Service/instance name for one outbound's Xray helper.
pub fn instance_name(outbound_id: &str) -> String {
    format!("xray-{outbound_id}")
}

/// Loopback SOCKS port: allocated `xray_port` when present, else
/// a deterministic fallback in the Xray pool (assign_instance_
/// ports normally allocates unique ports; the fallback keeps
/// pure config generation and the helper in agreement).
pub fn helper_port(o: &J) -> u16 {
    if let Some(p) = o.get("xray_port").map(|v| v.as_f64() as u16)
        .filter(|p| *p > 0) {
        return p;
    }
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("x");
    let h = crate::crypto::sha256_hex(format!("xray:{id}").as_bytes());
    let n = u16::from_str_radix(&h[..4], 16).unwrap_or(0) % 400;
    XRAY_PORT_BASE + n
}

/// SOCKS credentials for the helper listener. Derived from the
/// outbound's own secret (uuid/password) + id, so sing-box
/// config generation and the helper config agree without a
/// stored credential; loopback-only, and the password never
/// appears in public rows or logs.
pub fn socks_auth(o: &J) -> (String, String) {
    let id = g(o, "id");
    let secret = if !g(o, "uuid").is_empty() { g(o, "uuid") }
        else { g(o, "password") };
    let h = crate::crypto::sha256_hex(
        format!("xray-socks:{id}:{secret}:{}", g(o, "encryption"))
            .as_bytes());
    (format!("gg-{id}"), h[..32].to_string())
}

fn extra_str(o: &J, k: &str) -> String {
    o.get("extra").and_then(|e| e.get(k))
        .map(|v| v.as_str().to_string()).unwrap_or_default()
}

/// pin_sha256 (hex or base64) -> lowercase hex for Xray's
/// pinnedPeerCertSha256. Empty when unparseable.
fn pin_hex(pin: &str) -> String {
    let pin = pin.trim();
    if pin.len() == 64 && pin.chars().all(|c| c.is_ascii_hexdigit()) {
        return pin.to_ascii_lowercase();
    }
    if let Some(bytes) = crate::crypto::b64_decode(pin) {
        if bytes.len() == 32 {
            return bytes.iter().map(|b| format!("{b:02x}")).collect();
        }
    }
    String::new()
}

/// Xray streamSettings for a record (flat modern shape).
fn stream_settings(o: &J) -> J {
    let transport = match g(o, "transport") {
        "splithttp" => "xhttp",
        "" => "tcp",
        t => t,
    };
    let security = match g(o, "security") {
        "" => "none",
        s => s,
    };
    let host = if !g(o, "host").is_empty() { g(o, "host") }
        else { g(o, "server") };
    let sni = if !g(o, "sni").is_empty() { g(o, "sni") } else { host };
    let mut ss = obj(vec![
        ("network", J::s(transport)),
        ("security", J::s(security)),
    ]);
    if security == "tls" {
        let mut tls = obj(vec![("serverName", J::s(sni))]);
        if !g(o, "fingerprint").is_empty() {
            tls.set("fingerprint", J::s(g(o, "fingerprint")));
        }
        let alpn: Vec<J> = g(o, "alpn").split(',')
            .map(|t| t.trim()).filter(|t| !t.is_empty())
            .map(J::s).collect();
        if !alpn.is_empty() { tls.set("alpn", J::Arr(alpn)); }
        let pin = pin_hex(g(o, "pin_sha256"));
        if !pin.is_empty() {
            tls.set("pinnedPeerCertSha256", J::s(&pin));
        }
        let vcn = extra_str(o, "vcn");
        if !vcn.trim().is_empty() {
            tls.set("verifyPeerCertByName", J::s(vcn.trim()));
        }
        // allow_insecure with no pin: Xray >= 26 has no insecure
        // switch; verified TLS stands (module doc). Never emit
        // the removed allowInsecure key — it fails config load.
        ss.set("tlsSettings", tls);
    } else if security == "reality" {
        let mut rs = obj(vec![
            ("serverName", J::s(sni)),
            ("publicKey", J::s(g(o, "public_key"))),
            ("shortId", J::s(g(o, "short_id"))),
        ]);
        if !g(o, "fingerprint").is_empty() {
            rs.set("fingerprint", J::s(g(o, "fingerprint")));
        }
        let spx = extra_str(o, "spx");
        if !spx.trim().is_empty() {
            rs.set("spiderX", J::s(spx.trim()));
        }
        ss.set("realitySettings", rs);
    }
    let ws_host = if !g(o, "ws_host").is_empty() { g(o, "ws_host") }
        else { sni };
    match transport {
        "ws" => {
            let path = if g(o, "path").is_empty() { "/ws" }
                else { g(o, "path") };
            let mut ws = obj(vec![("path", J::s(path))]);
            if !ws_host.is_empty() {
                ws.set("headers", obj(vec![("Host", J::s(ws_host))]));
            }
            ss.set("wsSettings", ws);
        }
        "httpupgrade" => {
            let path = if g(o, "path").is_empty() { "/ws" }
                else { g(o, "path") };
            let mut hu = obj(vec![("path", J::s(path))]);
            if !ws_host.is_empty() { hu.set("host", J::s(ws_host)); }
            ss.set("httpupgradeSettings", hu);
        }
        "grpc" => {
            let svc = if g(o, "service_name").is_empty() { "grpc" }
                else { g(o, "service_name") };
            let mut gr = obj(vec![("serviceName", J::s(svc))]);
            if extra_str(o, "mode") == "multi" {
                gr.set("multiMode", J::Bool(true));
            }
            if !ws_host.is_empty() && ws_host != host {
                gr.set("authority", J::s(ws_host));
            }
            ss.set("grpcSettings", gr);
        }
        "xhttp" => {
            // Advanced settings ride in extra.extra (JSON object
            // string from the link `extra=` param / Xray JSON
            // xhttpSettings remainder); host/path/mode on the
            // record win over it.
            let mut xh = match parse_json(extra_str(o, "extra").trim()) {
                Ok(J::Obj(m)) => J::Obj(m),
                _ => obj(vec![]),
            };
            let path = if g(o, "path").is_empty() { "/" }
                else { g(o, "path") };
            xh.set("path", J::s(path));
            if !ws_host.is_empty() { xh.set("host", J::s(ws_host)); }
            let mode = extra_str(o, "mode");
            if !mode.trim().is_empty() {
                xh.set("mode", J::s(mode.trim()));
            }
            ss.set("xhttpSettings", xh);
        }
        _ => {}
    }
    ss
}

/// Full Xray helper config for one outbound: authenticated
/// loopback SOCKS inbound (UDP on) -> the outbound itself.
/// Pure (tested); contains secrets, written via write_secret_file.
pub fn helper_config(o: &J) -> J {
    let ty = g(o, "type");
    let host = if !g(o, "host").is_empty() { g(o, "host") }
        else { g(o, "server") };
    let port = o.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    let mut settings = obj(vec![
        ("address", J::s(host)),
        ("port", J::Num(port)),
    ]);
    match ty {
        "vless" => {
            settings.set("id", J::s(g(o, "uuid")));
            let enc = g(o, "encryption").trim();
            settings.set("encryption",
                J::s(if enc.is_empty() { "none" } else { enc }));
            if !g(o, "flow").is_empty() {
                settings.set("flow", J::s(g(o, "flow")));
            }
        }
        "vmess" => {
            settings.set("id", J::s(g(o, "uuid")));
            let cipher = g(o, "cipher");
            settings.set("security",
                J::s(if cipher.is_empty() { "auto" } else { cipher }));
            settings.set("alterId", J::Num(
                o.get("alter_id").map(|v| v.as_f64()).unwrap_or(0.0)));
        }
        _ => { // trojan
            settings.set("password", J::s(g(o, "password")));
        }
    }
    let (user, pass) = socks_auth(o);
    obj(vec![
        ("log", obj(vec![("loglevel", J::s("warning"))])),
        ("inbounds", J::Arr(vec![obj(vec![
            ("tag", J::s("socks-in")),
            ("listen", J::s("127.0.0.1")),
            ("port", J::Num(helper_port(o) as f64)),
            ("protocol", J::s("socks")),
            ("settings", obj(vec![
                ("auth", J::s("password")),
                ("accounts", J::Arr(vec![obj(vec![
                    ("user", J::s(&user)),
                    ("pass", J::s(&pass)),
                ])])),
                ("udp", J::Bool(true)),
                ("ip", J::s("127.0.0.1")),
            ])),
        ])])),
        ("outbounds", J::Arr(vec![obj(vec![
            ("tag", J::s("proxy")),
            ("protocol", J::s(ty)),
            ("settings", settings),
            ("streamSettings", stream_settings(o)),
        ])])),
    ])
}

// ---------------- helper binary ----------------

fn arch_asset() -> Result<(&'static str, &'static str), String> {
    let a = Command::new("uname").arg("-m").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    match a.as_str() {
        "x86_64" | "amd64" => Ok(("Xray-linux-64.zip", SHA256_AMD64)),
        "aarch64" | "arm64" => Ok(("Xray-linux-arm64-v8a.zip", SHA256_ARM64)),
        _ => Err(format!(
            "no Xray-core linux/{a} binary in the pinned release; \
             place a binary at bin/xray manually and retry")),
    }
}

/// Extract the `xray` member of the release zip. unzip is
/// installed by install.sh on package-manager hosts; python3 /
/// busybox are fallbacks for minimal sandboxes.
fn extract_zip_member(zip: &Path, dest: &Path) -> Result<(), String> {
    let attempts: Vec<(&str, Vec<String>)> = vec![
        ("unzip", vec!["-p".into(), zip.display().to_string(),
                       "xray".into()]),
        ("busybox", vec!["unzip".into(), "-p".into(),
                         zip.display().to_string(), "xray".into()]),
        ("python3", vec!["-c".into(),
            "import sys,zipfile;sys.stdout.buffer.write(\
             zipfile.ZipFile(sys.argv[1]).read('xray'))".into(),
            zip.display().to_string()]),
    ];
    let mut last = String::new();
    for (prog, args) in attempts {
        match Command::new(prog).args(&args).output() {
            Ok(out) if out.status.success() && out.stdout.len() > 1_000_000 => {
                std::fs::write(dest, &out.stdout)
                    .map_err(|e| format!("write xray binary: {e}"))?;
                return Ok(());
            }
            Ok(out) => last = format!(
                "{prog} exit {:?}: {}", out.status.code(),
                String::from_utf8_lossy(&out.stderr).trim()),
            Err(e) => last = format!("{prog}: {e}"),
        }
    }
    Err(format!(
        "cannot extract the Xray release zip ({last}); install \
         unzip (apt install unzip) or place a binary at {} manually",
        dest.display()))
}

/// Download the pinned Xray-core release zip on first use,
/// verify its published SHA-256, extract `xray`. An existing
/// bin/xray (admin-placed) is used as-is.
pub fn ensure_binary(root: &Path) -> Result<PathBuf, String> {
    let bin = bin_path(root);
    if bin.exists() { return Ok(bin); }
    let (asset, sha) = arch_asset()?;
    let url = format!(
        "https://github.com/XTLS/Xray-core/releases/download/{XRAY_VERSION}/{asset}");
    panel_log::info(root, "xray", &format!(
        "downloading Xray-core {XRAY_VERSION} {url}"));
    let dir = base(root).join("bin");
    let _ = std::fs::create_dir_all(&dir);
    let tmp = dir.join(".xray-download.zip");
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(&tmp).arg(&url).output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "Xray-core download failed (curl exit {:?}): {}",
            out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let (hash, _) = crate::crypto::sha256_file_hex(&tmp, None)
        .map_err(|e| format!("hash downloaded Xray-core: {e}"))?;
    if hash != sha {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "Xray-core SHA-256 mismatch (got {hash}, pinned {sha} \
             for {XRAY_VERSION}/{asset}) — refusing to run it"));
    }
    let extracted = dir.join(".xray-extracted");
    let res = extract_zip_member(&tmp, &extracted);
    let _ = std::fs::remove_file(&tmp);
    res?;
    std::fs::rename(&extracted, &bin).map_err(|e| e.to_string())?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&bin,
            std::fs::Permissions::from_mode(0o755));
    }
    panel_log::info(root, "xray",
        "Xray-core downloaded and SHA-256 verified");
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
    base(root).join(format!("etc/{name}.json"))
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
        panel_log::info(root, "xray", &format!("stopped {name} pid={pid}"));
    }
    let _ = std::fs::remove_file(run_dir(root).join(format!("{name}.pid")));
}

/// Stop one outbound's Xray helper (delete/disable/edit).
pub fn stop_outbound(root: &Path, o: &J) {
    stop(root, &instance_name(g(o, "id")));
}

pub fn stop_service(root: &Path, name: &str) { stop(root, name); }

/// Kill Xray helpers with no enabled helper-backed outbound.
pub fn cleanup_orphans(root: &Path, outs: &[J]) {
    let expected: Vec<String> = outs.iter()
        .filter(|o| o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
            && needs_xray(o))
        .map(|o| instance_name(g(o, "id")))
        .collect();
    if let Ok(entries) = std::fs::read_dir(run_dir(root)) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let Some(name) = fname.strip_suffix(".pid") else { continue };
            if name.starts_with("xray-")
                && !expected.iter().any(|x| x == name)
                && running(root, name) {
                panel_log::info(root, "xray", &format!(
                    "stopping orphan {name} (no enabled Xray-helper outbound)"));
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
        .arg("run").arg("-c").arg(config_path(root, name))
        .stdout(Stdio::from(out)).stderr(Stdio::from(err))
        .stdin(Stdio::null())
        .spawn().map_err(|e| format!("start {name} ({}): {e}", bin.display()))?;
    let pid = child.id() as i32;
    std::mem::forget(child); // pidfile is our handle, like exitsvc
    write_secret_file(&run_dir(root).join(format!("{name}.pid")),
        &format!("{pid} {}", crate::crypto::now_s()))?;
    panel_log::info(root, "xray", &format!("started {name} pid={pid}"));
    Ok(pid)
}

/// Authenticated SOCKS5 CONNECT probe through the helper.
fn socks_connect_check(port: u16, user: &str, pass: &str,
                       host: &str, dest_port: u16) -> Result<(), String> {
    let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(),
        Duration::from_secs(5))
        .map_err(|e| format!("socks 127.0.0.1:{port} connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(&[5, 1, 2]).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).map_err(|e| format!("socks greeting: {e}"))?;
    if buf != [5, 2] {
        return Err(format!("socks greeting rejected: {buf:?}"));
    }
    let mut auth = vec![1u8, user.len() as u8];
    auth.extend_from_slice(user.as_bytes());
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass.as_bytes());
    s.write_all(&auth).map_err(|e| e.to_string())?;
    s.read_exact(&mut buf).map_err(|e| format!("socks auth: {e}"))?;
    if buf != [1, 0] { return Err("socks auth rejected".into()); }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&dest_port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)
        .map_err(|e| format!("socks connect reply: {e}"))?;
    if head[1] != 0 {
        return Err(format!(
            "socks CONNECT to {host}:{dest_port} failed, reply \
             code {} (server unreachable, wrong credentials, or \
             encryption/transport mismatch)", head[1]));
    }
    let extra = match head[3] {
        1 => 4 + 2,
        3 => { let mut l = [0u8; 1];
               s.read_exact(&mut l).map_err(|e| e.to_string())?;
               l[0] as usize + 2 }
        4 => 16 + 2,
        _ => return Err("socks reply: unknown address type".into()),
    };
    let mut sink = vec![0u8; extra];
    s.read_exact(&mut sink).map_err(|e| e.to_string())?;
    Ok(())
}

/// Ensure one outbound's Xray helper is running with the current
/// record and proves egress with a real SOCKS CONNECT (listener-
/// up alone proves nothing). Restarts on config change.
pub fn ensure_outbound(root: &Path, o: &J) -> Result<String, String> {
    let id = g(o, "id");
    let name = instance_name(id);
    if crate::services::is_stopped(root, &name) {
        return Err(format!("{name} is stopped (services stop flag)"));
    }
    let bin = ensure_binary(root)?;
    let port = helper_port(o);
    let want = helper_config(o).render();
    let cpath = config_path(root, &name);
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    let changed = std::fs::read_to_string(&cpath)
        .map(|cur| cur != want).unwrap_or(true);
    if changed {
        write_secret_file(&cpath, &want)?;
    }
    if changed || !running(root, &name) {
        // Config-test first: a bad record fails here with Xray's
        // own message, not as a dead SOCKS port.
        let out = Command::new(&bin)
            .args(["run", "-test", "-c"]).arg(&cpath)
            .output().map_err(|e| format!("xray configtest: {e}"))?;
        if !out.status.success() {
            let msg = format!("{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr));
            let msg = msg.trim().lines().last().unwrap_or("config invalid")
                .chars().take(300).collect::<String>();
            return Err(format!(
                "Xray-core rejected the outbound config: {msg}"));
        }
        spawn(root, &name, &bin)?;
    }
    let (user, pass) = socks_auth(o);
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut last = String::new();
    while std::time::Instant::now() < deadline {
        if !running(root, &name) {
            return Err(format!(
                "{name} exited during startup; last log lines: {}",
                log_tail(root, &name, 5)));
        }
        match socks_connect_check(port, &user, &pass, "example.com", 80) {
            Ok(()) => return Ok(format!(
                "{name} tunnel up (Xray {XRAY_VERSION} SOCKS \
                 CONNECT ok on 127.0.0.1:{port})")),
            Err(e) => last = e,
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Err(format!(
        "Xray helper did not establish within 30s (server down, \
         wrong uuid/encryption, or egress blocked): {last}; last \
         log lines: {}", log_tail(root, &name, 5)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::helpers::parse_json;

    // Generated test values only.
    const UUID: &str = "11111111-2222-4333-8444-555555555555";
    const ENC: &str =
        "mlkem768x25519plus.native.0rtt.g8ODLDXWUOCRIkaHqpMzxl9R45ednoPjOefE1zNOIiQ";

    fn rec(json: &str) -> J { parse_json(json).unwrap() }

    #[test]
    fn needs_xray_matrix() {
        let enc = rec(&format!(
            r#"{{"type":"vless","encryption":"{ENC}","transport":"tcp"}}"#));
        assert!(needs_xray(&enc));
        let plain = rec(r#"{"type":"vless","encryption":"none","transport":"tcp"}"#);
        assert!(!needs_xray(&plain));
        let blank = rec(r#"{"type":"vless","transport":"ws"}"#);
        assert!(!needs_xray(&blank));
        for ty in ["vless", "vmess", "trojan"] {
            let x = rec(&format!(r#"{{"type":"{ty}","transport":"xhttp"}}"#));
            assert!(needs_xray(&x), "{ty}");
            let s = rec(&format!(r#"{{"type":"{ty}","transport":"splithttp"}}"#));
            assert!(needs_xray(&s), "{ty}");
        }
        let ss = rec(r#"{"type":"shadowsocks","transport":"xhttp"}"#);
        assert!(!needs_xray(&ss));
    }

    #[test]
    fn helper_config_encryption_tcp() {
        let o = rec(&format!(
            r#"{{"id":"enc1","type":"vless","host":"example.com","port":443,"uuid":"{UUID}","encryption":"{ENC}","security":"tls","sni":"example.com","transport":"tcp","xray_port":20299}}"#));
        let c = helper_config(&o);
        let inbound = &c.get("inbounds").unwrap().as_arr()[0];
        assert_eq!(inbound.get("listen").unwrap().as_str(), "127.0.0.1");
        assert_eq!(inbound.get("port").unwrap().as_f64(), 20299.0);
        let st = inbound.get("settings").unwrap();
        assert_eq!(st.get("auth").unwrap().as_str(), "password");
        assert!(st.get("udp").unwrap().as_bool());
        let out = &c.get("outbounds").unwrap().as_arr()[0];
        assert_eq!(out.get("protocol").unwrap().as_str(), "vless");
        let s = out.get("settings").unwrap();
        assert_eq!(s.get("address").unwrap().as_str(), "example.com");
        assert_eq!(s.get("id").unwrap().as_str(), UUID);
        assert_eq!(s.get("encryption").unwrap().as_str(), ENC);
        assert!(s.get("vnext").is_none(), "flat settings only");
        let ss = out.get("streamSettings").unwrap();
        assert_eq!(ss.get("network").unwrap().as_str(), "tcp");
        assert_eq!(ss.get("security").unwrap().as_str(), "tls");
        // No removed allowInsecure key, ever.
        assert!(!c.render().contains("allowInsecure"));
    }

    #[test]
    fn helper_config_xhttp_extra_and_pin() {
        let o = rec(&format!(
            r#"{{"id":"xh1","type":"vless","host":"example.com","port":443,"uuid":"{UUID}","encryption":"none","security":"tls","sni":"example.com","transport":"xhttp","path":"/xh","ws_host":"cdn.example.com","allow_insecure":true,"pin_sha256":"{}","extra":{{"mode":"stream-up","extra":"{{\"xPaddingBytes\":\"100-1000\"}}","vcn":"example.com"}}}}"#,
            "a".repeat(64)));
        let c = helper_config(&o);
        let out = &c.get("outbounds").unwrap().as_arr()[0];
        let ss = out.get("streamSettings").unwrap();
        assert_eq!(ss.get("network").unwrap().as_str(), "xhttp");
        let xh = ss.get("xhttpSettings").unwrap();
        assert_eq!(xh.get("path").unwrap().as_str(), "/xh");
        assert_eq!(xh.get("host").unwrap().as_str(), "cdn.example.com");
        assert_eq!(xh.get("mode").unwrap().as_str(), "stream-up");
        assert_eq!(xh.get("xPaddingBytes").unwrap().as_str(), "100-1000");
        let tls = ss.get("tlsSettings").unwrap();
        assert_eq!(tls.get("pinnedPeerCertSha256").unwrap().as_str(),
                   "a".repeat(64));
        assert_eq!(tls.get("verifyPeerCertByName").unwrap().as_str(),
                   "example.com");
        assert!(!c.render().contains("allowInsecure"));
    }

    #[test]
    fn helper_config_vmess_trojan_xhttp() {
        let vm = rec(&format!(
            r#"{{"id":"vm1","type":"vmess","host":"example.com","port":443,"uuid":"{UUID}","cipher":"auto","alter_id":0,"security":"tls","transport":"xhttp","path":"/xh"}}"#));
        let c = helper_config(&vm);
        let out = &c.get("outbounds").unwrap().as_arr()[0];
        assert_eq!(out.get("protocol").unwrap().as_str(), "vmess");
        assert_eq!(out.get("settings").unwrap()
            .get("security").unwrap().as_str(), "auto");
        let tr = rec(
            r#"{"id":"tr1","type":"trojan","host":"example.com","port":443,"password":"pw-test","security":"tls","transport":"xhttp","path":"/xh"}"#);
        let c = helper_config(&tr);
        let out = &c.get("outbounds").unwrap().as_arr()[0];
        assert_eq!(out.get("protocol").unwrap().as_str(), "trojan");
        assert_eq!(out.get("settings").unwrap()
            .get("password").unwrap().as_str(), "pw-test");
    }

    #[test]
    fn socks_auth_derived_and_stable() {
        let o = rec(&format!(
            r#"{{"id":"enc1","type":"vless","uuid":"{UUID}","encryption":"{ENC}"}}"#));
        let (u1, p1) = socks_auth(&o);
        let (u2, p2) = socks_auth(&o);
        assert_eq!((&u1, &p1), (&u2, &p2));
        assert_eq!(u1, "gg-enc1");
        assert_eq!(p1.len(), 32);
        assert!(!p1.contains(UUID));
    }

    #[test]
    fn pin_hex_forms() {
        assert_eq!(pin_hex(&"AB".repeat(32)), "ab".repeat(32));
        let b64 = crate::crypto::b64(&[7u8; 32]);
        assert_eq!(pin_hex(&b64), "07".repeat(32));
        assert_eq!(pin_hex("not-a-pin"), "");
    }
}
