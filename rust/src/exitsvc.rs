//! Local exit services: Psiphon and Tor, managed by the panel in
//! sandbox mode (no systemd). The panel downloads the official
//! Psiphon ConsoleClient binary, generates its config, starts/stops
//! the process (pidfile + log under ~/.gak-panel), and health-checks
//! the SOCKS listener with a real CONNECT through the tunnel — the
//! listener binds before the tunnel is up, so listener-up alone is
//! never reported as healthy. Tor: system/apt binary or a supplied
//! bin/tor, panel-generated torrc, same process management.
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::helpers::{obj, write_secret_file, J};
use crate::panel_log;

pub const TOR_PORT: u16 = 19050;
pub const TOR_CONTROL_PORT: u16 = 19051;
pub const PSIPHON_PORT: u16 = 19081;

/// Multi-instance identity. The instance holding the legacy port
/// keeps the legacy service/config/data/log names (tor, psiphon)
/// so upgrades adopt the running process and its guard/server
/// state; every other instance is namespaced by outbound id:
/// tor-<id> / psiphon-<id>, own pidfile, config, data dir, log.
pub fn instance_name(o: &J) -> String {
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("x");
    let port = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
    match ty {
        "tor" if port == TOR_PORT || port == 0 => "tor".into(),
        "psiphon" if port == PSIPHON_PORT || port == 0 => "psiphon".into(),
        _ => format!("{ty}-{id}"),
    }
}
fn is_legacy(o: &J) -> bool {
    let n = instance_name(o);
    n == "tor" || n == "psiphon"
}
/// Tor control port for an instance (persisted on the outbound
/// as control_port by the allocator; legacy default 19051).
/// Port the instance process itself binds. The outbound's `port`
/// is the STABLE port sing-box points at, held by the panel wake
/// proxy; the process runs on internal_port behind it so it can
/// sleep while the stable port stays listening.
pub fn internal_port(o: &J) -> u16 {
    o.get("internal_port").map(|v| v.as_f64() as u16)
        .filter(|p| *p > 0)
        .unwrap_or_else(|| o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0))
}
pub fn tor_control_port(o: &J) -> u16 {
    o.get("control_port").map(|v| v.as_f64() as u16)
        .filter(|p| *p > 0).unwrap_or(TOR_CONTROL_PORT)
}
/// Stop the process behind one tor/psiphon outbound (delete /
/// disable / type change). Other instances are untouched.
pub fn stop_outbound(root: &Path, o: &J) {
    let name = instance_name(o);
    stop(root, &name);
    panel_log::info(root, &name, "stopped (outbound removed/disabled)");
}
/// Kill tor/psiphon processes whose pidfile has no enabled
/// outbound behind it (deleted instance, pre-multi-instance
/// leftovers). Expected names come from enabled outbounds only.
pub fn cleanup_orphans(root: &Path, outs: &[J]) {
    let expected: Vec<String> = outs.iter()
        .filter(|o| matches!(o.get("type").map(|v| v.as_str()),
                             Some("tor") | Some("psiphon"))
                    && o.get("enabled").map(|v| v.as_bool()).unwrap_or(false))
        .map(instance_name).collect();
    let Ok(entries) = std::fs::read_dir(run_dir(root)) else { return };
    for e in entries.flatten() {
        let fname = e.file_name().to_string_lossy().to_string();
        let Some(name) = fname.strip_suffix(".pid") else { continue };
        if !(name == "tor" || name == "psiphon"
             || name.starts_with("tor-") || name.starts_with("psiphon-")) {
            continue;
        }
        if !expected.iter().any(|x| x == name) && running(root, name) {
            panel_log::info(root, name,
                "stopping orphan exit process (no enabled outbound)");
            stop(root, name);
        }
    }
}

/// Official Psiphon binaries repo, pinned commit (no releases /
/// checksums are published upstream; pin + our recorded SHA-256 is
/// the integrity check). x86_64 only upstream — no official
/// linux/arm64 ConsoleClient exists.
const PSIPHON_COMMIT: &str = "5ef8dc79dc7cb19b0db998bbe6c595e856f49439";
const PSIPHON_SHA256: &str =
    "1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb";

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
fn bin_dir(root: &Path) -> PathBuf { base(root).join("bin") }
fn run_dir(root: &Path) -> PathBuf { base(root).join("run") }
fn pid_path(root: &Path, name: &str) -> PathBuf { run_dir(root).join(format!("{name}.pid")) }

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 { return false; }
    // A dead child of the panel stays as a zombie: /proc/<pid>
    // exists but state is Z. Existence alone hid psiphon crashes
    // behind a full 90s wait and a generic error.
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => {
            let rest = stat.rsplit(") ").next().unwrap_or("");
            !rest.starts_with('Z')
        }
        Err(_) => false,
    }
}
fn read_pid(root: &Path, name: &str) -> Option<i32> {
    std::fs::read_to_string(pid_path(root, name)).ok()
        .and_then(|s| s.split_whitespace().next().and_then(|p| p.parse().ok()))
}
/// Epoch when the service was started (pidfile field 2), 0 if
/// unknown (legacy pidfile).
fn started_at(root: &Path, name: &str) -> u64 {
    std::fs::read_to_string(pid_path(root, name)).ok()
        .and_then(|s| s.split_whitespace().nth(1)
            .and_then(|p| p.parse().ok()))
        .unwrap_or(0)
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
pub fn running(root: &Path, name: &str) -> bool {
    read_pid(root, name).map(pid_alive).unwrap_or(false)
}

fn stop(root: &Path, name: &str) {
    if let Some(pid) = read_pid(root, name) {
        if pid_alive(pid) {
            let _ = Command::new("kill").arg(pid.to_string()).output();
            for _ in 0..20 {
                if !pid_alive(pid) { break; }
                std::thread::sleep(Duration::from_millis(100));
            }
            if pid_alive(pid) {
                let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
            }
        }
    }
    let _ = std::fs::remove_file(pid_path(root, name));
}

fn spawn_logged(root: &Path, name: &str, bin: &Path, args: &[String])
    -> Result<i32, String> {
    stop(root, name);
    let _ = std::fs::create_dir_all(run_dir(root));
    let _ = std::fs::create_dir_all(panel_log::log_dir(root));
    let log_file = panel_log::log_dir(root).join(format!("{name}.log"));
    // Cap service log growth: rotate at 2 MiB on (re)start.
    if std::fs::metadata(&log_file).map(|m| m.len()).unwrap_or(0) > 2 * 1024 * 1024 {
        let _ = std::fs::rename(&log_file,
            panel_log::log_dir(root).join(format!("{name}.log.1")));
    }
    let out = std::fs::OpenOptions::new().create(true).append(true)
        .open(&log_file).map_err(|e| format!("open {name} log: {e}"))?;
    let err = out.try_clone().map_err(|e| e.to_string())?;
    let child = Command::new(bin).args(args)
        .stdout(Stdio::from(out)).stderr(Stdio::from(err))
        .stdin(Stdio::null())
        .spawn().map_err(|e| format!("start {name} ({}): {e}", bin.display()))?;
    let pid = child.id() as i32;
    // Detach: the panel must not wait on the service. The child is
    // reaped by init when it exits; pidfile is our handle.
    std::mem::forget(child);
    write_secret_file(&pid_path(root, name),
        &format!("{pid} {}", crate::crypto::now_s()))?;
    panel_log::info(root, name, &format!("started pid={pid} bin={}", bin.display()));
    Ok(pid)
}

/// SOCKS5 CONNECT through 127.0.0.1:port to host:port. Real egress
/// proof for Psiphon/Tor (listener alone proves nothing).
pub fn socks_connect_check(port: u16, host: &str, dest_port: u16) -> Result<(), String> {
    let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(5))
        .map_err(|e| format!("socks 127.0.0.1:{port} connect: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(20))).ok();
    s.set_write_timeout(Some(Duration::from_secs(5))).ok();
    s.write_all(&[5, 1, 0]).map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).map_err(|e| format!("socks greeting: {e}"))?;
    if buf != [5, 0] { return Err(format!("socks greeting rejected: {buf:?}")); }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&dest_port.to_be_bytes());
    s.write_all(&req).map_err(|e| e.to_string())?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(|e| format!("socks connect reply: {e}"))?;
    if head[1] != 0 {
        return Err(format!("socks CONNECT to {host}:{dest_port} failed, reply code {} \
            (tunnel not established yet, or egress blocked)", head[1]));
    }
    // Drain bound-address bytes.
    let extra = match head[3] {
        1 => 4 + 2,
        3 => { let mut l = [0u8; 1]; s.read_exact(&mut l).map_err(|e| e.to_string())?;
               l[0] as usize + 2 }
        4 => 16 + 2,
        _ => return Err("socks reply: unknown address type".into()),
    };
    let mut sink = vec![0u8; extra];
    s.read_exact(&mut sink).map_err(|e| e.to_string())?;
    Ok(())
}

fn wait_socks(root: &Path, name: &str, port: u16, secs: u64) -> Result<String, String> {
    let deadline = std::time::Instant::now() + Duration::from_secs(secs);
    let mut last = String::new();
    while std::time::Instant::now() < deadline {
        if !running(root, name) {
            return Err(format!(
                "{name} process exited during startup; last log lines: {}",
                log_tail(root, name, 5)));
        }
        match socks_connect_check(port, "example.com", 80) {
            Ok(()) => return Ok(format!("{name} tunnel up (SOCKS CONNECT ok on 127.0.0.1:{port})")),
            Err(e) => last = e,
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    // Psiphon binds its SOCKS port only AFTER the tunnel is up, so
    // "connection refused" here means still bootstrapping (server
    // list fetch / handshake), not a dead listener. Include the
    // actual notices so the reason is visible in the row + Logs.
    Err(format!(
        "{name} did not establish a tunnel within {secs}s: {last}; process still running (bootstrapping); last log lines: {}",
        log_tail(root, name, 5)))
}

// ---------------- Psiphon ----------------

fn arch() -> String {
    Command::new("uname").arg("-m").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

pub fn psiphon_bin(root: &Path) -> PathBuf { bin_dir(root).join("psiphon-tunnel-core") }

/// Download the official ConsoleClient (x86_64) at the pinned
/// commit and verify our recorded SHA-256. arm64: no official
/// binary exists — say so, with the build-from-source path.
/// Download the official ConsoleClient (x86_64) at the pinned
/// commit and verify our recorded SHA-256. arm64: no official
/// binary exists — say so, with the build-from-source path.
pub fn ensure_psiphon_binary(root: &Path) -> Result<PathBuf, String> {
    let bin = psiphon_bin(root);
    if bin.exists() { return Ok(bin); }
    let a = arch();
    if a != "x86_64" && a != "amd64" {
        return Err(format!(
            "no official Psiphon linux/{a} binary exists (upstream publishes x86_64 only). \
             Build ConsoleClient from source (Go: git clone https://github.com/Psiphon-Labs/psiphon-tunnel-core, \
             cd ConsoleClient && GOARCH=arm64 go build -o {} .) or place a binary at {} and retry",
            bin.display(), bin.display()));
    }
    let url = format!(
        "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/{PSIPHON_COMMIT}/linux/psiphon-tunnel-core-x86_64");
    panel_log::info(root, "psiphon", &format!("downloading official binary {url}"));
    let _ = std::fs::create_dir_all(bin_dir(root));
    let tmp = bin_dir(root).join(".psiphon-download");
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "180", "-o"])
        .arg(&tmp).arg(&url).output()
        .map_err(|e| format!("curl failed: {e}"))?;
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("psiphon download failed (curl exit {:?}): {}",
            out.status.code(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let (hash, _) = crate::crypto::sha256_file_hex(&tmp, None)
        .map_err(|e| format!("hash downloaded psiphon binary: {e}"))?;
    if hash != PSIPHON_SHA256 {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!(
            "psiphon binary SHA-256 mismatch (got {hash}, pinned {PSIPHON_SHA256} for commit {PSIPHON_COMMIT}) — refusing to run it"));
    }
    std::fs::rename(&tmp, &bin).map_err(|e| e.to_string())?;
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755));
    }
    panel_log::info(root, "psiphon", "binary downloaded and SHA-256 verified");
    Ok(bin)
}

/// Psiphon client config. Bootstrap values are the public-client
/// defaults every public Psiphon build embeds (same values other
/// open panels ship); an operator-supplied etc/psiphon.config, when
/// present, is used as the base and only port/region/data-dir are
/// overridden. Env overrides: GAK_PSIPHON_PROPAGATION_CHANNEL_ID,
/// GAK_PSIPHON_SPONSOR_ID.
pub fn psiphon_config(root: &Path, port: u16, region: &str) -> J {
    psiphon_config_in(root, port, region, &base(root).join("etc/psiphon-data"))
}

fn psiphon_config_in(root: &Path, port: u16, region: &str, data_dir: &Path) -> J {
    let user_cfg = base(root).join("etc/psiphon.config");
    let mut cfg = std::fs::read_to_string(&user_cfg).ok()
        .and_then(|s| crate::helpers::parse_json(&s).ok())
        .unwrap_or_else(|| {
            let b64 = |u: &str| crate::crypto::b64(u.as_bytes());
            let urls = |suffix: &str| J::Arr([
                "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/",
                "https://www.blogsfmcancercitizen.com/web/mjr4-p23r-puwl/",
                "https://www.herbxdiiincorporated.com/web/mjr4-p23r-puwl/",
                "https://www.xydiamonddbexpert.com/web/mjr4-p23r-puwl/",
            ].iter().map(|base| obj(vec![
                ("URL", J::s(&b64(&format!("{base}{suffix}")))),
                ("OnlyAfterAttempts", J::Num(0.0)),
                ("SkipVerify", J::Bool(false)),
            ])).collect());
            obj(vec![
                ("PropagationChannelId", J::s(&std::env::var(
                    "GAK_PSIPHON_PROPAGATION_CHANNEL_ID")
                    .unwrap_or_else(|_| "92AACC5BABE0944C".into()))),
                ("SponsorId", J::s(&std::env::var("GAK_PSIPHON_SPONSOR_ID")
                    .unwrap_or_else(|_| "1BC527D3D09985CF".into()))),
                ("RemoteServerListURLs", urls("server_list_compressed")),
                ("ObfuscatedServerListRootURLs", urls("osl")),
                ("RemoteServerListSignaturePublicKey", J::s(
                    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=")),
                ("ServerEntrySignaturePublicKey", J::s(
                    "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=")),
                ("ExchangeObfuscationKey", J::s(
                    "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=")),
                ("UseIndistinguishableTLS", J::Bool(true)),
            ])
        });
    cfg.set("LocalSocksProxyPort", J::Num(port as f64));
    cfg.set("DisableLocalHTTPProxy", J::Bool(true));
    // ListenInterface is an interface NAME, not an IP: setting
    // "127.0.0.1" makes tunnel-core look up a route for an
    // interface literally named that and exit at startup with
    // "error getting listener IP: ... route ip+net: no such
    // network interface" (reproduced with the pinned binary in a
    // loopback-only netns; Mahdi's Altare sandbox hit exactly
    // this). Empty = upstream default: listen on 127.0.0.1.
    // Force-empty also overrides an operator etc/psiphon.config
    // that carries the bad value.
    cfg.set("ListenInterface", J::s(""));
    cfg.set("EgressRegion", J::s(region));
    cfg.set("DataRootDirectory", J::s(&data_dir.display().to_string()));
    // 0 = keep trying; the panel wait + process management own
    // the deadline. Diagnostic notices make bootstrap failures
    // visible in Logs instead of one NetworkID line.
    cfg.set("EstablishTunnelTimeoutSeconds", J::Num(0.0));
    cfg.set("EmitDiagnosticNotices", J::Bool(true));
    cfg.set("EmitBytesTransferred", J::Bool(false));
    cfg
}

/// True when the on-disk generated config differs from `content`
/// (or doesn't exist yet): the running process predates the
/// current config and must be restarted to pick it up — e.g. the
/// 1.1.2 ListenInterface fix, a region change, or the tuned
/// torrc replacing the installer's bare one.
fn config_changed(path: &Path, content: &str) -> bool {
    std::fs::read_to_string(path).map(|s| s != content).unwrap_or(true)
}

pub fn ensure_psiphon(root: &Path, outbound: &J) -> Result<String, String> {
    let name = instance_name(outbound);
    let port = internal_port(outbound);
    let port = if port > 0 { port } else { PSIPHON_PORT };
    let region = outbound.get("region").map(|v| v.as_str()).unwrap_or("");
    let data_dir = if is_legacy(outbound) {
        base(root).join("etc/psiphon-data")
    } else {
        base(root).join(format!("etc/psiphon-data-{}",
            outbound.get("id").map(|v| v.as_str()).unwrap_or("x")))
    };
    let cfg = psiphon_config_in(root, port, region, &data_dir);
    let cfg_path = if is_legacy(outbound) {
        base(root).join("etc/psiphon-panel.config")
    } else {
        base(root).join(format!("etc/psiphon-{}.config",
            outbound.get("id").map(|v| v.as_str()).unwrap_or("x")))
    };
    let changed = config_changed(&cfg_path, &cfg.render());
    if !changed && socks_connect_check(port, "example.com", 80).is_ok() {
        return Ok(format!("psiphon tunnel up (SOCKS 127.0.0.1:{port}, region {})",
            if region.is_empty() { "any" } else { region }));
    }
    // Already bootstrapping on the current config? Wait for it
    // instead of killing and restarting bootstrap on every Test
    // click (that loop meant the tunnel could never finish).
    if !changed && running(root, &name) {
        let age = crate::crypto::now_s().saturating_sub(started_at(root, &name));
        if age < 240 {
            panel_log::info(root, &name, &format!(
                "already bootstrapping ({age}s); waiting instead of restarting"));
            return wait_socks(root, &name, port, 180);
        }
    }
    let bin = ensure_psiphon_binary(root)?;
    let _ = std::fs::create_dir_all(&data_dir);
    write_secret_file(&cfg_path, &cfg.render())?;
    if changed && running(root, &name) {
        panel_log::info(root, &name, "config changed; restarting to pick it up");
    }
    panel_log::info(root, &name, &format!(
        "starting (region {}, socks 127.0.0.1:{port})",
        if region.is_empty() { "any" } else { region }));
    spawn_logged(root, &name, &bin,
        &["-config".into(), cfg_path.display().to_string()])?;
    // Bootstrap (server-list fetch + handshake) routinely takes
    // 1-3 min on restricted networks; 90s was too short and the
    // SOCKS port only binds once the tunnel is up.
    wait_socks(root, &name, port, 180)
}

// ---------------- Tor ----------------

fn tor_bin(root: &Path) -> Option<PathBuf> {
    let supplied = bin_dir(root).join("tor");
    if supplied.exists() { return Some(supplied); }
    for p in ["/usr/bin/tor", "/usr/sbin/tor", "/usr/local/bin/tor"] {
        if Path::new(p).exists() { return Some(PathBuf::from(p)); }
    }
    None
}

/// Install tor via the system package manager when possible
/// (root sandbox); otherwise a precise manual instruction.
pub fn ensure_tor_binary(root: &Path) -> Result<PathBuf, String> {
    if let Some(b) = tor_bin(root) { return Ok(b); }
    if std::env::var("GAK_NO_PKG_INSTALL").map(|v| v == "1").unwrap_or(false) {
        return Err("tor binary not found and GAK_NO_PKG_INSTALL=1; install tor \
                    (apt-get install -y tor) or place a tor binary at ~/.gak-panel/bin/tor".into());
    }
    let (mgr, args): (&str, &[&str]) = if Path::new("/usr/bin/apt-get").exists() {
        ("apt-get", &["install", "-y", "-qq", "tor"])
    } else if Path::new("/usr/bin/dnf").exists() {
        ("dnf", &["install", "-y", "tor"])
    } else if Path::new("/sbin/apk").exists() {
        ("apk", &["add", "--no-cache", "tor"])
    } else {
        return Err("tor binary not found and no supported package manager; \
                    install tor manually or place a tor binary at ~/.gak-panel/bin/tor".into());
    };
    panel_log::info(root, "tor", &format!("installing tor via {mgr}"));
    if mgr == "apt-get" {
        let _ = Command::new("apt-get").arg("update")
            .env("DEBIAN_FRONTEND", "noninteractive").output();
    }
    let out = Command::new(mgr).args(args)
        .env("DEBIAN_FRONTEND", "noninteractive").output()
        .map_err(|e| format!("{mgr} failed to run: {e}"))?;
    if !out.status.success() {
        return Err(format!("{mgr} install tor failed (exit {:?}): {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).lines().last().unwrap_or("")));
    }
    tor_bin(root).ok_or_else(|| "tor installed but binary not found in PATH".to_string())
}

fn tor_instance_data_dir(root: &Path, o: &J) -> PathBuf {
    if is_legacy(o) { tor_data_dir(root) }
    else { base(root).join(format!("etc/tor-data-{}",
        o.get("id").map(|v| v.as_str()).unwrap_or("x"))) }
}
fn tor_data_dir(root: &Path) -> PathBuf {
    // Keep whichever data dir already has guard state (panel's
    // etc/tor-data from earlier versions, else the installer's
    // db/tor) so restarts don't re-pick guards.
    let panel_dir = base(root).join("etc/tor-data");
    if panel_dir.join("state").exists() { return panel_dir; }
    base(root).join("db/tor")
}

/// Client torrc tuned for speed as a sandbox exit (not a relay).
/// Defaults are conservative for anonymity-first browsing; here
/// Tor is one selectable exit among several, so: abandon slow
/// circuit builds fast (adaptive timeout
/// still learns), keep prebuilt circuits coming, reuse a good
/// circuit longer, never go dormant, fail SOCKS fast. Exit
/// country pinning stays available but is the single biggest
/// slowdown when set (small exit pool) — UI says so.
pub fn tor_torrc(root: &Path, port: u16, region: &str) -> String {
    tor_torrc_in(root, port, TOR_CONTROL_PORT, region,
                 &tor_data_dir(root), &panel_log::log_dir(root).join("tor.log"))
}

fn tor_torrc_in(_root: &Path, port: u16, control: u16, region: &str,
                data_dir: &Path, log_file: &Path) -> String {
    let mut torrc = format!(
        "SocksPort 127.0.0.1:{port}\n\
         ControlPort 127.0.0.1:{control}\n\
         CookieAuthentication 1\n\
         DataDirectory {}\n\
         Log notice file {}\n\
         ClientOnly 1\n\
         PublishServerDescriptor 0\n\
         CircuitBuildTimeout 20\n\
         LearnCircuitBuildTimeout 1\n\
         NewCircuitPeriod 15\n\
         MaxCircuitDirtiness 1800\n\
         NumEntryGuards 2\n\
         UseEntryGuards 1\n\
         EnforceDistinctSubnets 1\n\
         UseMicrodescriptors 1\n\
         ClientPreferIPv6ORPort 0\n\
         DormantCanceledByStartup 1\n\
         DormantTimeoutEnabled 0\n\
         SocksTimeout 60\n",
        data_dir.display(), log_file.display());
    if region.len() == 2 && region.chars().all(|c| c.is_ascii_alphabetic()) {
        torrc += &format!("ExitNodes {{{}}}\nStrictNodes 1\n",
                          region.to_ascii_lowercase());
    }
    torrc
}

fn ensure_tor(root: &Path, outbound: &J) -> Result<String, String> {
    let name = instance_name(outbound);
    let port = internal_port(outbound);
    let port = if port > 0 { port } else { TOR_PORT };
    let region = outbound.get("region").map(|v| v.as_str()).unwrap_or("");
    let data_dir = tor_instance_data_dir(root, outbound);
    let log_file = panel_log::log_dir(root).join(format!("{name}.log"));
    let torrc = tor_torrc_in(root, port, tor_control_port(outbound),
                             region, &data_dir, &log_file);
    let cfg_path = if is_legacy(outbound) {
        base(root).join("etc/torrc-panel")
    } else {
        base(root).join(format!("etc/torrc-{}",
            outbound.get("id").map(|v| v.as_str()).unwrap_or("x")))
    };
    // The installer also registers a tor service with a bare
    // etc/torrc; if that process is the one listening on the
    // legacy port, the tuned panel torrc has never applied.
    // Config difference (incl. torrc-panel not existing yet)
    // forces one restart onto it. Extra instances never touch it.
    let changed = config_changed(&cfg_path, &torrc);
    if !changed && socks_connect_check(port, "example.com", 80).is_ok() {
        return Ok(format!("tor circuit up (SOCKS 127.0.0.1:{port})"));
    }
    if !changed && running(root, &name) {
        let age = crate::crypto::now_s().saturating_sub(started_at(root, &name));
        if age < 180 {
            return wait_socks(root, &name, port, 120);
        }
    }
    let bin = ensure_tor_binary(root)?;
    let _ = std::fs::create_dir_all(&data_dir);
    let _ = std::fs::create_dir_all(panel_log::log_dir(root));
    write_secret_file(&cfg_path, &torrc)?;
    if changed {
        panel_log::info(root, &name,
            "torrc changed (tuned client config); restarting tor");
    }
    panel_log::info(root, &name, &format!("starting (socks 127.0.0.1:{port})"));
    spawn_logged(root, &name, &bin,
        &["-f".into(), cfg_path.display().to_string()])?;
    wait_socks(root, &name, port, 120)
}

/// SIGNAL NEWNYM via the control port: rotate to fresh circuits
/// when the current one is slow, without restarting tor (guards
/// and bootstrap state survive). Tor rate-limits NEWNYM to one
/// effective rotation per 10s.
pub fn tor_new_identity(root: &Path, outbound: Option<&J>) -> Result<String, String> {
    let (data_dir, control) = match outbound {
        Some(o) => (tor_instance_data_dir(root, o), tor_control_port(o)),
        None => (tor_data_dir(root), TOR_CONTROL_PORT),
    };
    let cookie = std::fs::read(data_dir.join("control_auth_cookie"))
        .map_err(|e| format!(
            "tor control cookie unreadable ({e}) — is tor running with the panel torrc? Test the Tor outbound once, then retry"))?;
    let hex: String = cookie.iter().map(|b| format!("{b:02x}")).collect();
    let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{control}").parse().unwrap(),
        Duration::from_secs(5))
        .map_err(|e| format!("tor control port 127.0.0.1:{control}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    let mut exchange = |cmd: &str| -> Result<String, String> {
        s.write_all(format!("{cmd}\r\n").as_bytes())
            .map_err(|e| e.to_string())?;
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        Ok(String::from_utf8_lossy(&buf[..n]).trim().to_string())
    };
    let auth = exchange(&format!("AUTHENTICATE {hex}"))?;
    if !auth.starts_with("250") {
        return Err(format!("tor control AUTHENTICATE failed: {auth}"));
    }
    let sig = exchange("SIGNAL NEWNYM")?;
    let _ = exchange("QUIT");
    if !sig.starts_with("250") {
        return Err(format!("tor SIGNAL NEWNYM failed: {sig}"));
    }
    panel_log::info(root, "tor", &format!("SIGNAL NEWNYM sent on control {control} (fresh circuits)"));
    Ok("new Tor circuits requested (NEWNYM); new connections use fresh circuits".into())
}

/// Ensure the service behind a tor/psiphon outbound is running with
/// a working tunnel. Other types: nothing to ensure.
pub fn ensure(root: &Path, outbound: &J) -> Result<String, String> {
    match outbound.get("type").map(|v| v.as_str()) {
        Some("psiphon") => ensure_psiphon(root, outbound),
        Some("tor") => ensure_tor(root, outbound),
        _ => Ok(String::new()),
    }
}

pub fn running_outbound(root: &Path, o: &J) -> bool {
    running(root, &instance_name(o))
}
pub fn stop_service(root: &Path, name: &str) {
    stop(root, name);
    panel_log::info(root, name, "stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psiphon_config_shape() {
        let dir = std::env::temp_dir().join(format!("gg-psi-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        let cfg = psiphon_config(&root, 19081, "DE");
        assert_eq!(cfg.get("LocalSocksProxyPort").unwrap().as_f64(), 19081.0);
        assert_eq!(cfg.get("EgressRegion").unwrap().as_str(), "DE");
        assert_eq!(cfg.get("PropagationChannelId").unwrap().as_str().len(), 16);
        let urls = cfg.get("RemoteServerListURLs").unwrap().as_arr();
        assert_eq!(urls.len(), 4);
        // URLs are base64-encoded per upstream config format.
        let first = urls[0].get("URL").unwrap().as_str();
        let decoded = crate::crypto::b64_decode(first).unwrap();
        assert!(String::from_utf8(decoded).unwrap()
            .starts_with("https://s3.amazonaws.com/psiphon/"));
        assert!(cfg.get("DisableLocalHTTPProxy").unwrap().as_bool());
        // Regression: "127.0.0.1" here killed tunnel-core at
        // startup ("no such network interface"); empty = loopback.
        assert_eq!(cfg.get("ListenInterface").unwrap().as_str(), "");
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn torrc_is_tuned_client_config() {
        let dir = std::env::temp_dir().join(format!("gg-tor-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        let torrc = tor_torrc(&root, 19050, "");
        for line in ["SocksPort 127.0.0.1:19050", "ControlPort 127.0.0.1:19051",
                     "CookieAuthentication 1", "ClientOnly 1",
                     "DormantTimeoutEnabled 0"] {
            assert!(torrc.contains(line), "missing {line}:\n{torrc}");
        }
        assert!(!torrc.contains("ExitNodes"), "no country pin by default");
        let pinned = tor_torrc(&root, 19050, "DE");
        assert!(pinned.contains("ExitNodes {de}"));
        assert!(pinned.contains("StrictNodes 1"));
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_instance_names_and_configs() {
        let mk = |id: &str, ty: &str, port: f64, region: &str| obj(vec![
            ("id", J::s(id)), ("type", J::s(ty)),
            ("port", J::Num(port)), ("region", J::s(region))]);
        // Legacy port holders keep legacy names (adopt process).
        assert_eq!(instance_name(&mk("tor", "tor", 19050.0, "DE")), "tor");
        assert_eq!(instance_name(&mk("ph", "psiphon", 19081.0, "DE")), "psiphon");
        // Extra instances namespaced by id.
        assert_eq!(instance_name(&mk("tor-nl", "tor", 19210.0, "NL")), "tor-tor-nl");
        assert_eq!(instance_name(&mk("ps-us", "psiphon", 19310.0, "US")), "psiphon-ps-us");
        // Per-instance torrc: own ports, data dir, log, exit pin.
        let dir = std::env::temp_dir().join(format!("gg-tor2-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        let o = mk("tor-nl", "tor", 19210.0, "NL");
        let torrc = tor_torrc_in(&root, 19210, 20210, "NL",
            &tor_instance_data_dir(&root, &o),
            &panel_log::log_dir(&root).join("tor-tor-nl.log"));
        for line in ["SocksPort 127.0.0.1:19210", "ControlPort 127.0.0.1:20210",
                     "tor-data-tor-nl", "tor-tor-nl.log", "ExitNodes {nl}"] {
            assert!(torrc.contains(line), "missing {line}:\n{torrc}");
        }
        // Per-instance psiphon config: own port/region/data dir,
        // ListenInterface fix intact.
        let cfg = psiphon_config_in(&root, 19310, "US",
            &base(&root).join("etc/psiphon-data-ps-us"));
        assert_eq!(cfg.get("LocalSocksProxyPort").unwrap().as_f64(), 19310.0);
        assert_eq!(cfg.get("EgressRegion").unwrap().as_str(), "US");
        assert!(cfg.get("DataRootDirectory").unwrap().as_str()
            .contains("psiphon-data-ps-us"));
        assert_eq!(cfg.get("ListenInterface").unwrap().as_str(), "");
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socks_check_refused_is_real_error() {
        let e = socks_connect_check(9, "example.com", 80).unwrap_err();
        assert!(e.contains("connect"), "{e}");
    }
}
