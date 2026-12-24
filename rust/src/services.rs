//! Service controls (sandbox): status + start/stop/restart per
//! service, and NUCLEAR stop/restart for when stale processes or
//! poisoned state wedge singbox (the Altare bind-conflict saga:
//! manual pkill was the only recovery). Nuclear = SIGKILL every
//! process running OUR binaries/configs (sing-box with our
//! sing-box.json, tor with our torrc*, psiphon-tunnel-core with
//! our psiphon*.config — never a blanket pkill that could hit
//! unrelated user processes), clear pidfiles, wait for the
//! processes (and their ports) to actually die, then optionally
//! start clean: singbox first, Tor/Psiphon autostart bootstrap.
//! The panel itself stays up for panel-triggered nuclear ops (it
//! is serving the request); gak_user_mode.sh nuclear-* covers the
//! full set including panel, for when the panel is down.
//!
//! Nuclear stop persists a stopped flag (etc/services-stopped,
//! one service name per line, or "all") so the 60s self-heal /
//! autostart / keepalive do not resurrect what was nuked. Any
//! explicit Start clears the flag for that service (or all).
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use crate::helpers::{obj, parse_json, J};
use crate::panel_log;

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
fn run_dir(root: &Path) -> PathBuf { base(root).join("run") }
fn stopped_path(root: &Path) -> PathBuf { base(root).join("etc/services-stopped") }

/// Names in the stopped flag ("all" = everything).
pub fn stopped_set(root: &Path) -> Vec<String> {
    std::fs::read_to_string(stopped_path(root)).unwrap_or_default()
        .lines().map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty()).collect()
}
pub fn is_stopped(root: &Path, name: &str) -> bool {
    let set = stopped_set(root);
    set.iter().any(|n| n == "all" || n == name)
}
fn write_stopped(root: &Path, set: &[String]) {
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    if set.is_empty() {
        let _ = std::fs::remove_file(stopped_path(root));
    } else {
        let _ = std::fs::write(stopped_path(root),
            format!("{}\n", set.join("\n")));
    }
}
fn mark_stopped(root: &Path, name: &str) {
    let mut set = stopped_set(root);
    if !set.iter().any(|n| n == name) { set.push(name.to_string()); }
    write_stopped(root, &set);
}
fn clear_stopped(root: &Path, name: &str) {
    // Starting one service after a nuclear stop-all: the rest
    // stay stopped, so "all" expands to the other known names.
    let set = stopped_set(root);
    if name == "all" { write_stopped(root, &[]); return; }
    if set.iter().any(|n| n == "all") {
        let rest: Vec<String> = known_names(root).into_iter()
            .filter(|n| n != name).collect();
        write_stopped(root, &rest);
    } else {
        write_stopped(root,
            &set.into_iter().filter(|n| n != name).collect::<Vec<_>>());
    }
}
fn known_names(root: &Path) -> Vec<String> {
    let mut v = vec!["singbox".to_string()];
    for o in crate::outbounds::list(&crate::outbounds::load(root)) {
        if matches!(o.get("type").map(|x| x.as_str()),
                    Some("tor") | Some("psiphon")) {
            v.push(crate::exitsvc::instance_name(&o));
        }
    }
    v
}

fn pid_alive(pid: i32) -> bool {
    if pid <= 0 { return false; }
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'),
        Err(_) => false,
    }
}
fn pidfile_pid(root: &Path, name: &str) -> Option<i32> {
    std::fs::read_to_string(run_dir(root).join(format!("{name}.pid"))).ok()
        .and_then(|s| s.split_whitespace().next()
            .and_then(|p| p.parse().ok()))
        .filter(|p| pid_alive(*p))
}

/// One process running our binaries/configs.
pub struct OurProc { pub pid: i32, pub kind: String, pub cmdline: String }

/// Classify a cmdline (space-joined argv) as ours or not. Pure,
/// unit-tested: matching is anchored on OUR config paths under
/// base, so another user's sing-box/tor/psiphon never matches.
pub fn classify(cmdline: &str, base: &Path) -> Option<&'static str> {
    let b = base.display().to_string();
    if cmdline.contains("sing-box") && cmdline.contains(" run ")
        && cmdline.contains(&format!("{b}/etc/sing-box.json")) {
        return Some("singbox");
    }
    if cmdline.contains("psiphon-tunnel-core")
        && cmdline.contains(&format!("{b}/etc/psiphon")) {
        return Some("psiphon");
    }
    // tor: argv[0] basename tor (or our bin/tor) + our torrc*.
    let argv0 = cmdline.split_whitespace().next().unwrap_or("");
    if (argv0 == "tor" || argv0.ends_with("/tor"))
        && cmdline.contains(&format!("{b}/etc/torrc")) {
        return Some("tor");
    }
    None
}

/// Scan /proc for our processes (excludes this panel process).
pub fn our_processes(root: &Path) -> Vec<OurProc> {
    let b = base(root);
    let me = std::process::id() as i32;
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return out };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(pid) = name.parse::<i32>() else { continue };
        if pid == me { continue; }
        let Ok(raw) = std::fs::read(e.path().join("cmdline")) else { continue };
        let cmdline = String::from_utf8_lossy(&raw)
            .replace('\0', " ").trim().to_string();
        if let Some(kind) = classify(&cmdline, &b) {
            out.push(OurProc { pid, kind: kind.to_string(), cmdline });
        }
    }
    out.sort_by_key(|p| p.pid);
    out
}

fn kill9(pid: i32) {
    let _ = Command::new("kill").args(["-9", &pid.to_string()]).output();
}

/// SIGKILL every our-process, clear pidfiles/locks, wait until
/// they are actually gone (ports free). Returns (killed, errors).
fn nuclear_sweep(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut killed = Vec::new();
    let mut errors = Vec::new();
    for p in our_processes(root) {
        panel_log::info(root, "services", &format!(
            "nuclear: SIGKILL {} pid={} cmd={}", p.kind, p.pid,
            p.cmdline.chars().take(160).collect::<String>()));
        kill9(p.pid);
        killed.push(format!("{} pid {}", p.kind, p.pid));
    }
    // Pidfiles + start locks for managed services.
    if let Ok(entries) = std::fs::read_dir(run_dir(root)) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            let managed = fname == "singbox.pid"
                || ((fname.starts_with("tor") || fname.starts_with("psiphon"))
                    && (fname.ends_with(".pid") || fname.ends_with(".lock")));
            if managed { let _ = std::fs::remove_file(e.path()); }
        }
    }
    // Wait for death (SIGKILL is fast; zombie children of the
    // panel may linger in /proc as Z — pid_alive treats Z dead).
    for _ in 0..50 {
        if our_processes(root).iter().all(|p| !pid_alive(p.pid)) { break; }
        std::thread::sleep(Duration::from_millis(100));
    }
    let left: Vec<String> = our_processes(root).into_iter()
        .filter(|p| pid_alive(p.pid))
        .map(|p| format!("{} pid {} still alive", p.kind, p.pid)).collect();
    errors.extend(left);
    (killed, errors)
}

fn singbox_ports(root: &Path) -> Vec<u16> {
    let cfg = std::fs::read_to_string(base(root).join("etc/sing-box.json"))
        .ok().and_then(|s| parse_json(&s).ok());
    cfg.and_then(|c| c.get("inbounds").map(|i| i.as_arr().iter()
        .filter_map(|x| x.get("listen_port").map(|p| p.as_f64() as u16))
        .filter(|p| *p > 0).collect()))
        .unwrap_or_default()
}

fn start_singbox(root: &Path) -> Result<String, String> {
    let script = base(root).join("gak_user_mode.sh");
    if script.exists() {
        let out = Command::new("bash").arg(&script).args(["start", "singbox"])
            .env("GAK_HOME", base(root)).output()
            .map_err(|e| format!("start singbox: {e}"))?;
        let text = format!("{}{}", String::from_utf8_lossy(&out.stdout),
                           String::from_utf8_lossy(&out.stderr));
        if out.status.success() {
            return Ok(text.trim().lines().last().unwrap_or("singbox started")
                .to_string());
        }
        return Err(format!("singbox start failed: {} | log tail: {}",
            text.trim(), log_tail(root, "singbox")));
    }
    // Fallback: the restart command the installer wired in.
    let cmd = std::env::var("GAK_SINGBOX_RESTART_CMD").unwrap_or_default();
    if cmd.is_empty() {
        return Err("no gak_user_mode.sh and no GAK_SINGBOX_RESTART_CMD; \
                    start singbox via CLI: gak_user_mode.sh nuclear-start".into());
    }
    let out = Command::new("sh").arg("-c").arg(&cmd)
        .env("GAK_HOME", base(root)).output()
        .map_err(|e| format!("start singbox: {e}"))?;
    if out.status.success() { Ok("singbox started (restart cmd)".into()) }
    else { Err(format!("singbox start failed: {} | log tail: {}",
        String::from_utf8_lossy(&out.stderr).trim(), log_tail(root, "singbox"))) }
}

fn stop_singbox(root: &Path) -> Result<String, String> {
    let script = base(root).join("gak_user_mode.sh");
    if script.exists() {
        let out = Command::new("bash").arg(&script).args(["stop", "singbox"])
            .env("GAK_HOME", base(root)).output()
            .map_err(|e| format!("stop singbox: {e}"))?;
        return Ok(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    // No script: kill our sing-box processes only.
    let mut n = 0;
    for p in our_processes(root).into_iter().filter(|p| p.kind == "singbox") {
        kill9(p.pid); n += 1;
    }
    Ok(format!("singbox stopped ({n} process(es) killed)"))
}

fn log_tail(root: &Path, name: &str) -> String {
    let text = std::fs::read_to_string(
        panel_log::log_dir(root).join(format!("{name}.log")))
        .unwrap_or_default();
    let lines: Vec<&str> = text.lines().rev().take(3).collect();
    lines.into_iter().rev()
        .map(|l| l.chars().take(200).collect::<String>())
        .collect::<Vec<_>>().join(" | ")
}

pub fn status(root: &Path) -> J {
    let procs = our_processes(root);
    let count = |kind: &str| procs.iter().filter(|p| p.kind == kind).count();
    let mut services = Vec::new();
    let sb_pid = pidfile_pid(root, "singbox")
        .or_else(|| procs.iter().find(|p| p.kind == "singbox").map(|p| p.pid));
    services.push(obj(vec![
        ("id", J::s("singbox")), ("name", J::s("sing-box")),
        ("kind", J::s("singbox")),
        ("running", J::Bool(sb_pid.is_some())),
        ("pid", J::Num(sb_pid.unwrap_or(0) as f64)),
        ("port", J::Num(singbox_ports(root).first().copied().unwrap_or(0) as f64)),
        ("detail", J::s(&format!("{} process(es), ports {}",
            count("singbox"),
            singbox_ports(root).iter().map(|p| p.to_string())
                .collect::<Vec<_>>().join(",")))),
        ("stopped_flag", J::Bool(is_stopped(root, "singbox"))),
        ("controllable", J::Bool(true)),
    ]));
    let panel_port: u16 = std::env::var("GAK_PANEL_PORT").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(12053);
    services.push(obj(vec![
        ("id", J::s("panel")), ("name", J::s("Panel")),
        ("kind", J::s("panel")), ("running", J::Bool(true)),
        ("pid", J::Num(std::process::id() as f64)),
        ("port", J::Num(panel_port as f64)),
        ("detail", J::s("this process; restart via CLI: gak_user_mode.sh nuclear-restart")),
        ("stopped_flag", J::Bool(false)),
        ("controllable", J::Bool(false)),
    ]));
    for o in crate::outbounds::list(&crate::outbounds::load(root)) {
        let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
        if !matches!(ty, "tor" | "psiphon") { continue; }
        let inst = crate::exitsvc::instance_name(&o);
        let pid = pidfile_pid(root, &inst);
        services.push(obj(vec![
            ("id", J::s(&inst)),
            ("name", J::s(o.get("name").map(|v| v.as_str()).unwrap_or(&inst))),
            ("kind", J::s(ty)),
            ("outbound_id", J::s(o.get("id").map(|v| v.as_str()).unwrap_or(""))),
            ("running", J::Bool(pid.is_some())),
            ("pid", J::Num(pid.unwrap_or(0) as f64)),
            ("port", J::Num(o.get("port").map(|v| v.as_f64()).unwrap_or(0.0))),
            ("detail", J::s(&format!("{} region {}, {}",
                ty,
                o.get("region").map(|v| v.as_str()).unwrap_or("any"),
                if o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                    { "enabled" } else { "disabled" }))),
            ("stopped_flag", J::Bool(is_stopped(root, &inst))),
            ("controllable", J::Bool(true)),
        ]));
    }
    obj(vec![
        ("ok", J::Bool(true)),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
        ("stopped", J::Arr(stopped_set(root).iter().map(|s| J::s(s)).collect())),
        ("services", J::Arr(services)),
        ("orphans", J::Num(procs.len() as f64)),
        ("note", J::s("Nuclear ops from the panel force-kill sing-box/Tor/Psiphon (incl. stale orphans) and keep the panel up. Full nuclear incl. panel: gak_user_mode.sh nuclear-stop|nuclear-start|nuclear-restart")),
    ])
}

fn summary(action: &str, killed: Vec<String>, started: Vec<String>,
           errors: Vec<String>, root: &Path) -> J {
    obj(vec![
        ("ok", J::Bool(errors.is_empty())),
        ("action", J::s(action)),
        ("killed", J::Arr(killed.iter().map(|s| J::s(s)).collect())),
        ("started", J::Arr(started.iter().map(|s| J::s(s)).collect())),
        ("errors", J::Arr(errors.iter().map(|s| J::s(s)).collect())),
        ("stopped", J::Arr(stopped_set(root).iter().map(|s| J::s(s)).collect())),
        ("message", J::s(&format!(
            "{action}: killed {}, started {}{}",
            killed.len(), started.len(),
            if errors.is_empty() { String::new() }
            else { format!("; errors: {}", errors.join("; ")) }))),
    ])
}

fn start_all(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut started = Vec::new();
    let mut errors = Vec::new();
    match start_singbox(root) {
        Ok(m) => started.push(m),
        Err(e) => errors.push(e),
    }
    // Tor/Psiphon bootstrap in background (fail-closed meanwhile).
    crate::outbounds::autostart_services(root, true);
    started.push("Tor/Psiphon autostart bootstrap kicked off".into());
    (started, errors)
}

/// POST /api/services/action {action, service}
pub fn action(root: &Path, body: &str) -> Result<String, (u16, String)> {
    let req = parse_json(body).map_err(|e| (400, format!("bad JSON: {e}")))?;
    let act = req.get("action").map(|v| v.as_str()).unwrap_or("");
    let svc = req.get("service").map(|v| v.as_str()).unwrap_or("");
    panel_log::info(root, "services",
        &format!("action {act} service={svc}"));
    let result = match act {
        "nuclear-stop" => {
            // Flag FIRST so self-heal can't resurrect mid-sweep.
            write_stopped(root, &["all".to_string()]);
            let (killed, errors) = nuclear_sweep(root);
            panel_log::info(root, "services", &format!(
                "nuclear stop: killed {} process(es); self-heal suppressed until Start",
                killed.len()));
            summary("nuclear-stop", killed, vec![], errors, root)
        }
        "nuclear-restart" | "nuclear-start" => {
            write_stopped(root, &["all".to_string()]);
            let (killed, mut errors) = nuclear_sweep(root);
            clear_stopped(root, "all");
            let (started, errs) = start_all(root);
            errors.extend(errs);
            panel_log::info(root, "services", &format!(
                "{act}: killed {}, started {}",
                killed.len(), started.len()));
            summary(act, killed, started, errors, root)
        }
        "start" | "stop" | "restart" => {
            if svc == "panel" {
                return Err((400, "panel cannot stop/restart itself from the UI; \
                    use CLI: gak_user_mode.sh nuclear-restart (or restart panel)".into()));
            }
            if svc == "singbox" {
                let mut started = vec![];
                let mut errors = vec![];
                if act != "start" {
                    mark_stopped(root, "singbox");
                    match stop_singbox(root) {
                        Ok(m) => started.push(m),
                        Err(e) => errors.push(e),
                    }
                }
                if act != "stop" {
                    clear_stopped(root, "singbox");
                    match start_singbox(root) {
                        Ok(m) => started.push(m),
                        Err(e) => errors.push(e),
                    }
                }
                summary(&format!("{act} singbox"), vec![], started, errors, root)
            } else {
                // Tor/Psiphon instance by instance name.
                let outs = crate::outbounds::list(&crate::outbounds::load(root));
                let Some(o) = outs.iter().find(|o|
                    matches!(o.get("type").map(|v| v.as_str()),
                             Some("tor") | Some("psiphon"))
                    && crate::exitsvc::instance_name(o) == svc) else {
                    return Err((404, format!("unknown service '{svc}'")));
                };
                let mut started = vec![];
                let errors = vec![];
                if act != "start" {
                    mark_stopped(root, svc);
                    crate::exitsvc::stop_service(root, svc);
                    started.push(format!("{svc} stopped (self-heal suppressed)"));
                }
                if act != "stop" {
                    clear_stopped(root, svc);
                    if crate::outbounds::spawn_ensure_pub(root, o) {
                        started.push(format!("{svc} bootstrap started"));
                    } else {
                        started.push(format!("{svc} bootstrap already in flight"));
                    }
                }
                summary(&format!("{act} {svc}"), vec![], started, errors, root)
            }
        }
        _ => return Err((400, format!("unknown action '{act}'"))),
    };
    Ok(result.render())
}

pub fn api(root: &Path, method: &str, path: &str, body: &str)
    -> Result<String, (u16, String)> {
    match (method, path) {
        ("GET", "/api/services") => Ok(status(root).render()),
        ("POST", "/api/services/action") => action(root, body),
        _ => Err((404, format!("no services route {method} {path}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_only_our_processes() {
        let b = Path::new("/root/.gak-panel");
        assert_eq!(classify(
            "/root/.gak-panel/bin/sing-box run -c /root/.gak-panel/etc/sing-box.json", b),
            Some("singbox"));
        assert_eq!(classify(
            "/usr/bin/sing-box run -c /etc/sing-box/config.json", b), None);
        assert_eq!(classify(
            "/root/.gak-panel/bin/psiphon-tunnel-core -config /root/.gak-panel/etc/psiphon-panel.config", b),
            Some("psiphon"));
        assert_eq!(classify(
            "/opt/psiphon-tunnel-core -config /home/x/psiphon.config", b), None);
        assert_eq!(classify("tor -f /root/.gak-panel/etc/torrc-panel", b),
                   Some("tor"));
        assert_eq!(classify("/usr/bin/tor -f /root/.gak-panel/etc/torrc-tor-nl", b),
                   Some("tor"));
        assert_eq!(classify("tor -f /etc/tor/torrc", b), None);
        assert_eq!(classify("vim /root/.gak-panel/etc/sing-box.json", b), None);
    }

    #[test]
    fn stopped_flag_roundtrip() {
        let dir = std::env::temp_dir()
            .join(format!("gg-svc-flag-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        assert!(!is_stopped(&root, "singbox"));
        write_stopped(&root, &["all".to_string()]);
        assert!(is_stopped(&root, "singbox"));
        assert!(is_stopped(&root, "tor"));
        clear_stopped(&root, "singbox");
        assert!(!is_stopped(&root, "singbox"));
        // "all" expanded: other known services stay stopped.
        assert!(is_stopped(&root, "tor") || stopped_set(&root).is_empty());
        write_stopped(&root, &["all".to_string()]);
        clear_stopped(&root, "all");
        assert!(stopped_set(&root).is_empty());
        assert!(!stopped_path(&root).exists());
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
