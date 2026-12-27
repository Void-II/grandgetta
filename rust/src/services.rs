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
    let mut v = vec!["singbox".to_string(), "cloudflared".to_string()];
    for o in crate::outbounds::list(&crate::outbounds::load(root)) {
        if matches!(o.get("type").map(|x| x.as_str()),
                    Some("tor") | Some("psiphon")) {
            v.push(crate::exitsvc::instance_name(&o));
        }
        let id = o.get("id").map(|x| x.as_str()).unwrap_or("");
        for (i, (_, cfg)) in crate::outbounds::profiles(&o).iter().enumerate() {
            if crate::sandbox::wg_is_awg(cfg) {
                v.push(crate::awg::instance_name(id, i));
            }
        }
        if crate::xray::needs_xray(&o) {
            v.push(crate::xray::instance_name(id));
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
pub fn service_pid(root: &Path, name: &str) -> Option<i32> { pidfile_pid(root, name) }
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
    if cmdline.contains(&format!("{b}/bin/cloudflared"))
        && cmdline.contains(" tunnel ") {
        return Some("cloudflared");
    }
    if cmdline.contains("wireproxy-awg")
        && cmdline.contains(&format!("{b}/etc/awg-")) {
        return Some("awg");
    }
    if cmdline.contains("xray")
        && cmdline.contains(" run ")
        && cmdline.contains(&format!("{b}/etc/xray-")) {
        return Some("xray");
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
            let managed = fname == "singbox.pid" || fname == "cloudflared.pid"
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


// ---------------- resource metrics (/proc) ----------------
// Per-instance CPU/RAM so Mahdi can judge idle-sleep need with
// numbers, not guesses. CPU% is sampled: utime+stime tick delta
// between status polls (Services page refreshes ~5s), cached per
// pid+starttime so pid reuse/restart resets instead of spiking.
// First sample after panel start has no delta -> cpu_percent
// null (UI shows "—"), never a fake 0 or lifetime average.

const CLK_TCK: f64 = 100.0; // linux x86_64/arm64 USER_HZ

/// (cpu_ticks utime+stime, starttime_ticks) from /proc/<pid>/stat.
/// comm may contain spaces/parens: fields after the LAST ')'.
pub fn parse_proc_stat(stat: &str) -> Option<(u64, u64)> {
    let rest = stat.rsplit(") ").next()?;
    let f: Vec<&str> = rest.split_whitespace().collect();
    // rest[0]=state(3) utime=14 -> idx 11, stime=15 -> 12,
    // starttime=22 -> 19 (1-based field minus 3).
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let start: u64 = f.get(19)?.parse().ok()?;
    Some((utime + stime, start))
}
pub fn parse_vmrss_kb(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            return v.split_whitespace().next()?.parse().ok();
        }
    }
    None
}
fn boot_unix() -> u64 {
    std::fs::read_to_string("/proc/stat").unwrap_or_default()
        .lines().find_map(|l| l.strip_prefix("btime "))
        .and_then(|v| v.trim().parse().ok()).unwrap_or(0)
}
/// CPU% from tick delta; None when no usable previous sample.
pub fn cpu_percent(prev_ticks: u64, ticks: u64, elapsed_secs: f64)
    -> Option<f64> {
    if elapsed_secs < 0.2 || ticks < prev_ticks { return None; }
    Some(((ticks - prev_ticks) as f64 / CLK_TCK) / elapsed_secs * 100.0)
}

struct Sample { ticks: u64, start: u64, at: std::time::Instant,
                cpu: Option<f64> }
static SAMPLES: std::sync::Mutex<Option<std::collections::HashMap<i32, Sample>>> =
    std::sync::Mutex::new(None);

/// Metrics JSON for one pid: cpu_percent (null first sample),
/// ram_mb, uptime_secs, started_unix. Null when pid dead/absent.
pub fn proc_metrics(pid: i32) -> J {
    if pid <= 0 { return J::Null; }
    let stat = match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(v) => v, Err(_) => return J::Null,
    };
    let Some((ticks, start)) = parse_proc_stat(&stat) else { return J::Null };
    let ram_mb = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .ok().and_then(|v| parse_vmrss_kb(&v))
        .map(|kb| kb as f64 / 1024.0).unwrap_or(0.0);
    let now = std::time::Instant::now();
    let cpu = {
        let mut guard = SAMPLES.lock().unwrap();
        let map = guard.get_or_insert_with(Default::default);
        // Prune dead pids occasionally to bound the cache.
        if map.len() > 256 { map.retain(|p, _| pid_alive(*p)); }
        let prev = map.get(&pid)
            .filter(|s| s.start == start)
            .map(|s| (s.ticks, now.duration_since(s.at).as_secs_f64(), s.cpu));
        // Back-to-back API calls (Services + Outbounds in one page
        // load) must not reset the sample to null: keep the last
        // computed value until a real interval elapses.
        let cpu = match prev {
            Some((pt, el, last)) if el < 0.2 => last,
            Some((pt, el, last)) =>
                cpu_percent(pt, ticks, el).or(last),
            None => None,
        };
        if prev.map(|(_, el, _)| el >= 0.2).unwrap_or(true) {
            map.insert(pid, Sample { ticks, start, at: now, cpu });
        }
        cpu
    };
    let started = boot_unix() + (start as f64 / CLK_TCK) as u64;
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0);
    obj(vec![
        ("cpu_percent", cpu.map(|c| J::Num((c * 10.0).round() / 10.0))
            .unwrap_or(J::Null)),
        ("ram_mb", J::Num((ram_mb * 10.0).round() / 10.0)),
        ("uptime_secs", J::Num(now_unix.saturating_sub(started) as f64)),
        ("started_unix", J::Num(started as f64)),
    ])
}

/// Sandbox cgroup limits: (cpu_cores, ram_mb), None = unlimited/
/// unreadable. cgroup v2 cpu.max/memory.max, v1 fallbacks.
pub fn cgroup_limits() -> (Option<f64>, Option<f64>) {
    let cpu = std::fs::read_to_string("/sys/fs/cgroup/cpu.max").ok()
        .and_then(|v| {
            let mut it = v.split_whitespace();
            let quota: f64 = it.next()?.parse().ok()?;
            let period: f64 = it.next()?.parse().ok()?;
            if period > 0.0 { Some(quota / period) } else { None }
        })
        .or_else(|| {
            let q: f64 = std::fs::read_to_string(
                "/sys/fs/cgroup/cpu/cpu.cfs_quota_us").ok()?.trim().parse().ok()?;
            let p: f64 = std::fs::read_to_string(
                "/sys/fs/cgroup/cpu/cpu.cfs_period_us").ok()?.trim().parse().ok()?;
            if q > 0.0 && p > 0.0 { Some(q / p) } else { None }
        });
    let ram = std::fs::read_to_string("/sys/fs/cgroup/memory.max").ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .or_else(|| std::fs::read_to_string(
            "/sys/fs/cgroup/memory/memory.limit_in_bytes").ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|b| *b < 1.0e15))
        .map(|b| b / 1048576.0);
    (cpu, ram)
}

fn data_json(up: u64, down: u64, open: u64, since: u64) -> J {
    obj(vec![
        ("up_bytes", J::Num(up as f64)),
        ("down_bytes", J::Num(down as f64)),
        ("open_connections", J::Num(open as f64)),
        ("since_unix", J::Num(since as f64)),
    ])
}

/// Compact panel/singbox snapshot for the SSH API. Unlike
/// status() (which runs inside the panel process and reports
/// itself), this reads pidfiles, so it is truthful when run
/// from `gak-api` while the panel is down.
pub fn snapshot(root: &Path) -> J {
    let one = |name: &str| {
        let pid = pidfile_pid(root, name);
        obj(vec![
            ("running", J::Bool(pid.is_some())),
            ("pid", J::Num(pid.unwrap_or(0) as f64)),
            ("stopped_flag", J::Bool(is_stopped(root, name))),
        ])
    };
    obj(vec![
        ("panel", one("panel")),
        ("singbox", one("singbox")),
        ("cloudflared", one("cloudflared")),
        ("stopped", J::Arr(stopped_set(root).iter()
            .map(|s| J::s(s)).collect())),
    ])
}

pub fn status(root: &Path) -> J {
    let procs = our_processes(root);
    let (ob_data, ob_since) = crate::sandbox::outbound_traffic(root);
    let (tot_up, tot_down, tot_open) = ob_data.values()
        .fold((0u64, 0u64, 0u64), |(u, d, o), v| (u + v.0, d + v.1, o + v.2));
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
        ("metrics", sb_pid.map(proc_metrics).unwrap_or(J::Null)),
        ("data", data_json(tot_up, tot_down, tot_open, ob_since)),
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
        ("metrics", proc_metrics(std::process::id() as i32)),
        ("data", J::Null),
    ]));
    {
        let cf = crate::cloudflared::status(root, false);
        let cf_pid = crate::cloudflared::pid(root);
        services.push(obj(vec![
            ("id", J::s("cloudflared")), ("name", J::s("Cloudflare Tunnel")),
            ("kind", J::s("cloudflared")),
            ("running", cf.get("running").cloned().unwrap_or(J::Bool(false))),
            ("pid", J::Num(cf_pid.unwrap_or(0) as f64)),
            ("port", J::Num(443.0)),
            ("detail", J::s(&format!("{} {} -> 127.0.0.1:{}",
                cf.get("mode").map(|v| v.as_str()).unwrap_or("quick"),
                cf.get("url").map(|v| v.as_str()).unwrap_or(""),
                cf.get("target_port").map(|v| v.as_f64() as u16).unwrap_or(0)))),
            ("stopped_flag", J::Bool(is_stopped(root, "cloudflared"))),
            ("controllable", J::Bool(true)),
            ("metrics", cf_pid.map(proc_metrics).unwrap_or(J::Null)),
            ("data", J::Null),
        ]));
    }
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
            ("sleep_state", J::s(&crate::outbounds::sleep_state(&o))),
            ("sleep_after_minutes", J::Num(
                crate::outbounds::sleep_after_minutes(&o) as f64)),
            ("wake_count", o.get("wake_count").cloned()
                .unwrap_or(J::Num(0.0))),
            ("metrics", if crate::outbounds::is_sleeping(&o) {
                obj(vec![("cpu_percent", J::Num(0.0)),
                         ("ram_mb", J::Num(0.0)),
                         ("uptime_secs", J::Num(0.0))])
            } else { pid.map(proc_metrics).unwrap_or(J::Null) }),
            ("data", {
                let oid = o.get("id").map(|v| v.as_str()).unwrap_or("");
                let (u, d, open) = ob_data.get(oid).copied().unwrap_or((0, 0, 0));
                data_json(u, d, open, ob_since)
            }),
        ]));
    }
    for o in crate::outbounds::list(&crate::outbounds::load(root)) {
        let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
        for (i, (pname, cfg)) in crate::outbounds::profiles(&o).iter().enumerate() {
            if !crate::sandbox::wg_is_awg(cfg) { continue; }
            let inst = crate::awg::instance_name(id, i);
            let pid = pidfile_pid(root, &inst);
            services.push(obj(vec![
                ("id", J::s(&inst)),
                ("name", J::s(&format!("{} · {}",
                    o.get("name").map(|v| v.as_str()).unwrap_or(id), pname))),
                ("kind", J::s("awg")),
                ("outbound_id", J::s(id)),
                ("running", J::Bool(pid.is_some())),
                ("pid", J::Num(pid.unwrap_or(0) as f64)),
                ("port", J::Num(crate::awg::profile_port(&o, i) as f64)),
                ("detail", J::s(&format!(
                    "AmneziaWG helper (wireproxy-awg {}) SOCKS 127.0.0.1:{} · {}",
                    crate::awg::WIREPROXY_VERSION,
                    crate::awg::profile_port(&o, i),
                    if o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                        { "enabled" } else { "disabled" }))),
                ("stopped_flag", J::Bool(is_stopped(root, &inst))),
                ("controllable", J::Bool(true)),
                ("metrics", pid.map(proc_metrics).unwrap_or(J::Null)),
                ("data", J::Null),
            ]));
        }
    }
    for o in crate::outbounds::list(&crate::outbounds::load(root)) {
        if !crate::xray::needs_xray(&o) { continue; }
        let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
        let inst = crate::xray::instance_name(id);
        let pid = pidfile_pid(root, &inst);
        services.push(obj(vec![
            ("id", J::s(&inst)),
            ("name", J::s(o.get("name").map(|v| v.as_str()).unwrap_or(id))),
            ("kind", J::s("xray")),
            ("outbound_id", J::s(id)),
            ("running", J::Bool(pid.is_some())),
            ("pid", J::Num(pid.unwrap_or(0) as f64)),
            ("port", J::Num(crate::xray::helper_port(&o) as f64)),
            ("detail", J::s(&format!(
                "Xray helper (Xray-core {}) SOCKS 127.0.0.1:{} · {} · {}",
                crate::xray::XRAY_VERSION,
                crate::xray::helper_port(&o),
                if o.get("transport").map(|v| v.as_str()) == Some("xhttp")
                    { "xhttp" } else { "vless encryption" },
                if o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                    { "enabled" } else { "disabled" }))),
            ("stopped_flag", J::Bool(is_stopped(root, &inst))),
            ("controllable", J::Bool(true)),
            ("metrics", pid.map(proc_metrics).unwrap_or(J::Null)),
            ("data", J::Null),
        ]));
    }
    let totals = {
            let (mut cpu, mut ram, mut cpu_known) = (0.0f64, 0.0f64, false);
            for svc in &services {
                if let Some(m) = svc.get("metrics") {
                    if let Some(c) = m.get("cpu_percent") {
                        if let J::Num(c) = c { cpu += c; cpu_known = true; }
                    }
                    ram += m.get("ram_mb").map(|v| v.as_f64()).unwrap_or(0.0);
                }
            }
            let (cpu_lim, ram_lim) = cgroup_limits();
            obj(vec![
                ("cpu_percent", if cpu_known {
                    J::Num((cpu * 10.0).round() / 10.0) } else { J::Null }),
                ("ram_mb", J::Num((ram * 10.0).round() / 10.0)),
                ("cpu_limit_cores", cpu_lim.map(J::Num).unwrap_or(J::Null)),
                ("ram_limit_mb", ram_lim.map(|v| J::Num(v.round()))
                    .unwrap_or(J::Null)),
                ("cpu_pct_of_limit", match (cpu_known, cpu_lim) {
                    (true, Some(l)) if l > 0.0 =>
                        J::Num(((cpu / (l * 100.0)) * 1000.0).round() / 10.0),
                    _ => J::Null,
                }),
                ("ram_pct_of_limit", match ram_lim {
                    Some(l) if l > 0.0 =>
                        J::Num(((ram / l) * 1000.0).round() / 10.0),
                    _ => J::Null,
                }),
                ("data_up_bytes", J::Num(tot_up as f64)),
                ("data_down_bytes", J::Num(tot_down as f64)),
                ("data_since_unix", J::Num(ob_since as f64)),
            ])
            };
    obj(vec![
        ("ok", J::Bool(true)),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
        ("stopped", J::Arr(stopped_set(root).iter().map(|s| J::s(s)).collect())),
        ("services", J::Arr(services)),
        ("orphans", J::Num(procs.len() as f64)),
        ("totals", totals),
        ("metrics_note", J::s("CPU% sampled between polls (first poll after panel start shows —); RAM = RSS. Data = clash_api bytes attributed by outbound tag since panel start (resets on panel restart); connections opening+closing between 1s polls may be missed, so idle-tunnel keepalive data is a lower bound.")),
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
    // Cloudflare Tunnel if enabled (supervisor also watches).
    match crate::cloudflared::ensure_running(root) {
        Ok(Some(pid)) => started.push(format!("cloudflared started pid {pid}")),
        Ok(None) => {}
        Err(e) => errors.push(format!("cloudflared: {e}")),
    }
    // Tor/Psiphon bootstrap in background (fail-closed meanwhile).
    crate::outbounds::autostart_services(root, true);
    started.push("Tor/Psiphon/AWG/Xray autostart bootstrap kicked off".into());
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
            crate::outbounds::stop_all_wake_proxies();
            let (killed, errors) = nuclear_sweep(root);
            panel_log::info(root, "services", &format!(
                "nuclear stop: killed {} process(es); self-heal suppressed until Start",
                killed.len()));
            summary("nuclear-stop", killed, vec![], errors, root)
        }
        "nuclear-restart" | "nuclear-start" => {
            write_stopped(root, &["all".to_string()]);
            crate::outbounds::stop_all_wake_proxies();
            let (killed, mut errors) = nuclear_sweep(root);
            clear_stopped(root, "all");
            let (started, errs) = start_all(root);
            errors.extend(errs);
            panel_log::info(root, "services", &format!(
                "{act}: killed {}, started {}",
                killed.len(), started.len()));
            summary(act, killed, started, errors, root)
        }
        "sleep" | "wake" => {
            let outs = crate::outbounds::list(&crate::outbounds::load(root));
            let Some(o) = outs.iter().find(|o|
                matches!(o.get("type").map(|v| v.as_str()),
                         Some("tor") | Some("psiphon"))
                && crate::exitsvc::instance_name(o) == svc) else {
                return Err((404, format!("unknown service '{svc}'")));
            };
            let oid = o.get("id").map(|v| v.as_str()).unwrap_or("");
            // outbounds api lock is internal to sleep/wake helpers
            // via a fresh OP_LOCK acquisition in this thread: use
            // the public API route logic through spawn-free path.
            let msg = if act == "sleep" {
                crate::outbounds::sleep_service(root, oid)?
            } else {
                clear_stopped(root, svc);
                crate::outbounds::wake_service(root, oid)?
            };
            summary(&format!("{act} {svc}"), vec![], vec![msg], vec![], root)
        }
        "start" | "stop" | "restart" => {
            if svc == "panel" {
                return Err((400, "panel cannot stop/restart itself from the UI; \
                    use CLI: gak_user_mode.sh nuclear-restart (or restart panel)".into()));
            }
            if svc == "cloudflared" {
                let mut started = vec![];
                let mut errors = vec![];
                if act == "stop" {
                    mark_stopped(root, "cloudflared");
                    crate::cloudflared::stop(root);
                    started.push("cloudflared stopped (self-heal suppressed)".into());
                } else {
                    clear_stopped(root, "cloudflared");
                    match crate::cloudflared::apply(root,
                        if act == "restart" { "restart" } else { "enable" },
                        &obj(vec![])) {
                        Ok(_) => started.push(format!("cloudflared {act} ok")),
                        Err((_, e)) => errors.push(e),
                    }
                }
                summary(&format!("{act} cloudflared"), vec![], started, errors, root)
            } else if svc == "singbox" {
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
            } else if svc.starts_with("xray-") {
                let outs = crate::outbounds::list(&crate::outbounds::load(root));
                let Some(o) = outs.iter().find(|o| {
                    crate::xray::needs_xray(o)
                        && crate::xray::instance_name(
                            o.get("id").map(|v| v.as_str()).unwrap_or(""))
                            == svc
                }) else {
                    return Err((404, format!("unknown service '{svc}'")));
                };
                let mut started = vec![];
                let errors = vec![];
                if act != "start" {
                    mark_stopped(root, svc);
                    crate::xray::stop_service(root, svc);
                    started.push(format!("{svc} stopped (self-heal suppressed)"));
                }
                if act != "stop" {
                    clear_stopped(root, svc);
                    if crate::outbounds::spawn_xray_ensure(root, o) {
                        started.push(format!("{svc} bootstrap started"));
                    } else {
                        started.push(format!("{svc} bootstrap already in flight"));
                    }
                }
                summary(&format!("{act} {svc}"), vec![], started, errors, root)
            } else if svc.starts_with("awg-") {
                let outs = crate::outbounds::list(&crate::outbounds::load(root));
                let Some(o) = outs.iter().find(|o| {
                    let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
                    crate::outbounds::profiles(o).iter().enumerate()
                        .any(|(i, (_, c))| crate::sandbox::wg_is_awg(c)
                             && crate::awg::instance_name(id, i) == svc)
                }) else {
                    return Err((404, format!("unknown service '{svc}'")));
                };
                let mut started = vec![];
                let errors = vec![];
                if act != "start" {
                    mark_stopped(root, svc);
                    crate::awg::stop_service(root, svc);
                    started.push(format!("{svc} stopped (self-heal suppressed)"));
                }
                if act != "stop" {
                    clear_stopped(root, svc);
                    if crate::outbounds::spawn_awg_ensure(root, o) {
                        started.push(format!("{svc} bootstrap started"));
                    } else {
                        started.push(format!("{svc} bootstrap already in flight"));
                    }
                }
                summary(&format!("{act} {svc}"), vec![], started, errors, root)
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
                    let oid = o.get("id").map(|v| v.as_str()).unwrap_or("");
                    let _ = crate::outbounds::wake_service(root, oid);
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
        assert_eq!(classify(
            "/root/.gak-panel/bin/xray run -c /root/.gak-panel/etc/xray-enc1.json", b),
            Some("xray"));
        assert_eq!(classify(
            "/usr/local/bin/xray run -c /etc/xray/config.json", b), None);
    }

    #[test]
    fn xray_helper_service_row() {
        let dir = std::env::temp_dir()
            .join(format!("gg-svc-xray-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(root.join("outbounds")).unwrap();
        std::fs::write(root.join("outbounds/state.json"),
            r#"{"version":2,"active_id":"direct","outbounds":[
              {"id":"direct","name":"Direct","type":"direct","enabled":true},
              {"id":"enc1","name":"ENC","type":"vless","enabled":true,
               "host":"example.com","port":443,"transport":"tcp",
               "encryption":"mlkem768x25519plus.native.0rtt.AAAA",
               "xray_port":20299}]}"#).unwrap();
        let st = status(&root);
        let row = st.get("services").unwrap().as_arr().iter()
            .find(|x| x.get("kind").map(|v| v.as_str()) == Some("xray"))
            .expect("xray service row");
        assert_eq!(row.get("id").unwrap().as_str(), "xray-enc1");
        assert_eq!(row.get("port").unwrap().as_f64(), 20299.0);
        assert!(row.get("detail").unwrap().as_str()
            .contains("vless encryption"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn proc_stat_and_rss_parse() {
        // comm with spaces/parens must not shift fields.
        let stat = "1234 (tor (nl) x) S 1 1234 1234 0 -1 4194304 100 0 0 0 300 100 0 0 20 0 1 0 50000 1000000 200";
        let (ticks, start) = parse_proc_stat(stat).unwrap();
        assert_eq!(ticks, 400);
        assert_eq!(start, 50000);
        assert_eq!(parse_vmrss_kb("Name:\ttor\nVmRSS:\t  51200 kB\n"),
                   Some(51200));
        assert_eq!(parse_vmrss_kb("Name:\ttor\n"), None);
        assert!(parse_proc_stat("garbage").is_none());
    }
    #[test]
    fn cpu_delta_calc_and_reset() {
        // 50 ticks in 1s at 100Hz = 50% of one core.
        assert_eq!(cpu_percent(1000, 1050, 1.0), Some(50.0));
        assert_eq!(cpu_percent(1000, 1000, 5.0), Some(0.0));
        // Counter reset / pid reuse / too-short interval: no number.
        assert_eq!(cpu_percent(1000, 10, 5.0), None);
        assert_eq!(cpu_percent(1000, 1050, 0.05), None);
    }
    #[test]
    fn proc_metrics_self() {
        let m = proc_metrics(std::process::id() as i32);
        assert!(m.get("ram_mb").unwrap().as_f64() > 0.0);
        assert!(m.get("uptime_secs").is_some());
        // First sample: cpu null; second after work: a number.
        assert_eq!(proc_metrics(999999), J::Null);
        assert_eq!(proc_metrics(0), J::Null);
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
        assert!(is_stopped(&root, "cloudflared")); // "all" expanded, rest stay stopped
        write_stopped(&root, &["all".to_string()]);
        clear_stopped(&root, "all");
        assert!(stopped_set(&root).is_empty());
        assert!(!stopped_path(&root).exists());
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
