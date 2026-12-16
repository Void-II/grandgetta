//! Real engine traffic accounting + enforcement (standalone mode).
//!
//! Panel users (users.json) map 1:1 to protocol credentials: the
//! persistent per-user `uuid` is the VLESS client id and the user
//! `name` is the engine stats identity (Xray client email / sing-box
//! user name). `engine-sync`:
//!   1. queries trusted per-user counters from the running Xray
//!      (`xray api statsquery`, loopback API inbound only),
//!   2. folds deltas into users.json (restart-safe: a counter lower
//!      than the stored baseline means the engine restarted, so the
//!      current value itself is the delta; never double-counts),
//!   3. enforces volume cap / expiry / manual disable by marking the
//!      user disabled, removing them live from the running Xray
//!      (`xray api rmu`), and regenerating engine configs that exclude
//!      them (so enforcement survives engine/panel restarts),
//!   4. writes Xray + sing-box configs (0600) containing only active
//!      users.
//!
//! Aggregate counters only: no destination/DNS/history logging.
//! sing-box counters are read through its v2ray_api StatsService using
//! the Xray CLI as the gRPC client (`--singbox-api 127.0.0.1:10086`);
//! without that address the sing-box counter read is reported NOT RUN
//! rather than faked. Existing connections of a revoked user are cut
//! only when the operator sets GAK_ENGINE_RESTART_CMD (engine restart
//! disconnects everyone briefly, so it is opt-in, never silent) and
//! only once per newly revoked user (`engine_cut_pending` is set on
//! the cap/expiry/manual-disable transition and cleared after a
//! successful restart, so later syncs never restart the engine again
//! for an already-revoked user). Usage accounting is fold-based:
//! counters are folded on every sync, and this sync folds BEFORE any
//! restart it triggers, so its own restart loses nothing. An external
//! engine restart/crash loses usage accrued since the last sync —
//! run engine-sync at least every minute to bound that window.
use crate::helpers::{lock_file_for, obj, parse_json, write_secret_file, J};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const INBOUND_TAG: &str = "grandgetta-vless";

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}
pub fn user_active(u: &J, now: u64) -> bool {
    if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) { return false; }
    let exp = u.get("expiry_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
    if exp > 0 && exp < now { return false; }
    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    if cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0)
        >= cap * 1073741824.0 { return false; }
    !u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty()
}
fn active_users(users: &[J], now: u64) -> Vec<&J> {
    users.iter().filter(|u| user_active(u, now)).collect()
}

/// Xray server config: VLESS inbound with one client per active panel
/// user + loopback-only stats API. Private destinations blocked.
pub fn xray_config(users: &[J], now: u64, listen: &str, port: u16, api_port: u16) -> J {
    let clients: Vec<J> = active_users(users, now).iter().map(|u| obj(vec![
        ("id", J::s(u.get("uuid").map(|v| v.as_str()).unwrap_or(""))),
        ("email", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
        ("level", J::Num(0.0)),
    ])).collect();
    obj(vec![
        ("log", obj(vec![("loglevel", J::s("warning"))])),
        ("api", obj(vec![("tag", J::s("api")),
            ("services", J::Arr(vec![J::s("StatsService"), J::s("HandlerService")]))])),
        ("stats", obj(vec![])),
        ("policy", obj(vec![
            ("levels", obj(vec![("0", obj(vec![
                ("statsUserUplink", J::Bool(true)),
                ("statsUserDownlink", J::Bool(true))]))])),
            ("system", obj(vec![
                ("statsInboundUplink", J::Bool(true)),
                ("statsInboundDownlink", J::Bool(true))]))])),
        ("inbounds", J::Arr(vec![
            obj(vec![("tag", J::s("api")), ("listen", J::s("127.0.0.1")),
                ("port", J::Num(api_port as f64)), ("protocol", J::s("dokodemo-door")),
                ("settings", obj(vec![("address", J::s("127.0.0.1"))]))]),
            obj(vec![("tag", J::s(INBOUND_TAG)), ("listen", J::s(listen)),
                ("port", J::Num(port as f64)), ("protocol", J::s("vless")),
                ("settings", obj(vec![("clients", J::Arr(clients)),
                    ("decryption", J::s("none"))])),
                ("streamSettings", obj(vec![("network", J::s("tcp")),
                    ("security", J::s("none"))]))]),
        ])),
        ("outbounds", J::Arr(vec![
            obj(vec![("tag", J::s("direct")), ("protocol", J::s("freedom"))]),
            obj(vec![("tag", J::s("blocked")), ("protocol", J::s("blackhole"))]),
        ])),
        ("routing", obj(vec![("rules", J::Arr(vec![
            obj(vec![("type", J::s("field")), ("inboundTag", J::Arr(vec![J::s("api")])),
                ("outboundTag", J::s("api"))]),
            obj(vec![("type", J::s("field")),
                ("ip", J::Arr(vec![J::s("geoip:private")])),
                ("outboundTag", J::s("blocked"))]),
        ]))])),
    ])
}

/// Capability detection for sing-box per-user accounting: the official
/// sing-box build does NOT include v2ray_api (no `with_v2ray_api` build
/// tag), and a config containing `experimental.v2ray_api` is rejected
/// outright by such a build ("v2ray api is not included in this
/// build"). Parse `sing-box version` output; None = cannot tell.
pub fn singbox_v2ray_api_capability(version_output: &str) -> Option<bool> {
    for line in version_output.lines() {
        if let Some(tags) = line.trim().strip_prefix("Tags:") {
            return Some(tags.split(',').any(|t| t.trim() == "with_v2ray_api"));
        }
    }
    None
}
pub fn detect_singbox_v2ray_api(bin: &str) -> Result<bool, String> {
    let out = run_bounded(std::process::Command::new(bin).arg("version"), 10)
        .map_err(|e| format!("sing-box capability probe ({bin} version): {e}"))?;
    if !out.status.success() {
        return Err(format!("sing-box capability probe ({bin} version) failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()));
    }
    singbox_v2ray_api_capability(&String::from_utf8_lossy(&out.stdout))
        .ok_or_else(|| format!("sing-box capability probe ({bin} version): no Tags line, cannot verify with_v2ray_api"))
}

/// sing-box server config: same active-user set. `stats` adds the
/// v2ray_api StatsService block and must only be true when the target
/// engine build actually includes with_v2ray_api (see capability
/// detection above); the safe default for official builds is false.
#[allow(dead_code)] // safe-default view; sync uses _with_stats after capability probe
pub fn singbox_config(users: &[J], now: u64, listen: &str, port: u16, api_port: u16) -> J {
    singbox_config_with_stats(users, now, listen, port, api_port, false)
}
pub fn singbox_config_with_stats(users: &[J], now: u64, listen: &str, port: u16,
                                 api_port: u16, stats: bool) -> J {
    let active = active_users(users, now);
    let sb_users: Vec<J> = active.iter().map(|u| obj(vec![
        ("name", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
        ("uuid", J::s(u.get("uuid").map(|v| v.as_str()).unwrap_or(""))),
    ])).collect();
    let names: Vec<J> = active.iter()
        .map(|u| J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))).collect();
    let mut cfg = vec![
        ("log", obj(vec![("level", J::s("warn"))])),
    ];
    if stats {
        cfg.push(("experimental", obj(vec![("v2ray_api", obj(vec![
            ("listen", J::s(&format!("127.0.0.1:{api_port}"))),
            ("stats", obj(vec![("enabled", J::Bool(true)),
                ("inbounds", J::Arr(vec![J::s(INBOUND_TAG)])),
                ("outbounds", J::Arr(vec![J::s("direct")])),
                ("users", J::Arr(names))]))]))])));
    }
    cfg.push(("inbounds", J::Arr(vec![obj(vec![
        ("type", J::s("vless")), ("tag", J::s(INBOUND_TAG)),
        ("listen", J::s(listen)), ("listen_port", J::Num(port as f64)),
        ("users", J::Arr(sb_users))])])));
    cfg.push(("outbounds", J::Arr(vec![
        obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]),
        obj(vec![("type", J::s("block")), ("tag", J::s("blocked"))]),
    ])));
    cfg.push(("route", obj(vec![("rules", J::Arr(vec![
        obj(vec![("ip_is_private", J::Bool(true)), ("outbound", J::s("blocked"))]),
    ])), ("final", J::s("direct"))])));
    obj(cfg)
}

/// Parse `xray api statsquery` JSON: stat[] {name:
/// "user>>>NAME>>>traffic>>>uplink|downlink", value: "123"}.
/// Per-user counters; each direction is None when absent/malformed
/// in the engine response (never read as zero).
pub type StatsMap = BTreeMap<String, (Option<u64>, Option<u64>)>;

pub fn parse_stats(text: &str) -> Result<StatsMap, String> {
    let j = parse_json(text)?;
    let mut out: StatsMap = BTreeMap::new();
    for st in j.get("stat").map(|v| v.as_arr()).unwrap_or(&[]) {
        let name = st.get("name").map(|v| v.as_str()).unwrap_or("");
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[0] != "user" || parts[2] != "traffic" { continue; }
        // A malformed/missing counter must be SKIPPED, never read as
        // 0: zeroing the baseline would make the next sync recount
        // the user's whole history (double-count after one bad poll).
        let value: u64 = match st.get("value") {
            Some(J::Num(n)) if n.is_finite() && *n >= 0.0 && *n <= 9.0e15 => *n as u64,
            Some(J::Str(v)) => match v.trim().parse::<u64>() {
                Ok(n) => n,
                Err(_) => continue,
            },
            _ => continue,
        };
        // Only a direction actually present and valid is recorded;
        // an absent/malformed direction stays None so its baseline
        // is never zeroed (which would recount its whole history).
        match parts[3] {
            "uplink" => out.entry(parts[1].to_string()).or_insert((None, None)).0 = Some(value),
            "downlink" => out.entry(parts[1].to_string()).or_insert((None, None)).1 = Some(value),
            _ => {}
        }
    }
    Ok(out)
}

fn delta(current: u64, baseline: u64) -> u64 {
    // Counter went backwards => engine restarted and reset it.
    if current >= baseline { current - baseline } else { current }
}

/// Fold engine counters into users; enforce cap/expiry. Returns names
/// newly revoked (cap/expiry) plus already-disabled/expired names that
/// must be removed from the live engine.
pub fn apply_stats(users: &mut [J], stats: &StatsMap, now: u64)
    -> Vec<String> { apply_stats_prefixed(users, stats, now, "engine") }

/// `prefix` selects the per-engine counter baselines ("engine" for
/// Xray, "sb_engine" for sing-box) so both engines can be folded into
/// the same users file without baseline flip-flop double counting.
pub fn apply_stats_prefixed(users: &mut [J], stats: &StatsMap,
    now: u64, prefix: &str) -> Vec<String> {
    let mut revoked = Vec::new();
    for u in users.iter_mut() {
        let name = u.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        if let Some(&(up, down)) = stats.get(&name) {
            let mut total_up = u.get("up_bytes").map(|v| v.as_f64() as u64).unwrap_or(0);
            let mut total_down = u.get("down_bytes").map(|v| v.as_f64() as u64).unwrap_or(0);
            if let Some(up) = up {
                let base = u.get(&format!("{prefix}_up")).map(|v| v.as_f64() as u64).unwrap_or(0);
                total_up = total_up.saturating_add(delta(up, base));
                u.set(&format!("{prefix}_up"), J::Num(up as f64));
            }
            if let Some(down) = down {
                let base = u.get(&format!("{prefix}_down")).map(|v| v.as_f64() as u64).unwrap_or(0);
                total_down = total_down.saturating_add(delta(down, base));
                u.set(&format!("{prefix}_down"), J::Num(down as f64));
            }
            u.set("up_bytes", J::Num(total_up as f64));
            u.set("down_bytes", J::Num(total_down as f64));
            u.set("used_bytes", J::Num(total_up.saturating_add(total_down) as f64));
        }
        let exp = u.get("expiry_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
        let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
        let used = u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0);
        let reason = if exp > 0 && exp < now { Some("expired") }
            else if cap > 0.0 && used >= cap * 1073741824.0 { Some("cap") }
            else { None };
        if let Some(r) = reason {
            if !u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) {
                u.set("disabled", J::Bool(true));
                u.set("disabled_reason", J::s(r));
                // Existing connections still need cutting; cleared
                // only after a successful engine restart (see sync).
                u.set("engine_cut_pending", J::Bool(true));
            }
        }
        if !user_active(u, now) && !name.is_empty() { revoked.push(name); }
    }
    revoked
}

fn load_users_file(path: &Path) -> Result<Vec<J>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => crate::helpers::parse_users_json(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(q) = crate::helpers::users_recovery_required(path) {
                return Err(format!(
                    "users file missing but quarantined corrupt copy exists at {} — recovery required, refusing to sync an empty database",
                    q.display()));
            }
            Ok(Vec::new())
        }
        Err(e) => Err(format!("users file unreadable: {e}")),
    }
}
fn store_users_file(path: &Path, users: &[J]) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    let body = obj(vec![("users", J::Arr(users.to_vec()))]).render();
    let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
    write_secret_file(&tmp, &body)?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp); e.to_string()
    })
}

pub struct SyncOpts {
    pub users_file: PathBuf,
    pub xray_config: Option<PathBuf>,
    pub singbox_config: Option<PathBuf>,
    pub xray_bin: String,
    pub api_addr: String,
    pub listen: String,
    pub port: u16,
    pub api_port: u16,
    pub query: bool,
    pub singbox_api: Option<String>,
    pub singbox_bin: String,
    pub restart_cmd: Option<String>,
}

/// Run a command with a hard timeout (kills the child on expiry).
/// engine-sync holds the users.json lock, so a hung engine API must
/// never wedge the panel behind it.
fn run_bounded(cmd: &mut std::process::Command, secs: u64)
    -> Result<std::process::Output, String> {
    let mut child = cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn().map_err(|e| e.to_string())?;
    // Drain both pipes concurrently: reading only after exit deadlocks
    // once output exceeds the pipe buffer (statsquery with many users
    // easily does), hanging until the timeout kills a healthy query.
    // Capture is capped; excess is drained and discarded.
    fn drain<R: std::io::Read + Send + 'static>(mut r: R)
        -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            const CAP: usize = 16 * 1024 * 1024;
            let mut out = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                match r.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if out.len() < CAP {
                            let take = (CAP - out.len()).min(n);
                            out.extend_from_slice(&buf[..take]);
                        }
                    }
                }
            }
            out
        })
    }
    let out_th = child.stdout.take().map(drain);
    let err_th = child.stderr.take().map(drain);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let stdout = out_th.map(|t| t.join().unwrap_or_default()).unwrap_or_default();
                let stderr = err_th.map(|t| t.join().unwrap_or_default()).unwrap_or_default();
                return Ok(std::process::Output { status, stdout, stderr });
            }
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("timed out after {secs}s"));
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn query_stats(xray_bin: &str, addr: &str) -> Result<StatsMap, String> {
    let out = run_bounded(std::process::Command::new(xray_bin)
        .args(["api", "statsquery", &format!("--server={addr}"), "-pattern", "user>>>"]), 10)
        .map_err(|e| format!("statsquery ({addr}): {e}"))?;
    if !out.status.success() {
        return Err(format!("statsquery failed ({addr}): {}",
            String::from_utf8_lossy(&out.stderr).trim()));
    }
    parse_stats(&String::from_utf8_lossy(&out.stdout))
}

pub fn sync(opts: &SyncOpts) -> Result<J, String> {
    // Capability gate BEFORE touching state: if sing-box accounting is
    // requested (--singbox-api) the engine build must actually include
    // with_v2ray_api. Official builds do not; generating the config
    // anyway would make the engine reject it, and silently dropping
    // accounting would disable quota enforcement without telling
    // anyone. Fail explicitly instead. Without an accounting request
    // the config is generated without v2ray_api and the capability
    // state is reported, never hidden.
    let sb_capability: Option<Result<bool, String>> =
        if opts.singbox_config.is_some() || opts.singbox_api.is_some() {
            Some(detect_singbox_v2ray_api(&opts.singbox_bin))
        } else { None };
    if opts.singbox_api.is_some() {
        match &sb_capability {
            Some(Ok(true)) => {}
            Some(Ok(false)) => return Err(format!(
                "sing-box accounting requested (--singbox-api) but {} has no with_v2ray_api build tag (official builds omit it): per-user counters/quota cannot run on this engine; refusing to silently disable accounting — use a sing-box build with with_v2ray_api or Xray for accounting", opts.singbox_bin)),
            Some(Err(e)) => return Err(format!(
                "sing-box accounting requested (--singbox-api) but capability is unverified: {e}; refusing to silently disable accounting")),
            None => unreachable!(),
        }
    }
    let sb_stats = matches!(sb_capability, Some(Ok(true)));
    // Slow external queries run WITHOUT the users lock so a hung
    // engine API cannot block panel edits; folding happens under
    // the lock against the freshest users file.
    let mut stats = BTreeMap::new();
    let mut queried = false;
    let mut sync_errors: Vec<String> = Vec::new();
    if opts.query {
        // A broken stats API must not fail quota/expiry enforcement
        // open: record the error, keep enforcing from known state,
        // regenerate configs, and report ok:false at the end.
        match query_stats(&opts.xray_bin, &opts.api_addr) {
            Ok(st) => { stats = st; queried = true; }
            Err(e) => sync_errors.push(e),
        }
    }
    let mut sb_counters = BTreeMap::new();
    let mut singbox_queried = false;
    if opts.query {
        if let Some(addr) = &opts.singbox_api {
            match query_stats(&opts.xray_bin, addr) {
                Ok(c) => { sb_counters = c; singbox_queried = true; }
                Err(e) => sync_errors.push(e),
            }
        }
    }
    let now = now_s();
    let (users, revoked, cut_pending) = {
        let _file_lock = lock_file_for(&opts.users_file)?;
        let mut users = load_users_file(&opts.users_file)?;
        let mut revoked = apply_stats(&mut users, &stats, now);
        if singbox_queried {
            for name in apply_stats_prefixed(&mut users, &sb_counters, now, "sb_engine") {
                if !revoked.contains(&name) { revoked.push(name); }
            }
        }
        store_users_file(&opts.users_file, &users)?;
        if let Some(p) = &opts.xray_config {
            write_secret_file(p, &xray_config(&users, now, &opts.listen, opts.port,
                opts.api_port).render())?;
        }
        if let Some(p) = &opts.singbox_config {
            write_secret_file(p, &singbox_config_with_stats(&users, now, &opts.listen,
                opts.port, opts.api_port, sb_stats).render())?;
        }
        let cut_pending: Vec<String> = users.iter()
            .filter(|u| u.get("engine_cut_pending").map(|v| v.as_bool()).unwrap_or(false))
            .map(|u| u.get("name").map(|v| v.as_str().to_string()).unwrap_or_default())
            .collect();
        (users, revoked, cut_pending)
    };
    // Live revocation: remove revoked users from the running engine so
    // new connections are denied immediately, not only after restart.
    // Existing connections are not forcibly cut by Xray rmu; that limit
    // is reported, not hidden.
    let mut live_removed: Vec<String> = Vec::new();
    if opts.query && !revoked.is_empty() {
        let mut cmd = std::process::Command::new(&opts.xray_bin);
        cmd.args(["api", "rmu", &format!("--server={}", opts.api_addr),
                  &format!("-tag={INBOUND_TAG}")]);
        cmd.args(&revoked);
        match run_bounded(&mut cmd, 10) {
            Ok(out) if out.status.success() => { live_removed = revoked.clone(); }
            Ok(out) => sync_errors.push(format!(
                "live removal (xray api rmu) failed: {}",
                String::from_utf8_lossy(&out.stderr).trim())),
            Err(e) => sync_errors.push(format!("live removal (xray api rmu) failed: {e}")),
        }
    }
    // Cut existing connections of revoked users: Xray rmu only denies
    // NEW connections. A restart drops every live connection, so it
    // runs only when the operator configured GAK_ENGINE_RESTART_CMD
    // (e.g. "systemctl restart xray"); success is reported, not assumed.
    // Restart ONLY when a cut is actually pending (newly revoked or
    // manually disabled user whose existing connections are not yet
    // cut). `revoked` also lists long-disabled users on every sync;
    // restarting for them would bounce every other user forever.
    let mut engine_restarted = false;
    if !cut_pending.is_empty() {
        if let Some(cmd) = &opts.restart_cmd {
            let mut parts = cmd.split_whitespace();
            if let Some(prog) = parts.next() {
                engine_restarted = run_bounded(
                    std::process::Command::new(prog).args(parts), 30)
                    .map(|out| out.status.success()).unwrap_or(false);
            }
            if engine_restarted {
                let _file_lock = lock_file_for(&opts.users_file)?;
                let mut fresh = load_users_file(&opts.users_file)?;
                for u in fresh.iter_mut() {
                    let name = u.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
                    if cut_pending.contains(&name) {
                        u.set("engine_cut_pending", J::Bool(false));
                    }
                }
                store_users_file(&opts.users_file, &fresh)?;
            }
        }
    }
    let report_users: Vec<J> = users.iter().map(|u| obj(vec![
        ("name", u.get("name").cloned().unwrap_or(J::Null)),
        ("used_bytes", u.get("used_bytes").cloned().unwrap_or(J::Num(0.0))),
        ("up_bytes", u.get("up_bytes").cloned().unwrap_or(J::Num(0.0))),
        ("down_bytes", u.get("down_bytes").cloned().unwrap_or(J::Num(0.0))),
        ("active", J::Bool(user_active(u, now))),
        ("disabled_reason", u.get("disabled_reason").cloned().unwrap_or(J::Null)),
    ])).collect();
    Ok(obj(vec![
        ("ok", J::Bool(sync_errors.is_empty())),
        ("errors", J::Arr(sync_errors.iter().map(|e| J::s(e)).collect())),
        ("engine_queried", J::Bool(queried)),
        ("singbox_v2ray_api", J::Str(match &sb_capability {
            Some(Ok(true)) => "present (with_v2ray_api); stats block generated".to_string(),
            Some(Ok(false)) => "absent in this engine build (official builds omit with_v2ray_api); config generated WITHOUT v2ray_api, sing-box per-user accounting unavailable on this engine".to_string(),
            Some(Err(e)) => format!("unknown: {e}; config generated WITHOUT v2ray_api"),
            None => "not probed (no sing-box config/accounting requested)".to_string(),
        })),
        ("singbox_counters", J::s(if singbox_queried {
            "queried via v2ray_api StatsService" } else {
            "NOT RUN: pass --singbox-api <addr> to read sing-box counters (requires with_v2ray_api build); config revocation sync only" })),
        ("existing_connections_cut", J::Bool(engine_restarted)),
        ("engine_restarted", J::Bool(engine_restarted)),
        ("cut_pending", J::Arr(cut_pending.iter().map(|n| J::s(n)).collect())),
        ("revoked", J::Arr(revoked.iter().map(|n| J::s(n)).collect())),
        ("live_removed", J::Arr(live_removed.iter().map(|n| J::s(n)).collect())),
        ("users", J::Arr(report_users)),
    ]))
}

/// Panel hook: after a user mutation, regenerate engine configs when
/// GAK_ENGINE_CONFIG (xray) / GAK_ENGINE_SINGBOX_CONFIG are set.
pub fn regen_from_env(users_file: &Path) -> Result<bool, String> {
    let xray = std::env::var("GAK_ENGINE_CONFIG").ok().filter(|s| !s.is_empty());
    let sing = std::env::var("GAK_ENGINE_SINGBOX_CONFIG").ok().filter(|s| !s.is_empty());
    if xray.is_none() && sing.is_none() { return Ok(false); }
    let opts = SyncOpts {
        users_file: users_file.to_path_buf(),
        xray_config: xray.map(PathBuf::from),
        singbox_config: sing.map(PathBuf::from),
        xray_bin: std::env::var("GAK_XRAY_BIN").unwrap_or_else(|_| "xray".into()),
        api_addr: std::env::var("GAK_ENGINE_API")
            .unwrap_or_else(|_| "127.0.0.1:10085".into()),
        listen: std::env::var("GAK_ENGINE_LISTEN").unwrap_or_else(|_| "0.0.0.0".into()),
        port: std::env::var("GAK_ENGINE_PORT").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(10443),
        api_port: std::env::var("GAK_ENGINE_API_PORT").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(10085),
        query: false,
        singbox_api: std::env::var("GAK_SINGBOX_API").ok().filter(|s| !s.is_empty()),
        singbox_bin: std::env::var("GAK_SINGBOX_BIN").unwrap_or_else(|_| "sing-box".into()),
        // Panel edits only regenerate configs; they must never
        // restart the engine and drop every live connection. The
        // periodic engine-sync performs pending cuts.
        restart_cmd: None,
    };
    match sync(&opts) {
        Ok(report) => regen_result(&report),
        Err(e) => { eprintln!("engine config regen: {e}"); Err(e) }
    }
}

/// GG-54/64: sync() reports partial failures inside an Ok report
/// (ok:false + errors). Treating any Ok as "config applied" hid
/// live-revocation/accounting failures behind a success response.
pub fn regen_result(report: &J) -> Result<bool, String> {
    if report.get("ok").map(|v| v.as_bool()).unwrap_or(false) {
        Ok(true)
    } else {
        let errs: Vec<String> = report.get("errors").map(|e| e.as_arr().iter()
            .map(|x| x.as_str().to_string()).collect()).unwrap_or_default();
        Err(if errs.is_empty() { "engine sync reported failure".to_string() }
            else { errs.join("; ") })
    }
}
fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

pub fn run(args: &[String]) -> i32 {
    let users_file = PathBuf::from(arg(args, "--users-file")
        .map(|s| s.to_string())
        .or_else(|| std::env::var("GAK_USERS_FILE").ok())
        .unwrap_or_else(|| "users.json".into()));
    let opts = SyncOpts {
        users_file,
        xray_config: arg(args, "--xray-config").map(PathBuf::from)
            .or_else(|| std::env::var("GAK_ENGINE_CONFIG").ok().map(PathBuf::from)),
        singbox_config: arg(args, "--singbox-config").map(PathBuf::from)
            .or_else(|| std::env::var("GAK_ENGINE_SINGBOX_CONFIG").ok().map(PathBuf::from)),
        xray_bin: arg(args, "--xray-bin").unwrap_or("xray").to_string(),
        api_addr: arg(args, "--api").unwrap_or("127.0.0.1:10085").to_string(),
        listen: arg(args, "--listen").unwrap_or("0.0.0.0").to_string(),
        port: arg(args, "--port").and_then(|v| v.parse().ok()).unwrap_or(10443),
        api_port: arg(args, "--api-port").and_then(|v| v.parse().ok()).unwrap_or(10085),
        query: !args.iter().any(|a| a == "--no-query"),
        singbox_api: arg(args, "--singbox-api").map(|s| s.to_string())
            .or_else(|| std::env::var("GAK_SINGBOX_API").ok().filter(|s| !s.is_empty())),
        singbox_bin: arg(args, "--singbox-bin").map(|s| s.to_string())
            .or_else(|| std::env::var("GAK_SINGBOX_BIN").ok())
            .unwrap_or_else(|| "sing-box".into()),
        restart_cmd: arg(args, "--restart-cmd").map(|s| s.to_string())
            .or_else(|| std::env::var("GAK_ENGINE_RESTART_CMD").ok().filter(|s| !s.is_empty())),
    };
    match sync(&opts) {
        Ok(report) => { println!("{}", report.render()); 0 }
        Err(e) => { eprintln!("engine-sync: {e}"); 1 }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn user(name: &str, cap_gb: f64, expiry: u64) -> J {
        obj(vec![("name", J::s(name)), ("uuid", J::s("11111111-2222-4333-8444-555555555555")),
            ("volume_gb", J::Num(cap_gb)), ("used_bytes", J::Num(0.0)),
            ("expiry_unix", J::Num(expiry as f64)), ("disabled", J::Bool(false))])
    }
    #[test] fn stats_parse_and_delta_no_double_count() {
        let text = r#"{"stat":[{"name":"user>>>ali>>>traffic>>>uplink","value":"100"},
            {"name":"user>>>ali>>>traffic>>>downlink","value":"900"},
            {"name":"inbound>>>x>>>traffic>>>uplink","value":"5"}]}"#;
        let stats = parse_stats(text).unwrap();
        let mut users = vec![user("ali", 0.0, 0)];
        apply_stats(&mut users, &stats, 1000);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1000.0);
        // Same counters again: no double count.
        apply_stats(&mut users, &stats, 1001);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1000.0);
        // Engine restart: counters reset lower, current value is delta.
        let stats2 = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>uplink","value":"10"},
            {"name":"user>>>ali>>>traffic>>>downlink","value":"20"}]}"#).unwrap();
        apply_stats(&mut users, &stats2, 1002);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1030.0);
    }
    #[test] fn xray_and_singbox_baselines_do_not_double_count() {
        let mut users = vec![user("ali", 0.0, 0)];
        let xray = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"1000"}]}"#).unwrap();
        let sb = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"500"}]}"#).unwrap();
        apply_stats(&mut users, &xray, 1000);
        apply_stats_prefixed(&mut users, &sb, 1000, "sb_engine");
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1500.0);
        // Re-folding the same counters from both engines adds nothing.
        apply_stats(&mut users, &xray, 1001);
        apply_stats_prefixed(&mut users, &sb, 1001, "sb_engine");
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1500.0);
    }
    #[test] fn cap_and_expiry_revoke_and_exclude_from_config() {
        let mut users = vec![user("ali", 0.000001, 0), user("reza", 0.0, 10),
            user("sara", 0.0, 0)];
        let stats = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"5000"}]}"#).unwrap();
        let revoked = apply_stats(&mut users, &stats, 1000);
        assert!(revoked.contains(&"ali".to_string()));
        assert!(revoked.contains(&"reza".to_string()));
        assert!(!revoked.contains(&"sara".to_string()));
        assert_eq!(users[0].get("disabled_reason").unwrap().as_str(), "cap");
        assert_eq!(users[1].get("disabled_reason").unwrap().as_str(), "expired");
        let cfg = xray_config(&users, 1000, "127.0.0.1", 10443, 10085).render();
        assert!(cfg.contains("sara") && !cfg.contains("\"ali\"") && !cfg.contains("reza"));
        let sb = singbox_config(&users, 1000, "127.0.0.1", 10443, 10086).render();
        assert!(sb.contains("sara") && !sb.contains("\"ali\""));
    }
    #[test] fn singbox_v2ray_api_capability_and_config_gate() {
        // Official sing-box 1.14.9 build tags (no with_v2ray_api):
        let official = "sing-box version 1.14.9\n\nEnvironment: go1.26.11 linux/amd64\nTags: with_gvisor,with_quic,with_wireguard,with_utls,with_clash_api,badlinkname\n";
        assert_eq!(singbox_v2ray_api_capability(official), Some(false));
        let custom = "sing-box version 1.14.9\nTags: with_gvisor,with_v2ray_api\n";
        assert_eq!(singbox_v2ray_api_capability(custom), Some(true));
        assert_eq!(singbox_v2ray_api_capability("no tags here"), None);
        // Default config must be loadable by official builds: no v2ray_api.
        let users = vec![user("sara", 0.0, 0)];
        let plain = singbox_config(&users, 1000, "127.0.0.1", 10443, 10086).render();
        assert!(!plain.contains("v2ray_api"), "{plain}");
        assert!(plain.contains("sara"));
        // Only a verified-capable build gets the stats block.
        let with = singbox_config_with_stats(&users, 1000, "127.0.0.1", 10443, 10086, true).render();
        assert!(with.contains("v2ray_api") && with.contains("127.0.0.1:10086"));
    }
    #[test] fn malformed_counter_is_skipped_not_zeroed() {
        // One bad poll must not reset the baseline to 0 (that would
        // recount the whole history on the next good poll).
        let mut users = vec![user("ali", 0.0, 0)];
        let good = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"1000"}]}"#).unwrap();
        apply_stats(&mut users, &good, 1000);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1000.0);
        let bad = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"garbage"},
            {"name":"user>>>ali>>>traffic>>>uplink"}]}"#).unwrap();
        assert!(bad.is_empty(), "malformed entries skipped: {bad:?}");
        apply_stats(&mut users, &bad, 1001);
        apply_stats(&mut users, &good, 1002);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1000.0);
    }
    #[test] fn partial_counter_does_not_zero_other_baseline() {
        // Only downlink valid, uplink malformed: the uplink baseline
        // must survive, or the next good poll recounts all uplink.
        let mut users = vec![user("ali", 0.0, 0)];
        let good = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"1000"},
            {"name":"user>>>ali>>>traffic>>>uplink","value":"500"}]}"#).unwrap();
        apply_stats(&mut users, &good, 1000);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1500.0);
        let partial = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"1000"},
            {"name":"user>>>ali>>>traffic>>>uplink","value":"garbage"}]}"#).unwrap();
        apply_stats(&mut users, &partial, 1001);
        apply_stats(&mut users, &good, 1002);
        assert_eq!(users[0].get("used_bytes").unwrap().as_f64(), 1500.0);
    }
    #[test] fn run_bounded_drains_large_output_without_deadlock() {
        // >64 KiB of stdout: reading only after exit would deadlock
        // on the pipe buffer until the timeout.
        let out = run_bounded(std::process::Command::new("sh")
            .args(["-c", "head -c 300000 /dev/zero | tr '\\0' 'x'"]), 10).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.len(), 300000);
    }
    #[test] fn regen_result_never_hides_sync_failure() {
        let ok = obj(vec![("ok", J::Bool(true)), ("errors", J::Arr(vec![]))]);
        assert_eq!(regen_result(&ok), Ok(true));
        let bad = obj(vec![("ok", J::Bool(false)),
            ("errors", J::Arr(vec![J::s("live removal failed")]))]);
        assert!(regen_result(&bad).unwrap_err().contains("live removal"));
        assert!(regen_result(&obj(vec![])).is_err(), "missing ok is not success");
    }
    #[test] fn cut_pending_set_once_not_on_every_sync() {
        let mut users = vec![user("ali", 0.000001, 0), user("sara", 0.0, 0)];
        let stats = parse_stats(r#"{"stat":[
            {"name":"user>>>ali>>>traffic>>>downlink","value":"5000"}]}"#).unwrap();
        apply_stats(&mut users, &stats, 1000);
        assert!(users[0].get("engine_cut_pending").unwrap().as_bool());
        assert!(users[1].get("engine_cut_pending").is_none());
        // Simulate sync clearing it after a successful restart; later
        // syncs must NOT set it again for the already-revoked user
        // (that would restart the engine and drop everyone forever).
        users[0].set("engine_cut_pending", J::Bool(false));
        apply_stats(&mut users, &stats, 1001);
        apply_stats(&mut users, &stats, 1002);
        assert!(!users[0].get("engine_cut_pending").unwrap().as_bool());
    }
}
