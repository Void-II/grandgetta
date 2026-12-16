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
//! sing-box counters need its gRPC v2ray_api; there is no sing-box CLI
//! stats client, so sing-box gets config-level revocation sync and its
//! counter read is reported NOT RUN rather than faked.
use crate::helpers::{obj, parse_json, write_secret_file, J};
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

/// sing-box server config: same active-user set; v2ray_api stats users
/// declared for operators with a gRPC stats client.
pub fn singbox_config(users: &[J], now: u64, listen: &str, port: u16, api_port: u16) -> J {
    let active = active_users(users, now);
    let sb_users: Vec<J> = active.iter().map(|u| obj(vec![
        ("name", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
        ("uuid", J::s(u.get("uuid").map(|v| v.as_str()).unwrap_or(""))),
    ])).collect();
    let names: Vec<J> = active.iter()
        .map(|u| J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))).collect();
    obj(vec![
        ("log", obj(vec![("level", J::s("warn"))])),
        ("experimental", obj(vec![("v2ray_api", obj(vec![
            ("listen", J::s(&format!("127.0.0.1:{api_port}"))),
            ("stats", obj(vec![("enabled", J::Bool(true)),
                ("inbounds", J::Arr(vec![J::s(INBOUND_TAG)])),
                ("outbounds", J::Arr(vec![J::s("direct")])),
                ("users", J::Arr(names))]))]))])),
        ("inbounds", J::Arr(vec![obj(vec![
            ("type", J::s("vless")), ("tag", J::s(INBOUND_TAG)),
            ("listen", J::s(listen)), ("listen_port", J::Num(port as f64)),
            ("users", J::Arr(sb_users))])])),
        ("outbounds", J::Arr(vec![
            obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]),
            obj(vec![("type", J::s("block")), ("tag", J::s("blocked"))]),
        ])),
        ("route", obj(vec![("rules", J::Arr(vec![
            obj(vec![("ip_is_private", J::Bool(true)), ("outbound", J::s("blocked"))]),
        ])), ("final", J::s("direct"))])),
    ])
}

/// Parse `xray api statsquery` JSON: stat[] {name:
/// "user>>>NAME>>>traffic>>>uplink|downlink", value: "123"}.
pub fn parse_stats(text: &str) -> Result<BTreeMap<String, (u64, u64)>, String> {
    let j = parse_json(text)?;
    let mut out: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    for st in j.get("stat").map(|v| v.as_arr()).unwrap_or(&[]) {
        let name = st.get("name").map(|v| v.as_str()).unwrap_or("");
        let parts: Vec<&str> = name.split(">>>").collect();
        if parts.len() != 4 || parts[0] != "user" || parts[2] != "traffic" { continue; }
        let value: u64 = match st.get("value") {
            Some(J::Num(n)) => *n as u64,
            Some(v) => v.as_str().parse().unwrap_or(0),
            None => 0,
        };
        let e = out.entry(parts[1].to_string()).or_insert((0, 0));
        match parts[3] { "uplink" => e.0 = value, "downlink" => e.1 = value, _ => {} }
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
pub fn apply_stats(users: &mut [J], stats: &BTreeMap<String, (u64, u64)>, now: u64)
    -> Vec<String> {
    let mut revoked = Vec::new();
    for u in users.iter_mut() {
        let name = u.get("name").map(|v| v.as_str().to_string()).unwrap_or_default();
        if let Some(&(up, down)) = stats.get(&name) {
            let base_up = u.get("engine_up").map(|v| v.as_f64() as u64).unwrap_or(0);
            let base_down = u.get("engine_down").map(|v| v.as_f64() as u64).unwrap_or(0);
            let (du, dd) = (delta(up, base_up), delta(down, base_down));
            let total_up = u.get("up_bytes").map(|v| v.as_f64() as u64).unwrap_or(0) + du;
            let total_down = u.get("down_bytes").map(|v| v.as_f64() as u64).unwrap_or(0) + dd;
            u.set("up_bytes", J::Num(total_up as f64));
            u.set("down_bytes", J::Num(total_down as f64));
            u.set("used_bytes", J::Num((total_up + total_down) as f64));
            u.set("engine_up", J::Num(up as f64));
            u.set("engine_down", J::Num(down as f64));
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
            }
        }
        if !user_active(u, now) && !name.is_empty() { revoked.push(name); }
    }
    revoked
}

fn load_users_file(path: &Path) -> Result<Vec<J>, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => parse_json(&t)?.get("users")
            .map(|u| u.as_arr().to_vec())
            .ok_or_else(|| "users file: missing users[]".to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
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
}

pub fn sync(opts: &SyncOpts) -> Result<J, String> {
    let mut users = load_users_file(&opts.users_file)?;
    let mut stats = BTreeMap::new();
    let mut queried = false;
    if opts.query {
        let out = std::process::Command::new(&opts.xray_bin)
            .args(["api", "statsquery", &format!("--server={}", opts.api_addr),
                   "-pattern", "user>>>"])
            .output().map_err(|e| format!("xray statsquery spawn: {e}"))?;
        if !out.status.success() {
            return Err(format!("xray statsquery failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()));
        }
        stats = parse_stats(&String::from_utf8_lossy(&out.stdout))?;
        queried = true;
    }
    let now = now_s();
    let revoked = apply_stats(&mut users, &stats, now);
    store_users_file(&opts.users_file, &users)?;
    if let Some(p) = &opts.xray_config {
        write_secret_file(p, &xray_config(&users, now, &opts.listen, opts.port,
            opts.api_port).render())?;
    }
    if let Some(p) = &opts.singbox_config {
        write_secret_file(p, &singbox_config(&users, now, &opts.listen, opts.port,
            opts.api_port).render())?;
    }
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
        if let Ok(out) = cmd.output() {
            if out.status.success() { live_removed = revoked.clone(); }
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
        ("ok", J::Bool(true)),
        ("engine_queried", J::Bool(queried)),
        ("singbox_counters", J::s("NOT RUN: no sing-box CLI stats client; config revocation sync only")),
        ("existing_connections_cut", J::Bool(false)),
        ("revoked", J::Arr(revoked.iter().map(|n| J::s(n)).collect())),
        ("live_removed", J::Arr(live_removed.iter().map(|n| J::s(n)).collect())),
        ("users", J::Arr(report_users)),
    ]))
}

/// Panel hook: after a user mutation, regenerate engine configs when
/// GAK_ENGINE_CONFIG (xray) / GAK_ENGINE_SINGBOX_CONFIG are set.
pub fn regen_from_env(users_file: &Path) {
    let xray = std::env::var("GAK_ENGINE_CONFIG").ok().filter(|s| !s.is_empty());
    let sing = std::env::var("GAK_ENGINE_SINGBOX_CONFIG").ok().filter(|s| !s.is_empty());
    if xray.is_none() && sing.is_none() { return; }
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
    };
    if let Err(e) = sync(&opts) { eprintln!("engine config regen: {e}"); }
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
}
