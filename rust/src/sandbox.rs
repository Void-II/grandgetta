//! Sandbox (Altare / no-systemd) native panel <-> sing-box sync,
//! per-user outbound routing, and per-user traffic accounting.
//!
//! Panel users (plus per-outbound alias users for multi-link subs)
//! are merged into the EXISTING sing-box Reality inbound; every
//! enabled panel outbound becomes a sing-box outbound/endpoint
//! tagged `out-<id>`; route rules match `auth_user` so each user
//! exits via their assigned outbound (default: the active one).
//! Fail-closed: an assigned/active outbound that is disabled,
//! missing or unhealthy routes to `blocked`, never silently direct.
//! The merged config is validated with `sing-box check` before an
//! atomic replace; singbox restarts only on change.
//!
//! Traffic: official sing-box has no v2ray_api, but ships
//! with_clash_api. We inject a loopback clash_api controller and
//! poll /connections: each connection carries upload/download bytes
//! and its matched rule (`auth_user=<name> => ...`), which
//! attributes bytes to the panel user (alias names fold to the base
//! user). Per-connection deltas are folded into used/up/down bytes
//! and last-seen, persisted, and quota caps remove the user via
//! sync. Connections that open and close entirely between polls
//! (2s) can be missed — that bound is reported, not hidden, and
//! unattributed bytes are tracked separately, never invented.
//!
//! Enabled only when GAK_SANDBOX=1 (set by the sandbox installer).
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::helpers::{obj, parse_json, write_secret_file, J};
use crate::outbounds;
use crate::panel_log;

static SYNC_LOCK: Mutex<()> = Mutex::new(());

pub fn enabled() -> bool {
    matches!(std::env::var("GAK_SANDBOX").unwrap_or_default().as_str(),
             "1" | "true" | "yes")
}

fn base(root: &Path) -> PathBuf { panel_log::base_dir(root) }
fn cfg_path(root: &Path) -> PathBuf {
    for k in ["GAK_SINGBOX_CONFIG", "GAK_ENGINE_SINGBOX_CONFIG"] {
        if let Ok(p) = std::env::var(k) {
            if !p.is_empty() { return PathBuf::from(p); }
        }
    }
    base(root).join("etc/sing-box.json")
}
fn sb_bin(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_SINGBOX_BIN") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    base(root).join("bin/sing-box")
}
fn state_path(root: &Path) -> PathBuf { base(root).join("etc/sandbox-sync-state.json") }
fn users_file(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_USERS_FILE") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    // Panel root is ui/ inside ~/.gak-panel; users live beside it.
    // (GAK_USERS_FILE overrides; root-mode installs keep their file.)
    let beside = base(root).join("users.json");
    if beside.exists() || enabled() { return beside; }
    root.join("users.json")
}
fn load_json(p: &Path) -> Option<J> {
    std::fs::read_to_string(p).ok().and_then(|s| parse_json(&s).ok())
}
fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn load_users(root: &Path) -> Result<Vec<J>, String> {
    let f = users_file(root);
    if crate::storage::mode(&f) == crate::storage::Mode::Sqlite {
        let conn = crate::storage::Conn::open(&crate::storage::db_path(&f))?;
        return conn.all();
    }
    match std::fs::read_to_string(&f) {
        Ok(t) => crate::helpers::parse_users_json(&t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("users file unreadable: {e}")),
    }
}

pub fn user_active(u: &J, now: u64) -> bool {
    if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) { return false; }
    if u.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty() { return false; }
    let exp = u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0) as u64;
    if exp > 0 && exp < now { return false; }
    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    if cap > 0.0 && u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0)
        >= cap * 1073741824.0 { return false; }
    true
}

/// Parse a WireGuard client config (WARP wgcf profile, Mozilla VPN
/// export, any standard wg-quick file) into sing-box fields.
/// Tag is set by the caller.
pub fn parse_wg_config(text: &str) -> Result<J, String> {
    let (mut privk, mut addr, mut pubk, mut endpoint, mut psk, mut reserved) =
        (String::new(), Vec::new(), String::new(), String::new(), String::new(), Vec::new());
    let mut section = "";
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') { section = line; continue; }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match (section, k.as_str()) {
            ("[Interface]", "privatekey") => privk = v.to_string(),
            ("[Interface]", "address") =>
                addr = v.split(',').map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()).collect(),
            ("[Peer]", "publickey") => pubk = v.to_string(),
            ("[Peer]", "endpoint") => endpoint = v.to_string(),
            ("[Peer]", "presharedkey") => psk = v.to_string(),
            ("[Peer]", "reserved") =>
                reserved = v.split(',').filter_map(|s| s.trim().parse::<f64>().ok()).collect(),
            _ => {}
        }
    }
    if privk.is_empty() || pubk.is_empty() || endpoint.is_empty() || addr.is_empty() {
        return Err("wireguard config needs Interface PrivateKey+Address and Peer PublicKey+Endpoint".into());
    }
    let (host, port) = split_endpoint(&endpoint)
        .ok_or("wireguard Endpoint must be host:port")?;
    // sing-box >= 1.11: WireGuard is an endpoint, not an outbound.
    let mut peer = obj(vec![
        ("address", J::s(&host)), ("port", J::Num(port as f64)),
        ("public_key", J::s(&pubk)),
        ("allowed_ips", J::Arr(vec![J::s("0.0.0.0/0"), J::s("::/0")])),
        ("persistent_keepalive_interval", J::Num(25.0)),
    ]);
    if !psk.is_empty() { peer.set("pre_shared_key", J::s(&psk)); }
    if reserved.len() == 3 {
        peer.set("reserved", J::Arr(reserved.iter().map(|n| J::Num(*n)).collect()));
    }
    Ok(obj(vec![
        ("type", J::s("wireguard")), ("tag", J::s("proxy-out")),
        ("mtu", J::Num(1280.0)),
        ("address", J::Arr(addr.iter().map(|a| J::s(a)).collect())),
        ("private_key", J::s(&privk)),
        ("peers", J::Arr(vec![peer])),
    ]))
}

fn split_endpoint(ep: &str) -> Option<(String, u16)> {
    let ep = ep.trim();
    if let Some(rest) = ep.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    let (h, p) = ep.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

fn proxy_outbound(ty: &str, tag: &str, host: &str, port: f64, user: &str, pass: &str) -> J {
    let mut o = obj(vec![
        ("type", J::s(ty)), ("tag", J::s(tag)),
        ("server", J::s(host)), ("server_port", J::Num(port)),
    ]);
    if ty == "socks" { o.set("version", J::s("5")); }
    if !user.is_empty() {
        o.set("username", J::s(user));
        o.set("password", J::s(pass));
    }
    o
}

/// sing-box outbound/endpoint JSON for one unified outbound record.
pub fn outbound_json(o: &J) -> Result<J, String> {
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
    let tag = outbounds::tag(o);
    match ty {
        "direct" => Ok(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])),
        "warp" | "wireguard" => {
            let wg = o.get("wg_config").map(|v| v.as_str()).unwrap_or("");
            let mut out = parse_wg_config(wg)?;
            out.set("tag", J::s(&tag));
            Ok(out)
        }
        "firefox" if !o.get("wg_config").map(|v| v.as_str()).unwrap_or("").is_empty() => {
            let mut out = parse_wg_config(o.get("wg_config").map(|v| v.as_str()).unwrap_or(""))?;
            out.set("tag", J::s(&tag));
            Ok(out)
        }
        "socks" | "http" | "tor" | "psiphon" | "firefox" => {
            let host = o.get("host").map(|v| v.as_str()).unwrap_or("");
            let port = o.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
            if host.is_empty() || !(1.0..=65535.0).contains(&port) {
                return Err(format!("outbound '{}' needs host:port",
                    o.get("name").map(|v| v.as_str()).unwrap_or("")));
            }
            Ok(proxy_outbound(
                if ty == "http" { "http" } else { "socks" }, &tag, host, port,
                o.get("username").map(|v| v.as_str()).unwrap_or(""),
                o.get("password").map(|v| v.as_str()).unwrap_or("")))
        }
        _ => Err(format!("unknown outbound type: {ty}")),
    }
}

/// Legacy GrandBridge exit -> outbound (bridge test endpoint).
pub fn exit_outbound(e: &J) -> Result<J, String> {
    let kind = e.get("kind").map(|v| v.as_str()).unwrap_or("");
    let mut o = e.clone();
    o.set("id", J::s("proxy-out"));
    o.set("name", J::s(e.get("label").map(|v| v.as_str()).unwrap_or("exit")));
    o.set("type", J::s(match kind {
        "socks5" | "ssh" | "vpngate" | "webrtc" => "socks",
        k => k,
    }));
    let mut out = outbound_json(&o)?;
    out.set("tag", J::s("proxy-out"));
    Ok(out)
}

pub struct Outcome {
    pub configured: bool,
    pub changed: bool,
    pub restarted: bool,
    pub active_users: usize,
    pub outbound: String,
}
impl Outcome {
    pub fn json(&self) -> J {
        obj(vec![
            ("configured", J::Bool(self.configured)),
            ("changed", J::Bool(self.changed)),
            ("restarted", J::Bool(self.restarted)),
            ("active_users", J::Num(self.active_users as f64)),
            ("outbound", J::s(&self.outbound)),
        ])
    }
}

/// Inbound identities for one panel user: (auth_user name, uuid,
/// outbound_id). Main identity + one alias per extra sub outbound.
fn identities(user: &J, outs: &[J], active: &str) -> Vec<(String, String, String)> {
    let name = user.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
    let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string();
    let assigned = user.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
    let main_id = if !assigned.is_empty() && outbounds::find(outs, assigned).is_some() {
        assigned.to_string()
    } else { active.to_string() };
    let mut v = vec![(name.clone(), uuid.clone(), main_id.clone())];
    for id in user.get("sub_outbounds")
        .map(|x| x.as_arr().iter().map(|i| i.as_str().to_string()).collect::<Vec<_>>())
        .unwrap_or_default() {
        if id == main_id { continue; }
        if let Some(o) = outbounds::find(outs, &id) {
            v.push((outbounds::alias_name(&name, o),
                    outbounds::alias_uuid(&uuid, &id), id));
        }
    }
    v
}

/// Route target tag for an outbound id: usable -> its tag,
/// otherwise fail-closed `blocked`.
fn target_tag(outs: &[J], id: &str) -> String {
    match outbounds::find(outs, id) {
        Some(o) if outbounds::usable(o) => outbounds::tag(o),
        _ => "blocked".into(),
    }
}

/// Pure merge: panel users + unified outbounds into an existing
/// sing-box config. `clash` = (port, secret) to inject, or None.
/// Returns (new_config, new_managed_state, active_label).
pub fn merge_config(cfg: &J, users: &[J], ob_state: &J,
                    managed: &J, now: u64, clash: Option<(u16, &str)>) -> Result<(J, J, String), String> {
    merge_config_rules(cfg, users, ob_state, &[], managed, now, clash)
}

/// merge_config + panel routing rules (Routes tab). Rule order:
/// DNS hijack, routing rules, per-user auth_user, manual rules,
/// route.final. A routing rule therefore overrides the user's
/// assigned outbound for matching traffic; each rule is emitted
/// per inbound identity (auth_user) so traffic attribution by
/// rule string keeps working.
pub fn merge_config_rules(cfg: &J, users: &[J], ob_state: &J,
                    route_rules: &[J],
                    managed: &J, now: u64, clash: Option<(u16, &str)>)
    -> Result<(J, J, String), String> {
    merge_config_full(None, cfg, users, ob_state, route_rules, &[],
                      managed, now, clash)
}

/// Full merge incl. panel inbounds: every identity syncs into
/// every enabled inbound; manual inbounds and manual users on
/// the primary are preserved; disabled inbounds are omitted.
pub fn merge_config_full(root: Option<&Path>, cfg: &J, users: &[J],
                    ob_state: &J, route_rules: &[J], inbounds: &[J],
                    managed: &J, now: u64, clash: Option<(u16, &str)>)
    -> Result<(J, J, String), String> {
    let mut cfg = cfg.clone();
    let outs = outbounds::list(ob_state);
    let active = outbounds::active_id(ob_state);
    let active_label = outbounds::find(&outs, &active)
        .map(|o| format!("{}:{}", o.get("type").map(|v| v.as_str()).unwrap_or(""),
                         o.get("name").map(|v| v.as_str()).unwrap_or("")))
        .unwrap_or_else(|| "direct".into());

    // ---- inbound users (main + aliases), manual users preserved
    let active_users: Vec<&J> = users.iter().filter(|u| user_active(u, now)).collect();
    let mut idents: Vec<(String, String, String)> = Vec::new();
    for u in &active_users { idents.extend(identities(u, &outs, &active)); }
    let panel_uuids: Vec<&str> = idents.iter().map(|i| i.1.as_str()).collect();
    let panel_names: Vec<&str> = idents.iter().map(|i| i.0.as_str()).collect();
    let managed_uuids: Vec<String> = managed.get("managed_uuids")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
    if inbounds.is_empty() {
        // Legacy single-inbound merge (tests / no inbound state).
        let inbounds_arr = cfg.get_mut("inbounds")
            .ok_or("sing-box config has no inbounds")?;
        let inbound = match inbounds_arr {
            J::Arr(a) => a.iter_mut()
                .find(|i| i.get("type").map(|v| v.as_str()) == Some("vless"))
                .ok_or("sing-box config has no VLESS inbound")?,
            _ => return Err("sing-box inbounds is not an array".into()),
        };
        let existing: Vec<J> = inbound.get("users")
            .map(|v| v.as_arr().to_vec()).unwrap_or_default();
        let mut merged: Vec<J> = existing.into_iter().filter(|u| {
            let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
            let name = u.get("name").map(|v| v.as_str()).unwrap_or("");
            !managed_uuids.iter().any(|m| m == uuid)
                && !panel_uuids.contains(&uuid)
                && !panel_names.contains(&name)
        }).collect();
        for (name, uuid, _) in &idents {
            merged.push(obj(vec![
                ("name", J::s(name)), ("uuid", J::s(uuid)),
                ("flow", J::s("xtls-rprx-vision")),
            ]));
        }
        inbound.set("users", J::Arr(merged));
    } else {
        let root = root.ok_or("inbound merge needs panel root")?;
        let managed_tags: Vec<String> = inbounds.iter()
            .map(|i| crate::inbounds::tag(i)).collect();
        let existing: Vec<J> = cfg.get("inbounds")
            .map(|v| v.as_arr().to_vec()).unwrap_or_default();
        // Manual users live on the primary Reality inbound.
        let manual_users: Vec<J> = existing.iter()
            .find(|i| i.get("tag").map(|t| t.as_str()) == Some("reality-in")
                || i.get("type").map(|t| t.as_str()) == Some("vless"))
            .and_then(|i| i.get("users").map(|v| v.as_arr().to_vec()))
            .unwrap_or_default()
            .into_iter().filter(|u| {
                let uuid = u.get("uuid").map(|v| v.as_str()).unwrap_or("");
                let name = u.get("name").map(|v| v.as_str()).unwrap_or("");
                !managed_uuids.iter().any(|m| m == uuid)
                    && !panel_uuids.contains(&uuid)
                    && !panel_names.contains(&name)
            }).collect();
        // Panel-generated inbounds live in the in-* tag namespace
        // (+ reality-in primary). Filtering only by CURRENT state
        // tags treated a DELETED inbound as "manual" and kept it
        // in the config forever (deleted TUIC/Hysteria2 still
        // binding UDP, singbox down). Drop the whole namespace;
        // only truly manual tags survive.
        let mut new_inbounds: Vec<J> = existing.into_iter()
            .filter(|i| {
                let t = i.get("tag").map(|t| t.as_str()).unwrap_or("");
                !managed_tags.contains(&t.to_string())
                    && !t.starts_with("in-") && t != "reality-in"
            })
            .collect();
        // Pre-existing poisoned state (two enabled inbounds binding
        // the same transport+port, e.g. Shadowsocks+TUIC): refuse
        // to write a config singbox cannot start; old config stays.
        {
            let enabled: Vec<&J> = inbounds.iter()
                .filter(|i| i.get("enabled").map(|v| v.as_bool())
                    .unwrap_or(true)).collect();
            for (a, x) in enabled.iter().enumerate() {
                for y in enabled.iter().skip(a + 1) {
                    let px = x.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
                    let py = y.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
                    if px < 1.0 || px != py { continue; }
                    let tx = crate::inbounds::transports(
                        x.get("protocol").map(|v| v.as_str()).unwrap_or(""));
                    let ty = crate::inbounds::transports(
                        y.get("protocol").map(|v| v.as_str()).unwrap_or(""));
                    if let Some(t) = tx.iter().find(|t| ty.contains(t)) {
                        return Err(format!(
                            "inbounds '{}' ({}) and '{}' ({}) both bind \
                             port {}/{t}: change one allocation port or \
                             disable one; keeping previous sing-box config",
                            x.get("name").map(|v| v.as_str()).unwrap_or("?"),
                            x.get("protocol").map(|v| v.as_str()).unwrap_or("?"),
                            y.get("name").map(|v| v.as_str()).unwrap_or("?"),
                            y.get("protocol").map(|v| v.as_str()).unwrap_or("?"),
                            px as u16));
                    }
                }
            }
        }
        for inbound in inbounds {
            if !inbound.get("enabled").map(|v| v.as_bool()).unwrap_or(true) {
                continue;
            }
            if inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) < 1.0 {
                return Err(format!("inbound '{}' has no port",
                    inbound.get("name").map(|v| v.as_str()).unwrap_or("")));
            }
            let manual = if inbound.get("primary")
                .map(|v| v.as_bool()).unwrap_or(false) {
                manual_users.as_slice()
            } else { &[] };
            new_inbounds.push(crate::inbounds::inbound_json(
                root, inbound, &idents, manual).map_err(|e| format!(
                "inbound '{}': {e}",
                inbound.get("name").map(|v| v.as_str()).unwrap_or("")))?);
        }
        if new_inbounds.is_empty() {
            return Err("all inbounds disabled: enable at least one".into());
        }
        cfg.set("inbounds", J::Arr(new_inbounds));
    }

    // ---- outbounds/endpoints: managed tags replaced, manual kept
    let is_managed_tag = |t: &str| t == "proxy-out" || t.starts_with("out-");
    let mut new_outs: Vec<J> = cfg.get("outbounds")
        .map(|v| v.as_arr().iter()
            .filter(|o| !is_managed_tag(o.get("tag").map(|t| t.as_str()).unwrap_or("")))
            .cloned().collect())
        .unwrap_or_default();
    let mut endpoints: Vec<J> = cfg.get("endpoints")
        .map(|v| v.as_arr().iter()
            .filter(|o| !is_managed_tag(o.get("tag").map(|t| t.as_str()).unwrap_or("")))
            .cloned().collect())
        .unwrap_or_default();
    if !new_outs.iter().any(|o| o.get("tag").map(|t| t.as_str()) == Some("direct")) {
        new_outs.push(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]));
    }
    if !new_outs.iter().any(|o| o.get("tag").map(|t| t.as_str()) == Some("blocked")) {
        new_outs.push(obj(vec![("type", J::s("block")), ("tag", J::s("blocked"))]));
    }
    for o in &outs {
        if o.get("type").map(|v| v.as_str()) == Some("direct") { continue; }
        if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) { continue; }
        // Even unhealthy enabled outbounds are written (health is a
        // routing decision, below); a malformed one is a hard error
        // with the outbound named, never a silent skip.
        let json = outbound_json(o).map_err(|e| format!(
            "outbound '{}': {e}", o.get("name").map(|v| v.as_str()).unwrap_or("")))?;
        if json.get("type").map(|v| v.as_str()) == Some("wireguard") {
            endpoints.push(json);
        } else {
            new_outs.push(json);
        }
    }
    cfg.set("outbounds", J::Arr(new_outs));
    if endpoints.is_empty() {
        if let J::Obj(m) = &mut cfg { m.retain(|(k, _)| k != "endpoints"); }
    } else {
        cfg.set("endpoints", J::Arr(endpoints));
    }

    // ---- route: DNS, routing rules, auth_user, manual kept
    let mut route = cfg.get("route").cloned().unwrap_or_else(|| obj(vec![]));
    // Previously generated routing rules are tracked by exact
    // render in managed state so re-merge replaces, never
    // duplicates, and operator manual rules survive.
    let managed_rule_keys: Vec<String> = managed.get("managed_rules")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
    let manual_rules: Vec<J> = route.get("rules")
        .map(|v| v.as_arr().iter()
            .filter(|r| r.get("auth_user").is_none()
                && r.get("action").map(|a| a.as_str()) != Some("hijack-dns")
                && !managed_rule_keys.contains(&r.render()))
            .cloned().collect())
        .unwrap_or_default();
    // Build panel routing rules (enabled only). Target resolves
    // fail-closed: deleted/disabled/unhealthy outbound -> blocked.
    let mut panel_rules: Vec<J> = Vec::new();
    for rule in route_rules {
        if !rule.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let mt = rule.get("match_type").map(|v| v.as_str()).unwrap_or("");
        let value = rule.get("value").map(|v| v.as_str()).unwrap_or("");
        let ob_id = rule.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
        let target = if ob_id == "blocked" { "blocked".to_string() }
            else { target_tag(&outs, ob_id) };
        let mut base_rule = obj(vec![("outbound", J::s(&target))]);
        match mt {
            "domain_suffix" => base_rule.set("domain_suffix",
                J::Arr(vec![J::s(value)])),
            "domain_keyword" => base_rule.set("domain_keyword",
                J::Arr(vec![J::s(value)])),
            "ip_cidr" => base_rule.set("ip_cidr",
                J::Arr(vec![J::s(value)])),
            "port" => {
                if value.contains(':') {
                    base_rule.set("port_range", J::Arr(vec![J::s(value)]));
                } else if let Ok(p) = value.parse::<f64>() {
                    base_rule.set("port", J::Num(p));
                } else { continue; }
            }
            _ => continue,
        }
        if idents.is_empty() {
            panel_rules.push(base_rule);
        } else {
            for (name, _, _) in &idents {
                let mut r = base_rule.clone();
                r.set("auth_user", J::Arr(vec![J::s(name)]));
                panel_rules.push(r);
            }
        }
    }
    let panel_rule_keys: Vec<String> =
        panel_rules.iter().map(|r| r.render()).collect();
    // DNS first: client DNS (UDP/TCP 53) must not be routed into
    // a SOCKS exit — Tor/Psiphon have no UDP, so queries timed
    // out and every lookup felt like a slow tunnel. Hijack to
    // sing-box DNS (DoH below, direct from the sandbox).
    let mut rules: Vec<J> = vec![obj(vec![
        ("port", J::Num(53.0)),
        ("action", J::s("hijack-dns")),
    ])];
    rules.extend(panel_rules);
    rules.extend(idents.iter().map(|(name, _, ob_id)| obj(vec![
        ("auth_user", J::Arr(vec![J::s(name)])),
        ("outbound", J::s(&target_tag(&outs, ob_id))),
    ])));
    rules.extend(manual_rules);
    route.set("rules", J::Arr(rules));
    route.set("final", J::s(&target_tag(&outs, &active)));
    route.set("default_domain_resolver", J::s("dns-doh"));
    cfg.set("route", route);

    // Encrypted DNS from the sandbox (not via the exit): fast,
    // and domain destinations still resolve at the SOCKS exit
    // (sing-box passes the domain through), so exit-side
    // resolution is unchanged for actual connections.
    cfg.set("dns", obj(vec![
        ("servers", J::Arr(vec![obj(vec![
            ("type", J::s("https")), ("tag", J::s("dns-doh")),
            ("server", J::s("1.1.1.1")),
            ("tls", obj(vec![("server_name", J::s("cloudflare-dns.com"))])),
        ])])),
        ("final", J::s("dns-doh")),
        ("strategy", J::s("ipv4_only")),
    ]));

    // ---- clash_api for traffic accounting (loopback + secret)
    if let Some((port, secret)) = clash {
        let mut exp = cfg.get("experimental").cloned().unwrap_or_else(|| obj(vec![]));
        exp.set("clash_api", obj(vec![
            ("external_controller", J::s(&format!("127.0.0.1:{port}"))),
            ("secret", J::s(secret)),
        ]));
        cfg.set("experimental", exp);
    }

    let mut new_managed = obj(vec![
        ("managed_uuids", J::Arr(panel_uuids.iter().map(|u| J::s(u)).collect())),
        ("managed_outbound", J::Bool(true)),
        ("outbound", J::s(&active_label)),
        ("active_id", J::s(&active)),
        ("managed_rules", J::Arr(panel_rule_keys.iter()
            .map(|k| J::s(k)).collect())),
        ("synced_at", J::Num(now as f64)),
    ]);
    if let Some(h) = managed.get("applied_hash") {
        new_managed.set("applied_hash", h.clone());
    }
    Ok((cfg, new_managed, active_label))
}

fn clash_port() -> u16 {
    std::env::var("GAK_CLASH_API_PORT").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(19090)
}
fn clash_secret(root: &Path) -> String {
    let p = base(root).join("etc/clash-secret.txt");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if !s.is_empty() { return s; }
    }
    let s = crate::crypto::token_urlsafe(24);
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    let _ = write_secret_file(&p, &s);
    s
}

pub fn singbox_running(root: &Path) -> bool {
    // No pidfile = not managed here (harness/panel-only): assume up
    // so we never force restarts we cannot verify.
    let pidf = base(root).join("run/singbox.pid");
    let Ok(text) = std::fs::read_to_string(&pidf) else { return true };
    let Some(pid) = text.split_whitespace().next()
        .and_then(|p| p.parse::<i32>().ok()) else { return false };
    match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => !stat.rsplit(") ").next().unwrap_or("").starts_with('Z'),
        Err(_) => false,
    }
}

fn singbox_log_tail(root: &Path) -> String {
    let text = std::fs::read_to_string(
        panel_log::log_dir(root).join("singbox.log")).unwrap_or_default();
    let lines: Vec<&str> = text.lines().rev().take(3).collect();
    lines.into_iter().rev()
        .map(|l| if l.chars().count() > 220 {
            format!("{}…", l.chars().take(220).collect::<String>())
        } else { l.to_string() })
        .collect::<Vec<_>>().join(" | ")
}

fn restart_singbox(root: &Path) -> Result<bool, String> {
    if crate::services::is_stopped(root, "singbox") {
        panel_log::info(root, "sync",
            "singbox stopped by operator: config written, not restarting");
        return Ok(false);
    }
    let cmd = std::env::var("GAK_SINGBOX_RESTART_CMD").unwrap_or_default();
    if cmd.is_empty() { return Ok(false); }
    let out = Command::new("sh").arg("-c").arg(&cmd)
        .env("GAK_HOME", base(root))
        .output().map_err(|e| format!("restart command failed to run: {e}"))?;
    if out.status.success() { Ok(true) } else {
        Err(format!("singbox restart failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Full sync against the live files. No-op when sandbox mode is off.
pub fn sync(root: &Path) -> Result<Outcome, String> {
    if !enabled() {
        return Ok(Outcome { configured: false, changed: false, restarted: false,
                            active_users: 0, outbound: String::new() });
    }
    let _guard = SYNC_LOCK.lock().unwrap();
    sync_locked(root)
}

fn sync_locked(root: &Path) -> Result<Outcome, String> {
    sync_locked_force(root, false)
}

/// Sync, optionally forcing a singbox restart even when the disk
/// config already matches (running process may predate it).
fn sync_locked_force(root: &Path, force_restart: bool) -> Result<Outcome, String> {
    let cfg_file = cfg_path(root);
    let cfg_text = std::fs::read_to_string(&cfg_file)
        .map_err(|e| format!("sing-box config unreadable ({}): {e}", cfg_file.display()))?;
    let cfg = parse_json(&cfg_text).map_err(|e| format!("sing-box config invalid JSON: {e}"))?;
    let users = load_users(root)?;
    let ob_state = outbounds::load(root);
    crate::exitsvc::cleanup_orphans(root, &outbounds::list(&ob_state));
    let route_rules = outbounds::load_rules(root);
    for rule in &route_rules {
        if !rule.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        let ob_id = rule.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
        if ob_id == "blocked" { continue; }
        let outs = outbounds::list(&ob_state);
        match outbounds::find(&outs, ob_id) {
            Some(o) if outbounds::usable(o) => {}
            Some(o) => panel_log::error(root, "route", &format!(
                "rule {} {} -> '{}' is disabled/unhealthy: matching traffic BLOCKED (fail-closed)",
                rule.get("match_type").map(|v| v.as_str()).unwrap_or(""),
                rule.get("value").map(|v| v.as_str()).unwrap_or(""),
                o.get("name").map(|v| v.as_str()).unwrap_or(ob_id))),
            None => panel_log::error(root, "route", &format!(
                "rule {} {} -> deleted outbound '{ob_id}': matching traffic BLOCKED (fail-closed)",
                rule.get("match_type").map(|v| v.as_str()).unwrap_or(""),
                rule.get("value").map(|v| v.as_str()).unwrap_or(""))),
        }
    }
    let managed = load_json(&state_path(root)).unwrap_or_else(|| obj(vec![]));
    let now = now_s();
    let active = users.iter().filter(|u| user_active(u, now)).count();
    let secret = clash_secret(root);
    let inbound_list = crate::inbounds::list(&crate::inbounds::load(root));
    let (merged, new_managed, label) = merge_config_full(
        Some(root), &cfg, &users, &ob_state, &route_rules,
        &inbound_list, &managed, now,
        Some((clash_port(), &secret)))?;
    let new_text = format!("{}\n", merged.render());
    let old_norm = format!("{}\n", cfg.render());
    // Applied = the RUNNING singbox was restarted with this exact
    // config. Disk==merged alone proves nothing: the installer
    // one-shot sync writes the config without a restart command,
    // and `start` leaves an already-running singbox on the old
    // config (alias users + clash_api missing at runtime while
    // every later sync reported no-change). Track the hash of the
    // last config we successfully restarted singbox with; any
    // mismatch (incl. pre-1.1.1 state with no hash) forces a
    // restart once.
    let new_hash = crate::crypto::sha256_hex(new_text.as_bytes());
    let applied_hash = managed.get("applied_hash")
        .map(|v| v.as_str().to_string()).unwrap_or_default();
    let disk_changed = new_text != old_norm;
    // Singbox down (stale/dead process, bad previous start) with a
    // config that checks clean: restart even if hash says no
    // change — delete/disable must always bring singbox back.
    let singbox_down = !std::env::var("GAK_SINGBOX_RESTART_CMD")
        .unwrap_or_default().is_empty() && !singbox_running(root)
        && !crate::services::is_stopped(root, "singbox");
    if !disk_changed && !force_restart && !singbox_down
        && applied_hash == new_hash {
        let _ = write_secret_file(&state_path(root), &new_managed.render());
        return Ok(Outcome { configured: true, changed: false, restarted: false,
                            active_users: active, outbound: label });
    }
    let mut new_managed = new_managed;
    let bin = sb_bin(root);
    if !bin.exists()
        && !std::env::var("GAK_SINGBOX_RESTART_CMD").unwrap_or_default().is_empty() {
        let e = format!("sing-box binary not found at {}; refusing to \
            apply unvalidated config, keeping old config", bin.display());
        panel_log::error(root, "sync", &e);
        return Err(e);
    }
    if bin.exists() {
        let staged = cfg_file.with_extension("json.check");
        write_secret_file(&staged, &new_text)?;
        let chk = Command::new(&bin).args(["check", "-c"]).arg(&staged).output();
        let _ = std::fs::remove_file(&staged);
        match chk {
            Ok(o) if o.status.success() => {}
            Ok(o) => {
                let e = format!("sing-box check failed, keeping old config: {}",
                    String::from_utf8_lossy(&o.stderr).trim());
                panel_log::error(root, "sync", &e);
                return Err(e);
            }
            Err(e) => return Err(format!("sing-box check could not run: {e}")),
        }
    }
    let prev_text = std::fs::read_to_string(&cfg_file).unwrap_or_default();
    if disk_changed {
        if !prev_text.is_empty() {
            let _ = write_secret_file(
                &cfg_file.with_file_name("sing-box.json.bak-sandbox-sync"),
                &prev_text);
        }
        write_secret_file(&cfg_file, &new_text)?;
    }
    let restarted = match restart_singbox(root) {
        Ok(r) => r,
        Err(e) => {
            // ROLLBACK: a config that passes `sing-box check` can
            // still fail at runtime (e.g. UDP bind conflict).
            // Never leave singbox down on a bad config: restore
            // the previous working config and restart with it.
            let tail = singbox_log_tail(root);
            let mut msg = format!(
                "singbox restart FAILED with new config: {e}");
            if !tail.is_empty() { msg.push_str(&format!(" | singbox.log: {tail}")); }
            if disk_changed && !prev_text.is_empty() {
                let _ = write_secret_file(&cfg_file, &prev_text);
                match restart_singbox(root) {
                    Ok(_) => msg.push_str(
                        " | ROLLED BACK to previous config, singbox restarted"),
                    Err(e2) => msg.push_str(&format!(
                        " | ROLLBACK restart also failed: {e2}")),
                }
            }
            panel_log::error(root, "sync", &msg);
            return Err(msg);
        }
    };
    if restarted {
        new_managed.set("applied_hash", J::s(&new_hash));
    } else {
        panel_log::error(root, "sync",
            "config written but singbox NOT restarted (no GAK_SINGBOX_RESTART_CMD): \
             running singbox may still use the old config (alias links / traffic \
             counting inactive until singbox restarts)");
    }
    write_secret_file(&state_path(root), &new_managed.render())?;
    panel_log::info(root, "sync", &format!(
        "config updated: {active} panel users, active outbound {label}, restarted={restarted}"));
    Ok(Outcome { configured: true, changed: true, restarted,
                 active_users: active, outbound: label })
}

/// (name, uuid) pairs currently in the sing-box VLESS inbound.
pub fn inbound_uuids(root: &Path) -> Vec<(String, String)> {
    let Some(cfg) = load_json(&cfg_path(root)) else { return Vec::new() };
    let Some(inbounds) = cfg.get("inbounds") else { return Vec::new() };
    for i in inbounds.as_arr() {
        if i.get("type").map(|v| v.as_str()) == Some("vless") {
            return i.get("users").map(|u| u.as_arr().iter().map(|x| (
                x.get("name").map(|v| v.as_str()).unwrap_or("").to_string(),
                x.get("uuid").map(|v| v.as_str()).unwrap_or("").to_string(),
            )).collect()).unwrap_or_default();
        }
    }
    Vec::new()
}

/// Reality client link for one panel user (main link, honoring sub
/// settings). None when sandbox mode is off or params unknown.
pub fn reality_link(root: &Path, user: &J) -> Option<String> {
    if !enabled() { return None; }
    if let Some(l) = outbounds::user_links(root, user).into_iter().next() {
        return Some(l.link);
    }
    // Fallback: derive from the installer client-link template.
    let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("");
    if uuid.is_empty() { return None; }
    let name = user.get("name").map(|v| v.as_str()).unwrap_or("user");
    let remark: String = format!("Grandgetta-{name}").chars()
        .map(|c| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect();
    let tpl = std::fs::read_to_string(base(root).join("etc/client-link.txt")).ok()?;
    let tpl = tpl.trim();
    let at = tpl.find('@')?;
    let rest = &tpl[at..];
    let rest = rest.split('#').next().unwrap_or(rest);
    Some(format!("vless://{uuid}{rest}#{remark}"))
}

// ---------------- traffic accounting (clash_api) ----------------

fn traffic_state_path(root: &Path) -> PathBuf {
    base(root).join("etc/traffic-state.json")
}

/// Full attribution parse: conn_id -> (user, up, down).
pub fn parse_connections_full(payload: &J, known_users: &[String])
    -> BTreeMap<String, (String, u64, u64)> {
    let mut out = BTreeMap::new();
    for c in payload.get("connections").map(|v| v.as_arr()).unwrap_or(&[]) {
        let id = c.get("id").map(|v| v.as_str()).unwrap_or("");
        if id.is_empty() { continue; }
        let up = c.get("upload").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
        let down = c.get("download").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
        let rule = c.get("rule").map(|v| v.as_str()).unwrap_or("");
        let user = rule.strip_prefix("auth_user=")
            .and_then(|r| r.split_whitespace().next())
            .map(|name| {
                if known_users.iter().any(|k| k == name) {
                    name.to_string()
                } else if let Some((base_name, _)) = name.rsplit_once('@') {
                    if known_users.iter().any(|k| k == base_name) {
                        base_name.to_string()
                    } else { String::new() }
                } else { String::new() }
            })
            .unwrap_or_default();
        out.insert(id.to_string(), (user, up, down));
    }
    out
}

/// Delta fold: given previous per-connection totals and current,
/// return per-user (up, down) deltas + unattributed delta. Pure.
pub fn fold_deltas(prev: &BTreeMap<String, (String, u64, u64)>,
                   cur: &BTreeMap<String, (String, u64, u64)>)
    -> (BTreeMap<String, (u64, u64)>, (u64, u64)) {
    let mut per_user: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut unattributed = (0u64, 0u64);
    for (id, (user, up, down)) in cur {
        let (pup, pdown) = prev.get(id)
            .map(|(_, u, d)| (*u, *d)).unwrap_or((0, 0));
        // Counter reset (sing-box restart reuses no ids, but be safe).
        let dup = if up >= &pup { up - pup } else { *up };
        let ddown = if down >= &pdown { down - pdown } else { *down };
        if dup == 0 && ddown == 0 { continue; }
        if user.is_empty() {
            unattributed.0 += dup;
            unattributed.1 += ddown;
        } else {
            let e = per_user.entry(user.clone()).or_insert((0, 0));
            e.0 += dup;
            e.1 += ddown;
        }
    }
    (per_user, unattributed)
}

fn clash_get(root: &Path) -> Result<J, String> {
    let port = clash_port();
    let secret = clash_secret(root);
    let mut s = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().unwrap(), Duration::from_secs(3))
        .map_err(|e| format!("clash_api 127.0.0.1:{port} unreachable (singbox running with new config?): {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let req = format!(
        "GET /connections HTTP/1.0\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {secret}\r\n\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = String::new();
    s.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let body = raw.split("\r\n\r\n").nth(1).unwrap_or("");
    // HTTP/1.0: no chunking. Body may still be chunked by some
    // builds; strip chunk-size lines if JSON parse fails.
    parse_json(body).or_else(|_| {
        let joined: String = body.lines()
            .filter(|l| !(l.len() <= 8 && l.chars().all(|c| c.is_ascii_hexdigit())))
            .collect();
        parse_json(&joined)
    }).map_err(|e| format!("clash_api bad response: {e}"))
}

fn store_users(root: &Path, users: &[J]) -> Result<(), String> {
    let f = users_file(root);
    let _lock = crate::helpers::lock_file_for(&f)?;
    let body = obj(vec![("users", J::Arr(users.to_vec()))]).render();
    let tmp = f.with_extension(format!("json.tmp.{}", std::process::id()));
    write_secret_file(&tmp, &body)?;
    std::fs::rename(&tmp, &f).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        e.to_string()
    })
}

/// One accounting poll. Returns (users_updated, capped_names).
pub fn poll_traffic(root: &Path) -> Result<(usize, Vec<String>), String> {
    if !enabled() { return Ok((0, Vec::new())); }
    let payload = clash_get(root)?;
    let mut users = load_users(root)?;
    let known: Vec<String> = users.iter()
        .map(|u| u.get("name").map(|v| v.as_str()).unwrap_or("").to_string()).collect();
    let cur = parse_connections_full(&payload, &known);
    let state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
    let mut prev: BTreeMap<String, (String, u64, u64)> = BTreeMap::new();
    if let Some(conns) = state.get("conns") {
        if let J::Obj(m) = conns {
            for (id, v) in m {
                let a = v.as_arr();
                if a.len() == 3 {
                    prev.insert(id.clone(), (
                        a[0].as_str().to_string(),
                        a[1].as_f64().max(0.0) as u64,
                        a[2].as_f64().max(0.0) as u64));
                }
            }
        }
    }
    let (mut deltas, mut unattributed) = fold_deltas(&prev, &cur);
    // Reconcile with clash_api global totals: bytes from
    // connections that closed between polls are in the totals but
    // in no per-connection delta. When exactly one panel user was
    // active this interval, the remainder is theirs (exact);
    // otherwise it lands in unattributed, never invented per-user.
    let total_up = payload.get("uploadTotal").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
    let total_down = payload.get("downloadTotal").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
    let prev_total_up = state.get("total_up").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
    let prev_total_down = state.get("total_down").map(|v| v.as_f64()).unwrap_or(0.0).max(0.0) as u64;
    if prev_total_up > 0 || prev_total_down > 0 || !prev.is_empty() {
        let g_up = total_up.saturating_sub(prev_total_up);
        let g_down = total_down.saturating_sub(prev_total_down);
        let a_up: u64 = deltas.values().map(|v| v.0).sum::<u64>() + unattributed.0;
        let a_down: u64 = deltas.values().map(|v| v.1).sum::<u64>() + unattributed.1;
        let rem_up = g_up.saturating_sub(a_up);
        let rem_down = g_down.saturating_sub(a_down);
        if rem_up > 0 || rem_down > 0 {
            let mut active_users: Vec<String> = deltas.keys().cloned().collect();
            for (u, _, _) in prev.values().chain(cur.values()) {
                if !u.is_empty() && !active_users.contains(u) {
                    active_users.push(u.clone());
                }
            }
            if active_users.is_empty() {
                // All connections opened+closed between polls.
                // With a single active panel user the remainder
                // can only be theirs.
                let actives: Vec<String> = users.iter()
                    .filter(|u| user_active(u, now_s()))
                    .map(|u| u.get("name").map(|v| v.as_str()).unwrap_or("").to_string())
                    .collect();
                if actives.len() == 1 { active_users = actives; }
            }
            if active_users.len() == 1 {
                let e = deltas.entry(active_users[0].clone()).or_insert((0, 0));
                e.0 += rem_up;
                e.1 += rem_down;
            } else {
                unattributed.0 += rem_up;
                unattributed.1 += rem_down;
            }
        }
    }
    let now = now_s();
    let mut capped = Vec::new();
    let mut updated = 0usize;
    if !deltas.is_empty() {
        let f = users_file(root);
        if crate::storage::mode(&f) == crate::storage::Mode::Sqlite {
            let conn = crate::storage::Conn::open(&crate::storage::db_path(&f))?;
            for (name, (up, down)) in &deltas {
                if let Some((used, is_capped)) =
                    conn.add_traffic(name, *up as f64, *down as f64, now as f64)? {
                    updated += 1;
                    let _ = used;
                    if is_capped { capped.push(name.clone()); }
                }
            }
        } else {
            for u in users.iter_mut() {
                let name = u.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
                if let Some((up, down)) = deltas.get(&name) {
                    let total_up = u.get("up_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + *up as f64;
                    let total_down = u.get("down_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + *down as f64;
                    u.set("up_bytes", J::Num(total_up));
                    u.set("down_bytes", J::Num(total_down));
                    u.set("used_bytes", J::Num(total_up + total_down));
                    u.set("last_seen_unix", J::Num(now as f64));
                    updated += 1;
                    let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
                    if cap > 0.0 && total_up + total_down >= cap * 1073741824.0 {
                        capped.push(name);
                    }
                }
            }
            if updated > 0 { store_users(root, &users)?; }
        }
    }
    // Persist connection baselines + unattributed totals.
    let prev_un_up = state.get("unattributed_up").map(|v| v.as_f64()).unwrap_or(0.0);
    let prev_un_down = state.get("unattributed_down").map(|v| v.as_f64()).unwrap_or(0.0);
    let conns = J::Obj(cur.iter().map(|(id, (u, up, down))| (
        id.clone(),
        J::Arr(vec![J::s(u), J::Num(*up as f64), J::Num(*down as f64)]),
    )).collect());
    let seen_total = state.get("connections_seen_total")
        .map(|v| v.as_f64()).unwrap_or(0.0)
        + cur.keys().filter(|id| !prev.contains_key(*id)).count() as f64;
    let new_state = obj(vec![
        ("conns", conns),
        ("controller_reachable", J::Bool(true)),
        ("connections_seen_total", J::Num(seen_total)),
        ("last_poll_attempt_unix", J::Num(now as f64)),
        ("unattributed_up", J::Num(prev_un_up + unattributed.0 as f64)),
        ("unattributed_down", J::Num(prev_un_down + unattributed.1 as f64)),
        ("open_connections", J::Num(cur.len() as f64)),
        ("total_up", J::Num(payload.get("uploadTotal").map(|v| v.as_f64()).unwrap_or(0.0))),
        ("total_down", J::Num(payload.get("downloadTotal").map(|v| v.as_f64()).unwrap_or(0.0))),
        ("last_poll_unix", J::Num(now as f64)),
        ("last_error", J::s("")),
    ]);
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    write_secret_file(&traffic_state_path(root), &new_state.render())?;
    for name in &capped {
        panel_log::info(root, "traffic",
            &format!("user '{name}' reached volume cap; removing from inbound"));
    }
    if !capped.is_empty() {
        // Enforce now: sync drops over-cap users from the inbound.
        let _guard = SYNC_LOCK.lock().unwrap();
        if let Err(e) = sync_locked(root) {
            panel_log::error(root, "traffic", &format!("cap enforcement sync: {e}"));
        }
    }
    Ok((updated, capped))
}

/// Persist a poll failure so the UI shows WHY traffic is 0
/// instead of a silent zero (controller unreachable = running
/// singbox predates the merged config, or singbox is down).
pub fn record_poll_error(root: &Path, err: &str) {
    let mut state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
    state.set("controller_reachable", J::Bool(false));
    state.set("last_error", J::s(err));
    state.set("last_poll_attempt_unix", J::Num(now_s() as f64));
    let _ = std::fs::create_dir_all(base(root).join("etc"));
    let _ = write_secret_file(&traffic_state_path(root), &state.render());
}

pub fn traffic_status(root: &Path) -> String {
    let state = load_json(&traffic_state_path(root)).unwrap_or_else(|| obj(vec![]));
    obj(vec![
        ("ok", J::Bool(true)),
        ("enabled", J::Bool(enabled())),
        ("method", J::s("clash_api /connections, auth_user attribution, 1s poll + global-total reconciliation")),
        ("clash_api_port", J::Num(clash_port() as f64)),
        ("open_connections", state.get("open_connections").cloned().unwrap_or(J::Num(0.0))),
        ("unattributed_up", state.get("unattributed_up").cloned().unwrap_or(J::Num(0.0))),
        ("unattributed_down", state.get("unattributed_down").cloned().unwrap_or(J::Num(0.0))),
        ("last_poll_unix", state.get("last_poll_unix").cloned().unwrap_or(J::Num(0.0))),
        ("last_poll_attempt_unix", state.get("last_poll_attempt_unix").cloned().unwrap_or(J::Num(0.0))),
        ("controller_reachable", state.get("controller_reachable").cloned().unwrap_or(J::Bool(false))),
        ("connections_seen_total", state.get("connections_seen_total").cloned().unwrap_or(J::Num(0.0))),
        ("last_error", state.get("last_error").cloned().unwrap_or(J::s(""))),
        ("note", J::s("connections that open and close entirely between polls may be missed; unattributed = manual/non-panel users")),
    ]).render()
}

/// Background: traffic poll every 2s, expiry/cap sync every 60s.
pub fn background(root: PathBuf) {
    if !enabled() { return; }
    let poll_secs: u64 = std::env::var("GAK_TRAFFIC_POLL_SECS").ok()
        .and_then(|v| v.parse().ok()).unwrap_or(1).clamp(1, 60);
    let mut tick = 0u64;
    let mut last_err = String::new();
    let mut last_heal = 0u64;
    // Nuclear stop persists across panel restarts: stay down
    // until an explicit Start (Services page / nuclear-start).
    if crate::services::is_stopped(&root, "all") {
        panel_log::info(&root, "services",
            "services-stopped flag set (nuclear stop): skipping startup sync/autostart");
    }
    // First sync on panel start: applies any config the installer
    // wrote without restarting singbox (upgrade path).
    match if crate::services::is_stopped(&root, "singbox") {
        Ok(Outcome { configured: true, changed: false, restarted: false,
                     active_users: 0, outbound: String::new() })
    } else { sync(&root) } {
        Ok(o) if o.changed => panel_log::info(&root, "sync", &format!(
            "startup sync: {} panel users, outbound {}, restarted={}",
            o.active_users, o.outbound, o.restarted)),
        Ok(_) => {}
        Err(e) => panel_log::error(&root, "sync", &format!("startup sync: {e}")),
    }
    // Autostart enabled Tor/Psiphon instances: panel start must
    // bring exits up without a Test click (fail-closed meanwhile).
    outbounds::autostart_services(&root, true);
    loop {
        std::thread::sleep(Duration::from_secs(poll_secs));
        tick += poll_secs;
        if crate::services::is_stopped(&root, "all") {
            // Nuked: no traffic poll spam, no self-heal, no sync.
            continue;
        }
        match poll_traffic(&root) {
            Ok(_) => { last_err.clear(); }
            Err(e) => {
                record_poll_error(&root, &e);
                if e != last_err {
                    panel_log::error(&root, "traffic", &e);
                    last_err = e.clone();
                }
                // Controller unreachable: running singbox may
                // predate the merged config. Force one restart
                // (throttled) instead of counting zero forever.
                let now = now_s();
                if e.contains("unreachable") && now.saturating_sub(last_heal) >= 60
                    && !crate::services::is_stopped(&root, "singbox") {
                    last_heal = now;
                    panel_log::info(&root, "traffic",
                        "clash_api unreachable; forcing singbox restart with merged config");
                    let _guard = SYNC_LOCK.lock().unwrap();
                    if let Err(e2) = sync_locked_force(&root, true) {
                        panel_log::error(&root, "sync",
                            &format!("self-heal restart: {e2}"));
                    }
                }
            }
        }
        if tick >= 60 {
            tick = 0;
            // Self-heal dead tor/psiphon instances (backoff inside;
            // stopped-flag instances are skipped there).
            outbounds::autostart_services(&root, false);
            if !singbox_running(&root)
                && !crate::services::is_stopped(&root, "singbox") {
                panel_log::error(&root, "sync",
                    "singbox is DOWN; forcing restart with current config");
                let _guard = SYNC_LOCK.lock().unwrap();
                if let Err(e) = sync_locked_force(&root, true) {
                    panel_log::error(&root, "sync",
                        &format!("singbox self-heal restart: {e}"));
                }
            }
            match if crate::services::is_stopped(&root, "singbox") {
                Ok(Outcome { configured: true, changed: false, restarted: false,
                             active_users: 0, outbound: String::new() })
            } else { sync(&root) } {
                Ok(o) if o.changed => panel_log::info(&root, "sync", &format!(
                    "periodic sync: {} panel users, outbound {}",
                    o.active_users, o.outbound)),
                Ok(_) => {}
                Err(e) => panel_log::error(&root, "sync", &e),
            }
        }
    }
}

/// Real exit test for any outbound shape: temp sing-box with a
/// loopback mixed inbound + this outbound, curl through it to the
/// exit-check API. Returns exit ip/country/isp/hosting.
pub fn test_outbound(root: &Path, outbound: &J) -> Result<J, String> {
    let bin = sb_bin(root);
    if !bin.exists() {
        return Err(format!("sing-box binary not found at {}", bin.display()));
    }
    let tag = outbound.get("tag").map(|v| v.as_str()).unwrap_or("proxy-out").to_string();
    let listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("test port: {e}"))?;
    let port = listener.local_addr().map(|a| a.port()).unwrap_or(19099);
    drop(listener);
    let mut cfg = obj(vec![
        ("log", obj(vec![("level", J::s("error"))])),
        ("inbounds", J::Arr(vec![obj(vec![
            ("type", J::s("mixed")), ("tag", J::s("test-in")),
            ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(port as f64)),
        ])])),
        ("route", obj(vec![("final", J::s(&tag))])),
    ]);
    if outbound.get("type").map(|v| v.as_str()) == Some("wireguard") {
        cfg.set("endpoints", J::Arr(vec![outbound.clone()]));
        cfg.set("outbounds", J::Arr(vec![
            obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])]));
    } else if tag == "direct" {
        cfg.set("outbounds", J::Arr(vec![outbound.clone()]));
    } else {
        cfg.set("outbounds", J::Arr(vec![outbound.clone(),
            obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))])]));
    }
    let dir = base(root).join("etc");
    let _ = std::fs::create_dir_all(&dir);
    let cfg_file = dir.join(format!(".outbound-test-{}.json", std::process::id()));
    write_secret_file(&cfg_file, &cfg.render())?;
    let chk = Command::new(&bin).args(["check", "-c"]).arg(&cfg_file).output();
    if let Ok(o) = &chk {
        if !o.status.success() {
            let _ = std::fs::remove_file(&cfg_file);
            return Err(format!("sing-box check failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()));
        }
    }
    let log_file = dir.join(format!(".outbound-test-{}.log", std::process::id()));
    let logf = std::fs::File::create(&log_file).ok();
    let mut child = Command::new(&bin).args(["run", "-c"]).arg(&cfg_file)
        .stdout(Stdio::null())
        .stderr(logf.map(Stdio::from).unwrap_or_else(Stdio::null))
        .spawn().map_err(|e| format!("sing-box test run: {e}"))?;
    let mut result = Err("exit test timed out".to_string());
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(500));
        if TcpStream::connect(("127.0.0.1", port)).is_err() { continue; }
        result = exit_check_via(port, &log_file);
        break;
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&cfg_file);
    let _ = std::fs::remove_file(&log_file);
    result
}

/// Try several IP-echo endpoints through the test proxy. A single
/// echo service refusing the exit (403/429, common for WARP exits
/// on ipapi.is) must not mark a working tunnel unhealthy: if any
/// endpoint answers with an IP the tunnel works; if endpoints
/// answer HTTP errors but none gives an IP, the tunnel reached
/// the internet and only the echo services refused (Ok with a
/// `note`, no exit_ip). Transport failure everywhere is a real
/// tunnel failure with per-endpoint detail.
fn exit_check_via(port: u16, log_file: &Path) -> Result<J, String> {
    let endpoints: [(&str, &str); 5] = [
        ("ipapi.is", "https://api.ipapi.is/"),
        ("ipify", "https://api.ipify.org?format=json"),
        ("icanhazip", "https://icanhazip.com/"),
        ("ifconfig.me", "https://ifconfig.me/ip"),
        ("ipify64", "https://api64.ipify.org?format=json"),
    ];
    let mut attempts: Vec<String> = Vec::new();
    let mut http_refused: Vec<String> = Vec::new();
    for (name, url) in endpoints {
        let out = Command::new("curl")
            .args(["-sS", "--max-time", "15", "--noproxy", "", "-x",
                   &format!("socks5h://127.0.0.1:{port}"),
                   "-w", "\n%{http_code}", url])
            .output();
        match out {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout).to_string();
                let (body, code) = match text.rsplit_once('\n') {
                    Some((b, c)) => (b.to_string(), c.trim().to_string()),
                    None => (text.clone(), String::new()),
                };
                if code == "200" {
                    if let Some((ip, isp, hosting, country)) =
                        crate::vpngate::parse_exit(&body) {
                        return Ok(obj(vec![
                            ("exit_ip", J::s(&ip)), ("exit_country", J::s(&country)),
                            ("isp", J::s(&isp)), ("hosting", J::Bool(hosting)),
                        ]));
                    }
                    if let Ok(j) = parse_json(&body) {
                        if let Some(ip) = j.get("ip").map(|v| v.as_str()) {
                            if !ip.is_empty() {
                                return Ok(obj(vec![
                                    ("exit_ip", J::s(ip)), ("exit_country", J::s("")),
                                    ("isp", J::s("")), ("hosting", J::Bool(true)),
                                ]));
                            }
                        }
                    }
                    let plain = body.trim();
                    if plain.parse::<std::net::IpAddr>().is_ok() {
                        return Ok(obj(vec![
                            ("exit_ip", J::s(plain)), ("exit_country", J::s("")),
                            ("isp", J::s("")), ("hosting", J::Bool(true)),
                        ]));
                    }
                    attempts.push(format!("{name}: HTTP 200 but unparsable body"));
                } else if !code.is_empty() && code != "000" {
                    http_refused.push(format!("{name} HTTP {code}"));
                    attempts.push(format!("{name}: HTTP {code}"));
                } else {
                    attempts.push(format!("{name}: curl exit {:?} {}",
                        o.status.code(),
                        String::from_utf8_lossy(&o.stderr).trim()));
                }
            }
            Err(e) => attempts.push(format!("{name}: curl failed: {e}")),
        }
    }
    if !http_refused.is_empty() {
        return Ok(obj(vec![
            ("exit_ip", J::s("")), ("exit_country", J::s("")),
            ("isp", J::s("")), ("hosting", J::Bool(true)),
            ("note", J::s(&format!(
                "tunnel reached the internet but IP-echo services refused this exit ({}); tunnel itself works",
                http_refused.join(", ")))),
        ]));
    }
    let sb_log = std::fs::read_to_string(log_file).unwrap_or_default();
    let tail: Vec<&str> = sb_log.lines().rev().take(3).collect();
    Err(format!("exit test failed on all endpoints [{}] | sing-box: {}",
        attempts.join("; "),
        tail.into_iter().rev().collect::<Vec<_>>().join(" | ")))
}

use std::process::Stdio;

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg0() -> J {
        parse_json(r#"{"log":{"level":"warn"},"inbounds":[{"type":"vless","tag":"reality-in","listen":"::","listen_port":28443,"users":[{"name":"manual","uuid":"aaaaaaaa-1111-4111-8111-111111111111","flow":"xtls-rprx-vision"}],"tls":{"enabled":true,"server_name":"www.microsoft.com","reality":{"enabled":true,"private_key":"PRIV","short_id":["ab"]}}}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}"#).unwrap()
    }
    fn user(name: &str, uuid: &str, disabled: bool, exp: f64) -> J {
        obj(vec![("name", J::s(name)), ("uuid", J::s(uuid)),
                 ("disabled", J::Bool(disabled)), ("expiry_unix", J::Num(exp)),
                 ("volume_gb", J::Num(50.0)), ("used_bytes", J::Num(0.0))])
    }
    fn ob_state(outs: Vec<J>, active: &str) -> J {
        obj(vec![("active_id", J::s(active)), ("outbounds", J::Arr(outs))])
    }
    fn direct_ob() -> J {
        obj(vec![("id", J::s("direct")), ("name", J::s("Direct")),
                 ("type", J::s("direct")), ("enabled", J::Bool(true)),
                 ("healthy", J::Bool(true))])
    }
    fn socks_ob(id: &str, healthy: bool) -> J {
        obj(vec![("id", J::s(id)), ("name", J::s(id)), ("type", J::s("socks")),
                 ("enabled", J::Bool(true)), ("healthy", J::Bool(healthy)),
                 ("host", J::s("p.example.com")), ("port", J::Num(1080.0)),
                 ("username", J::s("")), ("password", J::s(""))])
    }
    fn names(cfg: &J) -> Vec<String> {
        cfg.get("inbounds").unwrap().as_arr()[0].get("users").unwrap()
            .as_arr().iter().map(|u| u.get("name").unwrap().as_str().to_string()).collect()
    }

    #[test]
    fn merge_drops_deleted_panel_inbounds() {
        // Regression (Mahdi): TUIC+Hysteria2 deleted in panel but
        // stayed in sing-box.json binding UDP -> singbox down.
        // Deleted in-* inbounds must vanish; manual tags survive.
        let dir = std::env::temp_dir()
            .join(format!("gg-merge-del-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        let mut cfg = cfg0();
        let mut ins = cfg.get("inbounds").unwrap().as_arr().to_vec();
        ins.push(parse_json(r#"{"type":"tuic","tag":"in-tuic","listen_port":25591,"users":[]}"#).unwrap());
        ins.push(parse_json(r#"{"type":"hysteria2","tag":"in-hy2","listen_port":25591,"users":[]}"#).unwrap());
        ins.push(parse_json(r#"{"type":"mixed","tag":"manual-in","listen_port":11080}"#).unwrap());
        cfg.set("inbounds", J::Arr(ins));
        let primary = obj(vec![
            ("id", J::s("primary")), ("name", J::s("Reality")),
            ("protocol", J::s("vless-reality")), ("port", J::Num(28443.0)),
            ("enabled", J::Bool(true)), ("primary", J::Bool(true)),
            ("sni", J::s("www.microsoft.com")),
            ("private_key", J::s("PRIV")), ("short_id", J::s("ab"))]);
        let state = ob_state(vec![direct_ob()], "direct");
        let (merged, _, _) = merge_config_full(Some(&root), &cfg, &[],
            &state, &[], &[primary], &obj(vec![]), 1000, None).unwrap();
        let tags: Vec<&str> = merged.get("inbounds").unwrap().as_arr()
            .iter().map(|i| i.get("tag").unwrap().as_str()).collect();
        assert!(!tags.contains(&"in-tuic"), "{tags:?}");
        assert!(!tags.contains(&"in-hy2"), "{tags:?}");
        assert!(tags.contains(&"manual-in"), "{tags:?}");
        assert!(tags.contains(&"reality-in"), "{tags:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn merge_preserves_reality_manual_and_clash() {
        let users = vec![user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0),
                         user("off", "cccccccc-3333-4333-8333-333333333333", true, 9999999999.0)];
        let state = ob_state(vec![direct_ob()], "direct");
        let (cfg, managed, label) = merge_config(&cfg0(), &users, &state,
            &obj(vec![]), 1000, Some((19090, "sek"))).unwrap();
        assert_eq!(names(&cfg), vec!["manual", "ali"]);
        assert_eq!(label, "direct:Direct");
        let clash = cfg.get("experimental").unwrap().get("clash_api").unwrap();
        assert_eq!(clash.get("external_controller").unwrap().as_str(), "127.0.0.1:19090");
        assert_eq!(clash.get("secret").unwrap().as_str(), "sek");
        let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        // DNS hijack first (never into a SOCKS exit), then auth_user.
        assert_eq!(rules[0].get("action").unwrap().as_str(), "hijack-dns");
        assert_eq!(rules[0].get("port").unwrap().as_f64(), 53.0);
        assert_eq!(rules[1].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
        assert_eq!(rules[1].get("outbound").unwrap().as_str(), "direct");
        assert_eq!(cfg.get("dns").unwrap().get("final").unwrap().as_str(), "dns-doh");
        // re-merge does not duplicate the managed DNS rule
        let (cfg_again, _, _) = merge_config(&cfg, &users, &state,
            &managed, 1000, Some((19090, "sek"))).unwrap();
        let rules_again = cfg_again.get("route").unwrap()
            .get("rules").unwrap().as_arr();
        assert_eq!(rules_again.iter()
            .filter(|r| r.get("action").map(|a| a.as_str()) == Some("hijack-dns"))
            .count(), 1);
        // delete ali -> managed tracking removes her, manual stays
        let (cfg2, _, _) = merge_config(&cfg, &[], &state, &managed, 1000, None).unwrap();
        assert_eq!(names(&cfg2), vec!["manual"]);
    }

    #[test]
    fn per_user_outbound_assignment_and_fail_closed() {
        let mut ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0);
        ali.set("outbound_id", J::s("socks1"));
        ali.set("sub_outbounds", J::Arr(vec![J::s("direct")]));
        let bob = user("bob", "dddddddd-4444-4444-8444-444444444444", false, 9999999999.0);
        let state = ob_state(vec![direct_ob(), socks_ob("socks1", true)], "direct");
        let (cfg, _, _) = merge_config(&cfg0(), &[ali.clone(), bob.clone()],
            &state, &obj(vec![]), 1000, None).unwrap();
        assert_eq!(names(&cfg), vec!["manual", "ali", "ali@direct", "bob"]);
        let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        let rule_for = |n: &str| rules.iter()
            .find(|r| r.get("auth_user").map(|a| a.as_arr()[0].as_str()) == Some(n))
            .unwrap().get("outbound").unwrap().as_str().to_string();
        assert_eq!(rule_for("ali"), "out-socks1");
        assert_eq!(rule_for("ali@direct"), "direct");
        assert_eq!(rule_for("bob"), "direct");
        assert!(cfg.get("outbounds").unwrap().as_arr().iter()
            .any(|o| o.get("tag").unwrap().as_str() == "out-socks1"));
        // socks unhealthy -> ali blocked, never direct
        let state2 = ob_state(vec![direct_ob(), socks_ob("socks1", false)], "socks1");
        let (cfg2, _, _) = merge_config(&cfg, &[ali, bob], &state2,
            &obj(vec![]), 1000, None).unwrap();
        let rules2 = cfg2.get("route").unwrap().get("rules").unwrap().as_arr();
        let ali_rule = rules2.iter()
            .find(|r| r.get("auth_user").map(|a| a.as_arr()[0].as_str()) == Some("ali"))
            .unwrap();
        assert_eq!(ali_rule.get("outbound").unwrap().as_str(), "blocked");
        assert_eq!(cfg2.get("route").unwrap().get("final").unwrap().as_str(), "blocked");
    }

    #[test]
    fn routing_rules_precedence_and_fail_closed() {
        let mut ali = user("ali", "bbbbbbbb-2222-4222-8222-222222222222", false, 9999999999.0);
        ali.set("outbound_id", J::s("socks1"));
        let tor = obj(vec![("id", J::s("tor-nl")), ("name", J::s("Tor NL")),
            ("type", J::s("tor")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)), ("host", J::s("127.0.0.1")),
            ("port", J::Num(19210.0)), ("region", J::s("NL"))]);
        let state = ob_state(vec![direct_ob(), socks_ob("socks1", true), tor],
                             "socks1");
        let rule = |mt: &str, v: &str, ob: &str, en: bool| obj(vec![
            ("id", J::s("r")), ("match_type", J::s(mt)),
            ("value", J::s(v)), ("outbound_id", J::s(ob)),
            ("enabled", J::Bool(en))]);
        let rules_in = vec![
            rule("domain_suffix", "example.com", "tor-nl", true),
            rule("ip_cidr", "203.0.113.0/24", "gone", true),
            rule("port", "8000:9000", "direct", false),
        ];
        let (cfg, managed, _) = merge_config_rules(&cfg0(), &[ali.clone()],
            &state, &rules_in, &obj(vec![]), 1000, None).unwrap();
        let rules = cfg.get("route").unwrap().get("rules").unwrap().as_arr();
        // DNS, domain rule (auth_user ali -> tor), cidr rule
        // (deleted outbound -> blocked), then ali assignment.
        assert_eq!(rules[0].get("action").unwrap().as_str(), "hijack-dns");
        assert_eq!(rules[1].get("domain_suffix").unwrap().as_arr()[0].as_str(),
                   "example.com");
        assert_eq!(rules[1].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
        assert_eq!(rules[1].get("outbound").unwrap().as_str(), "out-tor-nl");
        assert_eq!(rules[2].get("ip_cidr").unwrap().as_arr()[0].as_str(),
                   "203.0.113.0/24");
        assert_eq!(rules[2].get("outbound").unwrap().as_str(), "blocked");
        assert_eq!(rules[3].get("auth_user").unwrap().as_arr()[0].as_str(), "ali");
        assert_eq!(rules[3].get("outbound").unwrap().as_str(), "out-socks1");
        assert_eq!(rules.len(), 4); // disabled port rule absent
        // Re-merge: generated rules replaced, not duplicated.
        let (cfg2, _, _) = merge_config_rules(&cfg, &[ali], &state,
            &rules_in, &managed, 1000, None).unwrap();
        assert_eq!(cfg2.get("route").unwrap().get("rules").unwrap()
            .as_arr().len(), 4);
    }

    #[test]
    fn wg_outbound_goes_to_endpoints_with_tag() {
        let wg = "[Interface]\nPrivateKey = PRIVKEY=\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = PUBKEY=\nEndpoint = engage.cloudflareclient.com:2408\nReserved = 1, 2, 3\n";
        let warp = obj(vec![("id", J::s("warp1")), ("name", J::s("WARP")),
            ("type", J::s("warp")), ("enabled", J::Bool(true)),
            ("healthy", J::Bool(true)), ("wg_config", J::s(wg))]);
        let state = ob_state(vec![direct_ob(), warp], "warp1");
        let (cfg, _, label) = merge_config(&cfg0(), &[], &state,
            &obj(vec![]), 1000, None).unwrap();
        assert_eq!(label, "warp:WARP");
        let ep = &cfg.get("endpoints").unwrap().as_arr()[0];
        assert_eq!(ep.get("tag").unwrap().as_str(), "out-warp1");
        assert_eq!(cfg.get("route").unwrap().get("final").unwrap().as_str(), "out-warp1");
        assert!(parse_wg_config("[Interface]\nPrivateKey = x\n").is_err());
    }

    #[test]
    fn merge_preserves_applied_hash() {
        // applied_hash (last config singbox was restarted with)
        // must survive merges so sync can tell disk==merged but
        // not-yet-applied (installer upgrade path) apart.
        let managed = obj(vec![("applied_hash", J::s("abc123"))]);
        let state = ob_state(vec![direct_ob()], "direct");
        let (_, new_managed, _) = merge_config(&cfg0(), &[], &state,
            &managed, 1000, Some((19090, "sek"))).unwrap();
        assert_eq!(new_managed.get("applied_hash").unwrap().as_str(), "abc123");
    }

    #[test]
    fn traffic_parse_and_fold() {
        let payload = parse_json(r#"{"connections":[
            {"id":"c1","upload":100,"download":1000,"rule":"auth_user=ali => route(out-socks1)"},
            {"id":"c2","upload":50,"download":500,"rule":"auth_user=ali@warp-de => route(out-warp-de)"},
            {"id":"c3","upload":7,"download":70,"rule":"final => route(direct)"}
        ],"downloadTotal":1570,"uploadTotal":157}"#).unwrap();
        let known = vec!["ali".to_string()];
        let cur = parse_connections_full(&payload, &known);
        assert_eq!(cur["c1"].0, "ali");
        assert_eq!(cur["c2"].0, "ali"); // alias folds to base user
        assert_eq!(cur["c3"].0, "");
        let (deltas, un) = fold_deltas(&BTreeMap::new(), &cur);
        assert_eq!(deltas["ali"], (150, 1500));
        assert_eq!(un, (7, 70));
        // second poll: c1 grows, c2 closed (no negative), c3 same
        let payload2 = parse_json(r#"{"connections":[
            {"id":"c1","upload":130,"download":2000,"rule":"auth_user=ali => route(out-socks1)"},
            {"id":"c3","upload":7,"download":70,"rule":"final => route(direct)"}
        ]}"#).unwrap();
        let cur2 = parse_connections_full(&payload2, &known);
        let (deltas2, un2) = fold_deltas(&cur, &cur2);
        assert_eq!(deltas2["ali"], (30, 1000));
        assert_eq!(un2, (0, 0));
    }
}
