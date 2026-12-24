//! Unified outbound management + subscription settings.
//!
//! One store (ui/outbounds/state.json) for every exit the panel can
//! route through: direct, SOCKS5, HTTP, WARP, Tor, Psiphon, Firefox
//! VPN / generic WireGuard. Replaces the split bridge-exit + proxy
//! state as the source of truth for sandbox routing; existing
//! bridge/proxy state is migrated on first load, never discarded.
//! One outbound is "active" (the default exit); users may be
//! assigned a specific outbound, and a subscription may carry extra
//! per-outbound links (alias UUIDs, see `user_links`).
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::helpers::{obj, parse_json, write_secret_file, J};
use crate::panel_log;

static OP_LOCK: Mutex<()> = Mutex::new(());

pub const TYPES: [&str; 8] = ["direct", "socks", "http", "warp", "tor",
                              "psiphon", "firefox", "wireguard"];

fn dir(root: &Path) -> PathBuf { root.join("outbounds") }
fn state_path(root: &Path) -> PathBuf { dir(root).join("state.json") }
fn sub_path(root: &Path) -> PathBuf { root.join("sub-settings.json") }
fn now_s() -> u64 { crate::crypto::now_s() }

pub fn slug(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() { out.push(c.to_ascii_lowercase()); }
        else if !out.ends_with('-') && !out.is_empty() { out.push('-'); }
    }
    out.trim_matches('-').chars().take(40).collect()
}

fn new_id(name: &str, existing: &[J]) -> String {
    let base = { let s = slug(name); if s.is_empty() { "outbound".into() } else { s } };
    if !existing.iter().any(|o| o.get("id").map(|v| v.as_str()) == Some(base.as_str())) {
        return base;
    }
    for n in 2..1000 {
        let cand = format!("{base}-{n}");
        if !existing.iter().any(|o| o.get("id").map(|v| v.as_str()) == Some(cand.as_str())) {
            return cand;
        }
    }
    format!("{base}-{}", now_s())
}

fn blank_outbound(id: &str, name: &str, ty: &str) -> J {
    obj(vec![
        ("id", J::s(id)), ("name", J::s(name)), ("type", J::s(ty)),
        ("enabled", J::Bool(true)),
        ("host", J::s("")), ("port", J::Num(0.0)),
        ("username", J::s("")), ("password", J::s("")),
        ("wg_config", J::s("")), ("region", J::s("")),
        ("healthy", J::Bool(ty == "direct")),
        ("last_error", J::s("")), ("exit_ip", J::s("")),
        ("exit_country", J::s("")), ("isp", J::s("")),
        ("probe_ms", J::Num(0.0)), ("last_test_at", J::Num(0.0)),
        ("created_at", J::Num(now_s() as f64)),
    ])
}

fn default_state() -> J {
    obj(vec![
        ("version", J::Num(2.0)),
        ("active_id", J::s("direct")),
        ("outbounds", J::Arr(vec![blank_outbound("direct", "Direct", "direct")])),
        ("migrated_from", J::Arr(Vec::new())),
    ])
}

fn read_json(p: &Path) -> Option<J> {
    std::fs::read_to_string(p).ok().and_then(|s| parse_json(&s).ok())
}

/// Identity key for duplicate detection. Tor/Psiphon are single
/// local services on one SOCKS port — only one entry of each can
/// ever run, whatever region it claims. WireGuard types key on
/// the profile; a warp entry with no profile is a dead legacy
/// placeholder (127.0.0.1:1080) and keys as such.
pub fn dup_key(o: &J) -> String {
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
    let host = o.get("host").map(|v| v.as_str()).unwrap_or("");
    let port = o.get("port").map(|v| v.as_f64() as u64).unwrap_or(0);
    let wg = o.get("wg_config").map(|v| v.as_str()).unwrap_or("");
    match ty {
        "direct" => "direct".into(),
        "tor" | "psiphon" => ty.into(),
        "warp" | "wireguard" | "firefox" if !wg.is_empty() =>
            format!("wg:{}", crate::crypto::sha256_hex(wg.as_bytes())),
        "warp" => "warp-placeholder".into(),
        _ => format!("{ty}:{host}:{port}:{}",
                     o.get("username").map(|v| v.as_str()).unwrap_or("")),
    }
}

/// Remove duplicate outbounds, keeping the active one, else a
/// healthy one, else the first. Returns (state, remap old->kept).
/// Pure; caller persists + remaps user assignments.
pub fn dedupe_state(mut state: J) -> (J, Vec<(String, String)>) {
    let outs = list(&state);
    let active = active_id(&state);
    let mut kept: Vec<J> = Vec::new();
    let mut remap: Vec<(String, String)> = Vec::new();
    // Group indices by key, pick survivor per group.
    let mut groups: Vec<(String, Vec<usize>)> = Vec::new();
    for (i, o) in outs.iter().enumerate() {
        let k = dup_key(o);
        match groups.iter_mut().find(|(g, _)| *g == k) {
            Some((_, v)) => v.push(i),
            None => groups.push((k, vec![i])),
        }
    }
    let mut survivor: Vec<usize> = Vec::new();
    for (k, idxs) in &groups {
        if k == "warp-placeholder" {
            // Dead legacy placeholder: dropped, assignments remap
            // to a real warp if one exists, else direct.
            let target = outs.iter()
                .find(|o| o.get("type").map(|v| v.as_str()) == Some("warp")
                          && !o.get("wg_config").map(|v| v.as_str()).unwrap_or("").is_empty())
                .map(|o| o.get("id").map(|v| v.as_str()).unwrap_or("direct").to_string())
                .unwrap_or_else(|| "direct".into());
            for &i in idxs {
                remap.push((outs[i].get("id").map(|v| v.as_str()).unwrap_or("").into(),
                            target.clone()));
            }
            continue;
        }
        let pick = idxs.iter().copied()
            .find(|&i| outs[i].get("id").map(|v| v.as_str()) == Some(active.as_str()))
            .or_else(|| idxs.iter().copied()
                .find(|&i| outs[i].get("healthy").map(|v| v.as_bool()).unwrap_or(false)))
            .unwrap_or(idxs[0]);
        survivor.push(pick);
        let kept_id = outs[pick].get("id").map(|v| v.as_str()).unwrap_or("").to_string();
        for &i in idxs {
            if i != pick {
                remap.push((outs[i].get("id").map(|v| v.as_str()).unwrap_or("").into(),
                            kept_id.clone()));
            }
        }
    }
    survivor.sort_unstable();
    for i in survivor { kept.push(outs[i].clone()); }
    if kept.is_empty() {
        kept.push(blank_outbound("direct", "Direct", "direct"));
    }
    let remap_id = |id: &str| remap.iter().find(|(a, _)| a == id)
        .map(|(_, b)| b.clone()).unwrap_or_else(|| id.to_string());
    let new_active = remap_id(&active);
    let new_active = if find(&kept, &new_active).is_some() { new_active }
        else { "direct".into() };
    state.set("outbounds", J::Arr(kept));
    state.set("active_id", J::s(&new_active));
    (state, remap)
}

/// After dedupe: remap user outbound assignments + sub default so
/// nobody points at a removed duplicate. JSON users file only;
/// SQLite installs keep ids (survivor resolution is by remap in
/// the log) — best effort, logged either way.
fn remap_assignments(root: &Path, remap: &[(String, String)]) {
    if remap.is_empty() { return; }
    let remap_id = |id: &str| remap.iter().find(|(a, _)| a == id)
        .map(|(_, b)| b.clone()).unwrap_or_else(|| id.to_string());
    // sub-settings default
    if let Some(mut s) = read_json(&sub_path(root)) {
        let d = s.get("default_outbound_id").map(|v| v.as_str()).unwrap_or("");
        if !d.is_empty() && remap_id(d) != d {
            s.set("default_outbound_id", J::s(&remap_id(d)));
            let _ = write_secret_file(&sub_path(root), &s.render());
        }
    }
    // users.json (beside ui/ or inside it)
    let base = panel_log::base_dir(root);
    for cand in [base.join("users.json"), root.join("users.json")] {
        let Some(mut doc) = read_json(&cand) else { continue };
        let Some(users) = doc.get("users").map(|v| v.as_arr().to_vec()) else { continue };
        let mut changed = false;
        let users: Vec<J> = users.into_iter().map(|mut u| {
            let oid = u.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
            if !oid.is_empty() && remap_id(oid) != oid {
                u.set("outbound_id", J::s(&remap_id(oid)));
                changed = true;
            }
            if let Some(extra) = u.get("sub_outbounds").map(|v| v.as_arr().to_vec()) {
                let mut seen: Vec<String> = Vec::new();
                for e in &extra {
                    let id = remap_id(e.as_str());
                    if !seen.contains(&id) { seen.push(id); }
                }
                let new_extra: Vec<J> = seen.iter().map(|i| J::s(i)).collect();
                if new_extra.len() != extra.len()
                    || new_extra.iter().zip(&extra)
                        .any(|(a, b)| a.as_str() != b.as_str()) {
                    u.set("sub_outbounds", J::Arr(new_extra));
                    changed = true;
                }
            }
            u
        }).collect();
        if changed {
            doc.set("users", J::Arr(users));
            let _ = write_secret_file(&cand, &doc.render());
            panel_log::info(root, "outbound",
                "remapped user outbound assignments after dedupe");
        }
        break;
    }
}

/// Load the store, migrating legacy bridge exits + panel proxy on
/// first run. Migration is additive and logged; legacy files stay.
/// Duplicates (migration + manual adds) are cleaned on every load.
pub fn load(root: &Path) -> J {
    if let Some(s) = read_json(&state_path(root)) {
        if s.get("outbounds").is_some() {
            let (deduped, remap) = dedupe_state(s);
            if !remap.is_empty() {
                save(root, &deduped);
                panel_log::info(root, "outbound", &format!(
                    "removed {} duplicate outbound(s): {}",
                    remap.len(),
                    remap.iter().map(|(a, b)| format!("{a}->{b}"))
                        .collect::<Vec<_>>().join(", ")));
                remap_assignments(root, &remap);
            }
            return deduped;
        }
    }
    let mut state = default_state();
    let mut outs: Vec<J> = state.get("outbounds").unwrap().as_arr().to_vec();
    let mut migrated: Vec<J> = Vec::new();
    let mut active = "direct".to_string();
    // Legacy GrandBridge exits.
    if let Some(bridge) = read_json(&root.join("bridge/state.json")) {
        let active_label = bridge.get("active_label")
            .map(|v| v.as_str()).unwrap_or("").to_string();
        for e in bridge.get("exits").map(|v| v.as_arr()).unwrap_or(&[]) {
            let kind = e.get("kind").map(|v| v.as_str()).unwrap_or("");
            let label = e.get("label").map(|v| v.as_str()).unwrap_or("exit");
            let ty = match kind {
                "socks5" | "ssh" | "vpngate" | "webrtc" => "socks",
                "warp" | "tor" | "psiphon" | "firefox" | "http" => kind,
                _ => "socks",
            };
            let id = new_id(label, &outs);
            let mut o = blank_outbound(&id, label, ty);
            for k in ["host", "username", "password", "wg_config",
                      "exit_ip", "exit_country", "isp", "last_error"] {
                if let Some(v) = e.get(k) { o.set(k, v.clone()); }
            }
            for k in ["port", "probe_ms"] {
                if let Some(v) = e.get(k) { o.set(k, v.clone()); }
            }
            o.set("enabled", J::Bool(e.get("enabled").map(|v| v.as_bool()).unwrap_or(true)));
            o.set("healthy", J::Bool(e.get("healthy").map(|v| v.as_bool()).unwrap_or(false)));
            if label == active_label && bridge.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
                active = id.clone();
            }
            outs.push(o);
            migrated.push(J::s(&format!("bridge:{label}")));
        }
    }
    // Legacy panel proxy.
    if let Some(proxy) = read_json(&root.join("proxy/state.json")) {
        let host = proxy.get("host").map(|v| v.as_str()).unwrap_or("");
        if !host.is_empty() {
            let ty = if proxy.get("protocol").map(|v| v.as_str()) == Some("http") {
                "http" } else { "socks" };
            let id = new_id("panel-proxy", &outs);
            let mut o = blank_outbound(&id, "Panel proxy", ty);
            o.set("host", J::s(host));
            o.set("port", proxy.get("port").cloned().unwrap_or(J::Num(0.0)));
            o.set("username", proxy.get("username").cloned().unwrap_or(J::s("")));
            o.set("password", proxy.get("password").cloned().unwrap_or(J::s("")));
            let on = proxy.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
            o.set("enabled", J::Bool(on));
            o.set("healthy", J::Bool(on));
            if on && active == "direct" { active = id.clone(); }
            outs.push(o);
            migrated.push(J::s("proxy"));
        }
    }
    state.set("outbounds", J::Arr(outs));
    state.set("active_id", J::s(&active));
    state.set("migrated_from", J::Arr(migrated.clone()));
    let (state, remap) = dedupe_state(state);
    if !remap.is_empty() {
        panel_log::info(root, "outbound", &format!(
            "migration dedupe removed {} duplicate(s)", remap.len()));
    }
    save(root, &state);
    if !migrated.is_empty() {
        panel_log::info(root, "outbound", &format!(
            "migrated {} legacy outbound(s) into unified store; active={active}",
            migrated.len()));
    }
    state
}

pub fn save(root: &Path, state: &J) {
    let _ = std::fs::create_dir_all(dir(root));
    let _ = write_secret_file(&state_path(root), &state.render());
}

pub fn list(state: &J) -> Vec<J> {
    state.get("outbounds").map(|v| v.as_arr().to_vec()).unwrap_or_default()
}
pub fn find<'a>(outs: &'a [J], id: &str) -> Option<&'a J> {
    outs.iter().find(|o| o.get("id").map(|v| v.as_str()) == Some(id))
}
pub fn active_id(state: &J) -> String {
    state.get("active_id").map(|v| v.as_str()).unwrap_or("direct").to_string()
}
/// sing-box tag for an outbound record.
pub fn tag(o: &J) -> String {
    if o.get("type").map(|v| v.as_str()) == Some("direct") {
        "direct".into()
    } else {
        format!("out-{}", o.get("id").map(|v| v.as_str()).unwrap_or("x"))
    }
}
pub fn usable(o: &J) -> bool {
    o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
        && (o.get("type").map(|v| v.as_str()) == Some("direct")
            || o.get("healthy").map(|v| v.as_bool()).unwrap_or(false))
}

fn public(o: &J, active: &str) -> J {
    let mut out = o.clone();
    let has_wg = !out.get("wg_config").map(|v| v.as_str()).unwrap_or("").is_empty();
    let has_pw = !out.get("password").map(|v| v.as_str()).unwrap_or("").is_empty();
    out.set("wg_config", J::s(""));
    out.set("password", J::s(""));
    out.set("has_wg_config", J::Bool(has_wg));
    out.set("has_password", J::Bool(has_pw));
    out.set("active", J::Bool(out.get("id").map(|v| v.as_str()) == Some(active)));
    out.set("tag", J::s(&tag(o)));
    out
}

pub fn status_json(root: &Path) -> String {
    let state = load(root);
    let active = active_id(&state);
    obj(vec![
        ("ok", J::Bool(true)),
        ("active_id", J::s(&active)),
        ("types", J::Arr(TYPES.iter().map(|t| J::s(t)).collect())),
        ("outbounds", J::Arr(list(&state).iter().map(|o| public(o, &active)).collect())),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
    ]).render()
}

fn valid_host(h: &str) -> bool {
    !h.is_empty() && h.len() <= 253
        && h.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':'))
        && !h.starts_with(['.', '-'])
}

/// TCP probe with the real error text (never a bare "failed").
pub fn probe(host: &str, port: u16) -> Result<f64, String> {
    use std::net::{TcpStream, ToSocketAddrs};
    let started = Instant::now();
    let addrs: Vec<_> = (host, port).to_socket_addrs()
        .map_err(|e| format!("resolve {host} failed: {e}"))?.collect();
    if addrs.is_empty() { return Err(format!("resolve {host} returned no address")); }
    let mut last = String::new();
    for a in &addrs {
        match TcpStream::connect_timeout(a, Duration::from_secs(3)) {
            Ok(_) => return Ok(started.elapsed().as_secs_f64() * 1000.0),
            Err(e) => last = format!("connect {a} failed: {e}"),
        }
    }
    Err(last)
}

/// Validate + normalize an outbound from an API body. `existing`
/// supplies secrets the client left blank on edit.
fn validate(body: &J, existing: Option<&J>) -> Result<J, (u16, String)> {
    let err = |m: &str| (400u16, m.to_string());
    let ty = body.get("type").map(|v| v.as_str().trim()).unwrap_or("");
    if !TYPES.contains(&ty) {
        return Err(err("type must be direct|socks|http|warp|tor|psiphon|firefox|wireguard"));
    }
    let name = body.get("name").map(|v| v.as_str().trim()).unwrap_or("");
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
        return Err(err("name is required (max 64 chars)"));
    }
    let keep = |k: &str| -> String {
        let v = body.get(k).map(|v| v.as_str()).unwrap_or("");
        if !v.is_empty() { return v.to_string(); }
        existing.and_then(|e| e.get(k)).map(|v| v.as_str().to_string()).unwrap_or_default()
    };
    let mut o = existing.cloned().unwrap_or_else(|| blank_outbound("", name, ty));
    o.set("name", J::s(name));
    o.set("type", J::s(ty));
    if let Some(v) = body.get("enabled") { o.set("enabled", J::Bool(v.as_bool())); }
    o.set("region", J::s(body.get("region").map(|v| v.as_str().trim()).unwrap_or("")));
    o.set("wg_config", J::s(&keep("wg_config")));
    o.set("username", J::s(body.get("username").map(|v| v.as_str()).unwrap_or("")));
    o.set("password", J::s(&keep("password")));
    let mut host = body.get("host").map(|v| v.as_str().trim()).unwrap_or("").to_string();
    let mut port = body.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    match ty {
        "direct" => { host.clear(); port = 0.0; o.set("wg_config", J::s("")); }
        "tor" => {
            if host.is_empty() { host = "127.0.0.1".into(); }
            if port == 0.0 { port = crate::exitsvc::TOR_PORT as f64; }
        }
        "psiphon" => {
            if host.is_empty() { host = "127.0.0.1".into(); }
            if port == 0.0 { port = crate::exitsvc::PSIPHON_PORT as f64; }
            let region = o.get("region").map(|v| v.as_str()).unwrap_or("");
            if !region.is_empty()
                && !(region.len() == 2 && region.chars().all(|c| c.is_ascii_alphabetic())) {
                return Err(err("psiphon region must be a 2-letter country code or empty (any)"));
            }
            o.set("region", J::s(&region.to_ascii_uppercase()));
        }
        "warp" | "wireguard" => {
            let wg = o.get("wg_config").map(|v| v.as_str()).unwrap_or("");
            if wg.is_empty() {
                return Err(err("wireguard config is required (paste the wg-quick profile, or use WARP auto-register)"));
            }
            crate::sandbox::parse_wg_config(wg).map_err(|e| (400u16, e))?;
        }
        "firefox" => {
            // WireGuard import OR a local Mozilla VPN SOCKS adapter.
            let wg = o.get("wg_config").map(|v| v.as_str()).unwrap_or("");
            if !wg.is_empty() {
                crate::sandbox::parse_wg_config(wg).map_err(|e| (400u16, e))?;
            } else if host.is_empty() || !(1.0..=65535.0).contains(&port) {
                return Err(err("firefox needs a WireGuard config or a local SOCKS adapter host:port"));
            }
        }
        _ => { // socks | http
            if !valid_host(&host) { return Err(err("host is invalid")); }
            if !(1.0..=65535.0).contains(&port) { return Err(err("port must be 1-65535")); }
        }
    }
    if !host.is_empty() && !valid_host(&host) { return Err(err("host is invalid")); }
    o.set("host", J::s(&host));
    o.set("port", J::Num(port));
    Ok(o)
}

/// Refresh health after create/edit: probe TCP exits, mark
/// WireGuard pending-test, direct always healthy. Tor/Psiphon
/// health is set by their service ensure/test flow.
fn refresh_health(root: &Path, o: &mut J) {
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
    let name = o.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
    match ty.as_str() {
        "direct" => { o.set("healthy", J::Bool(true)); o.set("last_error", J::s("")); }
        "warp" | "wireguard" => {
            o.set("healthy", J::Bool(true));
            o.set("last_error", J::s("not exit-tested yet; run Test to verify UDP egress"));
        }
        "firefox" if !o.get("wg_config").map(|v| v.as_str()).unwrap_or("").is_empty() => {
            o.set("healthy", J::Bool(true));
            o.set("last_error", J::s("not exit-tested yet; run Test to verify"));
        }
        "tor" | "psiphon" => {
            // Service-backed: health comes from ensure+SOCKS check.
            match crate::exitsvc::ensure(root, o) {
                Ok(msg) => {
                    o.set("healthy", J::Bool(true));
                    o.set("last_error", J::s(&msg));
                }
                Err(e) => {
                    o.set("healthy", J::Bool(false));
                    o.set("last_error", J::s(&e));
                    panel_log::error(root, &ty, &format!("outbound '{name}': {e}"));
                }
            }
        }
        _ => {
            let host = o.get("host").map(|v| v.as_str()).unwrap_or("").to_string();
            let port = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
            match probe(&host, port) {
                Ok(ms) => {
                    o.set("healthy", J::Bool(true));
                    o.set("probe_ms", J::Num(ms));
                    o.set("last_error", J::s(""));
                }
                Err(e) => {
                    o.set("healthy", J::Bool(false));
                    o.set("last_error", J::s(&e));
                    panel_log::error(root, "outbound",
                        &format!("probe '{name}' {host}:{port}: {e}"));
                }
            }
        }
    }
}

pub fn api(root: &Path, method: &str, path: &str, body: &str) -> Result<String, (u16, String)> {
    let _guard = if method == "GET" { None } else { Some(OP_LOCK.lock().unwrap()) };
    let parse = |b: &str| -> Result<J, (u16, String)> {
        if b.trim().is_empty() { Ok(obj(vec![])) }
        else { parse_json(b).map_err(|e| (400u16, e)) }
    };
    match (method, path) {
        ("GET", "/api/outbounds") => Ok(status_json(root)),
        ("POST", "/api/outbounds") => {
            let j = parse(body)?;
            let mut state = load(root);
            let mut outs = list(&state);
            let id_req = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            if id_req.is_empty() {
                // create
                let mut o = validate(&j, None)?;
                if let Some(dup) = outs.iter().find(|x| dup_key(x) == dup_key(&o)) {
                    return Err((409, format!(
                        "duplicate outbound: '{}' ({}) already exists — edit it instead of adding another",
                        dup.get("name").map(|v| v.as_str()).unwrap_or(""),
                        dup.get("type").map(|v| v.as_str()).unwrap_or(""))));
                }
                let id = new_id(o.get("name").map(|v| v.as_str()).unwrap_or(""), &outs);
                o.set("id", J::s(&id));
                refresh_health(root, &mut o);
                panel_log::info(root, "outbound", &format!("created '{}' ({}) id={id} healthy={}",
                    o.get("name").map(|v| v.as_str()).unwrap_or(""),
                    o.get("type").map(|v| v.as_str()).unwrap_or(""),
                    o.get("healthy").map(|v| v.as_bool()).unwrap_or(false)));
                outs.push(o);
            } else {
                // edit
                let idx = outs.iter().position(|o|
                    o.get("id").map(|v| v.as_str()) == Some(id_req))
                    .ok_or((404u16, "no such outbound id".to_string()))?;
                if outs[idx].get("type").map(|v| v.as_str()) == Some("direct")
                    && j.get("type").map(|v| v.as_str()) != Some("direct") {
                    return Err((400, "the Direct outbound cannot change type".into()));
                }
                let mut o = validate(&j, Some(&outs[idx]))?;
                o.set("id", J::s(id_req));
                if let Some(dup) = outs.iter().enumerate()
                    .find(|(i, x)| *i != idx && dup_key(x) == dup_key(&o))
                    .map(|(_, x)| x) {
                    return Err((409, format!(
                        "duplicate outbound: '{}' ({}) already exists",
                        dup.get("name").map(|v| v.as_str()).unwrap_or(""),
                        dup.get("type").map(|v| v.as_str()).unwrap_or(""))));
                }
                refresh_health(root, &mut o);
                panel_log::info(root, "outbound", &format!("edited '{}' id={id_req}",
                    o.get("name").map(|v| v.as_str()).unwrap_or("")));
                outs[idx] = o;
            }
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            Ok(status_json(root))
        }
        ("POST", "/api/outbounds/delete") => {
            let j = parse(body)?;
            let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            if id == "direct" { return Err((400, "Direct cannot be deleted".into())); }
            let mut state = load(root);
            let mut outs = list(&state);
            let before = outs.len();
            outs.retain(|o| o.get("id").map(|v| v.as_str()) != Some(id));
            if outs.len() == before { return Err((404, "no such outbound id".into())); }
            if active_id(&state) == id { state.set("active_id", J::s("direct")); }
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            panel_log::info(root, "outbound", &format!("deleted id={id}"));
            Ok(status_json(root))
        }
        ("POST", "/api/outbounds/toggle") => {
            let j = parse(body)?;
            let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            let mut state = load(root);
            let mut outs = list(&state);
            let idx = outs.iter().position(|o| o.get("id").map(|v| v.as_str()) == Some(id))
                .ok_or((404u16, "no such outbound id".to_string()))?;
            let en = j.get("enabled").map(|v| v.as_bool())
                .unwrap_or(!outs[idx].get("enabled").map(|v| v.as_bool()).unwrap_or(false));
            outs[idx].set("enabled", J::Bool(en));
            if en { refresh_health(root, &mut outs[idx]); }
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            panel_log::info(root, "outbound", &format!("id={id} enabled={en}"));
            Ok(status_json(root))
        }
        ("POST", "/api/outbounds/activate") => {
            let j = parse(body)?;
            let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            let mut state = load(root);
            let mut outs = list(&state);
            let idx = outs.iter().position(|o| o.get("id").map(|v| v.as_str()) == Some(id))
                .ok_or((404u16, "no such outbound id".to_string()))?;
            outs[idx].set("enabled", J::Bool(true));
            refresh_health(root, &mut outs[idx]);
            let healthy = usable(&outs[idx]);
            let last_error = outs[idx].get("last_error")
                .map(|v| v.as_str().to_string()).unwrap_or_default();
            state.set("outbounds", J::Arr(outs));
            state.set("active_id", J::s(id));
            save(root, &state);
            if healthy {
                panel_log::info(root, "outbound", &format!("activated id={id}"));
                Ok(status_json(root))
            } else {
                // Activated but unhealthy: routing fails closed to
                // block (never silent direct) and the error is real.
                let msg = format!("outbound '{id}' activated but unhealthy: {last_error} — traffic is BLOCKED (fail-closed) until it recovers or you activate another outbound");
                panel_log::error(root, "outbound", &msg);
                Err((502, msg))
            }
        }
        ("POST", "/api/outbounds/tor-newnym") => {
            let msg = crate::exitsvc::tor_new_identity(root)
                .map_err(|e| (502u16, e))?;
            panel_log::info(root, "outbound", &msg);
            Ok(status_json(root))
        }
        ("POST", "/api/outbounds/test") => {
            let j = parse(body)?;
            let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
            test_one(root, id)
        }
        ("POST", "/api/outbounds/warp-register") => {
            let j = parse(body)?;
            let name = j.get("name").map(|v| v.as_str().trim()).unwrap_or("WARP");
            let profile = crate::bridge::warp_register_profile()
                .map_err(|e| { panel_log::error(root, "outbound",
                    &format!("WARP auto-register failed: {e}")); (502u16, e) })?;
            let mut state = load(root);
            let mut outs = list(&state);
            let id = new_id(name, &outs);
            let mut o = blank_outbound(&id, name, "warp");
            o.set("wg_config", J::s(&profile));
            o.set("healthy", J::Bool(true));
            o.set("last_error", J::s("registered; run Test to verify UDP egress"));
            outs.push(o);
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            panel_log::info(root, "outbound", &format!("WARP auto-registered id={id}"));
            Ok(status_json(root))
        }
        _ => Err((404, "unknown outbounds endpoint".into())),
    }
}

/// Real exit test for one outbound; persists exit ip/country/error.
pub fn test_one(root: &Path, id: &str) -> Result<String, (u16, String)> {
    let mut state = load(root);
    let mut outs = list(&state);
    let idx = outs.iter().position(|o| o.get("id").map(|v| v.as_str()) == Some(id))
        .ok_or((404u16, "no such outbound id".to_string()))?;
    let ty = outs[idx].get("type").map(|v| v.as_str()).unwrap_or("").to_string();
    let name = outs[idx].get("name").map(|v| v.as_str()).unwrap_or("").to_string();
    // Service-backed exits must be running before the exit test.
    if ty == "tor" || ty == "psiphon" {
        if let Err(e) = crate::exitsvc::ensure(root, &outs[idx]) {
            outs[idx].set("healthy", J::Bool(false));
            outs[idx].set("last_error", J::s(&e));
            outs[idx].set("last_test_at", J::Num(now_s() as f64));
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            panel_log::error(root, &ty, &format!("test '{name}': {e}"));
            return Err((502, e));
        }
    }
    let outbound = crate::sandbox::outbound_json(&outs[idx])
        .map_err(|e| (400u16, e))?;
    let result = crate::sandbox::test_outbound(root, &outbound);
    outs[idx].set("last_test_at", J::Num(now_s() as f64));
    match result {
        Ok(info) => {
            outs[idx].set("healthy", J::Bool(true));
            let note = info.get("note").map(|v| v.as_str()).unwrap_or("");
            outs[idx].set("last_error", J::s(note));
            for k in ["exit_ip", "exit_country", "isp"] {
                if let Some(v) = info.get(k) {
                    if !v.as_str().is_empty() { outs[idx].set(k, v.clone()); }
                }
            }
            panel_log::info(root, "outbound", &format!("test '{name}' ok exit={} {}",
                info.get("exit_ip").map(|v| v.as_str()).unwrap_or(""),
                info.get("exit_country").map(|v| v.as_str()).unwrap_or("")));
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            Ok(status_json(root))
        }
        Err(e) => {
            outs[idx].set("healthy", J::Bool(false));
            outs[idx].set("last_error", J::s(&e));
            state.set("outbounds", J::Arr(outs));
            save(root, &state);
            panel_log::error(root, "outbound", &format!("test '{name}' failed: {e}"));
            Err((502, e))
        }
    }
}

// ---------------- subscription settings + links ----------------

pub fn sub_settings(root: &Path) -> J {
    let mut s = obj(vec![
        ("host", J::s("")), ("port", J::Num(0.0)),
        ("sni", J::s("")), ("fingerprint", J::s("chrome")),
        ("flow", J::s("xtls-rprx-vision")),
        ("remark_template", J::s("Grandgetta-{user}")),
        ("format", J::s("base64")),
        ("default_outbound_id", J::s("")),
    ]);
    if let Some(saved) = read_json(&sub_path(root)) {
        if let J::Obj(m) = saved {
            for (k, v) in m { s.set(&k, v); }
        }
    }
    s
}

pub fn sub_settings_api(root: &Path, method: &str, body: &str)
    -> Result<String, (u16, String)> {
    if method == "GET" {
        let mut s = sub_settings(root);
        s.set("ok", J::Bool(true));
        // Effective values the links will actually use.
        let eff = effective_params(root);
        s.set("effective_host", J::s(&eff.host));
        s.set("effective_port", J::Num(eff.port as f64));
        s.set("effective_sni", J::s(&eff.sni));
        return Ok(s.render());
    }
    let j = parse_json(body).map_err(|e| (400u16, e))?;
    let mut s = sub_settings(root);
    let err = |m: &str| (400u16, m.to_string());
    if let Some(v) = j.get("host") {
        let h = v.as_str().trim();
        if !h.is_empty() && !valid_host(h) { return Err(err("host is invalid")); }
        s.set("host", J::s(h));
    }
    if let Some(v) = j.get("port") {
        let p = v.as_f64();
        if p != 0.0 && !(1.0..=65535.0).contains(&p) { return Err(err("port must be 1-65535 or 0 (auto)")); }
        s.set("port", J::Num(p));
    }
    if let Some(v) = j.get("sni") {
        let sni = v.as_str().trim();
        if !sni.is_empty() && !valid_host(sni) { return Err(err("sni is invalid")); }
        s.set("sni", J::s(sni));
    }
    if let Some(v) = j.get("fingerprint") {
        let fp = v.as_str().trim();
        if !["chrome", "firefox", "safari", "ios", "android", "edge", "random", ""].contains(&fp) {
            return Err(err("fingerprint must be chrome|firefox|safari|ios|android|edge|random"));
        }
        s.set("fingerprint", J::s(if fp.is_empty() { "chrome" } else { fp }));
    }
    if let Some(v) = j.get("flow") {
        let flow = v.as_str().trim();
        if !["xtls-rprx-vision", ""].contains(&flow) {
            return Err(err("flow must be xtls-rprx-vision or empty"));
        }
        s.set("flow", J::s(flow));
    }
    if let Some(v) = j.get("remark_template") {
        let t = v.as_str().trim();
        if t.is_empty() || t.chars().count() > 80 || t.chars().any(|c| c.is_control()) {
            return Err(err("remark_template required (max 80 chars); placeholders {user} {outbound}"));
        }
        s.set("remark_template", J::s(t));
    }
    if let Some(v) = j.get("format") {
        let f = v.as_str().trim();
        if !["base64", "plain", "singbox", "clash"].contains(&f) {
            return Err(err("format must be base64|plain|singbox|clash"));
        }
        s.set("format", J::s(f));
    }
    if let Some(v) = j.get("default_outbound_id") {
        s.set("default_outbound_id", J::s(v.as_str().trim()));
    }
    write_secret_file(&sub_path(root), &s.render()).map_err(|e| (500u16, e))?;
    panel_log::info(root, "sub", "subscription settings updated");
    sub_settings_api(root, "GET", "")
}

pub struct Params {
    pub host: String, pub port: u16, pub sni: String,
    pub public_key: String, pub short_id: String,
    pub fingerprint: String, pub flow: String, pub remark_template: String,
}

/// Reality params for links: sub settings override installer
/// reality.json / env. Empty host/port means unknown (no link).
pub fn effective_params(root: &Path) -> Params {
    let s = sub_settings(root);
    let r = read_json(&panel_log::base_dir(root).join("etc/reality.json"))
        .unwrap_or_else(|| obj(vec![]));
    let host = {
        let v = s.get("host").map(|v| v.as_str()).unwrap_or("");
        if !v.is_empty() { v.to_string() }
        else if let Ok(v) = std::env::var("GAK_PUBLIC_HOST") {
            if !v.is_empty() { v } else { r.get("host").map(|v| v.as_str()).unwrap_or("").into() }
        } else { r.get("host").map(|v| v.as_str()).unwrap_or("").into() }
    };
    let port = {
        let v = s.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
        if v > 0.0 { v as u16 }
        else if let Ok(v) = std::env::var("GAK_ENGINE_PORT") {
            v.parse().unwrap_or_else(|_| r.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16)
        } else { r.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16 }
    };
    let sni = {
        let v = s.get("sni").map(|v| v.as_str()).unwrap_or("");
        if !v.is_empty() { v.to_string() }
        else { r.get("sni").map(|v| v.as_str()).unwrap_or("www.microsoft.com").into() }
    };
    Params {
        host, port, sni,
        public_key: r.get("public_key").map(|v| v.as_str()).unwrap_or("").into(),
        short_id: r.get("short_id").map(|v| v.as_str()).unwrap_or("").into(),
        fingerprint: s.get("fingerprint").map(|v| v.as_str()).unwrap_or("chrome").into(),
        flow: s.get("flow").map(|v| v.as_str()).unwrap_or("xtls-rprx-vision").into(),
        remark_template: s.get("remark_template")
            .map(|v| v.as_str()).unwrap_or("Grandgetta-{user}").into(),
    }
}

/// Deterministic per-outbound alias UUID for a user, so a sub can
/// carry one link per outbound and the server routes by auth_user.
pub fn alias_uuid(user_uuid: &str, outbound_id: &str) -> String {
    let h = crate::crypto::sha256_hex(format!("{user_uuid}|{outbound_id}").as_bytes());
    format!("{}-{}-4{}-8{}-{}", &h[0..8], &h[8..12], &h[13..16], &h[17..20], &h[20..32])
}
pub fn alias_name(user_name: &str, outbound: &J) -> String {
    // By unique outbound id, not display name: two outbounds both
    // named "warp" must not produce the same auth_user identity.
    format!("{}@{}", user_name,
            outbound.get("id").map(|v| v.as_str()).unwrap_or("out"))
}

pub struct UserLink {
    pub outbound_id: String,
    pub inbound_name: String, // auth_user identity in sing-box
    pub uuid: String,
    pub remark: String,
    pub link: String,
}

fn remark_for(template: &str, user: &str, outbound_name: &str) -> String {
    let r = template.replace("{user}", user).replace("{outbound}", outbound_name);
    r.chars().map(|c| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '-' }).collect()
}

fn vless_link(p: &Params, uuid: &str, remark: &str) -> String {
    let flow = if p.flow.is_empty() { String::new() }
        else { format!("&flow={}", p.flow) };
    format!("vless://{uuid}@{}:{}?encryption=none{flow}&security=reality&sni={}&fp={}&pbk={}&sid={}&type=tcp#{remark}",
            p.host, p.port, p.sni, p.fingerprint, p.public_key, p.short_id)
}

/// All links for a user: main link (assigned or active outbound)
/// plus one alias link per extra outbound in user.sub_outbounds.
/// Empty when Reality params are unknown.
pub fn user_links(root: &Path, user: &J) -> Vec<UserLink> {
    let p = effective_params(root);
    let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("");
    let name = user.get("name").map(|v| v.as_str()).unwrap_or("user");
    if uuid.is_empty() || p.host.is_empty() || p.port == 0 || p.public_key.is_empty() {
        return Vec::new();
    }
    let state = load(root);
    let outs = list(&state);
    let main_id = {
        let assigned = user.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
        if !assigned.is_empty() && find(&outs, assigned).is_some() {
            assigned.to_string()
        } else { active_id(&state) }
    };
    let main_name = find(&outs, &main_id)
        .map(|o| o.get("name").map(|v| v.as_str()).unwrap_or("Direct").to_string())
        .unwrap_or_else(|| "Direct".into());
    let mut links = vec![UserLink {
        outbound_id: main_id.clone(),
        inbound_name: name.to_string(),
        uuid: uuid.to_string(),
        remark: remark_for(&p.remark_template, name, &main_name),
        link: String::new(),
    }];
    let extra: Vec<String> = user.get("sub_outbounds")
        .map(|v| v.as_arr().iter().map(|x| x.as_str().to_string()).collect())
        .unwrap_or_default();
    for id in extra {
        if id == main_id { continue; }
        let Some(o) = find(&outs, &id) else { continue };
        links.push(UserLink {
            outbound_id: id.clone(),
            inbound_name: alias_name(name, o),
            uuid: alias_uuid(uuid, &id),
            remark: remark_for(&p.remark_template, name,
                               o.get("name").map(|v| v.as_str()).unwrap_or("")),
            link: String::new(),
        });
    }
    let multi = links.len() > 1;
    for l in links.iter_mut() {
        // Multi-link subs need distinguishable remarks.
        if multi && !p.remark_template.contains("{outbound}") {
            let oname = find(&outs, &l.outbound_id)
                .map(|o| o.get("name").map(|v| v.as_str()).unwrap_or("").to_string())
                .unwrap_or_default();
            l.remark = format!("{}-{}", l.remark,
                oname.chars().map(|c| if c.is_alphanumeric() || "-_.".contains(c) { c } else { '-' })
                    .collect::<String>());
        }
        l.link = vless_link(&p, &l.uuid, &l.remark);
    }
    links
}

/// Subscription body in the requested format (settings default).
pub fn sub_body(root: &Path, user: &J, format: &str) -> Option<String> {
    let links = user_links(root, user);
    if links.is_empty() { return None; }
    let fmt = if format.is_empty() {
        sub_settings(root).get("format").map(|v| v.as_str()).unwrap_or("base64").to_string()
    } else { format.to_string() };
    let p = effective_params(root);
    Some(match fmt.as_str() {
        "plain" => links.iter().map(|l| l.link.clone()).collect::<Vec<_>>().join("\n") + "\n",
        "singbox" => {
            let outs: Vec<J> = links.iter().map(|l| {
                let mut o = obj(vec![
                    ("type", J::s("vless")), ("tag", J::s(&l.remark)),
                    ("server", J::s(&p.host)), ("server_port", J::Num(p.port as f64)),
                    ("uuid", J::s(&l.uuid)),
                    ("tls", obj(vec![
                        ("enabled", J::Bool(true)),
                        ("server_name", J::s(&p.sni)),
                        ("utls", obj(vec![("enabled", J::Bool(true)),
                                          ("fingerprint", J::s(&p.fingerprint))])),
                        ("reality", obj(vec![("enabled", J::Bool(true)),
                                             ("public_key", J::s(&p.public_key)),
                                             ("short_id", J::s(&p.short_id))])),
                    ])),
                ]);
                if !p.flow.is_empty() { o.set("flow", J::s(&p.flow)); }
                o
            }).collect();
            obj(vec![
                ("log", obj(vec![("level", J::s("warn"))])),
                ("inbounds", J::Arr(vec![obj(vec![
                    ("type", J::s("mixed")), ("tag", J::s("mixed-in")),
                    ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(2080.0)),
                ])])),
                ("outbounds", J::Arr(outs)),
            ]).render()
        }
        "clash" => {
            let mut y = String::from("mixed-port: 7890\nmode: rule\nproxies:\n");
            for l in &links {
                y += &format!(
                    "  - name: \"{}\"\n    type: vless\n    server: {}\n    port: {}\n    uuid: {}\n    network: tcp\n    tls: true\n    udp: true\n    flow: {}\n    servername: {}\n    client-fingerprint: {}\n    reality-opts:\n      public-key: {}\n      short-id: \"{}\"\n",
                    l.remark, p.host, p.port, l.uuid,
                    if p.flow.is_empty() { "xtls-rprx-vision" } else { &p.flow },
                    p.sni, p.fingerprint, p.public_key, p.short_id);
            }
            y += "proxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n";
            for l in &links { y += &format!("      - \"{}\"\n", l.remark); }
            y += "rules:\n  - MATCH,PROXY\n";
            y
        }
        _ => crate::crypto::b64(
            (links.iter().map(|l| l.link.clone()).collect::<Vec<_>>().join("\n") + "\n")
                .as_bytes()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("gg-out-test-{}-{tag}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        root
    }

    #[test]
    fn migration_from_bridge_and_proxy() {
        let root = tmp_root("mig");
        std::fs::create_dir_all(root.join("bridge")).unwrap();
        std::fs::create_dir_all(root.join("proxy")).unwrap();
        std::fs::write(root.join("bridge/state.json"),
            r#"{"enabled":true,"active_label":"tor1","exits":[{"kind":"tor","label":"tor1","host":"127.0.0.1","port":19050,"enabled":true,"healthy":true},{"kind":"socks5","label":"my socks","host":"p.example.com","port":1080,"enabled":true,"healthy":false,"username":"u","password":"pw"}]}"#).unwrap();
        std::fs::write(root.join("proxy/state.json"),
            r#"{"enabled":true,"protocol":"http","host":"h.example.com","port":8080}"#).unwrap();
        let state = load(&root);
        let outs = list(&state);
        assert_eq!(outs.len(), 4); // direct + tor + socks + proxy
        assert_eq!(active_id(&state), "tor1");
        assert!(find(&outs, "my-socks").is_some());
        assert_eq!(find(&outs, "panel-proxy").unwrap()
            .get("type").unwrap().as_str(), "http");
        // secrets masked in status
        let status = status_json(&root);
        assert!(!status.contains("\"pw\""), "{status}");
        assert!(status.contains("\"has_password\":true"));
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn crud_and_activate_fail_closed() {
        let root = tmp_root("crud");
        // unreachable socks -> created unhealthy with real error
        let out = api(&root, "POST", "/api/outbounds",
            r#"{"name":"bad socks","type":"socks","host":"127.0.0.1","port":9}"#).unwrap();
        assert!(out.contains("\"id\":\"bad-socks\""), "{out}");
        assert!(out.contains("\"healthy\":false"), "{out}");
        // activate unhealthy -> error, but active_id set (fail-closed)
        let e = api(&root, "POST", "/api/outbounds/activate",
            r#"{"id":"bad-socks"}"#).unwrap_err();
        assert!(e.1.contains("BLOCKED"), "{}", e.1);
        assert_eq!(active_id(&load(&root)), "bad-socks");
        // edit to direct-type change of Direct is rejected; delete works
        assert!(api(&root, "POST", "/api/outbounds/delete", r#"{"id":"direct"}"#).is_err());
        api(&root, "POST", "/api/outbounds/delete", r#"{"id":"bad-socks"}"#).unwrap();
        assert_eq!(active_id(&load(&root)), "direct");
        // psiphon region validation
        assert!(api(&root, "POST", "/api/outbounds",
            r#"{"name":"psi","type":"psiphon","region":"USA"}"#).is_err());
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn dedupe_removes_duplicates_and_placeholder() {
        // Mahdi's live state: warp placeholder + real warp,
        // psiphon x2 (DE + any), panel proxy active, tor healthy.
        let mk = |id: &str, name: &str, ty: &str, host: &str, port: f64,
                  healthy: bool, wg: &str, region: &str| {
            let mut o = blank_outbound(id, name, ty);
            o.set("host", J::s(host));
            o.set("port", J::Num(port));
            o.set("healthy", J::Bool(healthy));
            o.set("wg_config", J::s(wg));
            o.set("region", J::s(region));
            o
        };
        let state = obj(vec![
            ("active_id", J::s("panel-proxy")),
            ("outbounds", J::Arr(vec![
                mk("direct", "Direct", "direct", "", 0.0, true, "", ""),
                mk("warp", "warp", "warp", "127.0.0.1", 1080.0, false, "", ""),
                mk("panel-proxy", "Panel proxy", "socks", "p.example.com", 1080.0, true, "", ""),
                mk("warp-2", "warp", "warp", "", 0.0, false, "[Interface] x", ""),
                mk("tor", "tor", "tor", "127.0.0.1", 19050.0, true, "", ""),
                mk("ph", "ph", "psiphon", "127.0.0.1", 19081.0, false, "", "DE"),
                mk("ps", "ps", "psiphon", "127.0.0.1", 19081.0, false, "", ""),
            ])),
        ]);
        let (deduped, remap) = dedupe_state(state);
        let ids: Vec<String> = list(&deduped).iter()
            .map(|o| o.get("id").unwrap().as_str().to_string()).collect();
        assert_eq!(ids, vec!["direct", "panel-proxy", "warp-2", "tor", "ph"]);
        assert_eq!(active_id(&deduped), "panel-proxy");
        assert!(remap.contains(&("warp".into(), "warp-2".into())));
        assert!(remap.contains(&("ps".into(), "ph".into())));
        // alias identity by id: same display name, different ids
        let a = mk("warp-2", "warp", "warp", "", 0.0, false, "x", "");
        let b = mk("warp-3", "warp", "warp", "", 0.0, false, "y", "");
        assert_ne!(alias_name("eli", &a), alias_name("eli", &b));
    }

    #[test]
    fn duplicate_create_rejected() {
        let root = tmp_root("dup");
        // Pre-seed a tor outbound (creating one would run ensure).
        let mut tor = blank_outbound("tor", "tor", "tor");
        tor.set("host", J::s("127.0.0.1"));
        tor.set("port", J::Num(19050.0));
        let mut state = default_state();
        let mut outs = list(&state);
        outs.push(tor);
        state.set("outbounds", J::Arr(outs));
        save(&root, &state);
        let e = api(&root, "POST", "/api/outbounds",
            r#"{"name":"tor2","type":"tor"}"#).unwrap_err();
        assert_eq!(e.0, 409);
        assert!(e.1.contains("duplicate"), "{}", e.1);
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn sub_links_custom_settings_and_aliases() {
        let root = tmp_root("sub");
        let base = panel_log::base_dir(&root);
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/reality.json"),
            r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab12"}"#).unwrap();
        api(&root, "POST", "/api/outbounds",
            r#"{"name":"WARP DE","type":"warp","wg_config":"[Interface]\nPrivateKey = P=\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = Q=\nEndpoint = engage.cloudflareclient.com:2408\n"}"#).unwrap();
        sub_settings_api(&root, "POST",
            r#"{"host":"cdn.example.com","port":443,"sni":"www.apple.com","fingerprint":"firefox","remark_template":"GG-{user}-{outbound}","format":"plain"}"#).unwrap();
        let user = obj(vec![
            ("name", J::s("ali")),
            ("uuid", J::s("bbbbbbbb-2222-4222-8222-222222222222")),
            ("sub_outbounds", J::Arr(vec![J::s("warp-de")])),
        ]);
        let links = user_links(&root, &user);
        assert_eq!(links.len(), 2);
        assert!(links[0].link.contains("@cdn.example.com:443"), "{}", links[0].link);
        assert!(links[0].link.contains("sni=www.apple.com"));
        assert!(links[0].link.contains("fp=firefox"));
        assert!(links[0].link.contains("#GG-ali-Direct"), "{}", links[0].link);
        assert_eq!(links[1].inbound_name, "ali@warp-de");
        assert_ne!(links[1].uuid, links[0].uuid);
        assert_eq!(links[1].uuid, alias_uuid("bbbbbbbb-2222-4222-8222-222222222222", "warp-de"));
        let plain = sub_body(&root, &user, "").unwrap();
        assert_eq!(plain.lines().count(), 2);
        let b64 = sub_body(&root, &user, "base64").unwrap();
        assert!(!b64.contains("vless://"));
        let sb = sub_body(&root, &user, "singbox").unwrap();
        assert!(sb.contains("\"reality\"") && sb.contains("cdn.example.com"));
        let clash = sub_body(&root, &user, "clash").unwrap();
        assert!(clash.contains("reality-opts") && clash.contains("GG-ali-WARP-DE"));
        std::env::remove_var("GAK_HOME");
    }
}
