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
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::helpers::{obj, parse_json, percent_encode, write_secret_file,
                    yaml_dquote, J};
use crate::panel_log;

static OP_LOCK: Mutex<()> = Mutex::new(());
/// Tor/Psiphon ensure threads in flight, by outbound id: autostart,
/// self-heal, create/edit must never spawn duplicates.
static ENSURE_INFLIGHT: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Self-heal backoff per outbound id: (last attempt unix, failures).
static ENSURE_BACKOFF: Mutex<Vec<(String, u64, u32)>> = Mutex::new(Vec::new());

pub const TYPES: [&str; 15] = ["direct", "socks", "http", "warp", "tor",
                              "psiphon", "firefox", "wireguard", "vless",
                              "vmess", "trojan", "shadowsocks",
                              "hysteria2", "tuic", "anytls"];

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
 out.trim_matches('-').chars().take(40).collect::<String>()
     .trim_matches('-').to_string()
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
        ("wg_config", J::s("")), ("profiles", J::Arr(Vec::new())),
        ("region", J::s("")),
        // VLESS outbound fields (uuid masked in public rows).
        ("uuid", J::s("")), ("flow", J::s("")),
        ("security", J::s("")), ("sni", J::s("")),
        ("fingerprint", J::s("")), ("public_key", J::s("")),
        ("short_id", J::s("")), ("transport", J::s("")),
        ("path", J::s("")), ("service_name", J::s("")),
        ("ws_host", J::s("")),
        // v1.6.0 proxy outbound fields (panel flat record shape;
        // `server` mirrors `host` = server address, `ws_host` is
        // the Host header). Secrets masked in public rows.
        ("server", J::s("")), ("method", J::s("")),
        ("cipher", J::s("")), ("alter_id", J::Num(0.0)),
        ("encryption", J::s("")), ("packet_encoding", J::s("")),
        ("alpn", J::s("")), ("allow_insecure", J::Bool(false)),
        ("pin_sha256", J::s("")), ("obfs", J::s("")),
        ("obfs_password", J::s("")), ("up_mbps", J::Num(0.0)),
        ("down_mbps", J::Num(0.0)), ("congestion_control", J::s("")),
        ("udp_relay_mode", J::s("")), ("disable_sni", J::Bool(false)),
        ("reduce_rtt", J::Bool(false)), ("extra", obj(vec![])),
        ("control_port", J::Num(0.0)),
        ("internal_port", J::Num(0.0)),
        // Xray helper SOCKS port (encryption/xhttp outbounds).
        ("xray_port", J::Num(0.0)),
        ("sleep_after_minutes", J::Num(match ty {
            "psiphon" => 10.0, "tor" => 30.0, _ => 0.0 })),
        ("sleep_state", J::s("awake")),
        ("last_slept_at", J::Num(0.0)), ("last_woke_at", J::Num(0.0)),
        ("wake_count", J::Num(0.0)), ("last_activity_at", J::Num(0.0)),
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

/// Identity key for duplicate detection. Tor/Psiphon are
/// multi-instance (own process/port/data dir per outbound), so
/// duplicates are exact only: same type + same exit
/// country/region. Tor-DE + Tor-NL + Psiphon-DE + Psiphon-US
/// coexist; a second Tor-DE is a duplicate. WireGuard types key
/// on the profile; a warp entry with no profile is a dead legacy
/// placeholder (127.0.0.1:1080) and keys as such.
/// WireGuard profiles of a record: explicit `profiles` array, or
/// the legacy single `wg_config` as one profile. (name, config)
pub fn profiles(o: &J) -> Vec<(String, String)> {
    let arr = o.get("profiles").map(|v| v.as_arr()).unwrap_or(&[]);
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, p) in arr.iter().enumerate() {
        let cfg = p.get("wg_config").map(|v| v.as_str()).unwrap_or("");
        if cfg.trim().is_empty() { continue; }
        let name = p.get("name").map(|v| v.as_str().trim()).unwrap_or("");
        out.push((if name.is_empty() { format!("profile-{}", i + 1) }
                  else { name.to_string() }, cfg.to_string()));
    }
    if out.is_empty() {
        let wg = o.get("wg_config").map(|v| v.as_str()).unwrap_or("");
        if !wg.trim().is_empty() {
            let name = o.get("name").map(|v| v.as_str().trim()).unwrap_or("");
            out.push((if name.is_empty() { "profile-1".into() }
                      else { name.to_string() }, wg.to_string()));
        }
    }
    out
}

pub fn dup_key(o: &J) -> String {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 let host = o.get("host").map(|v| v.as_str()).unwrap_or("");
 let port = o.get("port").map(|v| v.as_f64() as u64).unwrap_or(0);
 let profs = profiles(o);
 match ty {
        "direct" => "direct".into(),
        "tor" | "psiphon" => format!("{ty}:{}", o.get("region")
            .map(|v| v.as_str().to_ascii_uppercase()).unwrap_or_default()),
        "warp" | "wireguard" | "firefox" if !profs.is_empty() =>
 format!("wg:{}", crate::crypto::sha256_hex(
     profs.iter().map(|(_, c)| c.as_str()).collect::<Vec<_>>()
         .join("\n---\n").as_bytes())),
        "warp" => "warp-placeholder".into(),
        "vless" | "vmess" | "trojan" | "shadowsocks" | "hysteria2"
        | "tuic" | "anytls" => format!("{ty}:{host}:{port}:{}",
            crate::crypto::sha256_hex(format!("{}:{}:{}:{}:{}",
                o.get("uuid").map(|v| v.as_str()).unwrap_or(""),
                o.get("password").map(|v| v.as_str()).unwrap_or(""),
                o.get("method").map(|v| v.as_str()).unwrap_or(""),
                o.get("transport").map(|v| v.as_str()).unwrap_or(""),
                o.get("encryption").map(|v| v.as_str()).unwrap_or(""))
                .as_bytes())),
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

/// Allocate loopback ports for Tor/Psiphon instances. Existing
/// valid unique ports are kept (legacy tor 19050/control 19051,
/// psiphon 19081 stay put on upgrade); collisions/missing ports
/// get the lowest free slot in the instance pools. Persisted on
/// the outbound records; deleting an outbound frees its ports.
/// Returns true when anything changed.
pub fn assign_instance_ports(outs: &mut [J]) -> bool {
 let mut used: Vec<u16> = Vec::new();
 for o in outs.iter() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 if ty == "tor" || ty == "psiphon" { continue; }
 let port = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
 if port > 0 { used.push(port); }
    }
 let mut changed = false;
    // First pass: keep valid unique existing ports.
 let mut keep = vec![false; outs.len()];
 for (i, o) in outs.iter().enumerate() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 if ty != "tor" && ty != "psiphon" { continue; }
 let port = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
 if port > 0 && !used.contains(&port) {
 used.push(port);
 keep[i] = true;
        }
    }
 for (i, o) in outs.iter_mut().enumerate() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
 if ty != "tor" && ty != "psiphon" { continue; }
 if !keep[i] {
 let pool: Vec<u16> = if ty == "tor" {
 std::iter::once(crate::exitsvc::TOR_PORT)
                    .chain(19210..19400).collect()
            } else {
 std::iter::once(crate::exitsvc::PSIPHON_PORT)
                    .chain(19310..19500).collect()
            };
 let port = pool.into_iter().find(|p| !used.contains(p))
                .unwrap_or(0);
 used.push(port);
 o.set("port", J::Num(port as f64));
 changed = true;
        }
 o.set("host", J::s("127.0.0.1"));
 if ty == "tor" {
 let port = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
 let control = o.get("control_port").map(|v| v.as_f64() as u16)
                .unwrap_or(0);
 if control == 0 || used.contains(&control) {
 let want = if port == crate::exitsvc::TOR_PORT {
 crate::exitsvc::TOR_CONTROL_PORT
                } else { port.saturating_add(1000) };
 let mut c = want;
 while c > 0 && used.contains(&c) { c = c.saturating_add(1); }
 o.set("control_port", J::Num(c as f64));
 used.push(c);
 changed = true;
            } else {
 used.push(control);
            }
        }
    }
    // Internal process ports behind the wake proxy (stable `port`
    // stays sing-box-facing) + sleep defaults for old records.
 for o in outs.iter_mut() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
 if ty != "tor" && ty != "psiphon" { continue; }
 let stable = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
 let internal = o.get("internal_port").map(|v| v.as_f64() as u16).unwrap_or(0);
 if internal == 0 || internal == stable || used.contains(&internal) {
 let pool: Vec<u16> = if ty == "tor" { (19610..19800).collect() }
                else { (19710..19900).collect() };
 let port = pool.into_iter().find(|p| !used.contains(p)).unwrap_or(0);
 used.push(port);
 o.set("internal_port", J::Num(port as f64));
 changed = true;
        } else {
 used.push(internal);
        }
 if o.get("sleep_after_minutes").is_none() {
 o.set("sleep_after_minutes",
 J::Num(if ty == "psiphon" { 10.0 } else { 30.0 }));
 changed = true;
        }
 if o.get("sleep_state").is_none() {
 o.set("sleep_state", J::s("awake"));
 changed = true;
        }
 for k in ["last_slept_at", "last_woke_at", "wake_count",
                  "last_activity_at"] {
 if o.get(k).is_none() { o.set(k, J::Num(0.0)); changed = true; }
        }
    }
    // AWG profile helper SOCKS ports (awg_ports, aligned with
    // profiles; 0 = plain WG profile). Existing valid unique
    // ports are kept so sing-box config + helper stay put.
 for o in outs.iter_mut() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 if !matches!(ty, "warp" | "wireguard" | "firefox") { continue; }
 let profs = profiles(o);
 let existing: Vec<u16> = o.get("awg_ports").map(|v| v.as_arr())
            .map(|a| a.iter().map(|x| x.as_f64() as u16).collect())
            .unwrap_or_default();
 let mut ports: Vec<u16> = Vec::new();
 for (i, (_, cfg)) in profs.iter().enumerate() {
 if !crate::sandbox::wg_is_awg(cfg) { ports.push(0); continue; }
 let cur = existing.get(i).copied().unwrap_or(0);
 if cur > 0 && !used.contains(&cur) {
 used.push(cur); ports.push(cur);
            } else {
 let port = (crate::awg::AWG_PORT_BASE..crate::awg::AWG_PORT_BASE + 400)
                    .find(|p| !used.contains(p)).unwrap_or(0);
 used.push(port); ports.push(port);
            }
        }
 if ports != existing {
 o.set("awg_ports", J::Arr(ports.iter()
                .map(|p| J::Num(*p as f64)).collect()));
 changed = true;
        }
    }
    // Xray helper SOCKS ports (encryption/xhttp outbounds).
    // Existing valid unique ports are kept; records that no
    // longer need the helper release theirs.
 for o in outs.iter_mut() {
 if crate::xray::needs_xray(o) {
 let cur = o.get("xray_port").map(|v| v.as_f64() as u16)
                .unwrap_or(0);
 if cur > 0 && !used.contains(&cur) {
 used.push(cur);
            } else {
 let port = (crate::xray::XRAY_PORT_BASE
                    ..crate::xray::XRAY_PORT_BASE + 400)
                    .find(|p| !used.contains(p)).unwrap_or(0);
 used.push(port);
 o.set("xray_port", J::Num(port as f64));
 changed = true;
            }
        } else if o.get("xray_port").map(|v| v.as_f64())
            .unwrap_or(0.0) != 0.0 {
 o.set("xray_port", J::Num(0.0));
 changed = true;
        }
    }
 changed
}

pub fn sleep_after_minutes(o: &J) -> u64 {
 o.get("sleep_after_minutes").map(|v| v.as_f64().max(0.0) as u64)
        .unwrap_or(0)
}
pub fn sleep_state(o: &J) -> String {
 o.get("sleep_state").map(|v| v.as_str().to_string())
        .unwrap_or_else(|| "awake".into())
}
pub fn is_sleeping(o: &J) -> bool { sleep_state(o) == "sleeping" }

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
 let (mut deduped, remap) = dedupe_state(s);
            {
 let mut outs = list(&deduped);
 if assign_instance_ports(&mut outs) {
 deduped.set("outbounds", J::Arr(outs));
 save(root, &deduped);
 panel_log::info(root, "outbound",
                        "allocated per-instance Tor/Psiphon ports");
                }
            }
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
 let (mut state, remap) = dedupe_state(state);
 if !remap.is_empty() {
 panel_log::info(root, "outbound", &format!(
            "migration dedupe removed {} duplicate(s)", remap.len()));
    }
    {
 let mut outs = list(&state);
 assign_instance_ports(&mut outs);
 state.set("outbounds", J::Arr(outs));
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
 if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
 return false;
    }
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
 if ty == "direct" || o.get("healthy").map(|v| v.as_bool()).unwrap_or(false) {
 return true;
    }
    // Sleeping/waking Tor/Psiphon stay routable: sing-box points
    // at the wake proxy, which holds the connection while the
    // instance bootstraps and closes it (fail-closed) if wake
    // fails. Blocking here would prevent the wake request itself.
 matches!(ty, "tor" | "psiphon")
        && matches!(sleep_state(o).as_str(), "sleeping" | "waking")
}

fn public(o: &J, active: &str) -> J {
 let mut out = o.clone();
 let profs = profiles(o);
 let has_wg = !profs.is_empty();
 let has_pw = !out.get("password").map(|v| v.as_str()).unwrap_or("").is_empty();
 out.set("wg_config", J::s(""));
 out.set("password", J::s(""));
 out.set("profiles", J::Arr(profs.iter().map(|(n, c)| obj(vec![
     ("name", J::s(n)), ("has_wg_config", J::Bool(true)),
     ("awg", J::Bool(crate::sandbox::wg_is_awg(c)))])).collect()));
 out.set("awg_profile_count", J::Num(profs.iter()
     .filter(|(_, c)| crate::sandbox::wg_is_awg(c)).count() as f64));
 out.set("xray_helper", J::Bool(crate::xray::needs_xray(o)));
 out.set("profile_count", J::Num(profs.len() as f64));
 out.set("profile_names", J::Arr(profs.iter().map(|(n, _)| J::s(n)).collect()));
 out.set("has_wg_config", J::Bool(has_wg));
 out.set("has_password", J::Bool(has_pw));
 let has_uuid = !out.get("uuid").map(|v| v.as_str()).unwrap_or("").is_empty();
 out.set("uuid", J::s(""));
 out.set("has_uuid", J::Bool(has_uuid));
 let has_obfs_pw = !out.get("obfs_password")
     .map(|v| v.as_str()).unwrap_or("").is_empty();
 out.set("obfs_password", J::s(""));
 out.set("has_obfs_password", J::Bool(has_obfs_pw));
 // `server` mirrors the server address in `host` for the panel's
 // flat record shape (host alone is ambiguous with ws_host).
 if out.get("server").map(|v| v.as_str()).unwrap_or("").is_empty() {
     let h = out.get("host").map(|v| v.as_str()).unwrap_or("")
         .to_string();
     if !h.is_empty() { out.set("server", J::s(&h)); }
 }
 // Unknown link params ride in `extra`; mask secret-looking ones
 // in public rows (full values only via export --secrets).
 if let Some(J::Obj(m)) = out.get("extra").cloned() {
     let masked: Vec<(String, J)> = m.into_iter().map(|(k, v)| {
         let lk = k.to_ascii_lowercase();
         let secret = ["password", "passwd", "uuid", "secret",
                       "private", "psk", "token"]
             .iter().any(|s| lk.contains(s))
             && !lk.contains("public");
         if secret && !v.as_str().is_empty() {
             (k, J::s("__SAVED__"))
         } else { (k, v) }
     }).collect();
     out.set("extra", J::Obj(masked));
 }
    // Pre-validation WireGuard records (bad key paste) must read
    // as unhealthy with the fix, not a sing-box FATAL at test time.
 let ty = out.get("type").map(|v| v.as_str()).unwrap_or("");
 if matches!(ty, "warp" | "wireguard")
        || (ty == "firefox" && has_wg) {
 let bad = profs.iter().find_map(|(n, c)|
     crate::sandbox::wg_config_error(c).map(|e| format!("profile '{n}': {e}")));
 if let Some(e) = bad {
 out.set("healthy", J::Bool(false));
 out.set("last_error", J::s(&e));
        }
    }
 out.set("active", J::Bool(out.get("id").map(|v| v.as_str()) == Some(active)));
 out.set("tag", J::s(&tag(o)));
 if matches!(out.get("type").map(|v| v.as_str()), Some("tor") | Some("psiphon")) {
 out.set("service", J::s(&crate::exitsvc::instance_name(o)));
    }
 out
}

pub fn status_json(root: &Path) -> String {
 let state = load(root);
 let active = active_id(&state);
 let (ob_data, ob_since) = crate::sandbox::outbound_traffic(root);
 let rows: Vec<J> = list(&state).iter().map(|o| {
 let mut row = public(o, &active);
 let oid = o.get("id").map(|v| v.as_str()).unwrap_or("");
 let (up, down, open) = ob_data.get(oid).copied().unwrap_or((0, 0, 0));
 row.set("data", obj(vec![
            ("up_bytes", J::Num(up as f64)),
            ("down_bytes", J::Num(down as f64)),
            ("open_connections", J::Num(open as f64)),
            ("since_unix", J::Num(ob_since as f64)),
        ]));
 if matches!(o.get("type").map(|v| v.as_str()),
                    Some("tor") | Some("psiphon")) {
 let inst = crate::exitsvc::instance_name(o);
 let pid = crate::services::service_pid(root, &inst);
 row.set("metrics", if is_sleeping(o) {
 obj(vec![("cpu_percent", J::Num(0.0)),
                         ("ram_mb", J::Num(0.0)),
                         ("uptime_secs", J::Num(0.0))])
            } else {
 pid.map(crate::services::proc_metrics).unwrap_or(J::Null)
            });
 let now = now_s();
 let activity = [
 o.get("last_activity_at").map(|v| v.as_f64() as u64).unwrap_or(0),
 o.get("last_woke_at").map(|v| v.as_f64() as u64).unwrap_or(0),
 wake_proxy_activity(oid),
            ].into_iter().max().unwrap_or(0);
 let window = sleep_after_minutes(o);
 row.set("sleep", obj(vec![
                ("state", J::s(&sleep_state(o))),
                ("sleep_after_minutes", J::Num(window as f64)),
                ("internal_port", J::Num(
 crate::exitsvc::internal_port(o) as f64)),
                ("proxy_open_connections",
 J::Num(wake_proxy_open(oid) as f64)),
                ("last_activity_at", J::Num(activity as f64)),
                ("idle_for_secs", J::Num(
 now.saturating_sub(activity) as f64)),
                ("sleeps_in_secs", if window > 0
                    && sleep_state(o) == "awake" && activity > 0 {
 J::Num((window * 60).saturating_sub(
 now.saturating_sub(activity)) as f64)
                } else { J::Null }),
                ("last_slept_at", o.get("last_slept_at")
                    .cloned().unwrap_or(J::Num(0.0))),
                ("last_woke_at", o.get("last_woke_at")
                    .cloned().unwrap_or(J::Num(0.0))),
                ("wake_count", o.get("wake_count")
                    .cloned().unwrap_or(J::Num(0.0))),
            ]));
        }
 row
    }).collect();
 obj(vec![
        ("ok", J::Bool(true)),
        ("active_id", J::s(&active)),
        ("types", J::Arr(TYPES.iter().map(|t| J::s(t)).collect())),
        ("outbounds", J::Arr(rows)),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
    ]).render()
}

pub fn valid_host(h: &str) -> bool {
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

/// Placeholder a client sends for a stored profile config it was
/// never shown (the public list masks secrets): "keep the saved
/// config". An empty `wg_config` in a `profiles` entry means the
/// same. Never stored.
pub(crate) const SAVED_WG_CONFIG: &str = "__SAVED__";

/// Parse+normalize a profile list (`profiles` or
/// `append_profiles`) from an API body. Entries: {name,
/// wg_config} objects or bare config strings. An empty array is
/// treated as omitted (None).
///
/// `profiles` (`allow_saved`): an entry whose wg_config is
/// "__SAVED__" or empty keeps the stored config, matched by
/// (explicit) name first, else by the same index; no stored
/// match is a 400 naming `profiles[i]`. The kept config is
/// stored exactly as-is. The list is the full new list, so a
/// stored profile omitted from it is removed.
///
/// `append_profiles` (!allow_saved): every entry must carry a
/// real, valid config ("__SAVED__"/empty is a 400 naming
/// `append_profiles[i]`); entries append after `taken` (the
/// profiles already in the final list). Names dedupe against
/// `taken` and earlier entries with the usual " (2)" suffix;
/// unnamed entries get `profile-<position in final list>`.
///
/// Either way the final total is capped at 32 (400, checked
/// before any entry is validated/stored).
fn parse_profile_list(body: &J, key: &str,
                      stored: &[(String, String)], allow_saved: bool,
                      taken: &[(String, String)])
    -> Result<Option<Vec<(String, String)>>, (u16, String)>
{
    let Some(v) = body.get(key) else { return Ok(None) };
    let arr = v.as_arr();
    if arr.is_empty() { return Ok(None); }
    if taken.len() + arr.len() > 32 {
        return Err((400, format!(
            "{key}: max 32 WireGuard profiles per outbound (would be {} total)",
            taken.len() + arr.len())));
    }
    let mut out: Vec<(String, String)> = Vec::new();
    for (i, p) in arr.iter().enumerate() {
        let (name, cfg, saved_name) = if p.as_str().trim().is_empty() {
            (p.get("name").map(|x| x.as_str().trim()).unwrap_or(""),
             p.get("wg_config").map(|x| x.as_str()).unwrap_or(""),
             p.get("saved_name").map(|x| x.as_str().trim()).unwrap_or(""))
        } else { ("", p.as_str(), "") };
        let keep_saved = cfg.trim().is_empty() || cfg.trim() == SAVED_WG_CONFIG;
        let (canon, default_name) = if keep_saved {
            if !allow_saved {
                return Err((400, format!(
                    "{key}[{i}]: wg_config is required (appended profiles \
                     must carry a real config; \"{SAVED_WG_CONFIG}\"/empty \
                     cannot be appended)")));
            }
            // saved_name (original name before a client-side rename)
            // wins, then explicit name, then same index.
            let matched = if saved_name.is_empty() { None }
                else { stored.iter().find(|(n, _)| n == saved_name) }
                .or_else(|| if name.is_empty() { None }
                    else { stored.iter().find(|(n, _)| n == name) })
                .or_else(|| stored.get(i));
            match matched {
                Some((stored_name, stored_cfg)) =>
                    (stored_cfg.clone(), stored_name.clone()),
                None => return Err((400, format!(
                    "{key}[{i}]: wg_config is \"{SAVED_WG_CONFIG}\"/empty but \
                     there is no saved profile to keep{}",
                    if name.is_empty() { String::new() }
                    else { format!(" (no stored profile named '{name}' \
                                     or at index {i})") }))),
            }
        } else {
            // A .conf, one awg:// / wg:// link, or several links
            // (one per line) expanding to several profiles.
            let expanded = crate::awg::expand_profile_text(cfg)
                .map_err(|e| (400u16, format!("{key}[{i}]: {e}")))?;
            if taken.len() + out.len() + expanded.len() > 32 {
                return Err((400, format!(
                    "{key}: max 32 WireGuard profiles per outbound")));
            }
            let single = expanded.len() == 1;
            for (link_name, canon) in expanded {
                // Explicit entry name wins for a single profile;
                // multi-link paste keeps each link's own name.
                let mut nm = if single && !name.is_empty() {
                    name.to_string()
                } else if !link_name.is_empty() {
                    link_name
                } else if !name.is_empty() {
                    name.to_string()
                } else {
                    format!("profile-{}", taken.len() + out.len() + 1)
                };
                if nm.chars().count() > 64
                    || nm.chars().any(|c| c.is_control()) {
                    return Err((400, format!("{key}[{i}]: name max 64 chars")));
                }
                let base = nm.clone();
                let mut n = 2;
                while taken.iter().chain(out.iter()).any(|(x, _)| *x == nm) {
                    nm = format!("{base} ({n})"); n += 1;
                }
                out.push((nm, canon));
            }
            continue;
        };
        let mut nm = if name.is_empty() { default_name }
                     else { name.to_string() };
        if nm.chars().count() > 64 || nm.chars().any(|c| c.is_control()) {
            return Err((400, format!("{key}[{i}]: name max 64 chars")));
        }
        let base = nm.clone();
        let mut n = 2;
        while taken.iter().chain(out.iter()).any(|(x, _)| *x == nm) {
            nm = format!("{base} ({n})"); n += 1;
        }
        out.push((nm, canon));
    }
    Ok(Some(out))
}

fn set_profiles(o: &mut J, profs: &[(String, String)]) {
    o.set("profiles", J::Arr(profs.iter().map(|(n, c)| obj(vec![
        ("name", J::s(n)), ("wg_config", J::s(c))])).collect()));
    // wg_config mirrors the first profile for old readers.
    o.set("wg_config", J::s(profs.first().map(|(_, c)| c.as_str()).unwrap_or("")));
}

/// Validate + normalize an outbound from an API body. `existing`
/// supplies secrets/fields the client omitted on edit (patch
/// semantics: omitted = keep, present = set, blank/masked secret
/// = keep stored secret). Unknown flat fields from the panel are
/// tolerated and kept in `extra`, never breaking the save.
fn validate(body: &J, existing: Option<&J>) -> Result<J, (u16, String)> {
    let err = |m: &str| (400u16, m.to_string());
    let type_in = body.get("type").map(|v| v.as_str().trim())
        .filter(|s| !s.is_empty())
        .or_else(|| existing.and_then(|e| e.get("type"))
            .map(|v| v.as_str()))
        .unwrap_or("");
    let ty = match type_in {
        "ss" => "shadowsocks", "hy2" => "hysteria2",
        "socks5" => "socks", other => other,
    };
    if !TYPES.contains(&ty) {
        return Err(err("type must be direct|socks|http|warp|tor|psiphon|firefox|wireguard|vless|vmess|trojan|shadowsocks|hysteria2|tuic|anytls"));
    }
    let name = body.get("name").map(|v| v.as_str().trim())
        .filter(|s| !s.is_empty())
        .or_else(|| existing.and_then(|e| e.get("name"))
            .map(|v| v.as_str()))
        .unwrap_or("");
    if name.is_empty() || name.chars().count() > 64
        || name.chars().any(|c| c.is_control()) {
        return Err(err("name is required (max 64 chars)"));
    }
    // Present-field lookup with aliases; None = omitted (patch).
    let present = |keys: &[&str]| -> Option<String> {
        keys.iter().find_map(|k| body.get(k).map(|v| match v {
            J::Str(s) => s.clone(),
            J::Num(n) => format!("{}", *n as i64),
            J::Bool(b) => b.to_string(),
            _ => String::new(),
        }))
    };
    let existing_str = |k: &str| -> String {
        existing.and_then(|e| e.get(k))
            .map(|v| v.as_str().to_string()).unwrap_or_default()
    };
    // String field: present (even empty = clear) wins, omitted
    // keeps the stored value.
    let field = |keys: &[&str], stored_key: &str| -> String {
        match present(keys) {
            Some(v) => v.trim().to_string(),
            None => existing_str(stored_key),
        }
    };
    // Secret field: blank or "__SAVED__" keeps the stored secret.
    let secret = |keys: &[&str], stored_key: &str| -> String {
        match present(keys) {
            Some(v) if !v.trim().is_empty()
                && v.trim() != "__SAVED__" => v,
            _ => existing_str(stored_key),
        }
    };
    let bool_field = |keys: &[&str], stored_key: &str| -> bool {
        match keys.iter().find_map(|k| body.get(k)) {
            Some(J::Bool(b)) => *b,
            Some(J::Num(n)) => *n != 0.0,
            Some(J::Str(s)) => matches!(
                s.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes"),
            _ => existing.and_then(|e| e.get(stored_key))
                .map(|v| v.as_bool()).unwrap_or(false),
        }
    };
    let num_field = |keys: &[&str], stored_key: &str| -> f64 {
        match keys.iter().find_map(|k| body.get(k)) {
            Some(v) => match v {
                J::Num(n) => *n,
                J::Str(s) => s.trim().parse().unwrap_or(0.0),
                _ => 0.0,
            },
            None => existing.and_then(|e| e.get(stored_key))
                .map(|v| v.as_f64()).unwrap_or(0.0),
        }
    };

    let mut o = existing.cloned()
        .unwrap_or_else(|| blank_outbound("", name, ty));
    // Backfill v1.6.0 fields on pre-1.6 records.
    {
        let blank = blank_outbound("", name, ty);
        if let J::Obj(m) = &blank {
            for (k, v) in m {
                if o.get(k).is_none() { o.set(k, v.clone()); }
            }
        }
    }
    o.set("name", J::s(name));
    o.set("type", J::s(ty));
    if let Some(v) = body.get("enabled") {
        o.set("enabled", J::Bool(v.as_bool()));
    }
    if body.get("sleep_after_minutes").is_some() {
        let m = num_field(&["sleep_after_minutes"],
                          "sleep_after_minutes");
        if !(0.0..=1440.0).contains(&m) {
            return Err(err(
                "sleep_after_minutes must be 0-1440 (0 = always on)"));
        }
        o.set("sleep_after_minutes", J::Num(m));
    }
    o.set("region", J::s(&field(&["region"], "region")));
    o.set("wg_config", J::s(&secret(&["wg_config"], "wg_config")));
    o.set("username", J::s(&field(&["username", "user"], "username")));
    o.set("password", J::s(&secret(&["password", "pass"], "password")));
    o.set("uuid", J::s(&secret(&["uuid"], "uuid")));
    o.set("obfs_password",
          J::s(&secret(&["obfs_password", "obfsPassword",
                          "obfs-password"], "obfs_password")));

    // Unknown flat fields -> extra (tolerated, roundtripped).
    // Masked secret-looking extra values keep the stored value.
    {
        let mut extra = existing.and_then(|e| e.get("extra")).cloned()
            .filter(|v| matches!(v, J::Obj(_)))
            .unwrap_or_else(|| obj(vec![]));
        let merge_extra = |extra: &mut J, k: &str, v: &J| {
            let lk = k.to_ascii_lowercase();
            let secretish = ["password", "passwd", "uuid", "secret",
                             "private", "psk", "token"]
                .iter().any(|s| lk.contains(s))
                && !lk.contains("public");
            if secretish && v.as_str().trim() == "__SAVED__" {
                return; // keep stored
            }
            match v {
                J::Str(s) if s.trim().is_empty() => {
                    if let J::Obj(m) = extra {
                        m.retain(|(x, _)| x != k);
                    }
                }
                J::Str(_) | J::Num(_) | J::Bool(_) => {
                    extra.set(k, v.clone());
                }
                _ => {}
            }
        };
        if let Some(J::Obj(m)) = body.get("extra") {
            for (k, v) in m { merge_extra(&mut extra, k, v); }
        }
        const KNOWN: &[&str] = &[
            "id", "name", "type", "kind", "enabled", "host", "server",
            "port", "server_port", "username", "user", "password",
            "pass", "wg_config", "profiles", "append_profiles",
            "region", "uuid", "flow", "security", "sni",
            "fingerprint", "fp", "public_key", "publicKey", "pbk",
            "short_id", "shortId", "sid", "transport", "path",
            "service_name", "serviceName", "ws_host", "wsHost",
            "host_header", "hostHeader", "method", "cipher",
            "alter_id", "alterId", "aid", "encryption",
            "packet_encoding", "packetEncoding", "alpn",
            "allow_insecure", "allowInsecure", "insecure",
            "pin_sha256", "pinSHA256", "obfs", "obfs_password",
            "obfsPassword", "obfs-password", "up_mbps", "down_mbps",
            "congestion_control", "congestionControl",
            "udp_relay_mode", "udpRelayMode", "disable_sni",
            "reduce_rtt", "extra", "sleep_after_minutes",
            "certificate_public_key_sha256", "awg", "healthy", "last_error",
            "probe_ms", "tag", "active", "has_password", "has_uuid",
            "has_obfs_password", "profile_count", "profile_names",
            "awg_profile_count", "control_port", "kind",
            "xray_port", "awg_ports", "xray_helper", "internal_port",
        ];
        if let J::Obj(m) = body {
            for (k, v) in m {
                if !KNOWN.contains(&k.as_str()) {
                    merge_extra(&mut extra, k, v);
                }
            }
        }
        o.set("extra", extra);
    }
    if let Some(v) = body.get("certificate_public_key_sha256") {
        o.set("certificate_public_key_sha256", v.clone());
    }

    // Address resolution. Panel shape: server + host (Host
    // header). Stored/UI shape: host = address, ws_host = header.
    let server_in = present(&["server"]).unwrap_or_default();
    let host_in = present(&["host"]).unwrap_or_default();
    let ws_host_in = present(&["ws_host", "wsHost", "host_header",
                               "hostHeader"]);
    let mut host = if !server_in.trim().is_empty() {
        server_in.trim().to_string()
    } else if !host_in.trim().is_empty() {
        host_in.trim().to_string()
    } else {
        existing_str("host")
    };
    let mut ws_host = match &ws_host_in {
        Some(v) if !v.trim().is_empty() => v.trim().to_string(),
        // Empty ws_host must not clobber a panel Host header
        // carried in `host` next to a distinct `server`.
        _ if !server_in.trim().is_empty()
            && !host_in.trim().is_empty()
            && host_in.trim() != server_in.trim() => {
            host_in.trim().to_string()
        }
        Some(_) => String::new(),
        None => existing_str("ws_host"),
    };
    let mut port = num_field(&["port", "server_port"], "port");

    let uuid_ok = |u: &str| u.len() == 36 && u.chars().enumerate()
        .all(|(i, c)| if matches!(i, 8 | 13 | 18 | 23) { c == '-' }
                      else { c.is_ascii_hexdigit() });
    let check_host_port = |host: &str, port: f64|
        -> Result<(), (u16, String)> {
        if !valid_host(host) {
            return Err(err("server/host is invalid"));
        }
        if !(1.0..=65535.0).contains(&port) {
            return Err(err("port must be 1-65535"));
        }
        Ok(())
    };
    // Shared stream/TLS fields for vless/vmess/trojan (+ http tls).
    let stream = |o: &mut J, host: &str, ws_host: &mut String,
                  default_security: &str, allow_reality: bool|
        -> Result<(), (u16, String)> {
        let security = {
            let s = field(&["security"], "security");
            if s.is_empty() { default_security.to_string() }
            else { s.to_ascii_lowercase() }
        };
        if !matches!(security.as_str(), "none" | "tls" | "reality")
            || (security == "reality" && !allow_reality) {
            return Err(err(if allow_reality {
                "security must be none|tls|reality"
            } else { "security must be none|tls" }));
        }
        o.set("security", J::s(&security));
        let transport = {
            let t = field(&["transport"], "transport");
            let t = if t.is_empty() { "tcp".to_string() }
                    else { t.to_ascii_lowercase() };
            match t.as_str() {
                "websocket" => "ws".to_string(),
                "splithttp" => "xhttp".to_string(),
                _ => t,
            }
        };
        if !matches!(transport.as_str(),
                     "tcp" | "ws" | "grpc" | "httpupgrade" | "xhttp") {
            return Err(err(
                "transport must be tcp|ws|grpc|httpupgrade|xhttp \
                 (kcp/quic/h2 are not supported)"));
        }
        o.set("transport", J::s(&transport));
        let sni_in = field(&["sni"], "sni");
        let sni = if !sni_in.is_empty() { sni_in }
            else if security != "none" { host.to_string() }
            else { String::new() };
        if security != "none" && !valid_host(&sni) {
            return Err(err("sni must be a hostname"));
        }
        o.set("sni", J::s(&sni));
        let fp = {
            let f = field(&["fingerprint", "fp"], "fingerprint");
            if f.is_empty() && security != "none" {
                "chrome".to_string()
            } else { f.to_ascii_lowercase() }
        };
        if !fp.is_empty() && !matches!(fp.as_str(),
            "chrome" | "firefox" | "safari" | "ios" | "android"
            | "edge" | "360" | "qq" | "random" | "randomized") {
            return Err(err("fingerprint must be chrome|firefox|safari|ios|android|edge|360|qq|random|randomized"));
        }
        o.set("fingerprint", J::s(&fp));
        let pbk = secret(&["public_key", "publicKey", "pbk"],
                         "public_key");
        if security == "reality"
            && (pbk.len() != 43 || !pbk.chars().all(|c|
                c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))) {
            return Err(err(
                "reality requires public_key (43-char base64url)"));
        }
        o.set("public_key", J::s(&pbk));
        let sid = field(&["short_id", "shortId", "sid"], "short_id");
        if !sid.is_empty() && (sid.len() > 16 || sid.len() % 2 != 0
            || !sid.chars().all(|c| c.is_ascii_hexdigit())) {
            return Err(err("short_id must be even-length hex (max 16)"));
        }
        o.set("short_id", J::s(&sid));
        let path_in = field(&["path"], "path");
        let path = if !path_in.is_empty() { path_in }
            else if matches!(transport.as_str(), "ws" | "httpupgrade") {
                "/ws".to_string()
            } else if transport == "xhttp" {
                "/".to_string()
            } else { String::new() };
        if matches!(transport.as_str(),
                    "ws" | "httpupgrade" | "xhttp")
            && (!path.starts_with('/')
                || path.chars().any(|c| c.is_whitespace())) {
            return Err(err(
                "path must start with / and contain no spaces"));
        }
        o.set("path", J::s(&path));
        let svc_in = field(&["service_name", "serviceName"],
                           "service_name");
        let svc = if !svc_in.is_empty() { svc_in }
            else if transport == "grpc" { "grpc".to_string() }
            else { String::new() };
        if svc.chars().any(|c| c.is_whitespace()) {
            return Err(err("grpc service_name: no spaces"));
        }
        o.set("service_name", J::s(&svc));
        if ws_host.is_empty()
            && matches!(transport.as_str(),
                        "ws" | "httpupgrade" | "xhttp") {
            *ws_host = sni.clone();
        }
        let alpn = field(&["alpn"], "alpn");
        if alpn.split(',').any(|t| t.trim().is_empty()
            && !alpn.is_empty())
            || alpn.chars().any(|c| c.is_whitespace()) {
            return Err(err("alpn must be comma-separated tokens"));
        }
        o.set("alpn", J::s(&alpn));
        o.set("allow_insecure", J::Bool(bool_field(
            &["allow_insecure", "allowInsecure", "insecure"],
            "allow_insecure")));
        let pin = field(&["pin_sha256", "pinSHA256"], "pin_sha256");
        if !pin.is_empty()
            && !((pin.len() == 64
                  && pin.chars().all(|c| c.is_ascii_hexdigit()))
                 || (pin.len() >= 43 && pin.len() <= 44
                     && pin.chars().all(|c| c.is_ascii_alphanumeric()
                         || matches!(c, '+' | '/' | '-' | '_' | '=')))) {
            return Err(err(
                "pin_sha256 must be a SHA-256 hex (64) or base64 pin"));
        }
        o.set("pin_sha256", J::s(&pin));
        Ok(())
    };

    match ty {
        "direct" => {
            host.clear(); port = 0.0; ws_host.clear();
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
        }
        "tor" | "psiphon" => {
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
            host = "127.0.0.1".into(); ws_host.clear();
            let region = o.get("region").map(|v| v.as_str())
                .unwrap_or("");
            if !region.is_empty()
                && !(region.len() == 2
                     && region.chars().all(|c| c.is_ascii_uppercase())) {
                return Err(err("region must be a 2-letter country code (e.g. DE) or empty"));
            }
        }
        "warp" | "wireguard" | "firefox" => {
            let stored = existing.map(|e| profiles(e))
                .unwrap_or_default();
            let body_wg = body.get("wg_config")
                .map(|v| v.as_str()).unwrap_or("");
            let body_wg = if body_wg.trim() == SAVED_WG_CONFIG {
                "" } else { body_wg };
            let mut profs = match parse_profile_list(
                body, "profiles", &stored, true, &[])? {
                Some(p) => p,
                None if !body_wg.trim().is_empty() => {
                    let expanded =
                        crate::awg::expand_profile_text(body_wg)
                            .map_err(|e| (400u16, e))?;
                    if expanded.len() > 32 {
                        return Err((400,
                            "max 32 WireGuard profiles per outbound"
                                .into()));
                    }
                    expanded.into_iter().map(|(link_name, canon)| {
                        (if link_name.is_empty() { name.to_string() }
                         else { link_name }, canon)
                    }).collect()
                }
                None => stored,
            };
            if let Some(extra) = parse_profile_list(
                body, "append_profiles", &[], false, &profs)? {
                profs.extend(extra);
            }
            if profs.is_empty() {
                if ty == "firefox" && valid_host(&host)
                    && (1.0..=65535.0).contains(&port) {
                    o.set("wg_config", J::s(""));
                    o.set("profiles", J::Arr(Vec::new()));
                } else {
                    return Err(err(
                        "WireGuard config is required: paste the whole .conf file ([Interface] PrivateKey/Address + [Peer] PublicKey/Endpoint) or an awg:// / wg:// link; keys are 44-char base64 ending in '='"));
                }
            } else {
                set_profiles(&mut o, &profs);
                host.clear(); port = 0.0; ws_host.clear();
            }
        }
        "vless" | "vmess" | "trojan" => {
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
            check_host_port(&host, port)?;
            let default_sec = if ty == "trojan" { "tls" }
                else if existing.is_some() { "tls" } else { "none" };
            // Existing vless records defaulted to tls; new vmess
            // records default to none (link dialect). An explicit
            // security always wins via stream().
            let default_sec = if ty == "vless" && existing.is_none()
                && present(&["security"]).is_none() {
                "tls"
            } else { default_sec };
            stream(&mut o, &host.clone(), &mut ws_host, default_sec, true)?;
            let transport = o.get("transport").map(|v| v.as_str())
                .unwrap_or("tcp").to_string();
            if transport == "xhttp" {
                let mode = o.get("extra")
                    .and_then(|e| e.get("mode"))
                    .map(|v| v.as_str().trim().to_string())
                    .unwrap_or_default();
                if !mode.is_empty() && !matches!(mode.as_str(),
                    "auto" | "packet-up" | "stream-up" | "stream-one") {
                    return Err(err(
                        "xhttp mode must be \
                         auto|packet-up|stream-up|stream-one"));
                }
                let xextra = o.get("extra")
                    .and_then(|e| e.get("extra"))
                    .map(|v| v.as_str().trim().to_string())
                    .unwrap_or_default();
                if !xextra.is_empty()
                    && !matches!(parse_json(&xextra), Ok(J::Obj(_))) {
                    return Err(err(
                        "xhttp extra must be a JSON object"));
                }
            }
            let security = o.get("security").map(|v| v.as_str())
                .unwrap_or("none").to_string();
            if ty == "trojan" {
                if o.get("password").map(|v| v.as_str())
                    .unwrap_or("").is_empty() {
                    return Err(err("trojan password is required"));
                }
                o.set("flow", J::s(""));
                o.set("encryption", J::s(""));
                o.set("packet_encoding", J::s(""));
            } else {
                let uuid = o.get("uuid").map(|v| v.as_str())
                    .unwrap_or("").to_string();
                if !uuid_ok(&uuid) {
                    return Err(err(
                        "uuid must be a valid UUID (36 chars with dashes)"));
                }
            }
            if ty == "vless" {
                let flow = field(&["flow"], "flow");
                if !flow.is_empty() && flow != "xtls-rprx-vision" {
                    return Err(err(
                        "flow must be xtls-rprx-vision or empty"));
                }
                if flow == "xtls-rprx-vision"
                    && (transport != "tcp" || security == "none") {
                    return Err(err(
                        "xtls-rprx-vision requires transport tcp + \
                         security tls|reality"));
                }
                o.set("flow", J::s(&flow));
                let encryption = field(&["encryption"], "encryption");
                // Xray VLESS encryption (mlkem768x25519plus...)
                // runs via the Xray helper (crate::xray); sing-box
                // only ever sees its loopback SOCKS. Validate the
                // shape without echoing key material.
                if !encryption.is_empty() && encryption != "none" {
                    let scheme = encryption.split('.').next()
                        .unwrap_or("");
                    if scheme != "mlkem768x25519plus"
                        || encryption.len() > 8192
                        || !encryption.chars().all(|c|
                            c.is_ascii_alphanumeric()
                            || matches!(c, '.' | '-' | '_')) {
                        return Err(err(
                            "vless encryption must be none or an \
                             mlkem768x25519plus.<native|xorpub|\
                             random>.<0rtt|1rtt>... value from the \
                             server link/config"));
                    }
                    let parts: Vec<&str> =
                        encryption.split('.').collect();
                    if parts.len() < 4
                        || !matches!(parts[1],
                            "native" | "xorpub" | "random")
                        || !matches!(parts[2], "0rtt" | "1rtt") {
                        return Err(err(
                            "vless encryption must be \
                             mlkem768x25519plus.<native|xorpub|\
                             random>.<0rtt|1rtt>[.padding].<key>"));
                    }
                }
                o.set("encryption", J::s(&encryption));
                let pe = field(&["packet_encoding", "packetEncoding"],
                               "packet_encoding");
                if !matches!(pe.as_str(), "" | "xudp" | "packetaddr") {
                    return Err(err(
                        "packet_encoding must be xudp|packetaddr or empty"));
                }
                o.set("packet_encoding", J::s(&pe));
            }
            if ty == "vmess" {
                o.set("flow", J::s(""));
                o.set("encryption", J::s(""));
                let cipher = {
                    let c = field(&["cipher"], "cipher");
                    if c.is_empty() { "auto".to_string() }
                    else { c.to_ascii_lowercase() }
                };
                if !matches!(cipher.as_str(), "auto" | "aes-128-gcm"
                    | "chacha20-poly1305" | "none" | "zero") {
                    return Err(err(
                        "vmess cipher must be auto|aes-128-gcm|chacha20-poly1305|none|zero"));
                }
                o.set("cipher", J::s(&cipher));
                let alter = num_field(&["alter_id", "alterId", "aid"],
                                      "alter_id");
                if !(0.0..=65535.0).contains(&alter)
                    || alter.fract() != 0.0 {
                    return Err(err("alter_id must be 0-65535"));
                }
                o.set("alter_id", J::Num(alter));
                let pe = field(&["packet_encoding", "packetEncoding"],
                               "packet_encoding");
                if !matches!(pe.as_str(), "" | "xudp" | "packetaddr") {
                    return Err(err(
                        "packet_encoding must be xudp|packetaddr or empty"));
                }
                o.set("packet_encoding", J::s(&pe));
            }
        }
        "shadowsocks" => {
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
            check_host_port(&host, port)?;
            if present(&["plugin"]).map(|p| !p.trim().is_empty())
                .unwrap_or(false) {
                return Err(err(
                    "shadowsocks plugin is not supported — \
                     plugin outbounds are skipped"));
            }
            let method = field(&["method"], "method")
                .to_ascii_lowercase();
            const METHODS: [&str; 14] = [
                "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305", "none",
                "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
                "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
                "aes-128-cfb", "aes-256-cfb",
            ];
            if !METHODS.contains(&method.as_str()) {
                return Err((400, format!(
                    "shadowsocks method \"{method}\" is not supported \
                     by sing-box")));
            }
            o.set("method", J::s(&method));
            if o.get("password").map(|v| v.as_str())
                .unwrap_or("").is_empty() {
                return Err(err("shadowsocks password is required"));
            }
            o.set("security", J::s("none"));
            o.set("transport", J::s("tcp"));
            ws_host.clear();
        }
        "hysteria2" | "tuic" | "anytls" => {
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
            check_host_port(&host, port)?;
            o.set("security", J::s("tls"));
            o.set("transport", J::s("tcp"));
            ws_host.clear();
            let sni_in = field(&["sni"], "sni");
            let sni = if sni_in.is_empty() { host.clone() }
                      else { sni_in };
            if !valid_host(&sni) {
                return Err(err("sni must be a hostname"));
            }
            o.set("sni", J::s(&sni));
            let alpn = field(&["alpn"], "alpn");
            if alpn.chars().any(|c| c.is_whitespace()) {
                return Err(err("alpn must be comma-separated tokens"));
            }
            o.set("alpn", J::s(&alpn));
            o.set("allow_insecure", J::Bool(bool_field(
                &["allow_insecure", "allowInsecure", "insecure"],
                "allow_insecure")));
            let pin = field(&["pin_sha256", "pinSHA256"], "pin_sha256");
            if !pin.is_empty()
                && !((pin.len() == 64
                      && pin.chars().all(|c| c.is_ascii_hexdigit()))
                     || (pin.len() >= 43 && pin.len() <= 44
                         && pin.chars().all(|c|
                             c.is_ascii_alphanumeric()
                             || matches!(c, '+' | '/' | '-' | '_' | '=')))) {
                return Err(err(
                    "pin_sha256 must be a SHA-256 hex (64) or base64 pin"));
            }
            o.set("pin_sha256", J::s(&pin));
            let fp = field(&["fingerprint", "fp"], "fingerprint")
                .to_ascii_lowercase();
            if !fp.is_empty() && !matches!(fp.as_str(),
                "chrome" | "firefox" | "safari" | "ios" | "android"
                | "edge" | "360" | "qq" | "random" | "randomized") {
                return Err(err("fingerprint must be chrome|firefox|safari|ios|android|edge|360|qq|random|randomized"));
            }
            o.set("fingerprint", J::s(&fp));
            if ty == "hysteria2" {
                if o.get("password").map(|v| v.as_str())
                    .unwrap_or("").is_empty() {
                    return Err(err("hysteria2 password is required"));
                }
                let obfs = field(&["obfs"], "obfs")
                    .to_ascii_lowercase();
                if !matches!(obfs.as_str(), "" | "salamander") {
                    return Err((400, format!(
                        "hysteria2 obfs \"{obfs}\" is not supported \
                         (salamander only)")));
                }
                o.set("obfs", J::s(&obfs));
                if !obfs.is_empty()
                    && o.get("obfs_password").map(|v| v.as_str())
                        .unwrap_or("").is_empty() {
                    return Err(err(
                        "hysteria2 obfs_password is required with obfs"));
                }
                for k in ["up_mbps", "down_mbps"] {
                    let n = num_field(&[k], k);
                    if !(0.0..=100000.0).contains(&n) {
                        return Err(err("up_mbps/down_mbps out of range"));
                    }
                    o.set(k, J::Num(n));
                }
            }
            if ty == "tuic" {
                let uuid = o.get("uuid").map(|v| v.as_str())
                    .unwrap_or("").to_string();
                if !uuid_ok(&uuid) {
                    return Err(err(
                        "uuid must be a valid UUID (36 chars with dashes)"));
                }
                if o.get("password").map(|v| v.as_str())
                    .unwrap_or("").is_empty() {
                    return Err(err("tuic password is required"));
                }
                let cc = {
                    let c = field(&["congestion_control",
                                    "congestionControl"],
                                  "congestion_control")
                        .to_ascii_lowercase();
                    if c.is_empty() { "cubic".to_string() } else { c }
                };
                if !matches!(cc.as_str(), "cubic" | "new_reno" | "bbr") {
                    return Err(err(
                        "congestion_control must be cubic|new_reno|bbr"));
                }
                o.set("congestion_control", J::s(&cc));
                let udp = {
                    let u = field(&["udp_relay_mode", "udpRelayMode"],
                                  "udp_relay_mode")
                        .to_ascii_lowercase();
                    if u.is_empty() { "native".to_string() } else { u }
                };
                if !matches!(udp.as_str(), "native" | "quic") {
                    return Err(err(
                        "udp_relay_mode must be native|quic"));
                }
                o.set("udp_relay_mode", J::s(&udp));
                o.set("disable_sni", J::Bool(bool_field(
                    &["disable_sni"], "disable_sni")));
                o.set("reduce_rtt", J::Bool(bool_field(
                    &["reduce_rtt"], "reduce_rtt")));
            }
            if ty == "anytls"
                && o.get("password").map(|v| v.as_str())
                    .unwrap_or("").is_empty() {
                return Err(err("anytls password is required"));
            }
        }
        _ => { // socks | http
            o.set("wg_config", J::s(""));
            o.set("profiles", J::Arr(Vec::new()));
            check_host_port(&host, port)?;
            ws_host.clear();
            if ty == "http" {
                let security = {
                    let s = field(&["security"], "security");
                    if s.is_empty() { "none".to_string() }
                    else { s.to_ascii_lowercase() }
                };
                if !matches!(security.as_str(), "none" | "tls") {
                    return Err(err("security must be none|tls"));
                }
                o.set("security", J::s(&security));
                let sni_in = field(&["sni"], "sni");
                let sni = if !sni_in.is_empty() { sni_in }
                    else if security == "tls" { host.clone() }
                    else { String::new() };
                if security == "tls" && !valid_host(&sni) {
                    return Err(err("sni must be a hostname"));
                }
                o.set("sni", J::s(&sni));
                o.set("allow_insecure", J::Bool(bool_field(
                    &["allow_insecure", "allowInsecure", "insecure"],
                    "allow_insecure")));
            }
        }
    }
    if !host.is_empty() && !valid_host(&host) {
        return Err(err("host is invalid"));
    }
    o.set("host", J::s(&host));
    // Panel flat shape mirror: server = address for proxy kinds.
    o.set("server", J::s(if matches!(ty, "direct" | "tor" | "psiphon"
        | "warp" | "wireguard" | "firefox") && host.is_empty() {
        "" } else { &host }));
    o.set("port", J::Num(port));
    o.set("ws_host", J::s(&ws_host));
    Ok(o)
}

/// Public wrapper for the Services page start/restart buttons.
pub fn spawn_ensure_pub(root: &Path, o: &J) -> bool {
 spawn_ensure(root, o)
}

/// Background ensure+health for one tor/psiphon outbound.
/// Returns false if an ensure for this id is already in flight.
fn spawn_ensure(root: &Path, o: &J) -> bool {
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
    {
 let mut inflight = ENSURE_INFLIGHT.lock().unwrap();
 if inflight.contains(&id) { return false; }
 inflight.push(id.clone());
    }
 let root_buf = root.to_path_buf();
 let outbound = o.clone();
 let ty2 = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
 let name2 = o.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 std::thread::spawn(move || {
 let result = crate::exitsvc::ensure(&root_buf, &outbound);
        {
 let _guard = OP_LOCK.lock().unwrap();
 let mut state = load(&root_buf);
 let mut outs = list(&state);
 if let Some(cur) = outs.iter_mut().find(|x|
 x.get("id").map(|v| v.as_str()) == Some(id.as_str())) {
 let same = cur.get("type").map(|v| v.as_str())
                        == Some(ty2.as_str())
                    && cur.get("port").map(|v| v.as_f64())
                        == outbound.get("port").map(|v| v.as_f64())
                    && cur.get("region").map(|v| v.as_str())
                        == outbound.get("region").map(|v| v.as_str())
                    && cur.get("enabled").map(|v| v.as_bool())
                        .unwrap_or(false);
 if same {
 match &result {
 Ok(msg) => {
 cur.set("healthy", J::Bool(true));
 cur.set("last_error", J::s(msg));
 cur.set("sleep_state", J::s("awake"));
 cur.set("last_woke_at", J::Num(now_s() as f64));
 cur.set("last_activity_at", J::Num(now_s() as f64));
                        }
 Err(e) => {
 cur.set("healthy", J::Bool(false));
 cur.set("last_error", J::s(e));
                            // Sleep-enabled: back to sleeping so the
                            // next request retries the wake; held
                            // connections close fail-closed.
                            // Always-on: stay "awake" for self-heal.
 if sleep_after_minutes(cur) > 0 {
 cur.set("sleep_state", J::s("sleeping"));
 cur.set("last_slept_at", J::Num(now_s() as f64));
                            } else {
 cur.set("sleep_state", J::s("awake"));
                            }
                        }
                    }
 state.set("outbounds", J::Arr(outs));
 save(&root_buf, &state);
                }
            }
            // Backoff bookkeeping for self-heal.
 let mut bo = ENSURE_BACKOFF.lock().unwrap();
 bo.retain(|(i, _, _)| i != &id);
 if result.is_err() {
 bo.push((id.clone(), now_s(), 1));
            }
        }
 ENSURE_INFLIGHT.lock().unwrap().retain(|i| i != &id);
 match &result {
 Ok(msg) => panel_log::info(&root_buf, &ty2,
                &format!("outbound '{name2}': {msg}")),
 Err(e) => panel_log::error(&root_buf, &ty2,
                &format!("outbound '{name2}': {e}")),
        }
 if crate::sandbox::enabled() {
 let _ = crate::sandbox::sync(&root_buf);
        }
    });
 true
}

/// Background ensure+health for the AWG profile helpers of one
/// WG outbound. All-AWG outbound: unhealthy until a helper
/// proves egress (fail-closed). Mixed: plain profiles keep it
/// routable; AWG state lands in last_error.
pub fn spawn_awg_ensure(root: &Path, o: &J) -> bool {
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
 let key = format!("awg:{id}");
    {
 let mut inflight = ENSURE_INFLIGHT.lock().unwrap();
 if inflight.contains(&key) { return false; }
 inflight.push(key.clone());
    }
 let root_buf = root.to_path_buf();
 let outbound = o.clone();
 let name2 = o.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 std::thread::spawn(move || {
 let result = crate::awg::ensure_outbound(&root_buf, &outbound);
        {
 let _guard = OP_LOCK.lock().unwrap();
 let mut state = load(&root_buf);
 let mut outs = list(&state);
 if let Some(cur) = outs.iter_mut().find(|x|
 x.get("id").map(|v| v.as_str()) == Some(id.as_str())) {
 let same = cur.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                    && profiles(cur) == profiles(&outbound);
 if same {
 match &result {
 Ok(msg) => {
 cur.set("healthy", J::Bool(true));
 cur.set("last_error", J::s(msg));
                        }
 Err(e) => {
 if crate::sandbox::outbound_all_awg(cur) {
 cur.set("healthy", J::Bool(false));
                            }
 cur.set("last_error", J::s(e));
                        }
                    }
 state.set("outbounds", J::Arr(outs));
 save(&root_buf, &state);
                }
            }
 let mut bo = ENSURE_BACKOFF.lock().unwrap();
 bo.retain(|(i, _, _)| i != &key);
 if result.is_err() {
 bo.push((key.clone(), now_s(), 1));
            }
        }
 ENSURE_INFLIGHT.lock().unwrap().retain(|i| i != &key);
 match &result {
 Ok(msg) => panel_log::info(&root_buf, "awg",
                &format!("outbound '{name2}': {msg}")),
 Err(e) => panel_log::error(&root_buf, "awg",
                &format!("outbound '{name2}': {e}")),
        }
 if crate::sandbox::enabled() {
 let _ = crate::sandbox::sync(&root_buf);
        }
    });
 true
}

/// Background ensure+health for one Xray-helper outbound
/// (VLESS encryption / xhttp). Unhealthy (fail-closed) until
/// the helper proves egress with a real SOCKS CONNECT.
pub fn spawn_xray_ensure(root: &Path, o: &J) -> bool {
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
 let key = format!("xray:{id}");
    {
 let mut inflight = ENSURE_INFLIGHT.lock().unwrap();
 if inflight.contains(&key) { return false; }
 inflight.push(key.clone());
    }
 let root_buf = root.to_path_buf();
 let outbound = o.clone();
 let name2 = o.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 std::thread::spawn(move || {
 let result = crate::xray::ensure_outbound(&root_buf, &outbound);
        {
 let _guard = OP_LOCK.lock().unwrap();
 let mut state = load(&root_buf);
 let mut outs = list(&state);
 if let Some(cur) = outs.iter_mut().find(|x|
 x.get("id").map(|v| v.as_str()) == Some(id.as_str())) {
 let same = cur.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
                    && crate::xray::needs_xray(cur)
                    && crate::xray::helper_config(cur).render()
                       == crate::xray::helper_config(&outbound).render();
 if same {
 match &result {
 Ok(msg) => {
 cur.set("healthy", J::Bool(true));
 cur.set("last_error", J::s(msg));
                        }
 Err(e) => {
 cur.set("healthy", J::Bool(false));
 cur.set("last_error", J::s(e));
                        }
                    }
 state.set("outbounds", J::Arr(outs));
 save(&root_buf, &state);
                }
            }
 let mut bo = ENSURE_BACKOFF.lock().unwrap();
 bo.retain(|(i, _, _)| i != &key);
 if result.is_err() {
 bo.push((key.clone(), now_s(), 1));
            }
        }
 ENSURE_INFLIGHT.lock().unwrap().retain(|i| i != &key);
 match &result {
 Ok(msg) => panel_log::info(&root_buf, "xray",
                &format!("outbound '{name2}': {msg}")),
 Err(e) => panel_log::error(&root_buf, "xray",
                &format!("outbound '{name2}': {e}")),
        }
 if crate::sandbox::enabled() {
 let _ = crate::sandbox::sync(&root_buf);
        }
    });
 true
}

// ---------------- idle sleep + wake-on-demand ----------------
//
// The stable outbound port (sing-box-facing) is held by a tiny
// panel wake proxy; the Tor/Psiphon process binds internal_port.
// Sleeping = process stopped, proxy listening. First connection
// triggers bootstrap and is HELD (not refused) until the SOCKS
// listener answers, then forwarded. Wake failure closes held
// connections: fail-closed, never a direct fallback. Note the
// honest latency bound: the first request waits out bootstrap
// (Tor ~10-60s, Psiphon up to ~3min); clients with shorter
// timeouts may give up and need a retry, by then it is awake.

pub struct WakeProxy {
    root: PathBuf,
    id: String,
    stable_port: u16,
    open: AtomicUsize,
    last_activity: AtomicU64,
    stop: AtomicBool,
}
static WAKE_PROXIES: Mutex<Option<HashMap<String, Arc<WakeProxy>>>> =
    Mutex::new(None);
static IDLE_MONITOR: AtomicBool = AtomicBool::new(false);
static TRAFFIC_SEEN: Mutex<Option<HashMap<String, (u64, u64)>>> =
    Mutex::new(None);

fn wake_timeout_secs(ty: &str) -> u64 {
    std::env::var("GAK_WAKE_TIMEOUT_SECS").ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if ty == "psiphon" { 200 } else { 140 })
}
pub fn wake_proxy_open(id: &str) -> usize {
    WAKE_PROXIES.lock().unwrap().as_ref()
        .and_then(|m| m.get(id)).map(|p| p.open.load(Ordering::Relaxed))
        .unwrap_or(0)
}
fn wake_proxy_activity(id: &str) -> u64 {
    WAKE_PROXIES.lock().unwrap().as_ref()
        .and_then(|m| m.get(id))
        .map(|p| p.last_activity.load(Ordering::Relaxed)).unwrap_or(0)
}
pub fn stop_wake_proxy(id: &str) {
    if let Some(m) = WAKE_PROXIES.lock().unwrap().as_mut() {
        if let Some(p) = m.remove(id) {
            p.stop.store(true, Ordering::Relaxed);
        }
    }
}
pub fn stop_all_wake_proxies() {
    if let Some(m) = WAKE_PROXIES.lock().unwrap().as_mut() {
        for (_, p) in m.drain() { p.stop.store(true, Ordering::Relaxed); }
    }
}

/// Caller holds OP_LOCK (or is startup). Idempotent per id+port.
pub fn ensure_wake_proxy(root: &Path, o: &J) -> bool {
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
    if !matches!(ty, "tor" | "psiphon") { return false; }
    if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
        return false;
    }
    let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
    let stable = o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0);
    if id.is_empty() || stable == 0 { return false; }
    {
        let map = WAKE_PROXIES.lock().unwrap();
        if let Some(p) = map.as_ref().and_then(|m| m.get(&id)) {
            if p.stable_port == stable && !p.stop.load(Ordering::Relaxed) {
                return true;
            }
        }
    }
    stop_wake_proxy(&id);
    let listener = match TcpListener::bind(("127.0.0.1", stable)) {
        Ok(l) => l,
        Err(first) => {
            // Upgrade path: pre-sleep instance process still holds
            // the stable port. Stop it, take the port, and (unless
            // sleeping) restart it on its internal port via ensure.
            if crate::exitsvc::running_outbound(root, o) {
                panel_log::info(root, ty, &format!(
                    "wake proxy taking stable port {stable} from running '{}' (restarting on internal port)",
                    o.get("name").map(|v| v.as_str()).unwrap_or(&id)));
                crate::exitsvc::stop_outbound(root, o);
                std::thread::sleep(Duration::from_millis(300));
                match TcpListener::bind(("127.0.0.1", stable)) {
                    Ok(l) => {
                        if !is_sleeping(o)
                            && !crate::services::is_stopped(root,
                                &crate::exitsvc::instance_name(o)) {
                            spawn_ensure(root, o);
                        }
                        l
                    }
                    Err(e) => {
                        panel_log::error(root, ty, &format!(
                            "wake proxy bind 127.0.0.1:{stable} failed: {e}"));
                        return false;
                    }
                }
            } else {
                panel_log::error(root, ty, &format!(
                    "wake proxy bind 127.0.0.1:{stable} failed: {first}"));
                return false;
            }
        }
    };
    let _ = listener.set_nonblocking(true);
    let proxy = Arc::new(WakeProxy {
        root: root.to_path_buf(), id: id.clone(), stable_port: stable,
        open: AtomicUsize::new(0),
        last_activity: AtomicU64::new(0),
        stop: AtomicBool::new(false),
    });
    WAKE_PROXIES.lock().unwrap()
        .get_or_insert_with(HashMap::new)
        .insert(id.clone(), proxy.clone());
    panel_log::info(root, ty, &format!(
        "wake proxy listening on 127.0.0.1:{stable} for '{}' (internal {})",
        o.get("name").map(|v| v.as_str()).unwrap_or(&id),
        crate::exitsvc::internal_port(o)));
    std::thread::spawn(move || loop {
        if proxy.stop.load(Ordering::Relaxed) { break; }
        match listener.accept() {
            Ok((stream, _)) => {
                let p = proxy.clone();
                std::thread::spawn(move || handle_wake_conn(p, stream));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    });
    true
}

fn set_sleep_fields(root: &Path, id: &str, state: &str,
                    reason: &str, count_wake: bool) {
    // Caller holds OP_LOCK.
    let mut st = load(root);
    let mut outs = list(&st);
    if let Some(o) = outs.iter_mut().find(|x|
        x.get("id").map(|v| v.as_str()) == Some(id)) {
        o.set("sleep_state", J::s(state));
        if state == "sleeping" {
            o.set("healthy", J::Bool(false));
            o.set("last_error", J::s("sleeping — wakes on request"));
            o.set("last_slept_at", J::Num(now_s() as f64));
        }
        if state == "waking" {
            o.set("healthy", J::Bool(false));
            o.set("last_error", J::s(&format!(
                "waking ({reason}) — first request waits for bootstrap")));
            if count_wake {
                let c = o.get("wake_count").map(|v| v.as_f64()).unwrap_or(0.0);
                o.set("wake_count", J::Num(c + 1.0));
            }
        }
        st.set("outbounds", J::Arr(outs));
        save(root, &st);
    }
}

/// Trigger a wake if sleeping/down. Caller holds OP_LOCK.
/// Returns true if a wake is now in flight or already was.
fn trigger_wake_locked(root: &Path, id: &str, reason: &str) -> bool {
    let st = load(root);
    let outs = list(&st);
    let Some(o) = outs.iter().find(|x|
        x.get("id").map(|v| v.as_str()) == Some(id)).cloned()
        else { return false };
    if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
        return false;
    }
    if crate::services::is_stopped(root,
        &crate::exitsvc::instance_name(&o)) {
        return false;
    }
    let already = ENSURE_INFLIGHT.lock().unwrap().contains(&id.to_string());
    if sleep_state(&o) != "waking" {
        set_sleep_fields(root, id, "waking", reason, true);
        panel_log::info(root, o.get("type").map(|v| v.as_str()).unwrap_or(""),
            &format!("waking '{}' ({reason})",
                o.get("name").map(|v| v.as_str()).unwrap_or(id)));
    }
    if !already { spawn_ensure(root, &o); }
    true
}

fn handle_wake_conn(proxy: Arc<WakeProxy>, mut client: TcpStream) {
    proxy.open.fetch_add(1, Ordering::Relaxed);
    proxy.last_activity.store(now_s(), Ordering::Relaxed);
    let _ = client.set_nodelay(true);
    let root = proxy.root.clone();
    let id = proxy.id.clone();
    let mut upstream: Option<TcpStream> = None;
    let mut attempted_wake = false;
    let mut ty = String::new();
    // Resolve type once for the hold deadline.
    {
        let st = load(&root);
        if let Some(o) = find(&list(&st), &id) {
            ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
        }
    }
    let deadline = Instant::now()
        + Duration::from_secs(wake_timeout_secs(&ty));
    while Instant::now() < deadline {
        if proxy.stop.load(Ordering::Relaxed) { break; }
        let (internal, enabled, stopped, state) = {
            let st = load(&root);
            match find(&list(&st), &id) {
                Some(o) => (crate::exitsvc::internal_port(o),
                    o.get("enabled").map(|v| v.as_bool()).unwrap_or(false),
                    crate::services::is_stopped(&root,
                        &crate::exitsvc::instance_name(o)),
                    sleep_state(o)),
                None => (0, false, true, String::new()),
            }
        };
        if !enabled || stopped || internal == 0 { break; }
        match TcpStream::connect_timeout(
            &format!("127.0.0.1:{internal}").parse().unwrap(),
            Duration::from_millis(700)) {
            Ok(s) => { upstream = Some(s); break; }
            Err(_) => {
                let inflight = ENSURE_INFLIGHT.lock().unwrap()
                    .contains(&id);
                if attempted_wake && !inflight && state == "sleeping" {
                    // Wake already tried and failed: close held
                    // connection, fail-closed with error in row.
                    panel_log::error(&root, &ty, &format!(
                        "wake failed for '{id}'; closing held connection (fail-closed)"));
                    break;
                }
                if !inflight {
                    let _guard = OP_LOCK.lock().unwrap();
                    if trigger_wake_locked(&root, &id, "request") {
                        attempted_wake = true;
                    } else { break; }
                } else {
                    attempted_wake = true;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
    if let Some(mut up) = upstream {
        let _ = up.set_nodelay(true);
        proxy.last_activity.store(now_s(), Ordering::Relaxed);
        if let (Ok(mut c2), Ok(mut u2)) =
            (client.try_clone(), up.try_clone()) {
            let p2 = proxy.clone();
            std::thread::spawn(move || {
                copy_activity(&mut c2, &mut u2, &p2);
                let _ = u2.shutdown(std::net::Shutdown::Write);
            });
        }
        copy_activity(&mut up, &mut client, &proxy);
        let _ = client.shutdown(std::net::Shutdown::Write);
    }
    proxy.open.fetch_sub(1, Ordering::Relaxed);
    proxy.last_activity.store(now_s(), Ordering::Relaxed);
}

fn copy_activity(from: &mut TcpStream, to: &mut TcpStream,
                 proxy: &WakeProxy) {
    let mut buf = [0u8; 16384];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                proxy.last_activity.store(now_s(), Ordering::Relaxed);
                if to.write_all(&buf[..n]).is_err() { break; }
            }
        }
    }
}

/// Sleep one instance now. Caller holds OP_LOCK.
pub fn sleep_now_locked(root: &Path, id: &str, reason: &str)
    -> Result<String, (u16, String)> {
    let st = load(root);
    let outs = list(&st);
    let o = find(&outs, id).cloned()
        .ok_or((404u16, "no such outbound id".to_string()))?;
    let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
    if !matches!(ty, "tor" | "psiphon") {
        return Err((400, "only Tor/Psiphon instances can sleep".into()));
    }
    if wake_proxy_open(id) > 0 {
        return Err((409, format!(
            "'{}' has open connections; not sleeping",
            o.get("name").map(|v| v.as_str()).unwrap_or(id))));
    }
    ensure_wake_proxy(root, &o);
    crate::exitsvc::stop_outbound(root, &o);
    set_sleep_fields(root, id, "sleeping", reason, false);
    panel_log::info(root, ty, &format!("'{}' sleeping ({reason}); wake proxy holds port {}",
        o.get("name").map(|v| v.as_str()).unwrap_or(id),
        o.get("port").map(|v| v.as_f64() as u16).unwrap_or(0)));
    Ok(format!("{} sleeping", o.get("name").map(|v| v.as_str()).unwrap_or(id)))
}
/// Wake one instance now. Caller holds OP_LOCK.
pub fn wake_now_locked(root: &Path, id: &str, reason: &str)
    -> Result<String, (u16, String)> {
    let st = load(root);
    let outs = list(&st);
    let o = find(&outs, id).cloned()
        .ok_or((404u16, "no such outbound id".to_string()))?;
    if !matches!(o.get("type").map(|v| v.as_str()),
                 Some("tor") | Some("psiphon")) {
        return Err((400, "only Tor/Psiphon instances sleep/wake".into()));
    }
    ensure_wake_proxy(root, &o);
    if crate::exitsvc::running_outbound(root, &o)
        && o.get("healthy").map(|v| v.as_bool()).unwrap_or(false) {
        return Ok(format!("{} already awake",
            o.get("name").map(|v| v.as_str()).unwrap_or(id)));
    }
    if trigger_wake_locked(root, id, reason) {
        Ok(format!("{} waking ({reason})",
            o.get("name").map(|v| v.as_str()).unwrap_or(id)))
    } else {
        Err((409, "instance disabled or stopped-flag set; press Start first".into()))
    }
}

pub fn sleep_service(root: &Path, id: &str)
    -> Result<String, (u16, String)> {
    let _guard = OP_LOCK.lock().unwrap();
    sleep_now_locked(root, id, "manual")
}
pub fn wake_service(root: &Path, id: &str)
    -> Result<String, (u16, String)> {
    let _guard = OP_LOCK.lock().unwrap();
    wake_now_locked(root, id, "manual")
}

/// Pure idle decision (unit-tested): sleep when enabled, window
/// set, awake, no open connections, idle for the full window.
pub fn should_sleep(sleep_after_min: u64, state: &str, open: u64,
                    last_activity: u64, now: u64) -> bool {
    sleep_after_min > 0 && state == "awake" && open == 0
        && last_activity > 0
        && now.saturating_sub(last_activity) >= sleep_after_min * 60
}

fn idle_tick(root: &Path) {
    if crate::services::is_stopped(root, "all") { return; }
    let (ob_data, _) = crate::sandbox::outbound_traffic(root);
    let now = now_s();
    let _guard = OP_LOCK.lock().unwrap();
    let st = load(root);
    let outs = list(&st);
    for o in &outs {
        let ty = o.get("type").map(|v| v.as_str()).unwrap_or("");
        if !matches!(ty, "tor" | "psiphon") { continue; }
        if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
            continue;
        }
        ensure_wake_proxy(root, o);
        let id = o.get("id").map(|v| v.as_str()).unwrap_or("");
        let window = sleep_after_minutes(o);
        if window == 0 || sleep_state(o) != "awake" { continue; }
        if !crate::exitsvc::running_outbound(root, o) { continue; }
        let (up, down, clash_open) =
            ob_data.get(id).copied().unwrap_or((0, 0, 0));
        let total = up + down;
        let traffic_activity = {
            let mut map = TRAFFIC_SEEN.lock().unwrap();
            let map = map.get_or_insert_with(HashMap::new);
            match map.get(id) {
                Some(&(prev_total, last_change)) => {
                    if total != prev_total {
                        map.insert(id.to_string(), (total, now));
                        now
                    } else { last_change }
                }
                None => {
                        let seed = o.get("last_activity_at")
                            .map(|v| v.as_f64() as u64).unwrap_or(0);
                        let seed = if seed > 0 { seed } else { now };
                        map.insert(id.to_string(), (total, seed));
                        seed
                    }
            }
        };
        let activity = [
            o.get("last_activity_at").map(|v| v.as_f64() as u64).unwrap_or(0),
            o.get("last_woke_at").map(|v| v.as_f64() as u64).unwrap_or(0),
            wake_proxy_activity(id),
            traffic_activity,
        ].into_iter().max().unwrap_or(0);
        let open = wake_proxy_open(id) as u64 + clash_open;
        if should_sleep(window, &sleep_state(o), open, activity, now) {
            let _ = sleep_now_locked(root, id, "idle");
        }
    }
}

/// Panel-startup: wake proxies for every enabled instance
/// (sleeping ones stay down), idle monitor thread once.
pub fn wake_background(root: PathBuf) {
    {
        let _guard = OP_LOCK.lock().unwrap();
        let st = load(&root);
        for o in &list(&st) { ensure_wake_proxy(&root, o); }
    }
    if IDLE_MONITOR.swap(true, Ordering::Relaxed) { return; }
    std::thread::spawn(move || loop {
        let poll: u64 = std::env::var("GAK_IDLE_POLL_SECS").ok()
            .and_then(|v| v.parse().ok()).unwrap_or(15).clamp(1, 300);
        std::thread::sleep(Duration::from_secs(poll));
        idle_tick(&root);
    });
}


/// Autostart / self-heal: every ENABLED tor/psiphon instance must
/// be running without anyone clicking Test — after panel start,
/// reinstall, sandbox restart, or the process dying. `force`
/// (panel startup) ignores backoff; periodic calls back off
/// 60s doubling to 600s per failing instance, no restart storm.
/// Fail-closed: instances are marked unhealthy/bootstrapping
/// until ensure proves the SOCKS tunnel.
pub fn autostart_services(root: &Path, force: bool) {
 let _guard = OP_LOCK.lock().unwrap();
 let mut state = load(root);
 let mut outs = list(&state);
 let now = now_s();
 let mut changed = false;
 let mut to_spawn: Vec<J> = Vec::new();
 let mut to_spawn_awg: Vec<J> = Vec::new();
 let mut to_spawn_xray: Vec<J> = Vec::new();
 for o in outs.iter_mut() {
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
 if matches!(ty.as_str(), "warp" | "wireguard" | "firefox")
        && o.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
        && crate::sandbox::outbound_has_awg(o) {
        // AWG helpers: always-on while enabled. Self-heal with
        // the same backoff; all-AWG marked bootstrapping until
        // a helper proves egress.
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
 let key = format!("awg:{id}");
 let any_running = profiles(o).iter().enumerate()
            .any(|(i, (_, c))| crate::sandbox::wg_is_awg(c)
                 && crate::awg::running(root,
                     &crate::awg::instance_name(&id, i)));
 let healthy = o.get("healthy").map(|v| v.as_bool()).unwrap_or(false);
 if any_running && healthy && !force { continue; }
 if ENSURE_INFLIGHT.lock().unwrap().contains(&key) { continue; }
 if !force {
 let bo = ENSURE_BACKOFF.lock().unwrap();
 if let Some((_, last, fails)) = bo.iter().find(|(i, _, _)| i == &key) {
 let wait = (60u64 << (*fails).min(4)).min(600);
 if now.saturating_sub(*last) < wait { continue; }
            }
        }
 if crate::sandbox::outbound_all_awg(o) && (!any_running || !healthy) {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(
                "AWG helper bootstrapping\u{2026} (autostart)"));
 changed = true;
        }
 panel_log::info(root, "awg", &format!(
            "autostart: ensuring AWG helpers for '{}' (running={any_running})",
 o.get("name").map(|v| v.as_str()).unwrap_or(&id)));
 to_spawn_awg.push(o.clone());
 continue;
    }
 if crate::xray::needs_xray(o)
        && o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
        // Xray helpers: always-on while enabled, same backoff;
        // unhealthy/bootstrapping until egress is proven.
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
 let key = format!("xray:{id}");
 let running = crate::xray::running(root,
            &crate::xray::instance_name(&id));
 let healthy = o.get("healthy").map(|v| v.as_bool()).unwrap_or(false);
 if running && healthy && !force { continue; }
 if ENSURE_INFLIGHT.lock().unwrap().contains(&key) { continue; }
 if !force {
 let bo = ENSURE_BACKOFF.lock().unwrap();
 if let Some((_, last, fails)) = bo.iter().find(|(i, _, _)| i == &key) {
 let wait = (60u64 << (*fails).min(4)).min(600);
 if now.saturating_sub(*last) < wait { continue; }
            }
        }
 if !running || !healthy {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(
                "Xray helper bootstrapping\u{2026} (autostart)"));
 changed = true;
        }
 panel_log::info(root, "xray", &format!(
            "autostart: ensuring Xray helper for '{}' (running={running})",
 o.get("name").map(|v| v.as_str()).unwrap_or(&id)));
 to_spawn_xray.push(o.clone());
 continue;
    }
 if !matches!(ty.as_str(), "tor" | "psiphon") { continue; }
 if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) { continue; }
 ensure_wake_proxy(root, o);
        // Sleeping instances stay down; wake proxy wakes on request.
 if is_sleeping(o) { continue; }
        // Nuclear/per-service stop: never resurrect until Start.
 if crate::services::is_stopped(root,
            &crate::exitsvc::instance_name(o)) { continue; }
 let id = o.get("id").map(|v| v.as_str()).unwrap_or("").to_string();
 let running = crate::exitsvc::running_outbound(root, o);
 let healthy = o.get("healthy").map(|v| v.as_bool()).unwrap_or(false);
 if running && healthy && !force { continue; }
 if ENSURE_INFLIGHT.lock().unwrap().contains(&id) { continue; }
 if !force {
 let bo = ENSURE_BACKOFF.lock().unwrap();
 if let Some((_, last, fails)) = bo.iter().find(|(i, _, _)| i == &id) {
 let wait = (60u64 << (*fails).min(4)).min(600);
 if now.saturating_sub(*last) < wait { continue; }
            }
        }
 if !running || !healthy {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(
                "bootstrapping\u{2026} (autostart)"));
 changed = true;
        }
 panel_log::info(root, &ty, &format!(
            "autostart: ensuring '{}' (running={running})",
 o.get("name").map(|v| v.as_str()).unwrap_or(&id)));
 to_spawn.push(o.clone());
    }
 if changed {
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
    }
 drop(_guard);
 for o in &to_spawn { spawn_ensure(root, o); }
 for o in &to_spawn_awg { spawn_awg_ensure(root, o); }
 for o in &to_spawn_xray { spawn_xray_ensure(root, o); }
}

/// Refresh health after create/edit: probe TCP exits, mark
/// WireGuard pending-test, direct always healthy. Tor/Psiphon
/// health is set by their service ensure/test flow.
fn refresh_health(root: &Path, o: &mut J) {
 if !o.get("enabled").map(|v| v.as_bool()).unwrap_or(false) {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s("disabled"));
 return;
    }
 let ty = o.get("type").map(|v| v.as_str()).unwrap_or("").to_string();
 let name = o.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 match ty.as_str() {
        "direct" => { o.set("healthy", J::Bool(true)); o.set("last_error", J::s("")); }
        "warp" | "wireguard" => {
 match profiles(o).iter().find_map(|(n, c)|
     crate::sandbox::wg_config_error(c).map(|e| format!("profile '{n}': {e}"))) {
 Some(e) => {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(&e));
                }
 None => {
 if crate::sandbox::outbound_has_awg(o) {
                    // AWG helpers ensure in background; all-AWG
                    // stays unhealthy (fail-closed) until one
                    // proves egress, mixed stays routable via
                    // the plain profiles meanwhile.
 let all_awg = crate::sandbox::outbound_all_awg(o);
 o.set("healthy", J::Bool(!all_awg));
 o.set("last_error", J::s(
                        "AWG helper bootstrapping\u{2026} (Test waits for a verdict)"));
 spawn_awg_ensure(root, o);
                } else {
 o.set("healthy", J::Bool(true));
 o.set("last_error", J::s(
                        "not exit-tested yet; run Test to verify UDP egress"));
                }
                }
            }
        }
        "firefox" if !profiles(o).is_empty() => {
 match profiles(o).iter().find_map(|(n, c)|
     crate::sandbox::wg_config_error(c).map(|e| format!("profile '{n}': {e}"))) {
 Some(e) => {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(&e));
                }
 None => {
 if crate::sandbox::outbound_has_awg(o) {
                    // AWG helpers ensure in background; all-AWG
                    // stays unhealthy (fail-closed) until one
                    // proves egress, mixed stays routable via
                    // the plain profiles meanwhile.
 let all_awg = crate::sandbox::outbound_all_awg(o);
 o.set("healthy", J::Bool(!all_awg));
 o.set("last_error", J::s(
                        "AWG helper bootstrapping\u{2026} (Test waits for a verdict)"));
 spawn_awg_ensure(root, o);
                } else {
 o.set("healthy", J::Bool(true));
 o.set("last_error", J::s(
                        "not exit-tested yet; run Test to verify UDP egress"));
                }
                }
            }
        }
        "tor" | "psiphon" => {
 ensure_wake_proxy(root, o);
 if is_sleeping(o) {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s("sleeping — wakes on request"));
            } else {
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(
                    "bootstrapping\u{2026} (Test waits for a verdict)"));
 spawn_ensure(root, o);
            }
        }
        // UDP-based proxies: a TCP probe would falsely mark them
        // down. Routable but unproven (like WireGuard) until Test
        // runs the real sing-box exit check; if the server/UDP
        // path is dead, connections fail closed in sing-box —
        // never a silent direct fallback.
        "hysteria2" | "tuic" => {
 o.set("healthy", J::Bool(true));
 o.set("last_error", J::s(
                "not exit-tested yet; run Test to verify UDP egress"));
        }
        _ if crate::xray::needs_xray(o) => {
            // Encryption/xhttp: a bare TCP probe proves nothing
            // about the helper path. Fail-closed until the Xray
            // helper proves egress (Test waits for a verdict).
 o.set("healthy", J::Bool(false));
 o.set("last_error", J::s(
                "Xray helper bootstrapping\u{2026} (Test waits for a verdict)"));
 spawn_xray_ensure(root, o);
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
        ("GET", "/api/outbounds/export") => Ok(export_backup(root)),
        ("POST", "/api/outbounds/import") => {
            let j = parse(body)?;
            if j.get("backup").is_some() {
                import_backup(root, &j)
            } else {
                import_text(root, &j)
            }
        }
        ("POST", "/api/outbounds/link") => {
            let j = parse(body)?;
            let id = j.get("id").map(|v| v.as_str()).unwrap_or("");
            outbound_link(root, id)
        }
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
 outs.push(o);
 assign_instance_ports(&mut outs);
 state.set("outbounds", J::Arr(outs.clone()));
 save(root, &state);
 let mut o = outs.pop().unwrap();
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
 let old = outs[idx].clone();
 outs[idx] = o;
 assign_instance_ports(&mut outs);
                // Stop the old instance when it no longer exists
                // as such: type changed away, disabled, or its
                // allocated port (hence service name) moved.
 let old_ty = old.get("type").map(|v| v.as_str()).unwrap_or("");
 if old_ty == "tor" || old_ty == "psiphon" {
 let new_ty = outs[idx].get("type").map(|v| v.as_str()).unwrap_or("");
 let new_en = outs[idx].get("enabled").map(|v| v.as_bool()).unwrap_or(false);
 if new_ty != old_ty || !new_en
                        || crate::exitsvc::instance_name(&old)
                           != crate::exitsvc::instance_name(&outs[idx]) {
 stop_wake_proxy(id_req);
 crate::exitsvc::stop_outbound(root, &old);
                    }
                }
 if crate::sandbox::outbound_has_awg(&old)
                    && (profiles(&old) != profiles(&outs[idx])
                        || !outs[idx].get("enabled")
                            .map(|v| v.as_bool()).unwrap_or(false)) {
 crate::awg::stop_outbound(root, &old);
                }
 if crate::xray::needs_xray(&old)
                    && (!crate::xray::needs_xray(&outs[idx])
                        || !outs[idx].get("enabled")
                            .map(|v| v.as_bool()).unwrap_or(false)
                        || crate::xray::helper_config(&old).render()
                           != crate::xray::helper_config(&outs[idx])
                               .render()) {
 crate::xray::stop_outbound(root, &old);
                }
 if sleep_after_minutes(&outs[idx]) == 0 && is_sleeping(&outs[idx]) {
                // Always-on pin: wake now.
 outs[idx].set("sleep_state", J::s("awake"));
            }
 state.set("outbounds", J::Arr(outs.clone()));
 save(root, &state);
 let mut o = outs[idx].clone();
 refresh_health(root, &mut o);
 outs[idx] = o;
 panel_log::info(root, "outbound", &format!("edited '{}' id={id_req}",
 outs[idx].get("name").map(|v| v.as_str()).unwrap_or("")));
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
 if let Some(victim) = outs.iter()
                .find(|o| o.get("id").map(|v| v.as_str()) == Some(id)).cloned() {
 if matches!(victim.get("type").map(|v| v.as_str()),
 Some("tor") | Some("psiphon")) {
 stop_wake_proxy(id);
 crate::exitsvc::stop_outbound(root, &victim);
                }
 if crate::sandbox::outbound_has_awg(&victim) {
 crate::awg::stop_outbound(root, &victim);
                }
 if crate::xray::needs_xray(&victim) {
 crate::xray::stop_outbound(root, &victim);
                }
            }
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
 state.set("outbounds", J::Arr(outs.clone()));
 save(root, &state);
 if en { refresh_health(root, &mut outs[idx]); }
 else if crate::xray::needs_xray(&outs[idx]) {
 let victim = outs[idx].clone();
 crate::xray::stop_outbound(root, &victim);
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s("disabled"));
            }
 else if crate::sandbox::outbound_has_awg(&outs[idx]) {
 let victim = outs[idx].clone();
 crate::awg::stop_outbound(root, &victim);
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s("disabled"));
            }
 else if matches!(outs[idx].get("type").map(|v| v.as_str()),
 Some("tor") | Some("psiphon")) {
 let victim = outs[idx].clone();
 stop_wake_proxy(id);
 crate::exitsvc::stop_outbound(root, &victim);
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s("disabled"));
            }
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
 state.set("outbounds", J::Arr(outs.clone()));
 state.set("active_id", J::s(id));
 save(root, &state);
 refresh_health(root, &mut outs[idx]);
 let healthy = usable(&outs[idx]);
 let last_error = outs[idx].get("last_error")
                .map(|v| v.as_str().to_string()).unwrap_or_default();
 state.set("outbounds", J::Arr(outs));
 state.set("active_id", J::s(id));
 save(root, &state);
 if healthy || last_error.starts_with("bootstrapping") {
 panel_log::info(root, "outbound", &format!(
                    "activated id={id} ({})",
 if healthy { "healthy" } else { "bootstrapping, fail-closed until up" }));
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
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 let state = load(root);
 let outs = list(&state);
 let target = if id.is_empty() { None }
 else { find(&outs, id).cloned() };
 if !id.is_empty() && target.is_none() {
 return Err((404, "no such outbound id".into()));
            }
 let msg = crate::exitsvc::tor_new_identity(root, target.as_ref())
                .map_err(|e| (502u16, e))?;
 panel_log::info(root, "outbound", &msg);
 Ok(status_json(root))
        }
        ("POST", "/api/outbounds/sleep") => {
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 sleep_now_locked(root, id, "manual")?;
 Ok(status_json(root))
        }
        ("POST", "/api/outbounds/wake") => {
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 wake_now_locked(root, id, "manual")?;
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
 let name = if name.is_empty() { "WARP" } else { name };
 if name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
 return Err((400, "name is required (max 64 chars)".into()));
    }
 let profile = crate::bridge::warp_register_profile()
                .and_then(|p| crate::sandbox::normalize_wg_config(&p))
                .map_err(|e| { panel_log::error(root, "outbound",
                    &format!("WARP auto-register failed: {e}")); (502u16, e) })?;
 let mut state = load(root);
 let mut outs = list(&state);
 let id = new_id(name, &outs);
 let mut o = blank_outbound(&id, name, "warp");
 set_profiles(&mut o, &[(name.to_string(), profile)]);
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
    // Test is an explicit action: it wakes a sleeping instance.
 if ty == "tor" || ty == "psiphon" {
 ensure_wake_proxy(root, &outs[idx]);
 if is_sleeping(&outs[idx]) {
 let _ = wake_now_locked(root, id, "test");
            // wake_now spawns ensure in background; the direct
            // ensure below waits on the same bootstrap.
            let st2 = load(root);
            outs = list(&st2);
        }
 if let Err(e) = crate::exitsvc::ensure(root, &outs[idx]) {
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s(&e));
 if sleep_after_minutes(&outs[idx]) > 0 {
 outs[idx].set("sleep_state", J::s("sleeping"));
            }
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
 panel_log::error(root, &ty, &format!("test '{name}': {e}"));
 return Err((502, e));
        }
    }
    // Xray helper (encryption/xhttp): must prove egress before
    // any verdict; failure is the test failure, fail-closed.
 if crate::xray::needs_xray(&outs[idx]) {
 if let Err(e) = crate::xray::ensure_outbound(root, &outs[idx]) {
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s(&e));
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
 panel_log::error(root, "xray", &format!("test '{name}': {e}"));
 return Err((502, e));
        }
    }
    // AWG profiles: helpers must be running before any verdict.
    // All-AWG + ensure failure = test failure with the real
    // reason; mixed proceeds (plain profiles may still pass,
    // per-profile rows show the AWG verdict).
 if crate::sandbox::outbound_has_awg(&outs[idx]) {
 if let Err(e) = crate::awg::ensure_outbound(root, &outs[idx]) {
 if crate::sandbox::outbound_all_awg(&outs[idx]) {
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s(&e));
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
 panel_log::error(root, "awg", &format!("test '{name}': {e}"));
 return Err((502, e));
            }
        }
    }
    // Multi-profile WireGuard: per-profile verdicts. Prefer
    // clash_api delay per endpoint tag (live sing-box); if the
    // controller is unreachable, fall back to a real exit test
    // per profile. Overall ok = at least one profile alive;
    // exit_ip/probe_ms come from the fastest alive profile.
 let profs = profiles(&outs[idx]);
 if matches!(ty.as_str(), "warp" | "wireguard" | "firefox") && profs.len() > 1 {
 let tag = tag(&outs[idx]);
 let mut rows: Vec<J> = Vec::new();
 let mut clash_down = false;
 for (i, (pname, cfg)) in profs.iter().enumerate() {
 let ptag = format!("{tag}-p{}", i + 1);
 let started = Instant::now();
 let (ok, delay, exit_ip, error) = if clash_down {
 (false, 0.0, String::new(), String::new())
            } else {
 match crate::sandbox::clash_delay(root, &ptag) {
 Ok(ms) => (true, ms, String::new(), String::new()),
 Err((true, _)) => { clash_down = true;
 (false, 0.0, String::new(), String::new()) }
 Err((false, e)) => (false, 0.0, String::new(), e),
                }
            };
 let (ok, delay, exit_ip, error) = if clash_down && !ok && error.is_empty() {
                // Fallback: temp sing-box exit test for this
                // profile (AWG = socks to its helper).
 match crate::sandbox::profile_part(&outs[idx], i, pname, cfg, &ptag) {
 Ok(ep) => {
 match crate::sandbox::test_outbound(root, &ep) {
 Ok(info) => (true, started.elapsed().as_secs_f64() * 1000.0,
 info.get("exit_ip").map(|v| v.as_str()).unwrap_or("").to_string(),
 info.get("note").map(|v| v.as_str()).unwrap_or("").to_string()),
 Err(e) => (false, 0.0, String::new(), e),
                        }
                    }
 Err(e) => (false, 0.0, String::new(), e),
                }
            } else { (ok, delay, exit_ip, error) };
 rows.push(obj(vec![
                ("name", J::s(pname)), ("tag", J::s(&ptag)),
                ("ok", J::Bool(ok)),
                ("delay_ms", if ok { J::Num(delay) } else { J::Null }),
                ("exit_ip", J::s(&exit_ip)),
                ("error", J::s(&error)),
            ]));
        }
 let alive: Vec<&J> = rows.iter()
            .filter(|r| r.get("ok").map(|v| v.as_bool()).unwrap_or(false)).collect();
 let fastest = alive.iter().min_by(|a, b|
 a.get("delay_ms").map(|v| v.as_f64()).unwrap_or(f64::MAX)
                .partial_cmp(&b.get("delay_ms").map(|v| v.as_f64())
                    .unwrap_or(f64::MAX)).unwrap());
 let test_ok = fastest.is_some();
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 outs[idx].set("healthy", J::Bool(test_ok));
 if let Some(f) = fastest {
 outs[idx].set("probe_ms", f.get("delay_ms").cloned().unwrap_or(J::Num(0.0)));
 let ip = f.get("exit_ip").map(|v| v.as_str()).unwrap_or("");
 if !ip.is_empty() { outs[idx].set("exit_ip", J::s(ip)); }
 outs[idx].set("last_error", J::s(&format!(
                "{}/{} profiles alive; fastest '{}'",
 alive.len(), profs.len(),
 f.get("name").map(|v| v.as_str()).unwrap_or(""))));
        } else {
 outs[idx].set("last_error", J::s(&format!(
                "no profile alive (0/{}): {}", profs.len(),
 rows.iter().map(|r| format!("{}: {}",
 r.get("name").map(|v| v.as_str()).unwrap_or(""),
 r.get("error").map(|v| v.as_str()).unwrap_or("")))
                    .collect::<Vec<_>>().join("; "))));
        }
 panel_log::info(root, "outbound", &format!(
            "test '{name}' multi-profile ok={test_ok} alive={}/{}",
 alive.len(), profs.len()));
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
 let mut resp = parse_json(&status_json(root)).unwrap_or_else(|_| obj(vec![]));
 resp.set("test_ok", J::Bool(test_ok));
 resp.set("test", obj(vec![
            ("ok", J::Bool(test_ok)),
            ("method", J::s(if clash_down { "exit-test" } else { "clash-delay" })),
            ("profiles", J::Arr(rows)),
        ]));
 return Ok(resp.render());
    }
 let outbound = match crate::sandbox::outbound_json(&outs[idx]) {
 Ok(o) => o,
 Err(e) => {
 outs[idx].set("healthy", J::Bool(false));
 outs[idx].set("last_error", J::s(&e));
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 state.set("outbounds", J::Arr(outs));
 save(root, &state);
 panel_log::error(root, &ty, &format!("test '{name}': {e}"));
 return Err((400, e));
        }
    };
 let result = crate::sandbox::test_outbound(root, &outbound);
 outs[idx].set("last_test_at", J::Num(now_s() as f64));
 match result {
 Ok(info) => {
 outs[idx].set("healthy", J::Bool(true));
 if ty == "tor" || ty == "psiphon" {
 outs[idx].set("sleep_state", J::s("awake"));
 outs[idx].set("last_woke_at", J::Num(now_s() as f64));
 outs[idx].set("last_activity_at", J::Num(now_s() as f64));
        }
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


// ---------------- backup / restore ----------------
//
// Export = full outbound records INCLUDING secrets (WG private
// keys, proxy passwords) + routing rules + per-user assignments
// (by user name; no UUIDs/tokens). The UI warns before download.
// Import validates every entry with the same validators as
// create/edit. Replace is all-or-nothing: any invalid entry
// refuses the whole restore, nothing half-applies. Merge skips
// exact duplicates (dup_key), renames name collisions, remaps
// ids that collide, keeps the current active outbound.

const BACKUP_KIND: &str = "grandgetta-outbounds-backup";

fn backup_record(o: &J) -> J {
    let mut r = obj(vec![]);
    for k in ["id", "name", "type", "enabled", "host", "port",
              "username", "password", "wg_config", "profiles", "region",
              "control_port", "uuid", "flow", "security", "sni",
              "fingerprint", "public_key", "short_id", "transport",
              "path", "service_name", "ws_host",
              // v1.6.0 proxy fields (+ extra pass-through).
              "server", "method", "cipher", "alter_id", "encryption",
              "packet_encoding", "alpn", "allow_insecure",
              "pin_sha256", "obfs", "obfs_password", "up_mbps",
              "down_mbps", "congestion_control", "udp_relay_mode",
              "disable_sni", "reduce_rtt", "extra",
              "certificate_public_key_sha256",
              "sleep_after_minutes"] {
        if let Some(v) = o.get(k) { r.set(k, v.clone()); }
    }
    r
}

fn users_doc(root: &Path) -> Option<(PathBuf, J)> {
    let base = panel_log::base_dir(root);
    for cand in [base.join("users.json"), root.join("users.json")] {
        if let Some(doc) = read_json(&cand) {
            if doc.get("users").is_some() { return Some((cand, doc)); }
        }
    }
    None
}

pub fn export_backup(root: &Path) -> String {
    let state = load(root);
    let assignments: Vec<J> = users_doc(root)
        .and_then(|(_, d)| d.get("users").map(|v| v.as_arr().to_vec()))
        .unwrap_or_default().iter()
        .filter(|u| !u.get("outbound_id").map(|v| v.as_str()).unwrap_or("").is_empty()
            || u.get("sub_outbounds").map(|v| !v.as_arr().is_empty()).unwrap_or(false))
        .map(|u| obj(vec![
            ("user", u.get("name").cloned().unwrap_or(J::s(""))),
            ("outbound_id", u.get("outbound_id").cloned().unwrap_or(J::s(""))),
            ("sub_outbounds", u.get("sub_outbounds").cloned()
                .unwrap_or(J::Arr(Vec::new()))),
        ])).collect();
    obj(vec![
        ("kind", J::s(BACKUP_KIND)),
        ("version", J::Num(1.0)),
        ("exported_at", J::Num(now_s() as f64)),
        ("contains_secrets", J::Bool(true)),
        ("active_id", J::s(&active_id(&state))),
        ("outbounds", J::Arr(list(&state).iter().map(backup_record).collect())),
        ("rules", J::Arr(load_rules(root))),
        ("assignments", J::Arr(assignments)),
        ("sub_default_outbound_id", J::s(
            sub_settings(root).get("default_outbound_id")
                .map(|v| v.as_str()).unwrap_or(""))),
    ]).render()
}

struct ImportPlan {
    outs: Vec<J>,
    active: String,
    rules: Vec<J>,
    id_map: Vec<(String, String)>,
    imported: Vec<String>,
    skipped: Vec<String>,
    errors: Vec<J>,
}

fn plan_import(root: &Path, backup: &J, mode: &str)
    -> Result<ImportPlan, (u16, String)>
{
    if backup.get("kind").map(|v| v.as_str()) != Some(BACKUP_KIND) {
        return Err((400, format!(
            "not a Grandgetta outbounds backup (kind must be {BACKUP_KIND})")));
    }
    let entries = backup.get("outbounds").map(|v| v.as_arr().to_vec())
        .unwrap_or_default();
    if entries.is_empty() || entries.len() > 128 {
        return Err((400, "backup must contain 1..128 outbounds".into()));
    }
    let state = load(root);
    let mut outs: Vec<J> = if mode == "replace" {
        vec![blank_outbound("direct", "Direct", "direct")]
    } else {
        list(&state)
    };
    if !outs.iter().any(|o| o.get("id").map(|v| v.as_str()) == Some("direct")) {
        outs.insert(0, blank_outbound("direct", "Direct", "direct"));
    }
    let mut plan = ImportPlan {
        outs: Vec::new(), active: active_id(&state), rules: Vec::new(),
        id_map: Vec::new(), imported: Vec::new(),
        skipped: Vec::new(), errors: Vec::new(),
    };
    for (i, e) in entries.iter().enumerate() {
        let name = e.get("name").map(|v| v.as_str()).unwrap_or("?");
        let old_id = e.get("id").map(|v| v.as_str().trim()).unwrap_or("");
        if e.get("type").map(|v| v.as_str()) == Some("direct") {
            plan.id_map.push((old_id.to_string(), "direct".into()));
            plan.skipped.push(format!("{name} (Direct always exists)"));
            continue;
        }
        let mut o = match validate(e, None) {
            Ok(o) => o,
            Err((_, msg)) => {
                plan.errors.push(obj(vec![
                    ("index", J::Num(i as f64)),
                    ("name", J::s(name)),
                    ("error", J::s(&msg)),
                ]));
                continue;
            }
        };
        // Tor/Psiphon loopback port from backup is a hint only;
        // assign_instance_ports reallocates on collision.
        if matches!(o.get("type").map(|v| v.as_str()), Some("tor") | Some("psiphon")) {
            let p = e.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
            o.set("port", J::Num(p));
            o.set("control_port", e.get("control_port").cloned()
                .unwrap_or(J::Num(0.0)));
        }
        if let Some(dup) = outs.iter().find(|x| dup_key(x) == dup_key(&o)) {
            let dup_id = dup.get("id").map(|v| v.as_str()).unwrap_or("")
                .to_string();
            plan.id_map.push((old_id.to_string(), dup_id));
            plan.skipped.push(format!(
                "{name} (exact duplicate of '{}')",
                dup.get("name").map(|v| v.as_str()).unwrap_or("?")));
            continue;
        }
        // Name collision with different config: rename, never clash.
        let mut new_name = name.to_string();
        if outs.iter().any(|x| x.get("name").map(|v| v.as_str())
            == Some(new_name.as_str())) {
            new_name = format!("{name} (imported)");
            let mut n = 2;
            while outs.iter().any(|x| x.get("name").map(|v| v.as_str())
                == Some(new_name.as_str())) {
                new_name = format!("{name} (imported {n})");
                n += 1;
            }
        }
        o.set("name", J::s(&new_name));
        // Keep the backup id when free (assignments/rules/active
        // then map 1:1); remap safely on collision.
        let want = slug(old_id);
        let id = if !want.is_empty() && want != "direct"
            && find(&outs, &want).is_none() {
            want
        } else {
            new_id(&new_name, &outs)
        };
        o.set("id", J::s(&id));
        o.set("healthy", J::Bool(false));
        o.set("last_error", J::s("imported; not tested yet"));
        plan.id_map.push((old_id.to_string(), id.clone()));
        plan.imported.push(format!("{new_name} ({})",
            o.get("type").map(|v| v.as_str()).unwrap_or("")));
        outs.push(o);
    }
    let map_id = |id: &str, plan: &ImportPlan| -> Option<String> {
        if id == "blocked" { return Some("blocked".into()); }
        plan.id_map.iter().find(|(a, _)| a == id).map(|(_, b)| b.clone())
            .or_else(|| find(&outs, id).map(|_| id.to_string()))
    };
    // Rules: validate against the RESULTING outbound set.
    let mut rules: Vec<J> = if mode == "replace" {
        Vec::new()
    } else {
        load_rules(root)
    };
    for (i, r) in backup.get("rules").map(|v| v.as_arr().to_vec())
        .unwrap_or_default().iter().enumerate() {
        let mut body = r.clone();
        let oid = r.get("outbound_id").map(|v| v.as_str()).unwrap_or("");
        match map_id(oid, &plan) {
            Some(mapped) => body.set("outbound_id", J::s(&mapped)),
            None => {
                plan.errors.push(obj(vec![
                    ("index", J::Num(i as f64)),
                    ("name", J::s(&format!("rule {}",
                        r.get("name").map(|v| v.as_str()).unwrap_or("?")))),
                    ("error", J::s(&format!(
                        "rule points at unknown outbound '{oid}'"))),
                ]));
                continue;
            }
        }
        match validate_rule_in(&body, None, &outs) {
            Ok(mut nr) => {
                let dup = rules.iter().any(|x|
                    x.get("match_type").map(|v| v.as_str())
                        == nr.get("match_type").map(|v| v.as_str())
                    && x.get("value").map(|v| v.as_str())
                        == nr.get("value").map(|v| v.as_str())
                    && x.get("outbound_id").map(|v| v.as_str())
                        == nr.get("outbound_id").map(|v| v.as_str()));
                if dup {
                    plan.skipped.push(format!("rule {} (duplicate)",
                        nr.get("name").map(|v| v.as_str()).unwrap_or("?")));
                    continue;
                }
                let rid = new_id(&format!("rule-{}",
                    nr.get("value").map(|v| v.as_str()).unwrap_or("x")),
                    &rules);
                nr.set("id", J::s(&rid));
                rules.push(nr);
            }
            Err((_, msg)) => plan.errors.push(obj(vec![
                ("index", J::Num(i as f64)),
                ("name", J::s(&format!("rule {}",
                    r.get("name").map(|v| v.as_str()).unwrap_or("?")))),
                ("error", J::s(&msg)),
            ])),
        }
    }
    plan.rules = rules;
    // Active: replace takes the backup's (mapped); merge keeps
    // the current active so a restore never silently reroutes.
    if mode == "replace" {
        let want = backup.get("active_id").map(|v| v.as_str()).unwrap_or("");
        plan.active = map_id(want, &plan)
            .filter(|id| find(&outs, id).is_some())
            .unwrap_or_else(|| "direct".into());
    } else if find(&outs, &plan.active).is_none() {
        plan.active = "direct".into();
    }
    plan.outs = outs;
    Ok(plan)
}

fn apply_assignments(root: &Path, backup: &J, plan: &ImportPlan,
                     mode: &str) -> Vec<String> {
    let mut applied = Vec::new();
    let map_id = |id: &str| -> Option<String> {
        plan.id_map.iter().find(|(a, _)| a == id).map(|(_, b)| b.clone())
            .or_else(|| find(&plan.outs, id).map(|_| id.to_string()))
    };
    // Sub default outbound.
    if let Some(mut s) = read_json(&sub_path(root)) {
        let d = backup.get("sub_default_outbound_id")
            .map(|v| v.as_str()).unwrap_or("");
        if mode == "replace" {
            s.set("default_outbound_id",
                J::s(&map_id(d).unwrap_or_default()));
            let _ = write_secret_file(&sub_path(root), &s.render());
        }
    }
    let Some((path, mut doc)) = users_doc(root) else { return applied };
    let Some(users) = doc.get("users").map(|v| v.as_arr().to_vec())
    else { return applied };
    let wanted: Vec<J> = backup.get("assignments")
        .map(|v| v.as_arr().to_vec()).unwrap_or_default();
    let mut changed = false;
    let users: Vec<J> = users.into_iter().map(|mut u| {
        let uname = u.get("name").map(|v| v.as_str()).unwrap_or("")
            .to_string();
        // Dangling assignment after replace: clear, never point
        // at a gone outbound (fail-closed via active instead).
        let cur = u.get("outbound_id").map(|v| v.as_str()).unwrap_or("")
            .to_string();
        if mode == "replace" && !cur.is_empty()
            && find(&plan.outs, &cur).is_none() {
            u.set("outbound_id", J::s(""));
            changed = true;
        }
        if let Some(a) = wanted.iter().find(|a|
            a.get("user").map(|v| v.as_str()) == Some(uname.as_str())) {
            let cur = u.get("outbound_id").map(|v| v.as_str())
                .unwrap_or("").to_string();
            if mode == "replace" || cur.is_empty() {
                let oid = a.get("outbound_id").map(|v| v.as_str())
                    .unwrap_or("");
                if let Some(mapped) = map_id(oid) {
                    u.set("outbound_id", J::s(&mapped));
                    changed = true;
                    applied.push(uname.clone());
                }
                let extra: Vec<J> = a.get("sub_outbounds")
                    .map(|v| v.as_arr().to_vec()).unwrap_or_default()
                    .iter().filter_map(|e| map_id(e.as_str()))
                    .map(|id| J::s(&id)).collect();
                u.set("sub_outbounds", J::Arr(extra));
                changed = true;
            }
        }
        u
    }).collect();
    if changed {
        doc.set("users", J::Arr(users));
        let _ = write_secret_file(&path, &doc.render());
    }
    applied
}

/// Share-link / Xray / sing-box / native-record import (v1.6.0).
/// Append-only: exact duplicates skipped, name collisions renamed
/// ("name 2"), active outbound untouched, per-item report, and
/// errors never echo secrets. Backup import keeps its own path.
pub fn import_text(root: &Path, body: &J)
    -> Result<String, (u16, String)>
{
    let dry = body.get("dry_run").map(|v| v.as_bool())
        .unwrap_or(false);
    let mut records: Vec<J> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let mut errors: Vec<J> = Vec::new();
    if let Some(J::Arr(items)) = body.get("records") {
        records = items.clone();
    } else if body.get("outbounds").is_some()
        || body.get("endpoints").is_some()
        || body.get("protocol").is_some() {
        // A bare Xray/sing-box config object.
        let (recs, sk) = crate::sharelinks::parse_import_text(
            &body.render()).map_err(|e| (400u16, e))?;
        records = recs;
        skipped = sk.iter().map(|x| format!("{}: {}",
            x.get("name").map(|v| v.as_str()).unwrap_or("item"),
            x.get("reason").map(|v| v.as_str()).unwrap_or("skipped")))
            .collect();
    } else {
        let text = ["text", "content", "links", "input"].iter()
            .find_map(|k| body.get(k).map(|v| v.as_str()))
            .unwrap_or("");
        if text.trim().is_empty() {
            return Err((400,
                "import needs text (share links / Xray JSON / \
                 sing-box JSON / base64 subscription), records[], \
                 or a backup object".into()));
        }
        let (recs, sk) = crate::sharelinks::parse_import_text(text)
            .map_err(|e| (400u16, e))?;
        records = recs;
        skipped = sk.iter().map(|x| format!("{}: {}",
            x.get("name").map(|v| v.as_str()).unwrap_or("item"),
            x.get("reason").map(|v| v.as_str()).unwrap_or("skipped")))
            .collect();
    }
    let mut state = load(root);
    let mut outs = list(&state);
    let mut imported: Vec<String> = Vec::new();
    for rec in &records {
        let name0 = rec.get("name").map(|v| v.as_str().trim())
            .filter(|s| !s.is_empty()).unwrap_or("outbound")
            .to_string();
        match validate(rec, None) {
            Ok(mut o) => {
                if outs.iter().any(|x| dup_key(x) == dup_key(&o)) {
                    skipped.push(format!(
                        "{name0}: exact duplicate of an existing \
                         outbound — skipped"));
                    continue;
                }
                // Rename on name collision (append-only, never
                // overwrite): "name", "name 2", "name 3", ...
                let mut name = name0.clone();
                let mut n = 2;
                while outs.iter().any(|x| x.get("name")
                    .map(|v| v.as_str().eq_ignore_ascii_case(&name))
                    .unwrap_or(false)) {
                    name = format!("{name0} {n}");
                    n += 1;
                }
                o.set("name", J::s(&name));
                let id = new_id(&name, &outs);
                o.set("id", J::s(&id));
                outs.push(o);
                imported.push(name);
            }
            Err((_, msg)) => {
                errors.push(obj(vec![
                    ("name", J::s(&name0)),
                    ("error", J::s(&msg)),
                ]));
                skipped.push(format!("{name0}: {msg}"));
            }
        }
    }
    if !dry && !imported.is_empty() {
        assign_instance_ports(&mut outs);
        state.set("outbounds", J::Arr(outs.clone()));
        save(root, &state);
        // Refresh health for the new rows only.
        let mut changed = false;
        for o in outs.iter_mut() {
            let nm = o.get("name").map(|v| v.as_str()).unwrap_or("");
            if imported.iter().any(|i| i == nm)
                && (o.get("healthy").is_none()
                    || crate::xray::needs_xray(o)
                    || crate::sandbox::outbound_has_awg(o)) {
                refresh_health(root, o);
                changed = true;
            }
        }
        if changed {
            state.set("outbounds", J::Arr(outs.clone()));
            save(root, &state);
        }
        panel_log::info(root, "outbound", &format!(
            "imported {} outbound(s) from links/config, {} skipped",
            imported.len(), skipped.len()));
    }
    Ok(obj(vec![
        ("ok", J::Bool(true)),
        ("dry_run", J::Bool(dry)),
        ("imported", J::Arr(imported.iter()
            .map(|s| J::s(s)).collect())),
        ("created", J::Arr(imported.iter()
            .map(|s| J::s(s)).collect())),
        ("skipped", J::Arr(skipped.iter()
            .map(|s| J::s(s)).collect())),
        ("errors", J::Arr(errors)),
        ("outbound_count", J::Num(outs.len() as f64)),
    ]).render())
}

/// Canonical share link for one outbound (full stored record;
/// masked rows never produce links). Err = plain reason.
pub fn outbound_link(root: &Path, id: &str)
    -> Result<String, (u16, String)>
{
    let state = load(root);
    let outs = list(&state);
    let o = outs.iter()
        .find(|o| o.get("id").map(|v| v.as_str()) == Some(id))
        .ok_or((404u16, "no such outbound id".to_string()))?;
    match crate::sharelinks::build_share_link(o) {
        Ok(link) => Ok(obj(vec![
            ("ok", J::Bool(true)),
            ("id", J::s(id)),
            ("name", J::s(o.get("name").map(|v| v.as_str())
                .unwrap_or(""))),
            ("link", J::s(&link)),
        ]).render()),
        Err(e) => Err((400, e)),
    }
}

pub fn import_backup(root: &Path, body: &J)
    -> Result<String, (u16, String)>
{
    let mode = body.get("mode").map(|v| v.as_str()).unwrap_or("merge");
    if mode != "merge" && mode != "replace" {
        return Err((400, "mode must be merge|replace".into()));
    }
    let dry = body.get("dry_run").map(|v| v.as_bool()).unwrap_or(false);
    let backup = body.get("backup").cloned()
        .ok_or((400u16, "backup object required".to_string()))?;
    let mut plan = plan_import(root, &backup, mode)?;
    let report = |plan: &ImportPlan, applied: bool,
                  assignments: &[String]| -> String {
        obj(vec![
            ("ok", J::Bool(true)),
            ("dry_run", J::Bool(!applied)),
            ("mode", J::s(mode)),
            ("imported", J::Arr(plan.imported.iter()
                .map(|s| J::s(s)).collect())),
            ("skipped", J::Arr(plan.skipped.iter()
                .map(|s| J::s(s)).collect())),
            ("errors", J::Arr(plan.errors.clone())),
            ("active_id", J::s(&plan.active)),
            ("outbound_count", J::Num(plan.outs.len() as f64)),
            ("rule_count", J::Num(plan.rules.len() as f64)),
            ("assignments_applied", J::Arr(assignments.iter()
                .map(|s| J::s(s)).collect())),
        ]).render()
    };
    if mode == "replace" && !plan.errors.is_empty() {
        // All-or-nothing: report every bad entry, apply nothing.
        let names: Vec<String> = plan.errors.iter().map(|e| format!(
            "{}: {}", e.get("name").map(|v| v.as_str()).unwrap_or("?"),
            e.get("error").map(|v| v.as_str()).unwrap_or(""))).collect();
        return Err((400, format!(
            "replace refused, nothing applied — {} invalid entr{}: {}",
            names.len(), if names.len() == 1 { "y" } else { "ies" },
            names.join("; "))));
    }
    if dry {
        return Ok(report(&plan, false, &[]));
    }
    // Stop helper instances that replace removes.
    if mode == "replace" {
        let old = list(&load(root));
        for o in &old {
            if find(&plan.outs,
                    o.get("id").map(|v| v.as_str()).unwrap_or(""))
                .is_some() {
                continue;
            }
            if matches!(o.get("type").map(|v| v.as_str()),
                        Some("tor") | Some("psiphon")) {
                crate::exitsvc::stop_outbound(root, o);
            }
            if crate::sandbox::outbound_has_awg(o) {
                crate::awg::stop_outbound(root, o);
            }
            if crate::xray::needs_xray(o) {
                crate::xray::stop_outbound(root, o);
            }
        }
    }
    assign_instance_ports(&mut plan.outs);
    let mut state = load(root);
    state.set("outbounds", J::Arr(plan.outs.clone()));
    state.set("active_id", J::s(&plan.active));
    save(root, &state);
    save_rules(root, &plan.rules);
    let assignments = apply_assignments(root, &backup, &plan, mode);
    // Health: direct/WG instant, tor/psiphon autostart bootstrap,
    // socks/http probed. Imported exits are untested until then —
    // fail-closed while unhealthy.
    let mut outs = plan.outs.clone();
    for o in outs.iter_mut() {
        if plan.imported.iter().any(|n| n.starts_with(
            o.get("name").map(|v| v.as_str()).unwrap_or("\0"))) {
            refresh_health(root, o);
        }
    }
    state.set("outbounds", J::Arr(outs));
    save(root, &state);
    panel_log::info(root, "outbound", &format!(
        "backup import ({mode}): {} imported, {} skipped, {} errors, active={}",
        plan.imported.len(), plan.skipped.len(), plan.errors.len(),
        plan.active));
    Ok(report(&plan, true, &assignments))
}


// ---------------- routing rules (Routes tab, sandbox) ----------------
//
// Rule = match -> outbound. Precedence in the merged sing-box
// config: DNS hijack, then these rules in list order, then
// per-user auth_user assignment, then route.final (active
// outbound). So a domain/IP/port rule overrides the user's
// assigned outbound for matching traffic — that is the point of
// the tab ("this site always via Tor-DE, whoever asks") — and
// non-matching traffic keeps the per-user assignment. A rule
// whose outbound is deleted/disabled/unhealthy routes to
// `blocked` (fail-closed), never silently direct.

fn routes_path(root: &Path) -> PathBuf { root.join("routes.json") }

pub fn load_rules(root: &Path) -> Vec<J> {
 read_json(&routes_path(root))
        .and_then(|d| d.get("rules").map(|v| v.as_arr().to_vec()))
        .unwrap_or_default()
}
fn save_rules(root: &Path, rules: &[J]) {
 let doc = obj(vec![("version", J::Num(1.0)),
                       ("rules", J::Arr(rules.to_vec()))]);
 let _ = write_secret_file(&routes_path(root), &doc.render());
}

pub const RULE_MATCH_TYPES: [&str; 4] =
 ["domain_suffix", "domain_keyword", "ip_cidr", "port"];

fn valid_cidr(v: &str) -> bool {
 let Some((addr, prefix)) = v.split_once('/') else { return false };
 let Ok(prefix) = prefix.parse::<u32>() else { return false };
 if let Ok(a) = addr.parse::<std::net::Ipv4Addr>() {
 let _ = a; prefix <= 32
    } else if addr.parse::<std::net::Ipv6Addr>().is_ok() {
 prefix <= 128
    } else { false }
}

fn validate_rule(root: &Path, body: &J, existing: Option<&J>)
    -> Result<J, (u16, String)> {
    validate_rule_in(body, existing, &list(&load(root)))
}
fn validate_rule_in(body: &J, existing: Option<&J>, outs: &[J])
    -> Result<J, (u16, String)> {
 let err = |m: &str| (400u16, m.to_string());
 let mt = body.get("match_type").map(|v| v.as_str().trim()).unwrap_or("");
 if !RULE_MATCH_TYPES.contains(&mt) {
 return Err(err("match_type must be domain_suffix|domain_keyword|ip_cidr|port"));
    }
 let mut value = body.get("value").map(|v| v.as_str().trim().to_string())
        .unwrap_or_default();
 match mt {
        "domain_suffix" => {
 value = value.trim_start_matches('.').to_ascii_lowercase();
 if !valid_host(&value) || !value.contains('.') {
 return Err(err("domain_suffix must be a domain like example.com"));
            }
        }
        "domain_keyword" => {
 value = value.to_ascii_lowercase();
 if value.is_empty() || value.len() > 63
                || !value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
 return Err(err("domain_keyword must be a plain word (letters/digits/-)"));
            }
        }
        "ip_cidr" => {
 if !valid_cidr(&value) {
 return Err(err("ip_cidr must be CIDR like 203.0.113.0/24 or 2001:db8::/32"));
            }
        }
        _ => { // port: "443" or "8000:9000"
 let ok = match value.split_once(':') {
 None => value.parse::<u32>().map(|p| (1..=65535).contains(&p))
                    .unwrap_or(false),
 Some((a, b)) => {
 let (a, b) = (a.parse::<u32>(), b.parse::<u32>());
 matches!((a, b), (Ok(a), Ok(b))
 if a >= 1 && a <= b && b <= 65535)
                }
            };
 if !ok { return Err(err("port must be 443 or a range 8000:9000")); }
        }
    }
 let outbound_id = body.get("outbound_id").map(|v| v.as_str().trim())
        .unwrap_or("");
 if outbound_id != "blocked" {
 if find(outs, outbound_id).is_none() {
 return Err(err("outbound_id must be an existing outbound or 'blocked'"));
        }
    }
 let name = body.get("name").map(|v| v.as_str().trim()).unwrap_or("");
 if name.chars().count() > 64 || name.chars().any(|c| c.is_control()) {
 return Err(err("rule name max 64 chars"));
    }
 let mut r = existing.cloned().unwrap_or_else(|| obj(vec![
        ("id", J::s("")), ("created_at", J::Num(now_s() as f64))]));
 r.set("name", J::s(if name.is_empty() { &value } else { name }));
 r.set("match_type", J::s(mt));
 r.set("value", J::s(&value));
 r.set("outbound_id", J::s(outbound_id));
 if let Some(v) = body.get("enabled") {
 r.set("enabled", J::Bool(v.as_bool()));
    } else if existing.is_none() {
 r.set("enabled", J::Bool(true));
    }
 Ok(r)
}

pub fn routes_status_json(root: &Path) -> String {
 let state = load(root);
 obj(vec![
        ("ok", J::Bool(true)),
        ("sandbox", J::Bool(crate::sandbox::enabled())),
        ("rules", J::Arr(load_rules(root))),
        ("outbounds", J::Arr(list(&state).iter()
            .map(|o| obj(vec![
                ("id", o.get("id").cloned().unwrap_or(J::s(""))),
                ("name", o.get("name").cloned().unwrap_or(J::s(""))),
                ("type", o.get("type").cloned().unwrap_or(J::s(""))),
                ("enabled", o.get("enabled").cloned().unwrap_or(J::Bool(false))),
                ("healthy", o.get("healthy").cloned().unwrap_or(J::Bool(false))),
            ])).collect())),
    ]).render()
}

pub fn routes_api(root: &Path, method: &str, path: &str, body: &str)
    -> Result<String, (u16, String)> {
 let _guard = if method == "GET" { None } else { Some(OP_LOCK.lock().unwrap()) };
 let parse = |b: &str| -> Result<J, (u16, String)> {
 if b.trim().is_empty() { Ok(obj(vec![])) }
 else { parse_json(b).map_err(|e| (400u16, e)) }
    };
 match (method, path) {
        ("GET", "/api/routes") => Ok(routes_status_json(root)),
        ("POST", "/api/routes") => {
 let j = parse(body)?;
 let mut rules = load_rules(root);
 let id_req = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 if id_req.is_empty() {
 if rules.len() >= 128 {
 return Err((400, "max 128 routing rules".into()));
                }
 let mut r = validate_rule(root, &j, None)?;
 let id = new_id(&format!("rule-{}",
 r.get("value").map(|v| v.as_str()).unwrap_or("x")),
                    &rules);
 r.set("id", J::s(&id));
 panel_log::info(root, "route", &format!(
                    "rule created {} {} -> {}",
 r.get("match_type").map(|v| v.as_str()).unwrap_or(""),
 r.get("value").map(|v| v.as_str()).unwrap_or(""),
 r.get("outbound_id").map(|v| v.as_str()).unwrap_or("")));
 rules.push(r);
            } else {
 let idx = rules.iter().position(|r|
 r.get("id").map(|v| v.as_str()) == Some(id_req))
                    .ok_or((404u16, "no such rule id".to_string()))?;
 let mut r = validate_rule(root, &j, Some(&rules[idx]))?;
 r.set("id", J::s(id_req));
 rules[idx] = r;
 panel_log::info(root, "route", &format!("rule edited id={id_req}"));
            }
 save_rules(root, &rules);
 Ok(routes_status_json(root))
        }
        ("POST", "/api/routes/delete") => {
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 let mut rules = load_rules(root);
 let before = rules.len();
 rules.retain(|r| r.get("id").map(|v| v.as_str()) != Some(id));
 if rules.len() == before { return Err((404, "no such rule id".into())); }
 save_rules(root, &rules);
 panel_log::info(root, "route", &format!("rule deleted id={id}"));
 Ok(routes_status_json(root))
        }
        ("POST", "/api/routes/toggle") => {
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 let mut rules = load_rules(root);
 let idx = rules.iter().position(|r|
 r.get("id").map(|v| v.as_str()) == Some(id))
                .ok_or((404u16, "no such rule id".to_string()))?;
 let en = j.get("enabled").map(|v| v.as_bool())
                .unwrap_or(!rules[idx].get("enabled").map(|v| v.as_bool()).unwrap_or(false));
 rules[idx].set("enabled", J::Bool(en));
 save_rules(root, &rules);
 panel_log::info(root, "route", &format!("rule id={id} enabled={en}"));
 Ok(routes_status_json(root))
        }
        ("POST", "/api/routes/move") => {
 let j = parse(body)?;
 let id = j.get("id").map(|v| v.as_str().trim()).unwrap_or("");
 let dir = j.get("dir").map(|v| v.as_f64()).unwrap_or(0.0);
 let mut rules = load_rules(root);
 let idx = rules.iter().position(|r|
 r.get("id").map(|v| v.as_str()) == Some(id))
                .ok_or((404u16, "no such rule id".to_string()))?;
 let other = if dir < 0.0 { idx.checked_sub(1) }
 else if idx + 1 < rules.len() { Some(idx + 1) } else { None };
 if let Some(o) = other { rules.swap(idx, o); }
 save_rules(root, &rules);
 Ok(routes_status_json(root))
        }
        _ => Err((404, "unknown routes endpoint".into())),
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
        // 15-configs-style variety over the one Reality inbound:
        // extra links per outbound with alternate SNI /
        // fingerprint (comma lists, empty = single link).
        ("variant_snis", J::s("")),
        ("variant_fingerprints", J::s("")),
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
        // Empty is allowed: link generation falls back to the
        // outbound name. Only a large sanity cap remains.
 let t = v.as_str().trim();
 if t.chars().count() > 1000 || t.chars().any(|c| c.is_control()) {
 return Err(err("remark_template too long (max 1000 chars, no control chars)"));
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
 if let Some(v) = j.get("variant_snis") {
 let list: Vec<&str> = v.as_str().split(',')
            .map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
 if list.len() > 4 || list.iter().any(|h| !valid_host(h)) {
 return Err(err("variant_snis: up to 4 comma-separated hostnames"));
        }
 s.set("variant_snis", J::s(&list.join(",")));
    }
 if let Some(v) = j.get("variant_fingerprints") {
 let list: Vec<&str> = v.as_str().split(',')
            .map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
 if list.len() > 4 || list.iter().any(|f|
            !["chrome", "firefox", "safari", "ios", "android", "edge", "random"]
                .contains(f)) {
 return Err(err("variant_fingerprints: up to 4 of chrome|firefox|safari|ios|android|edge|random"));
        }
 s.set("variant_fingerprints", J::s(&list.join(",")));
    }
 write_secret_file(&sub_path(root), &s.render()).map_err(|e| (500u16, e))?;
 panel_log::info(root, "sub", "subscription settings updated");
 sub_settings_api(root, "GET", "")
}

pub struct Params {
 pub host: String, pub port: u16, pub sni: String,
 pub public_key: String, pub short_id: String,
 pub fingerprint: String, pub flow: String, pub remark_template: String,
 pub variant_snis: Vec<String>, pub variant_fingerprints: Vec<String>,
 pub sni_explicit: bool, pub port_explicit: bool,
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
 variant_snis: s.get("variant_snis").map(|v| v.as_str()).unwrap_or("")
            .split(',').map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty()).collect(),
 sni_explicit: !s.get("sni").map(|v| v.as_str()).unwrap_or("").is_empty(),
 port_explicit: s.get("port").map(|v| v.as_f64()).unwrap_or(0.0) > 0.0,
 variant_fingerprints: s.get("variant_fingerprints")
            .map(|v| v.as_str()).unwrap_or("")
            .split(',').map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty()).collect(),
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
 pub inbound: J,
 pub outbound_id: String,
 pub inbound_name: String, // auth_user identity in sing-box
 pub uuid: String,
 pub remark: String,
 pub link: String,
 pub sni: String,
 pub fingerprint: String,
 /// Address host for this link (sandbox host, or the
 /// Cloudflare Tunnel hostname for CF variants).
 pub host: String,
 /// True for Cloudflare Tunnel variants: edge TLS is valid,
 /// so no insecure/skip-cert-verify anywhere.
 pub cf: bool,
}

fn remark_for(template: &str, user: &str, outbound_name: &str) -> String {
    // Display remark is verbatim (emoji/spaces kept); only the
    // link fragment percent-encodes it. Empty falls back to the
    // outbound name, then the user name.
 let r = template.replace("{user}", user).replace("{outbound}", outbound_name);
 if r.trim().is_empty() {
 let fb = if outbound_name.trim().is_empty() { user } else { outbound_name };
 if fb.trim().is_empty() { "Grandgetta".into() } else { fb.to_string() }
    } else { r }
}

fn vless_link(p: &Params, uuid: &str, remark: &str,
 sni: &str, fingerprint: &str) -> String {
 let flow = if p.flow.is_empty() { String::new() }
 else { format!("&flow={}", p.flow) };
 format!("vless://{uuid}@{}:{}?encryption=none{flow}&security=reality&sni={}&fp={}&pbk={}&sid={}&type=tcp#{}",
 p.host, p.port, sni, fingerprint, p.public_key, p.short_id,
 percent_encode(remark))
}

/// All links for a user: every enabled in-sub inbound x every
/// outbound identity (main + aliases), Reality variant expansion
/// on Reality inbounds. Empty when host unknown.
pub fn user_links(root: &Path, user: &J) -> Vec<UserLink> {
 let p = effective_params(root);
 let uuid = user.get("uuid").map(|v| v.as_str()).unwrap_or("");
 let name = user.get("name").map(|v| v.as_str()).unwrap_or("user");
 if uuid.is_empty() || p.host.is_empty() {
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
    // (outbound_id, auth_user, uuid, outbound_name)
 let mut idents: Vec<(String, String, String, String)> = vec![(
 main_id.clone(), name.to_string(), uuid.to_string(),
 find(&outs, &main_id)
            .map(|o| o.get("name").map(|v| v.as_str()).unwrap_or("Direct").to_string())
            .unwrap_or_else(|| "Direct".into()),
    )];
 for id in user.get("sub_outbounds")
        .map(|x| x.as_arr().iter().map(|i| i.as_str().to_string()).collect::<Vec<_>>())
        .unwrap_or_default() {
 if id == main_id { continue; }
 if let Some(o) = find(&outs, &id) {
 idents.push((id.clone(), alias_name(name, o),
 alias_uuid(uuid, &id),
 o.get("name").map(|v| v.as_str()).unwrap_or("").to_string()));
        }
    }
 let inbound_state = crate::inbounds::load(root);
 let mut inbounds: Vec<J> = crate::inbounds::list(&inbound_state)
        .into_iter()
        .filter(|i| i.get("enabled").map(|v| v.as_bool()).unwrap_or(false)
            && i.get("in_sub").map(|v| v.as_bool()).unwrap_or(true)
            && i.get("port").map(|v| v.as_f64()).unwrap_or(0.0) > 0.0)
        .collect();
    // Explicit sub-settings port/SNI override the primary inbound.
 for i in inbounds.iter_mut() {
 if i.get("primary").map(|v| v.as_bool()).unwrap_or(false) {
 if p.port_explicit && p.port > 0 {
 i.set("port", J::Num(p.port as f64));
            }
 if p.sni_explicit {
 i.set("sni", J::s(&p.sni));
            }
            // Primary public key/short id fall back to reality.json
            // when inbound state was migrated without them.
 if i.get("public_key").map(|v| v.as_str()).unwrap_or("").is_empty() {
 i.set("public_key", J::s(&p.public_key));
            }
 if i.get("short_id").map(|v| v.as_str()).unwrap_or("").is_empty() {
 i.set("short_id", J::s(&p.short_id));
            }
        }
    }
 if inbounds.is_empty() { return Vec::new(); }
    // Stamp cert fingerprint+PEM for pinning in links/subs.
    for i in inbounds.iter_mut() {
        crate::inbounds::enrich_cert(root, i);
    }
 // Remarks are verbatim display names (emoji kept); encoding
 // happens only in the link fragment / YAML quoting.
 let mut links: Vec<UserLink> = Vec::new();
 for inbound in &inbounds {
 let protocol = inbound.get("protocol").map(|v| v.as_str()).unwrap_or("");
 let inbound_name = inbound.get("name").map(|v| v.as_str()).unwrap_or("");
        // Variant expansion only makes sense on Reality.
 let (snis, fps): (Vec<String>, Vec<String>) =
 if protocol == "vless-reality"
                && (!p.variant_snis.is_empty() || !p.variant_fingerprints.is_empty()) {
                (if p.variant_snis.is_empty() {
 vec![inbound.get("sni").map(|v| v.as_str())
                        .unwrap_or("www.microsoft.com").to_string()]
                 } else { p.variant_snis.clone() },
 if p.variant_fingerprints.is_empty() {
 vec![p.fingerprint.clone()]
                 } else { p.variant_fingerprints.clone() })
            } else {
                (vec![String::new()], vec![p.fingerprint.clone()])
            };
 for (outbound_id, auth_name, id_uuid, outbound_name) in &idents {
 for sni in &snis {
 for fp in &fps {
 if links.len() >= 512 { break; } // sanity bound only (was 64)
 let mut remark = p.remark_template
                        .replace("{user}", name)
                        .replace("{outbound}", outbound_name)
                        .replace("{inbound}", inbound_name);
 if remark.trim().is_empty() {
                    // Empty remark_template: name the config after
                    // its outbound (then user) instead of "".
 let fb = if outbound_name.trim().is_empty() {
 name
                    } else { outbound_name.as_str() };
 remark = fb.to_string();
 if remark.trim().is_empty() {
 remark = "Grandgetta".into();
                    }
                }
 let default_sni = inbound.get("sni")
                        .map(|v| v.as_str()).unwrap_or("");
 if !sni.is_empty() && sni != default_sni {
 remark = format!("{}-{}", remark,
 sni.split('.').next().unwrap_or("sni"));
                    }
 if *fp != p.fingerprint {
 remark = format!("{remark}-{fp}");
                    }
 links.push(UserLink {
 inbound: inbound.clone(),
 outbound_id: outbound_id.clone(),
 inbound_name: auth_name.clone(),
 uuid: id_uuid.clone(),
 remark,
 link: String::new(),
 sni: sni.clone(),
 fingerprint: fp.clone(),
 host: p.host.clone(),
 cf: false,
                    });
                }
            }
        }
    }
    // Distinguishable remarks when template lacks placeholders.
 if links.len() > 1 {
 let outs_snapshot = outs.clone();
 for l in links.iter_mut() {
 if !p.remark_template.contains("{inbound}") && inbounds.len() > 1 {
 let iname = l.inbound.get("name").map(|v| v.as_str()).unwrap_or("").to_string();
 if !iname.is_empty() && !l.remark.ends_with(&iname) {
 l.remark = format!("{}-{}", l.remark, iname);
                }
            }
 if !p.remark_template.contains("{outbound}") && idents.len() > 1 {
 let oname = find(&outs_snapshot, &l.outbound_id)
                    .map(|o| o.get("name").map(|v| v.as_str()).unwrap_or("").to_string())
                    .unwrap_or_default();
 if !oname.is_empty() && !l.remark.ends_with(&oname) {
 l.remark = format!("{}-{}", l.remark, oname);
                }
            }
        }
    }
 // Cloudflare Tunnel variants: WS configs on the tunnel's
 // target inbound also get a variant via the CF edge
 // (<hostname>:443, valid TLS, SNI/Host = hostname, path
 // preserved, remark + " · CF"). Only while the tunnel is
 // actually running with a known hostname; otherwise skipped
 // and the sub is exactly as before.
 if let Some((cf_host, target_port)) = crate::cloudflared::active_hostname(root) {
 let variants: Vec<UserLink> = links.iter()
            .filter(|l| !l.cf
                && crate::cloudflared::is_ws_protocol(
                    l.inbound.get("protocol").map(|v| v.as_str()).unwrap_or(""))
                && l.inbound.get("port").map(|v| v.as_f64()).unwrap_or(0.0) as u16
                    == target_port)
            .map(|l| {
 let mut inbound = l.inbound.clone();
 inbound.set("port", J::Num(443.0));
 inbound.set("sni", J::s(&cf_host));
 UserLink {
 inbound,
 outbound_id: l.outbound_id.clone(),
 inbound_name: l.inbound_name.clone(),
 uuid: l.uuid.clone(),
 remark: format!("{} \u{b7} CF", l.remark),
 link: String::new(),
 sni: cf_host.clone(),
 fingerprint: l.fingerprint.clone(),
 host: cf_host.clone(),
 cf: true,
                }
            }).collect();
 links.extend(variants);
    }
 for l in links.iter_mut() {
 l.link = crate::inbounds::link(&l.inbound, &l.host, &l.uuid,
                                       &l.remark, &l.sni, &l.fingerprint);
 if l.cf {
            // Edge cert is valid: drop the self-signed flags the
            // direct WS link carries.
 l.link = l.link.replace("&allowInsecure=1", "")
                        .replace("&insecure=1", "")
                        .replace("&allow_insecure=1", "");
            // Drop origin cert pin (pinSHA256=<hex>): edge cert differs.
 if let Some(i) = l.link.find("&pinSHA256=") {
 let rest = &l.link[i + 11..];
 let end = rest.find(|c| c == '&' || c == '#')
                    .map(|j| i + 11 + j).unwrap_or(l.link.len());
 l.link.replace_range(i..end, "");
            }
        }
    }
 links.retain(|l| !l.link.is_empty());
 links
}

/// Subscription body in the requested format (settings default).
pub fn sub_body(root: &Path, user: &J, format: &str) -> Option<String> {
 let links = user_links(root, user);
 if links.is_empty() { return None; }
 let fmt = if format.is_empty() {
 sub_settings(root).get("format").map(|v| v.as_str()).unwrap_or("base64").to_string()
    } else { format.to_string() };
 Some(match fmt.as_str() {
        "plain" => links.iter().map(|l| l.link.clone()).collect::<Vec<_>>().join("\n") + "\n",
        "singbox" => {
 let outs: Vec<J> = links.iter().map(|l| {
 let mut o = crate::inbounds::client_outbound(&l.inbound, &l.host,
                    &l.uuid, &l.remark, &l.sni, &l.fingerprint);
 if l.cf {
 if let Some(tls) = o.get_mut("tls") {
 tls.set("insecure", J::Bool(false));
                }
            }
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
 let mut y1 = crate::inbounds::clash_proxy(&l.inbound, &l.host,
                    &l.uuid, &l.remark, &l.sni, &l.fingerprint);
 if l.cf {
 y1 = y1.replace("skip-cert-verify: true", "skip-cert-verify: false");
            }
 y += &y1;
            }
 y += "proxy-groups:\n  - name: PROXY\n type: select\n proxies:\n";
 for l in &links { y += &format!("      - {}\n", yaml_dquote(&l.remark)); }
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
        // ps (any region) is NOT a duplicate of ph (DE) anymore:
        // multi-instance, exact duplicates only.
 assert_eq!(ids, vec!["direct", "panel-proxy", "warp-2", "tor", "ph", "ps"]);
 assert_eq!(active_id(&deduped), "panel-proxy");
 assert!(remap.contains(&("warp".into(), "warp-2".into())));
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
        // Same type + same region (empty) = exact duplicate.
 let e = api(&root, "POST", "/api/outbounds",
 r#"{"name":"tor2","type":"tor"}"#).unwrap_err();
 assert_eq!(e.0, 409);
 assert!(e.1.contains("duplicate"), "{}", e.1);
        // Different exit country = distinct instance, allowed.
        // Disabled so create does not start a real tor in tests.
 let out = api(&root, "POST", "/api/outbounds",
 r#"{"name":"Tor NL","type":"tor","region":"NL","enabled":false}"#)
            .unwrap();
 assert!(out.contains("\"id\":\"tor-nl\""), "{out}");
 assert!(out.contains("\"port\":19210"), "{out}");
 assert!(out.contains("\"control_port\":20210"), "{out}");
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn wireguard_create_validates_keys_at_save() {
 let root = tmp_root("wg-validate");
 let (privk, pubk) = crate::crypto::wg_keypair();
        // Malformed private key (Mahdi's "pr"): rejected at save,
        // field named, value not echoed, nothing stored.
 let bad = format!(
 r#"{{"name":"pr","type":"wireguard","wg_config":"[Interface]\nPrivateKey = \"garbage\"\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = example.com:51820\n"}}"#);
 let e = api(&root, "POST", "/api/outbounds", &bad).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("PrivateKey") && e.1.contains("44-character"),
            "{}", e.1);
 assert!(!e.1.contains("garbage"), "{}", e.1);
 assert!(!status_json(&root).contains("\"pr\""));
        // Missing config rejected with paste guidance.
 let e = api(&root, "POST", "/api/outbounds",
 r#"{"name":"pr","type":"wireguard"}"#).unwrap_err();
 assert!(e.1.contains("whole .conf"), "{}", e.1);
        // Quoted-key full config paste accepted + normalized.
 let good = format!(
 r#"{{"name":"pr","type":"wireguard","wg_config":"[Interface]\nPrivateKey = \"{privk}\"\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = {pubk}\nEndpoint = example.com:51820\nAllowedIPs = 0.0.0.0/0\n"}}"#);
 let out = api(&root, "POST", "/api/outbounds", &good).unwrap();
 assert!(out.contains("not exit-tested yet"), "{out}");
 let state = load(&root);
 let stored = list(&state).into_iter()
            .find(|o| o.get("name").map(|v| v.as_str()) == Some("pr"))
            .unwrap();
 let wg = stored.get("wg_config").unwrap().as_str();
 assert!(wg.contains(&format!("PrivateKey = {privk}")), "{wg}");
 assert!(!wg.contains('"'), "{wg}");
        // Firefox import shares the validator.
 let e = api(&root, "POST", "/api/outbounds", &bad
            .replace("\"wireguard\"", "\"firefox\"")
            .replace("\"pr\"", "\"ff\"")).unwrap_err();
 assert!(e.1.contains("PrivateKey"), "{}", e.1);
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn multi_profile_wireguard_create_public_and_backcompat() {
 let root = tmp_root("wg-multi");
 let (privk, pubk) = crate::crypto::wg_keypair();
 let conf = |host: &str| format!(
            "[Interface]\nPrivateKey = {privk}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = {host}:51820\n");
 let body = obj(vec![
            ("name", J::s("Proton")), ("type", J::s("wireguard")),
            ("profiles", J::Arr(vec![
 obj(vec![("name", J::s("NL-1")), ("wg_config", J::s(&conf("nl.example.com")))]),
 obj(vec![("name", J::s("DE-1")), ("wg_config", J::s(&conf("de.example.com")))]),
            ]))]).render();
 let out = api(&root, "POST", "/api/outbounds", &body).unwrap();
        // Public list: count+names, no secrets.
 assert!(out.contains("\"profile_count\":2"), "{out}");
 assert!(out.contains("\"NL-1\"") && out.contains("\"DE-1\""), "{out}");
 assert!(!out.contains(&privk), "secret leaked in list: {out}");
 let state = load(&root);
 let stored = list(&state).into_iter()
            .find(|o| o.get("name").map(|v| v.as_str()) == Some("Proton")).unwrap();
 assert_eq!(profiles(&stored).len(), 2);
 assert!(stored.get("wg_config").unwrap().as_str().contains("nl.example.com"),
            "wg_config mirrors first profile");
        // Bad profile rejected, index named, nothing stored.
 let bad = obj(vec![
            ("name", J::s("Bad")), ("type", J::s("wireguard")),
            ("profiles", J::Arr(vec![
 obj(vec![("name", J::s("x")), ("wg_config", J::s(&conf("x.example.com")))]),
 obj(vec![("name", J::s("y")), ("wg_config", J::s("[Interface]\nPrivateKey = nope\n"))]),
            ]))]).render();
 let e = api(&root, "POST", "/api/outbounds", &bad).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("profiles[1]"), "{}", e.1);
        // Back-compat: legacy single wg_config record = 1 profile.
 let legacy = obj(vec![("id", J::s("old")), ("name", J::s("Old WG")),
            ("type", J::s("wireguard")), ("wg_config", J::s(&conf("old.example.com")))]);
 let profs = profiles(&legacy);
 assert_eq!(profs.len(), 1);
 assert_eq!(profs[0].0, "Old WG");
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn saved_placeholder_and_append_profiles() {
 let root = tmp_root("wg-saved-append");
 let (privk, pubk) = crate::crypto::wg_keypair();
 let conf = |host: &str| format!(
            "[Interface]\nPrivateKey = {privk}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = {host}:51820\n");
 let prof = |name: &str, cfg: &str| obj(vec![
            ("name", J::s(name)), ("wg_config", J::s(cfg))]);
 let stored = |root: &Path, name: &str| {
 let state = load(root);
 list(&state).into_iter()
                .find(|o| o.get("name").map(|v| v.as_str()) == Some(name))
                .unwrap()
        };
 let edit = |root: &Path, fields: Vec<(&str, J)>| {
 let mut f = vec![("id", J::s("proton")), ("name", J::s("Proton")),
                             ("type", J::s("wireguard"))];
 f.extend(fields);
 api(root, "POST", "/api/outbounds", &obj(f).render())
        };
 api(&root, "POST", "/api/outbounds", &obj(vec![
            ("name", J::s("Proton")), ("type", J::s("wireguard")),
            ("profiles", J::Arr(vec![
                prof("NL-1", &conf("nl.example.com")),
                prof("DE-1", &conf("de.example.com")),
            ]))]).render()).unwrap();
 let orig = profiles(&stored(&root, "Proton"));
 assert_eq!(orig.len(), 2);

        // Edit: "__SAVED__" placeholders + one new profile keep the
        // stored configs exactly; mirror = first profile config.
 edit(&root, vec![("profiles", J::Arr(vec![
            prof("NL-1", SAVED_WG_CONFIG),
            prof("DE-1", SAVED_WG_CONFIG),
            prof("FR-1", &conf("fr.example.com")),
        ]))]).unwrap();
 let now = profiles(&stored(&root, "Proton"));
 assert_eq!(now.len(), 3);
 assert_eq!(now[0], orig[0], "kept config must be exact");
 assert_eq!(now[1], orig[1], "kept config must be exact");
 assert_eq!(now[2].0, "FR-1");
 assert!(now[2].1.contains("fr.example.com"), "{}", now[2].1);
 assert_eq!(stored(&root, "Proton").get("wg_config").unwrap().as_str(),
            now[0].1, "wg_config mirrors first profile");
 let fr = now[2].clone();

        // Empty wg_config keeps by index (rename at [0] has no name
        // match; unnamed [1] keeps the stored name too).
 edit(&root, vec![("profiles", J::Arr(vec![
            prof("NL-renamed", ""),
            prof("", ""),
            prof("FR-1", SAVED_WG_CONFIG),
        ]))]).unwrap();
 let now = profiles(&stored(&root, "Proton"));
 assert_eq!(now[0], ("NL-renamed".to_string(), orig[0].1.clone()));
 assert_eq!(now[1], orig[1]);
 assert_eq!(now[2], fr);

        // Append mode: existing profiles untouched, duplicate name
        // deduped with the " (2)" suffix, unnamed gets profile-<n>.
 let before = now;
 edit(&root, vec![("append_profiles", J::Arr(vec![
            prof("NL-renamed", &conf("be.example.com")),
            prof("", &conf("es.example.com")),
        ]))]).unwrap();
 let now = profiles(&stored(&root, "Proton"));
 assert_eq!(now.len(), 5);
 assert_eq!(&now[..3], &before[..], "append must not touch existing");
 assert_eq!(now[3].0, "NL-renamed (2)");
 assert!(now[3].1.contains("be.example.com"), "{}", now[3].1);
 assert_eq!(now[4].0, "profile-5");
 assert_eq!(stored(&root, "Proton").get("wg_config").unwrap().as_str(),
            now[0].1, "wg_config mirrors first profile after append");

        // Explicit removal: a stored profile omitted from the full
        // profiles list is gone.
 edit(&root, vec![("profiles", J::Arr(vec![
            prof("NL-renamed", SAVED_WG_CONFIG),
            prof("FR-1", SAVED_WG_CONFIG),
        ]))]).unwrap();
 let now = profiles(&stored(&root, "Proton"));
 assert_eq!(now, vec![before[0].clone(), fr.clone()]);

        // "__SAVED__" with no stored match (name or index): 400
        // naming profiles[i], nothing stored.
 let e = edit(&root, vec![("profiles", J::Arr(vec![
            prof("NL-renamed", SAVED_WG_CONFIG),
            prof("FR-1", SAVED_WG_CONFIG),
            prof("ZZ-9", SAVED_WG_CONFIG),
        ]))]).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("profiles[2]"), "{}", e.1);
 assert_eq!(profiles(&stored(&root, "Proton")), now);
        // Same on create: no saved profile exists at all.
 let e = api(&root, "POST", "/api/outbounds", &obj(vec![
            ("name", J::s("Ghost")), ("type", J::s("wireguard")),
            ("profiles", J::Arr(vec![prof("G-1", SAVED_WG_CONFIG)])),
        ]).render()).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("profiles[0]"), "{}", e.1);
 assert!(!status_json(&root).contains("\"Ghost\""));

        // Append errors store nothing: bad config, placeholder,
        // and exceeding the 32 total cap.
 let e = edit(&root, vec![("append_profiles", J::Arr(vec![
            prof("bad", "[Interface]\nPrivateKey = nope\n"),
        ]))]).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("append_profiles[0]"), "{}", e.1);
 let e = edit(&root, vec![("append_profiles", J::Arr(vec![
            prof("NL-renamed", SAVED_WG_CONFIG),
        ]))]).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("append_profiles[0]"), "{}", e.1);
 let many: Vec<J> = (0..31)
            .map(|i| prof(&format!("A{i}"), &conf(&format!("h{i}.example.com"))))
            .collect();
 let e = edit(&root, vec![("append_profiles", J::Arr(many))]).unwrap_err();
 assert_eq!(e.0, 400);
 assert!(e.1.contains("append_profiles") && e.1.contains("max 32"),
            "{}", e.1);
 assert_eq!(profiles(&stored(&root, "Proton")), now,
            "failed appends must store nothing");

        // append_profiles on create acts as profiles.
 api(&root, "POST", "/api/outbounds", &obj(vec![
            ("name", J::s("AppendOnly")), ("type", J::s("wireguard")),
            ("append_profiles", J::Arr(vec![
                prof("IT-1", &conf("it.example.com")),
            ]))]).render()).unwrap();
 let created = profiles(&stored(&root, "AppendOnly"));
 assert_eq!(created.len(), 1);
 assert_eq!(created[0].0, "IT-1");
 assert_eq!(stored(&root, "AppendOnly").get("wg_config").unwrap().as_str(),
            created[0].1, "wg_config mirrors first profile");

        // Both sent: profiles applies first (FR-1 kept by name,
        // NL-renamed removed), then append dedupes against it.
 edit(&root, vec![
            ("profiles", J::Arr(vec![prof("FR-1", SAVED_WG_CONFIG)])),
            ("append_profiles", J::Arr(vec![
                prof("FR-1", &conf("ch.example.com")),
            ])),
        ]).unwrap();
 let now = profiles(&stored(&root, "Proton"));
 assert_eq!(now.len(), 2);
 assert_eq!(now[0], fr);
 assert_eq!(now[1].0, "FR-1 (2)");
 assert!(now[1].1.contains("ch.example.com"), "{}", now[1].1);
 assert_eq!(stored(&root, "Proton").get("wg_config").unwrap().as_str(),
            fr.1, "wg_config mirrors first profile after edit+append");
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn sub_links_custom_settings_and_aliases() {
 let root = tmp_root("sub");
 let base = panel_log::base_dir(&root);
 std::fs::create_dir_all(base.join("etc")).unwrap();
 std::fs::write(base.join("etc/reality.json"),
 r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab12"}"#).unwrap();
 let (privk, pubk) = crate::crypto::wg_keypair();
 api(&root, "POST", "/api/outbounds", &format!(
 r#"{{"name":"WARP DE","type":"warp","wg_config":"[Interface]\nPrivateKey = {privk}\nAddress = 172.16.0.2/32\n[Peer]\nPublicKey = {pubk}\nEndpoint = engage.cloudflareclient.com:2408\n"}}"#)).unwrap();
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
 assert!(clash.contains("reality-opts") && clash.contains("GG-ali-WARP DE"));
        // Empty remark_template is accepted; remarks fall back
        // to outbound names instead of empty fragments.
 sub_settings_api(&root, "POST", r#"{"remark_template":""}"#).unwrap();
 let links = user_links(&root, &user);
 assert_eq!(links.len(), 2);
 assert!(links[0].link.ends_with("#Direct"), "{}", links[0].link);
 assert!(links[1].link.ends_with("#WARP%20DE"), "{}", links[1].link);
 assert_eq!(links[1].remark, "WARP DE");
        // Long templates are fine too (no 80-char cap).
 let long = "X".repeat(200);
 sub_settings_api(&root, "POST",
            &format!(r#"{{"remark_template":"{long}-{{user}}"}}"#)).unwrap();
 let links = user_links(&root, &user);
 assert!(links[0].remark.starts_with(&long), "{}", links[0].remark);
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn instance_port_allocation() {
 let mk = |id: &str, ty: &str, port: f64, region: &str| {
 let mut o = blank_outbound(id, id, ty);
 o.set("port", J::Num(port));
 o.set("region", J::s(region));
 o
        };
        // Legacy tor/psiphon keep ports; new instances get pool
        // ports; a colliding legacy psiphon port is reallocated.
 let mut outs = vec![
 mk("direct", "direct", 0.0, ""),
 mk("tor", "tor", 19050.0, "DE"),
 mk("tor-nl", "tor", 0.0, "NL"),
 mk("ph", "psiphon", 19081.0, "DE"),
 mk("ps-us", "psiphon", 19081.0, "US"),
        ];
 assert!(assign_instance_ports(&mut outs));
 let port = |id: &str| find(&outs, id).unwrap()
            .get("port").unwrap().as_f64();
 assert_eq!(port("tor"), 19050.0);
 assert_eq!(find(&outs, "tor").unwrap()
            .get("control_port").unwrap().as_f64(), 19051.0);
 assert_eq!(port("tor-nl"), 19210.0);
 assert_eq!(find(&outs, "tor-nl").unwrap()
            .get("control_port").unwrap().as_f64(), 20210.0);
 assert_eq!(port("ph"), 19081.0);
 assert_eq!(port("ps-us"), 19310.0);
        // Idempotent: second pass changes nothing.
 assert!(!assign_instance_ports(&mut outs));
        // Distinct regions are not duplicates; same region is.
 assert_ne!(dup_key(&outs[1]), dup_key(&outs[2]));
 assert_eq!(dup_key(&outs[3]),
 dup_key(&mk("x", "psiphon", 0.0, "de")));
    }

    #[test]
 fn routing_rules_crud_and_validation() {
 let root = tmp_root("routes");
 let out = routes_api(&root, "POST", "/api/routes",
 r#"{"match_type":"domain_suffix","value":".Example.COM","outbound_id":"direct"}"#)
            .unwrap();
 assert!(out.contains("\"value\":\"example.com\""), "{out}");
 routes_api(&root, "POST", "/api/routes",
 r#"{"match_type":"ip_cidr","value":"203.0.113.0/24","outbound_id":"blocked"}"#)
            .unwrap();
 routes_api(&root, "POST", "/api/routes",
 r#"{"match_type":"port","value":"8000:9000","outbound_id":"direct"}"#)
            .unwrap();
 assert_eq!(load_rules(&root).len(), 3);
        // move first down, toggle, delete
 let id0 = load_rules(&root)[0].get("id").unwrap().as_str().to_string();
 routes_api(&root, "POST", "/api/routes/move",
            &format!(r#"{{"id":"{id0}","dir":1}}"#)).unwrap();
 assert_eq!(load_rules(&root)[1].get("id").unwrap().as_str(), id0);
 routes_api(&root, "POST", "/api/routes/toggle",
            &format!(r#"{{"id":"{id0}","enabled":false}}"#)).unwrap();
 assert!(!load_rules(&root)[1].get("enabled").unwrap().as_bool());
 routes_api(&root, "POST", "/api/routes/delete",
            &format!(r#"{{"id":"{id0}"}}"#)).unwrap();
 assert_eq!(load_rules(&root).len(), 2);
        // validation
 for bad in [
 r#"{"match_type":"domain_suffix","value":"nodot","outbound_id":"direct"}"#,
 r#"{"match_type":"ip_cidr","value":"203.0.113.0/33","outbound_id":"direct"}"#,
 r#"{"match_type":"port","value":"9000:8000","outbound_id":"direct"}"#,
 r#"{"match_type":"domain_keyword","value":"x","outbound_id":"nope"}"#,
        ] {
 assert!(routes_api(&root, "POST", "/api/routes", bad).is_err(), "{bad}");
        }
 std::env::remove_var("GAK_HOME");
    }

    #[test]
 fn sub_variant_links() {
 let root = tmp_root("variants");
 let base = panel_log::base_dir(&root);
 std::fs::create_dir_all(base.join("etc")).unwrap();
 std::fs::write(base.join("etc/reality.json"),
 r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab12"}"#).unwrap();
 sub_settings_api(&root, "POST",
 r#"{"variant_snis":"www.microsoft.com,www.apple.com","variant_fingerprints":"chrome,firefox"}"#)
            .unwrap();
 let user = obj(vec![("name", J::s("ali")),
            ("uuid", J::s("bbbbbbbb-2222-4222-8222-222222222222"))]);
 let links = user_links(&root, &user);
 assert_eq!(links.len(), 4);
        // Same identity for every variant; distinct sni/fp pairs.
 assert!(links.iter().all(|l| l.uuid == links[0].uuid
            && l.inbound_name == "ali"));
 let pairs: Vec<String> = links.iter()
            .map(|l| format!("{}|{}", l.sni, l.fingerprint)).collect();
 assert!(pairs.contains(&"www.apple.com|firefox".to_string()));
 assert!(links.iter().any(|l| l.link.contains("sni=www.apple.com")
            && l.link.contains("fp=firefox")));
 std::env::remove_var("GAK_HOME");
    }
    #[test]
    fn backup_round_trip_merge_and_invalid_replace() {
        let root = tmp_root("backup");
        let base = panel_log::base_dir(&root);
        std::fs::create_dir_all(&base).unwrap();
        std::fs::write(base.join("users.json"),
            r#"{"users":[{"name":"ali","uuid":"u1","outbound_id":""}]}"#)
            .unwrap();
        api(&root, "POST", "/api/outbounds",
            r#"{"name":"My SOCKS","type":"socks","host":"p.example.com","port":1080,"username":"u","password":"secret-pw"}"#)
            .unwrap();
        routes_api(&root, "POST", "/api/routes",
            r#"{"match_type":"domain_suffix","value":"example.com","outbound_id":"my-socks"}"#)
            .unwrap();
        // assign ali -> my-socks
        std::fs::write(base.join("users.json"),
            r#"{"users":[{"name":"ali","uuid":"u1","outbound_id":"my-socks","sub_outbounds":["my-socks"]}]}"#)
            .unwrap();
        let exported = export_backup(&root);
        assert!(exported.contains("secret-pw"), "secrets included");
        assert!(exported.contains(BACKUP_KIND));
        // wipe: fresh root, import replace
        let root2 = tmp_root("backup2");
        let base2 = panel_log::base_dir(&root2);
        std::fs::create_dir_all(&base2).unwrap();
        std::fs::write(base2.join("users.json"),
            r#"{"users":[{"name":"ali","uuid":"u1","outbound_id":""}]}"#)
            .unwrap();
        let body = format!(
            r#"{{"mode":"replace","backup":{exported}}}"#);
        let dry = api(&root2, "POST", "/api/outbounds/import",
            &format!(r#"{{"mode":"replace","dry_run":true,"backup":{exported}}}"#))
            .unwrap();
        assert!(dry.contains("\"dry_run\":true"), "{dry}");
        assert_eq!(list(&load(&root2)).len(), 1, "dry run applies nothing");
        let out = api(&root2, "POST", "/api/outbounds/import", &body).unwrap();
        assert!(out.contains("My SOCKS"), "{out}");
        let outs = list(&load(&root2));
        assert!(find(&outs, "my-socks").is_some());
        assert_eq!(load_rules(&root2).len(), 1);
        let users = std::fs::read_to_string(base2.join("users.json")).unwrap();
        assert!(users.contains("\"outbound_id\":\"my-socks\""), "{users}");
        // merge same backup again: exact duplicate skipped
        let out = api(&root2, "POST", "/api/outbounds/import",
            &format!(r#"{{"mode":"merge","backup":{exported}}}"#)).unwrap();
        assert!(out.contains("exact duplicate"), "{out}");
        assert_eq!(list(&load(&root2)).len(), 2);
        // invalid entry: replace refused whole, state untouched;
        // merge reports per-entry error
        let bad = r#"{"kind":"grandgetta-outbounds-backup","version":1,
            "active_id":"direct","outbounds":[
            {"id":"x","name":"Bad WG","type":"wireguard",
             "wg_config":"[Interface]\nPrivateKey = nope\n"}],
            "rules":[],"assignments":[]}"#;
        let e = api(&root2, "POST", "/api/outbounds/import",
            &format!(r#"{{"mode":"replace","backup":{bad}}}"#)).unwrap_err();
        assert!(e.1.contains("nothing applied"), "{}", e.1);
        assert_eq!(list(&load(&root2)).len(), 2);
        let out = api(&root2, "POST", "/api/outbounds/import",
            &format!(r#"{{"mode":"merge","backup":{bad}}}"#)).unwrap();
        assert!(out.contains("Bad WG"), "{out}");
        std::env::remove_var("GAK_HOME");
    }


    #[test]
    fn emoji_outbound_name_and_sub_remarks() {
 let root = tmp_root("emoji");
 let base = panel_log::base_dir(&root);
 std::fs::create_dir_all(base.join("etc")).unwrap();
 std::fs::write(base.join("etc/reality.json"),
 r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab12"}"#).unwrap();
        // Emoji display name roundtrips exact; id/tag stay ASCII.
 let out = api(&root, "POST", "/api/outbounds",
 "{\"name\":\"🇳🇱 Proton ⚡\",\"type\":\"socks\",\"host\":\"p.example.com\",\"port\":1080}").unwrap();
 assert!(out.contains("\"name\":\"🇳🇱 Proton ⚡\""), "{out}");
 assert!(out.contains("\"id\":\"proton\""), "{out}");
 assert!(out.contains("\"tag\":\"out-proton\""), "{out}");
        // Emoji-only name: deterministic ASCII fallback id.
 let out = api(&root, "POST", "/api/outbounds",
 "{\"name\":\"⚡⚡\",\"type\":\"socks\",\"host\":\"q.example.com\",\"port\":1080}").unwrap();
 assert!(out.contains("\"id\":\"outbound\""), "{out}");
 assert_eq!(slug("🇳🇱 Proton ⚡"), "proton");
 sub_settings_api(&root, "POST",
 "{\"remark_template\":\"⚡ {user} {outbound}\",\"format\":\"plain\"}").unwrap();
 let user = obj(vec![
            ("name", J::s("ali")),
            ("uuid", J::s("bbbbbbbb-2222-4222-8222-222222222222")),
            ("outbound_id", J::s("proton")),
        ]);
 let links = user_links(&root, &user);
 assert_eq!(links.len(), 1);
 assert_eq!(links[0].remark, "⚡ ali 🇳🇱 Proton ⚡");
        // Fragment percent-encodes UTF-8 and decodes back exactly.
 let frag = links[0].link.rsplit('#').next().unwrap();
 assert!(!frag.contains('⚡') && frag.contains("%E2%9A%A1"), "{}", links[0].link);
 let mut bytes = Vec::new();
 let fb = frag.as_bytes();
 let mut i = 0;
 while i < fb.len() {
 if fb[i] == b'%' {
 bytes.push(u8::from_str_radix(&frag[i + 1..i + 3], 16).unwrap());
 i += 3;
            } else { bytes.push(fb[i]); i += 1; }
        }
 assert_eq!(String::from_utf8(bytes).unwrap(), links[0].remark);
        // base64 body is UTF-8 of the plain links; singbox/clash
        // carry the emoji remark/tag verbatim.
 let b64 = sub_body(&root, &user, "base64").unwrap();
 let decoded = String::from_utf8(crate::crypto::b64_decode(&b64).unwrap()).unwrap();
 assert_eq!(decoded, format!("{}\n", links[0].link));
 let sb = sub_body(&root, &user, "singbox").unwrap();
 assert!(sb.contains("\"tag\":\"⚡ ali 🇳🇱 Proton ⚡\""), "{sb}");
 let clash = sub_body(&root, &user, "clash").unwrap();
 assert!(clash.contains("name: \"⚡ ali 🇳🇱 Proton ⚡\""), "{clash}");
 assert!(clash.contains("- \"⚡ ali 🇳🇱 Proton ⚡\""), "{clash}");
        // Control chars in template still rejected (would break
        // plain-link lines / YAML).
 assert!(sub_settings_api(&root, "POST",
 "{\"remark_template\":\"bad\\nname\"}").is_err());
 std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn vless_outbound_create_mask_export_validate() {
        let root = tmp_root("vless");
        let pbk = "A".repeat(43);
        let body = format!(
            r#"{{"name":"VL Reality","type":"vless","server":"node.example.com","port":443,"uuid":"bbbbbbbb-2222-4222-8222-222222222222","security":"reality","transport":"tcp","flow":"xtls-rprx-vision","sni":"www.microsoft.com","fingerprint":"chrome","public_key":"{pbk}","short_id":"ab12"}}"#);
        // refresh_health probes node.example.com:443 — may fail
        // offline; creation must still succeed (fail-closed).
        let out = api(&root, "POST", "/api/outbounds", &body).unwrap();
        assert!(out.contains("\"type\":\"vless\""), "{out}");
        assert!(out.contains("\"has_uuid\":true"), "{out}");
        assert!(!out.contains("bbbbbbbb-2222"), "uuid masked in list: {out}");
        // export carries full record incl. uuid + reality fields
        let exp = export_backup(&root);
        assert!(exp.contains("bbbbbbbb-2222-4222-8222-222222222222"), "{exp}");
        assert!(exp.contains(&pbk), "{exp}");
        // generated sing-box outbound
        let state = load(&root);
        let rec = list(&state).into_iter()
            .find(|o| o.get("type").map(|v| v.as_str()) == Some("vless")).unwrap();
        let gen = crate::sandbox::outbound_json(&rec).unwrap();
        assert_eq!(gen.get("type").unwrap().as_str(), "vless");
        assert_eq!(gen.get("flow").unwrap().as_str(), "xtls-rprx-vision");
        let reality = gen.get("tls").unwrap().get("reality").unwrap();
        assert_eq!(reality.get("public_key").unwrap().as_str(), pbk);
        // validation: bad uuid, reality without pbk, vision+ws
        assert!(api(&root, "POST", "/api/outbounds",
            r#"{"name":"x","type":"vless","server":"h.example.com","port":443,"uuid":"nope"}"#)
            .is_err());
        assert!(api(&root, "POST", "/api/outbounds",
            r#"{"name":"x","type":"vless","server":"h.example.com","port":443,"uuid":"bbbbbbbb-2222-4222-8222-222222222222","security":"reality"}"#)
            .is_err());
        assert!(api(&root, "POST", "/api/outbounds",
            r#"{"name":"x","type":"vless","server":"h.example.com","port":443,"uuid":"bbbbbbbb-2222-4222-8222-222222222223","security":"tls","transport":"ws","flow":"xtls-rprx-vision"}"#)
            .is_err());
        // ws+tls variant generates transport + Host header
        api(&root, "POST", "/api/outbounds",
            r#"{"name":"VL WS","type":"vless","server":"cdn.example.com","port":443,"uuid":"bbbbbbbb-2222-4222-8222-222222222224","security":"tls","transport":"ws","path":"/vl","ws_host":"front.example.com"}"#)
            .unwrap();
        let state = load(&root);
        let rec = list(&state).into_iter()
            .find(|o| o.get("name").map(|v| v.as_str()) == Some("VL WS")).unwrap();
        let gen = crate::sandbox::outbound_json(&rec).unwrap();
        assert_eq!(gen.get("transport").unwrap().get("path").unwrap().as_str(), "/vl");
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn idle_sleep_decision() {
        // Window elapsed, awake, no connections -> sleep.
        assert!(should_sleep(15, "awake", 0, 1000, 1000 + 15 * 60));
        // Not yet idle long enough.
        assert!(!should_sleep(15, "awake", 0, 1000, 1000 + 14 * 60));
        // Open connections block sleep.
        assert!(!should_sleep(15, "awake", 1, 1000, 1000 + 3600));
        // Always-on pin (0) never sleeps.
        assert!(!should_sleep(0, "awake", 0, 1000, 1000 + 86400));
        // Already sleeping/waking: no re-sleep.
        assert!(!should_sleep(15, "sleeping", 0, 1000, 1000 + 3600));
        assert!(!should_sleep(15, "waking", 0, 1000, 1000 + 3600));
        // Unknown activity never sleeps blind.
        assert!(!should_sleep(15, "awake", 0, 0, 1000 + 3600));
    }

    #[test]
    fn sleep_migration_defaults_and_internal_ports() {
        let mk = |id: &str, ty: &str, port: f64| obj(vec![
            ("id", J::s(id)), ("name", J::s(id)), ("type", J::s(ty)),
            ("enabled", J::Bool(true)), ("port", J::Num(port))]);
        let mut outs = vec![mk("tor", "tor", 19050.0),
                            mk("ph", "psiphon", 19081.0)];
        assert!(assign_instance_ports(&mut outs));
        // Stable ports unchanged (sing-box/sub links untouched),
        // internal ports allocated distinct from stable/control.
        assert_eq!(outs[0].get("port").unwrap().as_f64(), 19050.0);
        assert_eq!(outs[1].get("port").unwrap().as_f64(), 19081.0);
        let ti = crate::exitsvc::internal_port(&outs[0]);
        let pi = crate::exitsvc::internal_port(&outs[1]);
        assert!(ti > 0 && ti != 19050 && ti != 19051);
        assert!(pi > 0 && pi != 19081 && pi != ti);
        // Defaults: psiphon 15, tor 30; state awake.
        assert_eq!(sleep_after_minutes(&outs[0]), 30);
        assert_eq!(sleep_after_minutes(&outs[1]), 10);
        assert_eq!(sleep_state(&outs[0]), "awake");
        // Explicit always-on (0) is preserved, not re-defaulted.
        outs[1].set("sleep_after_minutes", J::Num(0.0));
        assign_instance_ports(&mut outs);
        assert_eq!(sleep_after_minutes(&outs[1]), 0);
        // Sleeping stays routable (wake proxy); unhealthy awake
        // stays blocked (fail-closed).
        outs[0].set("healthy", J::Bool(false));
        outs[0].set("sleep_state", J::s("sleeping"));
        assert!(usable(&outs[0]));
        outs[0].set("sleep_state", J::s("waking"));
        assert!(usable(&outs[0]));
        outs[0].set("sleep_state", J::s("awake"));
        assert!(!usable(&outs[0]));
    }

    #[test]
    fn awg_link_create_append_and_export_roundtrip() {
        let privk = "uCTIK+56CPyCvwJxmU5dBfuyJvPuSXAq1FzHdnIxe1Q=";
        let pubk = "QP+A67Z2UBrMgvNIdHv8gPel5URWNLS4B3ZQ2hQIZlg=";
        let enc = |x: &str| x.replace('+', "%2B").replace('/', "%2F")
            .replace('=', "%3D");
        let link = format!(
            "awg://{}@wg.example.com:51820?publickey={}&address=10.8.0.2%2F32&jc=4&jmin=40&jmax=70&s1=15&s2=18&h1=1111&h2=2222&h3=3333&h4=4444#DE%20AWG",
            enc(privk), enc(pubk));
        // Create from a link in wg_config.
        let body = obj(vec![
            ("name", J::s("AWG DE")), ("type", J::s("wireguard")),
            ("wg_config", J::s(&link)),
        ]);
        let o = validate(&body, None).unwrap();
        let profs = profiles(&o);
        assert_eq!(profs.len(), 1);
        assert_eq!(profs[0].0, "DE AWG");
        assert!(crate::sandbox::wg_is_awg(&profs[0].1));
        assert!(profs[0].1.contains("Jc = 4"));
        // Append a plain wg:// link: existing profile untouched.
        let plain = format!(
            "wg://{}@plain.example.com:51820?publickey={}&address=10.9.0.2%2F32#Plain",
            enc(privk), enc(pubk));
        let body2 = obj(vec![
            ("name", J::s("AWG DE")), ("type", J::s("wireguard")),
            ("append_profiles", J::Arr(vec![obj(vec![
                ("name", J::s("")), ("wg_config", J::s(&plain))])])),
        ]);
        let o2 = validate(&body2, Some(&o)).unwrap();
        let profs2 = profiles(&o2);
        assert_eq!(profs2.len(), 2);
        assert_eq!(profs2[0], profs[0]); // byte-exact, append-only
        assert_eq!(profs2[1].0, "Plain");
        assert!(!crate::sandbox::wg_is_awg(&profs2[1].1));
        // awg_ports allocated only for the AWG profile.
        let mut outs = vec![o2.clone()];
        assign_instance_ports(&mut outs);
        let ports = outs[0].get("awg_ports").unwrap().as_arr();
        assert!(ports[0].as_f64() >= crate::awg::AWG_PORT_BASE as f64);
        assert_eq!(ports[1].as_f64(), 0.0);
        // Export -> import roundtrip preserves AWG params.
        let root = tmp_root("awg-rt");
        let mut rec = outs[0].clone();
        rec.set("id", J::s("awg-de"));
        let state = obj(vec![
            ("active_id", J::s("direct")),
            ("outbounds", J::Arr(vec![
                blank_outbound("direct", "Direct", "direct"), rec])),
        ]);
        save(&root, &state);
        let backup = parse_json(&export_backup(&root)).unwrap();
        assert!(backup.render().contains("Jc = 4"));
        let root2 = tmp_root("awg-rt2");
        let body3 = obj(vec![("mode", J::s("merge")), ("backup", backup)]);
        let report = import_backup(&root2, &body3).unwrap();
        assert!(report.contains("AWG DE"), "{report}");
        let imported = list(&load(&root2));
        let imp = find(&imported, "awg-de").unwrap();
        assert_eq!(profiles(imp), profs2);
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn share_link_import_masking_patch_and_copy_link() {
        let root = tmp_root("sharelink");
        let uuid = "11111111-2222-3333-4444-555555555555";
        let body = format!(
            r#"{{"text":"vless://{uuid}@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws&host=front.example.com#VL%20One\nhysteria2://test-pass-123@example.org:443?sni=example.org&obfs=salamander&obfs-password=obfs-pass-456#HY2\nvless://{uuid}@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fws&host=front.example.com#VL%20Dup"}}"#);
        let out = api(&root, "POST", "/api/outbounds/import", &body)
            .unwrap();
        assert!(out.contains("VL One"), "{out}");
        assert!(out.contains("HY2"), "{out}");
        assert!(out.contains("exact duplicate"), "{out}");
        assert!(!out.contains("test-pass-123"), "secret in report");
        // Masked list: no secrets, has_* flags, server mirror.
        let status = status_json(&root);
        assert!(!status.contains(uuid), "uuid leaked: {status}");
        assert!(!status.contains("test-pass-123"));
        assert!(!status.contains("obfs-pass-456"));
        assert!(status.contains("\"has_obfs_password\":true"));
        assert!(status.contains("\"server\":\"example.com\""));
        // Export (get --secrets source): full flat records.
        let exported = export_backup(&root);
        assert!(exported.contains(uuid));
        assert!(exported.contains("obfs-pass-456"));
        assert!(exported.contains("\"ws_host\":\"front.example.com\""));
        // Copy link from stored record roundtrips.
        let outs = list(&load(&root));
        let vl = outs.iter().find(|o| o.get("type")
            .map(|v| v.as_str()) == Some("vless")).unwrap();
        let id = vl.get("id").map(|v| v.as_str()).unwrap().to_string();
        let link_out = api(&root, "POST", "/api/outbounds/link",
            &format!(r#"{{"id":"{id}"}}"#)).unwrap();
        assert!(link_out.contains("vless://"), "{link_out}");
        assert!(link_out.contains("host=front.example.com"),
                "{link_out}");
        // Patch edit: omitted fields/secrets keep stored values;
        // unknown flat field tolerated into extra.
        let edit = format!(
            r#"{{"id":"{id}","name":"VL Renamed","custom_panel_field":"keep"}}"#);
        let out = api(&root, "POST", "/api/outbounds", &edit).unwrap();
        assert!(out.contains("VL Renamed"), "{out}");
        let outs = list(&load(&root));
        let vl = find(&outs, &id).unwrap();
        assert_eq!(vl.get("uuid").map(|v| v.as_str()), Some(uuid));
        assert_eq!(vl.get("host").map(|v| v.as_str()),
                   Some("example.com"));
        assert_eq!(vl.get("extra")
            .and_then(|e| e.get("custom_panel_field"))
            .map(|v| v.as_str()), Some("keep"));
        // Panel-shape create: server + host header.
        let create = format!(
            r#"{{"name":"Panel Trojan","type":"trojan","server":"tr.example.com","host":"front.example.com","port":443,"password":"test-pass-123","security":"tls","sni":"tr.example.com","transport":"ws","path":"/tr","unknown_thing":7}}"#);
        api(&root, "POST", "/api/outbounds", &create).unwrap();
        let outs = list(&load(&root));
        let tr = outs.iter().find(|o| o.get("name")
            .map(|v| v.as_str()) == Some("Panel Trojan")).unwrap();
        assert_eq!(tr.get("host").map(|v| v.as_str()),
                   Some("tr.example.com"));
        assert_eq!(tr.get("ws_host").map(|v| v.as_str()),
                   Some("front.example.com"));
        // Malformed encryption errors, never silently dropped,
        // and never echoes the value back.
        let bad = format!(
            r#"{{"name":"Bad Enc","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","encryption":"mlkem768x25519plus.native.0rtt"}}"#);
        let e = api(&root, "POST", "/api/outbounds", &bad)
            .unwrap_err().1;
        assert!(e.contains("mlkem768x25519plus"), "{e}");
        assert!(!e.contains(uuid), "uuid echoed: {e}");
    }

    #[test]
    fn new_types_generate_singbox_outbounds() {
        let uuid = "11111111-2222-3333-4444-555555555555";
        let cases = [
            ("vmess", format!(r#"{{"name":"VM","type":"vmess","server":"example.com","port":443,"uuid":"{uuid}","cipher":"aes-128-gcm","security":"tls","sni":"example.com","transport":"ws","path":"/vm","host":"front.example.com"}}"#)),
            ("trojan", r#"{"name":"TR","type":"trojan","server":"example.com","port":443,"password":"test-pass-123","security":"tls","sni":"example.com","transport":"grpc","service_name":"svc"}"#.into()),
            ("shadowsocks", r#"{"name":"SS","type":"shadowsocks","server":"example.com","port":8388,"method":"2022-blake3-aes-256-gcm","password":"dGVzdC1rZXktbWF0ZXJpYWw="}"#.into()),
            ("hysteria2", r#"{"name":"HY","type":"hysteria2","server":"example.com","port":443,"password":"test-pass-123","security":"tls","sni":"example.com","obfs":"salamander","obfs_password":"obfs-pass-456","up_mbps":50,"down_mbps":100}"#.into()),
            ("tuic", format!(r#"{{"name":"TU","type":"tuic","server":"example.com","port":443,"uuid":"{uuid}","password":"test-pass-123","security":"tls","sni":"example.com","congestion_control":"bbr","udp_relay_mode":"quic","reduce_rtt":true}}"#)),
            ("anytls", r#"{"name":"AT","type":"anytls","server":"example.com","port":443,"password":"test-pass-123","security":"tls","sni":"example.com","allow_insecure":true}"#.into()),
            ("vless", format!(r#"{{"name":"VL","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","sni":"example.com","transport":"httpupgrade","path":"/hu","host":"front.example.com","packet_encoding":"xudp"}}"#)),
        ];
        for (ty, body) in cases {
            let j = parse_json(&body).unwrap();
            let o = validate(&j, None)
                .unwrap_or_else(|e| panic!("{ty} validate: {e:?}"));
            let gen = crate::sandbox::outbound_json(&o)
                .unwrap_or_else(|e| panic!("{ty} generate: {e}"));
            assert_eq!(gen.get("type").map(|v| v.as_str()), Some(ty));
            assert_eq!(gen.get("server").map(|v| v.as_str()),
                       Some("example.com"));
        }
    }

    #[test]
    fn vless_encryption_and_xhttp_validate_and_generate() {
        let uuid = "11111111-2222-3333-4444-555555555555";
        let enc = "mlkem768x25519plus.native.0rtt.\
                   g8ODLDXWUOCRIkaHqpMzxl9R45ednoPjOefE1zNOIiQ";
        // Encryption link record creates (validate) and sing-box
        // generation points at the authenticated helper SOCKS.
        let body = format!(
            r#"{{"name":"ENC","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","sni":"example.com","transport":"tcp","encryption":"{enc}"}}"#);
        let o = validate(&parse_json(&body).unwrap(), None)
            .expect("encryption outbound validates");
        assert_eq!(o.get("encryption").map(|v| v.as_str()), Some(enc));
        assert!(crate::xray::needs_xray(&o));
        let gen = crate::sandbox::outbound_json(&o).unwrap();
        assert_eq!(gen.get("type").map(|v| v.as_str()), Some("socks"));
        assert_eq!(gen.get("server").map(|v| v.as_str()),
                   Some("127.0.0.1"));
        assert!(gen.get("username").map(|v| v.as_str())
            .unwrap_or("").starts_with("gg-"));
        assert!(!gen.get("password").map(|v| v.as_str())
            .unwrap_or("").is_empty());
        // XHTTP (splithttp alias) validates + helper-routes.
        let body = format!(
            r#"{{"name":"XH","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","sni":"example.com","transport":"splithttp","path":"/xh","host":"cdn.example.com","extra":{{"mode":"stream-up"}}}}"#);
        let o = validate(&parse_json(&body).unwrap(), None)
            .expect("xhttp outbound validates");
        assert_eq!(o.get("transport").map(|v| v.as_str()),
                   Some("xhttp"));
        assert_eq!(o.get("ws_host").map(|v| v.as_str()),
                   Some("cdn.example.com"));
        assert!(crate::xray::needs_xray(&o));
        let gen = crate::sandbox::outbound_json(&o).unwrap();
        assert_eq!(gen.get("type").map(|v| v.as_str()), Some("socks"));
        // Bad xhttp mode / extra rejected without echoing secrets.
        let body = format!(
            r#"{{"name":"XH2","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","transport":"xhttp","extra":{{"mode":"bogus"}}}}"#);
        let e = validate(&parse_json(&body).unwrap(), None)
            .unwrap_err().1;
        assert!(e.contains("xhttp mode"), "{e}");
        assert!(!e.contains(uuid), "uuid echoed: {e}");
        // Unknown encryption scheme rejected, value not echoed.
        let body = format!(
            r#"{{"name":"ENC2","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","encryption":"secret-scheme-value"}}"#);
        let e = validate(&parse_json(&body).unwrap(), None)
            .unwrap_err().1;
        assert!(!e.contains("secret-scheme-value"), "{e}");
        assert!(!e.contains(uuid), "uuid echoed: {e}");
        // Plain vless stays native sing-box.
        let body = format!(
            r#"{{"name":"VL","type":"vless","server":"example.com","port":443,"uuid":"{uuid}","security":"tls","sni":"example.com","transport":"tcp","encryption":"none"}}"#);
        let o = validate(&parse_json(&body).unwrap(), None).unwrap();
        assert!(!crate::xray::needs_xray(&o));
        let gen = crate::sandbox::outbound_json(&o).unwrap();
        assert_eq!(gen.get("type").map(|v| v.as_str()), Some("vless"));
    }
}
