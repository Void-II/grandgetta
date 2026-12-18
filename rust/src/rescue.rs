//! GrandRescue: automatic subscription rescue between two Grandgetta
//! servers whose admins BOTH opted in.
//!
//! Model (honest limits):
//! - OFF by default. Nothing syncs, pings or serves until an admin
//!   enables it AND pairing completes with the other admin's consent.
//! - Mutual consent: admin A enables + creates a one-time invite code
//!   (15 min, stored hashed); admin B enables + enters that code and
//!   A's URL. Only then is a shared secret issued (over HTTPS; plain
//!   HTTP is accepted only for loopback, i.e. local simulation).
//! - The primary syncs a minimal snapshot to the backup in signed
//!   chunks: token SHA-256 hash (never the raw token), name, volume,
//!   used bytes, expiry, disabled flag. No UUIDs, no config secrets,
//!   no traffic content. The backup serves its OWN configs.
//! - The backup health-checks the primary with a signed ping. After
//!   `fail_threshold` consecutive failures rescue activates and
//!   rescued users can authenticate on the backup with their existing
//!   subscription token, capped by the backup admin's own limits
//!   (max users, rescue GB per user, rescue days). Two consecutive
//!   successful pings deactivate rescue (anti-flap hysteresis).
//! - Revocable instantly by either admin: local revoke deletes the
//!   secret, unpairs, drops rescued users and best-effort notifies the
//!   peer; after revoke, signed sync/ping from the old peer is refused
//!   even if the notification never arrived.
//! - Peer requests are HMAC-SHA256 signed with timestamp + nonce;
//!   stale (>300 s) or replayed nonces are rejected. State lives in
//!   rescue.json written 0600; the secret is never returned by any API
//!   (only a short fingerprint).
//! - Drill mode (admin only, auto-expires in 1 h) simulates the
//!   primary being down so failover can be tested without an outage.
use crate::crypto;
use crate::helpers::{self, J};
use crate::storage;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

static RESCUE_LOCK: Mutex<()> = Mutex::new(());
const INVITE_TTL_S: u64 = 900;
const DRILL_TTL_S: u64 = 3600;
const SIG_WINDOW_S: u64 = 300;
const CHUNK_USERS: usize = 100;

fn state_path(root: &Path) -> PathBuf {
    root.parent().map(|d| d.join("rescue.json"))
        .unwrap_or_else(|| root.join("rescue.json"))
}
fn users_path(root: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_USERS_FILE") { return PathBuf::from(p); }
    root.parent().map(|d| d.join("users.json"))
        .unwrap_or_else(|| root.join("users.json"))
}
fn now() -> u64 { crypto::now_s() }
fn flag(st: &J, k: &str) -> bool { st.get(k).map(|v| v.as_bool()).unwrap_or(false) }
fn s(st: &J, k: &str) -> String {
    st.get(k).map(|v| v.as_str().to_string()).unwrap_or_default()
}
fn n(st: &J, k: &str) -> f64 { st.get(k).map(|v| v.as_f64()).unwrap_or(0.0) }

fn default_state() -> J {
    helpers::obj(vec![
        ("enabled", J::Bool(false)),
        ("role", J::s("backup")),
        ("peer_url", J::s("")),
        ("peer_name", J::s("")),
        ("paired", J::Bool(false)),
        ("secret", J::s("")),
        ("invite_hash", J::s("")),
        ("invite_expires", J::Num(0.0)),
        ("max_rescued_users", J::Num(100.0)),
        ("rescue_gb", J::Num(10.0)),
        ("rescue_days", J::Num(7.0)),
        ("fail_threshold", J::Num(3.0)),
        ("consecutive_failures", J::Num(0.0)),
        ("success_streak", J::Num(0.0)),
        ("rescue_active", J::Bool(false)),
        ("active_since", J::Num(0.0)),
        ("last_check_unix", J::Num(0.0)),
        ("last_sync_unix", J::Num(0.0)),
        ("last_error", J::s("")),
        ("drill_until", J::Num(0.0)),
        ("snapshot_id", J::s("")),
        ("rescued_users", J::Arr(vec![])),
        ("staging_id", J::s("")),
        ("staging_users", J::Arr(vec![])),
        ("staging_chunks", J::Arr(vec![])),
        ("staging_total", J::Num(0.0)),
        ("nonces", J::Arr(vec![])),
    ])
}
fn load(root: &Path) -> J {
    let mut st = default_state();
    if let Ok(text) = std::fs::read_to_string(state_path(root)) {
        if let Ok(J::Obj(pairs)) = helpers::parse_json(&text) {
            for (k, v) in pairs { st.set(&k, v); }
        }
    }
    st
}
fn store(root: &Path, st: &J) -> Result<(), String> {
    helpers::write_secret_file(&state_path(root), &st.render())
}

/// Peer URL: https anywhere; http only on loopback (local simulation).
/// Blocks userinfo, whitespace/control and cloud-metadata / private
/// IP literals (the admin names the peer, but a pasted URL must not
/// turn the panel into an SSRF probe of the LAN).
fn valid_peer_url(u: &str) -> bool {
    let u = u.trim();
    if u.is_empty() || u.len() > 300
        || u.chars().any(|c| c.is_control() || c.is_whitespace()
            || matches!(c, '"' | '<' | '>' | '`' | '\\')) {
        return false;
    }
    let (scheme, rest) = match u.split_once("://") {
        Some(x) => x,
        None => return false,
    };
    let hostport = rest.split(['/', '?', '#']).next().unwrap_or("");
    if hostport.is_empty() || hostport.contains('@') { return false; }
    let host = hostport.rsplit(':').next_back()
        .map(|_| hostport.split(':').next().unwrap_or(""))
        .unwrap_or(hostport).trim_matches(['[', ']']);
    let loopback = matches!(host, "127.0.0.1" | "::1" | "localhost");
    match scheme {
        "https" => {}
        "http" if loopback => {}
        _ => return false,
    }
    if loopback { return true; }
    // Reject private / link-local / metadata IPv4 literals.
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|p| p.parse::<u8>().is_ok()) {
        let o: Vec<u8> = parts.iter().map(|p| p.parse().unwrap()).collect();
        let private = o[0] == 10 || o[0] == 127 || o[0] == 0
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 169 && o[1] == 254)
            || (o[0] == 100 && (64..=127).contains(&o[1]));
        if private { return false; }
    }
    host.contains('.')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
}

fn sign(secret: &str, ts: u64, nonce: &str, body: &str) -> String {
    helpers::hmac_sha256_hex(secret.as_bytes(),
        format!("{ts}.{nonce}.{body}").as_bytes())
}

/// Verify a signed peer request; consumes the nonce on success.
fn verify(st: &mut J, ts: u64, nonce: &str, sig: &str, body: &str)
    -> Result<(), (u16, String)>
{
    if !flag(st, "enabled") || !flag(st, "paired") || s(st, "secret").is_empty() {
        return Err((403, "rescue is off or not paired".into()));
    }
    let t = now();
    if ts == 0 || ts.abs_diff(t) > SIG_WINDOW_S {
        return Err((401, "stale rescue timestamp".into()));
    }
    if nonce.is_empty() || nonce.len() > 64
        || !nonce.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err((401, "bad rescue nonce".into()));
    }
    let expected = sign(&s(st, "secret"), ts, nonce, body);
    if !crypto::ct_eq(expected.as_bytes(), sig.as_bytes()) {
        return Err((401, "bad rescue signature".into()));
    }
    let mut nonces: Vec<J> = st.get("nonces").map(|v| v.as_arr().to_vec())
        .unwrap_or_default();
    if nonces.iter().any(|x| x.as_str() == nonce) {
        return Err((401, "replayed rescue nonce".into()));
    }
    nonces.push(J::s(nonce));
    if nonces.len() > 128 { nonces.drain(..nonces.len() - 128); }
    st.set("nonces", J::Arr(nonces));
    Ok(())
}

fn public_status(st: &J) -> J {
    let secret = s(st, "secret");
    let fingerprint = if secret.is_empty() { String::new() } else {
        crypto::sha256_hex(secret.as_bytes())[..8].to_string()
    };
    helpers::obj(vec![
        ("enabled", J::Bool(flag(st, "enabled"))),
        ("role", J::s(&s(st, "role"))),
        ("peer_url", J::s(&s(st, "peer_url"))),
        ("peer_name", J::s(&s(st, "peer_name"))),
        ("paired", J::Bool(flag(st, "paired"))),
        ("secret_fingerprint", J::s(&fingerprint)),
        ("invite_pending", J::Bool(!s(st, "invite_hash").is_empty()
            && n(st, "invite_expires") as u64 > now())),
        ("max_rescued_users", J::Num(n(st, "max_rescued_users"))),
        ("rescue_gb", J::Num(n(st, "rescue_gb"))),
        ("rescue_days", J::Num(n(st, "rescue_days"))),
        ("fail_threshold", J::Num(n(st, "fail_threshold"))),
        ("consecutive_failures", J::Num(n(st, "consecutive_failures"))),
        ("rescue_active", J::Bool(flag(st, "rescue_active"))),
        ("active_since", J::Num(n(st, "active_since"))),
        ("last_check_unix", J::Num(n(st, "last_check_unix"))),
        ("last_sync_unix", J::Num(n(st, "last_sync_unix"))),
        ("last_error", J::s(&s(st, "last_error"))),
        ("drill", J::Bool(n(st, "drill_until") as u64 > now())),
        ("rescued_users", J::Num(
            st.get("rescued_users").map(|v| v.as_arr().len()).unwrap_or(0) as f64)),
    ])
}

/// One health observation -> failover state machine. Pure and testable:
/// this is exactly what the simulate-down test drives.
fn record_health(st: &mut J, ok: bool, err: &str) {
    st.set("last_check_unix", J::Num(now() as f64));
    if ok {
        let streak = n(st, "success_streak") + 1.0;
        st.set("success_streak", J::Num(streak));
        st.set("consecutive_failures", J::Num(0.0));
        st.set("last_error", J::s(""));
        // Anti-flap: two good pings before standing down.
        if flag(st, "rescue_active") && streak >= 2.0 {
            st.set("rescue_active", J::Bool(false));
            st.set("active_since", J::Num(0.0));
        }
    } else {
        let fails = n(st, "consecutive_failures") + 1.0;
        st.set("consecutive_failures", J::Num(fails));
        st.set("success_streak", J::Num(0.0));
        st.set("last_error", J::s(err));
        let threshold = n(st, "fail_threshold").max(1.0);
        if fails >= threshold && !flag(st, "rescue_active") {
            st.set("rescue_active", J::Bool(true));
            st.set("active_since", J::Num(now() as f64));
        }
    }
}

/// Rescued-user authentication on the backup. Only while rescue is
/// ACTIVE, paired and enabled; caps are the backup admin's own.
pub fn rescued_user(root: &Path, tok: &str) -> Option<J> {
    if tok.is_empty() { return None; }
    let st = load(root);
    if !flag(&st, "enabled") || !flag(&st, "paired") || !flag(&st, "rescue_active")
        || s(&st, "role") != "backup" {
        return None;
    }
    let hash = crypto::sha256_hex(tok.as_bytes());
    let t = now();
    let rescue_deadline = (n(&st, "active_since") as u64)
        .saturating_add((n(&st, "rescue_days").max(0.0) * 86400.0) as u64);
    if t > rescue_deadline { return None; }
    let u = st.get("rescued_users")?.as_arr().iter()
        .find(|u| crypto::ct_eq(
            u.get("token_sha256").map(|v| v.as_str()).unwrap_or("").as_bytes(),
            hash.as_bytes()))?.clone();
    if u.get("disabled").map(|v| v.as_bool()).unwrap_or(false) { return None; }
    let expiry = u.get("expiry_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
    if expiry > 0 && expiry < t { return None; }
    let volume = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
    let used = u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0);
    let remaining_gb = if volume > 0.0 {
        (volume - used / 1073741824.0).max(0.0)
    } else { f64::INFINITY };
    let cap_gb = remaining_gb.min(n(&st, "rescue_gb").max(0.0));
    if cap_gb <= 0.0 { return None; }
    Some(helpers::obj(vec![
        ("name", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
        ("rescued", J::Bool(true)),
        ("rescue_from", J::s(&s(&st, "peer_name"))),
        ("volume_gb", J::Num(cap_gb)),
        ("used_bytes", J::Num(0.0)),
        ("expiry_unix", J::Num(
            if expiry > 0 { expiry.min(rescue_deadline) } else { rescue_deadline }
            as f64)),
        ("disabled", J::Bool(false)),
    ]))
}

fn snapshot_users(root: &Path) -> Result<Vec<J>, String> {
    let up = users_path(root);
    let users = if storage::mode(&up) == storage::Mode::Sqlite {
        storage::Conn::open(&storage::db_path(&up))?.all()?
    } else {
        match std::fs::read_to_string(&up) {
            Ok(text) => helpers::parse_users_json(&text)?,
            Err(_) => vec![],
        }
    };
    Ok(users.iter().filter_map(|u| {
        let hash = u.get("token_sha256").map(|v| v.as_str()).unwrap_or("");
        if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        Some(helpers::obj(vec![
            ("token_sha256", J::s(hash)),
            ("name", J::s(u.get("name").map(|v| v.as_str()).unwrap_or(""))),
            ("volume_gb", J::Num(u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0))),
            ("used_bytes", J::Num(u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0))),
            ("expiry_unix", J::Num(u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0))),
            ("disabled", J::Bool(u.get("disabled").map(|v| v.as_bool()).unwrap_or(false))),
        ]))
    }).collect())
}

/// Outbound peer call via curl. Secret/signature travel in a 0600 curl
/// config file, never argv; body in a 0600 temp file. Response capped.
fn peer_call(st: &J, method: &str, path: &str, body: &str, signed: bool)
    -> Result<String, String>
{
    let base = s(st, "peer_url").trim_end_matches('/').to_string();
    if !valid_peer_url(&base) { return Err("peer_url is not a valid https URL".into()); }
    let curl = if std::path::Path::new("/usr/bin/curl").exists() {
        "/usr/bin/curl"
    } else if std::path::Path::new("/usr/local/bin/curl").exists() {
        "/usr/local/bin/curl"
    } else { "curl" };
    let dir = crypto::private_temp_dir("gg-rescue")?;
    let result = (|| {
        let body_path = dir.join("body.json");
        helpers::write_secret_file(&body_path, body)?;
        let mut cfg = String::from(
            "silent\nshow-error\nfail\nmax-time = 10\nmax-filesize = 262144\n");
        cfg.push_str(&format!("request = \"{method}\"\n"));
        cfg.push_str("header = \"Content-Type: application/json\"\n");
        if signed {
            let ts = now();
            let nonce = crypto::token_urlsafe(12);
            let sig = sign(&s(st, "secret"), ts, &nonce, body);
            cfg.push_str(&format!("header = \"X-GG-Rescue-Ts: {ts}\"\n"));
            cfg.push_str(&format!("header = \"X-GG-Rescue-Nonce: {nonce}\"\n"));
            cfg.push_str(&format!("header = \"X-GG-Rescue-Sig: {sig}\"\n"));
        }
        if method == "POST" {
            cfg.push_str(&format!("data-binary = \"@{}\"\n", body_path.display()));
        }
        cfg.push_str(&format!("url = \"{base}{path}\"\n"));
        let cfg_path = dir.join("curl.cfg");
        helpers::write_secret_file(&cfg_path, &cfg)?;
        let out = std::process::Command::new(curl)
            .args(["-K", &cfg_path.to_string_lossy()])
            .output().map_err(|e| format!("curl failed: {e}"))?;
        if !out.status.success() {
            return Err(format!("peer unreachable (curl exit {:?})",
                out.status.code()));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    })();
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn revoke_local(st: &mut J) {
    st.set("enabled", J::Bool(false));
    st.set("paired", J::Bool(false));
    st.set("secret", J::s(""));
    st.set("invite_hash", J::s(""));
    st.set("invite_expires", J::Num(0.0));
    st.set("rescue_active", J::Bool(false));
    st.set("active_since", J::Num(0.0));
    st.set("rescued_users", J::Arr(vec![]));
    st.set("staging_users", J::Arr(vec![]));
    st.set("staging_id", J::s(""));
    st.set("nonces", J::Arr(vec![]));
    st.set("drill_until", J::Num(0.0));
}

/// Background loop (spawned by serve): 60 s tick, near-zero cost when
/// off. Backup: signed health ping. Primary: snapshot sync every 15 min.
pub fn background(root: PathBuf) {
    let mut last_sync = 0u64;
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
        let st = load(&root);
        if !flag(&st, "enabled") || !flag(&st, "paired") { continue; }
        if s(&st, "role") == "backup" {
            let _ = api(&root, "POST", "/api/rescue/check-now", "", true, 0, None, None);
        } else if now().saturating_sub(last_sync) >= 900 {
            last_sync = now();
            let _ = api(&root, "POST", "/api/rescue/sync-now", "", true, 0, None, None);
        }
    }
}

/// `admin` = panel auth passed. Peer endpoints authenticate by HMAC
/// signature headers (ts/nonce/sig) instead. Public callers get nothing.
#[allow(clippy::too_many_arguments)]
pub fn api(root: &Path, method: &str, path: &str, body: &str, admin: bool,
           ts: u64, nonce: Option<&str>, sig: Option<&str>)
    -> Result<String, (u16, String)>
{
    // Peer endpoints require both; admin/internal calls pass None
    // and never reach verify(). No placeholder nonce exists.
    let peer_auth = nonce.zip(sig);
    let _guard = RESCUE_LOCK.lock().unwrap();
    let _file_lock = helpers::lock_file_for(&state_path(root))
        .map_err(|e| (503u16, e))?;
    let mut st = load(root);
    let err = |c: u16, m: &str| (c, m.to_string());
    match (method, path) {
        ("GET", "/api/rescue/admin") if admin =>
            Ok(public_status(&st).render()),
        ("POST", "/api/rescue/admin") if admin => {
            let j = helpers::parse_json(body).map_err(|e| err(400, &e))?;
            let enabled = j.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
            let role = j.get("role").map(|v| v.as_str()).unwrap_or("backup");
            if !matches!(role, "primary" | "backup") {
                return Err(err(400, "role must be primary or backup"));
            }
            let peer_url = j.get("peer_url").map(|v| v.as_str().trim().to_string())
                .unwrap_or_default();
            if enabled && !peer_url.is_empty() && !valid_peer_url(&peer_url) {
                return Err(err(400,
                    "peer_url must be https:// (http only for loopback simulation)"));
            }
            let defaults = st.clone();
            let num = |k: &str, lo: f64, hi: f64| -> Result<f64, (u16, String)> {
                match j.get(k) {
                    None => Ok(n(&defaults, k)),
                    Some(J::Num(v)) if v.is_finite() && *v >= lo && *v <= hi => Ok(*v),
                    _ => Err(err(400, "numeric limit out of range")),
                }
            };
            st.set("enabled", J::Bool(enabled));
            st.set("role", J::s(role));
            if !peer_url.is_empty() { st.set("peer_url", J::s(&peer_url)); }
            if let Some(pn) = j.get("peer_name") {
                let pn = pn.as_str().trim();
                if pn.chars().count() > 64 || pn.chars().any(|c| c.is_control()) {
                    return Err(err(400, "peer_name max 64 chars"));
                }
                st.set("peer_name", J::s(pn));
            }
            st.set("max_rescued_users", J::Num(num("max_rescued_users", 1.0, 100000.0)?));
            st.set("rescue_gb", J::Num(num("rescue_gb", 0.0, 100000.0)?));
            st.set("rescue_days", J::Num(num("rescue_days", 1.0, 365.0)?));
            st.set("fail_threshold", J::Num(num("fail_threshold", 1.0, 20.0)?));
            if !enabled { // turning off = full local revoke, fail closed
                let peer = st.clone();
                revoke_local(&mut st);
                store(root, &st).map_err(|e| err(500, &e))?;
                if flag(&peer, "paired") {
                    let _ = peer_call(&peer, "POST", "/api/rescue/revoke-peer",
                        "{}", true);
                }
            } else {
                store(root, &st).map_err(|e| err(500, &e))?;
            }
            Ok(public_status(&st).render())
        }
        ("POST", "/api/rescue/invite") if admin => {
            if !flag(&st, "enabled") {
                return Err(err(400, "enable GrandRescue first (your consent)"));
            }
            let code = crypto::token_urlsafe(18);
            st.set("invite_hash",
                J::s(&crypto::sha256_hex(code.as_bytes())));
            st.set("invite_expires", J::Num((now() + INVITE_TTL_S) as f64));
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("invite_code", J::s(&code)),
                ("expires_in_s", J::Num(INVITE_TTL_S as f64)),
                ("note", J::s("shown once; give it to the other admin out-of-band")),
            ]).render())
        }
        ("POST", "/api/rescue/accept") if admin => {
            if !flag(&st, "enabled") {
                return Err(err(400, "enable GrandRescue first (your consent)"));
            }
            let j = helpers::parse_json(body).map_err(|e| err(400, &e))?;
            let peer_url = j.get("peer_url").map(|v| v.as_str().trim().to_string())
                .unwrap_or_default();
            let code = j.get("invite_code").map(|v| v.as_str().trim().to_string())
                .unwrap_or_default();
            if !valid_peer_url(&peer_url) || code.is_empty() {
                return Err(err(400, "peer_url (https) and invite_code required"));
            }
            st.set("peer_url", J::s(&peer_url));
            let pair_body = helpers::obj(vec![
                ("invite_code", J::s(&code)),
                ("peer_name", J::s(&s(&st, "peer_name"))),
            ]).render();
            let resp = peer_call(&st, "POST", "/api/rescue/pair", &pair_body, false)
                .map_err(|e| err(502, &e))?;
            let rj = helpers::parse_json(&resp).map_err(|e| err(502, &e))?;
            let secret = rj.get("secret").map(|v| v.as_str().to_string())
                .unwrap_or_default();
            if secret.len() < 32 {
                return Err(err(502, "peer did not issue a rescue secret"));
            }
            st.set("secret", J::s(&secret));
            st.set("paired", J::Bool(true));
            st.set("last_error", J::s(""));
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(public_status(&st).render())
        }
        ("POST", "/api/rescue/pair") => {
            // The other admin presents our one-time invite. We must
            // already be enabled (our consent) with a live invite.
            if !flag(&st, "enabled") || s(&st, "invite_hash").is_empty()
                || n(&st, "invite_expires") as u64 <= now() {
                return Err(err(403, "no live GrandRescue invite on this server"));
            }
            let j = helpers::parse_json(body).map_err(|e| err(400, &e))?;
            let code = j.get("invite_code").map(|v| v.as_str()).unwrap_or("");
            let given = crypto::sha256_hex(code.as_bytes());
            if !crypto::ct_eq(given.as_bytes(), s(&st, "invite_hash").as_bytes()) {
                return Err(err(401, "wrong invite code"));
            }
            let secret = crypto::token_urlsafe(32);
            st.set("secret", J::s(&secret));
            st.set("paired", J::Bool(true));
            st.set("invite_hash", J::s("")); // one-time: consumed
            st.set("invite_expires", J::Num(0.0));
            st.set("last_error", J::s(""));
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("secret", J::s(&secret)),
            ]).render())
        }
        ("POST", "/api/rescue/revoke") if admin => {
            let peer = st.clone();
            revoke_local(&mut st);
            store(root, &st).map_err(|e| err(500, &e))?;
            let notified = flag(&peer, "paired")
                && peer_call(&peer, "POST", "/api/rescue/revoke-peer", "{}", true).is_ok();
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("peer_notified", J::Bool(notified)),
                ("note", J::s("revoked locally at once; old peer sync/ping is refused even if notification failed")),
            ]).render())
        }
        ("POST", "/api/rescue/revoke-peer") => {
            { let (n, g) = peer_auth.ok_or_else(|| err(401, "missing rescue signature"))?;
              verify(&mut st, ts, n, g, body)?; }
            revoke_local(&mut st);
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok("{\"ok\":true}".into())
        }
        ("GET", "/api/rescue/ping") => {
            { let (n, g) = peer_auth.ok_or_else(|| err(401, "missing rescue signature"))?;
              verify(&mut st, ts, n, g, body)?; }
            store(root, &st).map_err(|e| err(500, &e))?; // persist nonce
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("role", J::s(&s(&st, "role"))),
            ]).render())
        }
        ("POST", "/api/rescue/sync") => {
            { let (n, g) = peer_auth.ok_or_else(|| err(401, "missing rescue signature"))?;
              verify(&mut st, ts, n, g, body)?; }
            if s(&st, "role") != "backup" {
                return Err(err(403, "this server is not a rescue backup"));
            }
            let j = helpers::parse_json(body).map_err(|e| err(400, &e))?;
            let snap = j.get("snapshot_id").map(|v| v.as_str().to_string())
                .unwrap_or_default();
            let chunk = j.get("chunk").map(|v| v.as_f64()).unwrap_or(-1.0);
            let chunks = j.get("chunks").map(|v| v.as_f64()).unwrap_or(0.0);
            let users = j.get("users").map(|v| v.as_arr().to_vec())
                .unwrap_or_default();
            if snap.is_empty() || snap.len() > 64 || chunk < 0.0
                || chunks < 1.0 || chunks > 1000.0 || chunk >= chunks
                || users.len() > CHUNK_USERS {
                return Err(err(400, "bad sync chunk"));
            }
            // Validate every record; a tampered chunk fails closed.
            for u in &users {
                let hash = u.get("token_sha256").map(|v| v.as_str()).unwrap_or("");
                if hash.len() != 64 || !hash.chars().all(|c| c.is_ascii_hexdigit())
                    || u.get("name").map(|v| v.as_str().chars().count()).unwrap_or(99) > 64 {
                    return Err(err(400, "bad rescued user record"));
                }
            }
            if s(&st, "staging_id") != snap {
                st.set("staging_id", J::s(&snap));
                st.set("staging_users", J::Arr(vec![]));
                st.set("staging_chunks", J::Arr(vec![]));
                st.set("staging_total", J::Num(chunks));
            }
            let mut seen: Vec<J> = st.get("staging_chunks")
                .map(|v| v.as_arr().to_vec()).unwrap_or_default();
            let mut staged: Vec<J> = st.get("staging_users")
                .map(|v| v.as_arr().to_vec()).unwrap_or_default();
            if !seen.iter().any(|c| c.as_f64() == chunk) {
                seen.push(J::Num(chunk));
                staged.extend(users);
            }
            let max_users = n(&st, "max_rescued_users").max(0.0) as usize;
            if staged.len() > max_users {
                return Err(err(403,
                    "snapshot exceeds this backup admin's max_rescued_users"));
            }
            let complete = seen.len() as f64 >= chunks;
            if complete {
                st.set("rescued_users", J::Arr(staged));
                st.set("snapshot_id", J::s(&snap));
                st.set("staging_id", J::s(""));
                st.set("staging_users", J::Arr(vec![]));
                st.set("staging_chunks", J::Arr(vec![]));
                st.set("last_sync_unix", J::Num(now() as f64));
                st.set("last_error", J::s(""));
            } else {
                st.set("staging_users", J::Arr(staged));
                st.set("staging_chunks", J::Arr(seen));
            }
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("complete", J::Bool(complete)),
                ("rescued_users", J::Num(
                    st.get("rescued_users").map(|v| v.as_arr().len()).unwrap_or(0)
                    as f64)),
            ]).render())
        }
        ("POST", "/api/rescue/sync-now") if admin => {
            if !flag(&st, "enabled") || !flag(&st, "paired") {
                return Err(err(400, "GrandRescue is off or not paired"));
            }
            if s(&st, "role") != "primary" {
                return Err(err(400, "only the primary pushes a snapshot"));
            }
            let users = snapshot_users(root).map_err(|e| err(500, &e))?;
            let snap = crypto::token_urlsafe(12);
            let chunks = users.len().div_ceil(CHUNK_USERS).max(1);
            for i in 0..chunks {
                let part: Vec<J> = users.iter()
                    .skip(i * CHUNK_USERS).take(CHUNK_USERS).cloned().collect();
                let chunk_body = helpers::obj(vec![
                    ("snapshot_id", J::s(&snap)),
                    ("chunk", J::Num(i as f64)),
                    ("chunks", J::Num(chunks as f64)),
                    ("users", J::Arr(part)),
                ]).render();
                peer_call(&st, "POST", "/api/rescue/sync", &chunk_body, true)
                    .map_err(|e| {
                        let mut st2 = load(root);
                        st2.set("last_error", J::s(&e));
                        let _ = store(root, &st2);
                        err(502, &e)
                    })?;
            }
            st.set("last_sync_unix", J::Num(now() as f64));
            st.set("last_error", J::s(""));
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("users", J::Num(users.len() as f64)),
                ("chunks", J::Num(chunks as f64)),
            ]).render())
        }
        ("POST", "/api/rescue/check-now") if admin => {
            if !flag(&st, "enabled") || !flag(&st, "paired") {
                return Err(err(400, "GrandRescue is off or not paired"));
            }
            if s(&st, "role") != "backup" {
                return Err(err(400, "only the backup health-checks the primary"));
            }
            let drill = n(&st, "drill_until") as u64 > now();
            let (ok, why) = if drill {
                (false, "drill: simulated primary down".to_string())
            } else {
                match peer_call(&st, "GET", "/api/rescue/ping", "", true) {
                    Ok(_) => (true, String::new()),
                    Err(e) => (false, e),
                }
            };
            record_health(&mut st, ok, &why);
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(public_status(&st).render())
        }
        ("POST", "/api/rescue/simulate") if admin => {
            // Drill: pretend the primary is down (auto-expires 1 h).
            let j = helpers::parse_json(body).map_err(|e| err(400, &e))?;
            let down = j.get("down").map(|v| v.as_bool()).unwrap_or(false);
            st.set("drill_until",
                J::Num(if down { (now() + DRILL_TTL_S) as f64 } else { 0.0 }));
            store(root, &st).map_err(|e| err(500, &e))?;
            Ok(public_status(&st).render())
        }
        _ => Err(err(404, "unknown rescue endpoint")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp_root(tag: &str) -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!("gg-rescue-{tag}-{}-{}",
            std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let ui = d.join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        ui
    }
    fn admin(root: &Path, path: &str, body: &str) -> Result<String, (u16, String)> {
        api(root, "POST", path, body, true, 0, None, None)
    }
    /// Pair A(primary)<->B(backup) through the real invite flow,
    /// minus only the curl transport (direct handler call).
    fn paired_pair() -> (PathBuf, PathBuf, String) {
        let a = tmp_root("a");
        let b = tmp_root("b");
        admin(&a, "/api/rescue/admin",
            "{\"enabled\":true,\"role\":\"primary\",\"peer_url\":\"https://b.example.com\",\"peer_name\":\"B\"}").unwrap();
        admin(&b, "/api/rescue/admin",
            "{\"enabled\":true,\"role\":\"backup\",\"peer_url\":\"https://a.example.com\",\"peer_name\":\"A\",\"max_rescued_users\":10,\"rescue_gb\":5,\"rescue_days\":7,\"fail_threshold\":3}").unwrap();
        let invite = admin(&a, "/api/rescue/invite", "{}").unwrap();
        let code = helpers::parse_json(&invite).unwrap()
            .get("invite_code").unwrap().as_str().to_string();
        let pair_body = format!("{{\"invite_code\":\"{code}\"}}");
        let resp = api(&a, "POST", "/api/rescue/pair", &pair_body,
            false, 0, None, None).unwrap();
        let secret = helpers::parse_json(&resp).unwrap()
            .get("secret").unwrap().as_str().to_string();
        // B stores what accept() would store after the HTTPS call.
        let mut bst = load(&b);
        bst.set("secret", J::s(&secret));
        bst.set("paired", J::Bool(true));
        store(&b, &bst).unwrap();
        (a, b, secret)
    }
    fn signed(root: &Path, secret: &str, path: &str, body: &str, nonce: &str)
        -> Result<String, (u16, String)>
    {
        let ts = now();
        let sig = sign(secret, ts, nonce, body);
        api(root, "POST", path, body, false, ts, Some(nonce), Some(&sig))
    }

    #[test]
    fn off_by_default_and_mutual_consent_required() {
        let a = tmp_root("off");
        let st = api(&a, "GET", "/api/rescue/admin", "", true, 0, None, None).unwrap();
        assert!(st.contains("\"enabled\":false") && st.contains("\"paired\":false"), "{st}");
        // No invite before enabling; no pair without a live invite.
        assert!(admin(&a, "/api/rescue/invite", "{}").is_err());
        assert!(api(&a, "POST", "/api/rescue/pair",
            "{\"invite_code\":\"x\"}", false, 0, None, None).is_err());
        // Public callers cannot touch admin endpoints.
        assert!(api(&a, "GET", "/api/rescue/admin", "", false, 0, None, None).is_err());
        // http peer (non-loopback) and private-IP peer are refused.
        assert!(admin(&a, "/api/rescue/admin",
            "{\"enabled\":true,\"role\":\"backup\",\"peer_url\":\"http://a.example.com\"}").is_err());
        assert!(admin(&a, "/api/rescue/admin",
            "{\"enabled\":true,\"role\":\"backup\",\"peer_url\":\"https://169.254.169.254\"}").is_err());
        assert!(valid_peer_url("http://127.0.0.1:8787"));
        assert!(valid_peer_url("https://panel.example.com"));
    }

    #[test]
    fn simulate_down_failover_and_recovery() {
        let (_a, b, secret) = paired_pair();
        // Primary syncs one user (hash only) to the backup.
        let hash = crypto::sha256_hex(b"user-token-1");
        let body = format!(
            "{{\"snapshot_id\":\"s1\",\"chunk\":0,\"chunks\":1,\"users\":[{{\"token_sha256\":\"{hash}\",\"name\":\"ali\",\"volume_gb\":50,\"used_bytes\":0,\"expiry_unix\":0,\"disabled\":false}}]}}");
        let replay_nonce = crypto::token_urlsafe(12);
        let r = signed(&b, &secret, "/api/rescue/sync", &body, &replay_nonce).unwrap();
        assert!(r.contains("\"complete\":true"), "{r}");
        // Replay of the same nonce is rejected.
        assert!(signed(&b, &secret, "/api/rescue/sync", &body, &replay_nonce).is_err());
        // Not active yet: rescued user cannot authenticate.
        assert!(rescued_user(&b, "user-token-1").is_none());
        // SIMULATE DOWN: drill on, three failed checks -> failover.
        admin(&b, "/api/rescue/simulate", "{\"down\":true}").unwrap();
        for i in 1..=3 {
            let st = admin(&b, "/api/rescue/check-now", "{}").unwrap();
            if i < 3 {
                assert!(st.contains("\"rescue_active\":false"), "check {i}: {st}");
            } else {
                assert!(st.contains("\"rescue_active\":true"), "check {i}: {st}");
                assert!(st.contains("\"drill\":true"), "{st}");
            }
        }
        // Rescued user now authenticates, capped at backup's 5 GB.
        let u = rescued_user(&b, "user-token-1").expect("rescued auth");
        assert_eq!(u.get("volume_gb").unwrap().as_f64(), 5.0);
        assert!(u.get("rescued").unwrap().as_bool());
        assert!(rescued_user(&b, "wrong-token").is_none());
        // Drill off + two good health observations -> stand down.
        admin(&b, "/api/rescue/simulate", "{\"down\":false}").unwrap();
        let mut st = load(&b);
        record_health(&mut st, true, "");
        assert!(flag(&st, "rescue_active"), "one good ping must not flap down");
        record_health(&mut st, true, "");
        assert!(!flag(&st, "rescue_active"));
        store(&b, &st).unwrap();
        assert!(rescued_user(&b, "user-token-1").is_none());
    }

    #[test]
    fn revoke_is_instant_and_peer_refused_after() {
        let (_a, b, secret) = paired_pair();
        admin(&b, "/api/rescue/revoke", "{}").unwrap();
        let st = api(&b, "GET", "/api/rescue/admin", "", true, 0, None, None).unwrap();
        assert!(st.contains("\"enabled\":false") && st.contains("\"paired\":false"), "{st}");
        assert!(!st.contains(&secret), "secret must never be exposed");
        // Old peer's correctly-signed sync is now refused.
        let body = "{\"snapshot_id\":\"s2\",\"chunk\":0,\"chunks\":1,\"users\":[]}";
        assert!(signed(&b, &secret, "/api/rescue/sync", body, &crypto::token_urlsafe(12)).is_err());
    }

    #[test]
    fn backup_caps_and_bad_records_fail_closed() {
        let (_a, b, secret) = paired_pair(); // max_rescued_users = 10
        let mut users = String::new();
        for i in 0..11 {
            let h = crypto::sha256_hex(format!("t{i}").as_bytes());
            users.push_str(&format!(
                "{{\"token_sha256\":\"{h}\",\"name\":\"u{i}\",\"volume_gb\":1,\"used_bytes\":0,\"expiry_unix\":0,\"disabled\":false}},"));
        }
        users.pop();
        let body = format!(
            "{{\"snapshot_id\":\"big\",\"chunk\":0,\"chunks\":1,\"users\":[{users}]}}");
        assert!(signed(&b, &secret, "/api/rescue/sync", &body, &crypto::token_urlsafe(12)).is_err(),
            "snapshot over backup cap must be refused");
        let bad = "{\"snapshot_id\":\"bad\",\"chunk\":0,\"chunks\":1,\"users\":[{\"token_sha256\":\"raw-token\",\"name\":\"x\"}]}";
        assert!(signed(&b, &secret, "/api/rescue/sync", bad, &crypto::token_urlsafe(12)).is_err());
        // Wrong signature refused.
        let ts = now();
        assert!(api(&b, "POST", "/api/rescue/sync", bad, false, ts,
            Some(&crypto::token_urlsafe(12)), Some(&crypto::token_urlsafe(32))).is_err());
    }
}
