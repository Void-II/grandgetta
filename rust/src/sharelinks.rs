//! Share-link import/export + Xray / sing-box config import for
//! outbounds (v1.6.0). Mirror of the master panel's
//! lib/share-links.ts + helpers.ts import parser: one canonical
//! flat record shape (snake_case) —
//!   { name, type, server, port, uuid, password, username, method,
//!     cipher, alter_id, security, transport, flow, encryption,
//!     packet_encoding, sni, fingerprint, public_key, short_id,
//!     alpn, allow_insecure, pin_sha256, path, service_name, host,
//!     obfs, obfs_password, up_mbps, down_mbps, congestion_control,
//!     udp_relay_mode, disable_sni, reduce_rtt, wg_config, extra }
//! `host` is the WS/httpupgrade Host header for vless/vmess/trojan
//! and the proxy host for socks/http. Unknown link query params
//! are kept in `extra` and re-exported; params that change how
//! the connection works but cannot be represented (ss plugin, hy2
//! port hopping, kcp/quic/h2 transports, TCP header camouflage,
//! dialerProxy/detour chaining) are explicit skip reasons, never
//! silently dropped. VLESS encryption != none and xhttp transport
//! import fine: they run via the Xray helper (crate::xray).
//! Errors name the field/scheme only — secret values are never
//! echoed.

use crate::helpers::{obj, parse_json, percent_encode, J};

pub const SCHEMES: [&str; 16] = [
    "vless", "vmess", "trojan", "ss", "socks", "socks5", "http",
    "https", "hysteria2", "hy2", "tuic", "anytls",
    "awg", "wg", "amneziawg", "wireguard",
];

pub fn is_share_link(line: &str) -> bool {
    let t = line.trim();
    match t.split_once("://") {
        Some((s, _)) => SCHEMES.contains(&s.to_ascii_lowercase().as_str()),
        None => false,
    }
}

/// Percent-decode preserving '+' (base64/secrets contain it).
fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                o.push(v); i += 3; continue;
            }
        }
        o.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn enc(s: &str) -> String { percent_encode(s) }

fn b64_text(payload: &str) -> Option<String> {
    let compact: String = payload.chars()
        .filter(|c| !c.is_whitespace()).collect();
    if compact.is_empty()
        || !compact.chars().all(|c| c.is_ascii_alphanumeric()
            || matches!(c, '+' | '/' | '_' | '-' | '=')) {
        return None;
    }
    let bytes = crate::crypto::b64_decode(&compact)?;
    String::from_utf8(bytes).ok()
}

fn b64url_encode(text: &str) -> String {
    crate::crypto::b64(text.as_bytes())
        .replace('+', "-").replace('/', "_")
        .trim_end_matches('=').to_string()
}

fn bool_val(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Some(true),
        "0" | "false" | "no" => Some(false),
        _ => None,
    }
}

fn set_str(r: &mut J, k: &str, v: &str) {
    if !v.trim().is_empty() { r.set(k, J::s(v.trim())); }
}

fn extra_set(r: &mut J, k: &str, v: &str) {
    if v.trim().is_empty() { return; }
    let mut e = r.get("extra").cloned().unwrap_or_else(|| obj(vec![]));
    e.set(k, J::s(v.trim()));
    r.set("extra", e);
}

struct Parts {
    scheme: String,
    userinfo: String,
    host_port: String,
    query: Vec<(String, String)>,
    name: String,
}

fn split_link(link: &str) -> Result<Parts, String> {
    let t = link.trim();
    let (scheme, rest0) = t.split_once("://")
        .ok_or("not a share link (expected scheme://…)")?;
    let scheme = scheme.to_ascii_lowercase();
    let mut rest = rest0.to_string();
    let mut name = String::new();
    if let Some(i) = rest.find('#') {
        name = pct(&rest[i + 1..]).trim().to_string();
        rest.truncate(i);
    }
    let mut query: Vec<(String, String)> = Vec::new();
    if let Some(i) = rest.find('?') {
        let qs = rest[i + 1..].to_string();
        rest.truncate(i);
        for pair in qs.split('&') {
            if pair.is_empty() { continue; }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let k = pct(k).trim().to_string();
            if k.is_empty() || query.iter().any(|(x, _)| *x == k) {
                continue;
            }
            query.push((k, pct(v)));
        }
    }
    if let Some(i) = rest.find('/') { rest.truncate(i); }
    let (userinfo, host_port) = match rest.rfind('@') {
        Some(i) => (rest[..i].to_string(), rest[i + 1..].to_string()),
        None => (String::new(), rest),
    };
    Ok(Parts { scheme, userinfo, host_port, query, name })
}

fn split_host_port(authority: &str) -> (String, String) {
    let t = authority.trim();
    if let Some(r) = t.strip_prefix('[') {
        if let Some(i) = r.find(']') {
            let rest = &r[i + 1..];
            return (r[..i].to_string(),
                    rest.strip_prefix(':').unwrap_or("").to_string());
        }
    }
    match t.rfind(':') {
        Some(i) if t[i + 1..].chars().all(|c| c.is_ascii_digit()) =>
            (t[..i].to_string(), t[i + 1..].to_string()),
        _ => (t.to_string(), String::new()),
    }
}

fn check_server_port(scheme: &str, host: &str, port_raw: &str)
    -> Result<(String, u16), String>
{
    let server = pct(host.trim())
        .trim_start_matches('[').trim_end_matches(']').to_string();
    if server.is_empty()
        || server.chars().any(|c| c.is_whitespace() || c == '/' || c == '@') {
        return Err(format!("missing or invalid server host in {scheme} link"));
    }
    let port: u32 = port_raw.trim().parse().unwrap_or(0);
    if port_raw.trim().is_empty()
        || !port_raw.trim().chars().all(|c| c.is_ascii_digit())
        || !(1..=65535).contains(&port) {
        return Err(format!("missing or invalid server port in {scheme} link"));
    }
    Ok((server, port as u16))
}

fn host_port_out(host: &str, port: f64) -> String {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.contains(':') {
        format!("[{h}]:{}", port as u64)
    } else {
        format!("{h}:{}", port as u64)
    }
}

struct Q(Vec<(String, String)>);
impl Q {
    fn take(&mut self, keys: &[&str]) -> String {
        for k in keys {
            if let Some(i) = self.0.iter().position(|(x, _)| x == k) {
                let (_, v) = self.0.remove(i);
                if !v.trim().is_empty() { return v.trim().to_string(); }
            }
        }
        String::new()
    }
    fn drain_into(self, r: &mut J) {
        for (k, v) in self.0 { extra_set(r, &k, &v); }
    }
}

fn check_transport(scheme: &str, raw: &str) -> Result<String, String> {
    let t = if raw.is_empty() { "tcp" } else { raw }
        .to_ascii_lowercase();
    let t = match t.as_str() {
        "websocket" => "ws".to_string(),
        "splithttp" => "xhttp".to_string(),
        _ => t,
    };
    if ["tcp", "ws", "grpc", "httpupgrade", "xhttp"]
        .contains(&t.as_str()) {
        Ok(t)
    } else {
        Err(format!(
            "unsupported transport \"{t}\" in {scheme} link \
             (tcp/ws/grpc/httpupgrade/xhttp only; \
             kcp/quic/h2 are not imported)"))
    }
}

fn check_security(scheme: &str, raw: &str, fallback: &str)
    -> Result<String, String>
{
    let sec = if raw.is_empty() { fallback } else { raw }
        .to_ascii_lowercase();
    if ["none", "tls", "reality"].contains(&sec.as_str()) {
        Ok(sec)
    } else {
        Err(format!(
            "unsupported security \"{sec}\" in {scheme} link \
             (none/tls/reality only)"))
    }
}

/// Shared vless/vmess/trojan query mapping.
fn stream_fields(scheme: &str, q: &mut Q, default_security: &str)
    -> Result<J, String>
{
    let header = q.take(&["headerType", "headertype"]);
    if !header.is_empty() && header.to_ascii_lowercase() != "none" {
        return Err(format!(
            "TCP header camouflage (headerType={}) in {scheme} link \
             is not supported", header.to_ascii_lowercase()));
    }
    let mut r = obj(vec![("name", J::s("")), ("type", J::s(scheme))]);
    let transport = check_transport(scheme,
        &q.take(&["type", "net", "network"]))?;
    let security = check_security(scheme,
        &q.take(&["security", "tls"]), default_security)?;
    r.set("transport", J::s(&transport));
    r.set("security", J::s(&security));
    set_str(&mut r, "flow", &q.take(&["flow"]));
    set_str(&mut r, "encryption", &q.take(&["encryption"]));
    set_str(&mut r, "packet_encoding",
        &q.take(&["packetEncoding", "packet_encoding"]));
    set_str(&mut r, "sni", &q.take(&["sni", "peer", "serverName"]));
    set_str(&mut r, "fingerprint", &q.take(&["fp", "fingerprint"]));
    set_str(&mut r, "public_key",
        &q.take(&["pbk", "publicKey", "public_key"]));
    set_str(&mut r, "short_id",
        &q.take(&["sid", "shortId", "short_id"]));
    set_str(&mut r, "alpn", &q.take(&["alpn"]));
    set_str(&mut r, "pin_sha256",
        &q.take(&["pinSHA256", "pin_sha256", "pinnedPeerCertSha256",
                   "pcs"]));
    let vcn = q.take(&["vcn", "verifyPeerCertByName"]);
    if !vcn.is_empty() { extra_set(&mut r, "vcn", &vcn); }
    if let Some(b) = bool_val(&q.take(
        &["allowInsecure", "allow_insecure", "insecure"])) {
        r.set("allow_insecure", J::Bool(b));
    }
    match transport.as_str() {
        "ws" | "httpupgrade" => {
            set_str(&mut r, "path", &q.take(&["path"]));
            set_str(&mut r, "host", &q.take(&["host"]));
        }
        "grpc" => {
            set_str(&mut r, "service_name",
                &q.take(&["serviceName", "service_name", "path"]));
            set_str(&mut r, "host", &q.take(&["host"]));
        }
        "xhttp" => {
            set_str(&mut r, "path", &q.take(&["path"]));
            set_str(&mut r, "host", &q.take(&["host"]));
            let mode = q.take(&["mode"]);
            if !mode.is_empty() { extra_set(&mut r, "mode", &mode); }
            let extra = q.take(&["extra"]);
            if !extra.is_empty() { extra_set(&mut r, "extra", &extra); }
        }
        _ => {
            let p = q.take(&["path"]);
            if !p.is_empty() { extra_set(&mut r, "path", &p); }
            let h = q.take(&["host"]);
            if !h.is_empty() { extra_set(&mut r, "host", &h); }
        }
    }
    if security == "reality"
        && r.get("public_key").map(|v| v.as_str()).unwrap_or("").is_empty() {
        return Err(format!(
            "reality {scheme} link is missing its public key (pbk)"));
    }
    Ok(r)
}

fn parse_vless_like(p: &Parts) -> Result<J, String> {
    let scheme = p.scheme.as_str();
    let secret = pct(&p.userinfo);
    if secret.is_empty() {
        return Err(format!("{scheme} link is missing its {}",
            if scheme == "vless" { "UUID" } else { "password" }));
    }
    let (host, port_raw) = split_host_port(&p.host_port);
    let (server, port) = check_server_port(scheme, &host, &port_raw)?;
    let mut q = Q(p.query.clone());
    let mut r = stream_fields(scheme, &mut q,
        if scheme == "trojan" { "tls" } else { "none" })?;
    r.set("name", J::s(&if p.name.is_empty() { format!("{scheme}-{server}") } else { p.name.clone() }));
    r.set("server", J::s(&server));
    r.set("port", J::Num(port as f64));
    if scheme == "vless" { r.set("uuid", J::s(&secret)); }
    else { r.set("password", J::s(&secret)); }
    q.drain_into(&mut r);
    Ok(r)
}

fn jstr(j: &J, k: &str) -> String {
    match j.get(k) {
        Some(J::Str(s)) => s.trim().to_string(),
        Some(J::Num(n)) => format!("{}", *n as i64),
        _ => String::new(),
    }
}

fn parse_vmess(p: &Parts, raw_link: &str) -> Result<J, String> {
    if !p.userinfo.is_empty() {
        let uuid = pct(&p.userinfo);
        if uuid.is_empty() {
            return Err("vmess link is missing its UUID".into());
        }
        let (host, port_raw) = split_host_port(&p.host_port);
        let (server, port) = check_server_port("vmess", &host, &port_raw)?;
        let mut q = Q(p.query.clone());
        let mut r = stream_fields("vmess", &mut q, "none")?;
        r.set("name", J::s(&if p.name.is_empty() { format!("vmess-{server}") } else { p.name.clone() }));
        r.set("server", J::s(&server));
        r.set("port", J::Num(port as f64));
        r.set("uuid", J::s(&uuid));
        let aid = q.take(&["alterId", "aid"]);
        if !aid.is_empty() {
            r.set("alter_id", J::Num(aid.parse().unwrap_or(0.0)));
        }
        let cipher = q.take(&["cipher", "scy"]);
        if !cipher.is_empty() {
            r.set("cipher", J::s(&cipher));
        } else if let Some(e) = r.get("encryption").cloned() {
            // Query-dialect vmess carries the cipher as encryption=.
            r.set("cipher", e);
        }
        // encryption is vless-only in the canonical record.
        if let J::Obj(m) = &mut r {
            m.retain(|(k, _)| k != "encryption");
        }
        q.drain_into(&mut r);
        return Ok(r);
    }
    let payload = raw_link.trim()["vmess://".len()..]
        .split('#').next().unwrap_or("")
        .split('?').next().unwrap_or("")
        .trim_end_matches('/');
    let text = b64_text(&pct(payload))
        .ok_or("vmess link payload is not valid base64")?;
    let j = parse_json(&text)
        .map_err(|_| "vmess link payload is not valid JSON")?;
    if !matches!(j, J::Obj(_)) {
        return Err("vmess link payload is not a JSON object".into());
    }
    let server = ["add", "server", "host"].iter()
        .map(|k| jstr(&j, k)).find(|s| !s.is_empty())
        .unwrap_or_default();
    let port: u32 = jstr(&j, "port").parse().unwrap_or(0);
    if server.is_empty() {
        return Err("vmess link is missing its server (add)".into());
    }
    if !(1..=65535).contains(&port) {
        return Err("vmess link is missing a valid port".into());
    }
    if jstr(&j, "id").is_empty() {
        return Err("vmess link is missing its UUID (id)".into());
    }
    let header = jstr(&j, "type").to_ascii_lowercase();
    if !header.is_empty() && header != "none" {
        return Err(format!(
            "TCP header camouflage (type={header}) in vmess link \
             is not supported"));
    }
    let net = { let n = jstr(&j, "net");
        if n.is_empty() { jstr(&j, "network") } else { n } };
    let transport = check_transport("vmess", &net)?;
    let tls = jstr(&j, "tls").to_ascii_lowercase();
    let name = if !p.name.is_empty() { p.name.clone() }
        else if !jstr(&j, "ps").is_empty() { jstr(&j, "ps") }
        else { format!("vmess-{server}") };
    let mut r = obj(vec![
        ("name", J::s(&name)), ("type", J::s("vmess")),
        ("server", J::s(&server)), ("port", J::Num(port as f64)),
        ("uuid", J::s(&jstr(&j, "id"))),
        ("alter_id", J::Num(jstr(&j, "aid").parse().unwrap_or(0.0))),
        ("transport", J::s(&transport)),
        ("security", J::s(match tls.as_str() {
            "tls" => "tls", "reality" => "reality", _ => "none" })),
    ]);
    set_str(&mut r, "cipher", &jstr(&j, "scy"));
    set_str(&mut r, "sni", &jstr(&j, "sni"));
    set_str(&mut r, "alpn", &jstr(&j, "alpn"));
    set_str(&mut r, "fingerprint", &jstr(&j, "fp"));
    match transport.as_str() {
        "ws" | "httpupgrade" => {
            set_str(&mut r, "path", &jstr(&j, "path"));
            set_str(&mut r, "host", &jstr(&j, "host"));
        }
        "grpc" => {
            set_str(&mut r, "service_name", &jstr(&j, "path"));
            set_str(&mut r, "host", &jstr(&j, "host"));
        }
        "xhttp" => {
            set_str(&mut r, "path", &jstr(&j, "path"));
            set_str(&mut r, "host", &jstr(&j, "host"));
        }
        _ => {}
    }
    const KNOWN: [&str; 16] = ["v", "ps", "add", "port", "id", "aid",
        "scy", "net", "type", "host", "path", "tls", "sni", "alpn",
        "fp", "server"];
    if let J::Obj(m) = &j {
        for (k, v) in m {
            if !KNOWN.contains(&k.as_str()) {
                let s = match v {
                    J::Str(s) => s.clone(),
                    J::Num(n) => format!("{}", *n as i64),
                    J::Bool(b) => b.to_string(),
                    _ => String::new(),
                };
                extra_set(&mut r, k, &s);
            }
        }
    }
    Ok(r)
}

fn parse_shadowsocks(p: &Parts) -> Result<J, String> {
    if let Some((_, plugin)) = p.query.iter().find(|(k, _)| k == "plugin") {
        return Err(format!(
            "shadowsocks plugin ({}) is not supported — \
             plugin links are skipped",
            plugin.split(';').next().unwrap_or("")));
    }
    let (method, password, server, port);
    if !p.userinfo.is_empty() {
        if let Some(i) = p.userinfo.find(':') {
            method = pct(&p.userinfo[..i]);
            password = pct(&p.userinfo[i + 1..]);
        } else {
            let decoded = b64_text(&pct(&p.userinfo))
                .filter(|d| d.contains(':'))
                .ok_or("ss link userinfo is not valid base64 \
                        method:password")?;
            let i = decoded.find(':').unwrap();
            method = decoded[..i].to_string();
            password = decoded[i + 1..].to_string();
        }
        let (host, port_raw) = split_host_port(&p.host_port);
        let sp = check_server_port("ss", &host, &port_raw)?;
        server = sp.0; port = sp.1;
    } else {
        let decoded = b64_text(&pct(p.host_port.trim_end_matches('/')))
            .filter(|d| d.contains('@'))
            .ok_or("ss link is not a recognized SIP002 or legacy link")?;
        let at = decoded.rfind('@').unwrap();
        let cred = &decoded[..at];
        let i = cred.find(':')
            .ok_or("ss link is missing method:password")?;
        method = cred[..i].to_string();
        password = cred[i + 1..].to_string();
        let (host, port_raw) = split_host_port(
            decoded[at + 1..].trim_end_matches('/'));
        let sp = check_server_port("ss", &host, &port_raw)?;
        server = sp.0; port = sp.1;
    }
    if method.trim().is_empty() {
        return Err("ss link is missing its method".into());
    }
    if password.is_empty() {
        return Err("ss link is missing its password".into());
    }
    let mut q = Q(p.query.clone());
    let _ = q.take(&["plugin"]);
    let mut r = obj(vec![
        ("name", J::s(&if p.name.is_empty() { format!("shadowsocks-{server}") } else { p.name.clone() })),
        ("type", J::s("shadowsocks")),
        ("server", J::s(&server)), ("port", J::Num(port as f64)),
        ("method", J::s(method.trim())), ("password", J::s(&password)),
    ]);
    q.drain_into(&mut r);
    Ok(r)
}

fn parse_proxy(p: &Parts) -> Result<J, String> {
    let scheme = p.scheme.as_str();
    let ty = if scheme.starts_with("socks") { "socks" } else { "http" };
    let (host, port_raw) = split_host_port(&p.host_port);
    let default_port = match scheme {
        "https" => "443", "http" => "80", _ => "1080",
    };
    let (server, port) = check_server_port(scheme, &host,
        if port_raw.is_empty() { default_port } else { &port_raw })?;
    let mut r = obj(vec![
        ("name", J::s(&if p.name.is_empty() { format!("{ty}-{server}") } else { p.name.clone() })),
        ("type", J::s(ty)), ("host", J::s(&server)),
        ("port", J::Num(port as f64)),
    ]);
    if !p.userinfo.is_empty() {
        match p.userinfo.find(':') {
            Some(i) => {
                r.set("username", J::s(&pct(&p.userinfo[..i])));
                r.set("password", J::s(&pct(&p.userinfo[i + 1..])));
            }
            None => r.set("username", J::s(&pct(&p.userinfo))),
        }
    }
    let mut q = Q(p.query.clone());
    if scheme == "https" {
        r.set("security", J::s("tls"));
        set_str(&mut r, "sni", &q.take(&["sni"]));
        if let Some(b) = bool_val(&q.take(&["allowInsecure", "insecure"])) {
            r.set("allow_insecure", J::Bool(b));
        }
    }
    q.drain_into(&mut r);
    Ok(r)
}

fn parse_hysteria2(p: &Parts) -> Result<J, String> {
    let auth = p.query.iter().find(|(k, _)| k == "auth")
        .map(|(_, v)| v.clone()).unwrap_or_default();
    let password = { let u = pct(&p.userinfo);
        if u.is_empty() { auth } else { u } };
    if password.is_empty() {
        return Err("hysteria2 link is missing its password".into());
    }
    if p.query.iter().any(|(k, _)| k == "mport" || k == "ports") {
        return Err("hysteria2 port hopping (mport/ports) is not \
                    supported — link skipped".into());
    }
    let (host, port_raw) = split_host_port(&p.host_port);
    if port_raw.contains('-') || port_raw.contains(',') {
        return Err("hysteria2 port hopping (port range) is not \
                    supported — link skipped".into());
    }
    let (server, port) = check_server_port("hysteria2", &host, &port_raw)?;
    let mut q = Q(p.query.clone());
    let _ = q.take(&["auth"]);
    let mut r = obj(vec![
        ("name", J::s(&if p.name.is_empty() { format!("hysteria2-{server}") } else { p.name.clone() })),
        ("type", J::s("hysteria2")), ("server", J::s(&server)),
        ("port", J::Num(port as f64)), ("password", J::s(&password)),
        ("security", J::s("tls")),
    ]);
    set_str(&mut r, "obfs", &q.take(&["obfs"]));
    set_str(&mut r, "obfs_password",
        &q.take(&["obfs-password", "obfs_password", "obfsPassword"]));
    set_str(&mut r, "sni", &q.take(&["sni", "peer"]));
    set_str(&mut r, "alpn", &q.take(&["alpn"]));
    set_str(&mut r, "pin_sha256", &q.take(&["pinSHA256", "pin_sha256"]));
    if let Some(b) = bool_val(&q.take(
        &["insecure", "allowInsecure", "allow_insecure"])) {
        r.set("allow_insecure", J::Bool(b));
    }
    let up: f64 = q.take(&["up", "up_mbps", "upmbps"]).parse().unwrap_or(0.0);
    if up > 0.0 { r.set("up_mbps", J::Num(up)); }
    let down: f64 = q.take(&["down", "down_mbps", "downmbps"])
        .parse().unwrap_or(0.0);
    if down > 0.0 { r.set("down_mbps", J::Num(down)); }
    q.drain_into(&mut r);
    Ok(r)
}

fn parse_tuic(p: &Parts) -> Result<J, String> {
    let (uuid, password) = match p.userinfo.find(':') {
        Some(i) => (pct(&p.userinfo[..i]), pct(&p.userinfo[i + 1..])),
        None => (pct(&p.userinfo), String::new()),
    };
    if uuid.is_empty() { return Err("tuic link is missing its UUID".into()); }
    if password.is_empty() {
        return Err("tuic link is missing its password".into());
    }
    let (host, port_raw) = split_host_port(&p.host_port);
    let (server, port) = check_server_port("tuic", &host, &port_raw)?;
    let mut q = Q(p.query.clone());
    let mut r = obj(vec![
        ("name", J::s(&if p.name.is_empty() { format!("tuic-{server}") } else { p.name.clone() })),
        ("type", J::s("tuic")), ("server", J::s(&server)),
        ("port", J::Num(port as f64)), ("uuid", J::s(&uuid)),
        ("password", J::s(&password)), ("security", J::s("tls")),
    ]);
    set_str(&mut r, "congestion_control",
        &q.take(&["congestion_control", "congestionControl"]));
    set_str(&mut r, "udp_relay_mode",
        &q.take(&["udp_relay_mode", "udpRelayMode"]));
    set_str(&mut r, "alpn", &q.take(&["alpn"]));
    set_str(&mut r, "sni", &q.take(&["sni", "peer"]));
    if let Some(b) = bool_val(&q.take(
        &["allow_insecure", "allowInsecure", "insecure"])) {
        r.set("allow_insecure", J::Bool(b));
    }
    if let Some(b) = bool_val(&q.take(&["disable_sni", "disableSni"])) {
        r.set("disable_sni", J::Bool(b));
    }
    if let Some(b) = bool_val(&q.take(
        &["reduce_rtt", "zero_rtt_handshake", "reduceRtt"])) {
        r.set("reduce_rtt", J::Bool(b));
    }
    q.drain_into(&mut r);
    Ok(r)
}

fn parse_anytls(p: &Parts) -> Result<J, String> {
    let password = pct(&p.userinfo);
    if password.is_empty() {
        return Err("anytls link is missing its password".into());
    }
    let (host, port_raw) = split_host_port(&p.host_port);
    let (server, port) = check_server_port("anytls", &host, &port_raw)?;
    let mut q = Q(p.query.clone());
    let mut r = obj(vec![
        ("name", J::s(&if p.name.is_empty() { format!("anytls-{server}") } else { p.name.clone() })),
        ("type", J::s("anytls")), ("server", J::s(&server)),
        ("port", J::Num(port as f64)), ("password", J::s(&password)),
        ("security", J::s("tls")),
    ]);
    set_str(&mut r, "sni", &q.take(&["sni", "peer"]));
    set_str(&mut r, "alpn", &q.take(&["alpn"]));
    set_str(&mut r, "fingerprint", &q.take(&["fp", "fingerprint"]));
    set_str(&mut r, "pin_sha256", &q.take(&["pinSHA256", "pin_sha256"]));
    if let Some(b) = bool_val(&q.take(
        &["insecure", "allowInsecure", "allow_insecure"])) {
        r.set("allow_insecure", J::Bool(b));
    }
    q.drain_into(&mut r);
    Ok(r)
}

/// Parse one share link into a canonical record. WG/AWG links
/// become a wireguard record carrying wg_config.
pub fn parse_share_link(link: &str) -> Result<J, String> {
    let t = link.trim();
    if crate::awg::is_link(t) {
        let (name, conf) = crate::awg::parse_link(t)?;
        let awg = crate::sandbox::wg_is_awg(&conf);
        let mut r = obj(vec![
            ("name", J::s(if name.is_empty() { "wireguard" } else { &name })),
            ("type", J::s("wireguard")),
            ("wg_config", J::s(&conf)),
        ]);
        if awg { r.set("awg", J::Bool(true)); }
        return Ok(r);
    }
    let p = split_link(t)?;
    match p.scheme.as_str() {
        "vless" | "trojan" => parse_vless_like(&p),
        "vmess" => parse_vmess(&p, t),
        "ss" => parse_shadowsocks(&p),
        "socks" | "socks5" | "http" | "https" => parse_proxy(&p),
        "hysteria2" | "hy2" => parse_hysteria2(&p),
        "tuic" => parse_tuic(&p),
        "anytls" => parse_anytls(&p),
        other => Err(format!("unsupported link scheme \"{other}://\"")),
    }
}

pub fn link_name(link: &str) -> String {
    match link.trim().split_once('#') {
        Some((_, f)) => pct(f).trim().to_string(),
        None => String::new(),
    }
}

/// Parse a paste of share links (one per line) or a whole base64
/// subscription body. Returns (records, skipped[{name,reason}]).
/// Exact duplicates (same link text or same canonical record)
/// are reported as skipped duplicates.
pub fn parse_share_links_text(text: &str) -> (Vec<J>, Vec<J>) {
    let lines_of = |t: &str| -> Vec<String> {
        t.lines().map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
    };
    let mut lines = lines_of(text);
    if !lines.iter().any(|l| is_share_link(l)) {
        if let Some(decoded) = b64_text(text.trim()) {
            let dl = lines_of(&decoded);
            if dl.iter().any(|l| is_share_link(l)) { lines = dl; }
        }
    }
    let mut records: Vec<J> = Vec::new();
    let mut skipped: Vec<J> = Vec::new();
    let mut seen_links: Vec<String> = Vec::new();
    let mut seen_records: Vec<String> = Vec::new();
    for line in &lines {
        if !is_share_link(line) {
            let scheme = line.split_once("://")
                .map(|(s, _)| s.to_ascii_lowercase());
            let (name, reason) = match &scheme {
                Some(s) => (if link_name(line).is_empty() {
                        format!("{s} link") } else { link_name(line) },
                    format!("unsupported link scheme \"{s}://\"")),
                None => ("line".to_string(), "not a share link".to_string()),
            };
            skipped.push(obj(vec![("name", J::s(&name)),
                                  ("reason", J::s(&reason))]));
            continue;
        }
        if seen_links.contains(line) {
            skipped.push(obj(vec![
                ("name", J::s(&if link_name(line).is_empty() {
                    "link".into() } else { link_name(line) })),
                ("reason", J::s("exact duplicate — skipped"))]));
            continue;
        }
        seen_links.push(line.clone());
        match parse_share_link(line) {
            Ok(record) => {
                let key = record.render();
                if seen_records.contains(&key) {
                    skipped.push(obj(vec![
                        ("name", J::s(record.get("name")
                            .map(|v| v.as_str()).unwrap_or("link"))),
                        ("reason", J::s("exact duplicate — skipped"))]));
                    continue;
                }
                seen_records.push(key);
                records.push(record);
            }
            Err(e) => {
                let scheme = line.split_once("://")
                    .map(|(s, _)| s.to_ascii_lowercase())
                    .unwrap_or_else(|| "link".into());
                skipped.push(obj(vec![
                    ("name", J::s(&if link_name(line).is_empty() {
                        format!("{scheme} link") } else { link_name(line) })),
                    ("reason", J::s(&e))]));
            }
        }
    }
    (records, skipped)
}

// ---------------- canonical link export ----------------

fn masked(v: &str) -> bool {
    let t = v.trim();
    t.is_empty() || t == "__SAVED__" || t == "(saved)"
        || t.chars().all(|c| c == '*' || c == '•')
}

/// Normalize a stored/panel record for export: server address may
/// live in `host` (stored shape) or `server` (panel shape); the
/// WS Host header in `ws_host` (stored) or `host` (panel, when a
/// distinct server is present).
fn export_record(input: &J) -> J {
    let mut r = input.clone();
    let ty = r.get("type").map(|v| v.as_str().to_ascii_lowercase())
        .unwrap_or_default();
    let ty = match ty.as_str() {
        "ss" => "shadowsocks", "hy2" => "hysteria2",
        "socks5" => "socks", other => other,
    }.to_string();
    r.set("type", J::s(&ty));
    let server = r.get("server").map(|v| v.as_str().trim().to_string())
        .unwrap_or_default();
    let host = r.get("host").map(|v| v.as_str().trim().to_string())
        .unwrap_or_default();
    let ws_host = r.get("ws_host").map(|v| v.as_str().trim().to_string())
        .unwrap_or_default();
    if ["socks", "http"].contains(&ty.as_str()) {
        if host.is_empty() && !server.is_empty() {
            r.set("host", J::s(&server));
        }
    } else if server.is_empty() && !host.is_empty() {
        r.set("server", J::s(&host));
        r.set("host", J::s(&ws_host));
    } else if !ws_host.is_empty() {
        r.set("host", J::s(&ws_host));
    } else if r.get("ws_host").is_some() && host == server {
        // Stored shape (ws_host key present, empty): host is the
        // address mirror, not a Host header. Parse/panel records
        // have no ws_host key; their host IS the header, even
        // when it equals the server.
        r.set("host", J::s(""));
    }
    r
}

fn need_secret<'a>(r: &'a J, key: &str, label: &str)
    -> Result<&'a str, String>
{
    let v = r.get(key).map(|x| x.as_str()).unwrap_or("");
    if masked(v) {
        return Err(format!(
            "cannot build a {} link: the {label} is not available \
             (masked or missing on the source record)",
            r.get("type").map(|x| x.as_str()).unwrap_or("")));
    }
    Ok(v)
}

fn need_server_port(r: &J) -> Result<(String, f64), String> {
    let ty = r.get("type").map(|x| x.as_str()).unwrap_or("");
    let server = r.get("server").map(|x| x.as_str().trim()).unwrap_or("");
    let server = if server.is_empty()
        && ["socks", "http"].contains(&ty) {
        r.get("host").map(|x| x.as_str().trim()).unwrap_or("")
    } else { server };
    let port = r.get("port").map(|x| x.as_f64()).unwrap_or(0.0);
    if server.is_empty() {
        return Err(format!("cannot build a {ty} link: server is missing"));
    }
    if !(1.0..=65535.0).contains(&port) {
        return Err(format!(
            "cannot build a {ty} link: port is missing or invalid"));
    }
    Ok((server.to_string(), port))
}

fn query_string(pairs: &[(String, String)]) -> String {
    let parts: Vec<String> = pairs.iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| if k == "alpn" {
            format!("alpn={}", v.split(',')
                .map(|t| enc(t.trim())).collect::<Vec<_>>().join(","))
        } else {
            format!("{k}={}", enc(v))
        }).collect();
    if parts.is_empty() { String::new() }
    else { format!("?{}", parts.join("&")) }
}

fn extra_pairs(r: &J) -> Vec<(String, String)> {
    match r.get("extra") {
        Some(J::Obj(m)) => m.iter().map(|(k, v)| {
            (k.clone(), match v {
                J::Str(s) => s.clone(),
                J::Num(n) => format!("{}", *n as i64),
                J::Bool(b) => b.to_string(),
                _ => String::new(),
            })
        }).collect(),
        _ => Vec::new(),
    }
}

fn g<'a>(r: &'a J, k: &str) -> &'a str {
    r.get(k).map(|v| v.as_str()).unwrap_or("")
}

fn stream_pairs(r: &J, flow: bool, encryption: bool)
    -> Vec<(String, String)>
{
    let transport = { let t = g(r, "transport");
        if t.is_empty() { "tcp" } else { t } };
    let mut pairs: Vec<(String, String)> = Vec::new();
    if encryption {
        let e = g(r, "encryption");
        pairs.push(("encryption".into(),
                    if e.is_empty() { "none".into() } else { e.into() }));
    }
    let sec = g(r, "security");
    pairs.push(("security".into(),
                if sec.is_empty() { "none".into() } else { sec.into() }));
    pairs.push(("type".into(), transport.to_string()));
    if flow && !g(r, "flow").is_empty() {
        pairs.push(("flow".into(), g(r, "flow").into()));
    }
    if !g(r, "sni").is_empty() {
        pairs.push(("sni".into(), g(r, "sni").into()));
    }
    if !g(r, "fingerprint").is_empty() {
        pairs.push(("fp".into(), g(r, "fingerprint").into()));
    }
    if sec == "reality" {
        if !g(r, "public_key").is_empty() {
            pairs.push(("pbk".into(), g(r, "public_key").into()));
        }
        if !g(r, "short_id").is_empty() {
            pairs.push(("sid".into(), g(r, "short_id").into()));
        }
    }
    match transport {
        "ws" | "httpupgrade" => {
            if !g(r, "host").is_empty() {
                pairs.push(("host".into(), g(r, "host").into()));
            }
            if !g(r, "path").is_empty() {
                pairs.push(("path".into(), g(r, "path").into()));
            }
        }
        "grpc" => {
            if !g(r, "service_name").is_empty() {
                pairs.push(("serviceName".into(),
                            g(r, "service_name").into()));
            }
            if !g(r, "host").is_empty() {
                pairs.push(("host".into(), g(r, "host").into()));
            }
        }
        // xhttp mode/extra/vcn ride in `extra` and re-export via
        // extra_pairs; host/path are record fields.
        "xhttp" => {
            if !g(r, "host").is_empty() {
                pairs.push(("host".into(), g(r, "host").into()));
            }
            if !g(r, "path").is_empty() {
                pairs.push(("path".into(), g(r, "path").into()));
            }
        }
        _ => {}
    }
    if !g(r, "alpn").is_empty() {
        pairs.push(("alpn".into(), g(r, "alpn").into()));
    }
    if r.get("allow_insecure").map(|v| v.as_bool()).unwrap_or(false) {
        pairs.push(("allowInsecure".into(), "1".into()));
    }
    if !g(r, "pin_sha256").is_empty() {
        pairs.push(("pinSHA256".into(), g(r, "pin_sha256").into()));
    }
    if !g(r, "packet_encoding").is_empty() {
        pairs.push(("packetEncoding".into(),
                    g(r, "packet_encoding").into()));
    }
    pairs
}

fn wg_link_from_conf(conf: &str, name: &str) -> Result<String, String> {
    let mut iface: Vec<(String, String)> = Vec::new();
    let mut peer: Vec<(String, String)> = Vec::new();
    let mut section = String::new();
    for raw in conf.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#')
            || line.starts_with(';') { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let key: String = k.trim().to_ascii_lowercase().chars()
            .filter(|c| c.is_ascii_alphanumeric()).collect();
        let target = match section.as_str() {
            "interface" => &mut iface,
            "peer" => &mut peer,
            _ => continue,
        };
        if !target.iter().any(|(x, _)| *x == key) {
            target.push((key, v.trim().to_string()));
        }
    }
    let get = |m: &[(String, String)], k: &str| -> String {
        m.iter().find(|(x, _)| x == k)
            .map(|(_, v)| v.clone()).unwrap_or_default()
    };
    let private_key = get(&iface, "privatekey");
    let public_key = get(&peer, "publickey");
    let endpoint = get(&peer, "endpoint");
    if masked(&private_key) {
        return Err("cannot build a wireguard link: the private key \
                    is not available (masked or missing on the \
                    source record)".into());
    }
    if public_key.is_empty() || endpoint.is_empty() {
        return Err("cannot build a wireguard link: peer public key \
                    or endpoint is missing".into());
    }
    let awg = crate::sandbox::wg_is_awg(conf);
    let mut pairs: Vec<(String, String)> = vec![
        ("publickey".into(), public_key),
        ("address".into(), get(&iface, "address")),
        ("presharedkey".into(), get(&peer, "presharedkey")),
        ("allowedips".into(), get(&peer, "allowedips")),
        ("dns".into(), get(&iface, "dns")),
        ("mtu".into(), get(&iface, "mtu")),
        ("keepalive".into(), get(&peer, "persistentkeepalive")),
    ];
    for (lower, _canon) in crate::sandbox::AWG_PARAMS {
        let v = get(&iface, lower);
        if !v.is_empty() { pairs.push((lower.to_string(), v)); }
    }
    Ok(format!("{}://{}@{}{}#{}",
        if awg { "awg" } else { "wg" },
        enc(&private_key), endpoint, query_string(&pairs),
        enc(if name.is_empty() { "wireguard" } else { name })))
}

pub const LINKABLE_TYPES: [&str; 12] = [
    "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
    "hysteria2", "tuic", "anytls", "wireguard", "warp", "firefox",
];

/// Canonical share link for a record (stored or panel shape).
pub fn build_share_link(input: &J) -> Result<String, String> {
    let r = export_record(input);
    let ty = g(&r, "type").to_string();
    let name = { let n = g(&r, "name");
        if n.is_empty() { ty.as_str() } else { n } };
    let frag = format!("#{}", enc(name));
    match ty.as_str() {
        "vless" => {
            let (server, port) = need_server_port(&r)?;
            let uuid = need_secret(&r, "uuid", "UUID")?;
            if g(&r, "security") == "reality"
                && g(&r, "public_key").is_empty() {
                return Err("cannot build a vless link: reality \
                            public key is missing".into());
            }
            let mut pairs = stream_pairs(&r, true, true);
            pairs.extend(extra_pairs(&r));
            Ok(format!("vless://{}@{}{}{}",
                enc(uuid), host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "trojan" => {
            let (server, port) = need_server_port(&r)?;
            let password = need_secret(&r, "password", "password")?;
            let mut rr = r.clone();
            if g(&rr, "security").is_empty() {
                rr.set("security", J::s("tls"));
            }
            let mut pairs = stream_pairs(&rr, false, false);
            pairs.extend(extra_pairs(&r));
            Ok(format!("trojan://{}@{}{}{}",
                enc(password), host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "vmess" => {
            let (server, port) = need_server_port(&r)?;
            let uuid = need_secret(&r, "uuid", "UUID")?;
            let alter = r.get("alter_id").map(|v| v.as_f64())
                .unwrap_or(0.0);
            if !g(&r, "packet_encoding").is_empty()
                || !g(&r, "pin_sha256").is_empty()
                || r.get("allow_insecure").map(|v| v.as_bool())
                    .unwrap_or(false) {
                let cipher = g(&r, "cipher");
                let mut pairs: Vec<(String, String)> = vec![
                    ("encryption".into(),
                     if cipher.is_empty() { "auto".into() }
                     else { cipher.into() })];
                pairs.extend(stream_pairs(&r, false, false));
                if alter > 0.0 {
                    pairs.push(("alterId".into(),
                                format!("{}", alter as i64)));
                }
                pairs.extend(extra_pairs(&r));
                return Ok(format!("vmess://{}@{}{}{}",
                    enc(uuid), host_port_out(&server, port),
                    query_string(&pairs), frag));
            }
            let transport = { let t = g(&r, "transport");
                if t.is_empty() { "tcp" } else { t } };
            let sec = g(&r, "security");
            let mut j = obj(vec![
                ("v", J::s("2")), ("ps", J::s(name)),
                ("add", J::s(&server)),
                ("port", J::s(&format!("{}", port as u64))),
                ("id", J::s(uuid)),
                ("aid", J::s(&format!("{}", alter as i64))),
                ("scy", J::s({ let c = g(&r, "cipher");
                    if c.is_empty() { "auto" } else { c } })),
                ("net", J::s(transport)), ("type", J::s("none")),
                ("host", J::s(g(&r, "host"))),
                ("path", J::s(if transport == "grpc" {
                    g(&r, "service_name") } else { g(&r, "path") })),
                ("tls", J::s(if sec == "tls" || sec == "reality" {
                    sec } else { "" })),
                ("sni", J::s(g(&r, "sni"))),
                ("alpn", J::s(g(&r, "alpn"))),
                ("fp", J::s(g(&r, "fingerprint"))),
            ]);
            for (k, v) in extra_pairs(&r) { j.set(&k, J::s(&v)); }
            Ok(format!("vmess://{}{}",
                crate::crypto::b64(j.render().as_bytes()), frag))
        }
        "shadowsocks" => {
            let (server, port) = need_server_port(&r)?;
            let password = need_secret(&r, "password", "password")?;
            if g(&r, "method").trim().is_empty() {
                return Err("cannot build a shadowsocks link: \
                            method is missing".into());
            }
            Ok(format!("ss://{}@{}{}{}",
                b64url_encode(&format!("{}:{}",
                    g(&r, "method").trim(), password)),
                host_port_out(&server, port),
                query_string(&extra_pairs(&r)), frag))
        }
        "socks" | "http" => {
            let (server, port) = need_server_port(&r)?;
            let scheme = if ty == "http" && g(&r, "security") == "tls" {
                "https" } else { ty.as_str() };
            let mut userinfo = String::new();
            if !g(&r, "username").is_empty()
                || !g(&r, "password").is_empty() {
                if !g(&r, "password").is_empty()
                    && masked(g(&r, "password")) {
                    return Err(format!(
                        "cannot build a {ty} link: the password is \
                         not available (masked or missing on the \
                         source record)"));
                }
                userinfo = enc(g(&r, "username"));
                if !g(&r, "password").is_empty() {
                    userinfo += &format!(":{}", enc(g(&r, "password")));
                }
                userinfo.push('@');
            }
            let mut pairs: Vec<(String, String)> = Vec::new();
            if scheme == "https" {
                if !g(&r, "sni").is_empty() {
                    pairs.push(("sni".into(), g(&r, "sni").into()));
                }
                if r.get("allow_insecure").map(|v| v.as_bool())
                    .unwrap_or(false) {
                    pairs.push(("allowInsecure".into(), "1".into()));
                }
            }
            pairs.extend(extra_pairs(&r));
            Ok(format!("{scheme}://{userinfo}{}{}{}",
                host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "hysteria2" => {
            let (server, port) = need_server_port(&r)?;
            let password = need_secret(&r, "password", "password")?;
            if !g(&r, "obfs").is_empty()
                && masked(g(&r, "obfs_password")) {
                return Err("cannot build a hysteria2 link: the obfs \
                            password is not available (masked or \
                            missing on the source record)".into());
            }
            let num = |k: &str| -> String {
                let n = r.get(k).map(|v| v.as_f64()).unwrap_or(0.0);
                if n > 0.0 { format!("{}", n as i64) } else { String::new() }
            };
            let mut pairs: Vec<(String, String)> = vec![
                ("obfs".into(), g(&r, "obfs").into()),
                ("obfs-password".into(), g(&r, "obfs_password").into()),
                ("sni".into(), g(&r, "sni").into()),
                ("alpn".into(), g(&r, "alpn").into()),
                ("insecure".into(), if r.get("allow_insecure")
                    .map(|v| v.as_bool()).unwrap_or(false) {
                    "1".into() } else { String::new() }),
                ("pinSHA256".into(), g(&r, "pin_sha256").into()),
                ("up".into(), num("up_mbps")),
                ("down".into(), num("down_mbps")),
            ];
            pairs.extend(extra_pairs(&r));
            Ok(format!("hysteria2://{}@{}{}{}",
                enc(password), host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "tuic" => {
            let (server, port) = need_server_port(&r)?;
            let uuid = need_secret(&r, "uuid", "UUID")?;
            let password = need_secret(&r, "password", "password")?;
            let flag = |k: &str| -> String {
                if r.get(k).map(|v| v.as_bool()).unwrap_or(false) {
                    "1".into() } else { String::new() }
            };
            let mut pairs: Vec<(String, String)> = vec![
                ("congestion_control".into(),
                 g(&r, "congestion_control").into()),
                ("udp_relay_mode".into(), g(&r, "udp_relay_mode").into()),
                ("alpn".into(), g(&r, "alpn").into()),
                ("sni".into(), g(&r, "sni").into()),
                ("allow_insecure".into(), flag("allow_insecure")),
                ("disable_sni".into(), flag("disable_sni")),
                ("reduce_rtt".into(), flag("reduce_rtt")),
            ];
            pairs.extend(extra_pairs(&r));
            Ok(format!("tuic://{}:{}@{}{}{}",
                enc(uuid), enc(password),
                host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "anytls" => {
            let (server, port) = need_server_port(&r)?;
            let password = need_secret(&r, "password", "password")?;
            let mut pairs: Vec<(String, String)> = vec![
                ("sni".into(), g(&r, "sni").into()),
                ("alpn".into(), g(&r, "alpn").into()),
                ("insecure".into(), if r.get("allow_insecure")
                    .map(|v| v.as_bool()).unwrap_or(false) {
                    "1".into() } else { String::new() }),
                ("fp".into(), g(&r, "fingerprint").into()),
                ("pinSHA256".into(), g(&r, "pin_sha256").into()),
            ];
            pairs.extend(extra_pairs(&r));
            Ok(format!("anytls://{}@{}{}{}",
                enc(password), host_port_out(&server, port),
                query_string(&pairs), frag))
        }
        "wireguard" | "warp" | "firefox" => {
            let conf = {
                let c = g(&r, "wg_config");
                if !c.trim().is_empty() && c.trim() != "__SAVED__" {
                    c.to_string()
                } else {
                    r.get("profiles").map(|v| v.as_arr())
                        .and_then(|a| a.first())
                        .map(|p| p.get("wg_config")
                            .map(|x| x.as_str().to_string())
                            .unwrap_or_default())
                        .unwrap_or_default()
                }
            };
            if conf.trim().is_empty() || conf.trim() == "__SAVED__" {
                return Err("cannot build a wireguard link: the \
                            WireGuard config is not available (masked \
                            or missing on the source record)".into());
            }
            wg_link_from_conf(&conf, name)
        }
        other => Err(format!(
            "no share link form for outbound type \"{}\"",
            if other.is_empty() { "unknown" } else { other })),
    }
}

// ---------------- Xray / sing-box config import ----------------

fn s_of(v: Option<&J>) -> String {
    match v {
        Some(J::Str(s)) => s.trim().to_string(),
        Some(J::Num(n)) => format!("{}", *n as i64),
        _ => String::new(),
    }
}
fn n_of(v: Option<&J>) -> f64 {
    match v {
        Some(J::Num(n)) => *n,
        Some(J::Str(s)) => s.trim().parse().unwrap_or(0.0),
        _ => 0.0,
    }
}
fn arr_of(v: Option<&J>) -> Vec<String> {
    match v {
        Some(J::Arr(a)) => a.iter().map(|x| s_of(Some(x)))
            .filter(|s| !s.is_empty()).collect(),
        Some(other) => { let s = s_of(Some(other));
            if s.is_empty() { Vec::new() } else { vec![s] } }
        None => Vec::new(),
    }
}

fn xray_stream_fields(raw: &J) -> Result<J, String> {
    let ss = raw.get("streamSettings").cloned()
        .unwrap_or_else(|| obj(vec![]));
    if !s_of(ss.get("sockopt").and_then(|o| o.get("dialerProxy")))
        .is_empty() {
        return Err("chained outbound (streamSettings.sockopt.\
                    dialerProxy) is not supported".into());
    }
    let net = { let n = s_of(ss.get("network")).to_ascii_lowercase();
        if n.is_empty() { "tcp".to_string() } else { n } };
    let transport = check_transport("xray", &net).map_err(|_| format!(
        "unsupported Xray transport \"{net}\" \
         (tcp/ws/grpc/httpupgrade/xhttp only; kcp/quic/h2 are \
         not imported)"))?;
    let header = s_of(ss.get("tcpSettings")
        .and_then(|o| o.get("header"))
        .and_then(|o| o.get("type"))).to_ascii_lowercase();
    if !header.is_empty() && header != "none" {
        return Err(format!(
            "TCP header camouflage (tcpSettings header {header}) \
             is not supported"));
    }
    let sec = s_of(ss.get("security")).to_ascii_lowercase();
    if !sec.is_empty() && !["none", "tls", "reality"].contains(&sec.as_str()) {
        return Err(format!(
            "unsupported Xray security \"{sec}\" (none/tls/reality only)"));
    }
    let mut f = obj(vec![
        ("transport", J::s(&transport)),
        ("security", J::s(if sec.is_empty() { "none" } else { &sec })),
    ]);
    let tls_s = ss.get("tlsSettings").cloned().unwrap_or_else(|| obj(vec![]));
    let real_s = ss.get("realitySettings").cloned()
        .unwrap_or_else(|| obj(vec![]));
    let first = |a: String, b: String| if a.is_empty() { b } else { a };
    set_str(&mut f, "sni", &first(s_of(real_s.get("serverName")),
                                  s_of(tls_s.get("serverName"))));
    set_str(&mut f, "fingerprint",
        &first(s_of(real_s.get("fingerprint")),
               s_of(tls_s.get("fingerprint"))));
    let alpn = arr_of(tls_s.get("alpn"));
    if !alpn.is_empty() { f.set("alpn", J::s(&alpn.join(","))); }
    if tls_s.get("allowInsecure").map(|v| v.as_bool()).unwrap_or(false) {
        f.set("allow_insecure", J::Bool(true));
    }
    let pin = arr_of(tls_s.get("pinnedPeerCertSha256"))
        .into_iter().next().unwrap_or_default();
    // pinnedPeerCertSha256 may be a comma-separated hex list.
    set_str(&mut f, "pin_sha256",
            pin.split(',').next().unwrap_or("").trim());
    let vcn = s_of(tls_s.get("verifyPeerCertByName"));
    if !vcn.is_empty() { extra_set(&mut f, "vcn", &vcn); }
    if sec == "reality" {
        set_str(&mut f, "public_key", &s_of(real_s.get("publicKey")));
        set_str(&mut f, "short_id", &s_of(real_s.get("shortId")));
        let spx = s_of(real_s.get("spiderX"));
        if !spx.is_empty() { extra_set(&mut f, "spx", &spx); }
        if g(&f, "public_key").is_empty() {
            return Err("reality outbound is missing \
                        realitySettings.publicKey".into());
        }
    }
    match transport.as_str() {
        "ws" => {
            let ws = ss.get("wsSettings").cloned()
                .unwrap_or_else(|| obj(vec![]));
            set_str(&mut f, "path", &s_of(ws.get("path")));
            let headers = ws.get("headers").cloned()
                .unwrap_or_else(|| obj(vec![]));
            set_str(&mut f, "host", &first(s_of(headers.get("Host")),
                                           s_of(headers.get("host"))));
        }
        "httpupgrade" => {
            let hu = ss.get("httpupgradeSettings").cloned()
                .unwrap_or_else(|| obj(vec![]));
            set_str(&mut f, "path", &s_of(hu.get("path")));
            set_str(&mut f, "host", &s_of(hu.get("host")));
        }
        "grpc" => {
            let gr = ss.get("grpcSettings").cloned()
                .unwrap_or_else(|| obj(vec![]));
            set_str(&mut f, "service_name", &s_of(gr.get("serviceName")));
            if gr.get("multiMode").map(|v| v.as_bool()).unwrap_or(false) {
                extra_set(&mut f, "mode", "multi");
            }
        }
        "xhttp" => {
            let xh = ss.get("xhttpSettings").cloned()
                .unwrap_or_else(|| obj(vec![]));
            set_str(&mut f, "path", &s_of(xh.get("path")));
            set_str(&mut f, "host", &s_of(xh.get("host")));
            let mode = s_of(xh.get("mode"));
            if !mode.is_empty() { extra_set(&mut f, "mode", &mode); }
            // Remainder (padding/xmux/downloadSettings/...) is
            // preserved verbatim as the link-style extra JSON;
            // the Xray helper merges it back into xhttpSettings.
            if let J::Obj(m) = &xh {
                let rest: Vec<(String, J)> = m.iter()
                    .filter(|(k, _)| !["host", "path", "mode"]
                        .contains(&k.as_str()))
                    .cloned().collect();
                if !rest.is_empty() {
                    extra_set(&mut f, "extra",
                              &J::Obj(rest).render());
                }
            }
        }
        _ => {}
    }
    Ok(f)
}

fn singbox_stream_fields(raw: &J) -> Result<J, String> {
    let tls = raw.get("tls").cloned().unwrap_or_else(|| obj(vec![]));
    let tr = raw.get("transport").cloned().unwrap_or_else(|| obj(vec![]));
    let tr_type = s_of(tr.get("type")).to_ascii_lowercase();
    let transport = check_transport("sing-box", &tr_type)
        .map_err(|_| format!(
            "unsupported sing-box transport \"{tr_type}\" \
             (tcp/ws/grpc/httpupgrade only; http/h2/quic are not imported)"))?;
    let reality = tls.get("reality")
        .and_then(|r| r.get("enabled"))
        .map(|v| v.as_bool()).unwrap_or(false);
    let tls_on = tls.get("enabled").map(|v| v.as_bool()).unwrap_or(false);
    let mut f = obj(vec![
        ("transport", J::s(&transport)),
        ("security", J::s(if reality { "reality" }
                          else if tls_on { "tls" } else { "none" })),
    ]);
    set_str(&mut f, "sni", &s_of(tls.get("server_name")));
    set_str(&mut f, "fingerprint",
        &s_of(tls.get("utls").and_then(|u| u.get("fingerprint"))));
    let alpn = arr_of(tls.get("alpn"));
    if !alpn.is_empty() { f.set("alpn", J::s(&alpn.join(","))); }
    if tls.get("insecure").map(|v| v.as_bool()).unwrap_or(false) {
        f.set("allow_insecure", J::Bool(true));
    }
    // SPKI pin (sing-box) is not the cert pinSHA256 of share links;
    // keep it under its own name instead of conflating the two.
    let spki = arr_of(tls.get("certificate_public_key_sha256"));
    if !spki.is_empty() {
        f.set("certificate_public_key_sha256",
              J::Arr(spki.iter().map(|s| J::s(s)).collect()));
    }
    if reality {
        let r = tls.get("reality").cloned().unwrap_or_else(|| obj(vec![]));
        set_str(&mut f, "public_key", &s_of(r.get("public_key")));
        set_str(&mut f, "short_id", &s_of(r.get("short_id")));
        if g(&f, "public_key").is_empty() {
            return Err("reality outbound is missing \
                        tls.reality.public_key".into());
        }
    }
    match transport.as_str() {
        "ws" => {
            set_str(&mut f, "path", &s_of(tr.get("path")));
            let headers = tr.get("headers").cloned()
                .unwrap_or_else(|| obj(vec![]));
            let h = s_of(headers.get("Host"));
            let host_hdr = if h.is_empty() {
                s_of(headers.get("host")) } else { h };
            set_str(&mut f, "host", &host_hdr);
        }
        "httpupgrade" => {
            set_str(&mut f, "path", &s_of(tr.get("path")));
            let h = arr_of(tr.get("host")).into_iter().next()
                .unwrap_or_default();
            set_str(&mut f, "host", &h);
        }
        "grpc" => set_str(&mut f, "service_name",
                          &s_of(tr.get("service_name"))),
        _ => {}
    }
    Ok(f)
}

fn merge_into(dst: &mut J, src: &J) {
    if let J::Obj(m) = src {
        for (k, v) in m { dst.set(k, v.clone()); }
    }
}

fn wg_conf_from(private_key: &str, addresses: &[String], mtu: f64,
                awg_params: &[(String, String)],
                peers: &[(String, String, String, Vec<String>, f64)])
    -> String
{
    let mut lines = vec!["[Interface]".to_string(),
                         format!("PrivateKey = {private_key}")];
    if !addresses.is_empty() {
        lines.push(format!("Address = {}", addresses.join(", ")));
    }
    if mtu > 0.0 { lines.push(format!("MTU = {}", mtu as i64)); }
    for (k, v) in awg_params { lines.push(format!("{k} = {v}")); }
    for (pubk, psk, endpoint, allowed, keepalive) in peers {
        lines.push(String::new());
        lines.push("[Peer]".into());
        lines.push(format!("PublicKey = {pubk}"));
        if !psk.is_empty() {
            lines.push(format!("PresharedKey = {psk}"));
        }
        if !endpoint.is_empty() {
            lines.push(format!("Endpoint = {endpoint}"));
        }
        let allowed = if allowed.is_empty() {
            vec!["0.0.0.0/0".to_string(), "::/0".to_string()]
        } else { allowed.clone() };
        lines.push(format!("AllowedIPs = {}", allowed.join(", ")));
        if *keepalive > 0.0 {
            lines.push(format!("PersistentKeepalive = {}",
                               *keepalive as i64));
        }
    }
    lines.join("\n") + "\n"
}

fn skip(skipped: &mut Vec<J>, name: &str, reason: &str) {
    skipped.push(obj(vec![("name", J::s(name)),
                          ("reason", J::s(reason))]));
}

/// One JSON outbound object (Xray / sing-box / native flat) ->
/// canonical records appended to `items`, skips to `skipped`.
fn parse_one_json(raw: &J, index: usize,
                  items: &mut Vec<J>, skipped: &mut Vec<J>) {
    if !matches!(raw, J::Obj(_)) {
        skip(skipped, &format!("#{}", index + 1),
             "not an outbound object");
        return;
    }
    let ty_raw = { let t = s_of(raw.get("type"));
        if t.is_empty() { s_of(raw.get("protocol")) } else { t } }
        .to_ascii_lowercase();
    let name = ["tag", "remark", "name", "ps"].iter()
        .map(|k| s_of(raw.get(k))).find(|s| !s.is_empty())
        .unwrap_or_default();
    let label = if !name.is_empty() { name.clone() }
        else if !ty_raw.is_empty() { ty_raw.clone() }
        else { format!("#{}", index + 1) };
    let fallback = |kind: &str, host: &str| -> String {
        if !name.is_empty() { name.clone() }
        else if !host.is_empty() { format!("{kind}-{host}") }
        else { format!("{kind}-{}", index + 1) }
    };
    let enabled = raw.get("enabled").cloned();
    let finish = |items: &mut Vec<J>, mut record: J| {
        if let Some(e) = &enabled {
            if !e.as_bool() { record.set("enabled", J::Bool(false)); }
        }
        items.push(record);
    };
    if !s_of(raw.get("detour")).is_empty() {
        skip(skipped, &label, &format!(
            "chained outbound (detour \"{}\") is not supported",
            s_of(raw.get("detour"))));
        return;
    }
    let kind = match ty_raw.as_str() {
        "ss" => "shadowsocks", "hy2" => "hysteria2",
        "socks5" => "socks", other => other,
    }.to_string();
    const SERVER_KINDS: [&str; 7] = ["vless", "vmess", "trojan",
        "shadowsocks", "hysteria2", "tuic", "anytls"];
    // Native flat record (Grandgetta export / panel shape).
    if SERVER_KINDS.contains(&kind.as_str())
        && raw.get("settings").is_none()
        && !matches!(raw.get("tls"), Some(J::Obj(_)))
        && !matches!(raw.get("transport"), Some(J::Obj(_))) {
        if kind == "shadowsocks" && !s_of(raw.get("plugin")).is_empty() {
            skip(skipped, &label, &format!(
                "shadowsocks plugin ({}) is not supported — \
                 plugin outbounds are skipped",
                s_of(raw.get("plugin"))));
            return;
        }
        let mut record = raw.clone();
        record.set("type", J::s(&kind));
        if g(&record, "name").is_empty() {
            let host = { let s = s_of(raw.get("server"));
                if s.is_empty() { s_of(raw.get("host")) } else { s } };
            record.set("name", J::s(&fallback(&kind, &host)));
        }
        finish(items, record);
        return;
    }
    if ["warp", "tor", "psiphon", "firefox"].contains(&kind.as_str())
        || (kind == "wireguard"
            && (!s_of(raw.get("wg_config")).is_empty()
                || matches!(raw.get("profiles"), Some(J::Arr(a))
                            if !a.is_empty()))) {
        let mut record = raw.clone();
        record.set("type", J::s(&kind));
        if g(&record, "name").is_empty() {
            record.set("name", J::s(&fallback(&kind, "")));
        }
        finish(items, record);
        return;
    }
    match kind.as_str() {
        "direct" | "freedom" => {
            finish(items, obj(vec![
                ("name", J::s(&fallback("direct", ""))),
                ("type", J::s("direct"))]));
        }
        "socks" | "http" => {
            let servers = raw.get("settings")
                .and_then(|s| s.get("servers"))
                .map(|v| v.as_arr().to_vec()).unwrap_or_default();
            let mut tls_fields = obj(vec![]);
            if kind == "http" && !servers.is_empty() {
                match xray_stream_fields(raw) {
                    Ok(stream) => {
                        if g(&stream, "security") == "tls" {
                            tls_fields.set("security", J::s("tls"));
                            set_str(&mut tls_fields, "sni",
                                    g(&stream, "sni"));
                            if stream.get("allow_insecure")
                                .map(|v| v.as_bool()).unwrap_or(false) {
                                tls_fields.set("allow_insecure",
                                               J::Bool(true));
                            }
                        }
                    }
                    Err(e) => { skip(skipped, &label, &e); return; }
                }
            }
            if kind == "http" && servers.is_empty() {
                let tls = raw.get("tls").cloned()
                    .unwrap_or_else(|| obj(vec![]));
                if tls.get("enabled").map(|v| v.as_bool())
                    .unwrap_or(false) {
                    tls_fields.set("security", J::s("tls"));
                    set_str(&mut tls_fields, "sni",
                            &s_of(tls.get("server_name")));
                    if tls.get("insecure").map(|v| v.as_bool())
                        .unwrap_or(false) {
                        tls_fields.set("allow_insecure", J::Bool(true));
                    }
                }
            }
            let proxy = |items: &mut Vec<J>, skipped: &mut Vec<J>,
                             host: &str, port: f64, user: &str,
                             pass: &str, suffix: &str| {
                if host.is_empty() || !(1.0..=65535.0).contains(&port) {
                    skip(skipped, &label,
                         &format!("{kind} outbound missing host/port"));
                    return;
                }
                let mut record = obj(vec![
                    ("name", J::s(&format!("{}{suffix}",
                        fallback(&kind, host)))),
                    ("type", J::s(&kind)), ("host", J::s(host)),
                    ("port", J::Num(port)),
                ]);
                set_str(&mut record, "username", user);
                if !pass.is_empty() {
                    record.set("password", J::s(pass));
                }
                merge_into(&mut record, &tls_fields);
                finish(items, record);
            };
            if !servers.is_empty() {
                if kind == "socks"
                    && s_of(raw.get("version")) == "4" {
                    skip(skipped, &label,
                         "SOCKS4 is not supported (SOCKS5 only)");
                    return;
                }
                let multi = servers.len() > 1;
                for (i, sv) in servers.iter().enumerate() {
                    let u = sv.get("users").map(|v| v.as_arr())
                        .and_then(|a| a.first()).cloned()
                        .unwrap_or_else(|| obj(vec![]));
                    proxy(items, skipped, &s_of(sv.get("address")),
                          n_of(sv.get("port")), &s_of(u.get("user")),
                          &s_of(u.get("pass")),
                          &(if multi { format!("-{}", i + 1) } else { String::new() }));
                }
            } else {
                if kind == "socks" && s_of(raw.get("version")) == "4" {
                    skip(skipped, &label,
                         "SOCKS4 is not supported (SOCKS5 only)");
                    return;
                }
                let host = ["server", "host", "address"].iter()
                    .map(|k| s_of(raw.get(k)))
                    .find(|s| !s.is_empty()).unwrap_or_default();
                let port = { let p = n_of(raw.get("server_port"));
                    if p > 0.0 { p } else { n_of(raw.get("port")) } };
                let user = { let u = s_of(raw.get("username"));
                    if u.is_empty() { s_of(raw.get("user")) } else { u } };
                let pass = { let p = s_of(raw.get("password"));
                    if p.is_empty() { s_of(raw.get("pass")) } else { p } };
                proxy(items, skipped, &host, port, &user, &pass, "");
            }
        }
        "wireguard" => {
            let s = raw.get("settings").cloned()
                .unwrap_or_else(|| raw.clone());
            let private_key = ["secretKey", "private_key", "privateKey"]
                .iter().map(|k| s_of(s.get(k)))
                .find(|x| !x.is_empty()).unwrap_or_default();
            let mut peers: Vec<(String, String, String,
                                Vec<String>, f64)> = Vec::new();
            let peer_arr = s.get("peers").map(|v| v.as_arr().to_vec())
                .unwrap_or_default();
            if !peer_arr.is_empty() {
                for p in &peer_arr {
                    let endpoint = { let e = s_of(p.get("endpoint"));
                        if !e.is_empty() { e } else {
                            let h = s_of(p.get("address"));
                            let port = n_of(p.get("port"));
                            if h.is_empty() { String::new() }
                            else { host_port_out(&h, port) }
                        } };
                    peers.push((
                        { let a = s_of(p.get("publicKey"));
                          if a.is_empty() { s_of(p.get("public_key")) }
                          else { a } },
                        { let a = s_of(p.get("preSharedKey"));
                          if a.is_empty() { s_of(p.get("pre_shared_key")) }
                          else { a } },
                        endpoint,
                        { let a = arr_of(p.get("allowedIPs"));
                          if a.is_empty() { arr_of(p.get("allowed_ips")) }
                          else { a } },
                        { let a = n_of(p.get("keepAlive"));
                          if a > 0.0 { a } else {
                              n_of(p.get("persistent_keepalive_interval")) } },
                    ));
                }
            } else if !s_of(s.get("peer_public_key")).is_empty() {
                peers.push((
                    s_of(s.get("peer_public_key")),
                    s_of(s.get("pre_shared_key")),
                    host_port_out(&s_of(s.get("server")),
                                  n_of(s.get("server_port"))),
                    Vec::new(), 0.0));
            }
            if private_key.is_empty() || peers.is_empty()
                || peers.iter().any(|p| p.0.is_empty()) {
                skip(skipped, &label,
                     "WireGuard missing private key or peer public key");
                return;
            }
            let addresses = { let a = arr_of(s.get("address"));
                if a.is_empty() { arr_of(s.get("local_address")) }
                else { a } };
            let mut awg_params: Vec<(String, String)> = Vec::new();
            for (lower, canon) in crate::sandbox::AWG_PARAMS {
                let v = [canon, lower].iter()
                    .map(|k| s_of(s.get(k)))
                    .find(|x| !x.is_empty()).unwrap_or_default();
                if !v.is_empty() {
                    awg_params.push((canon.to_string(), v));
                }
            }
            let conf = wg_conf_from(&private_key, &addresses,
                n_of(s.get("mtu")), &awg_params, &peers);
            let mut record = obj(vec![
                ("name", J::s(&fallback("wireguard", ""))),
                ("type", J::s("wireguard")),
                ("wg_config", J::s(&conf)),
            ]);
            if !awg_params.is_empty() {
                record.set("awg", J::Bool(true));
            }
            finish(items, record);
        }
        "vless" | "vmess" | "trojan" | "shadowsocks"
        | "hysteria2" | "tuic" | "anytls" => {
            let push_record = |items: &mut Vec<J>,
                               skipped: &mut Vec<J>,
                               mut record: J, suffix: &str| {
                let server = g(&record, "server").to_string();
                if g(&record, "name").is_empty() {
                    record.set("name", J::s(&format!("{}{suffix}",
                        fallback(&kind, &server))));
                }
                let missing = if server.is_empty()
                    || !(1.0..=65535.0).contains(
                        &record.get("port").map(|v| v.as_f64())
                            .unwrap_or(0.0)) {
                    "server/port"
                } else if ["vless", "vmess", "tuic"]
                    .contains(&kind.as_str())
                    && masked(g(&record, "uuid")) {
                    "uuid"
                } else if ["trojan", "shadowsocks", "hysteria2",
                           "tuic", "anytls"].contains(&kind.as_str())
                    && masked(g(&record, "password")) {
                    "password"
                } else if kind == "shadowsocks"
                    && g(&record, "method").trim().is_empty() {
                    "method"
                } else { "" };
                if !missing.is_empty() {
                    skip(skipped, &format!("{label}{suffix}"),
                         &format!("{kind} outbound missing {missing}"));
                    return;
                }
                finish(items, record);
            };
            if let Some(settings) = raw.get("settings")
                .filter(|v| matches!(v, J::Obj(_))).cloned() {
                // Xray shape.
                if ["hysteria2", "tuic", "anytls"]
                    .contains(&kind.as_str()) {
                    skip(skipped, &label, &format!(
                        "Xray {kind} outbound is not supported \
                         (sing-box / share-link form only)"));
                    return;
                }
                let stream = match xray_stream_fields(raw) {
                    Ok(s) => s,
                    Err(e) => { skip(skipped, &label, &e); return; }
                };
                if kind == "vless" || kind == "vmess" {
                    // Flat settings (new Xray) or vnext[].
                    let mut vnext = settings.get("vnext")
                        .map(|v| v.as_arr().to_vec()).unwrap_or_default();
                    if vnext.is_empty()
                        && !s_of(settings.get("address")).is_empty() {
                        vnext.push(obj(vec![
                            ("address", settings.get("address")
                                .cloned().unwrap_or(J::s(""))),
                            ("port", settings.get("port")
                                .cloned().unwrap_or(J::Num(0.0))),
                            ("users", J::Arr(vec![settings.clone()])),
                        ]));
                    }
                    if vnext.is_empty() {
                        skip(skipped, &label, &format!(
                            "{kind} outbound missing settings.vnext"));
                        return;
                    }
                    let total: usize = vnext.iter().map(|v| {
                        v.get("users").map(|u| u.as_arr().len())
                            .unwrap_or(0).max(1)
                    }).sum();
                    let mut idx = 0usize;
                    for v in &vnext {
                        let users = v.get("users")
                            .map(|u| u.as_arr().to_vec())
                            .filter(|u| !u.is_empty())
                            .unwrap_or_else(|| vec![obj(vec![])]);
                        for u in &users {
                            idx += 1;
                            let mut record = obj(vec![
                                ("name", J::s("")),
                                ("type", J::s(&kind)),
                                ("server", J::s(&s_of(v.get("address")))),
                                ("port", J::Num(n_of(v.get("port")))),
                                ("uuid", J::s(&{
                                    let a = s_of(u.get("id"));
                                    if a.is_empty() {
                                        s_of(u.get("uuid")) } else { a } })),
                            ]);
                            merge_into(&mut record, &stream);
                            if kind == "vless" {
                                set_str(&mut record, "flow",
                                        &s_of(u.get("flow")));
                                set_str(&mut record, "encryption",
                                        &s_of(u.get("encryption")));
                            } else {
                                record.set("alter_id",
                                    J::Num(n_of(u.get("alterId"))));
                                set_str(&mut record, "cipher",
                                        &s_of(u.get("security")));
                            }
                            push_record(items, skipped, record,
&(if total > 1 { format!("-{idx}") } else { String::new() }));
                        }
                    }
                } else {
                    let mut servers = settings.get("servers")
                        .map(|v| v.as_arr().to_vec()).unwrap_or_default();
                    if servers.is_empty()
                        && !s_of(settings.get("address")).is_empty() {
                        servers.push(settings.clone());
                    }
                    if servers.is_empty() {
                        skip(skipped, &label, &format!(
                            "{kind} outbound missing settings.servers"));
                        return;
                    }
                    let multi = servers.len() > 1;
                    for (i, sv) in servers.iter().enumerate() {
                        let mut record = obj(vec![
                            ("name", J::s("")),
                            ("type", J::s(&kind)),
                            ("server", J::s(&s_of(sv.get("address")))),
                            ("port", J::Num(n_of(sv.get("port")))),
                            ("password",
                             J::s(&s_of(sv.get("password")))),
                        ]);
                        if kind == "trojan" {
                            merge_into(&mut record, &stream);
                        }
                        if kind == "shadowsocks" {
                            set_str(&mut record, "method",
                                    &s_of(sv.get("method")));
                        }
                        push_record(items, skipped, record,
&(if multi { format!("-{}", i + 1) } else { String::new() }));
                    }
                }
                return;
            }
            // sing-box shape.
            let stream = match singbox_stream_fields(raw) {
                Ok(s) => s,
                Err(e) => { skip(skipped, &label, &e); return; }
            };
            let mut record = obj(vec![
                ("name", J::s("")), ("type", J::s(&kind)),
                ("server", J::s(&{
                    let a = s_of(raw.get("server"));
                    if a.is_empty() { s_of(raw.get("address")) }
                    else { a } })),
                ("port", J::Num({
                    let p = n_of(raw.get("server_port"));
                    if p > 0.0 { p } else { n_of(raw.get("port")) } })),
            ]);
            if raw.get("multiplex")
                .and_then(|m| m.get("enabled"))
                .map(|v| v.as_bool()).unwrap_or(false) {
                extra_set(&mut record, "multiplex", "1");
            }
            match kind.as_str() {
                "vless" => {
                    merge_into(&mut record, &stream);
                    record.set("uuid", J::s(&s_of(raw.get("uuid"))));
                    set_str(&mut record, "flow", &s_of(raw.get("flow")));
                    set_str(&mut record, "packet_encoding",
                            &s_of(raw.get("packet_encoding")));
                }
                "vmess" => {
                    merge_into(&mut record, &stream);
                    record.set("uuid", J::s(&s_of(raw.get("uuid"))));
                    record.set("alter_id",
                               J::Num(n_of(raw.get("alter_id"))));
                    set_str(&mut record, "cipher",
                            &s_of(raw.get("security")));
                    set_str(&mut record, "packet_encoding",
                            &s_of(raw.get("packet_encoding")));
                }
                "trojan" => {
                    merge_into(&mut record, &stream);
                    record.set("password",
                               J::s(&s_of(raw.get("password"))));
                }
                "shadowsocks" => {
                    if !s_of(raw.get("plugin")).is_empty() {
                        skip(skipped, &label, &format!(
                            "shadowsocks plugin ({}) is not supported \
                             — plugin outbounds are skipped",
                            s_of(raw.get("plugin"))));
                        return;
                    }
                    set_str(&mut record, "method",
                            &s_of(raw.get("method")));
                    record.set("password",
                               J::s(&s_of(raw.get("password"))));
                }
                "hysteria2" => {
                    record.set("password",
                               J::s(&s_of(raw.get("password"))));
                    record.set("security", J::s("tls"));
                    for k in ["sni", "alpn", "fingerprint"] {
                        set_str(&mut record, k, g(&stream, k));
                    }
                    if stream.get("allow_insecure")
                        .map(|v| v.as_bool()).unwrap_or(false) {
                        record.set("allow_insecure", J::Bool(true));
                    }
                    if let Some(spki) = stream
                        .get("certificate_public_key_sha256") {
                        record.set("certificate_public_key_sha256",
                                   spki.clone());
                    }
                    let obfs = raw.get("obfs").cloned()
                        .unwrap_or_else(|| obj(vec![]));
                    let obfs_ty = { let a = s_of(obfs.get("type"));
                        if a.is_empty() { s_of(raw.get("obfs")) }
                        else { a } };
                    set_str(&mut record, "obfs", &obfs_ty);
                    let obfs_pw = s_of(obfs.get("password"));
                    if !obfs_pw.is_empty() {
                        record.set("obfs_password", J::s(&obfs_pw));
                    }
                    if n_of(raw.get("up_mbps")) > 0.0 {
                        record.set("up_mbps",
                                   J::Num(n_of(raw.get("up_mbps"))));
                    }
                    if n_of(raw.get("down_mbps")) > 0.0 {
                        record.set("down_mbps",
                                   J::Num(n_of(raw.get("down_mbps"))));
                    }
                }
                "tuic" => {
                    record.set("uuid", J::s(&s_of(raw.get("uuid"))));
                    record.set("password",
                               J::s(&s_of(raw.get("password"))));
                    record.set("security", J::s("tls"));
                    for k in ["sni", "alpn"] {
                        set_str(&mut record, k, g(&stream, k));
                    }
                    if stream.get("allow_insecure")
                        .map(|v| v.as_bool()).unwrap_or(false) {
                        record.set("allow_insecure", J::Bool(true));
                    }
                    set_str(&mut record, "congestion_control",
                            &s_of(raw.get("congestion_control")));
                    set_str(&mut record, "udp_relay_mode",
                            &s_of(raw.get("udp_relay_mode")));
                    if raw.get("zero_rtt_handshake")
                        .map(|v| v.as_bool()).unwrap_or(false) {
                        record.set("reduce_rtt", J::Bool(true));
                    }
                }
                "anytls" => {
                    record.set("password",
                               J::s(&s_of(raw.get("password"))));
                    record.set("security", J::s("tls"));
                    for k in ["sni", "alpn", "fingerprint"] {
                        set_str(&mut record, k, g(&stream, k));
                    }
                    if stream.get("allow_insecure")
                        .map(|v| v.as_bool()).unwrap_or(false) {
                        record.set("allow_insecure", J::Bool(true));
                    }
                    for k in ["idle_session_check_interval",
                              "idle_session_timeout",
                              "min_idle_session"] {
                        let v = s_of(raw.get(k));
                        if !v.is_empty() { extra_set(&mut record, k, &v); }
                    }
                }
                _ => unreachable!(),
            }
            push_record(items, skipped, record, "");
        }
        "blackhole" => skip(skipped, &label,
            "blackhole (block) outbound is not imported — blocking \
             stays a routing rule on the server"),
        "selector" | "urltest" => skip(skipped, &label, &format!(
            "{kind} is a group outbound — import its member \
             outbounds instead")),
        "dns" => skip(skipped, &label, "dns outbound is not imported"),
        _ => skip(skipped, &label, &format!(
            "unsupported type \"{}\"",
            if kind.is_empty() { "unknown" } else { &kind })),
    }
}

fn dedupe_records(items: Vec<J>, mut skipped: Vec<J>)
    -> (Vec<J>, Vec<J>)
{
    let mut seen: Vec<String> = Vec::new();
    let mut out: Vec<J> = Vec::new();
    for item in items {
        // Exact duplicate = same type + connection fields (name
        // excluded, matching panel dedupe intent).
        let mut key_obj = item.clone();
        if let J::Obj(m) = &mut key_obj {
            m.retain(|(k, _)| k != "name" && k != "id");
            m.sort_by(|a, b| a.0.cmp(&b.0));
        }
        let key = key_obj.render();
        if seen.contains(&key) {
            skip(&mut skipped,
                 item.get("name").map(|v| v.as_str()).unwrap_or("link"),
                 "exact duplicate — skipped");
            continue;
        }
        seen.push(key);
        out.push(item);
    }
    (out, skipped)
}

/// Unified import parser: JSON (Xray / sing-box / native array or
/// single), share links one-per-line, base64 subscription body,
/// .conf text(s) separated by `---`, or a mix. Returns
/// (records, skipped) or an error for unparseable input.
pub fn parse_import_text(text: &str)
    -> Result<(Vec<J>, Vec<J>), String>
{
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err("nothing to import".into());
    }
    let lower_head: String = trimmed.chars().take(16).collect::<String>()
        .to_ascii_lowercase();
    if trimmed.starts_with('{')
        || (trimmed.starts_with('[')
            && !lower_head.starts_with("[interface")
            && !lower_head.starts_with("[peer")) {
        let data = parse_json(trimmed)
            .map_err(|e| format!("invalid JSON: {e}"))?;
        let mut candidates: Vec<J> = Vec::new();
        let mut skipped: Vec<J> = Vec::new();
        match &data {
            J::Arr(a) => candidates.extend(a.iter().cloned()),
            J::Obj(_) => {
                let outs = data.get("outbounds")
                    .map(|v| v.as_arr().to_vec()).unwrap_or_default();
                let eps = data.get("endpoints")
                    .map(|v| v.as_arr().to_vec()).unwrap_or_default();
                if !outs.is_empty() || !eps.is_empty()
                    || data.get("outbounds").is_some()
                    || data.get("endpoints").is_some() {
                    candidates.extend(outs);
                    candidates.extend(eps);
                } else {
                    candidates.push(data.clone());
                }
                if data.get("routing").is_some()
                    || data.get("route").is_some() {
                    skip(&mut skipped, "routing",
                        "routing rules are not imported (outbounds \
                         only) — recreate rules on the server");
                }
                let balancers = data.get("routing")
                    .and_then(|r| r.get("balancers"))
                    .or_else(|| data.get("balancers"))
                    .map(|v| v.as_arr().len()).unwrap_or(0);
                if balancers > 0 {
                    skip(&mut skipped, "balancers", &format!(
                        "{balancers} balancer(s) are not imported \
                         (outbounds only)"));
                }
            }
            _ => {}
        }
        if candidates.is_empty() {
            return Err("no outbounds found in JSON".into());
        }
        let mut items: Vec<J> = Vec::new();
        for (i, c) in candidates.iter().enumerate() {
            parse_one_json(c, i, &mut items, &mut skipped);
        }
        return Ok(dedupe_records(items, skipped));
    }
    let has_conf = trimmed.to_ascii_lowercase().contains("[interface]");
    let has_link = trimmed.lines().any(|l| is_share_link(l));
    if !has_link && !has_conf {
        let (records, skipped) = parse_share_links_text(trimmed);
        if !records.is_empty()
            || skipped.iter().any(|s| s.get("reason")
                .map(|v| v.as_str().contains("unsupported link scheme"))
                .unwrap_or(false)) {
            return Ok(dedupe_records(records, skipped));
        }
        return Err("not a share link, WireGuard config, or JSON \
                    config".into());
    }
    // Sequential scan: share links become records directly;
    // wg links + .conf blocks become wireguard records.
    let mut items: Vec<J> = Vec::new();
    let mut skipped: Vec<J> = Vec::new();
    let mut conf_buf: Vec<String> = Vec::new();
    let flush = |conf_buf: &mut Vec<String>,
                 items: &mut Vec<J>, skipped: &mut Vec<J>| {
        let chunk = conf_buf.join("\n").trim().to_string();
        conf_buf.clear();
        if chunk.is_empty() { return; }
        let low = chunk.to_ascii_lowercase();
        if !low.contains("[interface]") && !low.contains("[peer]")
            && !low.contains("privatekey")
            && !chunk.lines().any(|l| crate::awg::is_link(l.trim())) {
            for l in chunk.lines().map(|x| x.trim())
                .filter(|x| !x.is_empty() && !x.starts_with('#')) {
                match l.split_once("://") {
                    Some((s, _)) => skip(skipped,
                        &format!("{} link", s.to_ascii_lowercase()),
                        &format!("unsupported link scheme \"{}://\"",
                                 s.to_ascii_lowercase())),
                    None => skip(skipped, "line",
                        "not a share link or WireGuard config"),
                }
            }
            return;
        }
        // Split concatenated .confs / link lines via awg expansion
        // per --- chunk already handled by caller; here chunk may
        // hold several [Interface] blocks.
        let mut blocks: Vec<String> = Vec::new();
        let mut cur: Vec<String> = Vec::new();
        for line in chunk.lines() {
            if line.trim().eq_ignore_ascii_case("[Interface]")
                && cur.iter().any(|l: &String|
                    l.trim().eq_ignore_ascii_case("[Interface]")) {
                blocks.push(cur.join("\n"));
                cur = Vec::new();
            }
            cur.push(line.to_string());
        }
        if !cur.is_empty() { blocks.push(cur.join("\n")); }
        for block in blocks {
            match crate::awg::expand_profile_text(block.trim()) {
                Ok(profs) => {
                    for (name, conf) in profs {
                        let mut record = obj(vec![
                            ("name", J::s(if name.is_empty() {
                                "wireguard" } else { &name })),
                            ("type", J::s("wireguard")),
                            ("wg_config", J::s(&conf)),
                        ]);
                        if crate::sandbox::wg_is_awg(&conf) {
                            record.set("awg", J::Bool(true));
                        }
                        items.push(record);
                    }
                }
                Err(e) => skip(skipped, "wg/awg link", &e),
            }
        }
    };
    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if !line.is_empty() && is_share_link(line)
            && !crate::awg::is_link(line) {
            flush(&mut conf_buf, &mut items, &mut skipped);
            let (records, sk) = parse_share_links_text(line);
            items.extend(records);
            skipped.extend(sk);
        } else if line.len() >= 3 && line.chars().all(|c| c == '-') {
            flush(&mut conf_buf, &mut items, &mut skipped);
        } else {
            conf_buf.push(raw_line.to_string());
        }
    }
    flush(&mut conf_buf, &mut items, &mut skipped);
    Ok(dedupe_records(items, skipped))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "11111111-2222-3333-4444-555555555555";
    const PBK: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn roundtrip(link: &str) -> (J, J, String) {
        let r1 = parse_share_link(link)
            .unwrap_or_else(|e| panic!("parse {link}: {e}"));
        let out = build_share_link(&r1)
            .unwrap_or_else(|e| panic!("build {link}: {e}"));
        let r2 = parse_share_link(&out)
            .unwrap_or_else(|e| panic!("reparse {out}: {e}"));
        for k in ["type", "server", "port", "uuid", "password",
                  "username", "method", "cipher", "alter_id",
                  "transport", "security", "sni", "fingerprint",
                  "public_key", "short_id", "flow", "path",
                  "service_name", "host", "alpn", "allow_insecure",
                  "pin_sha256", "obfs", "obfs_password", "up_mbps",
                  "down_mbps", "congestion_control", "udp_relay_mode",
                  "disable_sni", "reduce_rtt", "packet_encoding",
                  "encryption"] {
            let a = r1.get(k).map(|v| v.render());
            let b = r2.get(k).map(|v| v.render());
            // Defaults may materialize on export (e.g. security).
            if a.is_some() && a.as_deref() != Some("\"\"")
                && a.as_deref() != Some("0") {
                assert_eq!(a, b, "field {k} lost in roundtrip of {link} -> {out}");
            }
        }
        (r1, r2, out)
    }

    #[test]
    fn vless_reality_and_ws_roundtrip() {
        let (r, _, _) = roundtrip(&format!(
            "vless://{UUID}@example.com:443?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk={PBK}&sid=ab12&type=tcp#My%20VLESS"));
        assert_eq!(g(&r, "name"), "My VLESS");
        assert_eq!(g(&r, "flow"), "xtls-rprx-vision");
        let (r, _, out) = roundtrip(&format!(
            "vless://{UUID}@cdn.example.com:8443?security=tls&sni=cdn.example.com&type=ws&path=%2Fws%3Fed%3D2048&host=front.example.com&alpn=h2,http/1.1&customParam=keepme#WS%20%F0%9F%9A%80"));
        assert_eq!(g(&r, "host"), "front.example.com");
        assert!(g(&r, "name").contains('\u{1f680}'), "emoji name");
        assert!(out.contains("customParam=keepme"),
                "unknown param preserved: {out}");
    }

    #[test]
    fn vmess_both_dialects_roundtrip() {
        let (r, _, _) = roundtrip(&format!(
            "vmess://{UUID}@example.com:443?security=tls&sni=example.com&type=ws&path=%2Fvm&host=example.com&cipher=aes-128-gcm&alterId=0#VM"));
        assert_eq!(g(&r, "cipher"), "aes-128-gcm");
        // Classic base64-JSON dialect.
        let json = format!(
            "{{\"v\":\"2\",\"ps\":\"Classic VM\",\"add\":\"example.org\",\"port\":\"8443\",\"id\":\"{UUID}\",\"aid\":\"0\",\"scy\":\"chacha20-poly1305\",\"net\":\"ws\",\"type\":\"none\",\"host\":\"front.example.org\",\"path\":\"/classic\",\"tls\":\"tls\",\"sni\":\"example.org\"}}");
        let link = format!("vmess://{}", b64url_encode(&json)
            .replace('-', "+").replace('_', "/"));
        let (r, _, _) = roundtrip(&link);
        assert_eq!(g(&r, "name"), "Classic VM");
        assert_eq!(g(&r, "server"), "example.org");
        assert_eq!(g(&r, "host"), "front.example.org");
    }

    #[test]
    fn trojan_ss_proxy_roundtrip() {
        roundtrip("trojan://test-pass-123@example.com:443?security=tls&sni=example.com&type=grpc&serviceName=grpc-svc#TR");
        // SIP002 base64 userinfo.
        let ui = b64url_encode("aes-256-gcm:test-pass-123");
        let (r, _, _) = roundtrip(&format!(
            "ss://{ui}@example.com:8388#SS"));
        assert_eq!(g(&r, "method"), "aes-256-gcm");
        // SS2022 plain userinfo.
        let (r, _, _) = roundtrip(
            "ss://2022-blake3-aes-256-gcm:dGVzdC1rZXktbWF0ZXJpYWw=@example.com:8388#SS22");
        assert_eq!(g(&r, "method"), "2022-blake3-aes-256-gcm");
        // Legacy whole-base64.
        let legacy = b64url_encode(
            "chacha20-ietf-poly1305:test-pass-123@example.net:8388")
            .replace('-', "+").replace('_', "/");
        let (r, _, _) = roundtrip(&format!("ss://{legacy}#Legacy"));
        assert_eq!(g(&r, "server"), "example.net");
        roundtrip("socks://user1:test-pass-123@proxy.example.com:1080#SOCKS");
        roundtrip("socks5://proxy.example.com:1080#SOCKS5");
        roundtrip("http://user1:test-pass-123@proxy.example.com:8080#HTTP");
        roundtrip("https://proxy.example.com:8443?sni=proxy.example.com#HTTPS");
    }

    #[test]
    fn hy2_tuic_anytls_roundtrip() {
        let (r, _, _) = roundtrip(
            "hysteria2://test-pass-123@example.com:443?sni=example.com&obfs=salamander&obfs-password=obfs-pass-456&upmbps=50&downmbps=100#HY2");
        assert_eq!(g(&r, "obfs"), "salamander");
        roundtrip("hy2://test-pass-123@example.com:443?insecure=1#HY2i");
        let (r, _, _) = roundtrip(&format!(
            "tuic://{UUID}:test-pass-123@example.com:443?sni=example.com&congestion_control=bbr&udp_relay_mode=quic&alpn=h3&reduce_rtt=1#TUIC"));
        assert_eq!(g(&r, "congestion_control"), "bbr");
        roundtrip("anytls://test-pass-123@example.com:443?sni=example.com&insecure=1#AT");
    }

    #[test]
    fn skipped_with_reasons_never_echo_secrets() {
        for (link, needle) in [
            (format!("vless://{UUID}@example.com:443?security=tls&type=kcp#X"),
             "kcp"),
            ("ss://aes-256-gcm:test-pass-123@example.com:8388?plugin=v2ray-plugin#P".into(),
             "plugin"),
            ("hysteria2://test-pass-123@example.com:443,8443#H".into(),
             "port"),
            (format!("vless://{UUID}@example.com:443?security=reality&type=tcp#R"),
             "public key"),
            ("unknownproto://test-pass-123@example.com:443#U".into(),
             "unsupported"),
        ] {
            let (records, skipped) = parse_share_links_text(&link);
            assert!(records.is_empty(), "{link} should skip");
            assert_eq!(skipped.len(), 1, "{link}: {skipped:?}");
            let reason = skipped[0].get("reason")
                .map(|v| v.as_str()).unwrap_or("");
            assert!(reason.to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase()),
                    "{link} reason {reason:?} should mention {needle}");
            assert!(!reason.contains("test-pass-123"),
                    "secret echoed: {reason}");
        }
    }

    #[test]
    fn multi_link_base64_and_dedupe() {
        let a = format!("vless://{UUID}@example.com:443?security=tls&sni=example.com&type=tcp#A");
        let b = "trojan://test-pass-123@example.org:443?sni=example.org#B".to_string();
        let text = format!("{a}\n{b}\n{a}\n");
        let (records, skipped) = parse_import_text(&text).unwrap();
        assert_eq!(records.len(), 2, "{records:?}");
        assert_eq!(skipped.len(), 1, "exact duplicate reported");
        // Base64 subscription body.
        let body = b64url_encode(&format!("{a}\n{b}"))
            .replace('-', "+").replace('_', "/");
        let (records, _) = parse_import_text(&body).unwrap();
        assert_eq!(records.len(), 2);
    }

    #[test]
    fn xray_config_fixture() {
        let cfg = format!(r#"{{
          "outbounds": [
            {{"tag":"proxy","protocol":"vless","settings":{{"vnext":[
              {{"address":"example.com","port":443,"users":[
                {{"id":"{UUID}","flow":"xtls-rprx-vision","encryption":"none"}}]}}]}},
             "streamSettings":{{"network":"tcp","security":"reality",
               "realitySettings":{{"serverName":"www.microsoft.com","fingerprint":"chrome","publicKey":"{PBK}","shortId":"ab12"}}}}}},
            {{"tag":"ss-out","protocol":"shadowsocks","settings":{{"servers":[
              {{"address":"example.org","port":8388,"method":"aes-256-gcm","password":"test-pass-123"}}]}}}},
            {{"tag":"direct","protocol":"freedom"}},
            {{"tag":"block","protocol":"blackhole"}},
            {{"tag":"xh","protocol":"vless","settings":{{"vnext":[
              {{"address":"example.net","port":443,"users":[{{"id":"{UUID}"}}]}}]}},
             "streamSettings":{{"network":"xhttp","security":"tls"}}}}
          ],
          "routing": {{"balancers":[{{"tag":"bal","selector":["proxy"]}}],
                       "rules":[]}}
        }}"#);
        let (records, skipped) = parse_import_text(&cfg).unwrap();
        let types: Vec<&str> = records.iter()
            .map(|r| g(r, "type")).collect();
        assert!(types.contains(&"vless"), "{types:?}");
        assert!(types.contains(&"shadowsocks"), "{types:?}");
        assert!(types.contains(&"direct"), "freedom -> direct: {types:?}");
        let reasons: Vec<String> = skipped.iter().map(|s| format!(
            "{}: {}", g(s, "name"), g(s, "reason"))).collect();
        let joined = reasons.join(" | ");
        assert!(joined.contains("blackhole"), "{joined}");
        // xhttp imports now (Xray helper), it is not skipped.
        assert!(records.iter().any(|r|
            g(r, "transport") == "xhttp"), "{records:?}");
        assert!(joined.contains("routing"), "{joined}");
        assert!(joined.contains("balancer"), "{joined}");
        assert!(!joined.contains("test-pass-123"), "secret echoed");
    }

    #[test]
    fn singbox_config_fixture() {
        let cfg = format!(r#"{{
          "outbounds": [
            {{"type":"hysteria2","tag":"hy2","server":"example.com","server_port":443,
              "password":"test-pass-123","obfs":{{"type":"salamander","password":"obfs-pass-456"}},
              "tls":{{"enabled":true,"server_name":"example.com","alpn":["h3"]}}}},
            {{"type":"tuic","tag":"tuic","server":"example.org","server_port":443,
              "uuid":"{UUID}","password":"test-pass-123","congestion_control":"bbr",
              "tls":{{"enabled":true,"server_name":"example.org","alpn":["h3"]}}}},
            {{"type":"selector","tag":"sel","outbounds":["hy2"]}},
            {{"type":"dns","tag":"dns-out"}}
          ]
        }}"#);
        let (records, skipped) = parse_import_text(&cfg).unwrap();
        let types: Vec<&str> = records.iter()
            .map(|r| g(r, "type")).collect();
        assert!(types.contains(&"hysteria2"), "{types:?}");
        assert!(types.contains(&"tuic"), "{types:?}");
        let joined = skipped.iter().map(|s| format!(
            "{}: {}", g(s, "name"), g(s, "reason")))
            .collect::<Vec<_>>().join(" | ");
        assert!(joined.contains("selector"), "{joined}");
        assert!(joined.contains("dns"), "{joined}");
    }

    const ENC: &str =
        "mlkem768x25519plus.native.0rtt.g8ODLDXWUOCRIkaHqpMzxl9R45ednoPjOefE1zNOIiQ";

    #[test]
    fn vless_encryption_link_roundtrip() {
        let (r, _, out) = roundtrip(&format!(
            "vless://{UUID}@example.com:443?encryption={ENC}&security=tls&sni=example.com&type=tcp#ENC"));
        assert_eq!(g(&r, "encryption"), ENC);
        assert!(out.contains(&format!("encryption={ENC}")),
                "encryption verbatim in export: {out}");
        // Reality + encryption + vision shape.
        let (r, _, _) = roundtrip(&format!(
            "vless://{UUID}@example.com:443?encryption={ENC}&flow=xtls-rprx-vision&security=reality&sni=www.microsoft.com&fp=chrome&pbk={PBK}&sid=ab12&type=tcp#ENC-R"));
        assert_eq!(g(&r, "encryption"), ENC);
    }

    #[test]
    fn xhttp_link_roundtrip() {
        let extra = "%7B%22xPaddingBytes%22%3A%22100-1000%22%7D";
        let (r, r2, out) = roundtrip(&format!(
            "vless://{UUID}@example.com:443?encryption={ENC}&security=tls&sni=example.com&type=xhttp&path=%2Fxh&host=cdn.example.com&mode=stream-up&extra={extra}#XH"));
        assert_eq!(g(&r, "transport"), "xhttp");
        assert_eq!(g(&r, "path"), "/xh");
        assert_eq!(g(&r, "host"), "cdn.example.com");
        assert_eq!(g(&r, "encryption"), ENC);
        let mode = |x: &J| x.get("extra")
            .and_then(|e| e.get("mode"))
            .map(|v| v.as_str().to_string()).unwrap_or_default();
        assert_eq!(mode(&r), "stream-up");
        assert_eq!(mode(&r2), "stream-up", "mode roundtrips: {out}");
        let xextra = |x: &J| x.get("extra")
            .and_then(|e| e.get("extra"))
            .map(|v| v.as_str().to_string()).unwrap_or_default();
        assert!(xextra(&r).contains("xPaddingBytes"));
        assert!(xextra(&r2).contains("xPaddingBytes"),
                "extra roundtrips: {out}");
        // splithttp alias normalizes to xhttp.
        let r = parse_share_link(&format!(
            "vless://{UUID}@example.com:443?security=tls&type=splithttp&path=%2Fsp#SP"))
            .unwrap();
        assert_eq!(g(&r, "transport"), "xhttp");
        // vmess/trojan xhttp too.
        roundtrip(&format!(
            "vmess://{UUID}@example.com:443?security=tls&type=xhttp&path=%2Fxh&mode=packet-up#VMXH"));
        roundtrip(
            "trojan://test-pass-123@example.com:443?security=tls&type=xhttp&path=%2Fxh#TRXH");
    }

    #[test]
    fn xray_json_encryption_and_xhttp_import() {
        // Flat settings (new Xray) + encryption + xhttpSettings
        // remainder preserved; vnext shape also accepted.
        let cfg = format!(r#"{{
          "outbounds": [
            {{"tag":"enc-flat","protocol":"vless",
              "settings":{{"address":"example.com","port":443,
                "id":"{UUID}","encryption":"{ENC}"}},
              "streamSettings":{{"network":"xhttp","security":"tls",
                "tlsSettings":{{"serverName":"example.com",
                  "pinnedPeerCertSha256":"{}",
                  "verifyPeerCertByName":"example.com"}},
                "xhttpSettings":{{"host":"cdn.example.com",
                  "path":"/xh","mode":"stream-up",
                  "xPaddingBytes":"100-1000"}}}}}},
            {{"tag":"enc-vnext","protocol":"vless",
              "settings":{{"vnext":[{{"address":"example.org",
                "port":8443,"users":[{{"id":"{UUID}",
                "encryption":"{ENC}"}}]}}]}},
              "streamSettings":{{"network":"tcp","security":"none"}}}}
          ]}}"#, "a".repeat(64));
        let (records, skipped) = parse_import_text(&cfg).unwrap();
        assert_eq!(records.len(), 2, "{records:?} skipped {skipped:?}");
        assert!(records.iter().all(|r| g(r, "encryption") == ENC));
        let xh = records.iter()
            .find(|r| g(r, "transport") == "xhttp").unwrap();
        assert_eq!(g(xh, "path"), "/xh");
        assert_eq!(g(xh, "host"), "cdn.example.com");
        assert_eq!(g(xh, "pin_sha256"), "a".repeat(64));
        let extra = xh.get("extra").unwrap();
        assert_eq!(extra.get("mode").unwrap().as_str(), "stream-up");
        assert_eq!(extra.get("vcn").unwrap().as_str(), "example.com");
        assert!(extra.get("extra").unwrap().as_str()
            .contains("xPaddingBytes"));
    }
}
