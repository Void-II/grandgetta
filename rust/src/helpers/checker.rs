//! Checker: link parsing, subscription decoding, TCP/TLS/WS probes.
//! Split out of helpers.rs; behavior unchanged.
use super::*;

// ---------- checker (parse_link / decode_subscription / probes) ----------
#[derive(Clone, Debug)]
pub struct LinkInfo {
    pub kind: String, pub host: String, pub port: u16, pub name: String,
    pub sni: Option<String>, pub user: Option<String>, pub password: Option<String>,
    pub query: BTreeMap<String, String>,
}
pub fn parse_link(link: &str) -> Option<LinkInfo> {
    let link = link.trim();
    let (kind, rest0) = link.split_once("://")?;
    let kind = kind.to_lowercase();
    // Classic VMess link: vmess://base64(JSON{add,port,id,ps,net,tls,...})
    // It has no @host:port part, so the generic URL parse below can never
    // see it. New-style vmess://uuid@host:port?... falls through.
    if kind == "vmess" && !rest0.contains('@') {
        let raw = rest0.split('#').next().unwrap_or("").trim();
        let json = b64_decode(raw).and_then(|b| String::from_utf8(b).ok())?;
        let v = parse_json(&json).ok()?;
        let host = v.get("add").map(|x| x.as_str()).unwrap_or("").trim().to_string();
        let port = match v.get("port") {
            Some(J::Num(n)) if *n >= 1.0 && *n <= 65535.0 => *n as u16,
            Some(J::Str(s)) => s.trim().parse::<u16>().ok()?,
            _ => return None,
        };
        if host.is_empty() { return None; }
        let mut query = BTreeMap::new();
        let put = |q: &mut BTreeMap<String, String>, key: &str, val: &str| {
            if !val.is_empty() { q.insert(key.to_string(), val.to_string()); }
        };
        put(&mut query, "type", v.get("net").map(|x| x.as_str()).unwrap_or("tcp"));
        put(&mut query, "security", v.get("tls").map(|x| x.as_str()).unwrap_or(""));
        put(&mut query, "sni", v.get("sni").map(|x| x.as_str()).unwrap_or(""));
        put(&mut query, "host", v.get("host").map(|x| x.as_str()).unwrap_or(""));
        put(&mut query, "path", v.get("path").map(|x| x.as_str()).unwrap_or(""));
        put(&mut query, "scy", v.get("scy").map(|x| x.as_str()).unwrap_or("auto"));
        if let Some(aid) = v.get("aid") {
            let aid = match aid { J::Num(n) => format!("{}", *n as i64), J::Str(s) => s.clone(), _ => String::new() };
            put(&mut query, "alterId", &aid);
        }
        let name = v.get("ps").map(|x| x.as_str()).unwrap_or("").trim().to_string();
        return Some(LinkInfo {
            name: if name.is_empty() { format!("vmess-{host}:{port}") } else { name },
            sni: query.get("sni").or_else(|| query.get("host")).cloned(),
            kind, host, port,
            user: Some(v.get("id").map(|x| x.as_str()).unwrap_or("").to_string()),
            password: None, query,
        });
    }
    let (rest1, name) = match rest0.split_once('#') {
        Some((r, frag)) => (r, url_decode(frag)), None => (rest0, String::new()),
    };
    let (rest, query) = match rest1.split_once('?') {
        Some((r, q)) => {
            let mut m = BTreeMap::new();
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') { m.insert(url_decode(k), url_decode(v)); }
            }
            (r, m)
        }
        None => (rest1, BTreeMap::new()),
    };
    let (mut user, mut password) = (None, None);
    let hostport = if let Some((cred_raw, hp)) = rest.rsplit_once('@') {
        let cred = url_decode(cred_raw);
        if kind == "ss" {
            let decoded = b64_decode(&cred).and_then(|b| String::from_utf8(b).ok());
            match decoded {
                Some(d) if d.contains(':') => { let (u, p) = d.split_once(':').unwrap();
                    user = Some(u.to_string()); password = Some(p.to_string()); }
                Some(d) => user = Some(d),
                None => { let (u, p) = cred.split_once(':').map(|(a, b)| (a, Some(b.to_string())))
                        .unwrap_or((cred.as_str(), None));
                    user = Some(u.to_string()); password = p; }
            }
        } else if matches!(kind.as_str(), "trojan" | "anytls" | "hysteria2" | "hy2") {
            // The whole userinfo IS the password; splitting on ':' would
            // truncate passwords containing a (percent-encoded) colon.
            user = Some(cred);
        } else if let Some((u, p)) = cred.split_once(':') {
            user = Some(u.to_string()); password = Some(p.to_string());
        } else { user = Some(cred); }
        hp
    } else { rest };
    let hostport = hostport.split('/').next().unwrap_or("");
    // [2001:db8::1]:443 and host:443 both parse; a missing/invalid/zero
    // port is unparseable instead of silently becoming something else.
    let (host, port) = parse_host_port(hostport, 0)?;
    if host.is_empty() || port == 0 || host.chars().any(|c| c.is_whitespace()) { return None; }
    let host = url_decode(&host);
    Some(LinkInfo {
        name: if name.is_empty() { format!("{kind}-{host}:{port}") } else { name },
        sni: query.get("sni").or_else(|| query.get("host")).cloned(),
        kind, host, port, user, password, query,
    })
}
pub fn decode_subscription(text: &str) -> Vec<String> {
    let lines: Vec<String> = text.lines().map(|l| l.trim().to_string())
        .filter(|l| l.contains("://")).collect();
    if !lines.is_empty() { return lines; }
    b64_decode(text.trim()).map(|b| String::from_utf8_lossy(&b).lines()
        .map(|l| l.trim().to_string()).filter(|l| l.contains("://")).collect())
        .unwrap_or_default()
}
fn result(name: &str, ok: bool, detail: &str, ms: Option<u128>) -> J {
    result_status(name, if ok { "ok" } else { "fail" }, detail, ms)
}
/// status: ok (verified) | fail (verified broken) | unverified (could not
/// prove either way — never reported as ok; that was a false positive).
fn result_status(name: &str, status: &str, detail: &str, ms: Option<u128>) -> J {
    obj(vec![("name", J::s(name)), ("ok", J::Bool(status == "ok")),
             ("status", J::s(status)), ("verified", J::Bool(status != "unverified")),
             ("detail", J::s(detail)),
             ("ms", ms.map(|m| J::Num(m as f64)).unwrap_or(J::Null))])
}
pub(crate) fn tcp_probe(host: &str, port: u16, timeout: Duration) -> (bool, String, u128) {
    let t0 = Instant::now();
    let addr = host_port(host, port).to_socket_addrs().ok().and_then(|mut a| a.next());
    match addr {
        Some(a) => match TcpStream::connect_timeout(&a, timeout) {
            Ok(_) => (true, "tcp open".into(), t0.elapsed().as_millis()),
            Err(e) => (false, format!("tcp fail: {e}"), t0.elapsed().as_millis()),
        },
        None => (false, "dns fail".into(), t0.elapsed().as_millis()),
    }
}
/// TLS handshake via system openssl (std has no TLS). Honest if missing.
fn tls_probe(host: &str, port: u16, sni: &str, timeout: Duration) -> (bool, String, u128) {
    let t0 = Instant::now();
    if !which("openssl") {
        return (false, "tls check needs openssl binary (not found); tcp only".into(), t0.elapsed().as_millis());
    }
    let secs = timeout.as_secs().max(1).to_string();
    let out = std::process::Command::new("timeout").args([&secs, "openssl", "s_client",
            "-connect", &host_port(host, port), "-servername", sni, "-brief"])
        .stdin(std::process::Stdio::null()).output();
    match out {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            // "CONNECTED"/"depth=" appear even when the handshake then
            // fails (wrong SNI, alert, reset) — counting them was a false
            // positive. Require a completed handshake and no alert/error.
            // Certificate *verification* is not required: Reality presents
            // the borrowed site's real cert, which verifies for that SNI,
            // while self-signed Trojan/Hysteria certs legitimately do not.
            let handshake_done = text.contains("CONNECTION ESTABLISHED")
                || text.contains("Protocol version: TLS")
                || text.contains("Protocol  : TLS");
            let handshake_failed = text.contains("handshake failure")
                || text.contains("alert") && text.contains("SSL routines")
                || text.contains("no protocols available")
                || text.contains("wrong version number")
                || text.contains("connection reset") || text.contains("Connection reset");
            let ok = o.status.success() && handshake_done && !handshake_failed;
            (ok, format!("tls sni={sni}{}", if ok { "" } else { " handshake failed" }), t0.elapsed().as_millis())
        }
        Err(e) => (false, format!("tls fail: {e}"), t0.elapsed().as_millis()),
    }
}
pub enum WsProbe { Verified(String), TlsOkWsUnverified(String), Failed(String) }
/// WS upgrade inside a real TLS session via system openssl (std has no
/// TLS client). States are honest: Verified = 101 seen inside TLS;
/// TlsOkWsUnverified = TLS handshake completed but no 101 could be
/// confirmed (never reported as broken, never as ok); Failed = TLS
/// itself failed.
pub fn ws_tls_probe(host: &str, port: u16, sni: &str, host_hdr: &str, path: &str, timeout: Duration) -> WsProbe {
    if !which("openssl") {
        return WsProbe::TlsOkWsUnverified(
            "tls ws check needs openssl binary (not found); WS-over-TLS unverified".into());
    }
    let secs = timeout.as_secs().max(1).to_string();
    let key = b64(&rand_bytes(16));
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n");
    let child = std::process::Command::new("timeout")
        .args([&secs, "openssl", "s_client", "-connect", &host_port(host, port),
               "-servername", sni, "-quiet"])
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped()).spawn();
    let mut child = match child { Ok(c) => c, Err(e) => return WsProbe::Failed(format!("tls ws fail: {e}")) };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(req.as_bytes());
        // keep stdin open briefly via drop after write; s_client reads EOF
        // as close_notify, so give the server a moment by sleeping in a
        // thread is unnecessary: response arrives before EOF handling on
        // real WS endpoints, and timeout bounds the whole probe.
        drop(stdin);
    }
    match child.wait_with_output() {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout),
                               String::from_utf8_lossy(&o.stderr));
            if text.contains(" 101") || text.contains("101 Switching") {
                WsProbe::Verified(format!("tls sni={sni}; ws upgrade 101 inside TLS"))
            } else if text.contains("Verify return code") || text.contains("SSL-Session")
                || text.contains("Protocol") && text.contains("TLS") {
                WsProbe::TlsOkWsUnverified(format!(
                    "tls sni={sni} handshake ok but WS upgrade not confirmed (no 101 seen); test in the client"))
            } else {
                WsProbe::Failed(format!("tls sni={sni} handshake failed"))
            }
        }
        Err(e) => WsProbe::Failed(format!("tls ws fail: {e}")),
    }
}
/// GG-07: errors/logs must never carry subscription URLs, tokens or
/// UUIDs. Show scheme + host only; path/query/userinfo are secrets.
pub fn redact_url(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let host = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host = host.rsplit('@').next().unwrap_or(host);
            format!("{scheme}://{host}/<redacted>")
        }
        None => "<redacted>".to_string(),
    }
}
pub fn check_link(link: &str, timeout: Duration) -> J {
    let info = match parse_link(link) {
        Some(i) => i,
        None => return result("unparseable-link", false, "unparseable link (redacted)", None),
    };
    if matches!(info.kind.as_str(), "hysteria2" | "hy2" | "tuic" | "wireguard" | "wg") {
        // UDP/QUIC cannot be proven with a plain socket probe. DNS
        // resolving used to be reported as OK even for a dead server —
        // now it is honestly "unverified", never ok.
        let resolves = host_port(&info.host, info.port).to_socket_addrs()
            .map(|mut a| a.next().is_some()).unwrap_or(false);
        if !resolves { return result(&info.name, false, "dns fail", None); }
        return result_status(&info.name, "unverified",
            "UDP protocol — DNS resolves but the server was NOT verified; test in the client (a dead/filtered UDP port looks exactly like this)", None);
    }
    let (ok, detail, ms) = tcp_probe(&info.host, info.port, timeout);
    if !ok { return result(&info.name, false, &detail, Some(ms)); }
    if info.query.get("type").map(|s| s.as_str()) == Some("ws") {
        // Real WebSocket upgrade handshake, not just an open TCP port:
        // a filtered/dead WS path must not read as OK. TLS configs are
        // probed *inside* TLS (openssl s_client) — sending plaintext
        // HTTP to a TLS/CDN endpoint used to mark healthy configs dead.
        // Honest limit: a 101 proves the WS endpoint accepts upgrades;
        // it does not prove the UUID/password authenticates or that
        // traffic flows — only a real client connection proves that.
        let path = info.query.get("path").cloned().unwrap_or_else(|| "/".into());
        let host_hdr = info.query.get("host").cloned().unwrap_or_else(|| info.host.clone());
        let sec = info.query.get("security").map(|s| s.as_str()).unwrap_or("");
        let tls = matches!(sec, "tls" | "reality") || info.sni.is_some() && info.port == 443;
        let t0 = Instant::now();
        if tls {
            let sni = info.sni.clone().unwrap_or_else(|| host_hdr.clone());
            return match ws_tls_probe(&info.host, info.port, &sni, &host_hdr, &path, timeout) {
                WsProbe::Verified(d) => result(&info.name, true,
                    &format!("{detail}; {d} (endpoint accepts WS upgrade; auth/traffic not proven)"),
                    Some(t0.elapsed().as_millis())),
                WsProbe::TlsOkWsUnverified(d) => result_status(&info.name, "unverified",
                    &format!("{detail}; {d}"), Some(t0.elapsed().as_millis())),
                WsProbe::Failed(e) => result(&info.name, false,
                    &format!("{detail}; {e}"), Some(t0.elapsed().as_millis())),
            };
        }
        let run = || -> Result<String, String> {
            let mut s = connect(&info.host, info.port, timeout).map_err(|e| e.to_string())?;
            let key = b64(&rand_bytes(16));
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host_hdr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n").as_bytes()).map_err(|e| e.to_string())?;
            let mut buf = [0u8; 512];
            let n = s.read(&mut buf).map_err(|e| e.to_string())?;
            let head = String::from_utf8_lossy(&buf[..n]).into_owned();
            if head.contains(" 101") { Ok("ws upgrade 101 (endpoint accepts WS upgrade; auth/traffic not proven)".into()) }
            else { Err(format!("ws upgrade refused: {}", head.lines().next().unwrap_or("no response"))) }
        };
        return match run() {
            Ok(d) => result(&info.name, true, &format!("{detail}; {d}"), Some(t0.elapsed().as_millis())),
            Err(e) => result(&info.name, false, &format!("{detail}; {e}"), Some(t0.elapsed().as_millis())),
        };
    }
    let sec = info.query.get("security").map(|s| s.as_str());
    if matches!(info.kind.as_str(), "vless" | "trojan" | "vmess" | "anytls" | "https")
        && (info.sni.is_some() || matches!(sec, Some("reality") | Some("tls"))) {
        let sni = info.sni.clone().unwrap_or_else(|| info.host.clone());
        let (ok2, detail2, ms2) = tls_probe(&info.host, info.port, &sni, timeout);
        return result(&info.name, ok2, &format!("{detail}; {detail2}"), Some(ms2));
    }
    // GG-50: a direct TCP connect proves only that the port accepts
    // TCP — not that credentials authenticate or tunnel traffic
    // flows. Report unverified, never ok.
    result_status(&info.name, "unverified",
        &format!("{detail} (TCP only; auth/traffic NOT verified — test in the client)"),
        Some(ms))
}
pub(crate) fn connect(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let addr = host_port(host, port).to_socket_addrs()
        .map_err(std::io::Error::other)?
        .next().ok_or_else(|| std::io::Error::other("dns"))?;
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?; s.set_write_timeout(Some(timeout))?;
    Ok(s)
}
/// host:port[:user:pass] and [ipv6]:port[:user:pass] proxy specs.
pub(crate) fn parse_proxy_spec(spec: &str) -> Option<(String, u16, Option<String>, String)> {
    if spec.starts_with('[') {
        let close = spec.find(']')?;
        let host = spec[1..close].to_string();
        let tail = spec[close + 1..].strip_prefix(':')?;
        let mut it = tail.splitn(3, ':');
        let port: u16 = it.next()?.parse().ok()?;
        if host.is_empty() || port == 0 { return None; }
        let user = it.next().map(|s| s.to_string());
        let pass = it.next().unwrap_or("").to_string();
        return Some((host, port, user, pass));
    }
    let mut it = spec.splitn(4, ':');
    let host = it.next()?.to_string();
    let port: u16 = it.next()?.parse().ok()?;
    if host.is_empty() || port == 0 { return None; }
    let user = it.next().map(|s| s.to_string());
    let pass = it.next().unwrap_or("").to_string();
    Some((host, port, user, pass))
}
pub fn socks5_check(spec: &str, timeout: Duration) -> J {
    let Some((host, port, user, pass)) = parse_proxy_spec(spec) else {
        return result("socks5", false, "bad spec host:port[:user:pass] or [ipv6]:port[:user:pass]", None);
    };
    let (host, user, pass) = (host.as_str(), user.as_deref(), pass.as_str());
    let t0 = Instant::now(); let name = format!("socks5 {host}:{port}");
    let run = || -> Result<String, String> {
        let mut s = connect(host, port, timeout).map_err(|e| e.to_string())?;
        s.write_all(if user.is_some() { b"\x05\x02\x00\x02" } else { b"\x05\x01\x00" }).map_err(|e| e.to_string())?;
        let mut h = [0u8; 2]; s.read_exact(&mut h).map_err(|e| e.to_string())?;
        if h[0] != 5 || h[1] == 0xff { return Err("no acceptable auth method".into()); }
        if h[1] == 2 {
            let (u, p) = (user.unwrap_or("").as_bytes(), pass.as_bytes());
            let mut req = vec![1u8, u.len() as u8]; req.extend_from_slice(u);
            req.push(p.len() as u8); req.extend_from_slice(p);
            s.write_all(&req).map_err(|e| e.to_string())?;
            let mut r = [0u8; 2]; s.read_exact(&mut r).map_err(|e| e.to_string())?;
            if r[1] != 0 { return Err("auth rejected".into()); }
        }
        let target = b"example.com";
        let mut req = vec![5u8, 1, 0, 3, target.len() as u8];
        req.extend_from_slice(target); req.extend_from_slice(&80u16.to_be_bytes());
        s.write_all(&req).map_err(|e| e.to_string())?;
        let mut head = [0u8; 4]; s.read_exact(&mut head).map_err(|e| e.to_string())?;
        if head[1] != 0 { return Err(format!("connect reply code {}", head[1])); }
        Ok("auth+CONNECT example.com:80 ok".into())
    };
    match run() { Ok(d) => result(&name, true, &d, Some(t0.elapsed().as_millis())),
                  Err(e) => result(&name, false, &format!("fail: {e}"), None) }
}
pub fn http_proxy_check(spec: &str, timeout: Duration) -> J {
    let Some((host, port, user, pass)) = parse_proxy_spec(spec) else {
        return result("http-proxy", false, "bad spec host:port[:user:pass] or [ipv6]:port[:user:pass]", None);
    };
    let host = host.as_str();
    let auth = match &user {
        Some(u) => format!("Proxy-Authorization: Basic {}\r\n", b64(format!("{u}:{pass}").as_bytes())),
        None => String::new(),
    };
    let t0 = Instant::now(); let name = format!("http-proxy {host}:{port}");
    match connect(host, port, timeout) {
        Ok(mut s) => {
            let _ = s.write_all(format!("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n{auth}Connection: close\r\n\r\n").as_bytes());
            let mut buf = [0u8; 256]; let n = s.read(&mut buf).unwrap_or(0);
            let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
            let first = resp.lines().next().unwrap_or("empty reply").to_string();
            result(&name, first.contains(" 200"), &first, Some(t0.elapsed().as_millis()))
        }
        Err(e) => result(&name, false, &format!("fail: {e}"), None),
    }
}
pub fn dns_udp_check(server: &str, port: u16, timeout: Duration) -> J {
    let t0 = Instant::now(); let name = format!("dns-udp {server}:{port}");
    let mut packet: Vec<u8> = vec![0x47, 0x41, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for p in "example.com".split('.') { packet.push(p.len() as u8); packet.extend_from_slice(p.as_bytes()); }
    packet.extend_from_slice(&[0, 0, 1, 0, 1]);
    let run = || -> std::io::Result<usize> {
        let s = UdpSocket::bind("0.0.0.0:0")?;
        s.set_read_timeout(Some(timeout))?;
        let addr = host_port(server, port).to_socket_addrs()
            .map_err(std::io::Error::other)?
            .next().ok_or_else(|| std::io::Error::other("dns"))?;
        s.send_to(&packet, addr)?;
        let mut buf = [0u8; 2048]; let (n, _) = s.recv_from(&mut buf)?;
        if n < 8 { return Ok(0); }
        Ok(u16::from_be_bytes([buf[6], buf[7]]) as usize)
    };
    match run() {
        Ok(answers) => result(&name, answers > 0, &format!("example.com -> {answers} answer(s)"), Some(t0.elapsed().as_millis())),
        Err(e) => result(&name, false, &format!("fail: {e}"), None),
    }
}
const HTTP_GET_MAX: usize = 8 * 1024 * 1024;
/// GG-56: chunk sizes are BYTE counts. Decoding on &str and slicing
/// by byte size panics when a chunk boundary splits a multibyte
/// UTF-8 character (and from_utf8_lossy first corrupts the bytes).
/// Decode bytes, convert to text only after reassembly.
pub(crate) fn decode_chunked_bytes(body: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut rest = body;
    loop {
        let pos = rest.windows(2).position(|w| w == b"\r\n")?;
        let size_line = std::str::from_utf8(&rest[..pos]).ok()?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        let tail = &rest[pos + 2..];
        if size == 0 { return Some(out); }
        if tail.len() < size + 2 { return None; }
        out.extend_from_slice(&tail[..size]);
        if out.len() > HTTP_GET_MAX { return None; }
        if &tail[size..size + 2] != b"\r\n" { return None; }
        rest = &tail[size + 2..];
    }
}
/// Plain-HTTP GET (https via curl if present). Returns body text.
/// Handles IPv6 hosts, chunked bodies, non-200 status and a hard size
/// cap — a subscription URL must never stream unbounded data into RAM.
pub fn http_get(url: &str, timeout: Duration) -> Result<String, String> {
    if url.starts_with("https://") {
        if !which("curl") { return Err("https fetch needs curl (not found)".into()); }
        let secs = timeout.as_secs().max(1).to_string();
        let out = std::process::Command::new("curl")
            .args(["-fsSL", "--max-time", &secs, "--max-filesize", &HTTP_GET_MAX.to_string(),
                   "-A", "gak-checker", url])
            .output().map_err(|e| e.to_string())?;
        if !out.status.success() { return Err(format!("curl failed for {}", redact_url(url))); }
        if out.stdout.len() > HTTP_GET_MAX { return Err("response too large".into()); }
        return Ok(String::from_utf8_lossy(&out.stdout).into_owned());
    }
    let rest = url.strip_prefix("http://").ok_or("only http/https")?;
    let (hostport, path) = match rest.split_once('/') {
        Some((h, p)) => (h, format!("/{p}")), None => (rest, "/".into()) };
    let (host, port) = parse_host_port(hostport, 80).ok_or("bad host:port in URL")?;
    let mut s = connect(&host, port, timeout).map_err(|e| e.to_string())?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nUser-Agent: gak-checker\r\nConnection: close\r\n\r\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    loop {
        let n = s.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 { break; }
        raw.extend_from_slice(&buf[..n]);
        if raw.len() > HTTP_GET_MAX + 65536 { return Err("response too large".into()); }
    }
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")
        .ok_or("bad HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let body = &raw[split + 4..];
    let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    if !(200..300).contains(&status) { return Err(format!("HTTP {status} for {}", redact_url(url))); }
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        let decoded = decode_chunked_bytes(body).ok_or_else(|| "bad chunked body".to_string())?;
        return Ok(String::from_utf8_lossy(&decoded).into_owned());
    }
    if body.len() > HTTP_GET_MAX { return Err("response too large".into()); }
    Ok(String::from_utf8_lossy(body).into_owned())
}
/// Collect config links from every input style, unlimited:
/// repeated --link, repeated --sub-file, repeated --sub URL, --stdin.
/// Inputs accumulate; none replaces another.
pub fn collect_links(args: &[String], timeout: Duration) -> Result<Vec<String>, String> {
    let mut links: Vec<String> = Vec::new();
    for l in args_all(args, "--link") { links.extend(decode_subscription(l)); }
    for f in args_all(args, "--sub-file") {
        let t = std::fs::read_to_string(f).map_err(|e| format!("sub-file {f}: {e}"))?;
        links.extend(decode_subscription(&t));
    }
    for url in args_all(args, "--sub") {
        let body = http_get(url, timeout).map_err(|e| format!("sub fetch {}: {e}", redact_url(url)))?;
        links.extend(decode_subscription(&body));
    }
    if has(args, "--stdin") {
        let mut t = String::new();
        std::io::stdin().read_to_string(&mut t).map_err(|e| e.to_string())?;
        links.extend(decode_subscription(&t));
    }
    Ok(links)
}
pub fn checker_run(args: &[String]) -> i32 {
    let timeout = match parse_timeout(args) {
        Ok(t) => t, Err(e) => { eprintln!("checker: {e}"); return 2; }
    };
    // Unlimited inputs: every --link/--sub-file/--sub accumulates.
    let links = match collect_links(args, timeout) {
        Ok(l) => l, Err(e) => { eprintln!("checker: {e}"); return 2; }
    };
    let mut results: Vec<J> = links.iter().map(|l| check_link(l, timeout)).collect();
    for spec in args_all(args, "--mtproto") {
        // host:port[:secret] or [ipv6]:port[:secret]
        if let Some((host, port, secret, _)) = parse_proxy_spec(spec) {
            let sni = secret.as_deref().filter(|s| s.starts_with("ee")).and_then(|sec| {
                let hex = &sec[34.min(sec.len())..];
                (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2*i..2*i+2], 16).ok())
                    .collect::<Option<Vec<_>>>().and_then(|b| String::from_utf8(b).ok())
            });
            match &sni {
                Some(s) => {
                    let (ok, detail, ms) = tls_probe(&host, port, s, timeout);
                    results.push(result(&format!("mtproto {}", host_port(&host, port)), ok, &detail, Some(ms)));
                }
                None => {
                    // GG-50: TCP open alone does not prove MTProto works.
                    let (ok, detail, ms) = tcp_probe(&host, port, timeout);
                    if ok {
                        results.push(result_status(&format!("mtproto {}", host_port(&host, port)),
                            "unverified", &format!("{detail} (TCP only; MTProto NOT verified)"), Some(ms)));
                    } else {
                        results.push(result(&format!("mtproto {}", host_port(&host, port)), false, &detail, Some(ms)));
                    }
                }
            }
        } else {
            results.push(result("mtproto", false, "bad spec host:port[:secret]", None));
        }
    }
    for spec in args_all(args, "--socks") { results.push(socks5_check(spec, timeout)); }
    for spec in args_all(args, "--http-proxy") { results.push(http_proxy_check(spec, timeout)); }
    for dns in args_all(args, "--dns") {
        match parse_host_port(dns, 53) {
            Some((h, p)) if p != 0 => results.push(dns_udp_check(&h, p, timeout)),
            _ => results.push(result("dns-udp", false, "bad spec host[:port]", None)),
        }
    }
    for url in args_all(args, "--doh") {
        let t0 = Instant::now();
        let sep = if url.contains('?') { "&" } else { "?" };
        match http_get(&format!("{url}{sep}name=example.com&type=A"), timeout)
            .and_then(|b| parse_json(&b)) {
            Ok(d) => { let n = d.get("Answer").map(|a| a.as_arr().len()).unwrap_or(0);
                results.push(result(&format!("doh {}", redact_url(url)), n > 0,
                    &format!("example.com -> {n} answer(s)"), Some(t0.elapsed().as_millis()))); }
            Err(e) => results.push(result(&format!("doh {}", redact_url(url)), false, &format!("fail: {e}"), None)),
        }
    }
    for host in args_all(args, "--dot") {
        let (ok, detail, ms) = tls_probe(host, 853, host, timeout);
        results.push(result(&format!("dot {host}:853"), ok, &detail, Some(ms)));
    }
    if has(args, "--self") {
        for (label, port) in [("reality 443", 443), ("xhttp 8443", 8443), ("tor-us 8444", 8444),
                              ("mtproto 8446", 8446), ("trojan 2053", 2053), ("ss2022 8388", 8388),
                              ("socks5 1080", 1080), ("http-proxy 2081", 2081), ("dns 5353", 5353)] {
            let (ok, detail, ms) = tcp_probe("127.0.0.1", port, Duration::from_secs(2));
            let optional = label != "reality 443";
            // An optional service that is off is "unverified", not OK:
            // reporting it ok hid real outages in --self output.
            let status = if ok { "ok" } else if optional { "unverified" } else { "fail" };
            results.push(result_status(label, status,
                &format!("{}{}", if ok { detail } else { "not listening (off?)".into() },
                         if !ok && optional { " [optional]" } else { "" }), Some(ms)));
        }
        match http_get("https://api.ipify.org", timeout) {
            Ok(ip) => results.push(result("exit ip", true, ip.trim(), None)),
            Err(e) => results.push(result("exit ip", false, &format!("fail: {e}"), None)),
        }
    }
    if results.is_empty() {
        eprintln!("usage: grandgetta checker --sub URL|--sub-file F|--link L|--socks H:P:U:P|--http-proxy ..|--dns H|--doh URL|--dot H|--self [--json] [--quiet]");
        return 2;
    }
    let failed = results.iter().filter(|r| r.get("status").map(|v| v.as_str()) == Some("fail")).count();
    let unverified = results.iter().filter(|r| r.get("status").map(|v| v.as_str()) == Some("unverified")).count();
    let ok_count = results.len() - failed - unverified;
    if has(args, "--json") {
        println!("{}", obj(vec![("results", J::Arr(results)),
            ("ok", J::Num(ok_count as f64)), ("failed", J::Num(failed as f64)),
            ("unverified", J::Num(unverified as f64))]).render());
    } else {
        let total = results.len();
        for r in &results {
            let status = r.get("status").map(|v| v.as_str()).unwrap_or("fail");
            if has(args, "--quiet") && status == "ok" { continue; }
            let ms = match r.get("ms") { Some(J::Num(n)) => format!(" {n}ms"), _ => String::new() };
            let label = match status { "ok" => "OK  ", "unverified" => "UNVERIFIED", _ => "FAIL" };
            println!("{} {}{} — {}", label,
                     r.get("name").unwrap().as_str(), ms, r.get("detail").unwrap().as_str());
        }
        println!("---- {ok_count}/{total} ok, {failed} failed, {unverified} unverified");
    }
    // Exit: failures count; unverified alone exits 3 (not proven, not
    // proven-broken). Cap at 125: 256 failures would wrap to exit 0.
    if failed > 0 { failed.min(125) as i32 } else if unverified > 0 { 3 } else { 0 }
}


#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn chunked_multibyte_split_across_chunks_no_panic() {
        // GG-56: chunk sizes are byte counts; a 2-byte char split
        // across chunks must reassemble, not panic on slicing.
        let ch = "\u{06cc}"; // 2 bytes in UTF-8
        let bytes = ch.as_bytes();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"1\r\n"); raw.push(bytes[0]);
        raw.extend_from_slice(b"\r\n1\r\n"); raw.push(bytes[1]);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        let decoded = decode_chunked_bytes(&raw).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), ch);
        // Malformed chunking is an error, never a panic.
        assert!(decode_chunked_bytes(b"zz\r\nx\r\n0\r\n\r\n").is_none());
        assert!(decode_chunked_bytes(b"5\r\nab").is_none());
    }
}
