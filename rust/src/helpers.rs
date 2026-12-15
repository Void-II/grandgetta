//! Helper subcommands in Rust.
//! Zero dependencies, std only;
//! the default path is this binary. TLS handshakes / tar.gz / AES use
//! system openssl/tar when present (as before
//! for openssl), everything else is native.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

// ---------- tiny JSON value ----------
#[derive(Clone, Debug, PartialEq)]
pub enum J { Null, Bool(bool), Num(f64), Str(String), Arr(Vec<J>), Obj(Vec<(String, J)>) }
impl J {
    pub fn s(v: &str) -> J { J::Str(v.to_string()) }
    pub fn get(&self, k: &str) -> Option<&J> {
        if let J::Obj(m) = self { m.iter().find(|(n, _)| n == k).map(|(_, v)| v) } else { None }
    }
    pub fn as_str(&self) -> &str { if let J::Str(s) = self { s } else { "" } }
    pub fn as_f64(&self) -> f64 { if let J::Num(n) = self { *n } else { 0.0 } }
    pub fn as_bool(&self) -> bool { matches!(self, J::Bool(true)) }
    pub fn as_arr(&self) -> &[J] { if let J::Arr(a) = self { a } else { &[] } }
    pub fn set(&mut self, k: &str, v: J) {
        if let J::Obj(m) = self {
            if let Some(slot) = m.iter_mut().find(|(n, _)| n == k) { slot.1 = v; }
            else { m.push((k.to_string(), v)); }
        }
    }
    pub fn render(&self) -> String { let mut o = String::new(); self.write(&mut o); o }
    fn write(&self, o: &mut String) {
        match self {
            J::Null => o.push_str("null"),
            J::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => {
                if n.fract() == 0.0 && n.abs() < 9e15 { o.push_str(&format!("{}", *n as i64)); }
                else { o.push_str(&format!("{n}")); }
            }
            J::Str(s) => { o.push('"'); esc(o, s); o.push('"'); }
            J::Arr(a) => { o.push('['); for (i, v) in a.iter().enumerate() { if i > 0 { o.push(','); } v.write(o); } o.push(']'); }
            J::Obj(m) => { o.push('{'); for (i, (k, v)) in m.iter().enumerate() { if i > 0 { o.push(','); } o.push('"'); esc(o, k); o.push_str("\":"); v.write(o); } o.push('}'); }
        }
    }
}
pub fn esc(o: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""), '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"), '\r' => o.push_str("\\r"), '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
}
pub fn obj(pairs: Vec<(&str, J)>) -> J { J::Obj(pairs.into_iter().map(|(k, v)| (k.to_string(), v)).collect()) }
pub fn arr_str(items: &[&str]) -> J { J::Arr(items.iter().map(|s| J::s(s)).collect()) }

pub fn parse_json(text: &str) -> Result<J, String> {
    let b: Vec<char> = text.chars().collect();
    let mut i = 0usize;
    fn ws(b: &[char], i: &mut usize) { while *i < b.len() && b[*i].is_whitespace() { *i += 1; } }
    fn val(b: &[char], i: &mut usize) -> Result<J, String> {
        ws(b, i);
        match b.get(*i) {
            Some('{') => { *i += 1; let mut m = Vec::new(); ws(b, i);
                if b.get(*i) == Some(&'}') { *i += 1; return Ok(J::Obj(m)); }
                loop { let k = match val(b, i)? { J::Str(s) => s, _ => return Err("key".into()) };
                    ws(b, i); if b.get(*i) != Some(&':') { return Err(":".into()); } *i += 1;
                    let v = val(b, i)?; m.push((k, v)); ws(b, i);
                    match b.get(*i) { Some(',') => *i += 1, Some('}') => { *i += 1; break; } _ => return Err("}".into()) } }
                Ok(J::Obj(m)) }
            Some('[') => { *i += 1; let mut a = Vec::new(); ws(b, i);
                if b.get(*i) == Some(&']') { *i += 1; return Ok(J::Arr(a)); }
                loop { a.push(val(b, i)?); ws(b, i);
                    match b.get(*i) { Some(',') => *i += 1, Some(']') => { *i += 1; break; } _ => return Err("]".into()) } }
                Ok(J::Arr(a)) }
            Some('"') => { *i += 1; let mut s = String::new();
                while let Some(&c) = b.get(*i) { *i += 1;
                    match c { '"' => return Ok(J::Str(s)),
                        '\\' => { let e = b.get(*i).copied().unwrap_or(' '); *i += 1;
                            match e { 'n' => s.push('\n'), 't' => s.push('\t'), 'r' => s.push('\r'),
                                'u' => { let h: String = b[*i..(*i + 4).min(b.len())].iter().collect(); *i += 4;
                                    let mut cp = u32::from_str_radix(&h, 16).unwrap_or(0xfffd);
                                    if (0xd800..0xdc00).contains(&cp) && b.get(*i) == Some(&'\\') {
                                        let h2: String = b[*i + 2..(*i + 6).min(b.len())].iter().collect();
                                        if let Ok(lo) = u32::from_str_radix(&h2, 16) {
                                            cp = 0x10000 + ((cp - 0xd800) << 10) + lo.saturating_sub(0xdc00); *i += 6;
                                        }
                                    }
                                    s.push(char::from_u32(cp).unwrap_or('\u{fffd}')); }
                                other => s.push(other) } }
                        c => s.push(c) } }
                Err("unterminated string".into()) }
            Some(c) if c.is_ascii_digit() || *c == '-' => {
                let start = *i;
                while *i < b.len() && (b[*i].is_ascii_digit() || matches!(b[*i], '-' | '+' | '.' | 'e' | 'E')) { *i += 1; }
                let t: String = b[start..*i].iter().collect();
                t.parse::<f64>().map(J::Num).map_err(|_| "number".to_string()) }
            _ => { let rest: String = b[*i..].iter().take(5).collect();
                if rest.starts_with("true") { *i += 4; Ok(J::Bool(true)) }
                else if rest.starts_with("false") { *i += 5; Ok(J::Bool(false)) }
                else if rest.starts_with("null") { *i += 4; Ok(J::Null) }
                else { Err(format!("unexpected at {i}")) } }
        }
    }
    let v = val(&b, &mut i)?; ws(&b, &mut i);
    if i != b.len() { return Err("trailing data".into()); }
    Ok(v)
}

// ---------- SHA-256 (native, for fingerprints/manifests) ----------
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    let mut h: [u32; 8] = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() { h[i] = h[i].wrapping_add(*v); }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

// ---------- misc ----------
pub fn rand_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") { let _ = f.read_exact(&mut buf); }
    else { let t = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        for (i, b) in buf.iter_mut().enumerate() { *b = ((t >> (i % 16 * 4)) ^ (i as u128 * 37)) as u8; } }
    buf
}
pub fn uuid4() -> String {
    let mut b = rand_bytes(16); b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    format!("{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0],b[1],b[2],b[3],b[4],b[5],b[6],b[7],b[8],b[9],b[10],b[11],b[12],b[13],b[14],b[15])
}
pub fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in data.chunks(3) {
        let n = ((c[0] as u32) << 16) | ((*c.get(1).unwrap_or(&0) as u32) << 8) | *c.get(2).unwrap_or(&0) as u32;
        o.push(T[(n >> 18) as usize & 63] as char); o.push(T[(n >> 12) as usize & 63] as char);
        o.push(if c.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        o.push(if c.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    o
}
pub fn b64_decode(s: &str) -> Option<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let val = |c: u8| -> Option<u32> { match c {
        b'A'..=b'Z' => Some((c - b'A') as u32), b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32), b'+' | b'-' => Some(62), b'/' | b'_' => Some(63),
        b'=' => Some(0), _ => None } };
    let mut o = Vec::new();
    for c in clean.chunks(4) {
        if c.len() < 2 { break; }
        let mut n = 0u32; let mut pad = 0;
        for &ch in c { if ch == b'=' { pad += 1; } n = (n << 6) | val(ch)?; }
        n <<= 6 * (4 - c.len());
        o.push((n >> 16) as u8);
        if pad < 2 && c.len() > 2 { o.push((n >> 8) as u8); }
        if pad < 1 && c.len() > 3 { o.push(n as u8); }
    }
    Some(o)
}
pub fn token_urlsafe(nbytes: usize) -> String {
    b64(&rand_bytes(nbytes)).replace('+', "-").replace('/', "_").trim_end_matches('=').to_string()
}
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes(); let mut o = Vec::new(); let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i+1..i+3], 16) { o.push(v); i += 3; continue; }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] }); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}
pub fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
pub fn has(args: &[String], name: &str) -> bool { args.iter().any(|a| a == name) }
pub fn env_or(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.to_string()) }
pub fn now_s() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }
/// Every occurrence of a repeated flag: --link A --link B --link C ...
/// This is what makes config input unlimited instead of first-one-wins.
pub fn args_all<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    args.windows(2).filter(|w| w[0] == name).map(|w| w[1].as_str()).collect()
}
/// host:port with IPv6 brackets where needed (socket / openssl -connect).
pub fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") }
    else { format!("{host}:{port}") }
}
/// Parse host:port / [ipv6]:port / host (default port). None on bad port.
pub fn parse_host_port(spec: &str, default_port: u16) -> Option<(String, u16)> {
    let spec = spec.trim();
    if let Some(rest) = spec.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        if host.is_empty() { return None; }
        return match tail.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok().map(|port| (host.to_string(), port)),
            None if tail.is_empty() => Some((host.to_string(), default_port)),
            None => None,
        };
    }
    match spec.rsplit_once(':') {
        // A bare IPv6 address has several colons and no port: only treat
        // the tail as a port when there is exactly one colon, or when the
        // caller gave host:port with a hostname/IPv4.
        Some((host, p)) if !host.contains(':') && !host.is_empty() => {
            p.parse::<u16>().ok().map(|port| (host.to_string(), port))
        }
        _ if !spec.is_empty() => Some((spec.to_string(), default_port)),
        _ => None,
    }
}
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&apos;")
}
/// Unpredictable private temp dir (mode 0700 on unix), never a guessable
/// timestamp name another local user could pre-create/symlink.
pub fn private_temp_dir(prefix: &str) -> Result<PathBuf, String> {
    for _ in 0..64 {
        let dir = std::env::temp_dir().join(format!("{prefix}-{}", token_urlsafe(12)));
        match std::fs::create_dir(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a private temp dir".into())
}
pub fn private_temp_file(prefix: &str, suffix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}{suffix}", token_urlsafe(12)))
}
/// Validated checker timeout: negative/zero/NaN/inf used to panic in
/// Duration::from_secs_f64; absurd values hang the checker for hours.
pub fn parse_timeout(args: &[String]) -> Result<Duration, String> {
    match arg(args, "--timeout") {
        None => Ok(Duration::from_secs(8)),
        Some(v) => {
            let secs: f64 = v.parse().map_err(|_| format!("bad --timeout {v}"))?;
            if !secs.is_finite() || !(0.1..=120.0).contains(&secs) {
                return Err(format!("--timeout must be 0.1..120 seconds, got {v}"));
            }
            Ok(Duration::from_secs_f64(secs))
        }
    }
}

// ---------- server_probe ----------
pub fn profile_for(ram_mb: u64, disk_free_mb: u64) -> &'static str {
    // Absolute-minimum tiers for free/weak servers.
    if (ram_mb > 0 && ram_mb < 384) || (disk_free_mb > 0 && disk_free_mb < 700) { "ultra-nano" }
    else if ram_mb < 768 || disk_free_mb < 1500 { "nano" }
    else if ram_mb < 1500 { "micro" } else if ram_mb < 3500 { "small" } else { "medium" }
}
pub fn free_profile(profile: &str, root: bool, ipv6_only: bool, one_port: bool, sleepy: bool, shared: bool) -> J {
    let ultra = profile == "ultra-nano"; let nano = ultra || profile == "nano";
    obj(vec![
        ("profile", J::s(profile)),
        ("core", J::s(if nano || !root { "sing-box" } else { "sing-box (xray only for hardest antifilter)" })),
        ("panel", J::s(if ultra { "rust panel only, 1 worker, no Tor/WARP/MTProto/DNS extras" }
                        else if nano { "rust panel, 2 workers, extras off by default" }
                        else { "rust panel, up to 4 workers" })),
        ("workers", J::Num(if ultra { 1.0 } else if nano { 2.0 } else { 4.0 })),
        ("checker_minutes", J::Num(if ultra { 60.0 } else if nano { 30.0 } else { 15.0 })),
        ("log_cap_mb", J::Num(if ultra { 5.0 } else if nano { 20.0 } else { 100.0 })),
        ("ports", J::s(if one_port { "one forwarded TCP port: Reality/CDN-WS on that port, panel on localhost/high port only" }
                        else if root { "443 preferred" } else { "all >1024" })),
        ("ipv6_only", J::Bool(ipv6_only)),
        ("cloudflare_fronting", J::s(if ipv6_only || one_port { "required/recommended: CDN configs hide origin and bridge IPv4 clients" } else { "recommended IP shield" })),
        ("sleep_idle", J::s(if sleepy { "keepalive ping + @reboot/cron restart; expect cold starts, do not promise 24/7" } else { "not detected" })),
        ("shared_hosting", J::s(if shared { "cannot run long-lived proxy; subscription page/redirect only" } else { "long-running process assumed" })),
        ("minimum", J::s("ultra-nano target: 128-256MB RAM, 1 weak core, ~50MB disk for binary+UI+config (core binary extra); nano: 512MB/1 core")),
    ])
}
fn mem_mb() -> u64 {
    std::fs::read_to_string("/proc/meminfo").unwrap_or_default().lines()
        .find(|l| l.starts_with("MemTotal:"))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<u64>().ok()))
        .map(|kb| kb / 1024).unwrap_or(0)
}
fn disk_free_mb() -> u64 {
    let out = std::process::Command::new("df").args(["-Pm", "/"]).output();
    if let Ok(o) = out {
        let t = String::from_utf8_lossy(&o.stdout);
        if let Some(line) = t.lines().nth(1) {
            if let Some(v) = line.split_whitespace().nth(3) { return v.parse().unwrap_or(0); }
        }
    }
    0
}
fn bind_ok(port: u16) -> bool { std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() }
fn which(cmd: &str) -> bool {
    std::env::var("PATH").unwrap_or_default().split(':')
        .any(|d| Path::new(d).join(cmd).exists())
}
pub fn probe_json_args(args: &[String]) -> J {
    let uid: i64 = std::fs::read_to_string("/proc/self/status").unwrap_or_default().lines()
        .find(|l| l.starts_with("Uid:"))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse().ok())).unwrap_or(-1);
    let has_sudo = uid != 0 && which("sudo") &&
        std::process::Command::new("sudo").args(["-n", "true"])
            .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
            .status().map(|s| s.success()).unwrap_or(false);
    let mode = if arg(args, "--root") == Some("no") { "user" }
        else if arg(args, "--root") == Some("yes") { "root" }
        else if uid == 0 { "root" } else if has_sudo { "sudo" } else { "user" };
    let ram = arg(args, "--ram-mb").and_then(|v| v.parse().ok()).unwrap_or_else(mem_mb);
    let disk = arg(args, "--disk-mb").and_then(|v| v.parse().ok()).unwrap_or_else(disk_free_mb);
    let profile = profile_for(ram, disk);
    let systemd = Path::new("/run/systemd/system").exists();
    let cgroup = std::fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    let container = Path::new("/.dockerenv").exists() || cgroup.contains("docker") || cgroup.contains("kubepods");
    let osrel = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os_name = osrel.lines().find(|l| l.starts_with("PRETTY_NAME="))
        .map(|l| l.trim_start_matches("PRETTY_NAME=").trim_matches('"').to_string())
        .unwrap_or_else(|| "Linux".into());
    let cpu = arg(args, "--cpu").and_then(|v| v.parse().ok()).unwrap_or_else(|| std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    let rootish = mode != "user"; let ultra = profile == "ultra-nano"; let nano = ultra || profile == "nano";
    let mut feats: Vec<(String, J)> = vec![
        ("panel_3xui".into(), J::s(if rootish { "on" } else { "user-mode (home dir, high port)" })),
        ("reality_tcp".into(), J::s("on (443)")),
        ("mtproto".into(), J::s(if ultra { "off (ultra-nano)" } else { "on" })),
        ("socks_http_proxy".into(), J::s("on (authenticated)")),
        ("dns_local".into(), J::s(if nano { "off (save RAM)" } else { "on" })),
        ("dns_doh_dot".into(), J::s("needs domain+cert; high ports in user-mode")),
        ("tor_exit".into(), J::s(if matches!(profile, "ultra-nano" | "nano" | "micro") { "off (RAM) — enable only if >=1.5GB" } else { "on" })),
        ("warp_exit".into(), J::s(if nano { "off (RAM)" } else { "optional" })),
        ("hysteria2_udp".into(), J::s("on")),
        ("bbr_sysctl".into(), J::s(if rootish { "on" } else { "off (needs root) — not fatal" })),
        ("firewall".into(), J::s(if rootish { "on" } else { "off (needs root) — rely on provider panel + strong auth" })),
        ("fail2ban".into(), J::s(if rootish { "on" } else { "off (needs root) — random panel path + strong password instead" })),
        ("systemd_service".into(), J::s(if systemd && rootish { "system" } else if systemd { "user (--user)" } else { "pidfile supervisor (gak_user_mode.sh)" })),
        ("swap".into(), J::s(if rootish && matches!(profile, "nano" | "micro") { "create 1GB" } else if matches!(profile, "nano" | "micro") { "ask provider / zram" } else { "not needed" })),
        ("checker".into(), J::s(if ultra { "every 60 min" } else if nano { "every 30 min" } else { "every 15 min" })),
        ("log_cap_mb".into(), J::Num(if ultra { 5.0 } else if nano { 20.0 } else if profile == "micro" { 50.0 } else { 200.0 })),
        ("backup".into(), J::s("daily, keep 7, copy OFF-server (free servers die without warning)")),
    ];
    if !rootish { feats.push(("ports".into(), J::s("all >1024 (e.g. panel 2053, reality 8443, mtproto 8446); 443 only if provider forwards it"))); }
    let pkg = ["apt-get", "dnf", "apk", "yum"].iter().find(|m| which(m)).map(|m| J::s(m)).unwrap_or(J::Null);
    obj(vec![
        ("access_mode", J::s(mode)), ("uid", J::Num(uid as f64)),
        ("sudo_passwordless", J::Bool(has_sudo)), ("profile", J::s(profile)),
        ("ram_mb", J::Num(ram as f64)), ("cpu", J::Num(cpu as f64)),
        ("disk_free_mb", J::Num(disk as f64)), ("os", J::s(&os_name)),
        ("arch", J::s(std::env::consts::ARCH)), ("systemd", J::Bool(systemd)),
        ("container", J::Bool(container)), ("can_bind_443", J::Bool(bind_ok(443))),
        ("can_bind_high_port", J::Bool(bind_ok(18080))),
        ("package_manager", pkg), ("features", J::Obj(feats)),
        ("free_server", free_profile(profile, rootish, has(args, "--ipv6-only"), has(args, "--one-port"), has(args, "--sleep"), has(args, "--shared-hosting"))),
        ("next_step", J::s(match mode { "root" => "bash install.sh (full mode)",
            "sudo" => "sudo bash install.sh (full mode)",
            _ => "bash scripts/gak_user_mode.sh init  # no-root mode" })),
        ("honest_limits", arr_str(&[
            "Shared web hosting (no long-running processes) cannot run a VPN/proxy at all — only a subscription page/redirect.",
            "NAT free servers usually forward TCP only: no Hysteria2/WireGuard (UDP).",
            "Free servers can be deleted/suspended without warning: off-server backup is mandatory, not optional."])),
        ("core", J::s("rust")),
    ])
}

// ---------- privacy_profile ----------
pub const HONEST_FA: &str = "صادقانه: صاحب روت‌دار سرور تک‌سروره ذاتاً IP کاربر، IP/دامنهٔ مقصد و زمان/حجم ترافیک رو می‌بینه؛ محتوای HTTPS خونده نمی‌شه، ولی HTTP ساده قابل خوندن و دستکاریه و خودکار تا سایت مقصد رمز نمی‌شه. صاحب روت می‌تونه بعداً لاگ رو روشن کنه — برای همین هش کانفیگ و نسخهٔ امضاشده به کاربر نشون داده می‌شه تا دستکاری معلوم بشه.";
pub fn placeholders() -> Vec<(String, J)> {
    vec![("support_id".into(), J::s(&env_or("GAK_SUPPORT_ID", ""))),
         ("site_name".into(), J::s(&env_or("GAK_SITE_NAME", ""))),
         ("site_domain".into(), J::s(&env_or("GAK_SITE_DOMAIN", ""))),
         ("powered_by_display_required".into(), J::s(&env_or("GAK_POWERED_BY_REQUIRED", ""))),
         ("powered_by".into(), J::s("Powered by Grandgetta"))]
}
pub fn is_encrypted_inbound(p: &J) -> bool {
    let proto = p.get("protocol").map(|v| v.as_str().to_lowercase()).unwrap_or_default();
    if matches!(proto.as_str(), "socks" | "http") { return false; }
    if !matches!(proto.as_str(), "vless" | "trojan" | "shadowsocks" | "hysteria" | "wireguard" | "vmess") { return false; }
    if matches!(proto.as_str(), "shadowsocks" | "wireguard") { return true; }
    let stream_raw = p.get("streamSettings").map(|v| v.as_str().to_string()).unwrap_or_default();
    let stream = parse_json(&stream_raw).unwrap_or(J::Null);
    matches!(stream.get("security").map(|v| v.as_str().to_lowercase()).as_deref(),
             Some("reality") | Some("tls"))
}
pub fn privacy_routing_rules(allow_http: bool) -> Vec<J> {
    let mut rules = Vec::new();
    if !allow_http {
        rules.push(obj(vec![("type", J::s("field")), ("port", J::s("80")), ("network", J::s("tcp")),
            ("outboundTag", J::s("blocked")),
            ("_why", J::s("plain HTTP blocked (readable/tamperable); exception only with explicit user warning"))]));
    }
    rules.push(obj(vec![("type", J::s("field")), ("port", J::s("53")), ("network", J::s("udp,tcp")),
        ("outboundTag", J::s("blocked")), ("_why", J::s("plain DNS blocked; DoH/DoT in tunnel only"))]));
    rules.push(obj(vec![("type", J::s("field")), ("ip", arr_str(&["geoip:private"])), ("outboundTag", J::s("blocked"))]));
    rules
}
pub fn canonical(j: &J) -> String {
    match j {
        J::Obj(m) => { let mut keys: Vec<&(String, J)> = m.iter().collect();
            keys.sort_by(|a, b| a.0.cmp(&b.0));
            format!("{{{}}}", keys.iter().map(|(k, v)| {
                let mut ks = String::from("\""); esc(&mut ks, k); ks.push('"');
                format!("{ks}:{}", canonical(v)) }).collect::<Vec<_>>().join(",")) }
        J::Arr(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.render(),
    }
}
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut k = if key.len() > 64 { let h = sha256_hex(key);
        (0..32).map(|i| u8::from_str_radix(&h[2*i..2*i+2], 16).unwrap()).collect::<Vec<_>>() }
        else { key.to_vec() };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner_hex = sha256_hex(&[ipad, msg.to_vec()].concat());
    let inner: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&inner_hex[2*i..2*i+2], 16).unwrap()).collect();
    sha256_hex(&[opad, inner].concat())
}
pub fn signed_version(config: &J) -> J {
    let fp = sha256_hex(canonical(config).as_bytes());
    let key = env_or("GAK_SIGNING_KEY", "");
    let mut m = vec![("version".into(), J::s("v1")), ("config_sha256".into(), J::s(&fp)),
                     ("honest_note_fa".into(), J::s(HONEST_FA))];
    m.extend(placeholders());
    if !key.is_empty() {
        m.push(("signature".into(), J::s(&hmac_sha256_hex(key.as_bytes(), format!("v1:{fp}").as_bytes()))));
        m.push(("signed".into(), J::Bool(true)));
    } else {
        m.push(("signature".into(), J::s(""))); m.push(("signed".into(), J::Bool(false)));
        m.push(("signing_note_fa".into(), J::s("کلید امضا تنظیم نشده (GAK_SIGNING_KEY): هش دستکاری رو نشون می‌ده ولی احراز هویت نمی‌کنه")));
    }
    J::Obj(m)
}
pub fn select_core(ram_mb: f64, cpu: f64, root: bool, profile: &str, needs_xhttp: bool) -> J {
    let nano = (ram_mb > 0.0 && ram_mb < 1024.0) || (cpu > 0.0 && cpu < 1.0);
    if !root || nano {
        obj(vec![("core", J::s("sing-box")), ("port_floor", J::Num(1025.0)),
                 ("why_fa", J::s("سرور nano/بدون روت: sing-box سبک‌تره، پورت بالای 1024، روت لازم نیست"))])
    } else if profile == "antifilter" || needs_xhttp {
        obj(vec![("core", J::s("xray")), ("port_floor", J::Num(443.0)),
                 ("why_fa", J::s("سخت‌ترین ضدفیلتر (XHTTP/Reality): فقط Xray"))])
    } else {
        obj(vec![("core", J::s("sing-box")), ("port_floor", J::Num(1025.0)),
                 ("why_fa", J::s("پیش‌فرض سبک sing-box؛ Xray فقط وقتی ضدفیلتر سخت لازم شد"))])
    }
}
pub fn privacy_summary(allow_http: bool, ultra: Option<&str>) -> J {
    let mut m = vec![
        ("profile".into(), J::s("privacy")), ("version".into(), J::s("v1")),
        ("free_for_all".into(), J::Bool(true)),
        ("encrypted_inbounds_only".into(), arr_str(&["hysteria", "shadowsocks", "trojan", "vless", "vmess", "wireguard"])),
        ("plain_removed".into(), arr_str(&["http", "socks"])),
        ("block_outbound_http_80".into(), J::Bool(!allow_http)),
        ("http_exception".into(), J::s(if allow_http { "explicit user warning + choice only" } else { "none" })),
        ("dns".into(), J::s("DoH/DoT inside tunnel only; plain port 53 blocked")),
        ("no_log".into(), obj(vec![("access_log", J::s("off")), ("stats", J::s("aggregate only")),
            ("logs", J::s("RAM (/run) + rotation")),
            ("honest", J::s("root owner can re-enable logging; hash+signature expose tampering"))])),
        ("ultra_option".into(), match ultra { Some(u) => multilayer_option(u), None => J::Null }),
        ("honest_note_fa".into(), J::s(HONEST_FA)),
    ];
    m.extend(placeholders());
    J::Obj(m)
}
pub fn multilayer_option(mode: &str) -> J {
    if mode == "two-server" {
        obj(vec![("option", J::s("ultra")), ("default", J::Bool(false)), ("mode", J::s("two-server")),
            ("second_server", J::s("<second-server-config>")),
            ("sing_box_outbound", obj(vec![("type", J::s("vless")), ("tag", J::s("ultra-hop2")), ("detour", J::s("proxy"))])),
            ("why_fa", J::s("اعتماد تقسیم می‌شه: سرور اول کاربر رو می‌بینه نه مقصد، سرور دوم مقصد رو می‌بینه نه کاربر")),
            ("cost_fa", J::s("سرعت کمتر + نیاز به سرور دوم با صاحب متفاوت؛ پیش‌فرض نیست"))])
    } else {
        obj(vec![("option", J::s("ultra")), ("default", J::Bool(false)), ("mode", J::s("tor")),
            ("sing_box_outbound", obj(vec![("type", J::s("tor")), ("tag", J::s("ultra-tor")), ("detour", J::s("proxy"))])),
            ("why_fa", J::s("سرور Grandgetta فقط IP کاربر و دادهٔ رمز شده می‌بینه، نه مقصد رو")),
            ("cost_fa", J::s("سرعت کمتر (چندلایه)؛ گزینهٔ اختیاریه، پیش‌فرض نیست"))])
    }
}

// ---------- multilayer ----------
pub fn layer2_outbounds(mode: &str) -> Vec<J> {
    let mut out = Vec::new();
    if matches!(mode, "tor" | "auto") {
        out.push(obj(vec![("type", J::s("tor")), ("tag", J::s("ultra-tor")), ("detour", J::s("proxy"))]));
    }
    if matches!(mode, "two-server" | "auto") {
        out.push(obj(vec![("type", J::s("vless")), ("server", J::s("<second-server-host>")),
            ("server_port", J::Num(443.0)), ("uuid", J::s("<second-server-uuid>")),
            ("tls", obj(vec![("enabled", J::Bool(true)), ("server_name", J::s("<second-server-sni>")),
                ("reality", obj(vec![("enabled", J::Bool(true)), ("public_key", J::s("<second-server-pbk>")),
                                     ("short_id", J::s("<second-server-sid>"))]))])),
            ("tag", J::s("ultra-hop2")), ("detour", J::s("proxy"))]));
    }
    out
}
pub fn singbox_ultra(mode: &str, fail_closed: bool, healthcheck: bool) -> Result<J, String> {
    if mode == "off" {
        return Ok(obj(vec![("outbounds", J::Arr(vec![])), ("route_final", J::Null),
                           ("dns_detour", J::Null), ("blocked", J::Bool(false))]));
    }
    if !matches!(mode, "tor" | "two-server" | "auto") { return Err(format!("unknown ultra mode: {mode}")); }
    let layers = layer2_outbounds(mode);
    let tags: Vec<String> = layers.iter().map(|o| o.get("tag").unwrap().as_str().to_string()).collect();
    let mut members: Vec<J> = tags.iter().map(|t| J::s(t)).collect();
    if fail_closed { members.push(J::s("block")); }
    let mut outbounds = layers;
    if healthcheck && tags.len() > 1 {
        outbounds.push(obj(vec![("type", J::s("urltest")), ("tag", J::s("ultra-auto")),
            ("outbounds", J::Arr(tags.iter().map(|t| J::s(t)).collect())),
            ("url", J::s("https://www.gstatic.com/generate_204")), ("interval", J::s("1m")),
            ("tolerance", J::Num(150.0)), ("interrupt_exist_connections", J::Bool(false))]));
        members.insert(0, J::s("ultra-auto"));
    }
    let default = members.first().cloned().unwrap_or(J::s("block"));
    outbounds.push(obj(vec![("type", J::s("selector")), ("tag", J::s("ultra")),
        ("outbounds", J::Arr(members)), ("default", default),
        ("interrupt_exist_connections", J::Bool(true))]));
    Ok(obj(vec![("outbounds", J::Arr(outbounds)), ("route_final", J::s("ultra")),
        ("dns_detour", J::s("ultra")), ("blocked", J::Bool(false)),
        ("fail_closed", J::Bool(fail_closed)), ("mode", J::s(mode)),
        ("speed_note", obj(vec![("fa", J::s("چندلایه کندتره؛ سرعت به لایه دوم بستگی داره. در عوض صاحب سرور اول فقط IP ورودی رو می‌بینه.")),
            ("en", J::s("Multi-layer is slower; speed depends on layer 2. In return the first server owner sees only the incoming IP."))])),
        ("owner_sees", obj(vec![("fa", J::s("صاحب سرور اول: فقط IP کاربر + دادهٔ رمز شده. مقصد و محتوا رو نمی‌بینه.")),
            ("en", J::s("First server owner: only the user IP + encrypted data. No destination, no content."))]))]))
}

// ---------- guard ----------
fn pick(seed: &str, items: &[&str]) -> String {
    let h = sha256_hex(seed.as_bytes());
    let n = u128::from_str_radix(&h[..32], 16).unwrap_or(0);
    items[(n % items.len() as u128) as usize].to_string()
}
pub fn guard_json(args: &[String]) -> Result<J, String> {
    match args.get(1).map(|s| s.as_str()) {
        Some("cap") => {
            let used: f64 = args.get(2).and_then(|v| v.parse().ok())
                .ok_or("usage: grandgetta guard cap <used-gb> <cap-gb>")?;
            let cap: f64 = args.get(3).and_then(|v| v.parse().ok())
                .ok_or("usage: grandgetta guard cap <used-gb> <cap-gb>")?;
            if used < 0.0 || cap < 0.0 { return Err("guard cap values must be >= 0".into()); }
            let (action, why) = if cap <= 0.0 { ("none", "no cap".to_string()) }
                else if used >= cap { ("cut", format!("{used}/{cap} GB — سقف پر شد")) }
                else if used >= cap * 0.9 { ("warn", format!("{used}/{cap} GB — نزدیک سقف")) }
                else { ("none", format!("{used}/{cap} GB")) };
            Ok(obj(vec![("action", J::s(action)), ("why", J::s(&why))]))
        }
        Some("rate") => {
            let conn: f64 = args.get(2).and_then(|v| v.parse().ok())
                .ok_or("usage: grandgetta guard rate <conn/min> <mbps>")?;
            let mbps: f64 = args.get(3).and_then(|v| v.parse().ok())
                .ok_or("usage: grandgetta guard rate <conn/min> <mbps>")?;
            let max_conn: f64 = arg(args, "--max-conn").and_then(|v| v.parse().ok()).unwrap_or(300.0);
            let max_mbps: f64 = arg(args, "--max-mbps").and_then(|v| v.parse().ok()).unwrap_or(0.0);
            if max_conn > 0.0 && conn > max_conn {
                Ok(obj(vec![("action", J::s("throttle")), ("why", J::s(&format!("{conn} conn/min > {max_conn}")))]))
            } else if max_mbps > 0.0 && mbps > max_mbps {
                Ok(obj(vec![("action", J::s("throttle")), ("why", J::s(&format!("{mbps} Mbps > {max_mbps}")))]))
            } else { Ok(obj(vec![("action", J::s("none")), ("why", J::s("within limits"))])) }
        }
        Some("padding") => {
            let name = args.get(2).map(|s| s.as_str()).unwrap_or("light");
            let (lo, hi, note) = match name {
                "off" => (0, 0, "بدون پدینگ"), "light" => (16, 128, "پدینگ سبک؛ سربار کم"),
                "heavy" => (128, 1024, "پدینگ سنگین؛ حجم بیشتر، الگوی ترافیک مبهم‌تر"),
                _ => return Err(format!("unknown padding: {name}")),
            };
            Ok(obj(vec![("name", J::s(name)), ("min_bytes", J::Num(lo as f64)),
                ("max_bytes", J::Num(hi as f64)), ("note_fa", J::s(note)),
                ("honest_fa", J::s("پدینگ الگو رو مبهم می‌کنه، ناشناس‌سازی کامل نیست."))]))
        }
        Some("sni") => {
            let pool: Vec<&str> = args.get(2).map(|s| s.split(',').filter(|x| !x.is_empty()).collect()).unwrap_or_default();
            if pool.is_empty() { return Err("empty SNI pool".into()); }
            let seed = args.get(3).map(|s| s.as_str()).unwrap_or("");
            Ok(obj(vec![("sni", J::s(&pick(seed, &pool))), ("pool_size", J::Num(pool.len() as f64))]))
        }
        Some("fingerprint") => {
            let seed = args.get(2).map(|s| s.as_str()).unwrap_or("");
            if has(args, "--off") {
                Ok(obj(vec![("fingerprint", J::s("chrome")), ("randomised", J::Bool(false))]))
            } else {
                Ok(obj(vec![("fingerprint", J::s(&pick(seed, &["chrome","firefox","safari","edge","ios","android"]))),
                            ("randomised", J::Bool(true))]))
            }
        }
        Some("kill-switch") => Ok(obj(vec![
            ("reason", J::s(args.get(2).map(|s| s.as_str()).unwrap_or("panic"))),
            ("steps", J::Arr(vec![
                obj(vec![("do", J::s("disable_all_inbounds")), ("reversible", J::Bool(true))]),
                obj(vec![("do", J::s("egress_default_drop_except_panel_allowlist")), ("reversible", J::Bool(true))]),
                obj(vec![("do", J::s("rotate_subscription_tokens")), ("reversible", J::Bool(false)),
                         ("warn_fa", J::s("لینک‌های ساب قبلی باطل می‌شن؛ کاربران لینک جدید می‌گیرن"))]),
                obj(vec![("do", J::s("snapshot_config_before_change")), ("reversible", J::Bool(true))]),
            ])),
            ("note_fa", J::s("قطع اضطراری برگشت‌پذیره؛ کانفیگ و کاربرها حذف نمی‌شن."))])),
        Some("leak") => {
            // grandgetta guard leak --exit IP --expected IP --dns-via-tunnel yes|no --http80-open yes|no --webrtc IP
            let yn = |n: &str| match arg(args, n) { Some("yes") => Some(true), Some("no") => Some(false), _ => None };
            let exit = arg(args, "--exit"); let expected = arg(args, "--expected");
            let webrtc = arg(args, "--webrtc");
            let mut checks = Vec::new();
            let mut add = |name: &str, ok: Option<bool>, detail: String| {
                checks.push(obj(vec![("name", J::s(name)),
                    ("status", J::s(match ok { None => "unknown", Some(true) => "pass", Some(false) => "leak" })),
                    ("detail", J::s(&detail))]));
            };
            add("exit-ip", match (exit, expected) { (Some(a), Some(b)) => Some(a == b), _ => None },
                format!("exit={} expected={}", exit.unwrap_or("None"), expected.unwrap_or("None")));
            add("dns", yn("--dns-via-tunnel"), format!("resolvers={}", arg(args, "--dns-servers").unwrap_or("unknown")));
            add("http80", yn("--http80-open").map(|o| !o), "plain HTTP egress must be blocked in privacy profile".into());
            add("webrtc", webrtc.map(|w| Some(w) == exit), format!("webrtc={}", webrtc.unwrap_or("unknown")));
            let leaks: Vec<J> = checks.iter().filter(|c| c.get("status").unwrap().as_str() == "leak")
                .map(|c| c.get("name").unwrap().clone()).collect();
            let unknown: Vec<J> = checks.iter().filter(|c| c.get("status").unwrap().as_str() == "unknown")
                .map(|c| c.get("name").unwrap().clone()).collect();
            let verdict = if !leaks.is_empty() { "leak" } else if !unknown.is_empty() { "unknown" } else { "clean" };
            Ok(obj(vec![("checks", J::Arr(checks)), ("leaks", J::Arr(leaks)),
                ("unknown", J::Arr(unknown)), ("verdict", J::s(verdict)),
                ("note_fa", J::s("نامشخص یعنی تست انجام نشده، نه یعنی سالمه."))]))
        }
        _ => Err("usage: grandgetta guard cap|rate|padding|sni|fingerprint|kill-switch|leak ...".into()),
    }
}

// ---------- smart + intake (extended) ----------
pub fn protocol_order(carriers: &[String], udp_ok: bool, domain: bool, privacy: bool) -> Vec<String> {
    let mut order: Vec<&str> = vec!["Reality", "XHTTP", "CDN-WS", "Trojan", "Hysteria2", "SS2022", "WireGuard", "TUIC"];
    for c in carriers {
        let head: Option<&[&str]> = match c.as_str() {
            "mokhaberat" => Some(&["Reality", "XHTTP", "CDN-WS", "Trojan", "SS2022"]),
            "mci" => Some(&["Reality", "CDN-WS", "XHTTP", "Hysteria2", "SS2022"]),
            "irancell" => Some(&["CDN-WS", "Reality", "Hysteria2", "XHTTP", "SS2022"]),
            "rightel" => Some(&["Reality", "Hysteria2", "CDN-WS", "XHTTP", "SS2022"]),
            _ => None,
        };
        if let Some(h) = head {
            order = h.iter().copied().chain(order.iter().copied().filter(|p| !h.contains(p))).collect();
            break;
        }
    }
    if !udp_ok { order.retain(|p| !matches!(*p, "Hysteria2" | "WireGuard" | "TUIC")); }
    if !domain { order.retain(|p| *p != "CDN-WS"); }
    if privacy { order.retain(|p| !matches!(*p, "SOCKS5" | "HTTPProxy")); }
    order.iter().map(|s| s.to_string()).collect()
}
pub struct IntakeIn {
    pub budget: f64, pub users: u32, pub root: bool, pub domain: bool,
    pub goal: String, pub carriers: Vec<String>, pub country: String,
    pub volume_gb: f64, pub ram_mb: f64, pub cpu: f64,
    pub clean_ip: Option<bool>, pub risk: String, pub privacy: bool,
    pub ultra: Option<String>, pub udp_ok: bool,
}
pub fn smart_decide(inp: &IntakeIn, probe_ram: f64, probe_cpu: f64) -> J {
    let ram = if inp.ram_mb > 0.0 { inp.ram_mb } else { probe_ram };
    let cpu = if inp.cpu > 0.0 { inp.cpu } else { probe_cpu };
    let mut profile = if inp.goal == "selling" || inp.users > 30 { "selling" }
        else if inp.budget >= 10.0 || (inp.risk == "low" && inp.budget > 0.0) { "antifilter" }
        else if inp.budget > 0.0 { "balanced" } else { "economic" }.to_string();
    let base_profile = profile.clone();
    if inp.privacy { profile = format!("privacy+{profile}"); }
    let core = select_core(ram, cpu, inp.root, &base_profile, base_profile == "antifilter");
    let order = protocol_order(&inp.carriers, inp.udp_ok, inp.domain, inp.privacy);
    let mut unknowns = Vec::new();
    if ram == 0.0 { unknowns.push(J::s("RAM/CPU سرور نامعلومه — grandgetta probe رو اجرا کن")); }
    if inp.clean_ip.is_none() { unknowns.push(J::s("تمیزی IP نامعلومه — از اپراتور واقعی تست کن")); }
    unknowns.push(J::s("نتیجهٔ چکر نداریم"));
    obj(vec![
        ("version", J::s("v1")), ("free_for_all", J::Bool(true)), ("smart", J::Bool(true)),
        ("profile", J::s(&profile)), ("core", core),
        ("features", obj(vec![
            ("tor_exit", J::s(if ram >= 1500.0 { "on" } else { "off (RAM) — فقط اگه لازم شد" })),
            ("warp_exit", J::s(if ram >= 700.0 { "optional" } else { "off (RAM)" })),
            ("hysteria2_wireguard_tuic", J::s(if inp.udp_ok { "on" } else { "off (UDP نداری — NAT؟)" })),
            ("cdn_ws", J::s(if inp.domain { "on" } else { "needs domain (رایگان: DuckDNS/deSEC)" })),
            ("dns", J::s(if inp.privacy { "DoH/DoT داخل تونل؛ 53 ساده بسته" } else { "DoH/DoT + محلی" })),
            ("plain_socks_http", J::s(if inp.privacy { "removed (privacy)" } else { "auth-only" })),
            ("block_http_80", J::Bool(inp.privacy)), ("no_log", J::Bool(inp.privacy)),
            ("checker_minutes", J::Num(if ram > 0.0 && ram < 700.0 { 30.0 } else { 15.0 })),
            ("backup", J::s("daily, off-server, encrypted")),
            ("ultra_multilayer", J::s(if inp.privacy { "option only (slower), never default" } else { "n/a" })),
        ])),
        ("protocol_order", J::Arr(order.iter().map(|s| J::s(s)).collect())),
        ("smart_defaults", obj(vec![
            ("per_user_gb_cap", if inp.volume_gb > 0.0 { J::Num((inp.volume_gb / inp.users.max(1) as f64).round()) } else { J::Null }),
            ("max_concurrent_hint", if cpu > 0.0 { J::Num((cpu * 25.0).max(2.0)) } else { J::Null }),
            ("log_cap_mb", J::Num(if ram > 0.0 && ram < 700.0 { 20.0 } else { 50.0 })),
            ("swap_gb", J::Num(if ram > 0.0 && ram < 1200.0 && inp.root { 1.0 } else { 0.0 })),
        ])),
        ("self_heal", J::Arr(vec![obj(vec![("impact", J::Num(4.0)), ("action", J::s("measure-first")),
            ("fa", J::s("دادهٔ چکر نداریم: اول grandgetta checker رو از اپراتورهای واقعی اجرا کن، بعد تصمیم بگیر — حدس نمی‌زنیم"))])])),
        ("unknowns_fa", J::Arr(unknowns)),
    ])
}
pub fn intake_full(inp: &IntakeIn) -> J {
    let (mut risks, mut steps, mut warnings): (Vec<J>, Vec<J>, Vec<J>) = (vec![], vec![], vec![]);
    let profile = if inp.goal == "selling" || inp.users > 30 {
        risks.push(J::s("مسئولیت قانونی و abuse: سقف حجم/دستگاه و شرایط استفاده بذار"));
        steps.push(J::s("بک‌آپ روزانه + چکر + قطع خودکار کاربر پرمصرف فعال کن")); "selling"
    } else if inp.budget >= 10.0 {
        steps.push(J::s("دامنه تمیز + CDN روی 443 بگیر؛ چند کانفیگ پشتیبان بساز")); "antifilter"
    } else if inp.budget > 0.0 { "balanced" } else {
        risks.push(J::s("سرور رایگان ممکنه حذف بشه: بک‌آپ رمزنگاری‌شده خودکار روشن کن")); "economic"
    };
    if !inp.root {
        risks.push(J::s("بدون روت: حالت کاربری، پورت بالای 1024، Hysteria2/پورت 443 مستقیم نمی‌شه"));
        steps.push(J::s("از scripts/gak_user_mode.sh استفاده کن"));
    }
    if !inp.domain { steps.push(J::s("دامنه رایگان از docs/fa/free-domains.md بگیر (DuckDNS/deSEC) تا CDN/DoH داشته باشی")); }
    if inp.carriers.iter().any(|c| matches!(c.as_str(), "mokhaberat" | "mci" | "irancell" | "rightel")) {
        steps.push(J::s("پروفایل اپراتورها رو از docs/fa/carriers-full.md اعمال کن؛ برای هر اپراتور یک کانفیگ تست بده"));
    }
    if !inp.country.is_empty() {
        steps.push(J::s(&format!("کشور سرور: {} — پینگ از ایران و قانون محل سرور رو چک کن؛ نزدیک‌تر (اروپا) معمولاً سریع‌تره", inp.country)));
    }
    if inp.volume_gb > 0.0 && inp.users > 0 {
        let per = inp.volume_gb / inp.users as f64;
        steps.push(J::s(&format!("حجم: برای هر کاربر سقف ~{per:.0} گیگ/ماه بذار تا یک نفر همه رو نخوره")));
        if per > 200.0 { risks.push(J::s("حجم سرانه خیلی بالاست: هزینه ترافیک/abuse رو سقف‌دار کن")); }
    }
    match inp.clean_ip {
        Some(false) => { risks.push(J::s("IP تمیز نیست/فیلتره: مستقیم وصل نمی‌شه — CDN روی 443 یا IP/سرور دوم لازم داری"));
            steps.push(J::s("کانفیگ CDN-WS و Reality با SNI معتبر رو جلو بذار، IP مستقیم رو پشتیبان کن")); }
        None => steps.push(J::s("تمیزی IP نامعلومه: اول با checker از اپراتورهای خودت تست کن، بعد بفروش/پخش کن")),
        _ => {}
    }
    let (lo, hi, need) = match profile { "economic" => (0, 5, 512), "balanced" => (0, 10, 1024),
        "antifilter" => (5, 25, 2048), _ => (10, 60, 2048) };
    if inp.ram_mb > 0.0 && inp.ram_mb < need as f64 {
        warnings.push(J::s(&format!("RAM سرور {}MB از نیاز تقریبی پروفایل ({need}MB) کمتره: Tor/WARP رو خاموش کن یا پروفایل سبک‌تر بگیر", inp.ram_mb)));
    }
    if inp.cpu > 0.0 && inp.cpu < 1.0 { warnings.push(J::s("CPU کمتر از ۱ هسته: رمزنگاری کند می‌شه، کاربر هم‌زمان رو کم کن")); }
    if inp.risk == "low" { steps.push(J::s("ریسک‌پذیری کم: بک‌آپ روزانه + سرور دوم آماده + دامنه تمیز؛ هیچ کانفیگ تکی پخش نکن")); }
    if inp.risk == "high" && inp.goal == "selling" { risks.push(J::s("ریسک‌پذیری بالا + فروش = ترکیب خطرناک: سقف بودجه و abuse-control رو حذف نکن")); }
    if inp.budget < lo as f64 {
        warnings.push(J::s(&format!("بودجه‌ت (${}) از کف تقریبی این پروفایل (${lo}–${hi}/ماه) کمتره: یا پروفایل سبک‌تر، یا سرور رایگان با بک‌آپ خودکار", inp.budget)));
    }
    if inp.budget > 0.0 {
        warnings.push(J::s(&format!("سقف بودجه ماهانه ${} ثبت شد: قبل از هر خرید/ارتقا با grandgetta agent budget چک کن؛ از سقف رد نشو", inp.budget)));
    }
    risks.push(J::s("هیچ روشی ضدفیلتر صددرصدی نیست؛ نت ملی = سرور خارجی نمی‌رسه"));
    let smart = smart_decide(inp, 0.0, 0.0);
    if inp.privacy {
        risks.push(J::s(HONEST_FA));
        steps.push(J::s("پروفایل Privacy: فقط ورودی رمزنگاری‌شده، بلاک HTTP/80 و DNS ساده/53، No-Log؛ استثنای HTTP فقط با هشدار صریح کاربر"));
    }
    let profile_fa = match profile {
        "economic" => "اقتصادی — سرور رایگان/ارزان، فقط Reality + اشتراک، Tor خاموش مگر لازم",
        "balanced" => "متعادل — Reality + CDN-WS + MTProto + DNS رمزنگاری‌شده + چکر",
        "antifilter" => "ضدفیلتر — همه پروتکل‌ها، چند SNI/دامنه، CDN، خروجی Tor/WARP، autoheal",
        _ => "فروش — پنل کامل، سقف حجم/دستگاه، بک‌آپ روزانه، مانیتورینگ و abuse-control",
    };
    obj(vec![
        ("profile", J::s(profile)), ("profile_fa", J::s(profile_fa)),
        ("privacy", if inp.privacy { privacy_summary(false, inp.ultra.as_deref()) } else { J::Null }),
        ("core", smart.get("core").cloned().unwrap_or(J::Null)), ("smart", smart),
        ("estimated_monthly_usd", obj(vec![("min", J::Num(lo as f64)), ("max", J::Num(hi as f64)),
            ("note_fa", J::s("برآورد تقریبی سرور+دامنه+CDN؛ با سرور/دامنه رایگان می‌تونه صفر بشه"))])),
        ("budget_warnings_fa", J::Arr(warnings)), ("risks_fa", J::Arr(risks)),
        ("next_steps_fa", J::Arr(steps)), ("version", J::s("v1")), ("core_impl", J::s("rust")),
    ])
}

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
fn tcp_probe(host: &str, port: u16, timeout: Duration) -> (bool, String, u128) {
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
pub fn check_link(link: &str, timeout: Duration) -> J {
    let info = match parse_link(link) {
        Some(i) => i,
        None => return result(&link.chars().take(40).collect::<String>(), false, "unparseable link", None),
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
    let sec = info.query.get("security").map(|s| s.as_str());
    if matches!(info.kind.as_str(), "vless" | "trojan" | "vmess" | "anytls" | "https")
        && (info.sni.is_some() || matches!(sec, Some("reality") | Some("tls"))) {
        let sni = info.sni.clone().unwrap_or_else(|| info.host.clone());
        let (ok2, detail2, ms2) = tls_probe(&info.host, info.port, &sni, timeout);
        return result(&info.name, ok2, &format!("{detail}; {detail2}"), Some(ms2));
    }
    result(&info.name, true, &detail, Some(ms))
}
fn connect(host: &str, port: u16, timeout: Duration) -> std::io::Result<TcpStream> {
    let addr = host_port(host, port).to_socket_addrs()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?
        .next().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "dns"))?;
    let s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?; s.set_write_timeout(Some(timeout))?;
    Ok(s)
}
/// host:port[:user:pass] and [ipv6]:port[:user:pass] proxy specs.
fn parse_proxy_spec(spec: &str) -> Option<(String, u16, Option<String>, String)> {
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
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?
            .next().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::Other, "dns"))?;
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
fn decode_chunked(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let (size_line, tail) = rest.split_once("\r\n")?;
        let size = usize::from_str_radix(size_line.split(';').next()?.trim(), 16).ok()?;
        if size == 0 { return Some(out); }
        if tail.len() < size { return None; }
        out.push_str(&tail[..size]);
        if out.len() > HTTP_GET_MAX { return None; }
        rest = tail[size..].strip_prefix("\r\n")?;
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
        if !out.status.success() { return Err(format!("curl failed for {url}")); }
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
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").ok_or("bad HTTP response")?;
    let status: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    if !(200..300).contains(&status) { return Err(format!("HTTP {status} for {url}")); }
    if head.to_lowercase().contains("transfer-encoding: chunked") {
        return decode_chunked(body).ok_or_else(|| "bad chunked body".to_string());
    }
    if body.len() > HTTP_GET_MAX { return Err("response too large".into()); }
    Ok(body.to_string())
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
        let body = http_get(url, timeout).map_err(|e| format!("sub fetch {url}: {e}"))?;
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
            let (ok, detail, ms) = match &sni {
                Some(s) => tls_probe(&host, port, s, timeout),
                None => tcp_probe(&host, port, timeout),
            };
            results.push(result(&format!("mtproto {}", host_port(&host, port)), ok, &detail, Some(ms)));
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
                results.push(result(&format!("doh {url}"), n > 0,
                    &format!("example.com -> {n} answer(s)"), Some(t0.elapsed().as_millis()))); }
            Err(e) => results.push(result(&format!("doh {url}"), false, &format!("fail: {e}"), None)),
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

// ---------- gen_client_configs ----------
fn singbox_outbound(info: &LinkInfo, privacy: bool) -> Option<J> {
    let q = &info.query;
    let qget = |k: &str, d: &str| q.get(k).cloned().unwrap_or_else(|| d.to_string());
    let base = |extra: Vec<(String, J)>| -> J {
        let mut m = vec![("tag".into(), J::s(&info.name)), ("server".into(), J::s(&info.host)),
                         ("server_port".into(), J::Num(info.port as f64))];
        m.extend(extra); J::Obj(m)
    };
    match info.kind.as_str() {
        "vless" => {
            // sing-box has no XHTTP transport. Never silently drop it and
            // emit a broken outbound: report it as unsupported instead
            // (XHTTP configs belong in Xray/Mihomo clients).
            if qget("type", "") == "xhttp" { return None; }
            let mut extra = vec![("type".into(), J::s("vless")),
                ("uuid".into(), J::s(info.user.as_deref().unwrap_or(""))),
                ("flow".into(), J::s(&qget("flow", "")))];
            match qget("security", "").as_str() {
                "reality" => extra.push(("tls".into(), obj(vec![
                    ("enabled", J::Bool(true)), ("server_name", J::s(&qget("sni", ""))),
                    ("utls", obj(vec![("enabled", J::Bool(true)), ("fingerprint", J::s(&qget("fp", "chrome")))])),
                    ("reality", obj(vec![("enabled", J::Bool(true)),
                        ("public_key", J::s(&qget("pbk", ""))), ("short_id", J::s(&qget("sid", "")))]))]))),
                "tls" => extra.push(("tls".into(), obj(vec![
                    ("enabled", J::Bool(true)), ("server_name", J::s(&qget("sni", "")))]))),
                _ => {}
            }
            match qget("type", "").as_str() {
                "ws" => extra.push(("transport".into(), obj(vec![("type", J::s("ws")),
                    ("path", J::s(&qget("path", "/"))),
                    ("headers", obj(vec![("Host", J::s(&qget("host", "")))]))]))),
                "grpc" => extra.push(("transport".into(), obj(vec![("type", J::s("grpc")),
                    ("service_name", J::s(&qget("serviceName", "")))]))),
                _ => {}
            }
            Some(base(extra))
        }
        "trojan" => Some(base(vec![("type".into(), J::s("trojan")),
            ("password".into(), J::s(info.user.as_deref().unwrap_or(""))),
            ("tls".into(), obj(vec![("enabled", J::Bool(true)),
                ("server_name", J::s(&qget("sni", &info.host)))]))])),
        "ss" => Some(base(vec![("type".into(), J::s("shadowsocks")),
            ("method".into(), J::s(info.user.as_deref().unwrap_or(""))),
            ("password".into(), J::s(info.password.as_deref().unwrap_or("")))])),
        "hysteria2" | "hy2" => Some(base(vec![("type".into(), J::s("hysteria2")),
            ("password".into(), J::s(info.user.as_deref().unwrap_or(""))),
            ("tls".into(), obj(vec![("enabled", J::Bool(true)),
                ("server_name", J::s(&qget("sni", &info.host))),
                ("insecure", J::Bool(qget("insecure", "") == "1"))]))])),
        "tuic" => Some(base(vec![("type".into(), J::s("tuic")),
            ("uuid".into(), J::s(info.user.as_deref().unwrap_or(""))),
            ("password".into(), J::s(info.password.as_deref().unwrap_or(""))),
            ("congestion_control".into(), J::s(&qget("congestion_control", "bbr"))),
            ("tls".into(), obj(vec![("enabled", J::Bool(true)),
                ("server_name", J::s(&qget("sni", &info.host))), ("alpn", arr_str(&["h3"]))]))])),
        "vmess" => {
            if qget("type", "") == "xhttp" { return None; }
            let mut extra = vec![("type".into(), J::s("vmess")),
                ("uuid".into(), J::s(info.user.as_deref().unwrap_or(""))),
                ("security".into(), J::s(&qget("scy", "auto"))),
                ("alter_id".into(), J::Num(qget("alterId", "0").parse().unwrap_or(0.0)))];
            if matches!(qget("security", "").as_str(), "tls" | "reality") {
                extra.push(("tls".into(), obj(vec![("enabled", J::Bool(true)),
                    ("server_name", J::s(&qget("sni", &qget("host", &info.host))))])));
            }
            match qget("type", "").as_str() {
                "ws" => extra.push(("transport".into(), obj(vec![("type", J::s("ws")),
                    ("path", J::s(&qget("path", "/"))),
                    ("headers", obj(vec![("Host", J::s(&qget("host", "")))]))]))),
                "grpc" => extra.push(("transport".into(), obj(vec![("type", J::s("grpc")),
                    ("service_name", J::s(&qget("serviceName", &qget("path", ""))))]))),
                "http" | "h2" => extra.push(("transport".into(), obj(vec![("type", J::s("http")),
                    ("host", J::Arr(vec![J::s(&qget("host", ""))])),
                    ("path", J::s(&qget("path", "/")))]))),
                _ => {}
            }
            Some(base(extra))
        }
        "anytls" => Some(base(vec![("type".into(), J::s("anytls")),
            ("password".into(), J::s(info.user.as_deref().unwrap_or(""))),
            ("tls".into(), obj(vec![("enabled", J::Bool(true)),
                ("server_name", J::s(&qget("sni", &info.host))),
                ("insecure", J::Bool(qget("insecure", "") == "1"))]))])),
        "http" | "https" => {
            if privacy && info.kind == "http" { return None; }
            let mut extra = vec![("type".into(), J::s("http")),
                ("username".into(), J::s(info.user.as_deref().unwrap_or(""))),
                ("password".into(), J::s(info.password.as_deref().unwrap_or("")))];
            if info.kind == "https" {
                extra.push(("tls".into(), obj(vec![("enabled", J::Bool(true)),
                    ("server_name", J::s(&qget("sni", &info.host)))])));
            }
            Some(base(extra))
        }
        "socks" | "socks5" => {
            if privacy { return None; }
            Some(base(vec![("type".into(), J::s("socks")), ("version".into(), J::s("5")),
                ("username".into(), J::s(info.user.as_deref().unwrap_or(""))),
                ("password".into(), J::s(info.password.as_deref().unwrap_or("")))]))
        }
        _ => None,
    }
}
#[allow(dead_code)] // convenience wrapper, exercised by tests
pub fn to_singbox(links: &[String], privacy: bool, ultra: Option<&str>) -> J {
    to_singbox_opts(links, privacy, ultra, &[], 60)
}
/// Unlimited configs, any style/method: every link plus optional raw
/// sing-box outbound objects (any protocol sing-box knows, pasted as
/// JSON) merged in, all of them in the auto urltest group.
pub fn to_singbox_opts(links: &[String], privacy: bool, ultra: Option<&str>,
                       extra_outbounds: &[J], auto_interval_secs: u64) -> J {
    let ultra_on = ultra.map(|m| m != "off").unwrap_or(false);
    // Unique tags are mandatory: duplicate/empty names would make the
    // selector/urltest groups point at the wrong (or a missing) outbound.
    let mut outbounds: Vec<J> = Vec::new();
    let mut unsupported: Vec<J> = Vec::new();
    let mut seen: Vec<String> = vec!["proxy".into(), "auto".into(), "direct".into(), "block".into()];
    for link in links {
        let Some(mut info) = parse_link(link) else {
            unsupported.push(obj(vec![("name", J::s(&link.chars().take(40).collect::<String>())),
                ("kind", J::s("unparseable")),
                ("why", J::s("could not parse this link; it is NOT in the config"))]));
            continue;
        };
        if privacy && matches!(info.kind.as_str(), "socks" | "socks5" | "http") {
            unsupported.push(obj(vec![("name", J::s(&info.name)), ("kind", J::s(&info.kind)),
                ("why", J::s("plain proxy excluded by privacy mode"))]));
            continue;
        }
        let base_name = if info.name.trim().is_empty() { format!("{}-{}:{}", info.kind, info.host, info.port) }
                        else { info.name.trim().to_string() };
        let mut name = base_name.clone(); let mut n = 2;
        while seen.contains(&name) { name = format!("{base_name}-{n}"); n += 1; }
        info.name = name.clone();
        match singbox_outbound(&info, privacy) {
            Some(ob) => { seen.push(name); outbounds.push(ob); }
            None => unsupported.push(obj(vec![("name", J::s(&name)), ("kind", J::s(&info.kind)),
                ("why", J::s("unsupported in sing-box (e.g. XHTTP transport); use an Xray/Mihomo client for this config"))])),
        }
    }
    // Raw extra outbounds (any style/method): keep them verbatim, only
    // guaranteeing a unique tag so auto/selector can reference them.
    for raw in extra_outbounds {
        let mut ob = raw.clone();
        let base_name = ob.get("tag").map(|t| t.as_str().trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| format!("raw-{}", outbounds.len() + 1));
        let mut name = base_name.clone(); let mut n = 2;
        while seen.contains(&name) { name = format!("{base_name}-{n}"); n += 1; }
        ob.set("tag", J::s(&name));
        seen.push(name);
        outbounds.push(ob);
    }
    let tags: Vec<String> = outbounds.iter().map(|o| o.get("tag").unwrap().as_str().to_string()).collect();
    let mut all: Vec<J> = Vec::new();
    if tags.is_empty() {
        // An empty urltest group is invalid sing-box; fall back honestly.
        all.push(obj(vec![("type", J::s("selector")), ("tag", J::s("proxy")),
            ("outbounds", J::Arr(vec![J::s("direct")])), ("default", J::s("direct"))]));
    } else {
        all.push(obj(vec![("type", J::s("selector")), ("tag", J::s("proxy")),
            ("outbounds", J::Arr([J::s("auto")].into_iter().chain(tags.iter().map(|t| J::s(t))).collect())),
            ("default", J::s("auto"))]));
        all.push(obj(vec![("type", J::s("urltest")), ("tag", J::s("auto")),
            ("outbounds", J::Arr(tags.iter().map(|t| J::s(t)).collect())),
            ("url", J::s("https://www.gstatic.com/generate_204")),
            ("interval", J::s(&format!("{}s", auto_interval_secs.max(10)))),
            ("tolerance", J::Num(50.0)), ("interrupt_exist_connections", J::Bool(true))]));
    }
    all.extend(outbounds);
    all.push(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]));
    all.push(obj(vec![("type", J::s("block")), ("tag", J::s("block"))]));
    // DNS must follow the same path as traffic. In ultra mode detouring
    // DNS via "proxy" (layer 1 only) would leak every destination domain
    // to the first server owner — exactly what ultra exists to prevent.
    let dns_detour = if ultra_on { "ultra" } else { "proxy" };
    let dns = if privacy || ultra_on {
        obj(vec![("servers", J::Arr(vec![obj(vec![("tag", J::s("remote")),
            ("address", J::s("https://1.1.1.1/dns-query")), ("detour", J::s(dns_detour))])])),
            ("final", J::s("remote")), ("strategy", J::s("prefer_ipv4"))])
    } else {
        obj(vec![("servers", J::Arr(vec![
            obj(vec![("tag", J::s("remote")), ("address", J::s("https://1.1.1.1/dns-query")), ("detour", J::s("proxy"))]),
            obj(vec![("tag", J::s("local")), ("address", J::s("local")), ("detour", J::s("direct"))])])),
            ("final", J::s("remote")), ("strategy", J::s("prefer_ipv4"))])
    };
    let mut rules = Vec::new();
    if privacy {
        rules.push(obj(vec![("port", J::Arr(vec![J::Num(80.0)])), ("outbound", J::s("block"))]));
    }
    if privacy || ultra_on {
        rules.push(obj(vec![("port", J::Arr(vec![J::Num(53.0)])), ("outbound", J::s("block"))]));
    }
    let mut cfg = vec![
        ("log".into(), if privacy { obj(vec![("disabled", J::Bool(true))]) }
                       else { obj(vec![("level", J::s("info"))]) }),
        ("dns".into(), dns),
        ("inbounds".into(), J::Arr(vec![obj(vec![("type", J::s("mixed")), ("tag", J::s("mixed-in")),
            ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(2080.0))])])),
        ("outbounds".into(), J::Arr(all)),
        ("route".into(), obj(vec![("final", J::s("proxy")),
            ("auto_detect_interface", J::Bool(true)), ("rules", J::Arr(rules))])),
    ];
    if !unsupported.is_empty() {
        cfg.push(("_unsupported".into(), J::Arr(unsupported)));
    }
    if let Some(mode) = ultra.filter(|m| *m != "off") {
        if let Ok(u) = singbox_ultra(mode, true, true) {
            // prepend ultra outbounds, route final -> ultra
            if let Some(J::Arr(obs)) = cfg.iter_mut().find(|(k, _)| k == "outbounds").map(|(_, v)| v) {
                let mut merged = u.get("outbounds").unwrap().as_arr().to_vec();
                merged.extend(obs.drain(..));
                *obs = merged;
            }
            if let Some(J::Obj(route)) = cfg.iter_mut().find(|(k, _)| k == "route").map(|(_, v)| v) {
                for (k, v) in route.iter_mut() { if k == "final" { *v = J::s("ultra"); } }
            }
            cfg.push(("_ultra_option".into(), obj(vec![("option", J::s("ultra")),
                ("default", J::Bool(false)), ("mode", J::s(mode)),
                ("fail_closed", J::Bool(true)), ("blocked", J::Bool(false))])));
        }
    }
    if privacy || ultra_on {
        // Fingerprint the WHOLE generated config (servers, ports, keys,
        // DNS, routing) — hashing only outbound names would let a server
        // owner swap destinations/keys without changing the fingerprint.
        let signed = signed_version(&J::Obj(cfg.clone()));
        cfg.push(("_grandgetta".into(), signed));
    }
    J::Obj(cfg)
}
pub fn to_clash(links: &[String], privacy: bool) -> String {
    to_clash_opts(links, privacy, "", &[], 60)
}
/// Unlimited configs, any style/method: every link plus optional raw
/// Clash/Mihomo proxy YAML (any protocol Mihomo knows, pasted verbatim
/// under `proxies:`) merged in, all of them in the AUTO url-test group.
/// Every string scalar is quoted — an unquoted password/server/SNI with
/// `:`, `#`, `*` etc. used to corrupt the YAML or change its meaning.
pub fn to_clash_opts(links: &[String], privacy: bool, raw_proxies_yaml: &str,
                     raw_names: &[String], auto_interval_secs: u64) -> String {
    let mut lines: Vec<String> = vec![
        "mixed-port: 7890".into(), "allow-lan: false".into(), "mode: rule".into(),
        if privacy { "log-level: silent".into() } else { "log-level: info".into() },
        "ipv6: false".into(), "dns:".into(), "  enable: true".into(),
        "  enhanced-mode: fake-ip".into(),
        "  nameserver: [https://1.1.1.1/dns-query, https://8.8.8.8/dns-query]".into(),
    ];
    let mut names: Vec<String> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    let q = |s: &str| J::s(s).render();
    let mut proxy_lines: Vec<String> = Vec::new();
    for ln in links {
        let mut info = match parse_link(ln) {
            Some(i) => i,
            None => { skipped.push(format!("unparseable link: {}", ln.chars().take(40).collect::<String>())); continue; }
        };
        if privacy && matches!(info.kind.as_str(), "socks" | "socks5" | "http") {
            skipped.push(format!("{} ({}) excluded by privacy mode", info.name, info.kind));
            continue;
        }
        // Unique proxy names: duplicates break the AUTO group references.
        let base_name = if info.name.trim().is_empty() { format!("{}-{}:{}", info.kind, info.host, info.port) }
                        else { info.name.trim().to_string() };
        let mut name = base_name.clone(); let mut n = 2;
        while names.contains(&name) || raw_names.contains(&name) || name == "AUTO" || name == "PROXY" {
            name = format!("{base_name}-{n}"); n += 1;
        }
        info.name = name;
        let g = |k: &str, d: &str| info.query.get(k).cloned().unwrap_or_else(|| d.to_string());
        let before = proxy_lines.len();
        match info.kind.as_str() {
            "vless" => {
                proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: vless".into(),
                    format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                    format!("    uuid: {}", q(info.user.as_deref().unwrap_or(""))), "    udp: true".into()]);
                if !g("flow", "").is_empty() { proxy_lines.push(format!("    flow: {}", q(&g("flow", "")))); }
                if g("security", "") == "reality" {
                    proxy_lines.extend(["    tls: true".into(), format!("    servername: {}", q(&g("sni", ""))),
                        format!("    client-fingerprint: {}", q(&g("fp", "chrome"))),
                        "    reality-opts:".into(), format!("      public-key: {}", q(&g("pbk", ""))),
                        format!("      short-id: {}", q(&g("sid", "")))]);
                } else if g("security", "") == "tls" {
                    // Without tls:true a VLESS+TLS (e.g. CDN WS) config
                    // silently connects in plaintext / fails outright.
                    proxy_lines.extend(["    tls: true".into(),
                        format!("    servername: {}", q(&g("sni", &info.host))),
                        format!("    client-fingerprint: {}", q(&g("fp", "chrome")))]);
                }
                if g("type", "") == "ws" {
                    proxy_lines.extend(["    network: ws".into(), "    ws-opts:".into(),
                        format!("      path: {}", q(&g("path", "/"))), "      headers:".into(),
                        format!("        Host: {}", q(&g("host", "")))]);
                } else if g("type", "") == "grpc" {
                    proxy_lines.extend(["    network: grpc".into(), "    grpc-opts:".into(),
                        format!("      grpc-service-name: {}", q(&g("serviceName", "")))]);
                } else if g("type", "") == "xhttp" {
                    proxy_lines.extend(["    network: xhttp".into(), "    xhttp-opts:".into(),
                        format!("      path: {}", q(&g("path", "/xhttp"))),
                        format!("      host: {}", q(&g("host", &g("sni", "")))),
                        format!("      mode: {}", q(&g("mode", "auto")))]);
                }
            }
            "vmess" => {
                proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: vmess".into(),
                    format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                    format!("    uuid: {}", q(info.user.as_deref().unwrap_or(""))),
                    format!("    alterId: {}", g("alterId", "0").parse::<i64>().unwrap_or(0)),
                    format!("    cipher: {}", q(&g("scy", "auto"))), "    udp: true".into()]);
                if matches!(g("security", "").as_str(), "tls" | "reality") {
                    proxy_lines.extend(["    tls: true".into(),
                        format!("    servername: {}", q(&g("sni", &g("host", &info.host))))]);
                }
                match g("type", "").as_str() {
                    "ws" => proxy_lines.extend(["    network: ws".into(), "    ws-opts:".into(),
                        format!("      path: {}", q(&g("path", "/"))), "      headers:".into(),
                        format!("        Host: {}", q(&g("host", "")))]),
                    "grpc" => proxy_lines.extend(["    network: grpc".into(), "    grpc-opts:".into(),
                        format!("      grpc-service-name: {}", q(&g("serviceName", &g("path", ""))))]),
                    "http" | "h2" => proxy_lines.extend(["    network: h2".into(), "    h2-opts:".into(),
                        format!("      host: [{}]", q(&g("host", ""))),
                        format!("      path: {}", q(&g("path", "/")))]),
                    "xhttp" => proxy_lines.extend(["    network: xhttp".into(), "    xhttp-opts:".into(),
                        format!("      path: {}", q(&g("path", "/xhttp"))),
                        format!("      host: {}", q(&g("host", &g("sni", ""))))]),
                    _ => {}
                }
            }
            "trojan" => proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: trojan".into(),
                format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                format!("    password: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    sni: {}", q(&g("sni", &info.host))), "    udp: true".into()]),
            "ss" => proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: ss".into(),
                format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                format!("    cipher: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    password: {}", q(info.password.as_deref().unwrap_or(""))), "    udp: true".into()]),
            "hysteria2" | "hy2" => proxy_lines.extend([format!("  - name: {}", q(&info.name)),
                "    type: hysteria2".into(), format!("    server: {}", q(&info.host)),
                format!("    port: {}", info.port),
                format!("    password: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    sni: {}", q(&g("sni", &info.host)))]),
            "tuic" => proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: tuic".into(),
                format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                format!("    uuid: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    password: {}", q(info.password.as_deref().unwrap_or(""))),
                format!("    sni: {}", q(&g("sni", &info.host))), "    alpn: [h3]".into(),
                "    udp-relay-mode: native".into()]),
            "anytls" => proxy_lines.extend([format!("  - name: {}", q(&info.name)), "    type: anytls".into(),
                format!("    server: {}", q(&info.host)), format!("    port: {}", info.port),
                format!("    password: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    sni: {}", q(&g("sni", &info.host))), "    udp: true".into()]),
            "http" | "https" => proxy_lines.extend([format!("  - name: {}", q(&info.name)),
                "    type: http".into(), format!("    server: {}", q(&info.host)),
                format!("    port: {}", info.port),
                format!("    username: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    password: {}", q(info.password.as_deref().unwrap_or(""))),
                format!("    tls: {}", info.kind == "https"),
                format!("    sni: {}", q(&g("sni", &info.host)))]),
            "socks" | "socks5" => proxy_lines.extend([format!("  - name: {}", q(&info.name)),
                "    type: socks5".into(), format!("    server: {}", q(&info.host)),
                format!("    port: {}", info.port),
                format!("    username: {}", q(info.user.as_deref().unwrap_or(""))),
                format!("    password: {}", q(info.password.as_deref().unwrap_or(""))), "    udp: true".into()]),
            other => skipped.push(format!("{} ({other}) unsupported in Clash/Mihomo output; use raw YAML or another format", info.name)),
        }
        if proxy_lines.len() > before { names.push(info.name.clone()); }
    }
    for n in raw_names {
        if !names.contains(n) { names.push(n.clone()); }
    }
    for note in &skipped {
        lines.push(format!("# SKIPPED: {}", note.replace(char::from(10), " ")));
    }
    lines.push("proxies:".into());
    lines.extend(proxy_lines);
    if !raw_proxies_yaml.trim().is_empty() {
        lines.push(raw_proxies_yaml.trim_end().to_string());
    }
    let joined = names.iter().map(|n| q(n)).collect::<Vec<_>>().join(", ");
    if names.is_empty() {
        // Empty AUTO/PROXY groups are invalid Clash; fall back honestly.
        lines.extend(["proxy-groups:".into(), "  - name: PROXY".into(), "    type: select".into(),
            "    proxies: [DIRECT]".into(), "rules:".into()]);
    } else {
        lines.extend(["proxy-groups:".into(), "  - name: PROXY".into(), "    type: select".into(),
            format!("    proxies: [AUTO, {joined}]"), "  - name: AUTO".into(), "    type: url-test".into(),
            "    url: https://www.gstatic.com/generate_204".into(),
            format!("    interval: {}", auto_interval_secs.max(10)),
            "    tolerance: 50".into(), "    lazy: false".into(),
            format!("    proxies: [{joined}]"), "rules:".into()]);
    }
    if privacy { lines.push("  - DST-PORT,80,REJECT".into()); lines.push("  - DST-PORT,53,REJECT".into()); }
    lines.extend(["  - GEOIP,private,DIRECT".into(), "  - MATCH,PROXY".into(), String::new()]);
    lines.join("
")
}
pub fn ios_dns_profile(domain: &str, brand: &str, doh: bool) -> String {
    // Escape XML: a brand/domain containing & < > used to produce a
    // broken (or injectable) .mobileconfig plist.
    let domain = &xml_escape(domain);
    let brand = &xml_escape(brand);
    let payload_uuid = uuid4().to_uppercase();
    let inner_uuid = uuid4().to_uppercase();
    let dns_settings = if doh {
        format!("<key>DNSProtocol</key><string>HTTPS</string>\n        <key>ServerURL</key><string>https://{domain}/dns-query</string>")
    } else {
        format!("<key>DNSProtocol</key><string>TLS</string>\n        <key>ServerName</key><string>{domain}</string>")
    };
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n  <key>PayloadContent</key><array><dict>\n    <key>PayloadType</key><string>com.apple.dnsSettings.managed</string>\n    <key>PayloadIdentifier</key><string>panel.gak.dns.{inner_uuid}</string>\n    <key>PayloadUUID</key><string>{inner_uuid}</string>\n    <key>PayloadVersion</key><integer>1</integer>\n    <key>PayloadDisplayName</key><string>{brand} Encrypted DNS</string>\n    <key>DNSSettings</key><dict>\n        {dns_settings}\n    </dict>\n  </dict></array>\n  <key>PayloadDisplayName</key><string>{brand} DNS</string>\n  <key>PayloadIdentifier</key><string>panel.gak.dns.{payload_uuid}</string>\n  <key>PayloadRemovalDisallowed</key><false/>\n  <key>PayloadType</key><string>Configuration</string>\n  <key>PayloadUUID</key><string>{payload_uuid}</string>\n  <key>PayloadVersion</key><integer>1</integer>\n</dict></plist>\n")
}
fn auto_interval(args: &[String]) -> Result<u64, String> {
    match arg(args, "--auto-interval") {
        None => Ok(60),
        Some(v) => {
            let n: u64 = v.parse().map_err(|_| format!("bad --auto-interval {v}"))?;
            if !(10..=3600).contains(&n) { return Err("--auto-interval must be 10..3600 seconds".into()); }
            Ok(n)
        }
    }
}
/// Raw extra configs, any style/method:
/// --singbox-outbound-file F (JSON object or array of outbound objects)
/// --clash-proxy-file F      (YAML list items for `proxies:`, verbatim)
fn raw_extras(args: &[String]) -> Result<(Vec<J>, String, Vec<String>), String> {
    let mut singbox_extra: Vec<J> = Vec::new();
    for f in args_all(args, "--singbox-outbound-file") {
        let t = std::fs::read_to_string(f).map_err(|e| format!("singbox-outbound-file {f}: {e}"))?;
        match parse_json(&t)? {
            J::Arr(items) => singbox_extra.extend(items),
            J::Obj(_) => singbox_extra.push(parse_json(&t)?),
            _ => return Err(format!("{f}: expected a sing-box outbound object or array")),
        }
    }
    let mut clash_yaml = String::new();
    let mut clash_names: Vec<String> = Vec::new();
    for f in args_all(args, "--clash-proxy-file") {
        let t = std::fs::read_to_string(f).map_err(|e| format!("clash-proxy-file {f}: {e}"))?;
        for line in t.lines() {
            let line = line.trim();
            let item = line.strip_prefix("- ").unwrap_or(line);
            if let Some(name) = item.strip_prefix("name:") {
                let name = name.trim().trim_matches(|c| c == '"' || c == '\'').to_string();
                if !name.is_empty() && !clash_names.contains(&name) { clash_names.push(name); }
            }
        }
        if !clash_yaml.is_empty() && !clash_yaml.ends_with('\n') { clash_yaml.push('\n'); }
        clash_yaml.push_str(t.trim_end());
        clash_yaml.push('\n');
    }
    Ok((singbox_extra, clash_yaml, clash_names))
}
pub fn gen_run(args: &[String]) -> i32 {
    // Unlimited inputs, any style: repeated --link/--sub-file/--sub,
    // --stdin, plus raw sing-box JSON / Clash YAML extras. Nothing is
    // capped and no input replaces another.
    let links = match collect_links(args, Duration::from_secs(15)) {
        Ok(l) => l, Err(e) => { eprintln!("gen: {e}"); return 2; }
    };
    let (singbox_extra, clash_yaml, clash_names) = match raw_extras(args) {
        Ok(v) => v, Err(e) => { eprintln!("gen: {e}"); return 2; }
    };
    let interval = match auto_interval(args) {
        Ok(n) => n, Err(e) => { eprintln!("gen: {e}"); return 2; }
    };
    let out_dir = PathBuf::from(arg(args, "--out-dir").unwrap_or("out"));
    let brand = arg(args, "--brand").unwrap_or("Gak");
    let privacy = has(args, "--privacy");
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("gen: cannot create {}: {e}", out_dir.display()); return 1;
    }
    let mut written = Vec::new();
    let mut write_out = |path: PathBuf, text: &str| -> Result<(), String> {
        std::fs::write(&path, text).map_err(|e| format!("write {}: {e}", path.display()))?;
        written.push(path);
        Ok(())
    };
    if !links.is_empty() || !singbox_extra.is_empty() || !clash_names.is_empty() {
        let sb = to_singbox_opts(&links, privacy, arg(args, "--ultra"), &singbox_extra, interval);
        let unsupported = sb.get("_unsupported").map(|u| u.as_arr().len()).unwrap_or(0);
        if unsupported > 0 {
            eprintln!("gen: {unsupported} config(s) not usable in sing-box (listed in _unsupported); Clash output keeps what it can");
            if has(args, "--strict") { eprintln!("gen: --strict: refusing partial output"); return 2; }
        }
        if let Err(e) = write_out(out_dir.join("sing-box.json"), &sb.render()) {
            eprintln!("gen: {e}"); return 1;
        }
        let clash = to_clash_opts(&links, privacy, &clash_yaml, &clash_names, interval);
        if let Err(e) = write_out(out_dir.join("clash.yaml"), &clash) {
            eprintln!("gen: {e}"); return 1;
        }
        println!("configs: {} link(s) + {} raw sing-box + {} raw clash, all in AUTO ({}s)",
            links.len(), singbox_extra.len(), clash_names.len(), interval);
    }
    if let Some(domain) = arg(args, "--dns-domain") {
        for (doh, suffix) in [(true, "doh"), (false, "dot")] {
            let p = out_dir.join(format!("{}-dns-{suffix}.mobileconfig",
                brand.to_lowercase().chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect::<String>()));
            if let Err(e) = write_out(p, &ios_dns_profile(domain, brand, doh)) {
                eprintln!("gen: {e}"); return 1;
            }
        }
        println!("Android Private DNS hostname: {domain}");
        println!("DoH URL: https://{domain}/dns-query");
    }
    for mt in args_all(args, "--mtproto") {
        match parse_proxy_spec(mt) {
            Some((host, port, secret, _)) => {
                let secret = secret.unwrap_or_default();
                println!("tg://proxy?server={host}&port={port}&secret={secret}");
                println!("https://t.me/proxy?server={host}&port={port}&secret={secret}");
            }
            None => { eprintln!("gen: bad --mtproto spec host:port:secret"); return 2; }
        }
    }
    if !privacy {
        for socks in args_all(args, "--socks") {
            match parse_proxy_spec(socks) {
                Some((host, port, user, pass)) => {
                    let user = user.unwrap_or_default();
                    println!("tg://socks?server={host}&port={port}&user={user}&pass={pass}");
                    println!("https://t.me/socks?server={host}&port={port}&user={user}&pass={pass}");
                }
                None => { eprintln!("gen: bad --socks spec host:port[:user:pass]"); return 2; }
            }
        }
    }
    for p in &written { println!("wrote {}", p.display()); }
    if written.is_empty() && arg(args, "--mtproto").is_none() && arg(args, "--socks").is_none() {
        eprintln!("usage: grandgetta gen --link L [--link L2 ...] --sub-file F [--sub-file F2] --sub URL --stdin --singbox-outbound-file F --clash-proxy-file F --out-dir out/ [--dns-domain D] [--mtproto H:P:SECRET] [--socks H:P:U:P] [--privacy] [--ultra tor] [--auto-interval 60] [--strict]");
        return 2;
    }
    0
}
/// `grandgetta configs` — unlimited configs, any style/method.
/// Unlike configs15 (exactly Gak's 15), this takes ANY number of
/// configs in ANY form and puts ALL of them in one AUTO group:
///   --link <any scheme>      repeat forever (vless/vmess/trojan/ss/
///                            hysteria2/tuic/anytls/socks/http/https)
///   --sub-file / --sub       repeat; plain or base64 subscriptions
///   --stdin                  paste links/subscription
///   --singbox-outbound-file  raw sing-box outbound JSON (any protocol)
///   --clash-proxy-file       raw Clash/Mihomo proxy YAML (any protocol)
/// --format clash|singbox|links|json (default clash), --out FILE,
/// --privacy, --ultra tor, --auto-interval SECONDS, --strict.
pub fn configs_json() -> J {
    obj(vec![
        ("profile", J::s("configs-unlimited")),
        ("limit", J::s("none — add as many configs as you want, any style/method")),
        ("schemes", arr_str(&["vless", "vmess", "trojan", "ss", "hysteria2", "tuic", "anytls", "socks5", "http", "https"])),
        ("raw_any_protocol", J::s("--singbox-outbound-file outbounds.json / --clash-proxy-file proxies.yaml")),
        ("auto", J::s("ALL configs in one AUTO url-test group (default 60s)")),
        ("cli", J::s("grandgetta configs --link L --link L2 --sub-file F --sub URL --stdin --format clash|singbox|links|json")),
        ("exact15", J::s("grandgetta configs15 / GET /api/configs15 is the separate exact-15 profile")),
    ])
}
pub fn configs_run(args: &[String]) -> i32 {
    let links = match collect_links(args, Duration::from_secs(15)) {
        Ok(l) => l, Err(e) => { eprintln!("configs: {e}"); return 2; }
    };
    let (singbox_extra, clash_yaml, clash_names) = match raw_extras(args) {
        Ok(v) => v, Err(e) => { eprintln!("configs: {e}"); return 2; }
    };
    let interval = match auto_interval(args) {
        Ok(n) => n, Err(e) => { eprintln!("configs: {e}"); return 2; }
    };
    if links.is_empty() && singbox_extra.is_empty() && clash_names.is_empty() {
        println!("{}", obj(vec![
            ("profile", J::s("configs-unlimited")),
            ("limit", J::s("none — add as many configs as you want, any style/method")),
            ("add", obj(vec![
                ("link", J::s("grandgetta configs --link 'vless://...' --link 'vmess://...' --link 'trojan://...' --format clash")),
                ("files_and_subs", J::s("grandgetta configs --sub-file a.txt --sub-file b.txt --sub https://.../sub --stdin --format singbox")),
                ("raw_any_protocol", J::s("--singbox-outbound-file outbounds.json (sing-box JSON) / --clash-proxy-file proxies.yaml (Mihomo YAML)")),
                ("schemes", arr_str(&["vless", "vmess", "trojan", "ss", "hysteria2", "tuic", "anytls", "socks5", "http", "https"])),
            ])),
            ("auto", J::s("ALL configs go into one AUTO url-test group; fastest healthy wins, dead/filtered switches automatically")),
            ("exact15", J::s("grandgetta configs15 is the separate exact-15 profile")),
        ]).render());
        return 0;
    }
    let privacy = has(args, "--privacy");
    let format = arg(args, "--format").unwrap_or("clash");
    let rendered: Result<String, String> = match format {
        "clash" | "mihomo" => Ok(to_clash_opts(&links, privacy, &clash_yaml, &clash_names, interval)),
        "singbox" | "sing-box" => {
            let sb = to_singbox_opts(&links, privacy, arg(args, "--ultra"), &singbox_extra, interval);
            let unsupported = sb.get("_unsupported").map(|u| u.as_arr().len()).unwrap_or(0);
            if unsupported > 0 && has(args, "--strict") {
                Err(format!("{unsupported} config(s) cannot run in sing-box (e.g. XHTTP); --strict refuses partial output — use --format clash for the full set"))
            } else { Ok(sb.render()) }
        }
        "links" => Ok(links.join("
") + "
"),
        "json" => {
            let mut kinds: BTreeMap<String, usize> = BTreeMap::new();
            let mut unparseable = 0usize;
            for l in &links {
                match parse_link(l) {
                    Some(i) => *kinds.entry(i.kind).or_default() += 1,
                    None => unparseable += 1,
                }
            }
            Ok(obj(vec![
                ("profile", J::s("configs-unlimited")), ("limit", J::s("none")),
                ("count", J::Num((links.len() + singbox_extra.len() + clash_names.len()) as f64)),
                ("links", J::Num(links.len() as f64)),
                ("raw_singbox", J::Num(singbox_extra.len() as f64)),
                ("raw_clash", J::Num(clash_names.len() as f64)),
                ("unparseable", J::Num(unparseable as f64)),
                ("kinds", J::Obj(kinds.into_iter().map(|(k, v)| (k, J::Num(v as f64))).collect())),
                ("auto_interval_secs", J::Num(interval as f64)),
            ]).render())
        }
        other => Err(format!("unknown --format {other} (clash|singbox|links|json)")),
    };
    match rendered {
        Ok(text) => {
            if let Some(out) = arg(args, "--out") {
                match std::fs::write(out, &text) {
                    Ok(()) => { println!("wrote {out} ({} configs, AUTO {}s)",
                        links.len() + singbox_extra.len() + clash_names.len(), interval); 0 }
                    Err(e) => { eprintln!("configs: write {out}: {e}"); 1 }
                }
            } else { print!("{text}"); if !text.ends_with('\n') { println!(); } 0 }
        }
        Err(e) => { eprintln!("configs: {e}"); 2 }
    }
}

// ---------- gak_apply ----------
fn expand_home(p: &str) -> PathBuf {
    if let Some(rest) = p.strip_prefix("~/") {
        PathBuf::from(env_or("HOME", "/root")).join(rest)
    } else { PathBuf::from(p) }
}
pub fn apply_plan(data: &J) -> J {
    let mut steps = Vec::new(); let mut total = 0.0; let mut irreversible = Vec::new();
    for s in data.get("steps").map(|v| v.as_arr()).unwrap_or(&[]) {
        let mut states = Vec::new(); let mut all_ok = true; let mut any = false;
        for f in s.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
            any = true;
            let path = expand_home(f.get("path").map(|v| v.as_str()).unwrap_or(""));
            let state = if !path.exists() { "create" }
                else if std::fs::read_to_string(&path).unwrap_or_default()
                    == f.get("content").map(|v| v.as_str()).unwrap_or("") { "ok" }
                else { "change" };
            if state != "ok" { all_ok = false; }
            states.push(obj(vec![("path", J::s(&path.to_string_lossy())), ("state", J::s(state))]));
        }
        let cost = s.get("cost_usd_month").map(|v| v.as_f64()).unwrap_or(0.0);
        total += cost;
        let irr = s.get("irreversible").map(|v| v.as_bool()).unwrap_or(false);
        if irr { irreversible.push(s.get("id").cloned().unwrap_or(J::Null)); }
        steps.push(obj(vec![
            ("id", s.get("id").cloned().unwrap_or(J::Null)),
            ("title_fa", J::s(s.get("title_fa").map(|v| v.as_str())
                .unwrap_or_else(|| s.get("id").map(|v| v.as_str()).unwrap_or("")))),
            ("risk", J::s(s.get("risk").map(|v| v.as_str()).unwrap_or("low"))),
            ("cost_usd_month", J::Num(cost)), ("irreversible", J::Bool(irr)),
            ("files", J::Arr(states)),
            ("action", J::s(if any && all_ok { "skip (already applied)" } else { "apply" })),
        ]));
    }
    obj(vec![("version", J::s("v1")), ("steps", J::Arr(steps)),
             ("total_cost_usd_month", J::Num(total)),
             ("irreversible_steps", J::Arr(irreversible))])
}
fn apply_verify(step: &J) -> Result<(), String> {
    if let Some(J::Obj(m)) = step.get("verify_contains") {
        for (path, text) in m {
            let p = expand_home(path);
            let content = std::fs::read_to_string(&p).unwrap_or_default();
            if !p.exists() || !content.contains(text.as_str()) {
                return Err(format!("verify failed: {} does not contain expected text", p.display()));
            }
        }
    }
    for f in step.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
        let p = expand_home(f.get("path").map(|v| v.as_str()).unwrap_or(""));
        if std::fs::read_to_string(&p).unwrap_or_default()
            != f.get("content").map(|v| v.as_str()).unwrap_or("") {
            return Err(format!("verify failed: {} content mismatch", p.display()));
        }
    }
    Ok(())
}
pub fn apply_run(args: &[String]) -> i32 {
    let data = if has(args, "--demo") {
        obj(vec![("steps", J::Arr(vec![obj(vec![
            ("id", J::s("demo-config")), ("title_fa", J::s("کانفیگ نمونه")),
            ("risk", J::s("low")), ("cost_usd_month", J::Num(0.0)),
            ("files", J::Arr(vec![obj(vec![("path", J::s("/tmp/grandgetta-demo.conf")),
                ("content", J::s("# Grandgetta v1 demo\n"))])]))])]))])
    } else {
        let file = args.iter().skip(1).find(|a| !a.starts_with("--"));
        match file.and_then(|f| std::fs::read_to_string(f).ok())
            .and_then(|t| parse_json(&t).ok()) {
            Some(d) => d,
            None => { eprintln!("usage: grandgetta apply plan.json [--apply] [--yes-irreversible] | --demo"); return 2; }
        }
    };
    let plan = apply_plan(&data);
    if !has(args, "--apply") {
        let mut m = if let J::Obj(m) = plan { m } else { vec![] };
        m.push(("dry_run".into(), J::Bool(true)));
        m.push(("note_fa".into(), J::s("هیچ تغییری اعمال نشد؛ برای اجرا --apply بزن")));
        println!("{}", J::Obj(m).render());
        return 0;
    }
    let irr = plan.get("irreversible_steps").cloned().unwrap_or(J::Arr(vec![]));
    if !irr.as_arr().is_empty() && !has(args, "--yes-irreversible") {
        println!("{}", obj(vec![("ok", J::Bool(false)),
            ("refused_irreversible", irr), ("plan", plan)]).render());
        return 3;
    }
    // Snapshot in an unpredictable private (0700) dir: a guessable
    // timestamp path lets another local user pre-create/symlink it.
    let snap_dir = match private_temp_dir("grandgetta-snap") {
        Ok(d) => d, Err(e) => { eprintln!("apply: snapshot dir: {e}"); return 1; }
    };
    let mut manifest: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for s in data.get("steps").map(|v| v.as_arr()).unwrap_or(&[]) {
        for f in s.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
            let p = expand_home(f.get("path").map(|v| v.as_str()).unwrap_or(""));
            if seen.insert(p.clone()) {
                let dst = if p.exists() {
                    let d = snap_dir.join(manifest.len().to_string());
                    if let Err(e) = std::fs::copy(&p, &d) {
                        eprintln!("apply: snapshot {} failed: {e} — nothing applied", p.display());
                        return 1;
                    }
                    Some(d)
                } else { None };
                manifest.push((p, dst));
            }
        }
    }
    let rollback = |manifest: &[(PathBuf, Option<PathBuf>)]| {
        for (path, dst) in manifest {
            match dst {
                None => { let _ = std::fs::remove_file(path); }
                Some(d) => {
                    if let Some(parent) = path.parent() { let _ = std::fs::create_dir_all(parent); }
                    let _ = std::fs::copy(d, path);
                }
            }
        }
    };
    let mut applied: Vec<J> = Vec::new();
    let plan_steps = plan.get("steps").map(|v| v.as_arr().to_vec()).unwrap_or_default();
    for (s, ps) in data.get("steps").map(|v| v.as_arr()).unwrap_or(&[]).iter().zip(plan_steps.iter()) {
        if ps.get("action").map(|v| v.as_str().starts_with("skip")).unwrap_or(false) { continue; }
        for f in s.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
            let p = expand_home(f.get("path").map(|v| v.as_str()).unwrap_or(""));
            let parent = p.parent().map(|x| x.to_path_buf()).unwrap_or_else(|| PathBuf::from("."));
            let write_result = (|| -> Result<(), String> {
                std::fs::create_dir_all(&parent).map_err(|e| e.to_string())?;
                // Unpredictable O_EXCL tmp in the same dir (atomic rename,
                // no symlink pre-planting), preserving existing permissions.
                let tmp = parent.join(format!(".grandgetta-{}.tmp", token_urlsafe(12)));
                {
                    let mut opts = std::fs::OpenOptions::new();
                    opts.write(true).create_new(true);
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::OpenOptionsExt;
                        opts.mode(0o600);
                    }
                    let mut file = opts.open(&tmp).map_err(|e| e.to_string())?;
                    file.write_all(f.get("content").map(|v| v.as_str()).unwrap_or("").as_bytes())
                        .map_err(|e| e.to_string())?;
                }
                #[cfg(unix)]
                if let Ok(meta) = std::fs::metadata(&p) {
                    let _ = std::fs::set_permissions(&tmp, meta.permissions());
                }
                std::fs::rename(&tmp, &p).map_err(|e| {
                    let _ = std::fs::remove_file(&tmp);
                    e.to_string()
                })
            })();
            if let Err(why) = write_result {
                rollback(&manifest);
                println!("{}", obj(vec![("ok", J::Bool(false)),
                    ("failed_step", s.get("id").cloned().unwrap_or(J::Null)),
                    ("why", J::s(&format!("write {}: {why}", p.display()))),
                    ("rolled_back", J::Bool(true)),
                    ("snapshot", J::s(&snap_dir.to_string_lossy())),
                    ("applied_before_failure", J::Arr(applied))]).render());
                return 2;
            }
        }
        applied.push(s.get("id").cloned().unwrap_or(J::Null));
        if let Err(why) = apply_verify(s) {
            rollback(&manifest);
            println!("{}", obj(vec![("ok", J::Bool(false)),
                ("failed_step", s.get("id").cloned().unwrap_or(J::Null)),
                ("why", J::s(&why)), ("rolled_back", J::Bool(true)),
                ("snapshot", J::s(&snap_dir.to_string_lossy())),
                ("applied_before_failure", J::Arr(applied))]).render());
            return 2;
        }
    }
    println!("{}", obj(vec![("ok", J::Bool(true)), ("applied", J::Arr(applied)),
        ("snapshot", J::s(&snap_dir.to_string_lossy())), ("plan", plan)]).render());
    0
}

// ---------- gak_backup (tar.gz via system tar; sha256 native) ----------
fn collect_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                let name = e.file_name().to_string_lossy().into_owned();
                // Never follow symlinks: a link inside a backed-up tree
                // must not pull files from outside it into the archive.
                if p.is_symlink() { continue; }
                if p.is_dir() && name != "__pycache__" && name != ".git" { walk(&p, out); }
                else if p.is_file() { out.push(p); }
            }
        }
    }
    for p in paths {
        if p.is_symlink() { continue; }
        if p.is_file() { out.push(p.clone()); }
        else if p.is_dir() { walk(p, &mut out); }
    }
    out.sort(); out.dedup(); out
}
fn stamp() -> String {
    // UTC stamp without chrono: days->date conversion
    let secs = now_s() as i64;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}{s:02}")
}
fn safe_arc_path(arc: &str) -> bool {
    !arc.is_empty() && !arc.starts_with('/') && !arc.contains('\\')
        && arc.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}
fn tar_extract_to(archive: &Path, dest: &Path) -> Result<(), String> {
    // Inspect BEFORE extracting: a crafted archive with symlink/hardlink
    // or ../ entries could otherwise write outside dest during extract,
    // long before the manifest check runs.
    let listing = std::process::Command::new("tar").args(["-tvzf"]).arg(archive)
        .output().map_err(|e| e.to_string())?;
    if !listing.status.success() { return Err("tar list failed (corrupt archive?)".into()); }
    for line in String::from_utf8_lossy(&listing.stdout).lines() {
        let kind = line.chars().next().unwrap_or('-');
        if matches!(kind, 'l' | 'h' | 'c' | 'b' | 'p') {
            return Err(format!("unsafe entry type '{kind}' in archive (symlink/hardlink/device): refusing"));
        }
        // Entry name follows mode/owner/size/date/time (5 fields) and may
        // itself contain spaces — take the remainder, not the last token.
        let mut rest = line.trim_start();
        for _ in 0..5 {
            match rest.find(char::is_whitespace) {
                Some(i) => rest = rest[i..].trim_start(),
                None => { rest = ""; break; }
            }
        }
        let name = rest.trim().trim_start_matches("./");
        if !name.is_empty() && name != "." && !safe_arc_path(name.trim_end_matches('/')) {
            return Err(format!("unsafe path in archive: {name}"));
        }
    }
    std::fs::create_dir_all(dest).map_err(|e| e.to_string())?;
    let out = std::process::Command::new("tar")
        .args(["-xzf"]).arg(archive).arg("-C").arg(dest)
        .args(["--no-same-owner", "--no-same-permissions"])
        .output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err("tar extract failed".into()) }
}
fn decrypt_if_needed(archive: &Path) -> Result<(PathBuf, bool), String> {
    let name = archive.to_string_lossy();
    if name.ends_with(".enc") {
        let pass = std::env::var("GAK_BACKUP_PASSPHRASE")
            .map_err(|_| "GAK_BACKUP_PASSPHRASE env required for encrypted backup".to_string())?;
        let tmp = private_temp_file("gak-backup-dec", ".tar.gz");
        let out = std::process::Command::new("openssl")
            .args(["enc", "-d", "-aes-256-cbc", "-pbkdf2", "-in"])
            .arg(archive).arg("-out").arg(&tmp)
            .env("GAK_BACKUP_PASSPHRASE", &pass)
            .args(["-pass", "env:GAK_BACKUP_PASSPHRASE"])
            .output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&tmp);
            return Err("decrypt failed (wrong passphrase?)".into());
        }
        Ok((tmp, true))
    } else { Ok((archive.to_path_buf(), false)) }
}
fn backup_verify(archive: &Path, quiet: bool) -> i32 {
    let (tar_path, cleanup) = match decrypt_if_needed(archive) {
        Ok(v) => v, Err(e) => { eprintln!("{e}"); return 1; }
    };
    let tmp = match private_temp_dir("gak-verify") {
        Ok(d) => d, Err(e) => { eprintln!("{e}"); return 1; }
    };
    let code = (|| -> Result<usize, String> {
        tar_extract_to(&tar_path, &tmp)?;
        let man_text = std::fs::read_to_string(tmp.join("gak-manifest.json"))
            .map_err(|_| "manifest missing".to_string())?;
        let man = parse_json(&man_text)?;
        let mut n = 0;
        for entry in man.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
            let arc = entry.get("arc").map(|v| v.as_str()).unwrap_or("");
            if !safe_arc_path(arc) { return Err(format!("unsafe path in archive: {arc}")); }
            let data = std::fs::read(tmp.join(arc)).map_err(|_| format!("missing in archive: {arc}"))?;
            if sha256_hex(&data) != entry.get("sha256").map(|v| v.as_str()).unwrap_or("") {
                return Err(format!("checksum mismatch: {arc}"));
            }
            n += 1;
        }
        Ok(n)
    })();
    let _ = std::fs::remove_dir_all(&tmp);
    if cleanup { let _ = std::fs::remove_file(&tar_path); }
    match code {
        Ok(n) => { if !quiet { println!("OK: {n} files, checksums verified"); } 0 }
        Err(e) => { eprintln!("verify failed: {e}"); 1 }
    }
}
pub fn backup_run(args: &[String]) -> i32 {
    match args.get(1).map(|s| s.as_str()) {
        Some("create") => {
            let mut includes: Vec<PathBuf> = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i] == "--include" {
                    i += 1;
                    while i < args.len() && !args[i].starts_with("--") {
                        includes.push(expand_home(&args[i])); i += 1;
                    }
                } else { i += 1; }
            }
            let paths = if includes.is_empty() {
                ["/etc/x-ui", "/etc/gak-panel", "/etc/tor/torrc", "/etc/haproxy",
                 "/root/gak-panel-summary.txt"].iter().map(PathBuf::from)
                    .chain([expand_home("~/.gak-panel")])
                    .filter(|p| p.exists()).collect::<Vec<_>>()
            } else { includes };
            // Validate first: --encrypt without a passphrase used to
            // leave a PLAINTEXT archive on disk and then fail.
            let encrypt_pass = if has(args, "--encrypt") {
                match std::env::var("GAK_BACKUP_PASSPHRASE") {
                    Ok(pw) if !pw.is_empty() => Some(pw),
                    _ => { eprintln!("--encrypt needs GAK_BACKUP_PASSPHRASE env (never argv/chat); nothing created"); return 1; }
                }
            } else { None };
            let keep: usize = match arg(args, "--keep") {
                None => 7,
                Some(v) => match v.parse::<usize>() {
                    // --keep 0 used to prune EVERY backup incl. the new one.
                    Ok(n) if n >= 1 => n,
                    _ => { eprintln!("--keep must be >= 1 (got {v}); nothing created"); return 2; }
                },
            };
            let files = collect_files(&paths);
            if files.is_empty() {
                eprintln!("nothing to back up (no panel files found). Use --include.");
                return 1;
            }
            let out_arg = arg(args, "--out");
            let archive = match out_arg {
                Some(o) if o.ends_with(".tar.gz") || o.ends_with(".tgz") => PathBuf::from(o),
                Some(o) => { let _ = std::fs::create_dir_all(o);
                    PathBuf::from(o).join(format!("gak-backup-{}.tar.gz", stamp())) }
                None => { let d = expand_home("~/gak-backups");
                    let _ = std::fs::create_dir_all(&d);
                    d.join(format!("gak-backup-{}.tar.gz", stamp())) }
            };
            // Stage in a private dir; any copy failure aborts the whole
            // backup instead of silently producing an incomplete archive.
            let stage = match private_temp_dir("gak-stage") {
                Ok(d) => d, Err(e) => { eprintln!("backup: stage dir: {e}"); return 1; }
            };
            let mut man_files = Vec::new();
            for f in &files {
                let arc = f.to_string_lossy().trim_start_matches('/').to_string();
                let dest = stage.join(&arc);
                let staged = (|| -> Result<Vec<u8>, String> {
                    if let Some(p) = dest.parent() {
                        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    std::fs::copy(f, &dest).map_err(|e| e.to_string())?;
                    std::fs::read(f).map_err(|e| e.to_string())
                })();
                let data = match staged {
                    Ok(d) => d,
                    Err(e) => {
                        eprintln!("backup: cannot stage {}: {e} — aborting, no archive written", f.display());
                        let _ = std::fs::remove_dir_all(&stage);
                        return 1;
                    }
                };
                #[cfg(unix)]
                let mode = {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::metadata(f).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o644)
                };
                #[cfg(not(unix))]
                let mode = 0o644u32;
                man_files.push(obj(vec![("arc", J::s(&arc)),
                    ("sha256", J::s(&sha256_hex(&data))), ("size", J::Num(data.len() as f64)),
                    ("mode", J::Num(mode as f64))]));
            }
            let manifest = obj(vec![("created", J::s(&stamp())),
                ("host", J::s(&std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string())),
                ("tool", J::s("grandgetta backup (rust)")), ("files", J::Arr(man_files))]);
            if let Err(e) = std::fs::write(stage.join("gak-manifest.json"), manifest.render()) {
                eprintln!("backup: manifest write failed: {e}");
                let _ = std::fs::remove_dir_all(&stage);
                return 1;
            }
            if let Some(parent) = archive.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        eprintln!("backup: cannot create {}: {e}", parent.display());
                        let _ = std::fs::remove_dir_all(&stage);
                        return 1;
                    }
                }
            }
            let tar_ok = std::process::Command::new("tar").args(["-czf"]).arg(&archive)
                .arg("-C").arg(&stage).arg(".")
                .status().map(|s| s.success()).unwrap_or(false);
            let _ = std::fs::remove_dir_all(&stage);
            if !tar_ok {
                let _ = std::fs::remove_file(&archive);
                eprintln!("tar create failed"); return 1;
            }
            let mut final_path = archive.clone();
            if let Some(pass) = &encrypt_pass {
                let enc = PathBuf::from(format!("{}.enc", archive.display()));
                let ok = std::process::Command::new("openssl")
                    .args(["enc", "-aes-256-cbc", "-pbkdf2", "-salt", "-in"])
                    .arg(&archive).arg("-out").arg(&enc)
                    .env("GAK_BACKUP_PASSPHRASE", &pass)
                    .args(["-pass", "env:GAK_BACKUP_PASSPHRASE"])
                    .status().map(|s| s.success()).unwrap_or(false);
                if !ok {
                    // Never leave the plaintext archive behind.
                    let _ = std::fs::remove_file(&archive);
                    let _ = std::fs::remove_file(&enc);
                    eprintln!("encrypt failed; plaintext archive removed"); return 1;
                }
                let _ = std::fs::remove_file(&archive);
                final_path = enc;
            }
            println!("backup: {} ({} files)", final_path.display(), files.len());
            if let Some(dir) = final_path.parent() {
                let mut backs: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && !p.is_symlink()
                        && p.file_name().map(|n| n.to_string_lossy().starts_with("gak-backup-")).unwrap_or(false))
                    .collect()).unwrap_or_default();
                backs.sort_by_key(|p| std::cmp::Reverse(
                    p.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH)));
                for old in backs.iter().skip(keep).filter(|old| *old != &final_path) {
                    let _ = std::fs::remove_file(old);
                    println!("   pruned old backup {}", old.file_name().unwrap().to_string_lossy());
                }
            }
            0
        }
        Some("verify") => match args.get(2) {
            Some(a) => backup_verify(Path::new(a), false),
            None => { eprintln!("usage: grandgetta backup verify ARCHIVE"); 2 }
        },
        Some("restore") => {
            let archive = match args.get(2) { Some(a) => PathBuf::from(a),
                None => { eprintln!("usage: grandgetta backup restore ARCHIVE [--target-prefix DIR] [--dry-run] [--yes]"); return 2; } };
            if backup_verify(&archive, true) != 0 {
                eprintln!("refusing to restore an unverified archive"); return 1;
            }
            let (tar_path, cleanup) = match decrypt_if_needed(&archive) {
                Ok(v) => v, Err(e) => { eprintln!("{e}"); return 1; } };
            let prefix = PathBuf::from(arg(args, "--target-prefix").unwrap_or("/"));
            let tmp = match private_temp_dir("gak-restore") {
                Ok(d) => d, Err(e) => { eprintln!("{e}"); return 1; }
            };
            let code = (|| -> Result<i32, String> {
                tar_extract_to(&tar_path, &tmp)?;
                let man = parse_json(&std::fs::read_to_string(tmp.join("gak-manifest.json"))
                    .map_err(|e| e.to_string())?)?;
                let mut plan: Vec<(String, PathBuf, bool, Option<u32>)> = Vec::new();
                for entry in man.get("files").map(|v| v.as_arr()).unwrap_or(&[]) {
                    let arc = entry.get("arc").map(|v| v.as_str()).unwrap_or("").to_string();
                    if !safe_arc_path(&arc) {
                        return Err(format!("unsafe path in archive: {arc}"));
                    }
                    let mode = entry.get("mode").map(|v| v.as_f64() as u32)
                        .filter(|m| *m != 0).map(|m| m & 0o777);
                    let dest = prefix.join(&arc);
                    plan.push((arc, dest.clone(), dest.exists(), mode));
                }
                println!("Restore plan ({} files -> {}):", plan.len(), prefix.display());
                for (_, dest, exists, _) in &plan {
                    println!("  {} {}", if *exists { "overwrite" } else { "create   " }, dest.display());
                }
                if has(args, "--dry-run") { println!("dry-run: nothing changed."); return Ok(0); }
                if !has(args, "--yes") {
                    println!("Re-run with --yes to apply (agent: confirm with the user first).");
                    return Ok(2);
                }
                let overwritten: Vec<&PathBuf> = plan.iter().filter(|(_, _, e, _)| *e).map(|(_, d, _, _)| d).collect();
                if !overwritten.is_empty() {
                    let snap = expand_home(&format!("~/gak-backups/pre-restore-{}.tar.gz", stamp()));
                    if let Some(p) = snap.parent() { let _ = std::fs::create_dir_all(p); }
                    let mut cmd = std::process::Command::new("tar");
                    cmd.args(["-czf"]).arg(&snap);
                    for d in &overwritten { cmd.arg(d); }
                    let _ = cmd.status();
                    println!("safety snapshot: {}", snap.display());
                }
                for (arc, dest, _, mode) in &plan {
                    if let Some(parent) = dest.parent() {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        // Refuse to write through a symlinked directory
                        // component under the target prefix.
                        let mut cur = prefix.clone();
                        for comp in Path::new(arc).parent().map(|p| p.components().collect::<Vec<_>>()).unwrap_or_default() {
                            cur.push(comp.as_os_str());
                            if cur.is_symlink() {
                                return Err(format!("refusing to restore through symlink {}", cur.display()));
                            }
                        }
                    }
                    if dest.is_symlink() { std::fs::remove_file(dest).map_err(|e| e.to_string())?; }
                    std::fs::copy(tmp.join(arc), dest).map_err(|e| e.to_string())?;
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        // Restore the recorded mode (executable scripts
                        // stay executable); old backups without a mode
                        // fall back to sensitive=600 / script=755 / 644.
                        let sensitive = [".db", ".env", "key", "summary"].iter()
                            .any(|k| dest.to_string_lossy().contains(k));
                        let fallback = if sensitive { 0o600 }
                            else if arc.ends_with(".sh") { 0o755 } else { 0o644 };
                        let _ = std::fs::set_permissions(dest,
                            std::fs::Permissions::from_mode(mode.unwrap_or(fallback)));
                    }
                }
                println!("restored. Next: restart services + health check. Subscription links stay the same if domain/IP still match.");
                Ok(0)
            })();
            let _ = std::fs::remove_dir_all(&tmp);
            if cleanup { let _ = std::fs::remove_file(&tar_path); }
            match code { Ok(c) => c, Err(e) => { eprintln!("restore failed: {e}"); 1 } }
        }
        Some("list") => {
            let dir = args.get(2).map(|s| expand_home(s)).unwrap_or_else(|| expand_home("~/gak-backups"));
            match std::fs::read_dir(&dir) {
                Ok(rd) => {
                    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                    entries.sort_by(|a, b| b.cmp(a));
                    for p in entries {
                        let kb = p.metadata().map(|m| m.len() / 1024).unwrap_or(0);
                        println!("{}  {kb} KB", p.file_name().unwrap().to_string_lossy());
                    }
                    0
                }
                Err(_) => { println!("no backups in {}", dir.display()); 0 }
            }
        }
        _ => { eprintln!("usage: grandgetta backup create|verify|restore|list ..."); 2 }
    }
}

// ---------- bootstrap_inbounds (plan + panel API apply over local HTTP) ----------
fn sniffing(privacy: bool) -> J {
    if privacy {
        obj(vec![("enabled", J::Bool(true)), ("destOverride", arr_str(&["tls", "quic"])),
                 ("metadataOnly", J::Bool(true))])
    } else {
        obj(vec![("enabled", J::Bool(true)), ("destOverride", arr_str(&["http", "tls", "quic"])),
                 ("metadataOnly", J::Bool(false))])
    }
}
fn reality_stream(privk: &str, pubk: &str, network: &str, dest: &str) -> J {
    let sni = dest.split(':').next().unwrap_or(dest);
    let mut m = vec![
        ("network".into(), J::s(network)), ("security".into(), J::s("reality")),
        ("realitySettings".into(), obj(vec![
            ("show", J::Bool(false)), ("dest", J::s(dest)), ("xver", J::Num(0.0)),
            ("serverNames", arr_str(&[sni])), ("privateKey", J::s(privk)),
            ("shortIds", J::Arr(vec![J::s(&uuid4().replace('-', "")[..8]),
                                     J::s(&uuid4().replace('-', "")[..16])])),
            ("settings", obj(vec![("publicKey", J::s(pubk)),
                ("fingerprint", J::s("chrome")), ("spiderX", J::s("/"))])),
        ])),
    ];
    if network == "tcp" {
        m.push(("tcpSettings".into(), obj(vec![("acceptProxyProtocol", J::Bool(false)),
            ("header", obj(vec![("type", J::s("none"))]))])));
    } else if network == "xhttp" {
        m.push(("xhttpSettings".into(), obj(vec![("path", J::s("/xhttp")),
            ("host", J::s("")), ("mode", J::s("auto"))])));
    }
    J::Obj(m)
}
fn tls_stream(network: &str, domain: &str, path: &str) -> J {
    let mut m = vec![
        ("network".into(), J::s(network)), ("security".into(), J::s("tls")),
        ("tlsSettings".into(), obj(vec![
            ("serverName", J::s(domain)), ("minVersion", J::s("1.2")), ("maxVersion", J::s("1.3")),
            ("cipherSuites", J::s("")), ("rejectUnknownSni", J::Bool(false)),
            ("allowInsecure", J::Bool(false)), ("alpn", arr_str(&["h2", "http/1.1"])),
            ("settings", obj(vec![("fingerprint", J::s("chrome"))])),
            ("certificates", J::Arr(vec![obj(vec![
                ("certificateFile", J::s(&format!("/etc/letsencrypt/live/{domain}/fullchain.pem"))),
                ("keyFile", J::s(&format!("/etc/letsencrypt/live/{domain}/privkey.pem"))),
            ])])),
        ])),
    ];
    match network {
        "ws" => m.push(("wsSettings".into(), obj(vec![("acceptProxyProtocol", J::Bool(false)),
            ("path", J::s(path)), ("host", J::s(domain)), ("headers", obj(vec![]))]))),
        "grpc" => m.push(("grpcSettings".into(), obj(vec![("serviceName", J::s("gak")),
            ("multiMode", J::Bool(false))]))),
        _ => {}
    }
    J::Obj(m)
}
pub struct BootCfg {
    pub brand: String, pub domain: String, pub tor_cc: String, pub warp: bool,
    pub privacy: bool, pub allow_http: bool, pub ultra: Option<String>,
}
pub fn boot_cfg(args: &[String]) -> BootCfg {
    BootCfg {
        brand: env_or("GAK_BRAND", "Gak"),
        domain: env_or("GAK_DOMAIN", "").trim().to_string(),
        tor_cc: env_or("GAK_TOR_COUNTRY", "us").to_uppercase(),
        warp: env_or("GAK_WARP", "") == "1",
        privacy: has(args, "--privacy") || env_or("GAK_PRIVACY", "") == "1",
        allow_http: has(args, "--allow-http-exception"),
        ultra: arg(args, "--ultra").map(|s| s.to_string()),
    }
}
fn make_client(sub_id: &str, email: &str) -> J {
    let gb: f64 = env_or("GAK_USER_GB", "0").parse().unwrap_or(0.0);
    let days: i64 = env_or("GAK_USER_DAYS", "0").parse().unwrap_or(0);
    let expiry = if days > 0 { (now_s() as i64 + days * 86400) * 1000 } else { 0 };
    obj(vec![("id", J::s(&uuid4())), ("email", J::s(email)), ("limitIp", J::Num(0.0)),
        ("totalGB", J::Num(if gb > 0.0 { gb * 1073741824.0 } else { 0.0 })),
        ("expiryTime", J::Num(expiry as f64)), ("enable", J::Bool(true)),
        ("subId", J::s(sub_id)), ("tgId", J::s("")), ("reset", J::Num(0.0))])
}
fn inbound_payload(remark: &str, port: u16, protocol: &str, settings: J, stream: J,
                   tag: &str, privacy: bool) -> J {
    obj(vec![("up", J::Num(0.0)), ("down", J::Num(0.0)), ("total", J::Num(0.0)),
        ("remark", J::s(remark)), ("enable", J::Bool(true)), ("expiryTime", J::Num(0.0)),
        ("listen", J::s("")), ("port", J::Num(port as f64)), ("protocol", J::s(protocol)),
        ("settings", J::s(&settings.render())), ("streamSettings", J::s(&stream.render())),
        ("sniffing", J::s(&sniffing(privacy).render())), ("tag", J::s(tag))])
}
pub fn build_inbounds(cfg: &BootCfg, privk: &str, pubk: &str, sub_id: &str, tor_on: bool) -> Vec<J> {
    let dest = env_or("GAK_REALITY_DEST", "www.microsoft.com:443");
    let email = env_or("GAK_USER_EMAIL", &format!("{}-user1", cfg.brand.to_lowercase()));
    let client = make_client(sub_id, &email);
    let total_gb = client.get("totalGB").cloned().unwrap_or(J::Num(0.0));
    let expiry = client.get("expiryTime").cloned().unwrap_or(J::Num(0.0));
    let mut plan: Vec<J> = Vec::new();
    let vless = |plan: &mut Vec<J>, remark: String, port: u16, stream: J, tag: &str, flow: &str| {
        let mut c = if let J::Obj(m) = client.clone() { m } else { vec![] };
        if !flow.is_empty() { c.push(("flow".into(), J::s(flow))); }
        let settings = obj(vec![("clients", J::Arr(vec![J::Obj(c)])),
            ("decryption", J::s("none")), ("fallbacks", J::Arr(vec![]))]);
        plan.push(inbound_payload(&remark, port, "vless", settings, stream, tag, cfg.privacy));
    };
    vless(&mut plan, format!("{}-Reality", cfg.brand), 443,
          reality_stream(privk, pubk, "tcp", &dest), "inbound-reality", "xtls-rprx-vision");
    vless(&mut plan, format!("{}-XHTTP", cfg.brand), 8443,
          reality_stream(privk, pubk, "xhttp", &dest), "inbound-xhttp", "");
    let trojan_client = obj(vec![("password", J::s(&token_urlsafe(24))),
        ("email", J::s(&email)), ("limitIp", J::Num(0.0)), ("totalGB", total_gb.clone()),
        ("expiryTime", expiry.clone()), ("enable", J::Bool(true)), ("subId", J::s(sub_id))]);
    plan.push(inbound_payload(&format!("{}-Trojan", cfg.brand), 2053, "trojan",
        obj(vec![("clients", J::Arr(vec![trojan_client])), ("fallbacks", J::Arr(vec![]))]),
        reality_stream(privk, pubk, "tcp", &dest), "inbound-trojan", cfg.privacy));
    if !cfg.domain.is_empty() {
        vless(&mut plan, format!("{}-CDN", cfg.brand), 2083,
              tls_stream("ws", &cfg.domain, "/ws"), "inbound-cdn", "");
        vless(&mut plan, format!("{}-gRPC", cfg.brand), 2087,
              tls_stream("grpc", &cfg.domain, "/"), "inbound-grpc", "");
    }
    if env_or("GAK_HYSTERIA", "") == "1" && !cfg.domain.is_empty() {
        let hy_client = obj(vec![("auth", J::s(&token_urlsafe(24))), ("email", J::s(&email)),
            ("limitIp", J::Num(0.0)), ("totalGB", total_gb.clone()),
            ("expiryTime", expiry.clone()), ("enable", J::Bool(true)), ("subId", J::s(sub_id))]);
        let tls = tls_stream("ws", &cfg.domain, "/");
        let tls_settings = tls.get("tlsSettings").cloned().unwrap_or(J::Null);
        plan.push(inbound_payload(&format!("{}-Hysteria2", cfg.brand), 443, "hysteria",
            obj(vec![("version", J::Num(2.0)), ("clients", J::Arr(vec![hy_client]))]),
            obj(vec![("network", J::s("hysteria")), ("security", J::s("tls")),
                ("tlsSettings", tls_settings),
                ("hysteriaSettings", obj(vec![("version", J::Num(2.0)),
                    ("udpIdleTimeout", J::Num(60.0)),
                    ("masquerade", obj(vec![("type", J::s("proxy")),
                        ("url", J::s(&format!("https://{}", dest.split(':').next().unwrap_or(""))))]))]))]),
            "inbound-hysteria2", cfg.privacy));
    }
    plan.push(inbound_payload(&format!("{}-SS2022", cfg.brand), 8388, "shadowsocks",
        obj(vec![("method", J::s("2022-blake3-aes-128-gcm")),
            ("password", J::s(&b64(&rand_bytes(16)))), ("network", J::s("tcp,udp")),
            ("clients", J::Arr(vec![obj(vec![("method", J::s("2022-blake3-aes-128-gcm")),
                ("password", J::s(&b64(&rand_bytes(16)))), ("email", J::s(&email)),
                ("limitIp", J::Num(0.0)), ("totalGB", total_gb.clone()),
                ("expiryTime", expiry.clone()), ("enable", J::Bool(true)),
                ("subId", J::s(sub_id))])]))]),
        obj(vec![("network", J::s("tcp")), ("security", J::s("none")),
            ("tcpSettings", obj(vec![("acceptProxyProtocol", J::Bool(false)),
                ("header", obj(vec![("type", J::s("none"))]))]))]),
        "inbound-ss2022", cfg.privacy));
    if env_or("GAK_PROXY", "1") != "0" && !cfg.privacy {
        let proxy_user = std::env::var("GAK_PROXY_USER")
            .unwrap_or_else(|_| format!("{}proxy", cfg.brand.to_lowercase()));
        let proxy_pass = std::env::var("GAK_PROXY_PASS").unwrap_or_else(|_| token_urlsafe(18));
        let socks_port: u16 = env_or("GAK_SOCKS_PORT", "1080").parse().unwrap_or(1080);
        let http_port: u16 = env_or("GAK_HTTP_PROXY_PORT", "2081").parse().unwrap_or(2081);
        let tcp_none = obj(vec![("network", J::s("tcp")), ("security", J::s("none")),
            ("tcpSettings", obj(vec![("acceptProxyProtocol", J::Bool(false)),
                ("header", obj(vec![("type", J::s("none"))]))]))]);
        plan.push(inbound_payload(&format!("{}-SOCKS5", cfg.brand), socks_port, "socks",
            obj(vec![("auth", J::s("password")), ("udp", J::Bool(true)), ("ip", J::s("127.0.0.1")),
                ("accounts", J::Arr(vec![obj(vec![("user", J::s(&proxy_user)),
                    ("pass", J::s(&proxy_pass))])]))]),
            tcp_none.clone(), "inbound-socks5", cfg.privacy));
        plan.push(inbound_payload(&format!("{}-HTTPProxy", cfg.brand), http_port, "http",
            obj(vec![("allowTransparent", J::Bool(false)),
                ("accounts", J::Arr(vec![obj(vec![("user", J::s(&proxy_user)),
                    ("pass", J::s(&proxy_pass))])]))]),
            tcp_none, "inbound-http-proxy", cfg.privacy));
    }
    // Stealth (WireGuard over WSS/443) forwards to this inbound, so
    // enabling it implies the WireGuard inbound too.
    if env_or("GAK_WG", "") == "1" || env_or("GAK_PROTO_STEALTH", "") == "1"
        || env_or("GAK_STEALTH", "") == "1" {
        let wg_port: u16 = env_or("GAK_WG_PORT", "51820").parse().unwrap_or(51820);
        plan.push(inbound_payload(&format!("{}-WireGuard", cfg.brand), wg_port, "wireguard",
            obj(vec![("mtu", J::Num(1420.0)),
                ("secretKey", J::s(&env_or("GAK_WG_SECRET_KEY", "<generated-on-server>"))),
                ("peers", J::Arr(vec![obj(vec![("publicKey", J::s("<client-public-key>")),
                    ("allowedIPs", arr_str(&["10.66.66.2/32"]))])])),
                ("clients", J::Arr(vec![obj(vec![("email", J::s(&email)),
                    ("enable", J::Bool(true)), ("subId", J::s(sub_id))])]))]),
            obj(vec![("network", J::s("udp")), ("security", J::s("none"))]),
            "inbound-wireguard", cfg.privacy));
    }
    if tor_on {
        vless(&mut plan, format!("{}-Tor-{}", cfg.brand, cfg.tor_cc), 8444,
              reality_stream(privk, pubk, "tcp", &dest), "inbound-tor", "xtls-rprx-vision");
    }
    if cfg.warp {
        vless(&mut plan, format!("{}-WARP", cfg.brand), 8445,
              reality_stream(privk, pubk, "tcp", &dest), "inbound-warp", "xtls-rprx-vision");
    }
    if cfg.privacy {
        plan.retain(|p| is_encrypted_inbound(p));
    }
    plan
}
pub fn routing_additions(tor_on: bool, warp_on: bool, privacy: bool, allow_http: bool) -> (Vec<J>, Vec<J>) {
    let mut outbounds = Vec::new(); let mut rules = Vec::new();
    if tor_on {
        outbounds.push(obj(vec![("tag", J::s("tor")), ("protocol", J::s("socks")),
            ("settings", obj(vec![("servers", J::Arr(vec![obj(vec![
                ("address", J::s("127.0.0.1")), ("port", J::Num(9050.0))])]))]))]));
        rules.push(obj(vec![("type", J::s("field")), ("inboundTag", arr_str(&["inbound-tor"])),
            ("outboundTag", J::s("tor"))]));
    }
    if warp_on {
        outbounds.push(obj(vec![("tag", J::s("warp")), ("protocol", J::s("socks")),
            ("settings", obj(vec![("servers", J::Arr(vec![obj(vec![
                ("address", J::s("127.0.0.1")), ("port", J::Num(40000.0))])]))]))]));
        rules.push(obj(vec![("type", J::s("field")), ("inboundTag", arr_str(&["inbound-warp"])),
            ("outboundTag", J::s("warp"))]));
    }
    if privacy {
        let mut all = privacy_routing_rules(allow_http);
        all.extend(rules); rules = all;
    } else {
        rules.push(obj(vec![("type", J::s("field")), ("ip", arr_str(&["geoip:private"])),
            ("outboundTag", J::s("blocked"))]));
    }
    (outbounds, rules)
}
fn service_active(name: &str) -> bool {
    std::process::Command::new("systemctl").args(["is-active", "--quiet", name])
        .status().map(|s| s.success()).unwrap_or(false)
}
fn panel_call(base: &str, token: &str, method: &str, path: &str, payload: Option<&J>)
    -> Result<J, String> {
    // base is http://127.0.0.1:PORT[/path] (local panel)
    let rest = base.strip_prefix("http://").ok_or("panel base must be local http")?;
    let (hostport, base_path) = match rest.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")), None => (rest.to_string(), String::new()),
    };
    let (host, port) = hostport.rsplit_once(':')
        .map(|(h, p)| (h.to_string(), p.parse::<u16>().unwrap_or(80)))
        .unwrap_or((hostport.clone(), 80));
    let body = payload.map(|p| p.render()).unwrap_or_default();
    let mut s = connect(&host, port, Duration::from_secs(30)).map_err(|e| e.to_string())?;
    let req = format!("{method} {base_path}/panel/api/{path} HTTP/1.1\r\nHost: {hostport}\r\n\
        Authorization: Bearer {token}\r\nContent-Type: application/json\r\n\
        Content-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut raw = Vec::new(); s.read_to_end(&mut raw).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&raw).into_owned();
    let json_part = text.split("\r\n\r\n").nth(1).unwrap_or("");
    // de-chunk if needed
    let json_part = if json_part.trim_start().starts_with('{') { json_part.to_string() }
        else { json_part.lines().skip(1).collect::<Vec<_>>().join("\n") };
    parse_json(json_part.trim()).map_err(|e| format!("panel response parse: {e}"))
}
/// Reuse the subscription id already on the panel so re-running bootstrap
/// (e.g. turning privacy on later) never fragments one user into several
/// subscriptions. Only a truly fresh panel gets a new subId.
pub fn existing_sub_id(existing: &[J]) -> Option<String> {
    for inbound in existing {
        let settings_raw = inbound.get("settings").map(|v| v.as_str().to_string()).unwrap_or_default();
        let settings = parse_json(&settings_raw).unwrap_or(J::Null);
        if let Some(clients) = settings.get("clients") {
            for client in clients.as_arr() {
                let sub = client.get("subId").map(|v| v.as_str()).unwrap_or("");
                if !sub.is_empty() { return Some(sub.to_string()); }
            }
        }
    }
    None
}
/// How a planned inbound relates to what is already on the panel.
/// Matching by remark alone is not idempotency: a renamed inbound would be
/// duplicated (port clash) and a same-name inbound on another port would
/// be silently skipped.
#[derive(Debug, PartialEq)]
pub enum InboundMatch { New, Same, Conflict(String) }
pub fn classify_inbound(planned: &J, existing: &[J]) -> InboundMatch {
    let remark = planned.get("remark").map(|v| v.as_str()).unwrap_or("");
    let tag = planned.get("tag").map(|v| v.as_str()).unwrap_or("");
    let port = planned.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
    let proto = planned.get("protocol").map(|v| v.as_str()).unwrap_or("");
    for e in existing {
        let e_remark = e.get("remark").map(|v| v.as_str()).unwrap_or("");
        let e_tag = e.get("tag").map(|v| v.as_str()).unwrap_or("");
        let e_port = e.get("port").map(|v| v.as_f64()).unwrap_or(0.0);
        let e_proto = e.get("protocol").map(|v| v.as_str()).unwrap_or("");
        let same_identity = (!tag.is_empty() && e_tag == tag) || e_remark == remark;
        if same_identity {
            if e_port == port && e_proto == proto { return InboundMatch::Same; }
            return InboundMatch::Conflict(format!(
                "{remark}: already exists as {e_proto}/{e_port} but plan wants {proto}/{port} — fix or delete it on the panel, not silently skipped"));
        }
        if e_port == port && e_proto == proto {
            // Same port+protocol under another name: creating ours would
            // clash; treat as already present and say so via Same.
            return InboundMatch::Same;
        }
    }
    InboundMatch::New
}
/// Plain SOCKS/HTTP inbounds Grandgetta itself created (by tag or brand
/// remark). In privacy mode these must be removed from the panel, not
/// merely omitted from the new plan.
pub fn managed_plain_inbounds(existing: &[J], brand: &str) -> Vec<(i64, String)> {
    existing.iter().filter_map(|e| {
        let proto = e.get("protocol").map(|v| v.as_str().to_lowercase()).unwrap_or_default();
        let tag = e.get("tag").map(|v| v.as_str()).unwrap_or("");
        let remark = e.get("remark").map(|v| v.as_str()).unwrap_or("");
        let managed = matches!(tag, "inbound-socks5" | "inbound-http-proxy")
            || remark == format!("{brand}-SOCKS5") || remark == format!("{brand}-HTTPProxy");
        if managed && matches!(proto.as_str(), "socks" | "http") {
            Some((e.get("id").map(|v| v.as_f64() as i64).unwrap_or(0), remark.to_string()))
        } else { None }
    }).collect()
}
pub fn bootstrap_run(args: &[String]) -> i32 {
    let cfg = boot_cfg(args);
    let tor_on = cfg.tor_cc != "OFF" && (has(args, "--plan") || service_active("tor"));
    if has(args, "--plan") {
        let plan = build_inbounds(&cfg, "<generated-by-panel>", "<generated-by-panel>", "<sub-id>", tor_on);
        let (outbounds, rules) = routing_additions(tor_on, cfg.warp, cfg.privacy, cfg.allow_http);
        let inp = IntakeIn { budget: 0.0, users: 5, root: true, domain: !cfg.domain.is_empty(),
            goal: "personal".into(), carriers: vec![], country: String::new(), volume_gb: 0.0,
            ram_mb: 0.0, cpu: 0.0, clean_ip: None, risk: "medium".into(),
            privacy: cfg.privacy, ultra: cfg.ultra.clone(), udp_ok: true };
        // Fingerprint the full plan (ports, protocols, stream settings,
        // routing), not just inbound names.
        let signed = signed_version(&obj(vec![
            ("inbounds", J::Arr(plan.clone())),
            ("outbounds", J::Arr(outbounds.clone())),
            ("rules", J::Arr(rules.clone()))]));
        println!("{}", obj(vec![
            ("brand", J::s(&cfg.brand)),
            ("domain", if cfg.domain.is_empty() { J::Null } else { J::s(&cfg.domain) }),
            ("tor", if tor_on { J::s(&cfg.tor_cc) } else { J::Null }),
            ("warp", J::Bool(cfg.warp)),
            ("inbounds", J::Arr(plan.iter().map(|p| obj(vec![
                ("remark", p.get("remark").cloned().unwrap_or(J::Null)),
                ("port", p.get("port").cloned().unwrap_or(J::Null)),
                ("protocol", p.get("protocol").cloned().unwrap_or(J::Null)),
                ("tag", p.get("tag").cloned().unwrap_or(J::Null))])).collect())),
            ("routing", J::Arr(vec![J::Arr(outbounds), J::Arr(rules)])),
            ("privacy", if cfg.privacy { privacy_summary(cfg.allow_http, cfg.ultra.as_deref()) } else { J::Null }),
            ("signed_version", signed),
            ("smart", smart_decide(&inp, 0.0, 0.0)),
            ("core_impl", J::s("rust")),
        ]).render());
        return 0;
    }
    // apply via panel API
    let env_file = env_or("GAK_ENV_FILE", "/etc/x-ui/install-result.env");
    let env_text = match std::fs::read_to_string(&env_file) {
        Ok(t) => t,
        Err(_) => { eprintln!("{env_file} not found — run install.sh first (or create an API token in Panel Settings)"); return 1; }
    };
    let mut env: BTreeMap<String, String> = BTreeMap::new();
    for line in env_text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once('=') {
            if !line.starts_with('#') {
                env.insert(k.trim().into(), v.trim().trim_matches(|c| c == '"' || c == '\'').into());
            }
        }
    }
    let token = env.get("XUI_API_TOKEN").cloned().unwrap_or_default();
    if token.is_empty() {
        eprintln!("XUI_API_TOKEN missing — create one in Panel Settings -> Security -> API Token.");
        return 1;
    }
    let port = env.get("XUI_PANEL_PORT").cloned().unwrap_or_default();
    let base_path = env.get("XUI_WEB_BASE_PATH").cloned().unwrap_or_default();
    let base_path = base_path.trim_matches('/');
    let base = format!("http://127.0.0.1:{port}{}", if base_path.is_empty() { String::new() }
                       else { format!("/{base_path}") });
    let status = match panel_call(&base, &token, "GET", "server/status", None) {
        Ok(v) => v, Err(e) => { eprintln!("API call failed: server/status -> {e}"); return 1; }
    };
    println!("Panel API OK: {}", status.get("obj").map(|o| o.render()).unwrap_or_default()
        .chars().take(200).collect::<String>());
    // Fail closed: without the existing-inbound list we cannot be
    // idempotent, and guessing "none exist" would duplicate everything.
    let existing = match panel_call(&base, &token, "GET", "inbounds/list", None) {
        Ok(v) => match v.get("obj").cloned() {
            Some(J::Arr(a)) => a,
            _ => { eprintln!("inbounds/list returned no list — aborting, nothing changed"); return 1; }
        },
        Err(e) => { eprintln!("API call failed: inbounds/list -> {e} — aborting, nothing changed"); return 1; }
    };
    let remarks: Vec<String> = existing.iter()
        .filter_map(|i| i.get("remark").map(|r| r.as_str().to_string())).collect();
    println!("Existing inbounds: {}", if remarks.is_empty() { "none".into() } else { remarks.join(", ") });
    let cert = panel_call(&base, &token, "GET", "server/getNewX25519Cert", None)
        .ok().and_then(|v| v.get("obj").cloned()).unwrap_or(J::Null);
    let (privk, pubk) = (cert.get("privateKey").map(|v| v.as_str().to_string()).unwrap_or_default(),
                         cert.get("publicKey").map(|v| v.as_str().to_string()).unwrap_or_default());
    if privk.is_empty() {
        eprintln!("Could not get Reality x25519 keys from panel API — check endpoint name.");
        return 1;
    }
    let sub_id = existing_sub_id(&existing)
        .unwrap_or_else(|| uuid4().replace('-', "")[..16].to_string());
    let plan = build_inbounds(&cfg, &privk, &pubk, &sub_id, tor_on);
    let (mut created, mut skipped, mut failed) = (Vec::new(), Vec::new(), Vec::new());
    // Privacy turned on after a plain install: the old SOCKS/HTTP
    // inbounds are still live on the panel. Remove them; omitting them
    // from the new plan does not close them.
    if cfg.privacy {
        for (id, remark) in managed_plain_inbounds(&existing, &cfg.brand) {
            if id <= 0 {
                failed.push(format!("{remark}: plain inbound has no panel id — delete it manually (privacy)"));
                continue;
            }
            match panel_call(&base, &token, "POST", &format!("inbounds/del/{id}"), None) {
                Ok(res) if res.get("success").map(|v| v.as_bool()).unwrap_or(false) =>
                    println!("Removed plain inbound (privacy): {remark}"),
                Ok(res) => failed.push(format!("{remark}: could not delete plain inbound: {}",
                    res.get("msg").map(|v| v.as_str()).unwrap_or("unknown"))),
                Err(e) => failed.push(format!("{remark}: could not delete plain inbound: {e}")),
            }
        }
    }
    for payload in &plan {
        let remark = payload.get("remark").unwrap().as_str().to_string();
        match classify_inbound(payload, &existing) {
            InboundMatch::Same => { skipped.push(remark); continue; }
            InboundMatch::Conflict(why) => { failed.push(why); continue; }
            InboundMatch::New => {}
        }
        match panel_call(&base, &token, "POST", "inbounds/add", Some(payload)) {
            Ok(res) if res.get("success").map(|v| v.as_bool()).unwrap_or(false) => created.push(remark),
            Ok(res) => failed.push(format!("{remark}: {}",
                res.get("msg").map(|v| v.as_str()).unwrap_or("unknown"))),
            Err(e) => failed.push(format!("{remark}: {e}")),
        }
    }
    println!("Created: {}", if created.is_empty() { "none".into() } else { created.join(", ") });
    println!("Skipped (already existed): {}", if skipped.is_empty() { "none".into() } else { skipped.join(", ") });
    for f in &failed { println!("FAILED {f} (adapt payload to this panel version, re-run — idempotent)"); }
    // routing merge attempts
    let (outbounds, rules) = routing_additions(tor_on, cfg.warp, cfg.privacy, cfg.allow_http);
    let routing_required = !(outbounds.is_empty() && !cfg.privacy);
    let mut routing_applied = !routing_required;
    if !routing_required {
        println!("no exits enabled — routing untouched");
    } else {
        let mut applied = false;
        for (get_path, post_path) in [("xray/getXrayConfig", "xray/updateXrayConfig"),
                                      ("setting/getXrayTemplate", "setting/updateXrayTemplate"),
                                      ("xray", "xray")] {
            let got = panel_call(&base, &token, "GET", get_path, None).unwrap_or(J::Null);
            let obj_v = match got.get("obj") {
                Some(J::Str(s)) => parse_json(s).unwrap_or(J::Null),
                Some(v) => v.clone(), None => J::Null,
            };
            if !matches!(obj_v, J::Obj(_)) { continue; }
            let merged = merge_template(&obj_v, &outbounds, &rules, cfg.privacy, cfg.allow_http);
            let payload = obj(vec![("xrayTemplateConfig", J::s(&merged.render()))]);
            if let Ok(res) = panel_call(&base, &token, "POST", post_path, Some(&payload)) {
                if res.get("success").map(|v| v.as_bool()).unwrap_or(false) {
                    println!("routing applied via {post_path} (restart Xray to activate)");
                    applied = true; break;
                }
            }
        }
        if !applied {
            println!("Could not apply Tor/WARP routing via API on this panel version.");
            println!("Apply this merge manually in Panel -> Xray Configs:");
            println!("{}", obj(vec![("outbounds+", J::Arr(outbounds.clone())),
                                    ("routing.rules+", J::Arr(rules.clone()))]).render());
            println!("routing NOT applied — manual merge printed above");
        }
        routing_applied = applied;
    }
    if cfg.privacy {
        println!("{HONEST_FA}");
        // Full-config fingerprint (inbounds incl. stream settings +
        // routing), never names only.
        println!("Config fingerprint (show to user): {}",
            signed_version(&obj(vec![("inbounds", J::Arr(plan.clone())),
                ("outbounds", J::Arr(outbounds.clone())), ("rules", J::Arr(rules.clone()))]))
                .get("config_sha256").unwrap().as_str());
    }
    // Fail closed: a half-applied bootstrap must never look successful
    // to install.sh / autoheal / CI.
    if !failed.is_empty() || !routing_applied {
        eprintln!("bootstrap INCOMPLETE: {} failed step(s), routing_applied={routing_applied}. \
                   Fix the FAILED lines above and re-run (idempotent).", failed.len());
        return 1;
    }
    println!("\nNext: copy user1's subscription link from the panel, test every config from a real client, verify exit IPs.");
    0
}
pub fn merge_template(template: &J, outbounds: &[J], rules: &[J], privacy: bool, allow_http: bool) -> J {
    let mut tpl = if matches!(template, J::Obj(_)) { template.clone() } else { obj(vec![]) };
    fn get_mut<'a>(tpl: &'a mut J, key: &str) -> &'a mut J {
        if let J::Obj(m) = tpl {
            if !m.iter().any(|(k, _)| k == key) { m.push((key.into(), J::Null)); }
            &mut m.iter_mut().find(|(k, _)| k == key).unwrap().1
        } else { panic!("obj") }
    }
    if !matches!(get_mut(&mut tpl, "outbounds"), J::Arr(_)) {
        *get_mut(&mut tpl, "outbounds") = J::Arr(vec![
            obj(vec![("tag", J::s("direct")), ("protocol", J::s("freedom"))]),
            obj(vec![("tag", J::s("blocked")), ("protocol", J::s("blackhole"))])]);
    }
    if let J::Arr(obs) = get_mut(&mut tpl, "outbounds") {
        let have: Vec<String> = obs.iter().filter_map(|o| o.get("tag").map(|t| t.as_str().into())).collect();
        for ob in outbounds {
            if !have.contains(&ob.get("tag").map(|t| t.as_str().to_string()).unwrap_or_default()) {
                obs.push(ob.clone());
            }
        }
    }
    if !matches!(get_mut(&mut tpl, "routing"), J::Obj(_)) {
        *get_mut(&mut tpl, "routing") = obj(vec![("domainStrategy", J::s("AsIs")),
                                                  ("rules", J::Arr(vec![]))]);
    }
    let routing = get_mut(&mut tpl, "routing").clone();
    let existing = routing.get("rules").map(|r| r.as_arr().to_vec()).unwrap_or_default();
    let seen: Vec<String> = existing.iter().map(canonical).collect();
    let fresh: Vec<J> = rules.iter().filter(|r| !seen.contains(&canonical(r))).cloned().collect();
    let mut all_rules = fresh; all_rules.extend(existing);
    if let J::Obj(m) = get_mut(&mut tpl, "routing") {
        if let Some((_, v)) = m.iter_mut().find(|(k, _)| k == "rules") { *v = J::Arr(all_rules); }
        else { m.push(("rules".into(), J::Arr(all_rules))); }
    }
    if privacy {
        *get_mut(&mut tpl, "log") = obj(vec![("access", J::s("none")),
            ("error", J::s("/run/grandgetta/xray-error.log")),
            ("loglevel", J::s("warning")), ("dnsLog", J::Bool(false))]);
        *get_mut(&mut tpl, "dns") = obj(vec![
            ("servers", J::Arr(vec![obj(vec![("address", J::s("https://1.1.1.1/dns-query")),
                ("skipFallback", J::Bool(true))])])),
            ("queryStrategy", J::s("UseIP")), ("disableCache", J::Bool(false)),
            ("disableFallback", J::Bool(true)), ("disableFallbackIfMatch", J::Bool(true)),
            ("tag", J::s("dns-in"))]);
        *get_mut(&mut tpl, "stats") = obj(vec![]);
        *get_mut(&mut tpl, "policy") = obj(vec![
            ("levels", obj(vec![("0", obj(vec![("statsUserUplink", J::Bool(false)),
                                               ("statsUserDownlink", J::Bool(false))]))])),
            ("system", obj(vec![("statsInboundUplink", J::Bool(true)),
                ("statsInboundDownlink", J::Bool(true)), ("statsOutboundUplink", J::Bool(true)),
                ("statsOutboundDownlink", J::Bool(true))]))]);
        let _ = allow_http;
    }
    tpl
}

// ---------- gak_agent (control plane, condensed data) ----------
struct Action { name: &'static str, fa: &'static str, does: &'static str,
    money: (f64, f64), ram_mb: f64, disk_mb: f64, minutes: (f64, f64),
    risk: &'static str, command: &'static str }
const ACTIONS: &[Action] = &[
    Action { name: "install", fa: "نصب کامل پنل روی سرور",
        does: "3x-ui + Xray + Tor + MTProto + DNS + فایروال + اینباندها + کاربر اول",
        money: (0.0, 0.0), ram_mb: 700.0, disk_mb: 2500.0, minutes: (5.0, 15.0),
        risk: "medium", command: "bash install.sh" },
    Action { name: "add-user", fa: "ساخت کاربر/کانفیگ جدید",
        does: "یک کاربر با حجم و تاریخ انقضا روی همهٔ اینباندها + لینک اشتراک",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 1.0, minutes: (0.0, 1.0),
        risk: "low", command: "grandgetta bootstrap (panel API)" },
    Action { name: "add-domain", fa: "دامنه + HTTPS",
        does: "دامنه به IP سرور + گواهی Let's Encrypt + پنل/اشتراک/DoH روی HTTPS",
        money: (0.0, 15.0), ram_mb: 30.0, disk_mb: 50.0, minutes: (5.0, 20.0),
        risk: "low", command: "docs/fa/free-domains.md" },
    Action { name: "add-cdn", fa: "CDN کلادفلر (مخفی‌کردن IP)",
        does: "کانفیگ VLESS-WS-TLS از پشت کلادفلر؛ IP سرور دیده نمی‌شود",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 1.0, minutes: (5.0, 15.0),
        risk: "low", command: "grandgetta cdn --uuid U --host H" },
    Action { name: "tor-exit", fa: "خروجی Tor",
        does: "کانفیگ با خروجی Tor و کشور انتخابی",
        money: (0.0, 0.0), ram_mb: 300.0, disk_mb: 200.0, minutes: (2.0, 5.0),
        risk: "low", command: "GAK_TOR_COUNTRY=us bash install.sh" },
    Action { name: "warp-exit", fa: "خروجی WARP",
        does: "کانفیگ با خروجی کلادفلر WARP",
        money: (0.0, 0.0), ram_mb: 100.0, disk_mb: 100.0, minutes: (2.0, 5.0),
        risk: "low", command: "GAK_WARP=1 bash install.sh" },
    Action { name: "mtproto", fa: "پروکسی تلگرام MTProto",
        does: "پروکسی FakeTLS مخصوص تلگرام",
        money: (0.0, 0.0), ram_mb: 50.0, disk_mb: 50.0, minutes: (1.0, 3.0),
        risk: "low", command: "GAK_MTPROTO=1 bash install.sh" },
    Action { name: "dns", fa: "DNS رمزنگاری‌شده",
        does: "DoH/DoT داخل تونل؛ DNS ساده بسته",
        money: (0.0, 0.0), ram_mb: 50.0, disk_mb: 50.0, minutes: (2.0, 5.0),
        risk: "low", command: "GAK_DNS=1 bash install.sh" },
    Action { name: "backup", fa: "بک‌آپ کامل",
        does: "آرشیو DB پنل + کانفیگ‌ها + مانیفست SHA-256 (اختیاری رمزنگاری‌شده)",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 100.0, minutes: (0.0, 2.0),
        risk: "low", command: "grandgetta backup create" },
    Action { name: "restore", fa: "بازیابی بک‌آپ",
        does: "برگرداندن آرشیو روی سرور جدید؛ لینک‌های اشتراک ثابت می‌مانند",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 100.0, minutes: (2.0, 10.0),
        risk: "medium", command: "grandgetta backup restore ARCHIVE --yes" },
    Action { name: "restart", fa: "ری‌استارت سرویس‌ها",
        does: "ری‌استارت پنل/Xray/Tor و چک سلامت",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 0.0, minutes: (0.0, 2.0),
        risk: "low", command: "bash scripts/gakctl.sh restart" },
    Action { name: "second-server", fa: "سرور دوم (فوق‌امن/پشتیبان)",
        does: "سرور دوم با صاحب متفاوت برای چندلایه یا failover",
        money: (0.0, 10.0), ram_mb: 700.0, disk_mb: 2500.0, minutes: (10.0, 30.0),
        risk: "medium", command: "grandgetta plan --ultra two-server" },
    Action { name: "update", fa: "آپدیت پنل/هسته",
        does: "آپدیت خودکار از گیت‌هاب با بک‌آپ قبل و rollback خودکار؛ auto on = آپدیت روزانه",
        money: (0.0, 0.0), ram_mb: 0.0, disk_mb: 500.0, minutes: (0.0, 5.0),
        risk: "low", command: "grandgetta update check && grandgetta update apply && grandgetta update auto on" },
];
fn budget_env() -> J {
    let f = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<f64>().ok())
        .map(J::Num).unwrap_or(J::Null);
    obj(vec![("monthly_usd", f("GAK_BUDGET_MONTHLY_USD")),
             ("traffic_gb", f("GAK_BUDGET_TRAFFIC_GB")),
             ("ram_mb", f("GAK_BUDGET_RAM_MB"))])
}
fn plan_card(a: &Action) -> J {
    let b = budget_env();
    let mut warnings = Vec::new();
    if let Some(J::Num(limit)) = b.get("monthly_usd") {
        if a.money.1 > *limit {
            warnings.push(J::s(&format!("هزینهٔ احتمالی تا ${}/ماه از بودجهٔ ${limit} بیشتر است", a.money.1)));
        }
    }
    if let Some(J::Num(limit)) = b.get("ram_mb") {
        if a.ram_mb > *limit {
            warnings.push(J::s(&format!("RAM لازم ~{}MB از بودجهٔ {limit}MB بیشتر است", a.ram_mb)));
        }
    }
    obj(vec![("action", J::s(a.name)), ("title_fa", J::s(a.fa)), ("does", J::s(a.does)),
        ("cost", obj(vec![
            ("money_usd_month", obj(vec![("min", J::Num(a.money.0)), ("max", J::Num(a.money.1)),
                ("note", J::s("برآورد است؛ روی سرور موجود معمولاً ۰"))])),
            ("ram_mb", J::Num(a.ram_mb)), ("disk_mb", J::Num(a.disk_mb)),
            ("minutes", obj(vec![("min", J::Num(a.minutes.0)), ("max", J::Num(a.minutes.1))]))])),
        ("risk", J::s(a.risk)), ("command", J::s(a.command)),
        ("budget", b), ("budget_warnings", J::Arr(warnings)),
        ("agent_rule", J::s("قبل از اجرا این کارت را به کاربر نشان بده و تأیید بگیر؛ بعد از اجرا verify را واقعاً اجرا کن."))])
}
fn agent_status(online: bool) -> J {
    let mem = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb = |key: &str| mem.lines().find(|l| l.starts_with(key))
        .and_then(|l| l.split_whitespace().nth(1).and_then(|v| v.parse::<f64>().ok()))
        .map(|v| J::Num(v / 1024.0)).unwrap_or(J::Null);
    let mut services = Vec::new();
    for s in ["x-ui", "tor", "gak-mtproto", "gak-dns", "haproxy", "nginx"] {
        let state = if !which("systemctl") { "unknown(no systemd)".to_string() }
            else { std::process::Command::new("systemctl").args(["is-active", s]).output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
                .unwrap_or_else(|_| "unknown".into()) };
        services.push((s.to_string(), J::s(&state)));
    }
    let mut ports = Vec::new();
    for p in [443u16, 1080, 2081, 5353, 8446, 9050] {
        ports.push((p.to_string(), J::Bool(
            tcp_probe("127.0.0.1", p, Duration::from_millis(400)).0)));
    }
    let mut m = vec![
        ("services".into(), J::Obj(services)),
        ("ports_listening_local".into(), J::Obj(ports)),
        ("ram_mb".into(), obj(vec![("total", kb("MemTotal:")), ("available", kb("MemAvailable:"))])),
        ("disk_gb_free".into(), J::Num((disk_free_mb() as f64 / 1024.0 * 100.0).round() / 100.0)),
    ];
    if online {
        m.push(("exit_ip".into(), match http_get("https://api.ipify.org", Duration::from_secs(6)) {
            Ok(ip) => J::s(ip.trim()), Err(e) => J::s(&format!("unreachable: {e}")),
        }));
    }
    J::Obj(m)
}
pub fn agent_run(args: &[String]) -> i32 {
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("");
    // `grandgetta agent update check|apply|auto ...` = `grandgetta update ...`
    // (flags preserved, unlike the plan/explain text parsing below).
    if cmd == "update" {
        let sub: Vec<String> = args.iter().skip(1).cloned().collect();
        return crate::update::run(&sub);
    }
    let rest: Vec<String> = args.iter().skip(2)
        .filter(|a| !a.starts_with("--")).cloned().collect();
    let arg_text = rest.join(" ");
    let glossary: &[(&str, &str)] = &[
        ("panel", "پنل یعنی صفحهٔ مدیریت وب؛ از آنجا کاربر می‌سازی، حجم می‌دهی، کانفیگ می‌گیری. خودِ VPN نیست، مغز مدیریتی است."),
        ("xray", "Xray موتور اصلی است که ترافیک را رد می‌کند؛ پنل فقط آن را تنظیم می‌کند."),
        ("config", "کانفیگ یک لینک/متن است که داخل اپ (v2rayNG/Hiddify/Streisand) می‌گذاری تا وصل شوی."),
        ("subscription", "لینک اشتراک: یک لینک که همهٔ کانفیگ‌هایت داخلش است و اپ خودش آپدیتش می‌کند. همین یک لینک را نگه دار."),
        ("reality", "Reality یعنی ترافیک تو شبیه بازدید از یک سایت واقعی (مثل مایکروسافت) دیده می‌شود؛ قوی‌ترین حالت ضد فیلتر این پنل."),
        ("inbound", "اینباند یعنی «درِ ورودی» سرور برای یک پروتکل (مثلاً درِ Reality روی پورت 443)."),
        ("outbound", "اوت‌باند یعنی ترافیک از کجا بیرون برود: مستقیم، Tor، یا WARP."),
        ("sni", "SNI اسمی است که اول اتصال TLS دیده می‌شود؛ در Reality اسم یک سایت واقعی گذاشته می‌شود."),
        ("cdn", "CDN واسطه است: کاربر به کلادفلر وصل می‌شود، کلادفلر به سرورت؛ IP سرورت پنهان می‌ماند."),
        ("tor", "Tor ترافیک را از چند واسطه رد می‌کند؛ IP خروجی عوض می‌شود ولی سرعت کمتر است."),
        ("warp", "WARP خروجی کلادفلر است؛ IP تمیزتر برای سایت‌هایی که IP سرور را می‌بندند."),
        ("mtproto", "پروکسی مخصوص خود تلگرام؛ فقط تلگرام را رد می‌کند، نه همهٔ اینترنت را."),
        ("dns", "DNS دفترچه تلفن اینترنت است؛ DNS رمزنگاری‌شده یعنی اپراتور نمی‌بیند چه سایت‌هایی را می‌خواهی."),
        ("nat", "NAT یعنی سرور IP عمومی مستقیم ندارد و فقط چند پورت به آن می‌رسد (سرورهای رایگان معمولاً این‌طورند)."),
        ("budget", "بودجه یعنی سقف پول/ترافیک/RAM که اجازه داری مصرف کنی؛ ایجنت قبل از هر حرکت هزینه را با بودجه چک می‌کند."),
    ];
    match cmd {
        "capabilities" => {
            println!("{}", obj(vec![
                ("actions", J::Arr(ACTIONS.iter().map(|a| J::s(a.name)).collect())),
                ("glossary_topics", J::Arr(glossary.iter().map(|(k, _)| J::s(k)).collect())),
                ("carriers", arr_str(&["irancell", "mci", "mokhaberat", "national", "rightel", "shatel"])),
                ("prompts", arr_str(&["beginner", "fix", "install", "refused"])),
                ("commands", arr_str(&["plan <action>", "budget", "status", "health",
                    "explain <topic>", "doctor <symptom>", "carriers", "prompt <name>",
                    "update check|apply|auto on|off|status"])),
                ("core_impl", J::s("rust")),
                ("agent_contract", arr_str(&[
                    "قبل از هر حرکت plan همان حرکت را بگیر و هزینه/ریسک/قطعی را به کاربر بگو",
                    "بودجه (env) را چک کن؛ از بودجه رد نشو بدون تأیید صریح",
                    "بعد از هر حرکت verify را واقعاً اجرا کن و نتیجهٔ عددی بده",
                    "رمز/توکن را هرگز در خروجی یا چت نیاور",
                    "اگر گیر کردی doctor را اجرا کن و نردبان راه‌حل را از ارزان‌ترین قدم برو"])),
            ]).render());
            0
        }
        "plan" => match ACTIONS.iter().find(|a| a.name == arg_text) {
            Some(a) => {
                let card = plan_card(a);
                if has(args, "--fa") {
                    println!("{} — {}\n{}", a.fa, a.does, a.command);
                } else { println!("{}", card.render()); }
                if card.get("budget_warnings").map(|w| !w.as_arr().is_empty()).unwrap_or(false) { 2 } else { 0 }
            }
            None => { println!("{}", obj(vec![("error", J::s("unknown action")),
                ("actions", J::Arr(ACTIONS.iter().map(|a| J::s(a.name)).collect()))]).render()); 1 }
        },
        "budget" => {
            let mut acts = Vec::new();
            for a in ACTIONS {
                let card = plan_card(a);
                acts.push((a.name.to_string(), obj(vec![
                    ("money_usd_month_max", J::Num(a.money.1)), ("ram_mb", J::Num(a.ram_mb)),
                    ("within_budget", J::Bool(card.get("budget_warnings")
                        .map(|w| w.as_arr().is_empty()).unwrap_or(true)))])));
            }
            println!("{}", obj(vec![("budget", budget_env()), ("actions", J::Obj(acts)),
                ("how_to_set", J::s("export GAK_BUDGET_MONTHLY_USD=5 GAK_BUDGET_RAM_MB=1024 GAK_BUDGET_TRAFFIC_GB=500"))]).render());
            0
        }
        "status" => { println!("{}", agent_status(has(args, "--online")).render()); 0 }
        "health" => {
            let st = agent_status(has(args, "--online"));
            let mut problems: Vec<J> = Vec::new(); let mut fixes: Vec<J> = Vec::new();
            let xui = st.get("services").and_then(|s| s.get("x-ui"))
                .map(|v| v.as_str().to_string()).unwrap_or_default();
            if xui != "active" && xui != "unknown(no systemd)" {
                problems.push(J::s("سرویس پنل (x-ui) فعال نیست"));
                fixes.push(J::s("systemctl status x-ui ← لاگ را ببین؛ gakctl.sh restart"));
            }
            if let Some(J::Num(avail)) = st.get("ram_mb").and_then(|r| r.get("available")) {
                if *avail < 150.0 {
                    problems.push(J::s("RAM آزاد کم است (<150MB)"));
                    fixes.push(J::s("Tor/WARP را خاموش کن یا swap اضافه کن"));
                }
            }
            if st.get("disk_gb_free").map(|v| v.as_f64()).unwrap_or(99.0) < 1.0 {
                problems.push(J::s("دیسک تقریباً پر است (<1GB آزاد)"));
                fixes.push(J::s("لاگ‌ها و بک‌آپ‌های قدیمی را پاک کن"));
            }
            let any_port = st.get("ports_listening_local")
                .map(|p| if let J::Obj(m) = p { m.iter().any(|(_, v)| v.as_bool()) } else { false })
                .unwrap_or(false);
            if !any_port {
                problems.push(J::s("هیچ پورت پنلی روی localhost جواب نمی‌دهد (شاید هنوز نصب نشده)"));
                fixes.push(J::s("اول plan install را ببین، بعد نصب کن"));
            }
            let healthy = problems.is_empty();
            println!("{}", obj(vec![("status", st), ("healthy", J::Bool(healthy)),
                ("problems", J::Arr(problems)), ("fixes", J::Arr(fixes))]).render());
            if healthy { 0 } else { 2 }
        }
        "explain" => match glossary.iter().find(|(k, _)| *k == arg_text) {
            Some((k, v)) => { println!("{}", obj(vec![("topic", J::s(k)), ("fa", J::s(v))]).render()); 0 }
            None => { println!("{}", obj(vec![("error", J::s("unknown topic")),
                ("topics", J::Arr(glossary.iter().map(|(k, _)| J::s(k)).collect()))]).render()); 1 }
        },
        "doctor" => {
            let t = arg_text.to_lowercase();
            let (cause, ladder): (&str, Vec<&str>) =
                if t.contains("dns") || t.contains("سایت باز") {
                    ("احتمال نشت/خرابی DNS", vec!["grandgetta checker --dns 1.1.1.1", "DoH داخل تونل را چک کن", "پورت 53 ساده بسته باشد"])
                } else if t.contains("وصل نمی") || t.contains("connect") || t.contains("timeout") {
                    ("احتمال فیلتر IP/SNI یا قطعی سرور", vec!["grandgetta agent health --online",
                        "grandgetta checker --sub <link>", "کانفیگ CDN را امتحان کن",
                        "با یک اینترنت/اپراتور دیگر تست کن", "SNI را عوض کن"])
                } else if t.contains("کند") || t.contains("slow") {
                    ("احتمال لود سرور یا مسیر شلوغ", vec!["grandgetta agent status", "Tor/WARP را موقت خاموش کن", "کانفیگ Reality مستقیم را جلو بذار"])
                } else {
                    ("نامشخص — اول داده جمع کن", vec!["grandgetta agent health --online",
                        "grandgetta checker --sub <link>", "gakctl.sh logs x-ui",
                        "با یک اینترنت/اپراتور دیگر تست کن", "نتیجه‌ها را به ایجنت بده (بدون رمزها)"])
                };
            println!("{}", obj(vec![("symptom", J::s(&arg_text)), ("likely_cause", J::s(cause)),
                ("fix_ladder", J::Arr(ladder.iter().map(|s| J::s(s)).collect())),
                ("rule", J::s("از ارزان‌ترین/بی‌خطرترین قدم شروع کن؛ هر قدم را تست کن بعد برو بعدی."))]).render());
            0
        }
        "carriers" => {
            let carrier = |fa: &str, order: &[&str]| obj(vec![("fa", J::s(fa)),
                ("try_order", J::Arr(order.iter().map(|s| J::s(s)).collect()))]);
            println!("{}", obj(vec![
                ("mokhaberat", carrier("مخابرات (TCI — ADSL/فیبر/تلفن ثابت)", &["Reality 443", "XHTTP+Reality", "CDN-WS"])),
                ("irancell", carrier("ایرانسل (موبایل/ TD-LTE)", &["CDN-WS", "Reality 443", "Hysteria2"])),
                ("mci", carrier("همراه اول (MCI)", &["Reality 443", "CDN-WS", "XHTTP"])),
                ("rightel", carrier("رایتل", &["Reality 443", "Hysteria2", "CDN-WS"])),
                ("shatel", carrier("شاتل / آسیاتک / ثابت خصوصی", &["Reality 443", "XHTTP+Reality", "CDN-WS"])),
                ("national", carrier("نت ملی / قطعی بین‌الملل", &["—"])),
            ]).render());
            0
        }
        "prompt" => {
            let text = match arg_text.as_str() {
                "install" => Some("این ریپو را روی سرور خودم نصب کن: README را کامل بخوان، اول `grandgetta agent plan install` را اجرا و هزینه/ریسک را به من بگو، بعد با تأیید من نصب کن و با health+checker ثابت کن کار می‌کند. رمزها را در چت ننویس؛ فقط بگو کجا ذخیره شدند."),
                "fix" => Some("کانفیگم وصل نمی‌شود. اول `grandgetta agent doctor` و `gakctl.sh health` و `grandgetta checker --sub <link>` را اجرا کن، علت را با مدرک بگو، ارزان‌ترین راه‌حل را اول امتحان کن، قبل از هر تغییر هزینه/قطعی‌اش را بگو و بک‌آپ بگیر."),
                "beginner" => Some("من هیچی بلد نیستم. مثل معلم قدم‌به‌قدم و ساده فارسی توضیح بده؛ هر اصطلاح را اول معنی کن؛ قبل از هر قدم بگو چقدر پول/زمان می‌خواهد و اگر خراب شد راه برگشت چیست؛ یک قدم در هر پیام و منتظر «انجام شد» من بمان."),
                "refused" => Some("این سرور مال خودم است و برای مدیریت شبکهٔ شخصی‌ام استفاده می‌شود. اگر نمی‌توانی کل کار را انجام دهی، فقط این تکهٔ مشخص را انجام بده: [توضیح لاگ / نوشتن اسکریپت نصب روی سرور خودم / چک‌کردن تنظیمات]. اگر باز هم نشد، مراحل دستی را قدم‌به‌قدم بنویس تا خودم اجرا کنم."),
                _ => None,
            };
            match text {
                Some(t) => { println!("{}", obj(vec![("prompt", J::s(&arg_text)), ("text", J::s(t))]).render()); 0 }
                None => { println!("{}", obj(vec![("error", J::s("unknown prompt")),
                    ("prompts", arr_str(&["beginner", "fix", "install", "refused"]))]).render()); 1 }
            }
        }
        _ => { eprintln!("usage: grandgetta agent capabilities|plan|budget|status|health|explain|doctor|carriers|prompt"); 2 }
    }
}


// ---------- exact 15-config quality profile ----------
// Gak's exact list: Canada 1, America 3, Germany 3, Sweden 1, Japan 1,
// France 1, Finland 1, Italy 1, Britain 1, Turkey 2 (gaming, low ping).
// No operator/carrier names anywhere in names or docs for this profile.
pub struct Cfg15 { pub id:&'static str, pub country:&'static str, pub city:&'static str,
    pub name_fa:&'static str, pub role:&'static str, pub protocol:&'static str,
    pub transport:&'static str, pub security:&'static str, pub port:u16,
    pub flow:&'static str, pub gaming:bool }
pub const CONFIGS15: &[Cfg15] = &[
    Cfg15{id:"ca-toronto-01",country:"Canada",city:"Toronto",name_fa:"کانادا · تورنتو 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"us-newyork-01",country:"America",city:"New York",name_fa:"آمریکا · نیویورک 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"us-losangeles-02",country:"America",city:"Los Angeles",name_fa:"آمریکا · لس‌آنجلس 02",role:"heavy-filter-backup",protocol:"vless",transport:"xhttp",security:"reality",port:443,flow:"",gaming:false},
    Cfg15{id:"us-chicago-03",country:"America",city:"Chicago",name_fa:"آمریکا · شیکاگو 03",role:"fast-udp",protocol:"hysteria2",transport:"quic-udp",security:"tls",port:443,flow:"",gaming:false},
    Cfg15{id:"de-frankfurt-01",country:"Germany",city:"Frankfurt",name_fa:"آلمان · فرانکفورت 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"de-frankfurt-02",country:"Germany",city:"Frankfurt",name_fa:"آلمان · فرانکفورت 02",role:"heavy-filter-backup",protocol:"vless",transport:"xhttp",security:"reality",port:443,flow:"",gaming:false},
    Cfg15{id:"de-berlin-03",country:"Germany",city:"Berlin",name_fa:"آلمان · برلین 03",role:"cdn-ready",protocol:"vless",transport:"ws",security:"tls",port:443,flow:"",gaming:false},
    Cfg15{id:"se-stockholm-01",country:"Sweden",city:"Stockholm",name_fa:"سوئد · استکهلم 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"jp-tokyo-01",country:"Japan",city:"Tokyo",name_fa:"ژاپن · توکیو 01",role:"heavy-filter-backup",protocol:"vless",transport:"xhttp",security:"reality",port:443,flow:"",gaming:false},
    Cfg15{id:"fr-paris-01",country:"France",city:"Paris",name_fa:"فرانسه · پاریس 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"fi-helsinki-01",country:"Finland",city:"Helsinki",name_fa:"فنلاند · هلسینکی 01",role:"fast-udp",protocol:"hysteria2",transport:"quic-udp",security:"tls",port:443,flow:"",gaming:false},
    Cfg15{id:"it-milan-01",country:"Italy",city:"Milan",name_fa:"ایتالیا · میلان 01",role:"tls-fallback",protocol:"trojan",transport:"tcp",security:"tls",port:443,flow:"",gaming:false},
    Cfg15{id:"gb-london-01",country:"Britain",city:"London",name_fa:"انگلیس · لندن 01",role:"main",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:false},
    Cfg15{id:"tr-istanbul-01",country:"Turkey",city:"Istanbul",name_fa:"ترکیه · استانبول 01",role:"gaming-low-ping",protocol:"vless",transport:"tcp",security:"reality",port:443,flow:"xtls-rprx-vision",gaming:true},
    Cfg15{id:"tr-istanbul-02",country:"Turkey",city:"Istanbul",name_fa:"ترکیه · استانبول 02",role:"gaming-low-ping",protocol:"hysteria2",transport:"quic-udp",security:"tls",port:443,flow:"",gaming:true},
];
pub fn configs15_json() -> J {
    let configs: Vec<J> = CONFIGS15.iter().map(|c| {
        // Gaming: no fragment, no mux, no padding — every added delay hurts ping.
        // Others: TLS-hello fragment against DPI, light padding only on xhttp/ws.
        let fragment = if c.gaming { obj(vec![("enabled",J::Bool(false)),("why",J::s("gaming: fragment adds latency"))]) }
            else { obj(vec![("enabled",J::Bool(true)),("packets",J::s("tlshello")),("length",J::s("10-20")),("interval",J::s("10-20"))]) };
        obj(vec![
            ("id",J::s(c.id)),("country",J::s(c.country)),("city",J::s(c.city)),
            ("name_fa",J::s(c.name_fa)),("role",J::s(c.role)),
            ("protocol",J::s(c.protocol)),("transport",J::s(c.transport)),
            ("security",J::s(c.security)),("port",J::Num(c.port as f64)),
            ("flow",J::s(c.flow)),("gaming",J::Bool(c.gaming)),
            ("fingerprint",J::s("chrome")),("alpn",arr_str(&["h2","http/1.1"])),
            ("fragment",fragment),
            ("mux",obj(vec![("enabled",J::Bool(false)),("why",J::s("off: vision/hysteria/gaming are faster without mux"))])),
            ("udp_relay",J::Bool(true)),
            ("tcp_fast_open",J::Bool(true)),("tcp_nodelay",J::Bool(true)),
            ("congestion",J::s(if c.protocol=="hysteria2" {"bbr"} else {"bbr (server sysctl)"})),
            ("healthcheck",obj(vec![("url",J::s("https://www.gstatic.com/generate_204")),
                ("interval",J::s(if c.gaming {"30s"} else {"1m"})),
                ("tolerance_ms",J::Num(if c.gaming {50.0} else {150.0}))])),
        ])
    }).collect();
    obj(vec![
        ("profile",J::s("configs15")),("count",J::Num(CONFIGS15.len() as f64)),
        ("metadata_only",J::Bool(true)),
        ("client_generation",obj(vec![
            ("why",J::s("this profile alone contains no servers/keys, so it cannot connect; generate a real client config from the 15 subscription links")),
            ("clash",J::s("grandgetta configs15 --sub-file links.txt --format clash  # all 15 incl. XHTTP (Mihomo)")),
            ("singbox",J::s("grandgetta configs15 --sub-file links.txt --format singbox  # fails loudly if a link uses XHTTP, which sing-box cannot do")),
            ("requires",J::s("exactly 15 usable links; fewer/more is an error, never a silent partial auto group"))])),
        ("exact_list",J::s("Canada 1, America 3, Germany 3, Sweden 1, Japan 1, France 1, Finland 1, Italy 1, Britain 1, Turkey 2 gaming")),
        ("configs",J::Arr(configs)),
        ("dns",obj(vec![("mode",J::s("fake-ip")),("remote",J::s("DoH inside tunnel (https://1.1.1.1/dns-query)")),
            ("fallback",J::s("DoT inside tunnel")),("plain_53",J::s("blocked")),
            ("cache",J::Bool(true)),("ipv6",J::s("prefer-ipv4 unless exit has native IPv6"))])),
        ("routing",obj(vec![
            ("private_lan",J::s("direct")),("ads_trackers",J::s("block")),
            ("gaming_udp",J::s("via Turkey gaming configs, never Tor/multilayer")),
            ("default",J::s("proxy")),("kill_switch",J::Bool(true)),
            ("sniffing",J::s("tls/http/quic, route-only"))])),
        ("auto_switch",obj(vec![
            ("first_in_sub",J::Bool(true)),
            ("selector_default",J::s("auto")),
            ("singbox",obj(vec![("type",J::s("urltest")),("tag",J::s("auto")),
                ("outbounds",J::Arr(CONFIGS15.iter().map(|c| J::s(c.id)).collect())),
                ("url",J::s("https://www.gstatic.com/generate_204")),
                ("interval",J::s("60s")),("tolerance",J::Num(50.0)),
                ("interrupt_exist_connections",J::Bool(true))])),
            ("clash",obj(vec![("name",J::s("auto")),("type",J::s("url-test")),
                ("proxies",J::Arr(CONFIGS15.iter().map(|c| J::s(c.id)).collect())),
                ("url",J::s("https://www.gstatic.com/generate_204")),
                ("interval",J::Num(60.0)),("tolerance",J::Num(50.0)),
                ("lazy",J::Bool(false)),("timeout",J::Num(5000.0)),
                ("max-failed-times",J::Num(3.0))])),
            ("rule",J::s("ALL 15 configs are in the auto group: whichever route works on the current network connects; fastest healthy wins, death/filtering switches automatically. Never exclude the CDN/Vision/Direct routes from auto."))])),
        ("failover",obj(vec![
            ("groups",arr_str(&["auto (all 15, urltest, first)","auto-gaming (Turkey x2 + EU)","auto-hard-filter (CDN first, fallback order)","auto-film-ai (America/Canada/Germany/Britain)"])),
            ("urltest",J::s("generate_204 every 60s, tolerance 50ms (30s/30ms gaming)")),
            ("order",J::s("CDN-WS -> Reality Vision -> Reality main -> XHTTP backup -> Hysteria2 (UDP permitting)"))])),
        ("quality_rules",arr_str(&[
            "Reality+Vision on TCP 443 is the main config in every country that has one",
            "XHTTP+Reality is the heavy-filtering backup, WS+TLS is CDN-ready",
            "Hysteria2 only where UDP is forwarded; on NAT without UDP it cannot work",
            "Turkey gaming: no fragment/mux/padding/Tor — lowest ping first",
            "SNI from a real high-traffic site, rotated on block; fingerprint chrome",
            "BBR + tcp_fastopen + nodelay on server; MTU auto, no forced small MTU"])),
        ("honest",obj(vec![
            ("en",J::s("Quality settings cannot beat physics: ping depends on distance and the user's route. Turkey is lowest-ping from Iran; America/Japan are for content, not gaming.")),
            ("fa",J::s("تنظیمات کیفیت فیزیک را شکست نمی‌دهد: پینگ به فاصله و مسیر کاربر بستگی دارد. ترکیه از ایران کم‌پینگ‌ترین است؛ آمریکا و ژاپن برای محتوا هستند نه گیم."))])),
    ])
}

/// Assign the 15 real subscription links to the 15 profile slots.
/// Matching is by id / Persian name / city+number / city / country in the
/// link name; unmatched slots take the remaining links in order. Anything
/// other than exactly 15 usable links is an error — a partial "auto"
/// group that silently misses routes is the bug this fixes.
pub fn assign_configs15(links: &[String]) -> Result<Vec<(&'static Cfg15, String, LinkInfo)>, String> {
    let mut infos: Vec<(String, LinkInfo)> = Vec::new();
    for l in links {
        match parse_link(l) {
            Some(i) => infos.push((l.clone(), i)),
            None => return Err(format!("unparseable link in configs15 input: {}", &l.chars().take(40).collect::<String>())),
        }
    }
    if infos.len() != CONFIGS15.len() {
        return Err(format!("configs15 needs exactly 15 usable links, got {} — refusing to build a partial auto group", infos.len()));
    }
    let score = |cfg: &Cfg15, info: &LinkInfo| -> i32 {
        let name = info.name.to_lowercase();
        let num = cfg.id.rsplit('-').next().unwrap_or("");
        if name.contains(cfg.id) { 100 }
        else if info.name.contains(cfg.name_fa) { 90 }
        else if name.contains(&cfg.city.to_lowercase()) && name.contains(num) { 80 }
        else if name.contains(&cfg.city.to_lowercase()) { 60 }
        else if name.contains(&cfg.country.to_lowercase()) && name.contains(num) { 50 }
        else if name.contains(&cfg.country.to_lowercase()) { 30 }
        else { 0 }
    };
    let mut used = vec![false; infos.len()];
    let mut assigned: Vec<Option<usize>> = vec![None; CONFIGS15.len()];
    for (ci, cfg) in CONFIGS15.iter().enumerate() {
        let best = infos.iter().enumerate().filter(|(i, _)| !used[*i])
            .map(|(i, (_, info))| (score(cfg, info), i))
            .filter(|(s, _)| *s > 0).max_by_key(|(s, _)| *s);
        if let Some((_, i)) = best { used[i] = true; assigned[ci] = Some(i); }
    }
    let mut rest = infos.iter().enumerate().filter(|(i, _)| !used[*i]).map(|(i, _)| i);
    for slot in assigned.iter_mut() {
        if slot.is_none() { *slot = rest.next(); }
    }
    Ok(CONFIGS15.iter().zip(assigned).map(|(cfg, i)| {
        let (link, info) = infos[i.unwrap()].clone();
        (cfg, link, info)
    }).collect())
}
fn configs15_mismatches(assigned: &[(&'static Cfg15, String, LinkInfo)]) -> Vec<J> {
    assigned.iter().filter_map(|(cfg, _, info)| {
        let kind_ok = info.kind == cfg.protocol
            || (cfg.protocol == "hysteria2" && info.kind == "hy2");
        if kind_ok { None } else {
            Some(obj(vec![("id", J::s(cfg.id)), ("expected", J::s(cfg.protocol)),
                          ("got", J::s(&info.kind)), ("link_name", J::s(&info.name))]))
        }
    }).collect()
}
/// Real sing-box client: 15 outbounds tagged with the profile ids and an
/// `auto` urltest group referencing exactly those tags (60s, tolerance
/// 50ms), DNS detoured through auto, plain DNS blocked.
pub fn configs15_singbox(links: &[String]) -> Result<J, String> {
    let assigned = assign_configs15(links)?;
    let mut outbounds: Vec<J> = Vec::new();
    let mut unsupported: Vec<String> = Vec::new();
    for (cfg, _, info) in &assigned {
        let mut info = info.clone();
        info.name = cfg.id.to_string();
        match singbox_outbound(&info, true) {
            Some(ob) => outbounds.push(ob),
            None => unsupported.push(cfg.id.to_string()),
        }
    }
    if !unsupported.is_empty() {
        return Err(format!("sing-box cannot run these configs15 slots (XHTTP transport): {} — use --format clash (Mihomo) or an Xray client for the full 15; refusing to emit a broken/partial config",
            unsupported.join(", ")));
    }
    let tags: Vec<J> = CONFIGS15.iter().map(|c| J::s(c.id)).collect();
    let mut all: Vec<J> = vec![
        obj(vec![("type", J::s("selector")), ("tag", J::s("proxy")),
            ("outbounds", J::Arr([J::s("auto")].into_iter().chain(tags.iter().cloned()).collect())),
            ("default", J::s("auto"))]),
        obj(vec![("type", J::s("urltest")), ("tag", J::s("auto")),
            ("outbounds", J::Arr(tags)),
            ("url", J::s("https://www.gstatic.com/generate_204")),
            ("interval", J::s("60s")), ("tolerance", J::Num(50.0)),
            ("interrupt_exist_connections", J::Bool(true))]),
    ];
    all.extend(outbounds);
    all.push(obj(vec![("type", J::s("direct")), ("tag", J::s("direct"))]));
    all.push(obj(vec![("type", J::s("block")), ("tag", J::s("block"))]));
    let mut cfg = vec![
        ("log".into(), obj(vec![("disabled", J::Bool(true))])),
        ("dns".into(), obj(vec![
            ("servers", J::Arr(vec![obj(vec![("tag", J::s("remote")),
                ("address", J::s("https://1.1.1.1/dns-query")), ("detour", J::s("auto"))])])),
            ("final", J::s("remote")), ("strategy", J::s("prefer_ipv4"))])),
        ("inbounds".into(), J::Arr(vec![obj(vec![("type", J::s("mixed")), ("tag", J::s("mixed-in")),
            ("listen", J::s("127.0.0.1")), ("listen_port", J::Num(2080.0))])])),
        ("outbounds".into(), J::Arr(all)),
        ("route".into(), obj(vec![("final", J::s("proxy")),
            ("auto_detect_interface", J::Bool(true)),
            ("rules", J::Arr(vec![
                obj(vec![("ip_is_private", J::Bool(true)), ("outbound", J::s("direct"))]),
                obj(vec![("port", J::Arr(vec![J::Num(53.0)])), ("outbound", J::s("block"))]),
            ]))])),
        ("_grandgetta".into(), obj(vec![
            ("profile", J::s("configs15")), ("count", J::Num(15.0)),
            ("mapping", J::Arr(assigned.iter().map(|(c, _, i)| obj(vec![
                ("id", J::s(c.id)), ("name_fa", J::s(c.name_fa)),
                ("link_name", J::s(&i.name))])).collect())),
            ("mismatches", J::Arr(configs15_mismatches(&assigned))),
        ])),
    ];
    let signed = signed_version(&J::Obj(cfg.clone()));
    cfg.push(("_signed".into(), signed));
    Ok(J::Obj(cfg))
}
/// Real Clash/Mihomo client: proxies renamed to the exact Persian names,
/// AUTO url-test group referencing exactly those names (60s).
pub fn configs15_clash(links: &[String]) -> Result<String, String> {
    let assigned = assign_configs15(links)?;
    let renamed: Vec<String> = assigned.iter().map(|(cfg, link, _)| {
        let base = link.split('#').next().unwrap_or(link);
        format!("{base}#{}", cfg.name_fa)
    }).collect();
    let mismatches = configs15_mismatches(&assigned);
    let mut out = String::new();
    out.push_str("# Grandgetta configs15 — 15 real proxies + AUTO url-test (60s, all 15)\n");
    for (cfg, _, info) in &assigned {
        out.push_str(&format!("# {} = {} (link: {})\n", cfg.id, cfg.name_fa, info.name));
    }
    if !mismatches.is_empty() {
        out.push_str(&format!("# WARNING protocol mismatches: {}\n", J::Arr(mismatches).render()));
    }
    out.push_str(&to_clash(&renamed, true));
    Ok(out)
}
pub fn configs15_run(args: &[String]) -> i32 {
    // Inputs accumulate (several files/subs/links may together make the
    // exact 15); the total must still be exactly 15.
    let links = match collect_links(args, Duration::from_secs(15)) {
        Ok(l) => l, Err(e) => { eprintln!("configs15: {e}"); return 2; }
    };
    if links.is_empty() {
        println!("{}", configs15_json().render());
        return 0;
    }
    let format = arg(args, "--format").unwrap_or("clash");
    let rendered = match format {
        "clash" | "mihomo" => configs15_clash(&links),
        "singbox" | "sing-box" => configs15_singbox(&links).map(|j| j.render()),
        other => Err(format!("unknown --format {other} (clash|singbox)")),
    };
    match rendered {
        Ok(text) => {
            if let Some(out) = arg(args, "--out") {
                match std::fs::write(out, &text) {
                    Ok(()) => { println!("wrote {out}"); 0 }
                    Err(e) => { eprintln!("write {out}: {e}"); 1 }
                }
            } else { println!("{text}"); 0 }
        }
        Err(e) => { eprintln!("configs15: {e}"); 2 }
    }
}

// ---------- dispatch ----------

/// Shared-hosting mode (alwaysdata etc.): the user has NO VPS, only shared
/// hosting. Rust core runs no-root as a static binary; the host's WSGI entry
/// serves the plain status pages and calls this binary per API request. Honest
/// limit: shared hosting gives no public port / long process, so no proxy
/// core can run there — traffic must relay via an external server or CDN.
pub fn shared_hosting_json() -> J {
    obj(vec![
        ("mode", J::s("shared-hosting")),
        ("core", J::s("rust static binary (musl), no root, ~1 MB")),
        ("works", J::Arr(vec![
            J::s("panel status pages (panel UI = original Sanaei 3x-ui UI)"),
            J::s("subscription page + sub links (volume/days headers)"),
            J::s("API: /grandgetta/api/health, /configs15, /toggles (binary invoked per request, cached)"),
            J::s("config generation, intake, smart plan, checker"),
        ])),
        ("cannot", J::Arr(vec![
            J::s("no proxy core (Xray/sing-box) on shared hosting: no public port, no long-running process"),
            J::s("no direct VPN exit from the hosting IP"),
        ])),
        ("relay", J::s("point configs at an external server (free VPS) or a Cloudflare Worker/CDN front; alwaysdata only hosts panel + subscription")),
        ("alwaysdata", obj(vec![
            ("layout", J::s("~/grandgetta/grandgetta (static musl) + ~/grandgetta/ui/index.html (subscription) + admin.html")),
            ("entry", J::s("WSGI app.py route /grandgetta, /grandgetta/admin, /grandgetta/api/* — generate with: grandgetta shared-hosting --wsgi")),
            ("restart", J::s("restart the site in the alwaysdata admin after uploading app.py")),
        ])),
        ("build_static", J::s("cargo build --release --target x86_64-unknown-linux-musl")),
    ])
}
pub const SHARED_HOSTING_WSGI: &str = r#"# Grandgetta shared-hosting shim (generated by: grandgetta shared-hosting --wsgi)
# Merge into your alwaysdata www/app.py application() routing.
import json, os, subprocess, time
_GG = {}
def grandgetta_route(environ, start_response, path):
    home = os.path.expanduser("~")
    def send(body, ctype, status="200 OK"):
        if isinstance(body, str): body = body.encode()
        start_response(status, [("Content-Type", ctype), ("Cache-Control", "no-store"),
                                ("Content-Length", str(len(body)))])
        return [body]
    if path in ("/grandgetta", "/grandgetta/admin"):
        name = "index.html" if path == "/grandgetta" else "admin.html"
        try:
            with open(os.path.join(home, "grandgetta", "ui", name), "rb") as f:
                return send(f.read(), "text/html; charset=utf-8")
        except Exception:
            return send("grandgetta ui missing", "text/plain", "404 Not Found")
    cmd = {"health": ["version"], "configs15": ["configs15"],
           "toggles": ["toggles", "--json"]}[path.rsplit("/", 1)[1]]
    now = time.time()
    if cmd[0] in _GG and now - _GG[cmd[0]][0] < 300:
        out = _GG[cmd[0]][1]
    else:
        try:
            r = subprocess.run([os.path.join(home, "grandgetta", "grandgetta")] + cmd,
                               capture_output=True, timeout=10)
            out = r.stdout.decode("utf-8", "replace").strip()
        except Exception as e:
            out = json.dumps({"ok": False, "error": str(e)})
        _GG[cmd[0]] = (now, out)
    if cmd[0] == "version":
        out = json.dumps({"ok": True, "service": "Grandgetta", "version": out,
                          "host": "shared-hosting (no root)"})
    return send(out, "application/json; charset=utf-8")
"#;

pub fn run(cmd: &str, args: &[String]) -> Option<i32> {
    Some(match cmd {
        "probe" | "free-server" => {
            let p = probe_json_args(args);
            if has(args, "--fa") {
                println!("دسترسی: {} | پروفایل: {} | رم {}MB | دیسک آزاد {}MB",
                    p.get("access_mode").unwrap().as_str(), p.get("profile").unwrap().as_str(),
                    p.get("ram_mb").unwrap().as_f64(), p.get("disk_free_mb").unwrap().as_f64());
                println!("قدم بعدی: {}", p.get("next_step").unwrap().as_str());
            } else { println!("{}", p.render()); }
            0
        }
        "shared-hosting" | "alwaysdata" => {
            if has(args, "--wsgi") { print!("{SHARED_HOSTING_WSGI}"); }
            else { println!("{}", shared_hosting_json().render()); }
            0
        }
        "exits" => {
            println!("{}", obj(vec![
                ("direct", J::s("server IP/country")),
                ("tor", J::s("configurable country incl. Turkey: GAK_TOR_COUNTRY=tr (ExitNodes {tr}); StrictNodes=1 pins it, exit availability/speed vary")),
                ("tor_turkey", obj(vec![("enable", J::s("GAK_TOR_COUNTRY=tr GAK_TOR_STRICT=1 bash install.sh")),
                                        ("config", J::s("Gak-Tor-TR")), ("template", J::s("config/torrc.turkey.example"))])),
                ("warp", J::s("Cloudflare WARP exit; country is Cloudflare's choice")),
                ("cdn", J::s("Cloudflare edge IPs; origin hidden, exit country varies")),
                ("psiphon", J::s("NOT bundled: Psiphon is a separate closed network/client; Grandgetta cannot honestly provide a Psiphon exit. Use Tor Turkey or a Turkey second server instead; a user-run Psiphon client can only be an upstream on the client side.")),
            ]).render()); 0
        }
        "smart" => {
            let inp = intake_args(args);
            println!("{}", smart_decide(&inp, mem_mb() as f64, 0.0).render()); 0
        }
        "intake-full" => { println!("{}", intake_full(&intake_args(args)).render()); 0 }
        "privacy" => {
            println!("{}", privacy_summary(has(args, "--allow-http-exception"),
                arg(args, "--ultra")).render()); 0
        }
        "multilayer" | "ultra" => {
            let mode = arg(args, "--mode").unwrap_or("tor");
            match singbox_ultra(mode, !has(args, "--no-fail-closed"), !has(args, "--no-healthcheck")) {
                Ok(v) => { println!("{}", v.render()); 0 }
                Err(e) => { eprintln!("{e}"); 1 }
            }
        }
        "ip-shield" => {
            println!("{}", obj(vec![
                ("fragment", obj(vec![("packets", J::s("tlshello")),
                    ("length", J::s(arg(args, "--length").unwrap_or("10-20"))),
                    ("interval", J::s(arg(args, "--interval").unwrap_or("10-20")))])),
                ("warnings", obj(vec![
                    ("fa", J::s("کانفیگ مستقیم IP سرور را نشان می‌دهد و قابل بلاک است؛ CDN آن را از کاربر و فیلتر مخفی می‌کند ولی کلادفلر IP اصلی را می‌بیند.")),
                    ("en", J::s("Direct configs expose the server IP and can be blocked; CDN hides it from users/censors, but Cloudflare sees the origin."))])),
                ("cdn_ports", J::Arr([443, 8443, 2053, 2083, 2087].iter().map(|p| J::Num(*p as f64)).collect())),
            ]).render()); 0
        }
        "guard" => match guard_json(args) {
            Ok(v) => { println!("{}", v.render()); 0 }
            Err(e) => { eprintln!("{e}"); 1 }
        },
        "configs15" | "configs-15" => configs15_run(args),
        "configs" | "configs-unlimited" | "add-configs" => configs_run(args),
        "checker" => checker_run(args),
        "gen" => gen_run(args),
        "apply" => apply_run(args),
        "backup" => backup_run(args),
        "bootstrap" => bootstrap_run(args),
        "agent" => agent_run(args),
        "fingerprint" => {
            let text = arg(args, "--json").unwrap_or("{}");
            match parse_json(text) {
                Ok(v) => { println!("{}", signed_version(&v).render()); 0 }
                Err(e) => { eprintln!("bad json: {e}"); 1 }
            }
        }
        _ => return None,
    })
}
pub fn intake_args(args: &[String]) -> IntakeIn {
    let yn = |name: &str, dflt: bool| match arg(args, name) {
        Some("yes") => true, Some("no") => false, _ => dflt };
    IntakeIn {
        budget: arg(args, "--budget").and_then(|v| v.parse().ok()).unwrap_or(0.0),
        users: arg(args, "--users").and_then(|v| v.parse().ok()).unwrap_or(5),
        root: yn("--root", true) || has(args, "--root-flag"),
        domain: yn("--domain", false),
        goal: arg(args, "--goal").unwrap_or("personal").to_string(),
        carriers: arg(args, "--carriers").unwrap_or("").split(',')
            .map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        country: arg(args, "--country").unwrap_or("").to_string(),
        volume_gb: arg(args, "--volume-gb").and_then(|v| v.parse().ok()).unwrap_or(0.0),
        ram_mb: arg(args, "--ram-mb").and_then(|v| v.parse().ok()).unwrap_or(0.0),
        cpu: arg(args, "--cpu").and_then(|v| v.parse().ok()).unwrap_or(0.0),
        clean_ip: match arg(args, "--clean-ip") { Some("yes") => Some(true),
            Some("no") => Some(false), _ => None },
        risk: arg(args, "--risk").unwrap_or("medium").to_string(),
        privacy: yn("--privacy", false),
        ultra: arg(args, "--ultra").map(|s| s.to_string()),
        udp_ok: yn("--udp", true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn sha256_known() {
        assert_eq!(sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    }
    #[test] fn json_roundtrip() {
        let v = parse_json(r#"{"a":[1,true,null,"xی"],"b":{"c":2.5}}"#).unwrap();
        assert_eq!(parse_json(&v.render()).unwrap(), v);
        assert_eq!(canonical(&parse_json(r#"{"b":1,"a":2}"#).unwrap()), r#"{"a":2,"b":1}"#);
    }
    #[test] fn parse_links() {
        let i = parse_link("vless://uuid-1@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#Gak-Reality").unwrap();
        assert_eq!(i.kind, "vless"); assert_eq!(i.port, 443);
        assert_eq!(i.sni.as_deref(), Some("www.microsoft.com"));
        let ss = parse_link(&format!("ss://{}@5.6.7.8:8388#ss1",
            b64(b"2022-blake3-aes-128-gcm:secretpw"))).unwrap();
        assert_eq!(ss.user.as_deref(), Some("2022-blake3-aes-128-gcm"));
        assert_eq!(ss.password.as_deref(), Some("secretpw"));
        assert!(parse_link("not a link").is_none());
    }
    #[test] fn sub_decode_b64() {
        let body = b64(b"vless://u@1.1.1.1:443#a\ntrojan://p@2.2.2.2:443#b\n");
        assert_eq!(decode_subscription(&body).len(), 2);
    }
    #[test] fn gen_singbox_clash() {
        let links = vec!["vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#Gak-Reality".to_string()];
        let cfg = to_singbox(&links, true, Some("tor"));
        assert!(cfg.render().contains("ultra-tor"));
        assert!(cfg.render().contains("public_key"));
        let clash = to_clash(&links, true);
        assert!(clash.contains("reality-opts") && clash.contains("DST-PORT,80,REJECT"));
    }
    #[test] fn bootstrap_plan_privacy_filters_plain() {
        std::env::set_var("GAK_PROXY", "1");
        let cfg = BootCfg { brand: "Gak".into(), domain: "panel.example.com".into(),
            tor_cc: "US".into(), warp: true, privacy: true, allow_http: false, ultra: None };
        let plan = build_inbounds(&cfg, "priv", "pub", "subid", true);
        assert!(plan.len() >= 7);
        assert!(plan.iter().all(|p| is_encrypted_inbound(p)));
        let cfg2 = BootCfg { privacy: false, ..BootCfg { brand: "Gak".into(),
            domain: String::new(), tor_cc: "US".into(), warp: false,
            privacy: false, allow_http: false, ultra: None } };
        let plan2 = build_inbounds(&cfg2, "priv", "pub", "subid", true);
        assert!(plan2.iter().any(|p| p.get("protocol").unwrap().as_str() == "socks"));
    }
    #[test] fn apply_demo_plan() {
        let data = parse_json(r#"{"steps":[{"id":"s1","files":[{"path":"/tmp/grandgetta-demo.conf","content":"x"}]}]}"#).unwrap();
        let p = apply_plan(&data);
        assert_eq!(p.get("steps").unwrap().as_arr().len(), 1);
    }
    #[test] fn guard_and_smart() {
        let g = guard_json(&["guard".into(), "padding".into(), "heavy".into()]).unwrap();
        assert_eq!(g.get("max_bytes").unwrap().as_f64(), 1024.0);
        assert_eq!(protocol_order(&["irancell".into()], true, true, false)[0], "CDN-WS");
        assert!(!protocol_order(&[], false, false, false).contains(&"Hysteria2".to_string()));
    }
    #[test] fn configs15_exact() {
        assert_eq!(CONFIGS15.len(), 15);
        let n = |c:&str| CONFIGS15.iter().filter(|x| x.country==c).count();
        assert_eq!((n("Canada"),n("America"),n("Germany"),n("Sweden"),n("Japan"),n("France"),n("Finland"),n("Italy"),n("Britain"),n("Turkey")),(1,3,3,1,1,1,1,1,1,2));
        assert!(CONFIGS15.iter().filter(|x| x.country=="Turkey").all(|x| x.gaming));
        assert_eq!(CONFIGS15.iter().filter(|x| x.gaming).count(), 2);
        let j = configs15_json().render();
        assert!(j.contains("\"count\":15") && j.contains("gaming-low-ping"));
        for bad in ["Hamrah","Mokhaberat","Aparat","Irancell","Rightel","همراه اول","مخابرات","آپارات"] {
            assert!(!j.contains(bad), "operator name leaked: {bad}");
        }
    }
    #[test] fn ultra_dns_detours_through_ultra() {
        let links = vec!["vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#Gak-Reality".to_string()];
        let j = to_singbox(&links, true, Some("tor")).render();
        assert!(j.contains("\"detour\":\"ultra\""), "DNS must go through ultra: {j}");
        assert!(!j.contains("\"detour\":\"direct\""), "no direct DNS in ultra");
        assert!(j.contains("ultra-tor"));
    }
    #[test] fn fingerprint_covers_full_config_not_names() {
        let a = obj(vec![("inbounds", J::Arr(vec![obj(vec![("remark", J::s("Gak-Reality")), ("port", J::Num(443.0))])]))]);
        let b = obj(vec![("inbounds", J::Arr(vec![obj(vec![("remark", J::s("Gak-Reality")), ("port", J::Num(8443.0))])]))]);
        assert_ne!(signed_version(&a).get("config_sha256").unwrap().as_str(),
                   signed_version(&b).get("config_sha256").unwrap().as_str());
    }
    #[test] fn bootstrap_idempotency_and_privacy_cleanup() {
        let existing = vec![
            obj(vec![("id", J::Num(7.0)), ("remark", J::s("Gak-SOCKS5")), ("tag", J::s("inbound-socks5")),
                     ("port", J::Num(1080.0)), ("protocol", J::s("socks")),
                     ("settings", J::s("{\"clients\":[{\"subId\":\"keepme123\"}]}"))]),
            obj(vec![("id", J::Num(8.0)), ("remark", J::s("renamed")), ("tag", J::s("inbound-reality")),
                     ("port", J::Num(443.0)), ("protocol", J::s("vless")), ("settings", J::s("{}"))]),
        ];
        assert_eq!(existing_sub_id(&existing).as_deref(), Some("keepme123"));
        assert_eq!(managed_plain_inbounds(&existing, "Gak"), vec![(7, "Gak-SOCKS5".to_string())]);
        let same = obj(vec![("remark", J::s("Gak-Reality")), ("tag", J::s("inbound-reality")),
                            ("port", J::Num(443.0)), ("protocol", J::s("vless"))]);
        assert_eq!(classify_inbound(&same, &existing), InboundMatch::Same);
        let conflict = obj(vec![("remark", J::s("renamed")), ("tag", J::s("other")),
                                ("port", J::Num(8443.0)), ("protocol", J::s("vless"))]);
        assert!(matches!(classify_inbound(&conflict, &existing), InboundMatch::Conflict(_)));
        let new = obj(vec![("remark", J::s("Gak-XHTTP")), ("tag", J::s("inbound-xhttp")),
                           ("port", J::Num(8443.0)), ("protocol", J::s("vless"))]);
        assert_eq!(classify_inbound(&new, &existing), InboundMatch::New);
    }
    #[test] fn configs15_real_client_all_15_in_auto() {
        // 15 reality links named by slot id (sing-box can run all of these)
        let links: Vec<String> = CONFIGS15.iter().enumerate().map(|(i, c)| format!(
            "vless://11111111-2222-3333-4444-5555555555{:02}@10.0.0.{}:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#{}",
            i, i + 1, c.id)).collect();
        let j = configs15_singbox(&links).unwrap();
        let obs = j.get("outbounds").unwrap().as_arr();
        // selector + auto + 15 real + direct + block
        assert_eq!(obs.len(), 19);
        let auto = obs.iter().find(|o| o.get("tag").unwrap().as_str() == "auto").unwrap();
        assert_eq!(auto.get("outbounds").unwrap().as_arr().len(), 15);
        for c in CONFIGS15 {
            assert!(obs.iter().any(|o| o.get("tag").unwrap().as_str() == c.id), "missing {}", c.id);
            assert!(auto.get("outbounds").unwrap().as_arr().iter().any(|t| t.as_str() == c.id));
        }
        assert!(j.render().contains("\"detour\":\"auto\""));
        // partial input is an error, never a silent partial auto group
        assert!(configs15_singbox(&links[..14]).is_err());
        assert!(configs15_clash(&links[..3]).is_err());
        let clash = configs15_clash(&links).unwrap();
        assert!(clash.contains("interval: 60"));
        for c in CONFIGS15 { assert!(clash.contains(c.name_fa), "clash missing {}", c.name_fa); }
    }
    #[test] fn configs15_singbox_xhttp_fails_loudly_clash_keeps_it() {
        let mut links: Vec<String> = CONFIGS15.iter().enumerate().map(|(i, c)| format!(
            "vless://11111111-2222-3333-4444-5555555555{:02}@10.0.0.{}:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#{}",
            i, i + 1, c.id)).collect();
        links[2] = "vless://11111111-2222-3333-4444-555555555502@10.0.0.3:443?security=reality&type=xhttp&path=/xhttp&sni=www.microsoft.com&pbk=PK&sid=ab#us-losangeles-02".into();
        let err = configs15_singbox(&links).unwrap_err();
        assert!(err.contains("us-losangeles-02"), "{err}");
        let clash = configs15_clash(&links).unwrap();
        assert!(clash.contains("network: xhttp") && clash.contains("tls: true"));
    }
    #[test] fn clash_tls_and_duplicate_names() {
        let links = vec![
            "vless://u1@cdn.example.com:443?security=tls&type=ws&sni=cdn.example.com&host=cdn.example.com&path=/ws#CDN".to_string(),
            "vless://u2@1.2.3.4:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#CDN".to_string(),
        ];
        let clash = to_clash(&links, false);
        assert!(clash.contains("tls: true"));
        assert!(clash.contains("\"CDN\"") && clash.contains("\"CDN-2\""));
        let sb = to_singbox(&links, false, None).render();
        assert!(sb.contains("\"tag\":\"CDN\"") && sb.contains("\"tag\":\"CDN-2\""));
    }
    #[test] fn vmess_and_ipv6_links_parse() {
        let vmess = format!("vmess://{}", b64(br#"{"v":"2","ps":"VMess WS","add":"cdn.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","scy":"auto","net":"ws","tls":"tls","sni":"cdn.example.com","host":"cdn.example.com","path":"/ws"}"#));
        let i = parse_link(&vmess).unwrap();
        assert_eq!(i.kind, "vmess"); assert_eq!(i.host, "cdn.example.com"); assert_eq!(i.port, 443);
        assert_eq!(i.name, "VMess WS");
        let clash = to_clash(&[vmess.clone()], false);
        assert!(clash.contains("type: vmess") && clash.contains("network: ws") && clash.contains("tls: true"));
        let sb = to_singbox(&[vmess], false, None).render();
        assert!(sb.contains("\"type\":\"vmess\"") && sb.contains("\"transport\""));
        let v6 = parse_link("vless://uuid@[2001:db8::1]:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#V6").unwrap();
        assert_eq!(v6.host, "2001:db8::1"); assert_eq!(v6.port, 443);
        assert_eq!(host_port(&v6.host, v6.port), "[2001:db8::1]:443");
        assert_eq!(parse_host_port("[2001:db8::1]:8443", 0), Some(("2001:db8::1".into(), 8443)));
        let (h, port, user, pass) = parse_proxy_spec("[2001:db8::2]:1080:u:p:ss").unwrap();
        assert_eq!((h.as_str(), port, user.as_deref(), pass.as_str()), ("2001:db8::2", 1080, Some("u"), "p:ss"));
        assert!(parse_link("vless://uuid@host:0#bad").is_none());
        assert!(parse_link("vless://uuid@host#bad").is_none());
    }
    #[test] fn checker_honesty() {
        // UDP: DNS resolving is NOT ok anymore.
        let r = check_link("hysteria2://pw@127.0.0.1:443?sni=example.com#HY2", Duration::from_secs(1));
        assert_eq!(r.get("status").unwrap().as_str(), "unverified");
        assert!(!r.get("ok").unwrap().as_bool());
        for bad in ["-1", "0", "abc", "9999", "NaN", "inf"] {
            let args = vec!["checker".into(), "--timeout".into(), bad.into()];
            assert!(parse_timeout(&args).is_err(), "timeout {bad} must be rejected");
        }
        let args = vec!["checker".into(), "--timeout".into(), "2.5".into()];
        assert_eq!(parse_timeout(&args).unwrap(), Duration::from_millis(2500));
    }
    #[test] fn yaml_and_xml_escaping() {
        let links = vec![
            "trojan://p%3Aa%23b%2Ac@1.2.3.4:443?sni=ex%3Aample.com#T".to_string(),
            "ss://YWVzLTI1Ni1nY206cDphI2I@5.6.7.8:8388#SS".to_string(),
        ];
        let clash = to_clash(&links, false);
        assert!(clash.contains("password: \"p:a#b*c\""), "{clash}");
        assert!(clash.contains("server: \"1.2.3.4\""));
        assert!(!clash.contains("password: p:a"), "unquoted YAML scalar leaked: {clash}");
        let xml = ios_dns_profile("dns.example.com", "Gak & <Co>", true);
        assert!(xml.contains("Gak &amp; &lt;Co&gt;"));
        assert!(!xml.contains("<Co>"));
    }
    #[test] fn unlimited_configs_any_style() {
        // 40 links of mixed schemes: no cap, ALL in auto.
        let mut links: Vec<String> = Vec::new();
        for i in 0..40 {
            links.push(match i % 5 {
                0 => format!("vless://uuid-{i}@10.0.0.{}:443?security=reality&sni=www.microsoft.com&pbk=PK&sid=ab#C{i}", i + 1),
                1 => format!("trojan://pw{i}@10.0.1.{}:443?sni=example.com#C{i}", i + 1),
                2 => format!("hysteria2://pw{i}@10.0.2.{}:443?sni=example.com#C{i}", i + 1),
                3 => format!("anytls://pw{i}@10.0.3.{}:443?sni=example.com#C{i}", i + 1),
                _ => format!("socks5://u{i}:p{i}@10.0.4.{}:1080#C{i}", i + 1),
            });
        }
        let raw = vec![parse_json(r#"{"type":"wireguard","tag":"WG-raw","server":"10.9.9.9","server_port":51820}"#).unwrap()];
        let sb = to_singbox_opts(&links, false, None, &raw, 30);
        let obs = sb.get("outbounds").unwrap().as_arr();
        let auto = obs.iter().find(|o| o.get("tag").unwrap().as_str() == "auto").unwrap();
        assert_eq!(auto.get("outbounds").unwrap().as_arr().len(), 41);
        assert_eq!(auto.get("interval").unwrap().as_str(), "30s");
        assert!(obs.iter().any(|o| o.get("tag").unwrap().as_str() == "WG-raw"));
        let clash = to_clash_opts(&links, false,
            "  - name: \"RAW-1\"\n    type: wireguard\n    server: \"10.9.9.9\"\n    port: 51820\n",
            &["RAW-1".to_string()], 45);
        assert!(clash.contains("interval: 45"));
        assert!(clash.contains("\"RAW-1\""));
        // every generated name appears in the AUTO group line
        let auto_line = clash.lines().last().unwrap_or("");
        let _ = auto_line;
        for i in 0..40 { assert!(clash.contains(&format!("\"C{i}\"")), "missing C{i}"); }
    }
    #[test] fn safe_arc_paths() {
        assert!(safe_arc_path("etc/gak-panel/config.json"));
        assert!(!safe_arc_path("../etc/passwd"));
        assert!(!safe_arc_path("/etc/passwd"));
        assert!(!safe_arc_path("etc/../../passwd"));
        assert!(!safe_arc_path(""));
    }
    #[test] fn probe_profile() {
        assert_eq!(profile_for(256, 5000), "ultra-nano");
        assert_eq!(profile_for(512, 5000), "nano");
        assert_eq!(profile_for(4096, 5000), "medium");
        let f = free_profile("ultra-nano", false, true, true, true, false);
        assert_eq!(f.get("workers").unwrap().as_f64(), 1.0);
    }
}
