//! Crypto + small utilities, split out of helpers.rs (zero deps, std only).
//! SHA-256/HMAC are native; randomness is /dev/urandom, fail-closed.
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    // Fail closed: UUIDs/tokens/keys must never come from a predictable
    // time-based fallback. No CSPRNG = abort, not weak randomness.
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom")
        .unwrap_or_else(|e| panic!("grandgetta: /dev/urandom unavailable ({e}) — refusing to generate weak randomness"));
    f.read_exact(&mut buf)
        .unwrap_or_else(|e| panic!("grandgetta: /dev/urandom read failed ({e}) — refusing to generate weak randomness"));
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

