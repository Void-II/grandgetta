//! Crypto + small utilities, split out of helpers.rs (zero deps, std only).
//! SHA-256/HMAC are native (streaming); randomness is the OS CSPRNG
//! (/dev/urandom on Unix, BCryptGenRandom on Windows), fail-closed.
use std::io::Read;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// ---------- SHA-256 (native, streaming; GG-11 bounded memory) ----------
// Incremental hasher: backup create/verify/authenticate stream files in
// 64 KiB chunks instead of reading whole archives/DBs into RAM, so a
// 512 MB backup works under a 128 MB cgroup limit.
pub struct Sha256 { h: [u32; 8], buf: [u8; 64], buf_len: usize, total: u64 }
const SHA_K: [u32; 64] = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
impl Sha256 {
    pub fn new() -> Self { Sha256 { h: [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19], buf: [0; 64], buf_len: 0, total: 0 } }
    fn compress(&mut self, chunk: &[u8]) {
        let mut w = [0u32; 64];
        for i in 0..16 { w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]); }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4], self.h[5], self.h[6], self.h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(SHA_K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        for (i, v) in [a, b, c, d, e, f, g, hh].iter().enumerate() { self.h[i] = self.h[i].wrapping_add(*v); }
    }
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take; data = &data[take..];
            if self.buf_len == 64 { let b = self.buf; self.compress(&b); self.buf_len = 0; }
        }
        while data.len() >= 64 { self.compress(&data[..64]); data = &data[64..]; }
        if !data.is_empty() { self.buf[..data.len()].copy_from_slice(data); self.buf_len = data.len(); }
    }
    pub fn finalize_bytes(mut self) -> [u8; 32] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buf_len != 56 { self.update(&[0]); }
        // Append length without counting it in `total` again: feed the
        // 8 length bytes through the block machinery manually.
        let len_bytes = bitlen.to_be_bytes();
        self.buf[56..64].copy_from_slice(&len_bytes);
        let b = self.buf; self.compress(&b);
        let mut out = [0u8; 32];
        for (i, x) in self.h.iter().enumerate() {
            out[4*i..4*i+4].copy_from_slice(&x.to_be_bytes());
        }
        out
    }
    pub fn finalize_hex(self) -> String {
        self.finalize_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Streaming HMAC-SHA256 (RFC 2104) over the native Sha256 above, so
/// backup authentication never loads a whole archive into RAM (GG-11).
pub struct HmacSha256 { inner: Sha256, opad: [u8; 64] }
impl HmacSha256 {
    pub fn new(key: &[u8]) -> Self {
        let mut k = [0u8; 64];
        if key.len() > 64 {
            let mut h = Sha256::new(); h.update(key);
            k[..32].copy_from_slice(&h.finalize_bytes());
        } else {
            k[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0u8; 64]; let mut opad = [0u8; 64];
        for i in 0..64 { ipad[i] = k[i] ^ 0x36; opad[i] = k[i] ^ 0x5c; }
        let mut inner = Sha256::new(); inner.update(&ipad);
        HmacSha256 { inner, opad }
    }
    pub fn update(&mut self, data: &[u8]) { self.inner.update(data); }
    pub fn finalize_hex(self) -> String {
        let inner = self.inner.finalize_bytes();
        let mut outer = Sha256::new();
        outer.update(&self.opad); outer.update(&inner);
        outer.finalize_hex()
    }
}
/// HMAC-SHA256 hex of the first `limit` bytes of a file (or all of
/// it), streamed in 64 KiB chunks. Errors if the file is shorter
/// than `limit` — a truncated archive must never authenticate.
pub fn hmac_sha256_file_hex(key: &[u8], path: &std::path::Path, limit: Option<u64>)
    -> Result<String, String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = HmacSha256::new(key);
    let mut left = limit.unwrap_or(u64::MAX); let mut done = 0u64;
    let mut buf = [0u8; 65536];
    while left > 0 {
        let want = (buf.len() as u64).min(left) as usize;
        let n = f.read(&mut buf[..want]).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 { break; }
        h.update(&buf[..n]); done += n as u64; left -= n as u64;
    }
    if let Some(want) = limit {
        if done != want {
            return Err(format!("{} truncated: wanted {want} bytes, got {done}", path.display()));
        }
    }
    Ok(h.finalize_hex())
}
/// Constant-time equality for MAC tags / tokens of equal length.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for i in 0..a.len() { diff |= a[i] ^ b[i]; }
    diff == 0
}
pub fn sha256_hex(data: &[u8]) -> String { let mut h = Sha256::new(); h.update(data); h.finalize_hex() }
/// Stream-hash a file (first `limit` bytes, or all) in bounded memory.
/// Returns (hex, bytes_hashed).
pub fn sha256_file_hex(path: &std::path::Path, limit: Option<u64>) -> Result<(String, u64), String> {
    let mut f = std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut h = Sha256::new(); let mut left = limit.unwrap_or(u64::MAX); let mut done = 0u64;
    let mut buf = [0u8; 65536];
    while left > 0 {
        let want = (buf.len() as u64).min(left) as usize;
        let n = f.read(&mut buf[..want]).map_err(|e| format!("read {}: {e}", path.display()))?;
        if n == 0 { break; }
        h.update(&buf[..n]); done += n as u64; left -= n as u64;
    }
    if let Some(want) = limit {
        if done != want {
            return Err(format!("{} truncated: wanted {want} bytes, got {done}", path.display()));
        }
    }
    Ok((h.finalize_hex(), done))
}

// ---------- misc ----------
pub fn rand_bytes(n: usize) -> Vec<u8> {
    // Fail closed: UUIDs/tokens/keys must never come from a predictable
    // time-based fallback. No CSPRNG = abort, not weak randomness.
    // GG-26: Unix /dev/urandom; Windows BCryptGenRandom (system CSPRNG,
    // bcrypt.dll ships with Windows — no extra dependency). The old
    // Unix-only path panicked on Windows, breaking token/UUID issuance.
    let mut buf = vec![0u8; n];
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(alg: *mut core::ffi::c_void, buf: *mut u8, len: u32, flags: u32) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x00000002;
        // SAFETY: buf is a valid writable slice of n bytes; null alg +
        // SYSTEM_PREFERRED_RNG is the documented CSPRNG entry point.
        let status = unsafe { BCryptGenRandom(core::ptr::null_mut(), buf.as_mut_ptr(), n as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status != 0 {
            panic!("grandgetta: BCryptGenRandom failed (status {status:#x}) — refusing to generate weak randomness");
        }
        return buf;
    }
    #[cfg(unix)]
    {
        let mut f = std::fs::File::open("/dev/urandom")
            .unwrap_or_else(|e| panic!("grandgetta: /dev/urandom unavailable ({e}) — refusing to generate weak randomness"));
        f.read_exact(&mut buf)
            .unwrap_or_else(|e| panic!("grandgetta: /dev/urandom read failed ({e}) — refusing to generate weak randomness"));
        buf
    }
    #[cfg(not(any(unix, windows)))]
    panic!("grandgetta: no CSPRNG on this platform — refusing to generate weak randomness");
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
        // GG-09(additional): private from creation (mode in the mkdir
        // itself), never world-readable-then-chmod. A chmod failure is
        // fatal, not ignored: a non-private staging dir leaks secrets.
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        { use std::os::unix::fs::DirBuilderExt; builder.mode(0o700); }
        match builder.create(&dir) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    if let Err(e) = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)) {
                        let _ = std::fs::remove_dir(&dir);
                        return Err(format!("chmod private temp dir {}: {e}", dir.display()));
                    }
                }
                return Ok(dir);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create a private temp dir".into())
}
pub fn private_temp_file(prefix: &str, suffix: &str) -> Result<PathBuf, String> {
    // Create the file owner-only up front: decrypted backups must
    // never sit world-readable in shared /tmp, even briefly.
    // GG-09(additional): on failure return Err — the old fallback
    // returned a path that was never created, so callers wrote
    // decrypted secrets to a predictable non-private location.
    let mut last_err = String::new();
    for _ in 0..64 {
        let path = std::env::temp_dir()
            .join(format!("{prefix}-{}{suffix}", token_urlsafe(12)));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        match opts.open(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => { last_err = e.to_string(); break; }
        }
    }
    Err(format!("could not create private temp file: {last_err}"))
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


// ---------- X25519 (RFC 7748, native) for WireGuard keygen ----------
// 256-bit bignum modulo p = 2^255-19. Keygen-only path, so clarity and
// correctness beat speed; verified against the RFC 7748 test vector.
type Fe = [u64; 4];
const P: Fe = [0xffffffffffffffed, 0xffffffffffffffff, 0xffffffffffffffff, 0x7fffffffffffffff];
fn fe_cmp(a: &Fe, b: &Fe) -> core::cmp::Ordering {
    for i in (0..4).rev() { if a[i] != b[i] { return a[i].cmp(&b[i]); } }
    core::cmp::Ordering::Equal
}
fn fe_add_raw(a: &Fe, b: &Fe) -> (Fe, u64) {
    let mut o = [0u64; 4]; let mut c = 0u128;
    for i in 0..4 { let v = a[i] as u128 + b[i] as u128 + c; o[i] = v as u64; c = v >> 64; }
    (o, c as u64)
}
fn fe_sub_raw(a: &Fe, b: &Fe) -> Fe {
    let mut o = [0u64; 4]; let mut borrow = 0i128;
    for i in 0..4 {
        let v = a[i] as i128 - b[i] as i128 - borrow;
        if v < 0 { o[i] = (v + (1i128 << 64)) as u64; borrow = 1; }
        else { o[i] = v as u64; borrow = 0; }
    }
    o
}
fn fe_reduce(mut a: Fe, carry: u64) -> Fe {
    // Fold bits >= 255: 2^255 = 19 (mod p). carry is bit 256.
    let hi = (a[3] >> 63) + carry * 2;
    a[3] &= 0x7fffffffffffffff;
    if hi > 0 {
        let (r, c) = fe_add_raw(&a, &[hi * 19, 0, 0, 0]);
        a = r;
        if c > 0 { let (r, _) = fe_add_raw(&a, &[38, 0, 0, 0]); a = r; }
    }
    if fe_cmp(&a, &P) != core::cmp::Ordering::Less { a = fe_sub_raw(&a, &P); }
    if fe_cmp(&a, &P) != core::cmp::Ordering::Less { a = fe_sub_raw(&a, &P); }
    a
}
fn fe_add(a: &Fe, b: &Fe) -> Fe { let (r, c) = fe_add_raw(a, b); fe_reduce(r, c) }
fn fe_sub(a: &Fe, b: &Fe) -> Fe {
    if fe_cmp(a, b) == core::cmp::Ordering::Less {
        let (r, _) = fe_add_raw(a, &P); // a+P-b < 2p fits in 256 bits
        fe_sub_raw(&r, b)
    } else { fe_sub_raw(a, b) }
}
fn fe_mul(a: &Fe, b: &Fe) -> Fe {
    // 32-bit limbs: products and sums fit u128 with wide margin.
    let la: Vec<u64> = a.iter().flat_map(|x| [*x & 0xffffffff, *x >> 32]).collect();
    let lb: Vec<u64> = b.iter().flat_map(|x| [*x & 0xffffffff, *x >> 32]).collect();
    let mut acc = [0u128; 16];
    for i in 0..8 { for j in 0..8 { acc[i + j] += la[i] as u128 * lb[j] as u128; } }
    let mut prod = [0u64; 8]; // 64-bit limbs of the 512-bit product
    let mut carry = 0u128;
    for i in 0..16 {
        let v = acc[i] + carry;
        if i % 2 == 0 { prod[i / 2] = (v & 0xffffffff) as u64; }
        else { prod[i / 2] |= ((v & 0xffffffff) as u64) << 32; }
        carry = v >> 32;
    }
    // Fold high half: value = lo + hi*2^256, 2^256 = 38 (mod p).
    let lo: Fe = [prod[0], prod[1], prod[2], prod[3]];
    let mut hi = [0u64; 4]; let mut c = 0u128;
    for i in 0..4 {
        let v = prod[4 + i] as u128 * 38 + c;
        hi[i] = v as u64; c = v >> 64;
    }
    let (r, carry) = fe_add_raw(&lo, &hi);
    fe_reduce(r, carry + c as u64)
}
fn fe_sq(a: &Fe) -> Fe { fe_mul(a, a) }
fn fe_inv(a: &Fe) -> Fe {
    // a^(p-2), p-2 = 2^255-21 (bits clear only at 2 and 4).
    let mut r: Fe = [1, 0, 0, 0];
    let mut base = *a;
    for i in 0..255 {
        if i != 2 && i != 4 { r = fe_mul(&r, &base); }
        base = fe_sq(&base);
    }
    r
}
fn fe_cswap(a: &mut Fe, b: &mut Fe, swap: u64) {
    let mask = 0u64.wrapping_sub(swap);
    for i in 0..4 { let t = mask & (a[i] ^ b[i]); a[i] ^= t; b[i] ^= t; }
}
fn fe_from_bytes(b: &[u8; 32]) -> Fe {
    let mut o = [0u64; 4];
    for i in 0..4 { o[i] = u64::from_le_bytes(b[8*i..8*i+8].try_into().unwrap()); }
    o[3] &= 0x7fffffffffffffff;
    o
}
fn fe_to_bytes(a: &Fe) -> [u8; 32] {
    let a = fe_reduce(*a, 0);
    let mut o = [0u8; 32];
    for i in 0..4 { o[8*i..8*i+8].copy_from_slice(&a[i].to_le_bytes()); }
    o
}
/// X25519 scalar multiplication (RFC 7748). Private keys are clamped
/// here, so callers pass raw random bytes.
pub fn x25519(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let mut k = *scalar; k[0] &= 248; k[31] &= 127; k[31] |= 64;
    let x1 = fe_from_bytes(u);
    let mut x2: Fe = [1, 0, 0, 0]; let mut z2: Fe = [0; 4];
    let mut x3 = x1; let mut z3: Fe = [1, 0, 0, 0];
    let mut swap = 0u64;
    for t in (0..255).rev() {
        let bit = ((k[t / 8] >> (t % 8)) & 1) as u64;
        swap ^= bit;
        fe_cswap(&mut x2, &mut x3, swap); fe_cswap(&mut z2, &mut z3, swap);
        swap = bit;
        let a = fe_add(&x2, &z2); let aa = fe_sq(&a);
        let b = fe_sub(&x2, &z2); let bb = fe_sq(&b);
        let e = fe_sub(&aa, &bb);
        let c = fe_add(&x3, &z3); let d = fe_sub(&x3, &z3);
        let da = fe_mul(&d, &a); let cb = fe_mul(&c, &b);
        x3 = fe_sq(&fe_add(&da, &cb));
        z3 = fe_mul(&x1, &fe_sq(&fe_sub(&da, &cb)));
        x2 = fe_mul(&aa, &bb);
        z2 = fe_mul(&e, &fe_add(&aa, &fe_mul(&[121665, 0, 0, 0], &e)));
    }
    fe_cswap(&mut x2, &mut x3, swap); fe_cswap(&mut z2, &mut z3, swap);
    fe_to_bytes(&fe_mul(&x2, &fe_inv(&z2)))
}
/// Real WireGuard keypair: (private_b64, public_b64), clamped X25519.
pub fn wg_keypair()->(String,String){
 let mut privb=[0u8;32];privb.copy_from_slice(&rand_bytes(32));
 privb[0]&=248;privb[31]&=127;privb[31]|=64;
 let mut base=[0u8;32];base[0]=9;
 (b64(&privb),b64(&x25519(&privb,&base)))
}
#[cfg(test)]
mod x25519_tests{
 use super::*;
 fn unhex(h:&str)->[u8;32]{let mut o=[0u8;32];for i in 0..32{o[i]=u8::from_str_radix(&h[2*i..2*i+2],16).unwrap()}o}
 #[test] fn rfc7748_alice(){
  // RFC 7748 section 6.1: Alice private -> public (base point 9).
  let privk=unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  let mut base=[0u8;32];base[0]=9;
  let out=x25519(&privk,&base);
  let hex:String=out.iter().map(|b|format!("{b:02x}")).collect();
  assert_eq!(hex,"8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
  let (a,b)=wg_keypair();
  assert_eq!(b64_decode(&a).unwrap().len(),32);
  assert_eq!(b64_decode(&b).unwrap().len(),32);
  assert!(!a.contains('<') && !b.contains('<'));
 }
 #[test] fn rfc7748_alice_bob_dh_agree(){
  // RFC 7748 section 6.1: both sides derive the same secret.
  let alice_priv=unhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
  let bob_pub=unhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
  let shared=x25519(&alice_priv,&bob_pub);
  let hex:String=shared.iter().map(|b|format!("{b:02x}")).collect();
  assert_eq!(hex,"4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
 }
}
#[cfg(test)]
mod sha256_hmac_tests {
    use super::*;
    #[test] fn sha256_known_vectors_and_padding_boundaries() {
        // FIPS 180-4 examples.
        assert_eq!(sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        assert_eq!(sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
        // Padding boundaries (55/56/63/64/65/119/120 bytes): streaming
        // in odd-sized chunks must equal one-shot.
        for n in [55usize, 56, 57, 63, 64, 65, 119, 120, 127, 128, 1000] {
            let data: Vec<u8> = (0..n).map(|i| (i * 31 + 7) as u8).collect();
            let mut h = Sha256::new();
            for chunk in data.chunks(7) { h.update(chunk); }
            assert_eq!(h.finalize_hex(), sha256_hex(&data), "len {n}");
        }
        // One million 'a' (FIPS long-message vector), streamed.
        let mut h = Sha256::new();
        for _ in 0..1000 { h.update(&[b'a'; 1000]); }
        assert_eq!(h.finalize_hex(),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    }
    #[test] fn hmac_rfc4231_vectors() {
        // RFC 4231 test case 1.
        let mut h = HmacSha256::new(&[0x0b; 20]);
        h.update(b"Hi There");
        assert_eq!(h.finalize_hex(),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        // RFC 4231 test case 6: key longer than block size (131 bytes).
        let mut h = HmacSha256::new(&[0xaa; 131]);
        h.update(b"Test Using Larger Than Block-Size Key - Hash Key First");
        assert_eq!(h.finalize_hex(),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
    }
}
