//! Encrypted backup create/verify/restore (tar.gz + AES-256-CBC +
//! encrypt-then-MAC). Split out of helpers.rs; behavior unchanged.
use super::*;
/// GG-03/GG-12: backup dirs 0700, archives 0600 regardless of umask.
/// GG-58: a chmod failure is an ERROR the caller must surface —
/// backups hold secrets, so "archive written but world-readable"
/// must never pass silently.
fn chmod_path(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
          .map_err(|e| format!("chmod {mode:o} {}: {e}", path.display())) }
    #[cfg(not(unix))] { let _ = (path, mode); Ok(()) }
}

/// Atomic per-file replace: stage beside dest, fsync, rename.
/// A failure (disk full, kill mid-copy) leaves dest untouched —
/// never a torn file. Used by restore apply AND rollback.
fn atomic_replace(src: &Path, dest: &Path) -> Result<(), String> {
    let parent = dest.parent().map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let tmp_dest = parent.join(format!(".restore-{}-{}",
        std::process::id(), token_urlsafe(9)));
    let staged = (|| -> Result<(), String> {
        std::fs::copy(src, &tmp_dest).map_err(|e| e.to_string())?;
        let f = std::fs::File::open(&tmp_dest).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        std::fs::rename(&tmp_dest, dest).map_err(|e| e.to_string())
    })();
    if staged.is_err() { let _ = std::fs::remove_file(&tmp_dest); }
    staged
}

/// Roll one file back atomically and restore its original mode;
/// permission failure is reported, never swallowed.
fn rollback_file(src: &Path, dest: &Path, orig_mode: Option<u32>) -> Result<(), String> {
    atomic_replace(src, dest)?;
    if let Some(mode) = orig_mode { chmod_path(dest, mode)?; }
    Ok(())
}

// ---------- gak_backup (tar.gz via system tar; sha256 native) ----------
/// GG-13: enumeration errors are fatal, never silently skipped — a
/// backup that quietly omitted an unreadable users.json or key file
/// is worse than no backup, because it looks healthy.
fn collect_files(paths: &[PathBuf]) -> Result<(Vec<PathBuf>, Vec<PathBuf>, u64), String> {
    let mut out = Vec::new();
    let mut skipped_symlinks = Vec::new();
    let mut excluded_bytes = 0u64;
    fn walk(dir: &Path, out: &mut Vec<PathBuf>,
            skipped: &mut Vec<PathBuf>, excluded: &mut u64) -> Result<(), String> {
        let rd = std::fs::read_dir(dir)
            .map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
        for e in rd {
            let e = e.map_err(|e| format!("cannot list {}: {e}", dir.display()))?;
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            // Never follow symlinks: a link inside a backed-up tree
            // must not pull files from outside it into the archive.
            // But skipping one SILENTLY makes an incomplete backup
            // look complete — record it in the manifest + warn.
            if p.is_symlink() { skipped.push(p); continue; }
            // Lighter backups: caches/logs/temp are rebuildable junk,
            // never panel state. Explicitly included files bypass this.
            let low = name.to_ascii_lowercase();
            if p.is_dir() && matches!(low.as_str(), "__pycache__"|".git"|"cache"|".cache"|"logs"|"log"|"tmp"|"temp"|"node_modules") {
                fn size(d:&Path)->u64{std::fs::read_dir(d).map(|r|r.flatten().map(|e|{let p=e.path();if p.is_dir()&&!p.is_symlink(){size(&p)}else{e.metadata().map(|m|m.len()).unwrap_or(0)}}).sum()).unwrap_or(0)}
                *excluded += size(&p); continue;
            }
            if p.is_dir() { walk(&p, out, skipped, excluded)?; }
            else if p.is_file() {
                if low.ends_with(".log")||low.ends_with(".tmp")||low.ends_with(".cache")||low.ends_with(".pyc") {
                    *excluded += p.metadata().map(|m|m.len()).unwrap_or(0);
                } else { out.push(p); }
            }
        }
        Ok(())
    }
    for p in paths {
        if p.is_symlink() {
            return Err(format!("refusing to back up symlink {}", p.display()));
        }
        if p.is_file() { out.push(p.clone()); }
        else if p.is_dir() { walk(p, &mut out, &mut skipped_symlinks, &mut excluded_bytes)?; }
        else { return Err(format!("backup path does not exist: {}", p.display())); }
    }
    out.sort(); out.dedup();
    skipped_symlinks.sort(); skipped_symlinks.dedup();
    Ok((out, skipped_symlinks, excluded_bytes))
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
pub(crate) fn safe_arc_path(arc: &str) -> bool {
    !arc.is_empty() && !arc.starts_with('/') && !arc.contains('\\')
        && arc.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}
fn tar_extract_to(archive: &Path, dest: &Path) -> Result<(), String> {
    // Inspect BEFORE extracting: a crafted archive with symlink/hardlink
    // or ../ entries could otherwise write outside dest during extract,
    // long before the manifest check runs.
    let listing = std::process::Command::new("tar").args(["-tvf"]).arg(archive)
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
        .args(["-xf"]).arg(archive).arg("-C").arg(dest)
        .args(["--no-same-owner", "--no-same-permissions"])
        .output().map_err(|e| e.to_string())?;
    if out.status.success() { Ok(()) } else { Err("tar extract failed".into()) }
}
fn decrypt_if_needed(archive: &Path) -> Result<(PathBuf, bool), String> {
    let name = archive.to_string_lossy();
    if !name.ends_with(".enc") { return Ok((archive.to_path_buf(), false)); }
    let pass = std::env::var("GAK_BACKUP_PASSPHRASE")
        .map_err(|_| "GAK_BACKUP_PASSPHRASE env required for encrypted backup".to_string())?;
    // GG-11: bounded memory. Only the MAC trailer (<=105 bytes at EOF)
    // is read up front; authentication streams the ciphertext prefix
    // in 64 KiB chunks, and the prefix copy to the private temp file
    // is streamed too. A 512 MB backup decrypts under a 128 MB limit.
    // The trailer must be exactly at EOF (as `create` writes it); a
    // marker buried inside the ciphertext is not a trailer.
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    let total = std::fs::metadata(archive).map_err(|e| e.to_string())?.len();
    let tail_len = total.min(105);
    let mut tail = vec![0u8; tail_len as usize];
    {
        let mut f = std::fs::File::open(archive).map_err(|e| e.to_string())?;
        f.seek(SeekFrom::Start(total - tail_len)).map_err(|e| e.to_string())?;
        f.read_exact(&mut tail).map_err(|e| e.to_string())?;
    }
    // GGMAC2 (current): "\nGGMAC2:<32-hex salt>:<64-hex tag>" (105 B),
    // PBKDF2-derived MAC key. GGMAC1 (v1.0.5 legacy): "\nGGMAC1:<64-hex
    // tag>" (72 B), single-SHA256 key — verified so old backups still
    // restore, but warned about; re-create to migrate.
    let (ct_len, key, tag): (u64, Vec<u8>, String) =
        if tail_len == 105 && &tail[..8] == b"\nGGMAC2:" && tail[40] == b':' {
            let salt_hex = String::from_utf8_lossy(&tail[8..40]).into_owned();
            let tag = String::from_utf8_lossy(&tail[41..105]).into_owned();
            if !salt_hex.chars().all(|c| c.is_ascii_hexdigit())
                || !tag.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err("backup MAC trailer malformed — refusing to decrypt".into());
            }
            (total - 105, backup_mac_key(&pass, &hex_bytes(&salt_hex)), tag)
        } else if total >= 72 && &tail[tail_len as usize - 72..tail_len as usize - 64] == b"\nGGMAC1:" {
            eprintln!("warning: legacy GGMAC1 backup (weak MAC key derivation) — restore works, re-create the backup to migrate to GGMAC2");
            let tag = String::from_utf8_lossy(&tail[tail_len as usize - 64..]).into_owned();
            let key = sha256_hex(format!("grandgetta-backup-mac-v1:{pass}").as_bytes());
            (total - 72, key.into_bytes(), tag)
        } else {
            if std::env::var("GAK_BACKUP_ALLOW_LEGACY").ok().as_deref() != Some("1") {
                return Err("legacy unauthenticated .enc backup refused (set GAK_BACKUP_ALLOW_LEGACY=1 to decrypt it once and re-create it)".into());
            }
            (total, Vec::new(), String::new())
        };
    if !tag.is_empty() {
        let got = hmac_sha256_file_hex(&key, archive, Some(ct_len))?;
        if !ct_eq(got.as_bytes(), tag.as_bytes()) {
            return Err("backup authentication failed (tampered or wrong passphrase) — refusing to decrypt".into());
        }
    }
    // Stream the ciphertext prefix into a private temp file for openssl.
    let ct_path = private_temp_file("gak-backup-ct", ".enc")?;
    let copied = (|| -> Result<(), String> {
        let mut src = std::fs::File::open(archive).map_err(|e| e.to_string())?;
        let mut dst = std::fs::OpenOptions::new().write(true).open(&ct_path)
            .map_err(|e| e.to_string())?;
        let mut left = ct_len; let mut buf = [0u8; 65536];
        while left > 0 {
            let want = (buf.len() as u64).min(left) as usize;
            let n = src.read(&mut buf[..want]).map_err(|e| e.to_string())?;
            if n == 0 { return Err("backup truncated while copying ciphertext".into()); }
            dst.write_all(&buf[..n]).map_err(|e| e.to_string())?;
            left -= n as u64;
        }
        dst.sync_all().map_err(|e| e.to_string())
    })();
    if let Err(e) = copied { let _ = std::fs::remove_file(&ct_path); return Err(e); }
    let tmp = match private_temp_file("gak-backup-dec", ".tar.gz") {
        Ok(t) => t,
        Err(e) => { let _ = std::fs::remove_file(&ct_path); return Err(e); }
    };
    let decrypt = |iter: Option<u32>| {
        let mut cmd = std::process::Command::new("openssl");
        cmd.args(["enc", "-d", "-aes-256-cbc", "-pbkdf2"]);
        if let Some(n) = iter { cmd.args(["-iter", &n.to_string()]); }
        cmd.arg("-in").arg(&ct_path).arg("-out").arg(&tmp)
            .env("GAK_BACKUP_PASSPHRASE", &pass)
            .args(["-pass", "env:GAK_BACKUP_PASSPHRASE"])
            .output()
    };
    // Current backups: 210k PBKDF2 iterations. Legacy (<=1.0.5)
    // used openssl's 10k default — tried second, only on failure.
    let out = match decrypt(Some(BACKUP_KDF_ITERATIONS)) {
        Ok(o) if o.status.success() => o,
        _ => match decrypt(None) {
            Ok(o) => o,
            Err(e) => {
                let _ = std::fs::remove_file(&ct_path);
                let _ = std::fs::remove_file(&tmp);
                return Err(e.to_string());
            }
        },
    };
    let _ = std::fs::remove_file(&ct_path);
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp);
        return Err("decrypt failed (wrong passphrase?)".into());
    }
    Ok((tmp, true))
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
        // GG-13: an empty/missing files list must never verify as OK
        // (it would let restore "succeed" having restored nothing).
        let entries = match man.get("files") {
            Some(J::Arr(a)) if !a.is_empty() => a.clone(),
            _ => return Err("manifest has no files list — refusing".into()),
        };
        let mut seen = std::collections::BTreeSet::new();
        for entry in &entries {
            let arc = entry.get("arc").map(|v| v.as_str()).unwrap_or("");
            if !safe_arc_path(arc) { return Err(format!("unsafe path in archive: {arc}")); }
            if !seen.insert(arc.to_string()) {
                return Err(format!("duplicate manifest entry: {arc}"));
            }
            // GG-11: stream the hash; never read a whole file into RAM.
            let (got, size) = sha256_file_hex(&tmp.join(arc), None)
                .map_err(|_| format!("missing in archive: {arc}"))?;
            if got != entry.get("sha256").map(|v| v.as_str()).unwrap_or("") {
                return Err(format!("checksum mismatch: {arc}"));
            }
            if let Some(want) = entry.get("size").map(|v| v.as_f64()) {
                if want >= 0.0 && size != want as u64 {
                    return Err(format!("size mismatch: {arc}"));
                }
            }
        }
        // Files present in the archive but absent from the manifest
        // are unaccounted payload — refuse rather than ignore.
        fn walk(dir: &Path, base: &Path, out: &mut Vec<String>) -> Result<(), String> {
            for e in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
                let e = e.map_err(|e| e.to_string())?;
                let p = e.path();
                if p.is_dir() { walk(&p, base, out)?; }
                else if p.is_file() {
                    out.push(p.strip_prefix(base).unwrap_or(&p)
                        .to_string_lossy().replace('\\', "/"));
                }
            }
            Ok(())
        }
        let mut present = Vec::new();
        walk(&tmp, &tmp, &mut present)?;
        for rel in &present {
            if rel != "gak-manifest.json" && !seen.contains(rel) {
                return Err(format!("file in archive but not in manifest: {rel}"));
            }
        }
        Ok(seen.len())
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
                None => 30,
                Some(v) => match v.parse::<usize>() {
                    // --keep 0 used to prune EVERY backup incl. the new one.
                    Ok(n) if n >= 1 => n,
                    _ => { eprintln!("--keep must be >= 1 (got {v}); nothing created"); return 2; }
                },
            };
            let retention_days: u64 = match arg(args, "--retention-days") {
                None => 30,
                Some(v) => match v.parse::<u64>() {
                    Ok(n) if (1..=3650).contains(&n) => n,
                    _ => { eprintln!("--retention-days must be 1-3650 (got {v}); nothing created"); return 2; }
                },
            };
            let compression_req = arg(args, "--compression").map(|s| s.to_string())
                .or_else(|| std::env::var("GAK_AUTO_BACKUP_COMPRESSION").ok())
                .unwrap_or_else(|| "auto".into()).to_ascii_lowercase();
            if !matches!(compression_req.as_str(), "auto"|"zstd"|"xz"|"gzip") {
                eprintln!("--compression must be auto|zstd|xz|gzip"); return 2;
            }
            let have = |cmd:&str| std::process::Command::new(cmd).arg("--version")
                .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
                .status().map(|s|s.success()).unwrap_or(false);
            let compression = match compression_req.as_str() {
                "zstd" if have("zstd") => "zstd",
                "xz" if have("xz") => "xz",
                "gzip" => "gzip",
                _ if have("zstd") => "zstd",
                _ if have("xz") => "xz",
                _ => "gzip",
            };
            let ext = match compression { "zstd"=>"tar.zst", "xz"=>"tar.xz", _=>"tar.gz" };
            let (files, skipped_symlinks, excluded_bytes) = match collect_files(&paths) {
                Ok(f) => f,
                Err(e) => { eprintln!("backup: {e} — aborting, no archive written"); return 1; }
            };
            if files.is_empty() {
                eprintln!("nothing to back up (no panel files found). Use --include.");
                return 1;
            }
            let out_arg = arg(args, "--out");
            let archive = match out_arg {
                Some(o) if o.ends_with(".tar.gz") || o.ends_with(".tgz") || o.ends_with(".tar.xz") || o.ends_with(".tar.zst") => PathBuf::from(o),
                Some(o) => { let _ = std::fs::create_dir_all(o);
                    if let Err(e) = chmod_path(Path::new(o), 0o700) {
                        eprintln!("backup: {e} — aborting, no archive written"); return 1;
                    }
                    PathBuf::from(o).join(format!("gak-backup-{}-{}-{}.{}",
                        stamp(), std::process::id(), token_urlsafe(6), ext)) }
                None => { let d = expand_home("~/gak-backups");
                    let _ = std::fs::create_dir_all(&d);
                    if let Err(e) = chmod_path(&d, 0o700) {
                        eprintln!("backup: {e} — aborting, no archive written"); return 1;
                    }
                    d.join(format!("gak-backup-{}-{}-{}.{}",
                        stamp(), std::process::id(), token_urlsafe(6), ext)) }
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
                // GG-09: hash the STAGED bytes (streamed), never a
                // second read of the live source — the source can
                // change between copy and hash, producing a manifest
                // that does not match the archive it describes.
                let staged = (|| -> Result<(String, u64), String> {
                    if let Some(p) = dest.parent() {
                        std::fs::create_dir_all(p).map_err(|e| e.to_string())?;
                    }
                    std::fs::copy(f, &dest).map_err(|e| e.to_string())?;
                    sha256_file_hex(&dest, None)
                })();
                let (digest, size) = match staged {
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
                    ("sha256", J::s(&digest)), ("size", J::Num(size as f64)),
                    ("mode", J::Num(mode as f64))]));
            }
            if !skipped_symlinks.is_empty() {
                eprintln!("backup: WARNING {} symlink(s) NOT followed and NOT in the archive (recorded in manifest skipped_symlinks): {}",
                    skipped_symlinks.len(),
                    skipped_symlinks.iter().map(|p| p.display().to_string())
                        .collect::<Vec<_>>().join(", "));
            }
            let manifest = obj(vec![("created", J::s(&stamp())),
                ("host", J::s(std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim())),
                ("tool", J::s("grandgetta backup (rust)")), ("files", J::Arr(man_files)),
                ("skipped_symlinks", J::Arr(skipped_symlinks.iter()
                    .map(|p| J::s(&p.to_string_lossy())).collect()))]);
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
            // Private from creation: pre-create the archive 0600
            // (tar/openssl truncate in place, keeping the mode), so
            // secrets never sit world-readable under a permissive
            // umask waiting for a later chmod.
            let precreate_private = |path: &Path| -> bool {
                #[allow(unused_mut)]
                let mut opts = std::fs::OpenOptions::new();
                opts.write(true).create(true).truncate(true);
                #[cfg(unix)]
                { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
                opts.open(path).is_ok()
            };
            let work_name = format!(".tmp-{}-{}-{}", std::process::id(), token_urlsafe(9),
                archive.file_name().map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "backup.tar.gz".into()));
            let work_archive = archive.parent()
                .map(|d| d.join(&work_name)).unwrap_or_else(|| PathBuf::from(&work_name));
            if !precreate_private(&work_archive) {
                let _ = std::fs::remove_dir_all(&stage);
                eprintln!("backup: cannot create {} privately", work_archive.display());
                return 1;
            }
            let dest_archive = archive.clone();
            let archive = work_archive;
            // Strong compression BEFORE encryption (ciphertext does
            // not compress): stream tar -> gzip -9 at idle priority
            // (nice 19) so a daily backup never fights user traffic.
            // Falls back to plain tar -czf when gzip/nice are absent.
            let tar_ok = (|| -> bool {
                use std::process::{Command, Stdio};
                let out_file = match std::fs::OpenOptions::new().write(true).open(&archive) {
                    Ok(f) => f, Err(_) => return false,
                };
                let mut tar = match Command::new("tar").args(["-cf", "-", "-C"])
                    .arg(&stage).arg(".").stdout(Stdio::piped())
                    .stderr(Stdio::null()).spawn() {
                    Ok(c) => c, Err(_) => return false,
                };
                let tar_out = match tar.stdout.take() { Some(o) => o, None => return false };
                let comp_args: &[&str] = match compression {
                    "zstd" => &["-n","19","zstd","-19","--long=27","-q","-c"],
                    "xz" => &["-n","19","xz","-9e","-T1","-c"],
                    _ => &["-n","19","gzip","-9","-c"],
                };
                let gzip = Command::new("nice").args(comp_args)
                    .stdin(tar_out).stdout(out_file).stderr(Stdio::null()).status();
                let tar_status = tar.wait().map(|s| s.success()).unwrap_or(false);
                match gzip {
                    Ok(s) => s.success() && tar_status,
                    Err(_) => false,
                }
            })() || std::process::Command::new("tar").args(["-czf"]).arg(&archive)
                .arg("-C").arg(&stage).arg(".")
                .env("GZIP", "-9")
                .status().map(|s| s.success()).unwrap_or(false);
            let _ = std::fs::remove_dir_all(&stage);
            if !tar_ok {
                let _ = std::fs::remove_file(&archive);
                eprintln!("tar create failed"); return 1;
            }
            if let Err(e) = chmod_path(&archive, 0o600) {
                let _ = std::fs::remove_file(&archive);
                eprintln!("backup: {e} — archive removed"); return 1;
            }
            let mut final_path = archive.clone();
            if let Some(pass) = &encrypt_pass {
                let enc = PathBuf::from(format!("{}.enc", archive.display()));
                if !precreate_private(&enc) {
                    let _ = std::fs::remove_file(&archive);
                    eprintln!("backup: cannot create {} privately", enc.display());
                    return 1;
                }
                let ok = std::process::Command::new("openssl")
                    .args(["enc", "-aes-256-cbc", "-pbkdf2", "-iter", &BACKUP_KDF_ITERATIONS.to_string(), "-salt", "-in"])
                    .arg(&archive).arg("-out").arg(&enc)
                    .env("GAK_BACKUP_PASSPHRASE", pass)
                    .args(["-pass", "env:GAK_BACKUP_PASSPHRASE"])
                    .status().map(|s| s.success()).unwrap_or(false);
                if !ok {
                    // Never leave the plaintext archive behind.
                    let _ = std::fs::remove_file(&archive);
                    let _ = std::fs::remove_file(&enc);
                    eprintln!("encrypt failed; plaintext archive removed"); return 1;
                }
                // Authenticated encryption (encrypt-then-MAC): AES-256-CBC
                // alone is malleable, so append an HMAC-SHA256 tag over the
                // ciphertext, keyed from the passphrase. Decrypt verifies
                // the tag BEFORE touching openssl. GG-11: the tag is
                // computed by streaming the ciphertext, not reading it.
                let mac_ok = (|| -> bool {
                    let salt = rand_bytes(16);
                    let salt_hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
                    let key = backup_mac_key(pass, &salt);
                    let tag = match hmac_sha256_file_hex(&key, &enc, None) {
                        Ok(t) => t, Err(_) => return false,
                    };
                    use std::io::Write as _;
                    match std::fs::OpenOptions::new().append(true).open(&enc) {
                        Ok(mut f) => f.write_all(format!("\nGGMAC2:{salt_hex}:{tag}").as_bytes())
                            .and_then(|_| f.sync_all()).is_ok(),
                        Err(_) => false,
                    }
                })();
                if !mac_ok {
                    let _ = std::fs::remove_file(&archive);
                    let _ = std::fs::remove_file(&enc);
                    eprintln!("backup MAC failed; archive removed"); return 1;
                }
                let _ = std::fs::remove_file(&archive);
                if let Err(e) = chmod_path(&enc, 0o600) {
                    let _ = std::fs::remove_file(&enc);
                    eprintln!("backup: {e} — archive removed"); return 1;
                }
                final_path = enc;
            }
            // GG-12: verify the NEW archive before pruning anything —
            // retention must never delete the last healthy backup in
            // favour of an unverified (possibly corrupt) new one.
            if backup_verify(&final_path, true) != 0 {
                eprintln!("backup: new archive failed verification; old backups kept, new archive left at {} for inspection", final_path.display());
                return 1;
            }
            // Publish atomically now that the archive is verified.
            let dest_final = if encrypt_pass.is_some() {
                PathBuf::from(format!("{}.enc", dest_archive.display()))
            } else {
                dest_archive.clone()
            };
            if dest_final != final_path {
                if let Err(e) = std::fs::rename(&final_path, &dest_final) {
                    eprintln!("backup: cannot publish {} -> {}: {e}", final_path.display(), dest_final.display());
                    return 1;
                }
                final_path = dest_final;
            }
            let raw_bytes: u64 = files.iter()
                .filter_map(|f| std::fs::metadata(f).ok().map(|m| m.len())).sum();
            let out_bytes = std::fs::metadata(&final_path).map(|m| m.len()).unwrap_or(0);
            println!("backup: {} ({} files, raw {} bytes -> {} bytes, {}{}, excluded junk {} bytes, retention {} days / keep {})",
                final_path.display(), files.len(), raw_bytes, out_bytes, compression,
                if encrypt_pass.is_some() { " + encrypted" } else { "" },
                excluded_bytes, retention_days, keep);
            if let Some(dir) = final_path.parent() {
                let mut backs: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_file() && !p.is_symlink()
                        && p.file_name().map(|n| n.to_string_lossy().starts_with("gak-backup-")).unwrap_or(false))
                    .collect()).unwrap_or_default();
                backs.sort_by_key(|p| std::cmp::Reverse(
                    p.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH)));
                let cutoff = std::time::SystemTime::now()
                    - std::time::Duration::from_secs(retention_days.saturating_mul(86400));
                for (idx, old) in backs.iter().enumerate().filter(|(idx, old)| {
                    *old != &final_path && (*idx >= keep
                        || old.metadata().and_then(|m| m.modified()).map(|t| t < cutoff).unwrap_or(false))
                }) { let _ = idx;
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
            // Serialize restores (same archive): two concurrent
            // applies would interleave file replaces.
            let _restore_lock = match lock_file_for(&archive) {
                Ok(l) => l,
                Err(e) => { eprintln!("restore: {e}"); return 1; }
            };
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
                let mut snap_path: Option<PathBuf> = None;
                if !overwritten.is_empty() {
                    let snap = expand_home(&format!("~/gak-backups/pre-restore-{}.tar.gz", stamp()));
                    if let Some(p) = snap.parent() {
                        std::fs::create_dir_all(p).map_err(|e| format!("pre-restore backup dir: {e}"))?;
                        chmod_path(p, 0o700)?;
                    }
                    // Pre-create 0600: the snapshot holds the same
                    // secrets as the files it protects.
                    {
                        #[allow(unused_mut)]
                        let mut opts = std::fs::OpenOptions::new();
                        opts.write(true).create(true).truncate(true);
                        #[cfg(unix)]
                        { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
                        opts.open(&snap).map_err(|e| format!("pre-restore snapshot: {e}"))?;
                    }
                    let mut cmd = std::process::Command::new("tar");
                    cmd.args(["-czf"]).arg(&snap);
                    for d in &overwritten { cmd.arg(d); }
                    // Abort the restore if the safety snapshot failed:
                    // overwriting without a way back is not acceptable.
                    let ok = cmd.status().map(|st| st.success()).unwrap_or(false)
                        && snap.metadata().map(|m| m.len() > 0).unwrap_or(false);
                    if !ok {
                        let _ = std::fs::remove_file(&snap);
                        return Err("pre-restore safety backup FAILED — restore aborted, nothing overwritten".into());
                    }
                    chmod_path(&snap, 0o600)?;
                    println!("safety snapshot: {}", snap.display());
                    snap_path = Some(snap);
                }
                // GG-10: apply with rollback. Every touched file is
                // recorded; on any failure, overwritten files are
                // restored from the safety snapshot and newly created
                // files are removed, so a failed restore never leaves
                // a mixed old/new state.
                let mut touched: Vec<(PathBuf, bool, Option<u32>)> = Vec::new();
                let apply = |touched: &mut Vec<(PathBuf, bool, Option<u32>)>| -> Result<(), String> {
                    for (arc, dest, existed, mode) in &plan {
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
                        #[cfg(not(unix))]
                        let _ = mode;
                        #[cfg(unix)]
                        let orig_mode = if *existed {
                            use std::os::unix::fs::PermissionsExt;
                            std::fs::metadata(dest).ok()
                                .map(|m| m.permissions().mode() & 0o7777)
                        } else { None };
                        #[cfg(not(unix))]
                        let orig_mode: Option<u32> = None;
                        touched.push((dest.clone(), *existed, orig_mode));
                        // Atomic per-file replace: copying in place
                        // truncates the live file first, so a kill
                        // mid-copy leaves a torn DB/config. Stage in
                        // the same directory, fsync, rename.
                        atomic_replace(&tmp.join(arc), dest)?;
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
                            // GG-58: failing to restore a restrictive
                            // mode must fail the restore (rollback),
                            // not leave a secret file world-readable.
                            std::fs::set_permissions(dest,
                                std::fs::Permissions::from_mode(mode.unwrap_or(fallback)))
                                .map_err(|e| format!("chmod {}: {e}", dest.display()))?;
                        }
                    }
                    Ok(())
                };
                if let Err(e) = apply(&mut touched) {
                    let mut rollback_note = String::new();
                    if let Some(snap) = &snap_path {
                        if let Ok(rb) = private_temp_dir("gak-rollback") {
                            let extracted = std::process::Command::new("tar")
                                .args(["-xzf"]).arg(snap).arg("-C").arg(&rb)
                                .args(["--no-same-owner", "--no-same-permissions"])
                                .status().map(|st| st.success()).unwrap_or(false);
                            if extracted {
                                for (dest, existed, orig_mode) in touched.iter().rev() {
                                    if *existed {
                                        let src = rb.join(dest.to_string_lossy().trim_start_matches('/'));
                                        if let Err(e) = rollback_file(&src, dest, *orig_mode) {
                                            rollback_note.push_str(&format!(" rollback FAILED for {}: {e};", dest.display()));
                                        }
                                    } else {
                                        let _ = std::fs::remove_file(dest);
                                    }
                                }
                            } else {
                                rollback_note = format!(" rollback snapshot extract FAILED — restore manually from {};", snap.display());
                            }
                            let _ = std::fs::remove_dir_all(&rb);
                        }
                    } else {
                        for (dest, existed, _) in touched.iter().rev() {
                            if !existed { let _ = std::fs::remove_file(dest); }
                        }
                    }
                    return Err(format!("restore failed mid-apply ({e}); touched files rolled back.{rollback_note}"));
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


#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn chmod_failure_is_an_error_not_silence() {
        // GG-58: chmod on a missing path must surface as Err so
        // callers abort instead of leaving secrets world-readable.
        assert!(chmod_path(Path::new("/nonexistent-gg-dir/x"), 0o600).is_err());
        let dir = std::env::temp_dir().join(format!("gg-chmod-{}-{}",
            std::process::id(), token_urlsafe(6)));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(chmod_path(&dir, 0o700).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn atomic_replace_fault_injection_keeps_dest_intact() {
        // Mid-restore failure / disk-full simulation: staging fails
        // (source is a directory / missing), dest must be untouched.
        let dir = std::env::temp_dir().join(format!("gg-atomic-{}-{}",
            std::process::id(), token_urlsafe(6)));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("users.json");
        std::fs::write(&dest, b"original").unwrap();
        assert!(atomic_replace(&dir, &dest).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"original");
        assert!(atomic_replace(&dir.join("missing"), &dest).is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), b"original");
        // Success path replaces content.
        let src = dir.join("new.json");
        std::fs::write(&src, b"restored").unwrap();
        atomic_replace(&src, &dest).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"restored");
        // Rollback restores content AND original mode.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            rollback_file(&src, &dest, Some(0o600)).unwrap();
            assert_eq!(std::fs::metadata(&dest).unwrap()
                .permissions().mode() & 0o777, 0o600);
            // Permission failure surfaces as Err, not silence.
            assert!(rollback_file(&src, &dir.join("no/such/dest"), Some(0o600)).is_err());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
