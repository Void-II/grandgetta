//! Encrypted backup create/verify/restore (tar.gz + AES-256-CBC +
//! encrypt-then-MAC). Split out of helpers.rs; behavior unchanged.
use super::*;
/// GG-03/GG-12: backup dirs 0700, archives 0600 regardless of umask.
fn chmod_path(path: &Path, mode: u32) {
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)); }
    #[cfg(not(unix))] { let _ = (path, mode); }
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
pub(crate) fn safe_arc_path(arc: &str) -> bool {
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
        // Verify encrypt-then-MAC tag first; legacy unauthenticated
        // .enc files are refused unless explicitly allowed.
        let raw = std::fs::read(archive).map_err(|e| e.to_string())?;
        // GGMAC2 (current): PBKDF2-derived MAC key, per-backup salt.
        // GGMAC1 (v1.0.5 legacy): single-SHA256 key — still verified so
        // old backups restore, but warned about; re-create to migrate.
        let (ct, tagged) = if let Some(pos) = raw.windows(8).rposition(|w| w == b"\nGGMAC2:") {
            let tail = String::from_utf8_lossy(&raw[pos + 8..]).into_owned();
            let mut it = tail.split(':');
            let (salt_hex, tag) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
            if salt_hex.len() != 32 || tag.len() != 64 {
                return Err("backup MAC trailer malformed — refusing to decrypt".into());
            }
            let key = backup_mac_key(&pass, &hex_bytes(salt_hex));
            if hmac_sha256_hex(&key, &raw[..pos]) != tag {
                return Err("backup authentication failed (tampered or wrong passphrase) — refusing to decrypt".into());
            }
            (raw[..pos].to_vec(), true)
        } else { match raw.windows(8).rposition(|w| w == b"\nGGMAC1:") {
            Some(pos) if raw.len() == pos + 8 + 64 => {
                eprintln!("warning: legacy GGMAC1 backup (weak MAC key derivation) — restore works, re-create the backup to migrate to GGMAC2");
                let tag = String::from_utf8_lossy(&raw[pos + 8..]).into_owned();
                let key = sha256_hex(format!("grandgetta-backup-mac-v1:{pass}").as_bytes());
                if hmac_sha256_hex(key.as_bytes(), &raw[..pos]) != tag {
                    return Err("backup authentication failed (tampered or wrong passphrase) — refusing to decrypt".into());
                }
                (raw[..pos].to_vec(), true)
            }
            _ => (raw, false),
        } };
        if !tagged && std::env::var("GAK_BACKUP_ALLOW_LEGACY").ok().as_deref() != Some("1") {
            return Err("legacy unauthenticated .enc backup refused (set GAK_BACKUP_ALLOW_LEGACY=1 to decrypt it once and re-create it)".into());
        }
        let ct_path = private_temp_file("gak-backup-ct", ".enc");
        std::fs::write(&ct_path, &ct).map_err(|e| e.to_string())?;
        let tmp = private_temp_file("gak-backup-dec", ".tar.gz");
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
            _ => decrypt(None).map_err(|e| e.to_string())?,
        };
        let _ = std::fs::remove_file(&ct_path);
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
                Some(o) => { let _ = std::fs::create_dir_all(o); chmod_path(Path::new(o), 0o700);
                    PathBuf::from(o).join(format!("gak-backup-{}.tar.gz", stamp())) }
                None => { let d = expand_home("~/gak-backups");
                    let _ = std::fs::create_dir_all(&d); chmod_path(&d, 0o700);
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
                ("host", J::s(std::fs::read_to_string("/etc/hostname").unwrap_or_default().trim())),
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
            chmod_path(&archive, 0o600);
            if let Some(parent) = archive.parent() { chmod_path(parent, 0o700); }
            let mut final_path = archive.clone();
            if let Some(pass) = &encrypt_pass {
                let enc = PathBuf::from(format!("{}.enc", archive.display()));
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
                // the tag BEFORE touching openssl.
                let mac_ok = (|| -> bool {
                    let ct = match std::fs::read(&enc) { Ok(v) => v, Err(_) => return false };
                    let salt = rand_bytes(16);
                    let salt_hex: String = salt.iter().map(|b| format!("{b:02x}")).collect();
                    let key = backup_mac_key(pass, &salt);
                    let tag = hmac_sha256_hex(&key, &ct);
                    use std::io::Write as _;
                    match std::fs::OpenOptions::new().append(true).open(&enc) {
                        Ok(mut f) => f.write_all(format!("\nGGMAC2:{salt_hex}:{tag}").as_bytes()).is_ok(),
                        Err(_) => false,
                    }
                })();
                if !mac_ok {
                    let _ = std::fs::remove_file(&archive);
                    let _ = std::fs::remove_file(&enc);
                    eprintln!("backup MAC failed; archive removed"); return 1;
                }
                let _ = std::fs::remove_file(&archive);
                chmod_path(&enc, 0o600);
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
                    if let Some(p) = snap.parent() {
                        std::fs::create_dir_all(p).map_err(|e| format!("pre-restore backup dir: {e}"))?;
                        chmod_path(p, 0o700);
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
                    chmod_path(&snap, 0o600);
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

