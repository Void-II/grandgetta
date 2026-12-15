//! Self-update + auto-update for the Grandgetta agent/core.
//!
//!   grandgetta update                 check for a newer version (JSON)
//!   grandgetta update check           same, explicit
//!   grandgetta update apply [--force] [--no-build] [--restart]
//!   grandgetta update auto on|off|status [--hour 4] [--dry-run]
//!   grandgetta agent update ...       same commands via the agent plane
//!
//! Safety rules: only https:// (or file:// for local mirrors/tests),
//! repo/ref are strictly validated, a git checkout is never overwritten,
//! settings.env/.env*/data/*.db are never touched (copy-over, no delete),
//! a tarball backup of the install tree is taken before any change and
//! restored if the rebuild fails, and nothing is restarted unless
//! --restart is given (updates must not disconnect users).
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const DEFAULT_REPO: &str = "tastk90/grandgetta";
const MARKER: &str = "# grandgetta auto-update";

fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}
fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn has(args: &[String], name: &str) -> bool { args.iter().any(|a| a == name) }

/// Parse "1.2.3" / "v1.2" into comparable parts. None = not a version.
pub fn parse_version(s: &str) -> Option<Vec<u64>> {
    let s = s.trim().trim_start_matches('v');
    if s.is_empty() || s.len() > 32 { return None; }
    let mut out = Vec::new();
    for p in s.split('.') {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) { return None; }
        out.push(p.parse::<u64>().ok()?);
    }
    if out.is_empty() { None } else { Some(out) }
}
pub fn version_gt(a: &str, b: &str) -> bool {
    match (parse_version(a), parse_version(b)) {
        (Some(x), Some(y)) => {
            for i in 0..x.len().max(y.len()) {
                let (xi, yi) = (x.get(i).copied().unwrap_or(0), y.get(i).copied().unwrap_or(0));
                if xi != yi { return xi > yi; }
            }
            false
        }
        _ => false,
    }
}
fn valid_repo(r: &str) -> bool {
    let mut it = r.split('/');
    match (it.next(), it.next(), it.next()) {
        (Some(o), Some(n), None) => [o, n].iter().all(|p| {
            !p.is_empty() && p.len() <= 100
                && p.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c))
                && !p.starts_with('.')
        }),
        _ => false,
    }
}
fn valid_ref(r: &str) -> bool {
    !r.is_empty() && r.len() <= 100 && !r.contains("..")
        && r.chars().all(|c| c.is_ascii_alphanumeric() || "-._/".contains(c))
}
fn repo_ref(args: &[String]) -> Result<(String, String), String> {
    let repo = arg(args, "--repo")
        .map(|s| s.to_string())
        .or_else(|| std::env::var("GAK_REPO").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| DEFAULT_REPO.to_string());
    let refr = arg(args, "--ref")
        .map(|s| s.to_string())
        .or_else(|| std::env::var("GAK_REPO_REF").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "main".to_string());
    if !valid_repo(&repo) { return Err(format!("invalid repo (want owner/repo): {repo}")); }
    if !valid_ref(&refr) { return Err(format!("invalid ref: {refr}")); }
    Ok((repo, refr))
}
fn version_url(repo: &str, refr: &str) -> Result<String, String> {
    if let Ok(u) = std::env::var("GAK_UPDATE_VERSION_URL") {
        if !u.is_empty() { return check_url(u); }
    }
    Ok(format!("https://raw.githubusercontent.com/{repo}/{refr}/VERSION"))
}
fn tarball_url(repo: &str, refr: &str) -> Result<String, String> {
    if let Ok(u) = std::env::var("GAK_UPDATE_TARBALL_URL") {
        if !u.is_empty() { return check_url(u); }
    }
    Ok(format!("https://codeload.github.com/{repo}/tar.gz/refs/heads/{refr}"))
}
fn check_url(u: String) -> Result<String, String> {
    if u.starts_with("https://") || u.starts_with("file://") { Ok(u) }
    else { Err("update URL must start with https:// or file://".into()) }
}
fn curl_text(url: &str) -> Result<String, String> {
    let out = Command::new("curl")
        .args(["-fsSL", "--max-time", "30", url])
        .output().map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("fetch failed: {url} ({})",
            String::from_utf8_lossy(&out.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}
fn curl_file(url: &str, dest: &Path) -> Result<(), String> {
    let st = Command::new("curl")
        .args(["-fsSL", "--max-time", "300", "-o"])
        .arg(dest).arg(url)
        .status().map_err(|e| format!("curl: {e}"))?;
    if st.success() { Ok(()) } else { Err(format!("download failed: {url}")) }
}

/// Where the installed tree lives: --dir > $GAK_SHARE_DIR >
/// /usr/local/share/gak-panel > $GAK_HOME > cwd (if it looks like the
/// tree) > the binary's own directory.
pub fn resolve_dir(args: &[String]) -> PathBuf {
    if let Some(d) = arg(args, "--dir") { return PathBuf::from(d); }
    for key in ["GAK_SHARE_DIR", "GAK_HOME"] {
        if let Ok(d) = std::env::var(key) {
            if !d.is_empty() { return PathBuf::from(d); }
        }
    }
    let share = PathBuf::from("/usr/local/share/gak-panel");
    if share.join("VERSION").exists() { return share; }
    if let Ok(cwd) = std::env::current_dir() {
        if cwd.join("VERSION").exists() && cwd.join("ui").is_dir() { return cwd; }
    }
    std::env::current_exe().ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}
/// Current version = max(compiled-in, VERSION file in the install tree),
/// so a files-only update (no cargo to rebuild) is not re-applied daily.
fn current_version(dir: &Path) -> String {
    let compiled = env!("CARGO_PKG_VERSION").to_string();
    if let Ok(v) = std::fs::read_to_string(dir.join("VERSION")) {
        let v = v.trim().to_string();
        if parse_version(&v).is_some() && version_gt(&v, &compiled) { return v; }
    }
    compiled
}
fn latest_version(args: &[String]) -> Result<(String, String, String), String> {
    let (repo, refr) = repo_ref(args)?;
    let url = version_url(&repo, &refr)?;
    let raw = curl_text(&url)?;
    let latest = raw.trim().trim_start_matches('v').to_string();
    if parse_version(&latest).is_none() {
        return Err(format!("remote VERSION is not a version: {:?}", raw.trim()));
    }
    Ok((latest, repo, refr))
}

fn check(args: &[String]) -> i32 {
    let dir = resolve_dir(args);
    let current = current_version(&dir);
    match latest_version(args) {
        Ok((latest, repo, refr)) => {
            let available = version_gt(&latest, &current);
            println!("{{\"ok\":true,\"current\":\"{}\",\"binary_version\":\"{}\",\"latest\":\"{}\",\"update_available\":{},\"repo\":\"{}\",\"ref\":\"{}\",\"dir\":\"{}\",\"apply\":\"grandgetta update apply\",\"auto\":\"grandgetta update auto on\"}}",
                esc(&current), env!("CARGO_PKG_VERSION"), esc(&latest), available, esc(&repo), esc(&refr),
                esc(&dir.display().to_string()));
            if available { 10 } else { 0 }
        }
        Err(e) => { println!("{{\"ok\":false,\"current\":\"{}\",\"error\":\"{}\"}}",
            esc(&current), esc(&e)); 1 }
    }
}

fn copy_tree(src: &Path, dst: &Path) -> Result<usize, String> {
    let mut n = 0usize;
    let entries = std::fs::read_dir(src).map_err(|e| format!("read {}: {e}", src.display()))?;
    std::fs::create_dir_all(dst).map_err(|e| format!("mkdir {}: {e}", dst.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        // Never overwrite local state/secrets, never copy VCS/build junk.
        if name == "settings.env" || name.starts_with(".env") || name == ".git"
            || name == "target" || name == "data" || name.ends_with(".db")
            || name.starts_with(".backup-") || name.starts_with(".update-") {
            continue;
        }
        let (from, to) = (entry.path(), dst.join(&name));
        let ft = entry.file_type().map_err(|e| e.to_string())?;
        if ft.is_symlink() { continue; }
        if ft.is_dir() { n += copy_tree(&from, &to)?; }
        else if ft.is_file() {
            std::fs::copy(&from, &to).map_err(|e| format!("copy {}: {e}", from.display()))?;
            n += 1;
        }
    }
    Ok(n)
}

fn apply(args: &[String]) -> i32 {
    match apply_inner(args) {
        Ok(json) => { println!("{json}"); 0 }
        Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(&e)); 1 }
    }
}
fn apply_inner(args: &[String]) -> Result<String, String> {
    let dir = resolve_dir(args);
    let force = has(args, "--force");
    if dir == Path::new("/") || dir.as_os_str().is_empty() {
        return Err("refusing to update / — pass --dir <install dir>".into());
    }
    if !dir.join("VERSION").exists() && !dir.join("ui").is_dir()
        && !dir.join("grandgetta").exists() {
        return Err(format!("{} does not look like a Grandgetta install (no VERSION/ui/binary) — pass --dir",
            dir.display()));
    }
    if dir.join(".git").exists() && !force {
        return Err("this is a git checkout — use `git pull` (or --force to overwrite from the tarball)".into());
    }
    let current = current_version(&dir);
    let (latest, repo, refr) = latest_version(args)?;
    if !version_gt(&latest, &current) && !force {
        return Ok(format!("{{\"ok\":true,\"updated\":false,\"current\":\"{}\",\"binary_version\":\"{}\",\"latest\":\"{}\",\"note\":\"already up to date\"}}",
            esc(&current), env!("CARGO_PKG_VERSION"), esc(&latest)));
    }
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO).as_secs();
    let tmp = dir.join(format!(".update-tmp-{}-{stamp}", std::process::id()));
    let cleanup = |p: &Path| { let _ = std::fs::remove_dir_all(p); };
    std::fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {e}", tmp.display()))?;
    let result = (|| -> Result<String, String> {
        let tgz = tmp.join("repo.tgz");
        curl_file(&tarball_url(&repo, &refr)?, &tgz)?;
        if let Ok(want) = std::env::var("GAK_UPDATE_SHA256") {
            if !want.is_empty() {
                let out = Command::new("sha256sum").arg(&tgz).output()
                    .map_err(|e| format!("sha256sum: {e}"))?;
                let got = String::from_utf8_lossy(&out.stdout)
                    .split_whitespace().next().unwrap_or("").to_string();
                if got != want.trim().to_lowercase() {
                    return Err(format!("sha256 mismatch: got {got}, want {}", want.trim()));
                }
            }
        }
        let st = Command::new("tar").args(["-xzf"]).arg(&tgz)
            .arg("-C").arg(&tmp).status().map_err(|e| format!("tar: {e}"))?;
        if !st.success() { return Err("could not extract update tarball".into()); }
        let root = std::fs::read_dir(&tmp).map_err(|e| e.to_string())?
            .flatten().map(|e| e.path())
            .find(|p| p.is_dir() && p.join("VERSION").exists())
            .ok_or("tarball has no VERSION — not a Grandgetta tree")?;
        let shipped = std::fs::read_to_string(root.join("VERSION"))
            .map_err(|e| e.to_string())?.trim().trim_start_matches('v').to_string();
        if parse_version(&shipped).is_none()
            || (!force && !version_gt(&shipped, &current)) {
            return Err(format!("tarball version {shipped} is not newer than {current}"));
        }
        for need in ["ui", "scripts", "rust"] {
            if !root.join(need).is_dir() {
                return Err(format!("tarball is missing {need}/ — refusing partial update"));
            }
        }
        // Backup first; abort before touching anything if it fails.
        // Stage it inside the excluded tmp dir, then rename into place:
        // writing the archive inside the tree being archived makes tar
        // fail with "file changed as we read it".
        let backup = dir.join(format!(".backup-{current}-{stamp}.tar.gz"));
        let backup_tmp = tmp.join("backup.tar.gz");
        let st = Command::new("tar")
            .args(["-czf"]).arg(&backup_tmp)
            .args(["--exclude=.backup-*.tar.gz", "--exclude=.update-tmp-*",
                   "--exclude=rust/target", "-C"])
            .arg(&dir).arg(".")
            .status().map_err(|e| format!("tar backup: {e}"))?;
        if !st.success() { return Err("backup failed — update aborted, nothing changed".into()); }
        std::fs::rename(&backup_tmp, &backup)
            .map_err(|e| format!("store backup: {e}"))?;
        // Copy-over only: local settings/data/extra files survive.
        let mut files = 0usize;
        for d in ["ui", "scripts", "docs", "assets", "config"] {
            if root.join(d).is_dir() { files += copy_tree(&root.join(d), &dir.join(d))?; }
        }
        if root.join("rust/src").is_dir() {
            files += copy_tree(&root.join("rust/src"), &dir.join("rust/src"))?;
            for f in ["Cargo.toml", "Cargo.lock"] {
                if root.join("rust").join(f).exists() {
                    std::fs::create_dir_all(dir.join("rust")).ok();
                    std::fs::copy(root.join("rust").join(f), dir.join("rust").join(f))
                        .map_err(|e| e.to_string())?;
                    files += 1;
                }
            }
        }
        for f in ["README.md", "README.fa_IR.md", "README.en.md", "README.ru_RU.md",
                  "LICENSE.md", "LICENSE.fa.md", "CHANGELOG.md", "CHANGELOG.fa.md",
                  "CONTRIBUTING.md", "VERSION", "llms.txt", "install.sh"] {
            if root.join(f).exists() {
                std::fs::copy(root.join(f), dir.join(f)).map_err(|e| e.to_string())?;
                files += 1;
            }
        }
        // Rebuild the core when cargo exists; on failure roll files back.
        let mut binary_updated = false;
        let mut note = "files updated; binary unchanged (no cargo / --no-build) — UI updates apply live, core applies after a rebuild";
        if !has(args, "--no-build") && Command::new("cargo").arg("--version")
            .output().map(|o| o.status.success()).unwrap_or(false) {
            let built = Command::new("cargo").args(["build", "--release", "--quiet"])
                .current_dir(dir.join("rust")).status()
                .map(|s| s.success()).unwrap_or(false);
            let new_bin = dir.join("rust/target/release/grandgetta");
            if built && new_bin.exists() {
                let staged = dir.join("grandgetta.new");
                std::fs::copy(&new_bin, &staged).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&staged,
                        std::fs::Permissions::from_mode(0o755));
                }
                std::fs::rename(&staged, dir.join("grandgetta"))
                    .map_err(|e| format!("install new binary: {e}"))?;
                binary_updated = true;
                note = "files + binary updated; running services keep the old binary until restarted (no disconnect forced)";
            } else {
                let _ = Command::new("tar").args(["-xzf"]).arg(&backup)
                    .arg("-C").arg(&dir).status();
                return Err(format!("cargo build failed — rolled back from {}",
                    backup.display()));
            }
        }
        let mut restarted = false;
        if has(args, "--restart") {
            restarted = Command::new("systemctl")
                .args(["restart", "grandgetta"]).status()
                .map(|s| s.success()).unwrap_or(false);
        }
        Ok(format!("{{\"ok\":true,\"updated\":true,\"from\":\"{}\",\"to\":\"{}\",\"files\":{},\"binary_updated\":{},\"restarted\":{},\"backup\":\"{}\",\"note\":\"{}\"}}",
            esc(&current), esc(&shipped), files, binary_updated, restarted,
            esc(&backup.display().to_string()), esc(note)))
    })();
    cleanup(&tmp);
    result
}

pub fn cron_line(exe: &str, dir: &str, hour: u32) -> String {
    format!("23 {hour} * * * {exe} update apply --dir {dir} >>{dir}/update.log 2>&1 {MARKER}")
}
pub fn strip_cron(existing: &str) -> String {
    existing.lines()
        .filter(|l| !l.contains(MARKER))
        .collect::<Vec<_>>().join("\n")
}
fn crontab_read() -> String {
    Command::new("crontab").arg("-l").output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}
fn crontab_write(content: &str) -> Result<(), String> {
    use std::io::Write;
    let mut child = Command::new("crontab").arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn().map_err(|e| format!("crontab: {e}"))?;
    child.stdin.take().unwrap()
        .write_all(content.as_bytes()).map_err(|e| e.to_string())?;
    let st = child.wait().map_err(|e| e.to_string())?;
    if st.success() { Ok(()) } else { Err("crontab write failed".into()) }
}
fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("Uid:"))
            .and_then(|l| l.split_whitespace().nth(1).map(|v| v == "0")))
        .unwrap_or(false)
}
fn systemd_units(exe: &str, dir: &str, hour: u32) -> (String, String) {
    (format!("[Unit]\nDescription=Grandgetta auto-update\nAfter=network-online.target\n\n[Service]\nType=oneshot\nExecStart={exe} update apply --dir {dir}\n"),
     format!("[Unit]\nDescription=Daily Grandgetta auto-update\n\n[Timer]\nOnCalendar=*-*-* {hour:02}:23:00\nRandomizedDelaySec=30m\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n"))
}

fn auto(args: &[String]) -> i32 {
    let action = args.get(2).map(|s| s.as_str()).unwrap_or("status");
    let dir = resolve_dir(args);
    let exe = std::env::current_exe().map(|p| p.display().to_string())
        .unwrap_or_else(|_| "grandgetta".into());
    let hour: u32 = arg(args, "--hour").and_then(|v| v.parse().ok())
        .filter(|h| *h < 24).unwrap_or(4);
    let line = cron_line(&exe, &dir.display().to_string(), hour);
    let cron_on = crontab_read().contains(MARKER);
    match action {
        "status" => {
            let timer = Command::new("systemctl")
                .args(if is_root() { vec!["is-enabled", "grandgetta-update.timer"] }
                      else { vec!["--user", "is-enabled", "grandgetta-update.timer"] })
                .output().map(|o| o.status.success()).unwrap_or(false);
            println!("{{\"ok\":true,\"auto_update\":{},\"cron\":{},\"systemd_timer\":{},\"schedule\":\"daily {:02}:23\",\"dir\":\"{}\"}}",
                cron_on || timer, cron_on, timer, hour, esc(&dir.display().to_string()));
            0
        }
        "on" => {
            if has(args, "--dry-run") {
                let (svc, tmr) = systemd_units(&exe, &dir.display().to_string(), hour);
                println!("{{\"ok\":true,\"dry_run\":true,\"cron_line\":\"{}\",\"systemd_service\":\"{}\",\"systemd_timer\":\"{}\"}}",
                    esc(&line), esc(&svc), esc(&tmr));
                return 0;
            }
            // Prefer a systemd timer; fall back to cron (no-root friendly).
            let unit_dir = if is_root() {
                PathBuf::from("/etc/systemd/system")
            } else {
                PathBuf::from(std::env::var("HOME").unwrap_or_default())
                    .join(".config/systemd/user")
            };
            let (svc, tmr) = systemd_units(&exe, &dir.display().to_string(), hour);
            let systemd_ok = std::fs::create_dir_all(&unit_dir).is_ok()
                && std::fs::write(unit_dir.join("grandgetta-update.service"), svc).is_ok()
                && std::fs::write(unit_dir.join("grandgetta-update.timer"), tmr).is_ok()
                && {
                    let base: Vec<&str> = if is_root() { vec![] } else { vec!["--user"] };
                    let run = |a: &[&str]| Command::new("systemctl")
                        .args(&base).args(a).status()
                        .map(|s| s.success()).unwrap_or(false);
                    run(&["daemon-reload"]) && run(&["enable", "--now", "grandgetta-update.timer"])
                };
            if systemd_ok {
                println!("{{\"ok\":true,\"auto_update\":true,\"via\":\"systemd-timer\",\"schedule\":\"daily {:02}:23\",\"dir\":\"{}\"}}",
                    hour, esc(&dir.display().to_string()));
                return 0;
            }
            let mut content = strip_cron(&crontab_read());
            if !content.is_empty() && !content.ends_with('\n') { content.push('\n'); }
            content.push_str(&line);
            content.push('\n');
            match crontab_write(&content) {
                Ok(()) => { println!("{{\"ok\":true,\"auto_update\":true,\"via\":\"cron\",\"schedule\":\"daily {:02}:23\",\"dir\":\"{}\"}}",
                    hour, esc(&dir.display().to_string())); 0 }
                Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\",\"cron_line\":\"{}\"}}",
                    esc(&e), esc(&line)); 1 }
            }
        }
        "off" => {
            if has(args, "--dry-run") {
                println!("{{\"ok\":true,\"dry_run\":true,\"would_remove\":\"systemd timer + cron marker\"}}");
                return 0;
            }
            let base: Vec<&str> = if is_root() { vec![] } else { vec!["--user"] };
            let _ = Command::new("systemctl").args(&base)
                .args(["disable", "--now", "grandgetta-update.timer"]).status();
            let unit_dir = if is_root() {
                PathBuf::from("/etc/systemd/system")
            } else {
                PathBuf::from(std::env::var("HOME").unwrap_or_default())
                    .join(".config/systemd/user")
            };
            let _ = std::fs::remove_file(unit_dir.join("grandgetta-update.timer"));
            let _ = std::fs::remove_file(unit_dir.join("grandgetta-update.service"));
            let _ = Command::new("systemctl").args(&base).arg("daemon-reload").status();
            let mut content = strip_cron(&crontab_read());
            if !content.is_empty() { content.push('\n'); }
            match crontab_write(&content) {
                Ok(()) => { println!("{{\"ok\":true,\"auto_update\":false}}"); 0 }
                Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(&e)); 1 }
            }
        }
        _ => {
            eprintln!("usage: grandgetta update [check|apply [--force] [--no-build] [--restart]|auto on|off|status] [--dir DIR] [--repo owner/repo] [--ref main]");
            2
        }
    }
}

/// args[0] == "update"
pub fn run(args: &[String]) -> i32 {
    match args.get(1).map(|s| s.as_str()) {
        None | Some("check") => check(args),
        Some("apply") => apply(args),
        Some("auto") => auto(args),
        Some("help") | Some("--help") | Some("-h") => {
            println!("grandgetta update [check]            check GitHub for a newer version (exit 10 = update available)\ngrandgetta update apply [--force] [--no-build] [--restart] [--dir DIR]\ngrandgetta update auto on|off|status [--hour 4] [--dry-run]   daily auto-update (systemd timer, cron fallback)\nEnv: GAK_REPO=owner/repo GAK_REPO_REF=main GAK_UPDATE_SHA256=<pin> GAK_SHARE_DIR=<install dir>");
            0
        }
        Some(other) => {
            eprintln!("unknown update command: {other}\nusage: grandgetta update [check|apply|auto on|off|status]");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn versions_compare() {
        assert!(version_gt("1.0.2", "1.0.1"));
        assert!(version_gt("v2.0", "1.9.9"));
        assert!(!version_gt("1.0.1", "1.0.1"));
        assert!(!version_gt("1.0", "1.0.1"));
        assert!(!version_gt("junk", "1.0.0"));
        assert!(parse_version("1.2.3").is_some());
        assert!(parse_version("1.x").is_none());
        assert!(parse_version("").is_none());
    }
    #[test] fn repo_and_ref_validated() {
        assert!(valid_repo("tastk90/grandgetta"));
        assert!(!valid_repo("a/b/c"));
        assert!(!valid_repo("../etc"));
        assert!(!valid_repo("a b/c"));
        assert!(valid_ref("main"));
        assert!(valid_ref("release/1.0"));
        assert!(!valid_ref("../main"));
        assert!(!valid_ref("main;rm"));
    }
    #[test] fn cron_line_and_strip() {
        let line = cron_line("/usr/local/bin/grandgetta", "/usr/local/share/gak-panel", 4);
        assert!(line.starts_with("23 4 * * * "));
        assert!(line.contains("update apply"));
        let existing = format!("0 1 * * * other\n{line}\n");
        assert_eq!(strip_cron(&existing), "0 1 * * * other");
    }
    #[test] fn units_carry_command() {
        let (svc, tmr) = systemd_units("/bin/grandgetta", "/srv/gak", 4);
        assert!(svc.contains("ExecStart=/bin/grandgetta update apply --dir /srv/gak"));
        assert!(tmr.contains("OnCalendar=*-*-* 04:23:00"));
        assert!(tmr.contains("Persistent=true"));
    }
}
