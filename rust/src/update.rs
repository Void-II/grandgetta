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
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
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

/// Parse SemVer "1.2.3" / "v1.2" / "1.0.8-rc.1" into
/// (core parts, prerelease parts). None = not a version.
pub fn parse_version(s: &str) -> Option<(Vec<u64>, Vec<String>)> {
    let s = s.trim().trim_start_matches('v');
    if s.is_empty() || s.len() > 48 { return None; }
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let mut out = Vec::new();
    for p in core.split('.') {
        if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) { return None; }
        out.push(p.parse::<u64>().ok()?);
    }
    if out.is_empty() { return None; }
    let mut pre_parts = Vec::new();
    if let Some(pre) = pre {
        if pre.is_empty() { return None; }
        for p in pre.split('.') {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
                return None;
            }
            pre_parts.push(p.to_string());
        }
    }
    Some((out, pre_parts))
}
pub fn version_gt(a: &str, b: &str) -> bool {
    // SemVer precedence: core first; a prerelease is LOWER than the
    // release (1.0.8-rc.2 < 1.0.8); prerelease identifiers compare
    // numerically when numeric, lexically otherwise, shorter first.
    match (parse_version(a), parse_version(b)) {
        (Some((x, xp)), Some((y, yp))) => {
            for i in 0..x.len().max(y.len()) {
                let (xi, yi) = (x.get(i).copied().unwrap_or(0), y.get(i).copied().unwrap_or(0));
                if xi != yi { return xi > yi; }
            }
            match (xp.is_empty(), yp.is_empty()) {
                (true, true) => false,
                (true, false) => true,
                (false, true) => false,
                (false, false) => {
                    for i in 0..xp.len().max(yp.len()) {
                        let (xi, yi) = (xp.get(i), yp.get(i));
                        match (xi, yi) {
                            (None, Some(_)) => return false,
                            (Some(_), None) => return true,
                            (Some(u), Some(v)) => {
                                let ord = match (u.parse::<u64>(), v.parse::<u64>()) {
                                    (Ok(un), Ok(vn)) => un.cmp(&vn),
                                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                                    _ => u.cmp(v),
                                };
                                if ord != std::cmp::Ordering::Equal {
                                    return ord == std::cmp::Ordering::Greater;
                                }
                            }
                            (None, None) => return false,
                        }
                    }
                    false
                }
            }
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
fn repo_ref(args: &[String]) -> Result<(String, Option<String>), String> {
    let repo = arg(args, "--repo")
        .map(|s| s.to_string())
        .or_else(|| std::env::var("GAK_REPO").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| DEFAULT_REPO.to_string());
    // Default: latest stable *release tag*, never the moving main
    // branch. An explicit --ref / GAK_REPO_REF still wins (dev use).
    let refr = arg(args, "--ref")
        .map(|s| s.to_string())
        .or_else(|| std::env::var("GAK_REPO_REF").ok().filter(|s| !s.is_empty()));
    if !valid_repo(&repo) { return Err(format!("invalid repo (want owner/repo): {repo}")); }
    if let Some(r) = &refr {
        if !valid_ref(r) { return Err(format!("invalid ref: {r}")); }
    }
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
    // Release tags (v1.2.3) live under refs/tags, branches under heads.
    let kind = if refr.starts_with('v') && parse_version(refr).is_some() { "tags" } else { "heads" };
    Ok(format!("https://codeload.github.com/{repo}/tar.gz/refs/{kind}/{refr}"))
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
/// Current version is the *binary's* version. A newer VERSION file with
/// an old binary is a broken half-update, not "up to date" — it must
/// re-apply (and now downloads the release binary, see below).
fn current_version(_dir: &Path) -> String { crate::VERSION.to_string() }
fn tree_version(dir: &Path) -> String {
    std::fs::read_to_string(dir.join("VERSION")).ok()
        .map(|v| v.trim().trim_start_matches('v').to_string())
        .filter(|v| parse_version(v).is_some())
        .unwrap_or_default()
}
fn latest_version(args: &[String]) -> Result<(String, String, String), String> {
    let (repo, refr) = repo_ref(args)?;
    if let Some(refr) = refr {
        let raw = curl_text(&version_url(&repo, &refr)?)?;
        let latest = raw.trim().trim_start_matches('v').to_string();
        if parse_version(&latest).is_none() {
            return Err(format!("remote VERSION is not a version: {:?}", raw.trim()));
        }
        return Ok((latest, repo, refr));
    }
    // Latest stable release via the GitHub API; tag is the ref, so the
    // tarball and the binary assets come from the same fixed release.
    if let Ok(u) = std::env::var("GAK_UPDATE_VERSION_URL") {
        if !u.is_empty() {
            let raw = curl_text(&check_url(u)?)?;
            let latest = raw.trim().trim_start_matches('v').to_string();
            if parse_version(&latest).is_none() {
                return Err(format!("remote VERSION is not a version: {:?}", raw.trim()));
            }
            return Ok((latest.clone(), repo, format!("v{latest}")));
        }
    }
    let api = format!("https://api.github.com/repos/{repo}/releases/latest");
    let raw = curl_text(&api)?;
    let tag = raw.split("\"tag_name\"").nth(1)
        .and_then(|t| t.split('"').nth(1)).unwrap_or("").to_string();
    let latest = tag.trim().trim_start_matches('v').to_string();
    if parse_version(&latest).is_none() {
        return Err(format!("latest release tag is not a version: {tag:?}"));
    }
    Ok((latest, repo, tag))
}
/// Release-asset arch for this binary (asset names are x86_64/arm64 —
/// the same names the installer and release workflow use).
fn asset_arch() -> Option<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Some("x86_64"),
        "aarch64" => Some("arm64"),
        _ => None,
    }
}
/// Download the prebuilt release binary for `version` and verify it
/// against the release SHA256SUMS.txt. Checksum is mandatory: no sums
/// entry, no binary. Returns the staged binary path inside `tmp`.
fn download_release_binary(repo: &str, version: &str, tmp: &Path) -> Result<PathBuf, String> {
    let arch = asset_arch().ok_or_else(|| format!(
        "no prebuilt Grandgetta binary for arch {} — install cargo to build from source",
        std::env::consts::ARCH))?;
    let base = format!("https://github.com/{repo}/releases/download/v{version}");
    let sums_url = std::env::var("GAK_UPDATE_SUMS_URL").ok().filter(|u| !u.is_empty())
        .map(check_url).transpose()?
        .unwrap_or_else(|| format!("{base}/SHA256SUMS.txt"));
    let sums_path = tmp.join("SHA256SUMS.txt");
    curl_file(&sums_url, &sums_path)
        .map_err(|e| format!("release SHA256SUMS.txt unavailable ({e}) — refusing unverified binary"))?;
    let sums = std::fs::read_to_string(&sums_path).map_err(|e| e.to_string())?;
    // glibc build first, musl-static fallback (Alpine/no-glibc hosts
    // can force musl with GAK_PREFER_MUSL=1).
    let mut candidates = vec![format!("grandgetta-{version}-linux-{arch}"),
                              format!("grandgetta-{version}-linux-{arch}-musl-static")];
    if std::env::var("GAK_PREFER_MUSL").ok().as_deref() == Some("1") { candidates.reverse(); }
    let mut last_err = String::new();
    for asset in candidates {
        let want = sums_entry(&sums, &asset);
        let Some(want) = want else {
            last_err = format!("{asset} not listed in SHA256SUMS.txt");
            continue;
        };
        let dest = tmp.join(&asset);
        let url = std::env::var("GAK_UPDATE_BINARY_URL").ok().filter(|u| !u.is_empty())
            .map(check_url).transpose()?
            .unwrap_or_else(|| format!("{base}/{asset}"));
        if let Err(e) = curl_file(&url, &dest) { last_err = e; continue; }
        let out = Command::new("sha256sum").arg(&dest).output()
            .map_err(|e| format!("sha256sum: {e}"))?;
        let got = String::from_utf8_lossy(&out.stdout)
            .split_whitespace().next().unwrap_or("").to_lowercase();
        if got != want {
            return Err(format!("release binary sha256 mismatch for {asset}: got {got}, want {want} — refusing"));
        }
        verify_attestation(&dest, repo, &asset)?;
        return Ok(dest);
    }
    Err(format!("could not download a verified release binary: {last_err}"))
}


/// Authenticity beyond SHA256: SHA256SUMS.txt ships in the same
/// release as the assets, so matching it proves integrity, not
/// origin. Origin is the GitHub build-provenance attestation
/// (Sigstore) from the release workflow. With gh present,
/// verification is mandatory (fail = refuse); without gh, mandatory
/// SHA256 is the floor and we say so loudly. GAK_REQUIRE_ATTESTATION=1
/// makes a missing gh a hard failure.
fn verify_attestation(path: &Path, repo: &str, label: &str) -> Result<(), String> {
    let gh_ok = Command::new("gh").arg("--version")
        .stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null())
        .status().map(|st| st.success()).unwrap_or(false);
    if gh_ok {
        let out = Command::new("gh").args(["attestation", "verify"])
            .arg(path).args(["--repo", repo])
            .output();
        match out {
            Ok(o) if o.status.success() => {
                eprintln!("update: attestation verified for {label}");
                Ok(())
            }
            Ok(o) => {
                let err = String::from_utf8_lossy(&o.stderr).to_string()
                    + &String::from_utf8_lossy(&o.stdout);
                // gh present but not logged in cannot verify at all;
                // that is "unavailable", not a failed attestation.
                // Refusing here would break every update on servers
                // where gh exists without auth.
                let unauth = err.contains("gh auth login")
                    || err.contains("GH_TOKEN")
                    || err.to_lowercase().contains("authentication");
                if !unauth {
                    return Err(format!(
                        "attestation verification FAILED for {label} — refusing update"));
                }
                if std::env::var("GAK_REQUIRE_ATTESTATION").ok().as_deref() == Some("1") {
                    return Err(format!(
                        "GAK_REQUIRE_ATTESTATION=1 but gh is not authenticated — cannot verify {label}, refusing update"));
                }
                eprintln!("update: gh present but not authenticated; SHA256 verified, attestation not checked for {label} (gh auth login, or set GAK_REQUIRE_ATTESTATION=1 to enforce)");
                Ok(())
            }
            Err(e) => Err(format!("gh attestation verify spawn: {e}")),
        }
    } else if std::env::var("GAK_REQUIRE_ATTESTATION").ok().as_deref() == Some("1") {
        Err("GAK_REQUIRE_ATTESTATION=1 but gh CLI not found — refusing update".into())
    } else {
        eprintln!("update: gh CLI not found; SHA256 verified, attestation not checked for {label} (install gh or set GAK_REQUIRE_ATTESTATION=1)");
        Ok(())
    }
}

fn sums_entry(sums: &str, asset: &str) -> Option<String> {
    // Duplicate entries with DIFFERENT hashes are ambiguous — refuse
    // (None) instead of trusting whichever line comes first.
    let mut found: Option<String> = None;
    for l in sums.lines() {
        let mut it = l.split_whitespace();
        if let (Some(h), Some(n)) = (it.next(), it.next()) {
            if n.trim_start_matches('*') == asset {
                let h = h.to_lowercase();
                match &found {
                    None => found = Some(h),
                    Some(prev) if *prev != h => return None,
                    _ => {}
                }
            }
        }
    }
    found
}

fn sha256_of(path: &Path) -> Result<String, String> {
    let out = Command::new("sha256sum").arg(path).output()
        .map_err(|e| format!("sha256sum: {e}"))?;
    if !out.status.success() {
        return Err(format!("sha256sum failed for {}: {}",
            path.display(), String::from_utf8_lossy(&out.stderr).trim()));
    }
    let got = String::from_utf8_lossy(&out.stdout)
        .split_whitespace().next().unwrap_or("").to_lowercase();
    if got.len() != 64 || !got.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("sha256sum returned malformed output for {}", path.display()));
    }
    Ok(got)
}

/// Download the update source tree with MANDATORY integrity:
/// - release tag (default path): the attested release asset
///   grandgetta-<ver>-source.tar.gz, verified against the release
///   SHA256SUMS.txt — no sums entry, no update;
/// - explicit tarball URL / branch ref: a pinned GAK_UPDATE_SHA256 is
///   required, unless the operator explicitly sets
///   GAK_ALLOW_UNVERIFIED=1 (loud warning, their risk).
///
/// A GAK_UPDATE_SHA256 pin, when set, is always enforced on top.
fn fetch_verified_source(repo: &str, refr: &str, latest: &str, tmp: &Path,
    dest: &Path) -> Result<(), String> {
    let pin = std::env::var("GAK_UPDATE_SHA256").ok().filter(|v| !v.is_empty());
    let allow_unverified = std::env::var("GAK_ALLOW_UNVERIFIED").ok().as_deref() == Some("1");
    let custom_url = std::env::var("GAK_UPDATE_TARBALL_URL").ok().filter(|u| !u.is_empty());
    if custom_url.is_none() && parse_version(refr).is_some() && refr.starts_with('v') {
        let asset = format!("grandgetta-{latest}-source.tar.gz");
        let base = format!("https://github.com/{repo}/releases/download/{refr}");
        let sums_url = std::env::var("GAK_UPDATE_SUMS_URL").ok().filter(|u| !u.is_empty())
            .map(check_url).transpose()?
            .unwrap_or_else(|| format!("{base}/SHA256SUMS.txt"));
        let sums_path = tmp.join("SHA256SUMS.txt");
        curl_file(&sums_url, &sums_path).map_err(|e| format!(
            "release SHA256SUMS.txt unavailable ({e}) — refusing unverified update"))?;
        let sums = std::fs::read_to_string(&sums_path).map_err(|e| e.to_string())?;
        let want = sums_entry(&sums, &asset).ok_or_else(|| format!(
            "{asset} not listed (or ambiguous) in SHA256SUMS.txt — refusing unverified update"))?;
        curl_file(&format!("{base}/{asset}"), dest)?;
        let got = sha256_of(dest)?;
        if got != want {
            return Err(format!(
                "source tarball sha256 mismatch for {asset}: got {got}, want {want} — refusing"));
        }
        eprintln!("update: source tarball sha256 verified against release SHA256SUMS.txt");
        // MANIFEST cross-check: manifest must be listed in the sums,
        // name this exact version, and list the source asset with
        // the same hash as the sums. Disagreement = tampered or
        // mismatched release; refuse.
        let manifest_path = tmp.join("MANIFEST.json");
        curl_file(&format!("{base}/MANIFEST.json"), &manifest_path).map_err(|e| format!(
            "release MANIFEST.json unavailable ({e}) — refusing unverified update"))?;
        let manifest_want = sums_entry(&sums, "MANIFEST.json").ok_or_else(||
            "MANIFEST.json not listed in SHA256SUMS.txt — refusing unverified update".to_string())?;
        if sha256_of(&manifest_path)? != manifest_want {
            return Err("MANIFEST.json sha256 mismatch — refusing update".into());
        }
        let manifest = std::fs::read_to_string(&manifest_path).map_err(|e| e.to_string())?;
        let mj = crate::helpers::parse_json(&manifest)
            .map_err(|e| format!("MANIFEST.json parse: {e}"))?;
        if mj.get("name").map(|v| v.as_str()) != Some("grandgetta")
            || mj.get("version").map(|v| v.as_str()) != Some(latest) {
            return Err(format!(
                "MANIFEST.json name/version mismatch (want grandgetta {latest}) — refusing update"));
        }
        let listed = mj.get("files").map(|f| f.as_arr().iter().any(|e|
            e.get("name").map(|v| v.as_str()) == Some(asset.as_str())
            && e.get("sha256").map(|v| v.as_str().to_lowercase()) == Some(want.clone())))
            .unwrap_or(false);
        if !listed {
            return Err(format!(
                "MANIFEST.json does not list {asset} with the SHA256SUMS hash — refusing update"));
        }
        match mj.get("commit").map(|v| v.as_str().to_string()) {
            Some(c) if c.len() == 40 && c.chars().all(|ch| ch.is_ascii_hexdigit()) =>
                eprintln!("update: MANIFEST cross-checked (version {latest}, commit {c})"),
            _ => eprintln!("update: MANIFEST cross-checked (version {latest}; no commit field — pre-1.0.8 manifest)"),
        }
        verify_attestation(&manifest_path, repo, "MANIFEST.json")?;
        verify_attestation(dest, repo, &asset)?;
    } else {
        curl_file(&tarball_url(repo, refr)?, dest)?;
        if pin.is_none() && !allow_unverified {
            return Err("refusing unverified update source: pin GAK_UPDATE_SHA256, use a release tag, or set GAK_ALLOW_UNVERIFIED=1 at your own risk".into());
        }
        if pin.is_none() {
            eprintln!("update: WARNING downloading source without checksum (GAK_ALLOW_UNVERIFIED=1)");
        }
    }
    if let Some(want) = pin {
        let got = sha256_of(dest)?;
        if got != want.trim().to_lowercase() {
            return Err(format!("sha256 mismatch: got {got}, want {}", want.trim()));
        }
    }
    Ok(())
}

fn check(args: &[String]) -> i32 {
    let dir = resolve_dir(args);
    let current = current_version(&dir);
    match latest_version(args) {
        Ok((latest, repo, refr)) => {
            let available = version_gt(&latest, &current);
            println!("{{\"ok\":true,\"current\":\"{}\",\"binary_version\":\"{}\",\"tree_version\":\"{}\",\"latest\":\"{}\",\"update_available\":{},\"repo\":\"{}\",\"ref\":\"{}\",\"dir\":\"{}\",\"apply\":\"grandgetta update apply\",\"auto\":\"grandgetta update auto on\"}}",
                esc(&current), crate::VERSION, esc(&tree_version(&dir)), esc(&latest), available, esc(&repo), esc(&refr),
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
/// Update-lock heartbeat: the owner thread refreshes the lock
/// file's mtime every 15s for as long as the update runs. A lock is
/// stale only when its owner process is dead OR its heartbeat mtime
/// is more than 300s old (20 missed beats — generous enough for a
/// loaded weak server or a brief suspend, short enough that a hung
/// owner does not wedge updates for hours). Lock AGE alone never
/// steals a lock: a legitimately long update (slow network, cargo
/// build on a weak box) keeps heartbeating and keeps its lock.
/// Note: a lock left by a pre-heartbeat binary has no heartbeat, so
/// it reads as stale 300s after creation if a newer binary tries to
/// update concurrently; the dead-owner check still covers the
/// normal killed-update case immediately.
const LOCK_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const LOCK_HEARTBEAT_STALE_SECS: u64 = 300;
/// An unparseable/empty lock (killed between create and owner-write)
/// has no owner to check; it is stale once its mtime is over 60s
/// old. A FRESH unparseable lock is NOT stale: a concurrent updater
/// may be mid-acquire.
const LOCK_UNPARSEABLE_STALE_SECS: u64 = 60;

fn lock_is_stale(content: &str, mtime_age_secs: Option<u64>,
                 owner_alive: &dyn Fn(u32) -> bool) -> bool {
    // Record: "<pid> <started-unix-secs> [<unique-token>]". The start
    // time is diagnostics/back-compat only; it never decides
    // staleness (that was the old >2h steal-from-live-owner bug).
    let mut it = content.split_whitespace();
    let parsed = match (it.next().and_then(|v| v.parse::<u32>().ok()),
                        it.next().and_then(|v| v.parse::<u64>().ok())) {
        (Some(pid), Some(_started)) => Some(pid),
        _ => None,
    };
    match parsed {
        // Unknown mtime + live owner: do not steal.
        Some(pid) => !owner_alive(pid)
            || mtime_age_secs.map(|age| age > LOCK_HEARTBEAT_STALE_SECS).unwrap_or(false),
        None => mtime_age_secs.map(|age| age > LOCK_UNPARSEABLE_STALE_SECS).unwrap_or(false),
    }
}

fn lock_unique_suffix() -> String {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO).as_nanos();
    format!("{}-{nanos}", std::process::id())
}
/// Sibling of the lock file (same directory/filesystem, so rename
/// to/from it is atomic).
fn lock_trash_path(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.trash-{}", path.display(), lock_unique_suffix()))
}
/// Put a lock file we moved aside back at `path` without ever
/// overwriting a lock that appeared there meanwhile: hard-link
/// fails if `path` exists. If a third lock already occupies `path`,
/// the displaced record is left in the trash file rather than
/// clobbering the occupant.
fn restore_lock(trash: &Path, path: &Path) {
    if std::fs::hard_link(trash, path).is_ok() {
        let _ = std::fs::remove_file(trash);
    } else if !path.exists() {
        let _ = std::fs::rename(trash, path);
    }
}
/// Remove the lock at `path` only if it is still ours (exact record
/// match). Renaming to a unique trash name first means the file we
/// inspect/delete is the file we moved — a plain read-then-remove
/// could delete a successor's fresh lock. If the moved file turns
/// out to be someone else's, it is restored untouched.
fn remove_lock_if_ours(path: &Path, record: &str) -> bool {
    let trash = lock_trash_path(path);
    if std::fs::rename(path, &trash).is_err() { return false; }
    let ours = std::fs::read_to_string(&trash)
        .map(|c| c.trim() == record.trim()).unwrap_or(false);
    if ours {
        let _ = std::fs::remove_file(&trash);
        true
    } else {
        restore_lock(&trash, path);
        false
    }
}

enum LockTouch { Touched, Lost, Retry }
/// Refresh the lock mtime, but only while the file at `path` still
/// carries our record. A different record means we lost the lock
/// (reclaimed after a stale heartbeat): stop touching — heartbeating
/// a successor's lock would mask its own staleness. A missing file
/// is retried next beat: a concurrent reclaimer's rename/restore
/// makes the path briefly absent without us having lost ownership.
fn touch_lock(path: &Path, record: &str) -> LockTouch {
    match std::fs::read_to_string(path) {
        Ok(c) if c.trim() == record.trim() => {}
        Ok(_) => return LockTouch::Lost,
        Err(_) => return LockTouch::Retry,
    }
    match std::fs::OpenOptions::new().write(true).open(path)
        .and_then(|f| f.set_modified(SystemTime::now())) {
        Ok(()) => LockTouch::Touched,
        Err(_) => LockTouch::Retry,
    }
}

/// RAII update lock: heartbeat thread while held; on drop, stops the
/// heartbeat and removes the lock file only if it is still ours.
struct UpdateLock {
    path: PathBuf,
    record: String,
    stop: Arc<AtomicBool>,
    heartbeat: Option<std::thread::JoinHandle<()>>,
}
impl Drop for UpdateLock {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.heartbeat.take() { let _ = h.join(); }
        remove_lock_if_ours(&self.path, &self.record);
    }
}
fn start_update_lock(path: &Path, record: String, interval: Duration) -> UpdateLock {
    let stop = Arc::new(AtomicBool::new(false));
    let (hb_path, hb_record, hb_stop) = (path.to_path_buf(), record.clone(), stop.clone());
    let heartbeat = std::thread::spawn(move || {
        let slice = Duration::from_millis(50).min(interval);
        loop {
            let mut waited = Duration::ZERO;
            while waited < interval {
                if hb_stop.load(Ordering::SeqCst) { return; }
                std::thread::sleep(slice);
                waited += slice;
            }
            if hb_stop.load(Ordering::SeqCst) { return; }
            if matches!(touch_lock(&hb_path, &hb_record), LockTouch::Lost) { return; }
        }
    });
    UpdateLock { path: path.to_path_buf(), record, stop, heartbeat: Some(heartbeat) }
}
/// create_new the lock and write our owner record. A lock whose
/// owner record never landed (kill/disk-full between create and
/// write) must not wedge updates forever: fail the acquire and
/// remove the lock if it is still the one we created.
fn create_lock_file(path: &Path) -> Result<String, std::io::Error> {
    use std::io::Write as _;
    let record = format!("{} {} {}\n", std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO).as_secs(),
        lock_unique_suffix());
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    if let Err(e) = f.write_all(record.as_bytes()).and_then(|_| f.sync_all()) {
        drop(f);
        remove_lock_if_ours(path, &record);
        return Err(e);
    }
    Ok(record)
}
fn acquire_update_lock(path: &Path) -> Result<UpdateLock, String> {
    acquire_update_lock_with(path, LOCK_HEARTBEAT_INTERVAL,
        &|pid| Path::new(&format!("/proc/{pid}")).exists())
}
fn acquire_update_lock_with(path: &Path, interval: Duration,
                            owner_alive: &dyn Fn(u32) -> bool)
                            -> Result<UpdateLock, String> {
    let busy = || "another update is in progress (.update.lock exists); \
                  remove it only if no update is running".to_string();
    match create_lock_file(path) {
        Ok(record) => return Ok(start_update_lock(path, record, interval)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(format!("could not create .update.lock: {e}")),
    }
    // Lock exists: reclaim only if stale (owner dead or heartbeat
    // older than LOCK_HEARTBEAT_STALE_SECS).
    let observed = std::fs::read_to_string(path).unwrap_or_default();
    let mtime_age = std::fs::metadata(path)
        .and_then(|m| m.modified()).ok()
        .and_then(|t| t.elapsed().ok())
        .map(|d| d.as_secs());
    if !lock_is_stale(&observed, mtime_age, owner_alive) {
        return Err(busy());
    }
    eprintln!("update: reclaiming stale .update.lock (owner dead or heartbeat >{}s old)",
        LOCK_HEARTBEAT_STALE_SECS);
    // Atomic reclaim: rename the stale lock to a unique trash name.
    // Only the reclaimer whose rename moves the exact stale record
    // we observed may proceed. If the moved file is a different
    // (fresh) lock — the stale owner finished and a successor
    // acquired between our check and the rename, or a rival
    // reclaimer already won and created its lock — restore it
    // untouched and back off. If the path is already gone, a rival
    // reclaimer won the rename; the create_new below arbitrates.
    let trash = lock_trash_path(path);
    match std::fs::rename(path, &trash) {
        Ok(()) => {
            if std::fs::read_to_string(&trash).unwrap_or_default() != observed {
                restore_lock(&trash, path);
                return Err(busy());
            }
            let _ = std::fs::remove_file(&trash);
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("could not reclaim stale .update.lock: {e}")),
    }
    match create_lock_file(path) {
        Ok(record) => Ok(start_update_lock(path, record, interval)),
        Err(_) => Err(busy()),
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
            esc(&current), crate::VERSION, esc(&latest)));
    }
    // Update lock: concurrent updates must not corrupt the install.
    // Heartbeat + stale-reclaim rules live on acquire_update_lock;
    // the guard removes the lock on drop only if it is still ours.
    let lock_path = dir.join(".update.lock");
    let _lock_guard = acquire_update_lock(&lock_path)?;
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO).as_secs();
    let tmp = dir.join(format!(".update-tmp-{}-{stamp}", std::process::id()));
    let cleanup = |p: &Path| { let _ = std::fs::remove_dir_all(p); };
    std::fs::create_dir_all(&tmp).map_err(|e| format!("mkdir {}: {e}", tmp.display()))?;
    let result = (|| -> Result<String, String> {
        let tgz = tmp.join("repo.tgz");
        fetch_verified_source(&repo, &refr, &latest, &tmp, &tgz)?;
        let listing = Command::new("tar").args(["-tzf"]).arg(&tgz).output()
            .map_err(|e| format!("tar list: {e}"))?;
        if !listing.status.success() {
            return Err("could not list update tarball".into());
        }
        for line in String::from_utf8_lossy(&listing.stdout).lines() {
            if line.starts_with('/') || line.split('/').any(|c| c == "..") {
                return Err(format!("unsafe path in update tarball: {line}"));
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
        // Decide the binary route BEFORE touching files. Without cargo
        // (or with --no-build) the verified release binary is staged
        // first; if that download/checksum fails, nothing has changed
        // and VERSION never advances past the binary again.
        let cargo_ok = !has(args, "--no-build") && Command::new("cargo").arg("--version")
            .output().map(|o| o.status.success()).unwrap_or(false);
        let staged_binary = if cargo_ok { None } else {
            Some(download_release_binary(&repo, &shipped, &tmp)?)
        };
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
        // Backup may contain settings/secrets: owner-only.
        // GG-58: if it cannot be made private, abort the update
        // rather than leave a world-readable secrets archive.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&backup,
                std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("chmod 600 backup {}: {e} — update aborted", backup.display()))?;
        }
        // Snapshot the pre-update file set so rollback can also
        // remove files the failed update ADDED (tar extract alone
        // only restores overwritten files, leaving a mixed tree).
        fn snapshot_paths(dir: &Path) -> std::collections::BTreeSet<PathBuf> {
            fn walk(base: &Path, cur: &Path, out: &mut std::collections::BTreeSet<PathBuf>) {
                let Ok(rd) = std::fs::read_dir(cur) else { return };
                for e in rd.flatten() {
                    let p = e.path();
                    let rel = p.strip_prefix(base).unwrap_or(&p).to_path_buf();
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with(".backup-") || name.starts_with(".update-tmp-")
                        || name.starts_with(".update.lock") || rel == Path::new("rust/target") {
                        continue;
                    }
                    if p.is_dir() && !p.is_symlink() { walk(base, &p, out); }
                    else { out.insert(rel); }
                }
            }
            let mut out = std::collections::BTreeSet::new();
            walk(dir, dir, &mut out);
            out
        }
        let pre_existing = snapshot_paths(&dir);
        let rollback = |dir: &Path, backup: &Path,
                        pre: &std::collections::BTreeSet<PathBuf>| -> bool {
            let extracted = Command::new("tar").args(["-xzf"]).arg(backup)
                .arg("-C").arg(dir).status()
                .map(|st| st.success()).unwrap_or(false);
            if !extracted { return false; }
            for rel in snapshot_paths(dir).difference(pre) {
                let _ = std::fs::remove_file(dir.join(rel));
            }
            let _ = std::fs::remove_file(dir.join("grandgetta.new"));
            true
        };
        // Copy-over only: local settings/data/extra files survive.
        // ANY failure from here on rolls back: previously a copy
        // error mid-tree left new files beside the old VERSION with
        // no rollback at all.
        let applied = (|| -> Result<(usize, bool, &'static str), String> {
        let mut files = 0usize;
        for d in ["ui", "scripts", "docs", "assets", "config"] {
            if root.join(d).is_dir() { files += copy_tree(&root.join(d), &dir.join(d))?; }
        }
        if root.join("rust/src").is_dir() {
            files += copy_tree(&root.join("rust/src"), &dir.join("rust/src"))?;
            for f in ["Cargo.toml", "Cargo.lock"] {
                if root.join("rust").join(f).exists() {
                    std::fs::create_dir_all(dir.join("rust"))
                        .map_err(|e| format!("mkdir rust: {e}"))?;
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
        // Install the staged release binary, or rebuild when cargo
        // exists; on failure roll files back (and check the rollback).
        let mut binary_updated = false;
        let mut note = "files + verified release binary updated; running services keep the old binary until restarted (no disconnect forced)";
        if let Some(staged_src) = &staged_binary {
            let staged = dir.join("grandgetta.new");
            let install = (|| -> Result<(), String> {
                std::fs::copy(staged_src, &staged).map_err(|e| e.to_string())?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    std::fs::set_permissions(&staged,
                        std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
                }
                // The staged binary must actually run before it replaces
                // the working one (wrong arch/libc fails here, safely).
                let ok = Command::new(&staged).arg("version").output()
                    .map(|o| o.status.success()).unwrap_or(false);
                if !ok { return Err("downloaded release binary does not run on this system".into()); }
                std::fs::rename(&staged, dir.join("grandgetta"))
                    .map_err(|e| format!("install new binary: {e}"))
            })();
            match install {
                Ok(()) => { binary_updated = true; }
                Err(e) => {
                    let _ = std::fs::remove_file(dir.join("grandgetta.new"));
                    return Err(e);
                }
            }
        } else if cargo_ok {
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
                    std::fs::set_permissions(&staged,
                        std::fs::Permissions::from_mode(0o755))
                        .map_err(|e| format!("chmod 755 staged binary: {e}"))?;
                }
                std::fs::rename(&staged, dir.join("grandgetta"))
                    .map_err(|e| format!("install new binary: {e}"))?;
                binary_updated = true;
                note = "files + binary updated; running services keep the old binary until restarted (no disconnect forced)";
            } else {
                return Err("cargo build failed".into());
            }
        }
        Ok((files, binary_updated, note))
        })();
        let (files, binary_updated, note) = match applied {
            Ok(v) => v,
            Err(e) => {
                return Err(if rollback(&dir, &backup, &pre_existing) {
                    format!("{e} — rolled back from {}", backup.display())
                } else {
                    format!("{e} — ROLLBACK ALSO FAILED; restore manually from {}", backup.display())
                });
            }
        };
        // Retention: keep the 3 newest update backups (tool-owned
        // .backup-*.tar.gz only); unbounded growth fills weak disks.
        {
            let mut backs: Vec<PathBuf> = std::fs::read_dir(&dir).map(|rd| rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.file_name().map(|n| {
                    let n = n.to_string_lossy();
                    n.starts_with(".backup-") && n.ends_with(".tar.gz")
                }).unwrap_or(false))
                .collect()).unwrap_or_default();
            backs.sort_by_key(|p| std::cmp::Reverse(
                p.metadata().and_then(|m| m.modified()).unwrap_or(UNIX_EPOCH)));
            for old in backs.iter().skip(3) {
                if *old != backup { let _ = std::fs::remove_file(old); }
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
/// Err on any crontab read failure other than "no crontab yet":
/// treating a permission/daemon error as an empty crontab and then
/// writing back would silently DELETE every user cron entry.
fn crontab_read() -> Result<String, String> {
    let out = Command::new("crontab").arg("-l").output()
        .map_err(|e| format!("crontab: {e}"))?;
    if out.status.success() {
        return Ok(String::from_utf8_lossy(&out.stdout).to_string());
    }
    let err = String::from_utf8_lossy(&out.stderr).to_lowercase();
    if err.contains("no crontab") {
        Ok(String::new())
    } else {
        Err(format!("crontab -l failed ({}); refusing to overwrite the existing crontab",
            err.trim()))
    }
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
    let cron_existing = crontab_read();
    let cron_on = cron_existing.as_ref().map(|c| c.contains(MARKER)).unwrap_or(false);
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
                // One scheduler only: a leftover cron line plus the
                // timer would run the update twice a day.
                if let Ok(existing) = &cron_existing {
                    if existing.contains(MARKER) {
                        let mut content = strip_cron(existing);
                        if !content.is_empty() { content.push('\n'); }
                        let _ = crontab_write(&content);
                    }
                }
                println!("{{\"ok\":true,\"auto_update\":true,\"via\":\"systemd-timer\",\"schedule\":\"daily {:02}:23\",\"dir\":\"{}\"}}",
                    hour, esc(&dir.display().to_string()));
                return 0;
            }
            let existing = match &cron_existing {
                Ok(c) => c.clone(),
                Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(e)); return 1; }
            };
            let mut content = strip_cron(&existing);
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
            let existing = match &cron_existing {
                Ok(c) => c.clone(),
                Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(e)); return 1; }
            };
            let mut content = strip_cron(&existing);
            if !content.is_empty() { content.push('\n'); }
            match crontab_write(&content) {
                Ok(()) => { println!("{{\"ok\":true,\"auto_update\":false}}"); 0 }
                Err(e) => { println!("{{\"ok\":false,\"error\":\"{}\"}}", esc(&e)); 1 }
            }
        }
        _ => {
            eprintln!("usage: grandgetta update [check|apply [--force] [--no-build] [--restart]|auto on|off|status] [--dir DIR] [--repo owner/repo]  [--ref TAG]");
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
            println!("grandgetta update [check]            check GitHub for a newer version (exit 10 = update available)\ngrandgetta update apply [--force] [--no-build] [--restart] [--dir DIR]\ngrandgetta update auto on|off|status [--hour 4] [--dry-run]   daily auto-update (systemd timer, cron fallback)\nEnv: GAK_REPO=owner/repo GAK_REPO_REF=<tag> (default: latest stable release) GAK_UPDATE_SHA256=<pin> GAK_SHARE_DIR=<install dir>");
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
        // SemVer prerelease precedence for the internal RC sequence.
        assert!(version_gt("1.0.8-rc.2", "1.0.8-rc.1"));
        assert!(!version_gt("1.0.8-rc.1", "1.0.8-rc.2"));
        assert!(version_gt("1.0.8", "1.0.8-rc.2"));
        assert!(!version_gt("1.0.8-rc.2", "1.0.8"));
        assert!(version_gt("1.0.8-rc.1", "1.0.7"));
        assert!(version_gt("1.0.9.5", "1.0.9"));
        assert!(version_gt("1.0.9.5", "1.0.8"));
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
    #[test] fn lock_stale_rules() {
        let alive = |pid: u32| pid == 4242;
        // Live owner + fresh heartbeat: NOT stale, however old the
        // lock is (started=1000, i.e. age far beyond the old 2h
        // steal rule — age alone must never steal a live lock).
        assert!(!lock_is_stale("4242 1000 tok", Some(10), &alive),
            "live owner, fresh heartbeat, age >2h");
        assert!(!lock_is_stale("4242 1000", Some(LOCK_HEARTBEAT_STALE_SECS), &alive),
            "heartbeat exactly at threshold is not stale yet");
        // Live owner + stale heartbeat: stale (hung owner).
        assert!(lock_is_stale("4242 1000 tok", Some(LOCK_HEARTBEAT_STALE_SECS + 1), &alive),
            "live owner, stale heartbeat");
        // Dead owner: stale even with a fresh heartbeat mtime.
        assert!(lock_is_stale("9999 1000 tok", Some(10), &alive), "dead owner");
        // Live owner + unknown mtime: never steal on a guess.
        assert!(!lock_is_stale("4242 1000 tok", None, &alive), "unknown mtime, live owner");
        assert!(!lock_is_stale("", Some(5), &alive), "fresh empty lock may be mid-acquire");
        assert!(lock_is_stale("", Some(3600), &alive), "old empty lock wedged updates forever");
        assert!(lock_is_stale("garbage", Some(3600), &alive));
        assert!(!lock_is_stale("garbage", None, &alive), "unknown mtime: do not steal");
    }
    fn lock_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "grandgetta-lock-test-{tag}-{}", lock_unique_suffix()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
    #[test] fn lock_reclaim_race_single_winner() {
        // Two reclaimers race one stale (dead-owner) lock: exactly
        // one may proceed, and the winner's fresh lock must survive
        // the loser's reclaim attempt intact.
        for _ in 0..20 {
            let dir = lock_test_dir("race");
            let path = dir.join(".update.lock");
            std::fs::write(&path, "4294967295 1000 deadtoken\n").unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let mut handles = Vec::new();
            for _ in 0..2 {
                let (p, b) = (path.clone(), barrier.clone());
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    acquire_update_lock_with(&p, Duration::from_millis(10),
                        &|pid| pid == std::process::id())
                }));
            }
            let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            let winners: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
            assert_eq!(winners.len(), 1, "exactly one reclaimer may win");
            let content = std::fs::read_to_string(&path).unwrap();
            assert!(!content.contains("deadtoken"), "winner lock replaced stale record");
            assert!(content.starts_with(&format!("{} ", std::process::id())),
                "winner lock carries winner record: {content:?}");
            drop(results);
            assert!(!path.exists(), "winner guard removes its own lock on drop");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    #[test] fn lock_heartbeat_touches_and_guard_keeps_others() {
        let dir = lock_test_dir("heartbeat");
        let path = dir.join(".update.lock");
        let lock = acquire_update_lock_with(&path, Duration::from_millis(10),
            &|pid| pid == std::process::id()).unwrap();
        // Age the mtime far past the stale threshold; the heartbeat
        // thread must refresh it without changing the record.
        let record_before = std::fs::read_to_string(&path).unwrap();
        std::fs::OpenOptions::new().write(true).open(&path).unwrap()
            .set_modified(SystemTime::now() - Duration::from_secs(3600)).unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let age = std::fs::metadata(&path).unwrap().modified().unwrap()
            .elapsed().unwrap();
        assert!(age < Duration::from_secs(5), "heartbeat refreshed mtime, age={age:?}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), record_before,
            "heartbeat must not rewrite the owner record");
        // A successor's lock at the same path (we were reclaimed):
        // our guard drop must NOT remove it.
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "4242 1000 othertoken\n").unwrap();
        drop(lock);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "4242 1000 othertoken\n",
            "guard removed a lock that was no longer ours");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn sums_duplicate_ambiguous_refused() {
        let h1 = "a".repeat(64); let h2 = "b".repeat(64);
        assert_eq!(sums_entry(&format!("{h1}  asset\n{h1}  asset\n"), "asset"), Some(h1.clone()));
        assert_eq!(sums_entry(&format!("{h1}  asset\n{h2}  asset\n"), "asset"), None);
        assert_eq!(sums_entry(&format!("{h1}  other\n"), "asset"), None);
    }
    #[test] fn units_carry_command() {
        let (svc, tmr) = systemd_units("/bin/grandgetta", "/srv/gak", 4);
        assert!(svc.contains("ExecStart=/bin/grandgetta update apply --dir /srv/gak"));
        assert!(tmr.contains("OnCalendar=*-*-* 04:23:00"));
        assert!(tmr.contains("Persistent=true"));
    }
}
