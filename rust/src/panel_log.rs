//! Persistent panel log: every outbound/user/traffic/service event
//! and error, timestamped, in ~/.gak-panel/logs/panel-events.log (rotated
//! at 1 MiB, one backup). Errors are never swallowed: callers log
//! the real error text and API responses carry it too.
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::helpers::{obj, J};

static LOG_LOCK: Mutex<()> = Mutex::new(());
const MAX_BYTES: u64 = 1024 * 1024;

pub fn base_dir(root: &Path) -> PathBuf {
    // Panel root is <home>/ui in every install; prefer the parent
    // so a stray GAK_HOME cannot redirect state elsewhere.
    if root.file_name().map(|n| n == "ui").unwrap_or(false) {
        if let Some(parent) = root.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    if let Ok(p) = std::env::var("GAK_HOME") {
        if !p.is_empty() { return PathBuf::from(p); }
    }
    root.parent().map(|d| d.to_path_buf()).unwrap_or_else(|| root.to_path_buf())
}
pub fn log_dir(root: &Path) -> PathBuf { base_dir(root).join("logs") }
pub fn log_path(root: &Path) -> PathBuf { log_dir(root).join("panel-events.log") }

fn now_s() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// UTC ISO-8601 from unix seconds (no chrono in this crate).
pub fn iso_utc(secs: u64) -> String {
    let (days, rem) = ((secs / 86400) as i64, secs % 86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

fn clean(s: &str) -> String {
    s.chars().map(|c| if c == '\n' || c == '\r' { ' ' } else { c }).collect()
}

/// Append one event. level: info|warn|error. category: outbound|
/// user|traffic|sync|psiphon|tor|sub|system. Best-effort: a log
/// failure must never break the operation being logged, but the
/// line also goes to stderr so service logs keep it.
pub fn log(root: &Path, level: &str, category: &str, msg: &str) {
    let line = format!("{} {} [{}] {}\n", iso_utc(now_s()),
                       level.to_ascii_uppercase(), category, clean(msg));
    eprint!("panel-log: {line}");
    let _guard = LOG_LOCK.lock().unwrap();
    let dir = log_dir(root);
    if std::fs::create_dir_all(&dir).is_err() { return; }
    let path = log_path(root);
    if let Ok(meta) = std::fs::metadata(&path) {
        if meta.len() >= MAX_BYTES {
            let _ = std::fs::rename(&path, dir.join("panel-events.log.1"));
        }
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}
pub fn info(root: &Path, cat: &str, msg: &str) { log(root, "info", cat, msg); }
pub fn error(root: &Path, cat: &str, msg: &str) { log(root, "error", cat, msg); }

fn tail_lines(path: &Path, limit: usize) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else { return Vec::new() };
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(limit);
    lines[start..].iter().map(|s| s.to_string()).collect()
}

/// Named log tail for the SSH API (`gak-api logs`):
/// panel = logs/panel.log (panel service stdout/stderr),
/// singbox = logs/singbox.log, events = logs/panel-events.log
/// (rotated backup merged in when limit > 200, like the panel
/// Logs page). None = unknown name; missing file = empty lines.
pub fn tail_named(root: &Path, which: &str, limit: usize)
    -> Option<(PathBuf, Vec<String>)> {
    let dir = log_dir(root);
    let file = match which {
        "panel" => dir.join("panel.log"),
        "singbox" => dir.join("singbox.log"),
        "events" => dir.join("panel-events.log"),
        _ => return None,
    };
    let mut lines = Vec::new();
    if which == "events" && limit > 200 {
        lines.extend(tail_lines(&dir.join("panel-events.log.1"), limit));
    }
    lines.extend(tail_lines(&file, limit));
    if lines.len() > limit { lines.drain(..lines.len() - limit); }
    Some((file, lines))
}

/// GET /api/logs?limit=200&source=panel|singbox|psiphon|tor|...
/// Returns newest-last lines plus the list of available sources
/// (discovered from logs/*.log, incl. per-instance exit logs).
pub fn api(root: &Path, query: &str) -> Result<String, (u16, String)> {
    let mut limit = 200usize;
    let mut source = "panel".to_string();
    for kv in query.split('&') {
        if let Some((k, v)) = kv.split_once('=') {
            match k {
                "limit" => limit = v.parse().unwrap_or(200).clamp(1, 2000),
                "source" => source = crate::crypto::url_decode(v),
                _ => {}
            }
        }
    }
    let dir = log_dir(root);
    // Sources are discovered from logs/*.log so per-instance
    // Tor/Psiphon logs (tor-tor-nl, psiphon-ps-us, ...) appear
    // automatically. Names are slug-only (no path traversal).
    if source.is_empty() || source.len() > 64
        || !source.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err((400, format!("unknown log source: {source}")));
    }
    let file = match source.as_str() {
        "panel" => dir.join("panel-events.log"),
        "panel-service" => dir.join("panel.log"),
        other => dir.join(format!("{other}.log")),
    };
    if source != "panel" && !file.exists() {
        return Err((400, format!("unknown log source: {source}")));
    }
    let mut names: Vec<String> = vec!["panel".into()];
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for e in entries.flatten() {
            let fname = e.file_name().to_string_lossy().to_string();
            if let Some(stem) = fname.strip_suffix(".log") {
                let name = match stem {
                    "panel-events" => continue,
                    "panel" => "panel-service".to_string(),
                    other => other.to_string(),
                };
                if !names.contains(&name) { names.push(name); }
            }
        }
    }
    names.sort();
    let sources: Vec<J> = names.iter().map(|name| {
        let f = match name.as_str() {
            "panel" => dir.join("panel-events.log"),
            "panel-service" => dir.join("panel.log"),
            n => dir.join(format!("{n}.log")),
        };
        obj(vec![
            ("name", J::s(name)),
            ("exists", J::Bool(f.exists())),
            ("bytes", J::Num(std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0) as f64)),
        ])
    }).collect();
    // Include the rotated backup head when asking for many lines.
    let mut lines = Vec::new();
    if source == "panel" && limit > 200 {
        lines.extend(tail_lines(&dir.join("panel-events.log.1"), limit));
    }
    lines.extend(tail_lines(&file, limit));
    if lines.len() > limit { lines.drain(..lines.len() - limit); }
    Ok(obj(vec![
        ("ok", J::Bool(true)),
        ("source", J::s(&source)),
        ("file", J::s(&file.display().to_string())),
        ("sources", J::Arr(sources)),
        ("lines", J::Arr(lines.iter().map(|l| J::s(l)).collect())),
    ]).render())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_utc_known_values() {
        assert_eq!(iso_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso_utc(1766620800), "2025-12-25T00:00:00Z");
        assert_eq!(iso_utc(1767225599), "2025-12-31T23:59:59Z");
    }

    #[test]
    fn log_writes_and_api_reads() {
        let dir = std::env::temp_dir().join(format!("gg-log-test-{}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        log(&root, "error", "outbound", "activate warp failed: boom\nsecond line");
        info(&root, "user", "created ali");
        let out = api(&root, "limit=10&source=panel").unwrap();
        assert!(out.contains("activate warp failed: boom second line"), "{out}");
        assert!(out.contains("[user] created ali"), "{out}");
        assert!(api(&root, "source=nope").is_err());
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
