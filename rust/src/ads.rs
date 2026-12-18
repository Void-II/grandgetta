//! Owner monetization ads: ONE ad the server owner configures in the
//! panel and shows on the subscription page, the panel and/or the
//! login screen. Honest by design:
//! - OFF by default; nothing shows until the admin enables it.
//! - Always rendered with a visible «تبلیغ» (Advertisement) label.
//! - The viewer can close/disable it (stored in their browser).
//! - Link/image must be https:// (no javascript:/data: tricks).
//! - Optional schedule window; outside it the ad is not served.
//! - Clicks (and views) are counted in aggregate only — no user id,
//!   no IP, no tracking identifier is stored.
use crate::helpers::{self, J};
use std::path::{Path, PathBuf};
use std::collections::BTreeMap;
use std::sync::Mutex;

static ADS_LOCK: Mutex<()> = Mutex::new(());
/// Anti-fake + resource contract: public counters are aggregate-only,
/// capped per root/minute, kept in memory between flushes, and written
/// at most once a minute. A flood therefore cannot inflate stats
/// without bound, force a disk write per view, or grow RAM: at most
/// 128 roots are tracked and each state is a few counters.
const COUNTER_CAP_PER_MINUTE: u64 = 120;
const COUNTER_FLUSH_SECONDS: u64 = 60;
const COUNTER_MAX_ROOTS: usize = 128;
#[derive(Clone, Copy, Default)]
struct CounterState {
    window: u64,
    views_window: u64,
    clicks_window: u64,
    reports_window: u64,
    views_pending: u64,
    clicks_pending: u64,
    reports_pending: u64,
    last_flush: u64,
}
static COUNTERS: Mutex<BTreeMap<PathBuf, CounterState>> =
    Mutex::new(BTreeMap::new());
/// Parsed-config cache keyed by ads.json length+mtime. Sponsor reads
/// are on subscription/panel hot paths; re-reading and re-validating
/// the file for every config name was needless CPU/disk work. The
/// cache is bounded to the same 128 roots as the counters.
static CONFIG_CACHE: Mutex<BTreeMap<PathBuf, (u64, std::time::SystemTime, J)>> =
    Mutex::new(BTreeMap::new());
pub const PLACES: [&str; 5] = ["sub", "panel", "login", "config_name", "sub_title"];

fn ads_path(root: &Path) -> PathBuf {
    root.parent().map(|d| d.join("ads.json"))
        .unwrap_or_else(|| root.join("ads.json"))
}
fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}
fn default_ad() -> J {
    helpers::obj(vec![
        ("enabled", J::Bool(false)),
        ("text", J::s("")),
        ("link", J::s("")),
        ("image", J::s("")),
        ("places", helpers::obj(vec![
            ("sub", J::Bool(true)),
            ("panel", J::Bool(false)),
            ("login", J::Bool(false)),
            ("config_name", J::Bool(false)),
            ("sub_title", J::Bool(false)),
        ])),
        ("name_template", J::s("{name} | {text}")),
        ("label", J::s("تبلیغ")),
        ("starts_unix", J::Num(0.0)),
        ("ends_unix", J::Num(0.0)),
        ("clicks", J::Num(0.0)),
        ("views", J::Num(0.0)),
        // GrandSponsor: local independent sponsors (no central
        // market, no user data sale). Empty = legacy single ad.
        ("sponsors", J::Arr(vec![])),
        ("rotate_seconds", J::Num(3600.0)),
        ("free_quota_gb", J::Num(0.0)),
        ("free_days", J::Num(0.0)),
        ("reports", J::Num(0.0)),
    ])
}
fn load_uncached(root: &Path) -> J {
    let mut ad = default_ad();
    if let Ok(text) = std::fs::read_to_string(ads_path(root)) {
        if let Ok(saved) = helpers::parse_json(&text) {
            for k in ["enabled", "text", "link", "image", "places", "name_template", "label",
                      "starts_unix", "ends_unix", "clicks", "views",
                      "sponsors", "rotate_seconds", "free_quota_gb", "free_days", "reports"] {
                if let Some(v) = saved.get(k) { ad.set(k, v.clone()); }
            }
            // A tampered ads.json must not smuggle a fake label,
            // a javascript: link or oversized text (audit).
            if !matches!(ad.get("label").map(|v| v.as_str()), Some("تبلیغ" | "اسپانسر")) {
                ad.set("label", J::s("تبلیغ"));
            }
            for k in ["link", "image"] {
                if !https_url(ad.get(k).map(|v| v.as_str()).unwrap_or("")) {
                    ad.set(k, J::s(""));
                }
            }
            if ad.get("text").map(|v| v.as_str().chars().count()).unwrap_or(0) > 280 {
                ad.set("enabled", J::Bool(false));
            }
            // Tampered sponsor list: drop anything invalid, cap 10.
            let clean: Vec<J> = match ad.get("sponsors") {
                Some(J::Arr(list)) => list.iter().take(10)
                    .filter_map(|sp| validate_sponsor(sp).ok()).collect(),
                _ => vec![],
            };
            ad.set("sponsors", J::Arr(clean));
        }
    }
    ad
}
fn load(root: &Path) -> J {
    let path = ads_path(root);
    let meta = std::fs::metadata(&path).ok();
    if let Some(meta) = &meta {
        if let Ok(modified) = meta.modified() {
            if let Ok(cache) = CONFIG_CACHE.lock() {
                if let Some((len, stamp, ad)) = cache.get(&path) {
                    if *len == meta.len() && *stamp == modified {
                        return ad.clone();
                    }
                }
            }
        }
    }
    let ad = load_uncached(root);
    if let Some(meta) = meta {
        if let Ok(modified) = meta.modified() {
            if let Ok(mut cache) = CONFIG_CACHE.lock() {
                if cache.len() >= COUNTER_MAX_ROOTS && !cache.contains_key(&path) {
                    if let Some(oldest) = cache.keys().next().cloned() {
                        cache.remove(&oldest);
                    }
                }
                cache.insert(path, (meta.len(), modified, ad.clone()));
            }
        }
    }
    ad
}
fn counter_state(root: &Path, now: u64) -> Option<CounterState> {
    let path = ads_path(root);
    let mut counters = COUNTERS.lock().ok()?;
    if !counters.contains_key(&path) && counters.len() >= COUNTER_MAX_ROOTS {
        // Bounded RAM: evict only a fully-flushed root. If every root
        // has pending aggregate counts, refuse to track a new root
        // rather than growing without bound or losing counts silently
        // for an existing root.
        let evict = counters.iter()
            .find(|(_, st)| st.views_pending + st.clicks_pending + st.reports_pending == 0)
            .map(|(k, _)| k.clone());
        let k = evict?;
        counters.remove(&k);
    }
    let st = counters.entry(path).or_insert(CounterState {
        window: now / 60, last_flush: now, ..CounterState::default()
    });
    if st.window != now / 60 {
        st.window = now / 60;
        st.views_window = 0;
        st.clicks_window = 0;
        st.reports_window = 0;
    }
    Some(*st)
}
fn merge_pending(ad: &mut J, st: CounterState) {
    for (key, pending) in [("views", st.views_pending),
                           ("clicks", st.clicks_pending),
                           ("reports", st.reports_pending)] {
        let base = ad.get(key).map(|v| v.as_f64()).unwrap_or(0.0);
        ad.set(key, J::Num(base + pending as f64));
    }
}
fn record_event(root: &Path, kind: &str, now: u64) -> bool {
    let path = ads_path(root);
    let mut counters = match COUNTERS.lock() { Ok(c) => c, Err(_) => return false };
    if !counters.contains_key(&path) && counters.len() >= COUNTER_MAX_ROOTS {
        let evict = counters.iter()
            .find(|(_, st)| st.views_pending + st.clicks_pending + st.reports_pending == 0)
            .map(|(k, _)| k.clone());
        match evict {
            Some(k) => { counters.remove(&k); }
            None => return false,
        }
    }
    let st = counters.entry(path).or_insert(CounterState {
        window: now / 60, last_flush: now, ..CounterState::default()
    });
    if st.window != now / 60 {
        st.window = now / 60;
        st.views_window = 0;
        st.clicks_window = 0;
        st.reports_window = 0;
    }
    let (window_count, pending) = match kind {
        "views" => (&mut st.views_window, &mut st.views_pending),
        "clicks" => (&mut st.clicks_window, &mut st.clicks_pending),
        "reports" => (&mut st.reports_window, &mut st.reports_pending),
        _ => return false,
    };
    if *window_count >= COUNTER_CAP_PER_MINUTE { return false; }
    *window_count += 1;
    *pending += 1;
    true
}
fn maybe_flush_counters(root: &Path, ad: &J, now: u64) {
    let path = ads_path(root);
    let due = COUNTERS.lock().map(|counters| {
        counters.get(&path).map(|st| {
            now.saturating_sub(st.last_flush) >= COUNTER_FLUSH_SECONDS
                && st.views_pending + st.clicks_pending + st.reports_pending > 0
        }).unwrap_or(false)
    }).unwrap_or(false);
    if due && store(root, ad).is_ok() {
        if let Ok(mut counters) = COUNTERS.lock() {
            if let Some(st) = counters.get_mut(&path) {
                st.views_pending = 0;
                st.clicks_pending = 0;
                st.reports_pending = 0;
                st.last_flush = now;
            }
        }
    }
}
fn clear_pending(root: &Path, now: u64) {
    if let Ok(mut counters) = COUNTERS.lock() {
        if let Some(st) = counters.get_mut(&ads_path(root)) {
            st.views_pending = 0;
            st.clicks_pending = 0;
            st.reports_pending = 0;
            st.last_flush = now;
        }
    }
}
fn store(root: &Path, ad: &J) -> Result<(), String> {
    let path = ads_path(root);
    let tmp = path.with_extension("json.tmp");
    helpers::write_secret_file(&tmp, &ad.render())?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| { let _ = std::fs::remove_file(&tmp); e.to_string() })?;
    if let Ok(meta) = std::fs::metadata(&path) {
        if let Ok(modified) = meta.modified() {
            if let Ok(mut cache) = CONFIG_CACHE.lock() {
                cache.insert(path, (meta.len(), modified, ad.clone()));
            }
        }
    }
    Ok(())
}
fn https_url(v: &str) -> bool {
    if v.is_empty() { return true; }
    if !v.starts_with("https://") || v.len() <= 8
        || v.chars().any(|c| c.is_control() || c.is_whitespace()
            || matches!(c, '"' | '<' | '>' | '`' | '\\')) {
        return false;
    }
    // Host part must be a plausible hostname (audit: no bare
    // "https://" tricks, no userinfo confusion).
    let host = v[8..].split(['/', '?', '#']).next().unwrap_or("");
    !host.is_empty() && !host.contains('@')
        && host.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' ))
        && (host.contains('.') || host.starts_with("localhost"))
}
fn validate_sponsor(sp: &J) -> Result<J, String> {
    let name = sp.get("name").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    let text = sp.get("text").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    let link = sp.get("link").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    let image = sp.get("image").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    if name.is_empty() || name.chars().count() > 60
        || name.chars().any(|c| c.is_control()) {
        return Err("sponsor name required, max 60 chars".into());
    }
    if text.chars().count() > 280 || text.chars().any(|c| c.is_control()) {
        return Err("sponsor text max 280 chars".into());
    }
    if !https_url(&link) || !https_url(&image) {
        return Err("sponsor link/image must be https:// or empty".into());
    }
    if text.is_empty() && image.is_empty() {
        return Err("a sponsor needs text or an image".into());
    }
    Ok(helpers::obj(vec![
        ("name", J::s(&name)), ("text", J::s(&text)),
        ("link", J::s(&link)), ("image", J::s(&image)),
    ]))
}
/// Deterministic rotation: same sponsor for everyone in a window,
/// so config names stay stable inside the window (no per-user
/// tracking, no random reshuffle breaking saved client selection).
fn pick_sponsor(ad: &J, now: u64) -> Option<J> {
    let list = match ad.get("sponsors") { Some(J::Arr(l)) if !l.is_empty() => l, _ => return None };
    let rotate = ad.get("rotate_seconds").map(|v| v.as_f64() as u64)
        .filter(|r| (60..=86400).contains(r)).unwrap_or(3600);
    Some(list[((now / rotate) as usize) % list.len()].clone())
}
fn effective_text(ad: &J, now: u64) -> String {
    if let Some(sp) = pick_sponsor(ad, now) {
        let t = sp.get("text").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
        if !t.is_empty() { return t; }
    }
    ad.get("text").map(|v| v.as_str().trim().to_string()).unwrap_or_default()
}
/// Revenue simulator: hypothetical numbers only, never market rates.
fn simulate(input: &J) -> Result<J, String> {
    let num = |k: &str| -> Result<f64, String> {
        match input.get(k) {
            Some(J::Num(n)) if n.is_finite() && *n >= 0.0 && *n <= 1e12 => Ok(*n),
            _ => Err(format!("{k} must be a number between 0 and 1e12")),
        }
    };
    let (users, cost, sponsors, pay) =
        (num("users")?, num("server_cost")?, num("sponsors")?, num("pay_each")?);
    let revenue = sponsors * pay;
    Ok(helpers::obj(vec![
        ("hypothetical", J::Bool(true)),
        ("revenue", J::Num(revenue)),
        ("surplus", J::Num(revenue - cost)),
        ("per_1000_users", J::Num(if users > 0.0 { revenue / users * 1000.0 } else { 0.0 })),
        ("coverage_pct", J::Num(if cost > 0.0 { revenue / cost * 100.0 } else { 0.0 })),
    ]))
}
/// Validate an admin save. Returns the cleaned config (stats kept).
fn validate(input: &J, current: &J) -> Result<J, String> {
    let text = input.get("text").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    if text.chars().count() > 280 || text.chars().any(|c| c.is_control()) {
        return Err("text max 280 chars, no control characters".into());
    }
    let link = input.get("link").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    let image = input.get("image").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
    if !https_url(&link) { return Err("link must be https:// or empty".into()); }
    if !https_url(&image) { return Err("image must be https:// or empty".into()); }
    let enabled = matches!(input.get("enabled"), Some(J::Bool(true)));
    let sponsors: Vec<J> = match input.get("sponsors") {
        None => vec![],
        Some(J::Arr(list)) => {
            if list.len() > 10 { return Err("max 10 sponsors".into()); }
            list.iter().map(validate_sponsor).collect::<Result<_, _>>()?
        }
        _ => return Err("sponsors must be an array".into()),
    };
    if enabled && text.is_empty() && image.is_empty() && sponsors.is_empty() {
        return Err("an enabled ad needs text, an image or a sponsor".into());
    }
    let num = |k: &str| -> Result<f64, String> {
        match input.get(k) {
            None => Ok(0.0),
            Some(J::Num(n)) if n.is_finite() && *n >= 0.0 => Ok(*n),
            _ => Err(format!("{k} must be a number >= 0")),
        }
    };
    let (starts, ends) = (num("starts_unix")?, num("ends_unix")?);
    if starts > 0.0 && ends > 0.0 && ends <= starts {
        return Err("ends_unix must be after starts_unix".into());
    }
    let places_in = input.get("places").cloned().unwrap_or(J::Null);
    let place = |k: &str| matches!(places_in.get(k), Some(J::Bool(true)));
    let mut ad = default_ad();
    ad.set("enabled", J::Bool(enabled));
    ad.set("text", J::s(&text));
    ad.set("link", J::s(&link));
    ad.set("image", J::s(&image));
    ad.set("places", helpers::obj(vec![
        ("sub", J::Bool(place("sub"))),
        ("panel", J::Bool(place("panel"))),
        ("login", J::Bool(place("login"))),
        ("config_name", J::Bool(place("config_name"))),
        ("sub_title", J::Bool(place("sub_title"))),
    ]));
    let template = input.get("name_template")
        .map(|v| v.as_str().trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "{name} | {text}".into());
    if template.chars().count() > 80 || template.chars().any(|c| c.is_control())
        || !template.contains("{name}") {
        return Err("name_template max 80 chars and must contain {name}".into());
    }
    ad.set("name_template", J::s(&template));
    // Admin chooses the honest label: تبلیغ or اسپانسر. Nothing else.
    let label = input.get("label").map(|v| v.as_str().trim()).unwrap_or("تبلیغ");
    if !matches!(label, "تبلیغ" | "اسپانسر") {
        return Err("label must be تبلیغ or اسپانسر".into());
    }
    ad.set("label", J::s(label));
    ad.set("starts_unix", J::Num(starts));
    ad.set("ends_unix", J::Num(ends));
    ad.set("sponsors", J::Arr(sponsors));
    let rotate = num("rotate_seconds")?;
    ad.set("rotate_seconds", J::Num(if rotate == 0.0 { 3600.0 }
        else if (60.0..=86400.0).contains(&rotate) { rotate }
        else { return Err("rotate_seconds must be 60..86400".into()) }));
    let (quota, days) = (num("free_quota_gb")?, num("free_days")?);
    if quota > 100000.0 || days > 3650.0 {
        return Err("free_quota_gb/free_days out of range".into());
    }
    ad.set("free_quota_gb", J::Num(quota));
    ad.set("free_days", J::Num(days));
    // Stats survive a config edit; only an explicit reset zeroes them.
    let reset = matches!(input.get("reset_stats"), Some(J::Bool(true)));
    for k in ["clicks", "views", "reports"] {
        ad.set(k, if reset { J::Num(0.0) }
            else { current.get(k).cloned().unwrap_or(J::Num(0.0)) });
    }
    Ok(ad)
}
/// Is the ad live for this place right now?
fn live(ad: &J, place: &str, now: u64) -> bool {
    if !PLACES.contains(&place) { return false; }
    if !matches!(ad.get("enabled"), Some(J::Bool(true))) { return false; }
    let places = ad.get("places").cloned().unwrap_or(J::Null);
    if !matches!(places.get(place), Some(J::Bool(true))) { return false; }
    let starts = ad.get("starts_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
    let ends = ad.get("ends_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
    (starts == 0 || now >= starts) && (ends == 0 || now < ends)
}
fn public_ad(ad: &J) -> J {
    let now = now_unix();
    let sp = pick_sponsor(ad, now);
    let pick = |k: &str| sp.as_ref().and_then(|s| s.get(k).cloned())
        .filter(|v| !v.as_str().is_empty())
        .unwrap_or_else(|| ad.get(k).cloned().unwrap_or(J::s("")));
    helpers::obj(vec![
        ("label", if sp.is_some() { J::s("اسپانسر") }
            else { ad.get("label").cloned().unwrap_or(J::s("تبلیغ")) }),
        ("sponsor_name", sp.as_ref().and_then(|s| s.get("name").cloned())
            .unwrap_or(J::s(""))),
        ("text", pick("text")),
        ("link", pick("link")),
        ("image", pick("image")),
        ("free_quota_gb", ad.get("free_quota_gb").cloned().unwrap_or(J::Num(0.0))),
        ("free_days", ad.get("free_days").cloned().unwrap_or(J::Num(0.0))),
    ])
}

/// Config-name/remark ad: apply the admin template, e.g.
/// "{name} | {text}" or "⭐ {text} — {name}". Only when the ad is
/// enabled, scheduled-live and the config_name place is on.
pub fn decorate_name(root: &Path, name: &str) -> String {
    let ad = load(root);
    if !live(&ad, "config_name", now_unix()) { return name.to_string(); }
    let text = effective_text(&ad, now_unix());
    if text.is_empty() { return name.to_string(); }
    let template = ad.get("name_template").map(|v| v.as_str())
        .filter(|v| v.contains("{name}")).unwrap_or("{name} | {text}");
    template.replace("{name}", name).replace("{text}", &text)
}
/// Subscription-title ad text, when that place is live.
pub fn sub_title(root: &Path) -> Option<String> {
    let ad = load(root);
    if live(&ad, "sub_title", now_unix()) {
        let text = effective_text(&ad, now_unix());
        if !text.is_empty() { return Some(text); }
    }
    None
}

/// `admin` = caller already passed panel auth. Public callers may only
/// read the live ad for a place and register a click.
pub fn api(root: &Path, method: &str, path: &str, query: &str, body: &str, admin: bool)
    -> Result<String, (u16, String)>
{
    let _guard = ADS_LOCK.lock().unwrap();
    let _file_lock = helpers::lock_file_for(&ads_path(root)).map_err(|e| (503u16, e))?;
    let now = now_unix();
    let mut ad = load(root);
    if let Some(st) = counter_state(root, now) { merge_pending(&mut ad, st); }
    match (method, path) {
        ("GET", "/api/ads") => {
            let place = query.split('&')
                .find_map(|p| p.strip_prefix("place=")).unwrap_or("sub");
            if live(&ad, place, now) {
                // Counted in memory under the anti-fake cap; the
                // sponsor is still served when the cap is reached.
                if record_event(root, "views", now) {
                    let views = ad.get("views").map(|v| v.as_f64()).unwrap_or(0.0) + 1.0;
                    ad.set("views", J::Num(views));
                }
                maybe_flush_counters(root, &ad, now);
                Ok(helpers::obj(vec![("ad", public_ad(&ad))]).render())
            } else {
                Ok("{\"ad\":null}".into())
            }
        }
        ("POST", "/api/ads/click") => {
            let place = helpers::parse_json(body).ok()
                .and_then(|j| j.get("place").map(|v| v.as_str().to_string()))
                .unwrap_or_else(|| "sub".into());
            if !live(&ad, &place, now) {
                return Ok("{\"ok\":false,\"counted\":false,\"link\":\"\"}".into());
            }
            let counted = record_event(root, "clicks", now);
            let mut clicks = ad.get("clicks").map(|v| v.as_f64()).unwrap_or(0.0);
            if counted {
                clicks += 1.0;
                ad.set("clicks", J::Num(clicks));
            }
            maybe_flush_counters(root, &ad, now);
            // The link must be the currently rotated sponsor's link,
            // not the legacy single-ad link.
            let link = public_ad(&ad).get("link").cloned().unwrap_or(J::s(""));
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("counted", J::Bool(counted)),
                ("clicks", J::Num(clicks)),
                ("link", link),
            ]).render())
        }
        ("POST", "/api/ads/report") => {
            // Aggregate-only harmful-ad report: no user id/IP stored.
            if !PLACES.iter().any(|p| live(&ad, p, now)) {
                return Ok("{\"ok\":false,\"counted\":false}".into());
            }
            let counted = record_event(root, "reports", now);
            if counted {
                let reports = ad.get("reports").map(|v| v.as_f64()).unwrap_or(0.0) + 1.0;
                ad.set("reports", J::Num(reports));
            }
            maybe_flush_counters(root, &ad, now);
            Ok(if counted { "{\"ok\":true,\"counted\":true}".into() }
               else { "{\"ok\":false,\"counted\":false}".into() })
        }
        ("POST", "/api/ads/simulate") if admin => {
            let input = helpers::parse_json(body).map_err(|e| (400u16, e))?;
            Ok(simulate(&input).map_err(|e| (400u16, e))?.render())
        }
        ("GET", "/api/ads/admin") if admin => Ok(helpers::obj(vec![
            ("ad", ad.clone()),
            ("live_now", J::Bool(PLACES.iter().any(|p| live(&ad, p, now)))),
        ]).render()),
        ("POST", "/api/ads/admin") if admin => {
            let input = helpers::parse_json(body).map_err(|e| (400u16, e))?;
            let saved = validate(&input, &ad).map_err(|e| (400u16, e))?;
            store(root, &saved).map_err(|e| (500u16, e))?;
            clear_pending(root, now);
            Ok(helpers::obj(vec![("ok", J::Bool(true)), ("ad", saved)]).render())
        }
        _ => Err((404, "unknown ads endpoint".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp_root() -> PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!("gg-ads-{}-{}",
            std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        let ui = d.join("ui");
        std::fs::create_dir_all(&ui).unwrap();
        ui
    }
    #[test]
    fn off_by_default_and_admin_flow() {
        let root = tmp_root();
        let _ = std::fs::remove_file(ads_path(&root));
        // No ad by default, anywhere.
        for place in PLACES {
            let r = api(&root, "GET", "/api/ads", &format!("place={place}"), "", false).unwrap();
            assert_eq!(r, "{\"ad\":null}", "{place}");
        }
        // Public cannot read or write admin config.
        assert!(api(&root, "GET", "/api/ads/admin", "", "", false).is_err());
        assert!(api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"x\"}", false).is_err());
        // Admin enables a sub-only ad.
        let saved = api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"خرید اشتراک\",\"link\":\"https://example.com/buy\",\
              \"places\":{\"sub\":true,\"panel\":false,\"login\":false}}", true).unwrap();
        assert!(saved.contains("\"enabled\":true"));
        let r = api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap();
        assert!(r.contains("تبلیغ") && r.contains("خرید اشتراک"), "{r}");
        // Not shown where not placed.
        assert_eq!(api(&root, "GET", "/api/ads", "place=panel", "", false).unwrap(),
            "{\"ad\":null}");
        // Click counts and returns the link.
        let c = api(&root, "POST", "/api/ads/click", "", "{\"place\":\"sub\"}", false).unwrap();
        assert!(c.contains("\"clicks\":1") && c.contains("example.com"), "{c}");
        let admin = api(&root, "GET", "/api/ads/admin", "", "", true).unwrap();
        assert!(admin.contains("\"clicks\":1") && admin.contains("\"views\":1"), "{admin}");
        // Turning off hides it everywhere again.
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":false,\"text\":\"خرید اشتراک\"}", true).unwrap();
        assert_eq!(api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap(),
            "{\"ad\":null}");
    }
    #[test]
    fn config_name_and_sub_title_places() {
        let root = tmp_root();
        let _ = std::fs::remove_file(ads_path(&root));
        assert_eq!(decorate_name(&root, "آلمان ۱"), "آلمان ۱");
        assert_eq!(sub_title(&root), None);
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"خرید از ما\",              \"places\":{\"config_name\":true,\"sub_title\":true},              \"name_template\":\"⭐ {text} — {name}\"}", true).unwrap();
        assert_eq!(decorate_name(&root, "آلمان ۱"), "⭐ خرید از ما — آلمان ۱");
        assert_eq!(sub_title(&root).as_deref(), Some("خرید از ما"));
        // Admin can choose اسپانسر label; anything else rejected.
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"x\",\"label\":\"اسپانسر\",              \"places\":{\"sub\":true}}", true).unwrap();
        let r = api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap();
        assert!(r.contains("\"label\":\"اسپانسر\""), "{r}");
        assert!(api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"x\",\"label\":\"پیشنهاد ویژه\"}",
            true).is_err());
        // Template without {name} is rejected.
        assert!(api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"x\",\"name_template\":\"{text}\"}",
            true).is_err());
    }
    #[test]
    fn validation_and_schedule() {
        let root = tmp_root();
        for bad in ["{\"enabled\":true,\"text\":\"x\",\"link\":\"javascript:alert(1)\"}",
                    "{\"enabled\":true,\"text\":\"x\",\"image\":\"http://e.com/a.png\"}",
                    "{\"enabled\":true}",
                    "{\"enabled\":true,\"text\":\"x\",\"starts_unix\":200,\"ends_unix\":100}"] {
            assert!(api(&root, "POST", "/api/ads/admin", "", bad, true).is_err(), "{bad}");
        }
        // Scheduled in the future: enabled but not live yet.
        let future = now_unix() + 3600;
        api(&root, "POST", "/api/ads/admin", "",
            &format!("{{\"enabled\":true,\"text\":\"بعداً\",\"places\":{{\"sub\":true}},\
                       \"starts_unix\":{future}}}"), true).unwrap();
        assert_eq!(api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap(),
            "{\"ad\":null}");
        // Expired window: not live.
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"text\":\"تمام\",\"places\":{\"sub\":true},\"ends_unix\":1}",
            true).unwrap();
        assert_eq!(api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap(),
            "{\"ad\":null}");
    }
    #[test]
    fn grandsponsor_rotation_simulator_report() {
        let root = tmp_root();
        let _ = std::fs::remove_file(ads_path(&root));
        // Two local sponsors, hourly rotation, free plan 100GB/30d.
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"label\":\"اسپانسر\",\"places\":{\"sub\":true,\"config_name\":true},\
              \"rotate_seconds\":3600,\"free_quota_gb\":100,\"free_days\":30,\
              \"sponsors\":[{\"name\":\"آوا\",\"text\":\"با حمایت آوا\",\"link\":\"https://ava.example.com\"},\
                             {\"name\":\"ب\",\"text\":\"با حمایت ب\"}]}", true).unwrap();
        let ad = load(&root);
        // Deterministic rotation, stable inside the window.
        assert_eq!(pick_sponsor(&ad, 0).unwrap().get("name").unwrap().as_str(), "آوا");
        assert_eq!(pick_sponsor(&ad, 3599).unwrap().get("name").unwrap().as_str(), "آوا");
        assert_eq!(pick_sponsor(&ad, 3600).unwrap().get("name").unwrap().as_str(), "ب");
        assert_eq!(pick_sponsor(&ad, 7200).unwrap().get("name").unwrap().as_str(), "آوا");
        // Public view: sponsor label + name + free plan, no stats leak.
        let r = api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap();
        assert!(r.contains("اسپانسر") && r.contains("free_quota_gb\":100"), "{r}");
        assert!(!r.contains("clicks") && !r.contains("reports"), "{r}");
        // Config name keeps the original name (stable id in client).
        assert!(decorate_name(&root, "آلمان ۱").contains("آلمان ۱"));
        // Simulator math (hypothetical) + negative controls.
        let sim = api(&root, "POST", "/api/ads/simulate", "",
            "{\"users\":1000,\"server_cost\":20,\"sponsors\":3,\"pay_each\":5}", true).unwrap();
        assert!(sim.contains("\"revenue\":15") && sim.contains("\"surplus\":-5")
            && sim.contains("\"coverage_pct\":75") && sim.contains("hypothetical"), "{sim}");
        assert!(api(&root, "POST", "/api/ads/simulate", "",
            "{\"users\":-1,\"server_cost\":20,\"sponsors\":3,\"pay_each\":5}", true).is_err());
        assert!(api(&root, "POST", "/api/ads/simulate", "",
            "{\"users\":1000,\"server_cost\":20,\"sponsors\":3,\"pay_each\":5}", false).is_err());
        // Report counts aggregate only.
        assert_eq!(api(&root, "POST", "/api/ads/report", "", "{}", false).unwrap(),
            "{\"ok\":true,\"counted\":true}");
        let admin = api(&root, "GET", "/api/ads/admin", "", "", true).unwrap();
        assert!(admin.contains("\"reports\":1"), "{admin}");
        // Negative controls: bad sponsor link, too many, bad rotate.
        for bad in ["{\"enabled\":true,\"sponsors\":[{\"name\":\"x\",\"text\":\"y\",\"link\":\"javascript:alert(1)\"}]}",
                    "{\"enabled\":true,\"text\":\"x\",\"rotate_seconds\":5}",
                    "{\"enabled\":true,\"sponsors\":[{\"name\":\"\",\"text\":\"y\"}]}"] {
            assert!(api(&root, "POST", "/api/ads/admin", "", bad, true).is_err(), "{bad}");
        }
        // Off: report and public view both closed.
        api(&root, "POST", "/api/ads/admin", "", "{\"enabled\":false}", true).unwrap();
        assert_eq!(api(&root, "POST", "/api/ads/report", "", "{}", false).unwrap(),
            "{\"ok\":false,\"counted\":false}");
        assert_eq!(api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap(),
            "{\"ad\":null}");
    }
    #[test]
    fn sponsor_click_link_and_anti_fake_counter_cap() {
        let root = tmp_root();
        let _ = std::fs::remove_file(ads_path(&root));
        api(&root, "POST", "/api/ads/admin", "",
            "{\"enabled\":true,\"label\":\"اسپانسر\",\"link\":\"https://legacy.example.com\",\
              \"places\":{\"sub\":true},\"sponsors\":[{\"name\":\"آوا\",\"text\":\"حمایت آوا\",\
              \"link\":\"https://ava.example.com\"}]}", true).unwrap();
        let public = api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap();
        assert!(public.contains("ava.example.com"), "{public}");
        assert!(!public.contains("legacy.example.com"), "{public}");
        for key in ["clicks", "views", "reports", "user", "ip", "token"] {
            assert!(!public.contains(&format!("\"{key}\"")), "public leak {key}: {public}");
        }
        // Flood every public counter past the cap. The sponsor keeps
        // being served, but aggregate stats stop at exactly 120/min.
        let mut last_click = String::new();
        let mut last_report = String::new();
        for _ in 0..130 {
            let _ = api(&root, "GET", "/api/ads", "place=sub", "", false).unwrap();
            last_click = api(&root, "POST", "/api/ads/click", "",
                "{\"place\":\"sub\"}", false).unwrap();
            last_report = api(&root, "POST", "/api/ads/report", "", "{}", false).unwrap();
        }
        assert!(last_click.contains("ava.example.com"), "{last_click}");
        assert!(last_click.contains("\"counted\":false"), "{last_click}");
        assert!(last_report.contains("\"counted\":false"), "{last_report}");
        let admin = api(&root, "GET", "/api/ads/admin", "", "", true).unwrap();
        assert!(admin.contains("\"views\":120"), "{admin}");
        assert!(admin.contains("\"clicks\":120"), "{admin}");
        assert!(admin.contains("\"reports\":120"), "{admin}");
    }
}
