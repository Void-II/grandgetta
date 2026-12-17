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
use std::sync::Mutex;

static ADS_LOCK: Mutex<()> = Mutex::new(());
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
    ])
}
fn load(root: &Path) -> J {
    let mut ad = default_ad();
    if let Ok(text) = std::fs::read_to_string(ads_path(root)) {
        if let Ok(saved) = helpers::parse_json(&text) {
            for k in ["enabled", "text", "link", "image", "places", "name_template", "label",
                      "starts_unix", "ends_unix", "clicks", "views"] {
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
        }
    }
    ad
}
fn store(root: &Path, ad: &J) -> Result<(), String> {
    let path = ads_path(root);
    let tmp = path.with_extension("json.tmp");
    helpers::write_secret_file(&tmp, &ad.render())?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| { let _ = std::fs::remove_file(&tmp); e.to_string() })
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
    if enabled && text.is_empty() && image.is_empty() {
        return Err("an enabled ad needs text or an image".into());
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
    // Stats survive a config edit; only an explicit reset zeroes them.
    let reset = matches!(input.get("reset_stats"), Some(J::Bool(true)));
    for k in ["clicks", "views"] {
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
    helpers::obj(vec![
        ("label", ad.get("label").cloned().unwrap_or(J::s("تبلیغ"))),
        ("text", ad.get("text").cloned().unwrap_or(J::s(""))),
        ("link", ad.get("link").cloned().unwrap_or(J::s(""))),
        ("image", ad.get("image").cloned().unwrap_or(J::s(""))),
    ])
}

/// Config-name/remark ad: apply the admin template, e.g.
/// "{name} | {text}" or "⭐ {text} — {name}". Only when the ad is
/// enabled, scheduled-live and the config_name place is on.
pub fn decorate_name(root: &Path, name: &str) -> String {
    let ad = load(root);
    if !live(&ad, "config_name", now_unix()) { return name.to_string(); }
    let text = ad.get("text").map(|v| v.as_str()).unwrap_or("");
    if text.is_empty() { return name.to_string(); }
    let template = ad.get("name_template").map(|v| v.as_str())
        .filter(|v| v.contains("{name}")).unwrap_or("{name} | {text}");
    template.replace("{name}", name).replace("{text}", text)
}
/// Subscription-title ad text, when that place is live.
pub fn sub_title(root: &Path) -> Option<String> {
    let ad = load(root);
    if live(&ad, "sub_title", now_unix()) {
        let text = ad.get("text").map(|v| v.as_str().trim().to_string()).unwrap_or_default();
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
    let mut ad = load(root);
    match (method, path) {
        ("GET", "/api/ads") => {
            let place = query.split('&')
                .find_map(|p| p.strip_prefix("place=")).unwrap_or("sub");
            if live(&ad, place, now_unix()) {
                let views = ad.get("views").map(|v| v.as_f64()).unwrap_or(0.0) + 1.0;
                ad.set("views", J::Num(views));
                let _ = store(root, &ad);
                Ok(helpers::obj(vec![("ad", public_ad(&ad))]).render())
            } else {
                Ok("{\"ad\":null}".into())
            }
        }
        ("POST", "/api/ads/click") => {
            let place = helpers::parse_json(body).ok()
                .and_then(|j| j.get("place").map(|v| v.as_str().to_string()))
                .unwrap_or_else(|| "sub".into());
            if !live(&ad, &place, now_unix()) {
                return Ok("{\"ok\":false,\"link\":\"\"}".into());
            }
            let clicks = ad.get("clicks").map(|v| v.as_f64()).unwrap_or(0.0) + 1.0;
            ad.set("clicks", J::Num(clicks));
            store(root, &ad).map_err(|e| (500u16, e))?;
            Ok(helpers::obj(vec![
                ("ok", J::Bool(true)),
                ("clicks", J::Num(clicks)),
                ("link", ad.get("link").cloned().unwrap_or(J::s(""))),
            ]).render())
        }
        ("GET", "/api/ads/admin") if admin => Ok(helpers::obj(vec![
            ("ad", ad.clone()),
            ("live_now", J::Bool(PLACES.iter().any(|p| live(&ad, p, now_unix())))),
        ]).render()),
        ("POST", "/api/ads/admin") if admin => {
            let input = helpers::parse_json(body).map_err(|e| (400u16, e))?;
            let saved = validate(&input, &ad).map_err(|e| (400u16, e))?;
            store(root, &saved).map_err(|e| (500u16, e))?;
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
}
