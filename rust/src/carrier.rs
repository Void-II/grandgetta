//! Automatic carrier (operator) detection + carrier-optimal config ordering.
//!
//! Detection is local and privacy-preserving: it uses only signals the
//! subscription server already has at request time — the client ASN
//! (e.g. a reverse proxy / Cloudflare Worker `request.cf.asn` passed as
//! `X-Client-ASN`), the ASN organisation name, or the PTR hostname.
//! No user IP is sent to any third-party lookup service and nothing is
//! logged here.
//!
//! Ordering never drops a config: it stable-sorts ALL links by how well
//! each protocol/transport/port fits the detected carrier, so the auto
//! (url-test) group tries the most likely-to-work configs first and still
//! falls back to every other config. Unknown carrier = original order,
//! byte for byte — detection can only help, never break a subscription.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carrier {
    pub id: &'static str,
    pub fa: &'static str,
    pub en: &'static str,
    pub mobile: bool,
    /// Protocol classes, best first, for this carrier.
    pub order: &'static [&'static str],
    pub udp_trust: &'static str, // high | medium | low
    pub hint_fa: &'static str,
}

pub const UNKNOWN: Carrier = Carrier {
    id: "unknown", fa: "نامشخص", en: "Unknown", mobile: false,
    order: &["CDN-WS", "Reality", "XHTTP", "Trojan", "Hysteria2", "SS2022", "TUIC", "WireGuard", "VMess", "MTProto"],
    udp_trust: "medium",
    hint_fa: "اپراتور شناخته نشد؛ ترتیب فعلی بدون تغییر ماند و گروه خودکار سریع‌ترین سالم را انتخاب می‌کند.",
};

pub const CARRIERS: &[Carrier] = &[
    Carrier { id: "irancell", fa: "ایرانسل", en: "Irancell", mobile: true,
        order: &["CDN-WS", "Reality", "XHTTP", "Trojan", "Hysteria2", "SS2022", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "low",
        hint_fa: "ایرانسل: اول CDN، بعد Reality؛ UDP گاهی محدود می‌شود پس کانفیگ اصلی نیست." },
    Carrier { id: "mci", fa: "همراه اول", en: "MCI (Hamrah Aval)", mobile: true,
        order: &["Reality", "CDN-WS", "XHTTP", "Trojan", "Hysteria2", "SS2022", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "low",
        hint_fa: "همراه اول: اول Reality روی 443، بعد CDN؛ اگر گیر کرد SNI/Fragment را تست کن." },
    Carrier { id: "rightel", fa: "رایتل", en: "Rightel", mobile: true,
        order: &["Reality", "CDN-WS", "Trojan", "XHTTP", "Hysteria2", "SS2022", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "medium",
        hint_fa: "رایتل: اول Reality، بعد CDN؛ رفتار منطقه‌ای است و گروه خودکار ملاک نهایی است." },
    Carrier { id: "mokhaberat", fa: "مخابرات", en: "Mokhaberat (TCI)", mobile: false,
        order: &["Reality", "XHTTP", "CDN-WS", "Trojan", "SS2022", "Hysteria2", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "high",
        hint_fa: "مخابرات ثابت: اول Reality و XHTTP؛ پایدارتر است و UDP هم معمولاً جواب می‌دهد." },
    Carrier { id: "shatel", fa: "شاتل", en: "Shatel", mobile: false,
        order: &["Reality", "XHTTP", "CDN-WS", "Trojan", "SS2022", "Hysteria2", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "high",
        hint_fa: "شاتل ثابت: اول Reality و XHTTP، CDN پشتیبان." },
    Carrier { id: "asiatech", fa: "آسیاتک", en: "Asiatech", mobile: false,
        order: &["Reality", "CDN-WS", "XHTTP", "Trojan", "SS2022", "Hysteria2", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "medium",
        hint_fa: "آسیاتک: اول Reality، بعد CDN." },
    Carrier { id: "mobinnet", fa: "مبین‌نت", en: "Mobinnet", mobile: true,
        order: &["CDN-WS", "Reality", "XHTTP", "Trojan", "Hysteria2", "SS2022", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "low",
        hint_fa: "مبین‌نت (TD-LTE) مثل موبایل رفتار می‌کند: اول CDN، بعد Reality." },
    Carrier { id: "fixed", fa: "اینترنت ثابت", en: "Fixed-line ISP", mobile: false,
        order: &["Reality", "XHTTP", "CDN-WS", "Trojan", "SS2022", "Hysteria2", "TUIC", "WireGuard", "VMess", "MTProto"],
        udp_trust: "high",
        hint_fa: "ثابت خصوصی: اول Reality و XHTTP." },
];

pub fn by_id(id: &str) -> Option<&'static Carrier> {
    let id = id.trim().to_ascii_lowercase();
    CARRIERS.iter().find(|c| c.id == id)
}

/// ASN -> carrier id. Main Iranian access networks (verified 2026-12-15
/// against public BGP/ASN listings). Infrastructure ASNs (TIC/DCI) are
/// deliberately absent: they carry many networks, so guessing a carrier
/// from them would be wrong more often than right.
fn carrier_of_asn(asn: u32) -> Option<&'static str> {
    Some(match asn {
        44244 => "irancell",          // IranCell-AS
        197207 => "mci",              // MCCI-AS (Hamrah Aval)
        57218 => "rightel",           // RighTel
        58224 => "mokhaberat",        // TCI
        31549 => "shatel",            // Aria Shatel (RASANA)
        43754 => "asiatech",          // ASIATECH
        50810 => "mobinnet",          // Mobinnet
        42337 | 49100 | 16322 | 41881 | 25184 => "fixed", // Respina/Pishgaman/Parsonline/Fanava/Afranet
        _ => return None,
    })
}

fn carrier_of_text(text: &str) -> Option<&'static str> {
    let t = text.to_ascii_lowercase();
    // Order matters: check specific names before generic ones.
    let table: &[(&[&str], &str)] = &[
        (&["irancell", "iran cell", "irancell.ir"], "irancell"),
        (&["mcci", "hamrah", "mci.ir", "mobile communication company of iran"], "mci"),
        (&["rightel"], "rightel"),
        (&["shatel", "rasana"], "shatel"),
        (&["asiatech"], "asiatech"),
        (&["mobinnet", "mobin net"], "mobinnet"),
        (&["tci.ir", "mokhaberat", "iran telecommunication company"], "mokhaberat"),
        (&["respina", "pishgaman", "parsonline", "fanava", "afranet"], "fixed"),
    ];
    for (keys, id) in table {
        if keys.iter().any(|k| t.contains(k)) { return Some(id); }
    }
    // Persian names / aliases typed by a human.
    let fa: &[(&str, &str)] = &[
        ("ایرانسل", "irancell"), ("همراه اول", "mci"), ("همراه‌اول", "mci"),
        ("رایتل", "rightel"), ("مخابرات", "mokhaberat"), ("شاتل", "shatel"),
        ("آسیاتک", "asiatech"), ("مبین", "mobinnet"),
    ];
    fa.iter().find(|(k, _)| text.contains(k)).map(|(_, id)| *id)
}

#[derive(Clone, Debug)]
pub struct Detection {
    pub carrier: &'static Carrier,
    pub confidence: &'static str, // high | medium | none
    pub source: &'static str,     // asn | org | ptr | name | none
}

/// Detect from whatever signals are available. ASN wins (it is exact),
/// then organisation name, then PTR hostname.
pub fn detect(asn: Option<u32>, org: Option<&str>, ptr: Option<&str>) -> Detection {
    if let Some(id) = asn.and_then(carrier_of_asn) {
        return Detection { carrier: by_id(id).unwrap(), confidence: "high", source: "asn" };
    }
    if let Some(id) = org.and_then(carrier_of_text) {
        return Detection { carrier: by_id(id).unwrap(), confidence: "medium", source: "org" };
    }
    if let Some(id) = ptr.and_then(carrier_of_text) {
        return Detection { carrier: by_id(id).unwrap(), confidence: "medium", source: "ptr" };
    }
    Detection { carrier: &UNKNOWN, confidence: "none", source: "none" }
}

/// Classify a config link into a protocol class used by carrier profiles.
pub fn link_class(link: &str) -> &'static str {
    let l = link.trim().to_ascii_lowercase();
    let (scheme, rest) = l.split_once("://").unwrap_or(("", l.as_str()));
    match scheme {
        "hysteria2" | "hy2" => "Hysteria2",
        "tuic" => "TUIC",
        "wireguard" | "wg" => "WireGuard",
        "ss" => "SS2022",
        "trojan" => "Trojan",
        "vmess" => "VMess",
        "mtproto" | "tg" => "MTProto",
        "vless" => {
            if rest.contains("security=reality") {
                if rest.contains("type=xhttp") || rest.contains("type=splithttp") { "XHTTP" } else { "Reality" }
            } else if rest.contains("type=ws") || rest.contains("type=grpc")
                || rest.contains("type=httpupgrade") || rest.contains("type=xhttp") {
                "CDN-WS"
            } else { "Reality" }
        }
        _ => "VMess",
    }
}

fn link_port(link: &str) -> Option<u32> {
    let after = link.split("://").nth(1)?;
    let hostport = after.split(['/', '?', '#']).next()?;
    let hostport = hostport.rsplit('@').next()?;
    hostport.rsplit(':').next()?.parse().ok()
}

/// Lower is better. Carrier protocol rank dominates; port fit is a small
/// tiebreak (443 first, known CDN HTTPS ports next). Nothing is removed.
pub fn link_score(link: &str, carrier: &Carrier) -> i32 {
    let class = link_class(link);
    let rank = carrier.order.iter().position(|c| *c == class).unwrap_or(carrier.order.len()) as i32;
    let mut score = rank * 100;
    match link_port(link) {
        Some(443) => {}
        Some(8443 | 2053 | 2083 | 2087 | 2096) => score += 5, // CDN HTTPS ports
        Some(80 | 8080 | 8880 | 2052 | 2082 | 2086 | 2095) => score += 25,
        Some(_) => score += 15,
        None => score += 10,
    }
    // UDP-based protocols are flaky on mobile carriers: demote, never drop.
    if carrier.mobile && matches!(class, "Hysteria2" | "TUIC" | "WireGuard") { score += 40; }
    // Reality only earns its top rank on 443 (looks like real HTTPS).
    // Reality on an odd port is easy to fingerprint/filter, so a CDN-WS
    // config on 443 outranks it on every carrier.
    if class == "Reality" && link_port(link) != Some(443) { score += 250; }
    if class == "CDN-WS" && link_port(link) == Some(443) { score -= 50; }
    score
}

/// Stable carrier-optimal ordering of ALL links. Unknown carrier returns
/// the input unchanged so an undetected user sees zero change.
pub fn order_links(links: &[String], carrier: &Carrier) -> Vec<String> {
    if carrier.id == "unknown" { return links.to_vec(); }
    let mut scored: Vec<(i32, usize, &String)> = links.iter().enumerate()
        .map(|(i, l)| (link_score(l, carrier), i, l)).collect();
    scored.sort_by_key(|(s, i, _)| (*s, *i));
    scored.into_iter().map(|(_, _, l)| l.clone()).collect()
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

pub fn detection_json(d: &Detection) -> String {
    let order: Vec<String> = d.carrier.order.iter().map(|p| format!("\"{p}\"")).collect();
    format!(
        "{{\"carrier\":\"{}\",\"fa\":\"{}\",\"en\":\"{}\",\"mobile\":{},\"confidence\":\"{}\",\"source\":\"{}\",\"udp_trust\":\"{}\",\"protocol_order\":[{}],\"hint_fa\":\"{}\",\"note\":\"ordering only: every config stays in the subscription and the auto url-test group still picks the fastest healthy one\"}}",
        d.carrier.id, esc(d.carrier.fa), esc(d.carrier.en), d.carrier.mobile,
        d.confidence, d.source, d.carrier.udp_trust, order.join(","), esc(d.carrier.hint_fa))
}

pub fn profiles_json() -> String {
    let items: Vec<String> = CARRIERS.iter().map(|c| {
        let order: Vec<String> = c.order.iter().map(|p| format!("\"{p}\"")).collect();
        format!("{{\"carrier\":\"{}\",\"fa\":\"{}\",\"mobile\":{},\"udp_trust\":\"{}\",\"protocol_order\":[{}]}}",
            c.id, esc(c.fa), c.mobile, c.udp_trust, order.join(","))
    }).collect();
    format!("{{\"carriers\":[{}],\"detect\":\"grandgetta carrier detect --asn 44244 | --org <name> | --ptr <hostname>\",\"order\":\"grandgetta carrier order --carrier irancell --sub-file links.txt\"}}",
        items.join(","))
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}

/// `grandgetta carrier detect|order|profiles`
pub fn run(args: &[String]) -> i32 {
    match args.get(1).map(|s| s.as_str()) {
        Some("profiles") | None => { println!("{}", profiles_json()); 0 }
        Some("detect") => {
            let asn = arg(args, "--asn").and_then(|v| v.trim().trim_start_matches("AS").trim_start_matches("as").parse::<u32>().ok());
            let d = if let Some(name) = arg(args, "--carrier") {
                match by_id(name).or_else(|| carrier_of_text(name).and_then(by_id)) {
                    Some(c) => Detection { carrier: c, confidence: "high", source: "name" },
                    None => Detection { carrier: &UNKNOWN, confidence: "none", source: "none" },
                }
            } else {
                detect(asn, arg(args, "--org"), arg(args, "--ptr"))
            };
            println!("{}", detection_json(&d));
            0
        }
        Some("order") => {
            let carrier = match arg(args, "--carrier")
                .and_then(|n| by_id(n).or_else(|| carrier_of_text(n).and_then(by_id)))
                .or_else(|| arg(args, "--asn")
                    .and_then(|v| v.trim().trim_start_matches("AS").parse::<u32>().ok())
                    .and_then(carrier_of_asn).and_then(by_id)) {
                Some(c) => c,
                None => &UNKNOWN,
            };
            let text = if let Some(f) = arg(args, "--sub-file") {
                match std::fs::read_to_string(f) {
                    Ok(t) => t,
                    Err(e) => { eprintln!("carrier order: cannot read {f}: {e}"); return 2; }
                }
            } else if let Some(l) = arg(args, "--links") {
                l.replace(',', "\n")
            } else {
                eprintln!("usage: grandgetta carrier order --carrier <id>|--asn <n> --sub-file <links.txt>");
                return 2;
            };
            let links: Vec<String> = text.lines().map(|l| l.trim().to_string())
                .filter(|l| l.contains("://")).collect();
            if links.is_empty() { eprintln!("carrier order: no config links found"); return 2; }
            for l in order_links(&links, carrier) { println!("{l}"); }
            eprintln!("carrier={} configs={} (all kept, best-first for this carrier)", carrier.id, links.len());
            0
        }
        _ => {
            eprintln!("usage: grandgetta carrier detect --asn <n>|--org <name>|--ptr <host> | carrier order --carrier <id> --sub-file <f> | carrier profiles");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_detection() {
        assert_eq!(detect(Some(44244), None, None).carrier.id, "irancell");
        assert_eq!(detect(Some(197207), None, None).carrier.id, "mci");
        assert_eq!(detect(Some(58224), None, None).carrier.id, "mokhaberat");
        assert_eq!(detect(Some(57218), None, None).carrier.id, "rightel");
        assert_eq!(detect(Some(31549), None, None).carrier.id, "shatel");
        assert_eq!(detect(Some(13335), None, None).carrier.id, "unknown"); // Cloudflare: no guess
        assert_eq!(detect(None, Some("Iran Cell Service and Communication Company"), None).carrier.id, "irancell");
        assert_eq!(detect(None, None, Some("x-1-2.mci.ir")).carrier.id, "mci");
        assert_eq!(detect(None, None, None).confidence, "none");
    }

    #[test]
    fn ordering_keeps_everything_and_fits_carrier() {
        let links: Vec<String> = [
            "hysteria2://pw@h.example:443#hy",
            "vless://u@cdn.example:443?type=ws&security=tls#cdn",
            "vless://u@direct.example:443?type=tcp&security=reality#reality",
            "trojan://pw@t.example:8443#trojan",
        ].iter().map(|s| s.to_string()).collect();
        let ir = order_links(&links, by_id("irancell").unwrap());
        assert_eq!(ir.len(), links.len());
        assert!(ir[0].contains("#cdn"), "Irancell: CDN first, got {ir:?}");
        let mci = order_links(&links, by_id("mci").unwrap());
        assert!(mci[0].contains("#reality"), "MCI: Reality first, got {mci:?}");
        // UDP demoted on mobile but never dropped.
        assert!(ir.iter().any(|l| l.contains("#hy")));
        assert!(ir.last().unwrap().contains("#hy") || ir[2].contains("#hy"));
    }

    #[test]
    fn odd_port_reality_never_beats_cdn_443() {
        let links: Vec<String> = [
            "vless://u@direct.example:26425?type=tcp&security=reality#reality-odd",
            "vless://u@cdn.example:443?type=ws&security=tls#cdn",
        ].iter().map(|s| s.to_string()).collect();
        for id in ["irancell", "mci", "mokhaberat", "rightel", "shatel"] {
            let out = order_links(&links, by_id(id).unwrap());
            assert!(out[0].contains("#cdn"), "{id}: CDN 443 must lead, got {out:?}");
            assert_eq!(out.len(), 2);
        }
    }

    #[test]
    fn unknown_carrier_changes_nothing() {
        let links: Vec<String> = ["vless://u@a:443#1", "ss://x@b:8388#2"]
            .iter().map(|s| s.to_string()).collect();
        assert_eq!(order_links(&links, &UNKNOWN), links);
    }
}
