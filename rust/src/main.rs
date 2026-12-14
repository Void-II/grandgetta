//! Grandgetta v1 — Rust core. Fast, low-RAM replacement for the
//! Python/shell agent logic; Python stays as fallback.
//!
//! Commands:
//!   grandgetta toggles [--json]     resolve all 38 toggles from env
//!   grandgetta intake --budget 0 --users 5 --goal personal [--root] [--domain]
//!   grandgetta plan [--privacy] [--ultra tor|two-server|auto]
//!   grandgetta cdn --uuid U --host H   CDN configs (origin IP absent)
//!   grandgetta check host:port      TCP reachability + latency
//!   grandgetta guard cap USED CAP   per-user cap decision
//!   grandgetta serve [--port 8787] [--root ui]   panel HTTP server
//!   grandgetta version
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

// ---------- toggles (mirror of scripts/toggles.py) ----------
#[derive(Clone, Debug, PartialEq)]
enum Val { Bool(bool), Choice(String) }
struct Spec { name: &'static str, env: &'static str, def: Option<Val>, choices: Option<&'static [&'static str]> }
const fn b(name: &'static str, env: &'static str, def: Option<bool>) -> Spec {
    Spec { name, env, def: match def { Some(v) => Some(Val::Bool(v)), None => None }, choices: None }
}
fn registry() -> Vec<Spec> {
    let mut r = vec![
        b("privacy","GAK_PRIVACY",Some(false)),
        b("block_http","GAK_BLOCK_HTTP",None),
        b("dns_encrypted_only","GAK_DNS_ENCRYPTED_ONLY",None),
        b("no_log","GAK_NO_LOG",None),
        Spec{name:"ultra",env:"GAK_ULTRA",def:Some(Val::Choice("off".into())),choices:Some(&["off","tor","two-server","auto"])},
        b("ultra_fail_closed","GAK_ULTRA_FAIL_CLOSED",Some(true)),
        b("ultra_healthcheck","GAK_ULTRA_HEALTHCHECK",Some(true)),
        Spec{name:"core",env:"GAK_CORE",def:Some(Val::Choice("auto".into())),choices:Some(&["auto","sing-box","xray"])},
        b("smart","GAK_SMART",Some(true)),
        b("padding","GAK_PADDING",Some(false)),
        b("sni_rotation","GAK_SNI_ROTATION",Some(false)),
        b("fingerprint_random","GAK_FP_RANDOM",Some(false)),
        b("leak_test","GAK_LEAK_TEST",Some(true)),
        b("integrity_hash","GAK_INTEGRITY_HASH",Some(true)),
        b("kill_switch","GAK_KILL_SWITCH",Some(true)),
        b("per_user_cap","GAK_PER_USER_CAP",Some(true)),
        b("rate_limit","GAK_RATE_LIMIT",Some(true)),
        b("encrypted_backup","GAK_ENCRYPTED_BACKUP",Some(true)),
        b("update_rollback","GAK_UPDATE_ROLLBACK",Some(true)),
        b("cdn_fronting","GAK_CDN_FRONTING",Some(true)),
        b("clean_ip_scan","GAK_CLEAN_IP_SCAN",Some(true)),
        b("fragment","GAK_FRAGMENT",Some(false)),
        b("backup_failover","GAK_BACKUP_FAILOVER",Some(true)),
        b("ip_rotation","GAK_IP_ROTATION",Some(false)),
    ];
    for p in ["reality","xhttp","grpc","trojan","ss2022","hysteria2","wireguard","tuic","mtproto","socks","http_proxy","cdn","warp","tor_exit"] {
        // leak tiny static strings: process-lifetime registry, fine
        let name: &'static str = Box::leak(format!("proto_{p}").into_boxed_str());
        let env: &'static str = Box::leak(format!("GAK_PROTO_{}", p.to_uppercase()).into_boxed_str());
        r.push(b(name, env, Some(true)));
    }
    r
}
fn parse(spec: &Spec, raw: &str) -> Result<Val, String> {
    if let Some(choices) = spec.choices {
        let v = raw.trim().to_lowercase();
        if choices.contains(&v.as_str()) { Ok(Val::Choice(v)) }
        else { Err(format!("{}: {raw:?} not in {choices:?}", spec.name)) }
    } else {
        match raw.trim().to_lowercase().as_str() {
            "1"|"true"|"yes"|"on"|"y" => Ok(Val::Bool(true)),
            "0"|"false"|"no"|"off"|"n"|"" => Ok(Val::Bool(false)),
            _ => Err(format!("{}: not a boolean: {raw:?}", spec.name)),
        }
    }
}
fn resolve(env: &HashMap<String,String>, overrides: &HashMap<String,String>)
    -> Result<Vec<(String,Val)>, String> {
    let reg = registry();
    for k in overrides.keys() {
        if !reg.iter().any(|s| s.name == k) { return Err(format!("unknown toggle(s): [{k}]")); }
    }
    let mut out: Vec<(String,Val)> = Vec::new();
    let mut explicit: Vec<&str> = Vec::new();
    for spec in &reg {
        let v = if let Some(raw) = overrides.get(spec.name) {
            explicit.push(spec.name); Some(parse(spec, raw)?)
        } else if let Some(raw) = env.get(spec.env) {
            explicit.push(spec.name); Some(parse(spec, raw)?)
        } else { spec.def.clone() };
        out.push((spec.name.to_string(), v.unwrap_or(Val::Bool(false))));
        // remember "follow privacy" placeholders
        if spec.def.is_none() && !explicit.contains(&spec.name) {
            out.last_mut().unwrap().1 = Val::Choice("__follow_privacy__".into());
        }
    }
    let privacy = matches!(get(&out,"privacy"), Some(Val::Bool(true)));
    for (name, v) in out.iter_mut() {
        if *v == Val::Choice("__follow_privacy__".into()) { *v = Val::Bool(privacy); }
        if privacy && (name=="proto_socks" || name=="proto_http_proxy")
            && !explicit.contains(&name.as_str()) { *v = Val::Bool(false); }
    }
    Ok(out)
}
fn get<'a>(t: &'a [(String,Val)], name: &str) -> Option<&'a Val> {
    t.iter().find(|(n,_)| n==name).map(|(_,v)| v)
}
fn env_map() -> HashMap<String,String> { std::env::vars().collect() }

// ---------- intake (mirror of scripts/intake.py recommend) ----------
fn intake(budget: f64, users: u32, root: bool, domain: bool, goal: &str) -> String {
    let (profile, cost, ram) = if goal=="selling" || users>30 { ("selling","10-60",2048) }
        else if budget>=10.0 { ("antifilter","5-25",2048) }
        else if budget>0.0 { ("balanced","0-10",1024) }
        else { ("economic","0-5",512) };
    let mut risks = vec![];
    if profile=="economic" { risks.push("free server may be deleted: enable encrypted backup"); }
    if profile=="selling" { risks.push("legal/abuse responsibility: set caps and terms"); }
    if !root { risks.push("no root: user mode, ports >1024, no direct 443/Hysteria2"); }
    let mut steps = vec![];
    if !domain { steps.push("get a free domain (DuckDNS/deSEC) for CDN/DoH"); }
    if !root { steps.push("use scripts/gak_user_mode.sh"); }
    format!("{{\"profile\":\"{profile}\",\"cost_band_usd\":\"{cost}\",\"ram_need_mb\":{ram},\"risks\":{},\"steps\":{}}}",
        json_list(&risks), json_list(&steps))
}
fn json_list(items: &[&str]) -> String {
    format!("[{}]", items.iter().map(|s| format!("\"{}\"", esc(s))).collect::<Vec<_>>().join(","))
}
fn esc(s: &str) -> String { s.replace('\\',"\\\\").replace('"',"\\\"") }

// ---------- plan: privacy + multilayer + ip_shield ----------
fn plan(privacy: bool, ultra: &str) -> String {
    let layer2 = match ultra {
        "tor" => "\"tor\"",
        "two-server" => "\"second-server\"",
        "auto" => "\"auto(tor|second-server, fastest healthy)\"",
        _ => "null",
    };
    format!("{{\"privacy\":{privacy},\"encrypted_inbounds_only\":{privacy},\
\"block_http_80\":{privacy},\"dns\":\"{}\",\"no_log\":{privacy},\
\"ultra\":\"{ultra}\",\"layer2\":{layer2},\"fail_closed\":{},\
\"cdn_fronting\":true,\"clean_ip_scan\":true,\
\"honest\":\"single-server owner sees user IP, destination, time/volume; HTTPS content unreadable; multi-layer hides destination too\"}}",
        if privacy {"doh/dot-only, plain 53 blocked"} else {"default"},
        ultra!="off")
}

// ---------- CDN configs (mirror of ip_shield.cdn_configs) ----------
fn cdn_configs(uuid: &str, host: &str) -> Vec<String> {
    const IPS: [&str;8] = ["104.17.148.22","172.67.74.226","104.18.32.1","188.114.96.1",
                           "104.19.16.1","104.20.8.1","104.24.1.1","104.26.1.1"];
    const PORTS: [u16;5] = [443,8443,2053,2083,2087];
    const FP: [&str;3] = ["chrome","firefox","safari"];
    let mut out = vec![];
    for (i,ip) in IPS.iter().enumerate() {
        out.push(format!("vless://{uuid}@{ip}:{}?encryption=none&security=tls&sni={host}&fp={}&type=ws&host={host}&path=%2F#CDN%20{}%20%7C%20Cloudflare",
            PORTS[i%5], FP[i%3], i+1));
    }
    out.push(format!("vless://{uuid}@{host}:443?encryption=none&security=tls&sni={host}&fp=chrome&type=ws&host={host}&path=%2F#CDN%20%7C%20Cloudflare"));
    out
}

// ---------- guard ----------
fn cap_decision(used: f64, cap: f64) -> &'static str {
    if cap<=0.0 { "no-cap" } else if used>=cap { "cut" }
    else if used>=cap*0.9 { "warn" } else { "ok" }
}

// ---------- checker ----------
fn tcp_check(target: &str) -> String {
    let start = Instant::now();
    let addr = target.to_socket_addrs().ok().and_then(|mut a| a.next());
    match addr {
        Some(a) => match TcpStream::connect_timeout(&a, Duration::from_secs(5)) {
            Ok(_) => format!("{{\"target\":\"{target}\",\"ok\":true,\"ms\":{}}}", start.elapsed().as_millis()),
            Err(e) => format!("{{\"target\":\"{target}\",\"ok\":false,\"error\":\"{}\"}}", esc(&e.to_string())),
        },
        None => format!("{{\"target\":\"{target}\",\"ok\":false,\"error\":\"dns\"}}"),
    }
}

// ---------- panel HTTP server (std only, thread per conn) ----------
fn serve(port: u16, root: PathBuf) -> std::io::Result<()> {
    let listener = TcpListener::bind(("0.0.0.0", port))?;
    println!("Grandgetta panel (Rust) on http://0.0.0.0:{port} root={}", root.display());
    for stream in listener.incoming() {
        if let Ok(mut s) = stream {
            let root = root.clone();
            std::thread::spawn(move || { let _ = handle(&mut s, &root); });
        }
    }
    Ok(())
}
fn handle(s: &mut TcpStream, root: &Path) -> std::io::Result<()> {
    let mut buf = [0u8; 8192];
    let n = s.read(&mut buf)?;
    let req = String::from_utf8_lossy(&buf[..n]);
    let path = req.split_whitespace().nth(1).unwrap_or("/").split('?').next().unwrap_or("/");
    let (code, ctype, body): (&str,&str,Vec<u8>) = if path=="/api/toggles" {
        match resolve(&env_map(), &HashMap::new()) {
            Ok(t) => ("200 OK","application/json", toggles_json(&t).into_bytes()),
            Err(e) => ("500 Internal Server Error","application/json",
                       format!("{{\"error\":\"{}\"}}", esc(&e)).into_bytes()),
        }
    } else if path=="/api/health" {
        ("200 OK","application/json", b"{\"ok\":true,\"core\":\"rust\",\"version\":\"1\"}".to_vec())
    } else {
        let rel = if path=="/" {"preview.html"} else {path.trim_start_matches('/')};
        // no traversal: only plain file names under root
        if rel.contains("..") || rel.contains('\\') {
            ("403 Forbidden","text/plain", b"forbidden".to_vec())
        } else {
            match std::fs::read(root.join(rel)) {
                Ok(bytes) => ("200 OK", mime(rel), bytes),
                Err(_) => ("404 Not Found","text/plain", b"not found".to_vec()),
            }
        }
    };
    write!(s, "HTTP/1.1 {code}\r\nContent-Type: {ctype}; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())?;
    s.write_all(&body)
}
fn mime(p: &str) -> &'static str {
    if p.ends_with(".html") {"text/html"} else if p.ends_with(".css") {"text/css"}
    else if p.ends_with(".js") {"text/javascript"} else if p.ends_with(".png") {"image/png"}
    else {"text/plain"}
}
fn toggles_json(t: &[(String,Val)]) -> String {
    let items: Vec<String> = t.iter().map(|(n,v)| match v {
        Val::Bool(x) => format!("\"{n}\":{x}"),
        Val::Choice(x) => format!("\"{n}\":\"{x}\""),
    }).collect();
    format!("{{{}}}", items.join(","))
}

// ---------- CLI ----------
fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0]==name).map(|w| w[1].clone())
}
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(|s| s.as_str()).unwrap_or("help");
    let code = match cmd {
        "version" => { println!("grandgetta 1 (rust core)"); 0 }
        "toggles" => match resolve(&env_map(), &HashMap::new()) {
            Ok(t) => {
                if args.iter().any(|a| a=="--json") { println!("{}", toggles_json(&t)); }
                else { for (n,v) in &t { println!("{n}={}", match v { Val::Bool(x)=>x.to_string(), Val::Choice(x)=>x.clone() }); } }
                0
            }
            Err(e) => { eprintln!("error: {e}"); 1 }
        }
        "intake" => {
            println!("{}", intake(
                arg(&args,"--budget").and_then(|v| v.parse().ok()).unwrap_or(0.0),
                arg(&args,"--users").and_then(|v| v.parse().ok()).unwrap_or(1),
                args.iter().any(|a| a=="--root"),
                args.iter().any(|a| a=="--domain"),
                &arg(&args,"--goal").unwrap_or_else(|| "personal".into())));
            0
        }
        "plan" => {
            println!("{}", plan(args.iter().any(|a| a=="--privacy"),
                &arg(&args,"--ultra").unwrap_or_else(|| "off".into())));
            0
        }
        "cdn" => {
            let uuid = arg(&args,"--uuid").unwrap_or_default();
            let host = arg(&args,"--host").unwrap_or_default();
            if uuid.is_empty() || host.is_empty() { eprintln!("usage: grandgetta cdn --uuid U --host H"); 1 }
            else { for c in cdn_configs(&uuid,&host) { println!("{c}"); } 0 }
        }
        "check" => {
            match args.get(1) { Some(t) => { println!("{}", tcp_check(t)); 0 }
                None => { eprintln!("usage: grandgetta check host:port"); 1 } }
        }
        "guard" if args.get(1).map(|s| s.as_str())==Some("cap") => {
            let used: f64 = args.get(2).and_then(|v| v.parse().ok()).unwrap_or(0.0);
            let cap: f64 = args.get(3).and_then(|v| v.parse().ok()).unwrap_or(0.0);
            println!("{{\"decision\":\"{}\"}}", cap_decision(used,cap)); 0
        }
        "serve" => {
            let port: u16 = arg(&args,"--port").and_then(|v| v.parse().ok()).unwrap_or(8787);
            let root = PathBuf::from(arg(&args,"--root").unwrap_or_else(|| "ui".into()));
            match serve(port, root) { Ok(())=>0, Err(e)=>{ eprintln!("serve: {e}"); 1 } }
        }
        _ => {
            println!("Grandgetta v1 (Rust core)\ncommands: toggles [--json] | intake | plan | cdn | check | guard cap | serve | version");
            0
        }
    };
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn registry_has_38() { assert_eq!(registry().len(), 38); }
    #[test] fn privacy_children_follow() {
        let mut env = HashMap::new(); env.insert("GAK_PRIVACY".into(),"1".into());
        let t = resolve(&env, &HashMap::new()).unwrap();
        assert_eq!(get(&t,"block_http"), Some(&Val::Bool(true)));
        assert_eq!(get(&t,"proto_socks"), Some(&Val::Bool(false)));
    }
    #[test] fn child_can_turn_off() {
        let mut env = HashMap::new();
        env.insert("GAK_PRIVACY".into(),"1".into());
        env.insert("GAK_BLOCK_HTTP".into(),"0".into());
        let t = resolve(&env, &HashMap::new()).unwrap();
        assert_eq!(get(&t,"block_http"), Some(&Val::Bool(false)));
        assert_eq!(get(&t,"dns_encrypted_only"), Some(&Val::Bool(true)));
    }
    #[test] fn unknown_toggle_errors() {
        let mut o = HashMap::new(); o.insert("nope".into(),"1".into());
        assert!(resolve(&HashMap::new(), &o).is_err());
    }
    #[test] fn bad_choice_errors() {
        let mut env = HashMap::new(); env.insert("GAK_ULTRA".into(),"mars".into());
        assert!(resolve(&env, &HashMap::new()).is_err());
    }
    #[test] fn intake_profiles() {
        assert!(intake(0.0,5,true,false,"personal").contains("economic"));
        assert!(intake(0.0,50,true,true,"selling").contains("selling"));
        assert!(intake(20.0,5,true,true,"personal").contains("antifilter"));
    }
    #[test] fn cdn_hides_origin() {
        let c = cdn_configs("uuid-1","cdn.example.com");
        assert_eq!(c.len(), 9);
        assert!(c.iter().all(|x| x.contains("cdn.example.com")));
    }
    #[test] fn cap_decisions() {
        assert_eq!(cap_decision(10.0,100.0),"ok");
        assert_eq!(cap_decision(95.0,100.0),"warn");
        assert_eq!(cap_decision(100.0,100.0),"cut");
    }
    #[test] fn plan_fail_closed() {
        assert!(plan(true,"tor").contains("\"fail_closed\":true"));
        assert!(plan(false,"off").contains("\"fail_closed\":false"));
    }
}
