//! SSH API: `grandgetta api ...` (also installed as
//! ~/.gak-panel/bin/gak-api). No web exposure: this runs only from
//! a shell (SSH, GitHub Actions over SSH, a Vercel function over
//! SSH). Every command prints ONE JSON object to stdout; errors
//! print {"ok":false,"error":...,"code":N} and exit nonzero
//! (1 = operation failed, 2 = usage). It reuses the exact panel
//! logic (users_api / outbounds::api / inbounds::api + sandbox
//! sync), so validators, fail-closed routing, sleep/wake and
//! rollback behave identically to the panel. The panel process
//! does NOT need to be running; state files are the source of
//! truth and mutations sync sing-box the same way panel POSTs do.
//! Secrets are masked in list/get; --secrets explicitly includes
//! them (export-grade, SSH only).

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::helpers::{obj, parse_json, J};
use crate::{inbounds, outbounds, sandbox};

type Res = Result<J, (u16, String)>;

const HELP: &str = r#"grandgetta api — SSH automation API (JSON out, no web exposure)

Usage: grandgetta api [--root DIR] <command> [args] [--json '<obj>'] [--stdin]
       ~/.gak-panel/bin/gak-api <command> ...   (same thing)
Root auto-detect: --root, $GAK_ROOT, $GAK_HOME/ui, ~/.gak-panel/ui, ./ui.
Sandbox env (GAK_SANDBOX, ports, host) is read from services.conf.
Panel does not need to be running. Exit: 0 ok, 1 failed, 2 usage.
Errors: {"ok":false,"error":"...","code":400} on stdout.

status | health
logs [--which panel|singbox|events] [--lines N]   (default panel, 200, max 2000)
services <restart|stop|start> [panel|singbox|all]   (default all)
services status
update [--check]   (detached reinstall from Void-II/grandgetta main;
          --check polls state + logs/update.log tail)
users list
users get <name>
users add --name N [--days D] [--volume-gb G] [--uuid U]
          [--outbound-id ID] [--sub-outbounds id1,id2,...]
          [--sub-enabled true|false] [--disabled]
users edit <name> [--days D] [--expiry-unix T] [--volume-gb G]
          [--used-bytes B] [--reset-used] [--disabled true|false]
          [--uuid U] [--regen-uuid] [--outbound-id ID]
          [--sub-outbounds id1,id2] [--sub-enabled true|false]
          [--regen-token]
users remove <name>
outbounds list
outbounds get <id|name> [--secrets]
outbounds create --name N --type direct|socks|http|warp|tor|psiphon|firefox|wireguard|vless|vmess|trojan|shadowsocks|hysteria2|tuic|anytls
          [--host H --port P] [--username U --password PW]
          [--region DE] [--wg-config-file F | --wg-config '<conf|awg://|wg:// link>']
          [--sleep-after-minutes M] [--enabled true|false]
          vless/vmess/trojan: --server H --port P --uuid U|--password PW
          [--security none|tls|reality] [--transport tcp|ws|grpc|httpupgrade|xhttp]
          [--encryption none|mlkem768x25519plus...] (vless; xhttp/encryption run via Xray helper)
          [--flow xtls-rprx-vision] [--sni H] [--fingerprint chrome]
          [--public-key PBK] [--short-id SID] [--path /ws]
          [--service-name S] [--ws-host H] [--alpn h2,http/1.1]
          [--allow-insecure true] [--pin-sha256 HEX]
          vmess: [--cipher auto] [--alter-id 0]
          shadowsocks: --server H --port P --method M --password PW
          hysteria2: --server H --port P --password PW
          [--obfs salamander --obfs-password PW] [--up-mbps N] [--down-mbps N]
          tuic: --server H --port P --uuid U --password PW
          [--congestion-control cubic|new_reno|bbr]
          [--udp-relay-mode native|quic] [--disable-sni true]
          [--reduce-rtt true]
          anytls: --server H --port P --password PW
          (list masks uuid -> has_uuid; get --secrets = full)
outbounds edit <id> [same flags as create; blank secrets are kept]
          wireguard/warp/firefox multi-profile: --stdin JSON
          {"profiles":[{"name":"NL-1","wg_config":"<conf>"},...]}
          (max 32; list shows profile_count/profile_names,
          get --secrets returns profiles with configs,
          test returns per-profile delay verdicts)
          edit profiles is the full list: wg_config "__SAVED__"
          or "" keeps the stored config (by name, else index;
          no match = 400 profiles[i]), omitted = removed.
          {"append_profiles":[{name,wg_config},...]} appends new
          profiles without touching existing (names deduped
          " (2)", cap 32 total; on create = profiles; with
          profiles, profiles applies first, then append)
outbounds remove <id> | test <id> | activate <id>
outbounds toggle <id> [--enabled true|false] | sleep <id> | wake <id>
outbounds warp-register [--name N]
outbounds export --secrets        (backup JSON incl. secrets)
outbounds import --file F | --stdin
          (share links vless/vmess/trojan/ss/socks/http/hy2/tuic/
           anytls/wg/awg, base64 subscription, Xray or sing-box
           JSON, or backup JSON; append-only, per-item report)
outbounds link <id|name>          (canonical share link; secret)
inbounds list
inbounds get <id|name> [--secrets]
inbounds create --name N --protocol vless-reality|vless-ws|vless-grpc|vmess-ws|vmess-tcp|trojan|shadowsocks|anytls|hysteria2|tuic
          --port P [--sni H] [--path /ws] [--service-name S]
          [--enabled true|false] [--in-sub true|false]
inbounds edit <id> [--name N] [--port P] [--sni H] [...]
inbounds remove <id> | enable <id> | disable <id>
sub fetch <name|uuid|token> [--format base64|plain|singbox|clash]
sub check <name|uuid|token>
cloudflared status|enable|disable|restart
cloudflared set --stdin '{"mode":"quick|token","token":"...","hostname":"cf.example.com","target_port":28444}'
          (reverse-proxy a WS inbound via Cloudflare Tunnel;
           quick = no account, *.trycloudflare.com URL in status;
           token = CF dashboard tunnel + hostname, ingress ->
           https://localhost:<target_port> with No TLS Verify;
           token masked unless --secrets; sub gains "· CF" variants)
sub-settings get
sub-settings set [--host H] [--port P] [--sni H] [--fingerprint F]
          [--flow F] [--remark-template T] [--format base64|plain|singbox|clash]
          [--default-outbound-id ID] [--variant-snis a,b] [--variant-fingerprints a,b]
          (partial; empty string clears host/sni/flow/variants, port 0 = auto;
           --stdin/--json partial object also accepted)

Any create/edit also accepts --json '<obj>' (merged, flags win)
or --stdin (JSON object on stdin) for full panel-API fields.

Examples:
  ssh root@<node>.altare.global -p <ssh-port> '~/.gak-panel/bin/gak-api users add --name ali --days 30 --volume-gb 100'
  ssh root@<node>.altare.global -p <ssh-port> '~/.gak-panel/bin/gak-api sub fetch ali --format plain'
  ~/.gak-panel/bin/gak-api outbounds create --name PS-DE --type psiphon --region DE
Docs: docs/api-ssh.md"#;

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}
impl Args {
    fn flag(&self, k: &str) -> Option<&str> {
        self.flags.iter().rev().find(|(n, _)| n == k)
            .and_then(|(_, v)| v.as_deref())
    }
    fn has(&self, k: &str) -> bool { self.flags.iter().any(|(n, _)| n == k) }
}

fn parse_args(raw: &[String]) -> Args {
    let mut pos = Vec::new();
    let mut flags = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        let a = &raw[i];
        if let Some(f) = a.strip_prefix("--") {
            if let Some((k, v)) = f.split_once('=') {
                flags.push((k.replace('-', "_"), Some(v.to_string())));
            } else if matches!(f, "secrets" | "stdin" | "reset-used"
                | "regen-uuid" | "regen-token" | "disabled" | "help"
                | "check") {
                flags.push((f.replace('-', "_"), None));
            } else if i + 1 < raw.len() {
                flags.push((f.replace('-', "_"), Some(raw[i + 1].clone())));
                i += 1;
            } else {
                flags.push((f.replace('-', "_"), None));
            }
        } else {
            pos.push(a.clone());
        }
        i += 1;
    }
    Args { pos, flags }
}

fn root_of(a: &Args) -> PathBuf {
    if let Some(r) = a.flag("root") { return PathBuf::from(r); }
    if let Ok(r) = std::env::var("GAK_ROOT") {
        if !r.is_empty() { return PathBuf::from(r); }
    }
    if let Ok(h) = std::env::var("GAK_HOME") {
        if !h.is_empty() { return PathBuf::from(h).join("ui"); }
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let cand = PathBuf::from(&home).join(".gak-panel/ui");
    if cand.is_dir() { return cand; }
    PathBuf::from("ui")
}

/// Pull sandbox env (GAK_SANDBOX/GAK_HOME/ports/host/restart cmd)
/// from the panel service line in services.conf so sync behaves
/// exactly like the panel process. Existing env wins.
fn load_service_env(root: &Path) {
    let base = crate::panel_log::base_dir(root);
    let Ok(conf) = std::fs::read_to_string(base.join("services.conf"))
        else { return };
    for line in conf.lines() {
        let Some(rest) = line.strip_prefix("panel|") else { continue };
        for tok in rest.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k.starts_with("GAK_") && std::env::var(k).is_err() {
                    std::env::set_var(k, v);
                }
            }
            if tok.contains("/bin/grandgetta") { break; }
        }
    }
}

fn err(code: u16, msg: impl Into<String>) -> (u16, String) { (code, msg.into()) }

/// Panel POST semantics: mutation + sandbox sync (or engine regen),
/// sync result folded into the response, errors never hidden.
fn panel_post(root: &Path, kind: &str, path: &str, body: &J) -> Res {
    let body_s = body.render();
    let result = match kind {
        "users" => crate::users_api(root, "POST", path, &body_s),
        "outbounds" => outbounds::api(root, "POST", path, &body_s),
        "inbounds" => inbounds::api(root, "POST", path, &body_s),
        _ => Err(err(400, "unknown kind")),
    };
    match result {
        Ok(j) => {
            // Inbounds api already syncs + reverts internally;
            // users/outbounds sync here like the HTTP handler.
            let j = if kind != "inbounds" && sandbox::enabled() {
                crate::sandbox_sync_response(&j, &sandbox::sync(root))
            } else { j };
            parse_json(&j).map_err(|e| err(500, e))
        }
        Err(e) => {
            if kind == "outbounds" && sandbox::enabled() {
                let _ = sandbox::sync(root); // fail-closed state
            }
            Err(e)
        }
    }
}

fn panel_get(root: &Path, kind: &str, path: &str) -> Res {
    let j = match kind {
        "users" => crate::users_api(root, "GET", path, ""),
        "outbounds" => outbounds::api(root, "GET", path, ""),
        "inbounds" => inbounds::api(root, "GET", path, ""),
        _ => Err(err(400, "unknown kind")),
    }?;
    parse_json(&j).map_err(|e| err(500, e))
}

/// Base body from --json/--stdin, then flags override. Flag names
/// map to panel fields; numeric/bool coercion for known fields.
fn body_of(a: &Args) -> Result<J, (u16, String)> {
    let mut body = obj(vec![]);
    if a.has("stdin") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)
            .map_err(|e| err(400, e.to_string()))?;
        if !s.trim().is_empty() {
            body = parse_json(&s).map_err(|e| err(400, format!("stdin json: {e}")))?;
        }
    }
    if let Some(j) = a.flag("json") {
        let parsed = parse_json(j).map_err(|e| err(400, format!("--json: {e}")))?;
        if let J::Obj(m) = parsed {
            for (k, v) in m { body.set(&k, v); }
        } else {
            return Err(err(400, "--json must be an object"));
        }
    }
    const NUM: &[&str] = &["days", "volume_gb", "expiry_unix", "used_bytes",
        "port", "sleep_after_minutes", "target_port",
        "alter_id", "up_mbps", "down_mbps"];
    const BOOL: &[&str] = &["sub_enabled", "enabled", "in_sub", "clear_token",
        "allow_insecure", "disable_sni", "reduce_rtt"];
    for (k, v) in &a.flags {
        match k.as_str() {
            "root" | "json" | "stdin" | "secrets" | "format"
            | "wg_config_file" | "reset_used" | "regen_uuid"
            | "regen_token" | "help" | "which" | "lines" | "check" => {}
            "disabled" => {
                let b = v.as_deref().map(|x| x != "false").unwrap_or(true);
                body.set("disabled", J::Bool(b));
            }
            "sub_outbounds" => {
                let ids: Vec<J> = v.as_deref().unwrap_or("")
                    .split(',').map(|x| x.trim()).filter(|x| !x.is_empty())
                    .map(J::s).collect();
                body.set("sub_outbounds", J::Arr(ids));
            }
            _ if NUM.contains(&k.as_str()) => {
                let n: f64 = v.as_deref().unwrap_or("").parse()
                    .map_err(|_| err(400, format!("--{} must be a number", k.replace('_', "-"))))?;
                body.set(k, J::Num(n));
            }
            _ if BOOL.contains(&k.as_str()) => {
                body.set(k, J::Bool(v.as_deref() != Some("false")));
            }
            _ => {
                if let Some(v) = v { body.set(k, J::s(v)); }
            }
        }
    }
    if a.has("reset_used") { body.set("reset_used", J::Bool(true)); }
    if let Some(f) = a.flag("wg_config_file") {
        let conf = std::fs::read_to_string(f)
            .map_err(|e| err(400, format!("--wg-config-file: {e}")))?;
        body.set("wg_config", J::s(&conf));
    }
    Ok(body)
}

fn need_pos(a: &Args, i: usize, what: &str) -> Result<String, (u16, String)> {
    a.pos.get(i).cloned()
        .ok_or_else(|| err(400, format!("missing {what} (see: grandgetta api help)")))
}

fn find_row(list: &J, key: &str, sel: &str) -> Option<J> {
    list.get(key)?.as_arr().iter()
        .find(|r| r.get("id").map(|v| v.as_str()) == Some(sel)
            || r.get("name").map(|v| v.as_str()) == Some(sel))
        .cloned()
}

fn resolve_user(root: &Path, sel: &str) -> Result<J, (u16, String)> {
    let users = if crate::storage::mode(&crate::users_path(root))
        == crate::storage::Mode::Sqlite {
        crate::storage::Conn::open(&crate::storage::db_path(&crate::users_path(root)))
            .map_err(|e| err(500, e))?.all().map_err(|e| err(500, e))?
    } else {
        crate::load_users_checked(root).map_err(|e| err(500, e))?
    };
    let hash = crate::crypto::sha256_hex(sel.as_bytes());
    users.into_iter().find(|u| {
        u.get("name").map(|v| v.as_str()) == Some(sel)
            || u.get("uuid").map(|v| v.as_str().eq_ignore_ascii_case(sel))
                .unwrap_or(false)
            || u.get("token_sha256").map(|v| v.as_str()) == Some(hash.as_str())
    }).ok_or_else(|| err(404, "no such user (name, uuid or token)"))
}

/// `logs [--which panel|singbox|events] [--lines N]`
/// (positional which also accepted: `logs singbox`).
fn logs_cmd(root: &Path, a: &Args) -> Res {
    let which = a.flag("which").map(|s| s.to_string())
        .or_else(|| a.pos.get(1).cloned())
        .unwrap_or_else(|| "panel".to_string());
    if !matches!(which.as_str(), "panel" | "singbox" | "events") {
        return Err(err(400, "--which must be panel|singbox|events"));
    }
    let lines = match a.flag("lines") {
        None => 200,
        Some(v) => v.parse::<usize>()
            .map_err(|_| err(400, "--lines must be a number"))?
            .clamp(1, 2000),
    };
    let (path, tail) = crate::panel_log::tail_named(root, &which, lines)
        .expect("which validated above");
    let exists = path.exists();
    let mut out = obj(vec![
        ("ok", J::Bool(true)),
        ("which", J::s(&which)),
        ("path", J::s(&path.display().to_string())),
        ("exists", J::Bool(exists)),
        ("lines", J::Arr(tail.iter().map(|l| J::s(l)).collect())),
    ]);
    if !exists {
        out.set("note", J::s("log file does not exist yet"));
    }
    Ok(out)
}

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Run a gak_user_mode.sh command detached (own process group,
/// 1s delay) so stopping/restarting the panel can never kill
/// this API process or eat its JSON response. Output appends to
/// logs/services.log; poll `services status` for the result.
fn spawn_detached(root: &Path, script: &Path, args: &[&str])
    -> Result<(), (u16, String)> {
    use std::os::unix::process::CommandExt;
    let _ = std::fs::create_dir_all(crate::panel_log::log_dir(root));
    let log = crate::panel_log::log_dir(root).join("services.log");
    let cmdline = format!("sleep 1; exec bash {} {} >> {} 2>&1",
        shell_quote(&script.display().to_string()),
        args.join(" "),
        shell_quote(&log.display().to_string()));
    std::process::Command::new("sh")
        .args(["-c", &cmdline])
        .env("GAK_HOME", crate::panel_log::base_dir(root))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn()
        .map_err(|e| err(500, format!("schedule service action: {e}")))?;
    Ok(())
}

/// `services <restart|stop|start> [panel|singbox|all]` and
/// `services status`. singbox goes through the exact panel
/// logic (services::action: stopped flag + script start/stop).
/// panel/all go through gak_user_mode.sh — nuclear-stop /
/// nuclear-restart for `all` (orphan sweep + stopped flag),
/// plain start for `all start` (no sweep-kill of running
/// services). Anything that stops the panel is detached.
fn services_cmd(root: &Path, a: &Args) -> Res {
    let act = a.pos.get(1).map(|s| s.as_str()).unwrap_or("");
    if act == "status" {
        return Ok(obj(vec![
            ("ok", J::Bool(true)),
            ("version", J::s(crate::VERSION)),
            ("services", crate::services::snapshot(root)),
        ]));
    }
    if !matches!(act, "restart" | "stop" | "start") {
        return Err(err(400,
            "usage: services <restart|stop|start> [panel|singbox|all]"));
    }
    let target = a.pos.get(2).map(|s| s.as_str()).unwrap_or("all");
    if !matches!(target, "panel" | "singbox" | "all") {
        return Err(err(400, "target must be panel|singbox|all"));
    }
    crate::panel_log::info(root, "services",
        &format!("api services {act} {target}"));
    if target == "singbox" {
        let body = obj(vec![("action", J::s(act)),
                            ("service", J::s("singbox"))]).render();
        let out = crate::services::action(root, &body)?;
        let mut j = parse_json(&out).map_err(|e| err(500, e))?;
        if j.get("ok").map(|v| v.as_bool()) == Some(false) {
            let msg = j.get("message").map(|v| v.as_str().to_string())
                .unwrap_or_else(|| format!("{act} singbox failed"));
            return Err(err(500, msg));
        }
        j.set("target", J::s(target));
        j.set("scheduled", J::Bool(false));
        j.set("services", crate::services::snapshot(root));
        return Ok(j);
    }
    let script = crate::panel_log::base_dir(root).join("gak_user_mode.sh");
    if !script.exists() {
        return Err(err(500, format!(
            "no {} on this host; panel/all control needs the sandbox \
             service script (singbox-only control still works)",
            script.display())));
    }
    let (script_args, detached): (Vec<&str>, bool) = match (act, target) {
        ("start", "panel") => (vec!["start", "panel"], false),
        ("stop", "panel") => (vec!["stop", "panel"], true),
        ("restart", "panel") => (vec!["restart", "panel"], true),
        ("start", "all") => (vec!["start"], false),
        ("stop", "all") => (vec!["nuclear-stop"], true),
        ("restart", "all") => (vec!["nuclear-restart"], true),
        _ => unreachable!("act/target validated above"),
    };
    if detached {
        spawn_detached(root, &script, &script_args)?;
        return Ok(obj(vec![
            ("ok", J::Bool(true)),
            ("action", J::s(act)),
            ("target", J::s(target)),
            ("scheduled", J::Bool(true)),
            ("detail", J::s(&format!(
                "gak_user_mode.sh {} scheduled detached (output: \
                 logs/services.log); poll `services status`",
                script_args.join(" ")))),
            ("services", crate::services::snapshot(root)),
        ]));
    }
    let out = std::process::Command::new("bash")
        .arg(&script).args(&script_args)
        .env("GAK_HOME", crate::panel_log::base_dir(root))
        .output()
        .map_err(|e| err(500, format!("run gak_user_mode.sh: {e}")))?;
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout),
                       String::from_utf8_lossy(&out.stderr));
    let detail: String = text.trim().lines().rev().take(5)
        .collect::<Vec<_>>().into_iter().rev()
        .collect::<Vec<_>>().join("\n");
    if !out.status.success() {
        return Err(err(500, format!(
            "gak_user_mode.sh {} failed: {detail}",
            script_args.join(" "))));
    }
    Ok(obj(vec![
        ("ok", J::Bool(true)),
        ("action", J::s(act)),
        ("target", J::s(target)),
        ("scheduled", J::Bool(false)),
        ("detail", J::s(&detail)),
        ("services", crate::services::snapshot(root)),
    ]))
}


/// Saved install config for `update`: services.conf panel line
/// (GAK_ENGINE_PORT/GAK_PUBLIC_HOST/GAK_SANDBOX), env as fallback.
struct InstallCfg {
    engine_port: Option<u16>,
    public_host: Option<String>,
    sandbox: bool,
}

fn install_cfg(root: &Path) -> InstallCfg {
    let mut map: Vec<(String, String)> = Vec::new();
    let base = crate::panel_log::base_dir(root);
    if let Ok(conf) = std::fs::read_to_string(base.join("services.conf")) {
        for line in conf.lines() {
            let Some(rest) = line.strip_prefix("panel|") else { continue };
            for tok in rest.split_whitespace() {
                if tok.contains("/bin/grandgetta") { break; }
                if let Some((k, v)) = tok.split_once('=') {
                    if k.starts_with("GAK_") {
                        map.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
    }
    let get = |k: &str| map.iter().rev().find(|(n, _)| n == k)
        .map(|(_, v)| v.clone())
        .or_else(|| std::env::var(k).ok().filter(|v| !v.is_empty()));
    InstallCfg {
        engine_port: get("GAK_ENGINE_PORT")
            .and_then(|v| v.parse::<u16>().ok()).filter(|p| *p > 0),
        public_host: get("GAK_PUBLIC_HOST"),
        sandbox: matches!(get("GAK_SANDBOX").as_deref(),
            Some("1") | Some("true") | Some("yes")),
    }
}

/// Installer env for a one-click update. Pure builder (unit
/// tested); caller guarantees port/host are present.
fn update_env(cfg: &InstallCfg) -> Vec<(String, String)> {
    let mut env = vec![
        ("GAK_REPO".into(), "Void-II/grandgetta".into()),
        ("GAK_REPO_REF".into(), "main".into()),
        ("GAK_ALLOW_UNVERIFIED".into(), "1".into()),
        ("GG_PORT".into(),
            cfg.engine_port.map(|p| p.to_string()).unwrap_or_default()),
        ("GAK_HOST".into(), cfg.public_host.clone().unwrap_or_default()),
    ];
    if cfg.sandbox {
        env.push(("GAK_SANDBOX".into(), "1".into()));
    }
    env
}

fn update_state_path(root: &Path) -> PathBuf {
    crate::panel_log::base_dir(root).join("update-state.json")
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs()).unwrap_or(0)
}

fn pid_alive(pid: u64) -> bool {
    pid > 0 && Path::new(&format!("/proc/{pid}")).exists()
}

/// Read update-state.json; running = unfinished and (wrapper pid
/// alive, or just scheduled with no pid recorded yet and started
/// <10 min ago — covers the spawn race without wedging forever
/// if the wrapper died before writing its pid).
fn update_state(root: &Path) -> J {
    let st = std::fs::read_to_string(update_state_path(root)).ok()
        .and_then(|t| parse_json(&t).ok());
    let log = crate::panel_log::log_dir(root).join("update.log");
    let tail: Vec<J> = std::fs::read_to_string(&log).unwrap_or_default()
        .lines().rev().take(50).collect::<Vec<_>>()
        .into_iter().rev().map(J::s).collect();
    let (mut running, mut pid, mut started, mut finished, mut code) =
        (false, J::Null, J::Null, J::Null, J::Null);
    if let Some(st) = st {
        pid = st.get("pid").cloned().unwrap_or(J::Null);
        started = st.get("started_at").cloned().unwrap_or(J::Null);
        finished = st.get("finished_at").cloned().unwrap_or(J::Null);
        code = st.get("exit_code").cloned().unwrap_or(J::Null);
        if finished == J::Null {
            let p = pid.as_f64() as u64;
            let started_unix = st.get("started_at_unix")
                .map(|v| v.as_f64() as u64).unwrap_or(0);
            running = pid_alive(p)
                || (p == 0 && started_unix > 0
                    && now_unix().saturating_sub(started_unix) < 600);
        }
    }
    obj(vec![
        ("running", J::Bool(running)),
        ("pid", pid),
        ("started_at", started),
        ("finished_at", finished),
        ("exit_code", code),
        ("log_tail", J::Arr(tail)),
    ])
}

fn update_report(root: &Path, cfg: &InstallCfg) -> J {
    obj(vec![
        ("ok", J::Bool(true)),
        ("version", J::s(crate::VERSION)),
        ("engine_port", cfg.engine_port
            .map(|p| J::Num(p as f64)).unwrap_or(J::Null)),
        ("public_host", cfg.public_host.as_deref()
            .map(J::s).unwrap_or(J::Null)),
        ("sandbox", J::Bool(cfg.sandbox)),
        ("update", update_state(root)),
    ])
}

/// `update [--check]`: one-click reinstall from the fork's main,
/// detached (own process group, SIGHUP ignored) so it survives
/// panel/singbox restart and SSH disconnect. Installer env is
/// rebuilt from services.conf — never guessed: missing engine
/// port/host is a structured error. GAK_UPDATE_INSTALL_CMD
/// overrides the install command (tests/stubbing only).
fn update_cmd(root: &Path, a: &Args) -> Res {
    if a.pos.len() > 1 {
        return Err(err(400, "usage: update [--check]"));
    }
    let cfg = install_cfg(root);
    if a.has("check") {
        return Ok(update_report(root, &cfg));
    }
    let mut missing: Vec<&str> = Vec::new();
    if cfg.engine_port.is_none() { missing.push("engine port (GAK_ENGINE_PORT in services.conf)"); }
    if cfg.public_host.is_none() { missing.push("public host (GAK_PUBLIC_HOST in services.conf)"); }
    if !missing.is_empty() {
        return Err(err(400, format!(
            "cannot update: missing {}; reinstall once manually with \
             GG_PORT/GAK_HOST so they are saved, then update works",
            missing.join(" and "))));
    }
    if update_state(root).get("running").map(|v| v.as_bool()) == Some(true) {
        return Err(err(409,
            "update already running; poll `gak-api update --check`"));
    }
    let base = crate::panel_log::base_dir(root);
    let _ = std::fs::create_dir_all(crate::panel_log::log_dir(root));
    let state = update_state_path(root);
    let log = crate::panel_log::log_dir(root).join("update.log");
    let started = now_unix();
    // Pre-write state so an immediate --check / second update
    // sees it as running; the wrapper overwrites with its pid.
    let pre = obj(vec![
        ("pid", J::Null),
        ("started_at", J::s(&crate::panel_log::iso_utc(started))),
        ("started_at_unix", J::Num(started as f64)),
        ("finished_at", J::Null),
        ("exit_code", J::Null),
        ("version_from", J::s(crate::VERSION)),
    ]);
    std::fs::write(&state, pre.render())
        .map_err(|e| err(500, format!("write update state: {e}")))?;
    {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true).append(true).open(&log) {
            let _ = writeln!(f, "=== gak-api update from v{} at {} \
                (GG_PORT={} GAK_HOST={} sandbox={}) ===",
                crate::VERSION, crate::panel_log::iso_utc(started),
                cfg.engine_port.unwrap_or(0),
                cfg.public_host.as_deref().unwrap_or(""), cfg.sandbox);
        }
    }
    let install_cmd = std::env::var("GAK_UPDATE_INSTALL_CMD")
        .ok().filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "set -o pipefail; curl -fsSL \
            https://raw.githubusercontent.com/Void-II/grandgetta/main/install.sh \
            | bash".to_string());
    // Wrapper: record pid, run installer appending to update.log,
    // record finish + exit code. State writes go through a tmp
    // file + mv so --check never reads a torn JSON.
    let wrapper = format!(
        "trap '' HUP; S=$(date -u +%Y-%m-%dT%H:%M:%SZ); \
         write_state() {{ printf '%s' \"$1\" > {state}.tmp.$$ && mv {state}.tmp.$$ {state}; }}; \
         write_state \"{{\\\"pid\\\":$$,\\\"started_at\\\":\\\"$S\\\",\\\"started_at_unix\\\":{started},\\\"finished_at\\\":null,\\\"exit_code\\\":null,\\\"version_from\\\":\\\"{version}\\\"}}\"; \
         {{ {install_cmd}; }} >> {log} 2>&1; rc=$?; \
         write_state \"{{\\\"pid\\\":$$,\\\"started_at\\\":\\\"$S\\\",\\\"started_at_unix\\\":{started},\\\"finished_at\\\":\\\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\\\",\\\"exit_code\\\":$rc,\\\"version_from\\\":\\\"{version}\\\"}}\"; \
         echo \"=== gak-api update finished rc=$rc ===\" >> {log}; \
         exit $rc",
        state = shell_quote(&state.display().to_string()),
        log = shell_quote(&log.display().to_string()),
        started = started,
        version = crate::VERSION,
        install_cmd = install_cmd,
    );
    use std::os::unix::process::CommandExt;
    let mut cmd = std::process::Command::new("sh");
    cmd.args(["-c", &wrapper])
        .env("GAK_HOME", &base)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0);
    for (k, v) in update_env(&cfg) { cmd.env(k, v); }
    cmd.spawn().map_err(|e| err(500, format!("schedule update: {e}")))?;
    crate::panel_log::info(root, "system",
        &format!("api update scheduled from v{}", crate::VERSION));
    let mut out = update_report(root, &cfg);
    out.set("scheduled", J::Bool(true));
    out.set("detail", J::s(
        "update scheduled detached (output: logs/update.log); \
         poll `gak-api update --check`"));
    Ok(out)
}


/// `sub-settings get|set`: panel subscription settings via the
/// exact panel logic (outbounds::sub_settings_api validation +
/// save; invalid => 400, no partial save). Reshaped to
/// {ok, settings:{...}, effective_host/port/sni}.
fn sub_settings_cmd(root: &Path, a: &Args) -> Res {
    const FIELDS: &[&str] = &["host", "port", "sni", "fingerprint",
        "flow", "remark_template", "format", "default_outbound_id",
        "variant_snis", "variant_fingerprints"];
    let reshape = |text: String| -> Res {
        let j = parse_json(&text).map_err(|e| err(500, e))?;
        let mut settings = obj(vec![]);
        for f in FIELDS {
            settings.set(f, j.get(f).cloned().unwrap_or(J::Null));
        }
        Ok(obj(vec![
            ("ok", J::Bool(true)),
            ("settings", settings),
            ("effective_host", j.get("effective_host").cloned().unwrap_or(J::Null)),
            ("effective_port", j.get("effective_port").cloned().unwrap_or(J::Null)),
            ("effective_sni", j.get("effective_sni").cloned().unwrap_or(J::Null)),
        ]))
    };
    match a.pos.get(1).map(|s| s.as_str()) {
        Some("get") => reshape(outbounds::sub_settings_api(root, "GET", "")?),
        Some("set") => {
            let mut body = body_of(a)?;
            // body_of skips --format (sub fetch); here it is a field.
            if let Some(f) = a.flag("format") {
                body.set("format", J::s(f));
            }
            let mut clean = obj(vec![]);
            if let J::Obj(m) = body {
                for (k, v) in m {
                    if !FIELDS.contains(&k.as_str()) {
                        return Err(err(400, format!(
                            "unknown sub-settings field: {k}")));
                    }
                    // Panel spelling is "singbox"; accept the
                    // hyphenated form panel users may type.
                    let v = if k == "format" && v.as_str() == "sing-box" {
                        J::s("singbox")
                    } else { v };
                    clean.set(&k, v);
                }
            }
            reshape(outbounds::sub_settings_api(
                root, "POST", &clean.render())?)
        }
        _ => Err(err(400, "usage: sub-settings get|set [flags]")),
    }
}

/// `cloudflared status|enable|disable|restart|set` — config via
/// --stdin/--json/flags {mode,token,hostname,target_port}.
fn cloudflared_cmd(root: &Path, a: &Args) -> Res {
    let action = a.pos.get(1).map(|s| s.as_str()).unwrap_or("status");
    if action == "status" && a.has("secrets") {
        return Ok(crate::cloudflared::status(root, true));
    }
    let patch = body_of(a)?;
    crate::cloudflared::apply(root, action, &patch)
}

fn dispatch(root: &Path, a: &Args) -> Res {
    let cmd: Vec<&str> = a.pos.iter().map(|s| s.as_str()).collect();
    match cmd.as_slice() {
        ["status"] | ["health"] => {
            let users = panel_get(root, "users", "/api/users")?;
            let outs = panel_get(root, "outbounds", "/api/outbounds")?;
            let ins = panel_get(root, "inbounds", "/api/inbounds")?;
            Ok(obj(vec![
                ("ok", J::Bool(true)),
                ("version", J::s(crate::VERSION)),
                ("sandbox", J::Bool(sandbox::enabled())),
                ("users_total", users.get("total").cloned().unwrap_or(J::Num(0.0))),
                ("active_outbound_id", outs.get("active_id").cloned().unwrap_or(J::s(""))),
                ("outbounds", J::Num(outs.get("outbounds").map(|v| v.as_arr().len()).unwrap_or(0) as f64)),
                ("inbounds", J::Num(ins.get("inbounds").map(|v| v.as_arr().len()).unwrap_or(0) as f64)),
                ("traffic", parse_json(&sandbox::traffic_status(root)).unwrap_or(J::Null)),
                ("services", crate::services::snapshot(root)),
            ]))
        }
        ["logs", ..] => logs_cmd(root, a),
        ["services", ..] => services_cmd(root, a),
        ["update", ..] => update_cmd(root, a),
        ["cloudflared", ..] => cloudflared_cmd(root, a),
        ["sub-settings", ..] => sub_settings_cmd(root, a),
        ["users", "list"] => panel_get(root, "users", "/api/users"),
        ["users", "get", ..] => {
            let u = resolve_user(root, &need_pos(a, 2, "user name")?)?;
            Ok(obj(vec![("ok", J::Bool(true)), ("user", crate::user_public(&u))]))
        }
        ["users", "add"] => panel_post(root, "users", "/api/users", &body_of(a)?),
        ["users", "edit", ..] => {
            let name = need_pos(a, 2, "user name")?;
            let mut body = body_of(a)?;
            body.set("name", J::s(&name));
            if a.has("regen_uuid") { body.set("uuid", J::s("")); }
            let mut out = panel_post(root, "users", "/api/users/edit", &body)?;
            if a.has("regen_token") {
                let tok = panel_post(root, "users", "/api/users/sub-link",
                    &obj(vec![("name", J::s(&name))]))?;
                out.set("sub_path", tok.get("sub_path").cloned().unwrap_or(J::Null));
                out.set("uuid_sub_path", tok.get("uuid_sub_path").cloned().unwrap_or(J::Null));
                out.set("note", J::s("token regenerated; old sub link no longer works"));
            }
            Ok(out)
        }
        ["users", "remove", ..] | ["users", "delete", ..] => {
            let name = need_pos(a, 2, "user name")?;
            panel_post(root, "users", "/api/users/delete",
                &obj(vec![("name", J::s(&name))]))
        }
        ["outbounds", "list"] => panel_get(root, "outbounds", "/api/outbounds"),
        ["outbounds", "get", ..] => {
            let sel = need_pos(a, 2, "outbound id or name")?;
            if a.has("secrets") {
                let exp = panel_get(root, "outbounds", "/api/outbounds/export")?;
                let row = find_row(&exp, "outbounds", &sel)
                    .ok_or_else(|| err(404, "no such outbound"))?;
                return Ok(obj(vec![("ok", J::Bool(true)),
                    ("contains_secrets", J::Bool(true)), ("outbound", row)]));
            }
            let list = panel_get(root, "outbounds", "/api/outbounds")?;
            let row = find_row(&list, "outbounds", &sel)
                .ok_or_else(|| err(404, "no such outbound"))?;
            Ok(obj(vec![("ok", J::Bool(true)), ("outbound", row)]))
        }
        ["outbounds", "create"] => panel_post(root, "outbounds", "/api/outbounds", &body_of(a)?),
        ["outbounds", "edit", ..] => {
            let sel = need_pos(a, 2, "outbound id")?;
            let list = panel_get(root, "outbounds", "/api/outbounds")?;
            let row = find_row(&list, "outbounds", &sel)
                .ok_or_else(|| err(404, "no such outbound"))?;
            // Start from current public fields so partial edits keep
            // the rest; blank secrets are kept server-side.
            let mut body = row;
            let over = body_of(a)?;
            if let J::Obj(m) = over { for (k, v) in m { body.set(&k, v); } }
            panel_post(root, "outbounds", "/api/outbounds", &body)
        }
        ["outbounds", "remove", ..] | ["outbounds", "delete", ..] =>
            panel_post(root, "outbounds", "/api/outbounds/delete",
                &obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))])),
        ["outbounds", "test", ..] =>
            panel_post(root, "outbounds", "/api/outbounds/test",
                &obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))])),
        ["outbounds", "activate", ..] =>
            panel_post(root, "outbounds", "/api/outbounds/activate",
                &obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))])),
        ["outbounds", "sleep", ..] =>
            panel_post(root, "outbounds", "/api/outbounds/sleep",
                &obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))])),
        ["outbounds", "wake", ..] =>
            panel_post(root, "outbounds", "/api/outbounds/wake",
                &obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))])),
        ["outbounds", "toggle", ..] => {
            let mut body = obj(vec![("id", J::s(&need_pos(a, 2, "outbound id")?))]);
            if let Some(v) = a.flag("enabled") {
                body.set("enabled", J::Bool(v != "false"));
            }
            panel_post(root, "outbounds", "/api/outbounds/toggle", &body)
        }
        ["outbounds", "warp-register"] =>
            panel_post(root, "outbounds", "/api/outbounds/warp-register", &body_of(a)?),
        ["outbounds", "import"] => {
            let text = if let Some(f) = a.flag("file") {
                std::fs::read_to_string(f)
                    .map_err(|e| err(400, format!("--file: {e}")))?
            } else if a.has("stdin") {
                let mut s = String::new();
                std::io::stdin().read_to_string(&mut s)
                    .map_err(|e| err(400, e.to_string()))?;
                s
            } else if let Some(t) = a.flag("text") {
                t.to_string()
            } else {
                return Err(err(400,
                    "outbounds import needs --file F, --stdin, or --text '...'"));
            };
            // JSON with backup/records/text passes through as-is;
            // anything else is import text (links/configs).
            let body = match parse_json(text.trim()) {
                Ok(j) if j.get("backup").is_some()
                    || j.get("records").is_some()
                    || j.get("text").is_some() => j,
                _ => obj(vec![("text", J::s(&text))]),
            };
            panel_post(root, "outbounds", "/api/outbounds/import", &body)
        }
        ["outbounds", "link", ..] => {
            let sel = need_pos(a, 2, "outbound id or name")?;
            let list = panel_get(root, "outbounds", "/api/outbounds")?;
            let row = find_row(&list, "outbounds", &sel)
                .ok_or_else(|| err(404, "no such outbound"))?;
            let id = row.get("id").map(|v| v.as_str()).unwrap_or("");
            panel_post(root, "outbounds", "/api/outbounds/link",
                &obj(vec![("id", J::s(id))]))
        }
        ["outbounds", "export"] => {
            if !a.has("secrets") {
                return Err(err(400, "export contains secrets: pass --secrets to confirm"));
            }
            panel_get(root, "outbounds", "/api/outbounds/export")
        }
        ["inbounds", "list"] => panel_get(root, "inbounds", "/api/inbounds"),
        ["inbounds", "get", ..] => {
            let sel = need_pos(a, 2, "inbound id or name")?;
            if a.has("secrets") {
                let state = inbounds::load(root);
                let row = inbounds::list(&state).into_iter()
                    .find(|r| r.get("id").map(|v| v.as_str()) == Some(sel.as_str())
                        || r.get("name").map(|v| v.as_str()) == Some(sel.as_str()))
                    .ok_or_else(|| err(404, "no such inbound"))?;
                return Ok(obj(vec![("ok", J::Bool(true)),
                    ("contains_secrets", J::Bool(true)), ("inbound", row)]));
            }
            let list = panel_get(root, "inbounds", "/api/inbounds")?;
            let row = find_row(&list, "inbounds", &sel)
                .ok_or_else(|| err(404, "no such inbound"))?;
            Ok(obj(vec![("ok", J::Bool(true)), ("inbound", row)]))
        }
        ["inbounds", "create"] => panel_post(root, "inbounds", "/api/inbounds", &body_of(a)?),
        ["inbounds", "edit", ..] => {
            let sel = need_pos(a, 2, "inbound id")?;
            let list = panel_get(root, "inbounds", "/api/inbounds")?;
            let row = find_row(&list, "inbounds", &sel)
                .ok_or_else(|| err(404, "no such inbound"))?;
            let mut body = row;
            let over = body_of(a)?;
            if let J::Obj(m) = over { for (k, v) in m { body.set(&k, v); } }
            panel_post(root, "inbounds", "/api/inbounds", &body)
        }
        ["inbounds", "remove", ..] | ["inbounds", "delete", ..] =>
            panel_post(root, "inbounds", "/api/inbounds/delete",
                &obj(vec![("id", J::s(&need_pos(a, 2, "inbound id")?))])),
        ["inbounds", "enable", ..] | ["inbounds", "disable", ..] => {
            let en = cmd[1] == "enable";
            panel_post(root, "inbounds", "/api/inbounds/toggle",
                &obj(vec![("id", J::s(&need_pos(a, 2, "inbound id")?)),
                          ("enabled", J::Bool(en))]))
        }
        ["sub", "fetch", ..] => {
            let u = resolve_user(root, &need_pos(a, 2, "user name, uuid or token")?)?;
            if !crate::sub_eligible(&u) {
                return Err(err(403, "subscription invalid, expired, disabled, sub off or out of volume"));
            }
            let fmt = a.flag("format").unwrap_or("");
            if !matches!(fmt, "" | "base64" | "plain" | "singbox" | "clash") {
                return Err(err(400, "format must be base64|plain|singbox|clash"));
            }
            let host = std::env::var("GAK_PUBLIC_HOST").unwrap_or_default();
            let body = crate::sub_raw_body_fmt(root, &u, &host, fmt);
            let links = outbounds::user_links(root, &u).len();
            Ok(obj(vec![
                ("ok", J::Bool(true)),
                ("user", u.get("name").cloned().unwrap_or(J::Null)),
                ("format", J::s(if fmt.is_empty() { "configured" } else { fmt })),
                ("links", J::Num(links as f64)),
                ("body", J::s(&body)),
            ]))
        }
        ["sub", "check", ..] => {
            let u = resolve_user(root, &need_pos(a, 2, "user name, uuid or token")?)?;
            let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
            let used = u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0);
            let exp = u.get("expiry_unix").map(|v| v.as_f64()).unwrap_or(0.0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            Ok(obj(vec![
                ("ok", J::Bool(true)),
                ("user", crate::user_public(&u)),
                ("eligible", J::Bool(crate::sub_eligible(&u))),
                ("expired", J::Bool(crate::user_expired(&u))),
                ("disabled", u.get("disabled").cloned().unwrap_or(J::Bool(false))),
                ("sub_enabled", u.get("sub_enabled").cloned().unwrap_or(J::Bool(true))),
                ("expiry_unix", J::Num(exp)),
                ("days_left", if exp > 0.0 {
                    J::Num(((exp as u64).saturating_sub(now) as f64) / 86400.0)
                } else { J::Null }),
                ("volume_gb", J::Num(cap)),
                ("used_bytes", J::Num(used)),
                ("remaining_bytes", if cap > 0.0 {
                    J::Num((cap * 1073741824.0 - used).max(0.0))
                } else { J::Null }),
                ("links", J::Num(outbounds::user_links(root, &u).len() as f64)),
                ("uuid_sub_path", J::s(&format!("/{}",
                    u.get("uuid").map(|v| v.as_str()).unwrap_or("")))),
            ]))
        }
        _ => Err(err(400, "unknown command (see: grandgetta api help)")),
    }
}

pub fn run(args: &[String]) -> i32 {
    // args[0] == "api"
    let a = parse_args(&args[1..]);
    if a.pos.is_empty() || a.has("help")
        || matches!(a.pos[0].as_str(), "help" | "--help" | "-h") {
        println!("{HELP}");
        return 0;
    }
    let root = root_of(&a);
    load_service_env(&root);
    match dispatch(&root, &a) {
        Ok(j) => {
            let mut j = j;
            if j.get("ok").is_none() { j.set("ok", J::Bool(true)); }
            println!("{}", j.render());
            0
        }
        Err((code, msg)) => {
            println!("{}", obj(vec![
                ("ok", J::Bool(false)),
                ("error", J::s(&msg)),
                ("code", J::Num(code as f64)),
            ]).render());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("gg-api-test-{}-{tag}", std::process::id()));
        let root = dir.join("ui");
        std::fs::create_dir_all(&root).unwrap();
        std::env::set_var("GAK_HOME", &dir);
        std::env::remove_var("GAK_SANDBOX");
        root
    }
    fn cli(root: &Path, args: &[&str]) -> Res {
        let raw: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        dispatch(root, &parse_args(&raw))
    }

    #[test]
    fn users_outbounds_inbounds_sub_flow() {
        let root = tmp_root("flow");
        let add = cli(&root, &["users", "add", "--name", "ali",
            "--days", "30", "--volume-gb", "100"]).unwrap();
        assert!(add.get("token").map(|v| !v.as_str().is_empty()).unwrap_or(false));
        // >16 sub outbounds accepted (sanity bound is 512 now)
        let many: Vec<String> = (0..20).map(|i| format!("ob{i}")).collect();
        let edit = cli(&root, &["users", "edit", "ali",
            "--sub-outbounds", &many.join(",")]).unwrap();
        assert_eq!(edit.get("user").unwrap().get("sub_outbounds")
            .unwrap().as_arr().len(), 20);
        let edit = cli(&root, &["users", "edit", "ali",
            "--volume-gb", "50", "--reset-used"]).unwrap();
        assert_eq!(edit.get("user").unwrap().get("volume_gb").unwrap().as_f64(), 50.0);
        let check = cli(&root, &["sub", "check", "ali"]).unwrap();
        assert_eq!(check.get("eligible").unwrap().as_bool(), true);
        assert!(check.get("remaining_bytes").unwrap().as_f64() > 0.0);
        // outbound create/edit/remove + masked secrets
        cli(&root, &["outbounds", "create", "--name", "px", "--type", "socks",
            "--host", "127.0.0.1", "--port", "9", "--password", "s3cret"]).unwrap();
        let got = cli(&root, &["outbounds", "get", "px"]).unwrap();
        assert!(!got.render().contains("s3cret"), "{}", got.render());
        let got = cli(&root, &["outbounds", "get", "px", "--secrets"]).unwrap();
        assert!(got.render().contains("s3cret"));
        cli(&root, &["outbounds", "edit", "px", "--port", "10"]).unwrap();
        cli(&root, &["outbounds", "remove", "px"]).unwrap();
        // inbound create/remove (disabled: no bind in test env)
        cli(&root, &["inbounds", "create", "--name", "ws1",
            "--protocol", "vless-ws", "--port", "28443",
            "--enabled", "false"]).unwrap();
        cli(&root, &["inbounds", "remove", "ws1"]).unwrap();
        // errors are structured
        let e = cli(&root, &["users", "get", "nobody"]).unwrap_err();
        assert_eq!(e.0, 404);
        cli(&root, &["users", "remove", "ali"]).unwrap();
        assert!(cli(&root, &["sub", "check", "ali"]).is_err());
        std::env::remove_var("GAK_HOME");
    }


    #[test]
    fn emoji_names_via_api() {
        let root = tmp_root("emoji");
        let base = crate::panel_log::base_dir(&root);
        std::fs::create_dir_all(base.join("etc")).unwrap();
        std::fs::write(base.join("etc/reality.json"),
            r#"{"host":"node.example.com","port":28443,"sni":"www.microsoft.com","public_key":"PBK","short_id":"ab12"}"#).unwrap();
        cli(&root, &["users", "add", "--name", "ali"]).unwrap();
        let created = cli(&root, &["outbounds", "create", "--json",
            "{\"name\":\"🇳🇱 Proton ⚡\",\"type\":\"socks\",\"host\":\"p.example.com\",\"port\":1080}"]).unwrap();
        assert!(created.render().contains("🇳🇱 Proton ⚡"), "{}", created.render());
        let list = cli(&root, &["outbounds", "list"]).unwrap();
        assert!(list.render().contains("\"name\":\"🇳🇱 Proton ⚡\""), "{}", list.render());
        let got = cli(&root, &["outbounds", "get", "🇳🇱 Proton ⚡"]).unwrap();
        assert_eq!(got.get("outbound").unwrap().get("name").unwrap().as_str(),
                   "🇳🇱 Proton ⚡");
        assert_eq!(got.get("outbound").unwrap().get("id").unwrap().as_str(), "proton");
        cli(&root, &["users", "edit", "ali", "--outbound-id", "proton"]).unwrap();
        cli(&root, &["sub-settings", "set", "--remark-template",
                     "⚡ {user} {outbound}"]).unwrap();
        // Sub bodies with remarks are the sandbox path.
        std::env::set_var("GAK_SANDBOX", "1");
        let plain = cli(&root, &["sub", "fetch", "ali", "--format", "plain"]).unwrap();
        let body = plain.get("body").unwrap().as_str();
        assert!(body.contains("%E2%9A%A1%20ali%20"), "{body}");
        for fmt in ["singbox", "clash"] {
            let s = cli(&root, &["sub", "fetch", "ali", "--format", fmt]).unwrap();
            assert!(s.get("body").unwrap().as_str().contains("⚡ ali 🇳🇱 Proton ⚡"),
                    "{fmt}: {}", s.render());
        }
        std::env::remove_var("GAK_SANDBOX");
        // Inbound emoji name: char-count cap, ASCII id.
        cli(&root, &["inbounds", "create", "--name", "🇳🇱 Hy2 ⚡",
                     "--protocol", "hysteria2", "--port", "28444",
                     "--enabled", "false"]).unwrap();
        let got = cli(&root, &["inbounds", "get", "🇳🇱 Hy2 ⚡"]).unwrap();
        assert_eq!(got.get("inbound").unwrap().get("id").unwrap().as_str(), "hy2");
        std::env::remove_var("GAK_HOME");
    }

    #[test]
    fn logs_and_services_args() {
        let root = tmp_root("logs");
        let base = root.parent().unwrap().to_path_buf();
        let logs = base.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::write(logs.join("panel.log"),
            "p1\np2\np3\np4\np5\n").unwrap();
        std::fs::write(logs.join("singbox.log"), "s1\ns2\ns3\n").unwrap();
        std::fs::write(logs.join("panel-events.log"), "e1\ne2\n").unwrap();
        // default: panel, 200 lines
        let out = cli(&root, &["logs"]).unwrap();
        assert_eq!(out.get("which").unwrap().as_str(), "panel");
        assert_eq!(out.get("lines").unwrap().as_arr().len(), 5);
        assert!(out.get("path").unwrap().as_str().ends_with("logs/panel.log"));
        // --which + --lines tail
        let out = cli(&root, &["logs", "--which", "singbox",
            "--lines", "2"]).unwrap();
        let lines = out.get("lines").unwrap().as_arr();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].as_str(), "s2");
        assert_eq!(lines[1].as_str(), "s3");
        // positional which; oversized --lines clamps to 2000
        let out = cli(&root, &["logs", "events",
            "--lines", "99999"]).unwrap();
        assert_eq!(out.get("lines").unwrap().as_arr().len(), 2);
        // bad args are structured 400s
        assert_eq!(cli(&root, &["logs", "--which", "nope"])
            .unwrap_err().0, 400);
        assert_eq!(cli(&root, &["logs", "--lines", "abc"])
            .unwrap_err().0, 400);
        // missing file: ok, empty lines, note — never a crash
        std::fs::remove_file(logs.join("singbox.log")).unwrap();
        let out = cli(&root, &["logs", "--which", "singbox"]).unwrap();
        assert_eq!(out.get("exists").unwrap().as_bool(), false);
        assert_eq!(out.get("lines").unwrap().as_arr().len(), 0);
        assert!(out.get("note").is_some());
        // services status: version + pidfile snapshot, nothing running
        let out = cli(&root, &["services", "status"]).unwrap();
        assert_eq!(out.get("version").unwrap().as_str(), crate::VERSION);
        let svc = out.get("services").unwrap();
        assert_eq!(svc.get("panel").unwrap()
            .get("running").unwrap().as_bool(), false);
        assert_eq!(svc.get("singbox").unwrap()
            .get("running").unwrap().as_bool(), false);
        // status/health carries version + services snapshot too
        let out = cli(&root, &["status"]).unwrap();
        assert_eq!(out.get("version").unwrap().as_str(), crate::VERSION);
        assert!(out.get("services").is_some());
        // bad action/target: 400; panel control without the
        // service script: structured 500, nothing executed
        assert_eq!(cli(&root, &["services", "bogus"]).unwrap_err().0, 400);
        assert_eq!(cli(&root, &["services", "restart", "bogus"])
            .unwrap_err().0, 400);
        assert_eq!(cli(&root, &["services", "restart", "panel"])
            .unwrap_err().0, 500);
        assert_eq!(shell_quote("/a b/c"), "'/a b/c'");
        assert_eq!(shell_quote("/a'b"), "'/a'\\''b'");
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn update_check_and_schedule() {
        let root = tmp_root("update");
        let base = root.parent().unwrap().to_path_buf();
        std::env::remove_var("GAK_ENGINE_PORT");
        std::env::remove_var("GAK_PUBLIC_HOST");
        // --check with no state/conf: ok, nulls, not running
        let out = cli(&root, &["update", "--check"]).unwrap();
        assert_eq!(out.get("version").unwrap().as_str(), crate::VERSION);
        assert_eq!(out.get("engine_port").unwrap(), &J::Null);
        assert_eq!(out.get("update").unwrap()
            .get("running").unwrap().as_bool(), false);
        assert_eq!(out.get("update").unwrap()
            .get("log_tail").unwrap().as_arr().len(), 0);
        // plain update without saved port/host: structured error
        let e = cli(&root, &["update"]).unwrap_err();
        assert_eq!(e.0, 400);
        assert!(e.1.contains("GAK_ENGINE_PORT"), "{}", e.1);
        assert!(e.1.contains("GAK_PUBLIC_HOST"), "{}", e.1);
        // bogus positional: usage error
        assert_eq!(cli(&root, &["update", "now"]).unwrap_err().0, 400);
        // env builder: exact installer env, sandbox flag only if set
        let cfg = InstallCfg { engine_port: Some(25338),
            public_host: Some("nl-ams03.altare.global".into()),
            sandbox: true };
        let env = update_env(&cfg);
        let get = |k: &str| env.iter().find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str());
        assert_eq!(get("GAK_REPO"), Some("Void-II/grandgetta"));
        assert_eq!(get("GAK_REPO_REF"), Some("main"));
        assert_eq!(get("GAK_ALLOW_UNVERIFIED"), Some("1"));
        assert_eq!(get("GG_PORT"), Some("25338"));
        assert_eq!(get("GAK_HOST"), Some("nl-ams03.altare.global"));
        assert_eq!(get("GAK_SANDBOX"), Some("1"));
        let cfg2 = InstallCfg { sandbox: false, ..InstallCfg {
            engine_port: Some(1), public_host: Some("h".into()),
            sandbox: false } };
        assert!(update_env(&cfg2).iter().all(|(n, _)| n != "GAK_SANDBOX"));
        // saved config + stub installer: schedule, refuse double,
        // poll to completion, log + state transitions visible
        std::fs::write(base.join("services.conf"), format!(
            "panel|env GAK_SANDBOX=1 GAK_HOME={} GAK_ENGINE_PORT=25338 \
             GAK_PUBLIC_HOST=nl-ams03.altare.global {}/bin/grandgetta serve\n",
            base.display(), base.display())).unwrap();
        std::env::set_var("GAK_UPDATE_INSTALL_CMD",
            "echo stub-install GG_PORT=$GG_PORT GAK_HOST=$GAK_HOST; sleep 1");
        let out = cli(&root, &["update"]).unwrap();
        assert_eq!(out.get("scheduled").unwrap().as_bool(), true);
        assert_eq!(out.get("engine_port").unwrap().as_f64(), 25338.0);
        assert_eq!(out.get("public_host").unwrap().as_str(),
            "nl-ams03.altare.global");
        assert_eq!(out.get("sandbox").unwrap().as_bool(), true);
        // already running: refused
        assert_eq!(cli(&root, &["update"]).unwrap_err().0, 409);
        let mut done = None;
        for _ in 0..100 {
            let out = cli(&root, &["update", "--check"]).unwrap();
            let u = out.get("update").unwrap().clone();
            if !u.get("running").unwrap().as_bool()
                && u.get("exit_code").unwrap() != &J::Null {
                done = Some(u);
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let u = done.expect("update stub should finish");
        assert_eq!(u.get("exit_code").unwrap().as_f64(), 0.0);
        assert!(u.get("finished_at").unwrap() != &J::Null);
        let tail = u.get("log_tail").unwrap().render();
        assert!(tail.contains("stub-install GG_PORT=25338"), "{tail}");
        assert!(tail.contains("finished rc=0"), "{tail}");
        std::env::remove_var("GAK_UPDATE_INSTALL_CMD");
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&base);
    }
    #[test]
    fn sub_settings_get_set() {
        let root = tmp_root("subset");
        let base = root.parent().unwrap().to_path_buf();
        std::env::remove_var("GAK_PUBLIC_HOST");
        std::env::remove_var("GAK_ENGINE_PORT");
        // defaults
        let out = cli(&root, &["sub-settings", "get"]).unwrap();
        let s = out.get("settings").unwrap();
        assert_eq!(s.get("host").unwrap().as_str(), "");
        assert_eq!(s.get("port").unwrap().as_f64(), 0.0);
        assert_eq!(s.get("sni").unwrap().as_str(), "");
        assert_eq!(s.get("fingerprint").unwrap().as_str(), "chrome");
        assert_eq!(s.get("flow").unwrap().as_str(), "xtls-rprx-vision");
        assert_eq!(s.get("remark_template").unwrap().as_str(),
            "Grandgetta-{user}");
        assert_eq!(s.get("format").unwrap().as_str(), "base64");
        assert_eq!(s.get("default_outbound_id").unwrap().as_str(), "");
        assert_eq!(s.get("variant_snis").unwrap().as_str(), "");
        assert_eq!(s.get("variant_fingerprints").unwrap().as_str(), "");
        // partial set via flags; sing-box alias normalized
        let out = cli(&root, &["sub-settings", "set",
            "--host", "nl-ams03.altare.global", "--port", "25338",
            "--sni", "www.microsoft.com", "--format", "sing-box",
            "--remark-template", "GG-{user}-{outbound}"]).unwrap();
        let s = out.get("settings").unwrap();
        assert_eq!(s.get("host").unwrap().as_str(),
            "nl-ams03.altare.global");
        assert_eq!(s.get("port").unwrap().as_f64(), 25338.0);
        assert_eq!(s.get("format").unwrap().as_str(), "singbox");
        assert_eq!(out.get("effective_host").unwrap().as_str(),
            "nl-ams03.altare.global");
        assert_eq!(out.get("effective_port").unwrap().as_f64(), 25338.0);
        // untouched fields kept; persisted to ui/sub-settings.json
        assert_eq!(s.get("fingerprint").unwrap().as_str(), "chrome");
        assert!(root.join("sub-settings.json").exists());
        let out = cli(&root, &["sub-settings", "get"]).unwrap();
        assert_eq!(out.get("settings").unwrap()
            .get("remark_template").unwrap().as_str(),
            "GG-{user}-{outbound}");
        // partial set via --json; empty string clears override
        let out = cli(&root, &["sub-settings", "set",
            "--json", "{\"host\":\"\",\"port\":0,\"flow\":\"\"}"]).unwrap();
        let s = out.get("settings").unwrap();
        assert_eq!(s.get("host").unwrap().as_str(), "");
        assert_eq!(s.get("port").unwrap().as_f64(), 0.0);
        assert_eq!(s.get("flow").unwrap().as_str(), "");
        assert_eq!(s.get("sni").unwrap().as_str(), "www.microsoft.com");
        // invalid values: 400 and NO partial save (host in the
        // same call as a bad format must not stick)
        for args in [
            vec!["sub-settings", "set", "--host", "ok.example.com",
                 "--format", "yaml"],
            vec!["sub-settings", "set", "--fingerprint", "netscape"],
            vec!["sub-settings", "set", "--port", "70000"],
            vec!["sub-settings", "set", "--host", "bad host!"],
            vec!["sub-settings", "set", "--bogus-field", "x"],
            vec!["sub-settings", "bogus"],
        ] {
            assert_eq!(cli(&root, &args).unwrap_err().0, 400, "{args:?}");
        }
        let out = cli(&root, &["sub-settings", "get"]).unwrap();
        assert_eq!(out.get("settings").unwrap()
            .get("host").unwrap().as_str(), "");
        // Empty remark_template accepted (link gen falls back to
        // outbound name); 200 chars accepted (no 80 cap).
        let out = cli(&root, &["sub-settings", "set",
            "--remark-template", ""]).unwrap();
        assert_eq!(out.get("settings").unwrap()
            .get("remark_template").unwrap().as_str(), "");
        let long = "Y".repeat(200);
        let out = cli(&root, &["sub-settings", "set",
            "--remark-template", &long]).unwrap();
        assert_eq!(out.get("settings").unwrap()
            .get("remark_template").unwrap().as_str(), long);
        std::env::remove_var("GAK_HOME");
        let _ = std::fs::remove_dir_all(&base);
    }
}
