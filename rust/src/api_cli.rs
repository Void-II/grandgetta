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
outbounds create --name N --type direct|socks|http|warp|tor|psiphon|firefox|wireguard
          [--host H --port P] [--username U --password PW]
          [--region DE] [--wg-config-file F | --wg-config '<conf>']
          [--sleep-after-minutes M] [--enabled true|false]
outbounds edit <id> [same flags as create; blank secrets are kept]
outbounds remove <id> | test <id> | activate <id>
outbounds toggle <id> [--enabled true|false] | sleep <id> | wake <id>
outbounds warp-register [--name N]
outbounds export --secrets        (backup JSON incl. secrets)
inbounds list
inbounds get <id|name> [--secrets]
inbounds create --name N --protocol vless-reality|vless-ws|vless-grpc|trojan|shadowsocks|anytls|hysteria2|tuic
          --port P [--sni H] [--path /ws] [--service-name S]
          [--enabled true|false] [--in-sub true|false]
inbounds edit <id> [--name N] [--port P] [--sni H] [...]
inbounds remove <id> | enable <id> | disable <id>
sub fetch <name|uuid|token> [--format base64|plain|singbox|clash]
sub check <name|uuid|token>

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
                | "regen-uuid" | "regen-token" | "disabled" | "help") {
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
        "port", "sleep_after_minutes"];
    const BOOL: &[&str] = &["sub_enabled", "enabled", "in_sub"];
    for (k, v) in &a.flags {
        match k.as_str() {
            "root" | "json" | "stdin" | "secrets" | "format"
            | "wg_config_file" | "reset_used" | "regen_uuid"
            | "regen_token" | "help" => {}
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
            ]))
        }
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
}
