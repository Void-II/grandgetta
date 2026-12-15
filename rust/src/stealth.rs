//! Stealth transport (Windscribe-style): WireGuard UDP wrapped in a
//! WebSocket over TLS on TCP/443 (WStunnel), so on networks that block
//! or throttle UDP / WireGuard it looks like ordinary HTTPS traffic.
//!
//! Optional module, OFF by default (`proto_stealth` toggle /
//! `GAK_PROTO_STEALTH=1`). The wstunnel binary is external and not
//! bundled, so the core stays small; this module only generates the
//! exact server/client commands, a systemd unit and the WireGuard
//! endpoint the client must use. It never runs anything by itself.
//!
//! Flow:  WG client -> 127.0.0.1:<local_port> (wstunnel client)
//!        -> wss://<domain>:443 (TLS + WebSocket, TCP)
//!        -> wstunnel server -> 127.0.0.1:<wg_port> (WireGuard inbound)
//!
//! Honest limits: needs a domain + a TLS certificate for it (or a
//! reverse proxy in front), adds TCP head-of-line blocking (slower
//! than native WireGuard), and the server still sees the client IP.

#[derive(Clone, Debug, PartialEq)]
pub struct StealthCfg {
    pub domain: String,
    pub port: u16,       // public TCP port, 443 by default
    pub path: String,    // WebSocket upgrade path prefix
    pub wg_port: u16,    // local WireGuard UDP port on the server
    pub local_port: u16, // local UDP port the WG client points at
}

impl Default for StealthCfg {
    fn default() -> Self {
        StealthCfg { domain: String::new(), port: 443, path: "/stealth".into(),
                     wg_port: 51820, local_port: 51821 }
    }
}

fn valid_domain(d: &str) -> bool {
    !d.is_empty() && d.len() <= 253 && d.contains('.')
        && !d.starts_with(['.', '-']) && !d.ends_with(['.', '-'])
        && d.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
}
fn valid_path(p: &str) -> bool {
    p.starts_with('/') && p.len() <= 128
        && p.chars().all(|c| c.is_ascii_alphanumeric() || "/-._~".contains(c))
}

impl StealthCfg {
    pub fn validate(&self) -> Result<(), String> {
        if !valid_domain(&self.domain) {
            return Err("stealth needs a domain (e.g. --domain vpn.example.com): \
                        TLS on 443 is what makes it look like HTTPS".into());
        }
        if self.port == 0 || self.wg_port == 0 || self.local_port == 0 {
            return Err("stealth ports must be 1-65535".into());
        }
        if !valid_path(&self.path) {
            return Err("stealth path must start with / and use letters, digits, / - . _ ~".into());
        }
        Ok(())
    }
    /// Server side. `--restrict-to` pins forwarding to the local
    /// WireGuard port only, so the tunnel can never be abused as an
    /// open relay to arbitrary hosts.
    pub fn server_command(&self) -> String {
        // wstunnel >= 10 server flag is --restrict-http-upgrade-path-prefix
        // (the client keeps --http-upgrade-path-prefix); verified against
        // wstunnel 11.1.0 on a real server 2026-12-15.
        format!("wstunnel server --restrict-to 127.0.0.1:{} \
                 --restrict-http-upgrade-path-prefix {} \
                 --tls-certificate /etc/grandgetta/stealth.crt \
                 --tls-private-key /etc/grandgetta/stealth.key \
                 wss://0.0.0.0:{}",
                self.wg_port, self.path.trim_start_matches('/'), self.port)
    }
    /// Client side: exposes the remote WireGuard UDP port locally.
    /// `timeout_sec=0` keeps the UDP mapping alive for the session.
    /// `--tls-verify-certificate`: wstunnel does NOT verify by default,
    /// so without it any self-signed cert is accepted (MITM-able at the
    /// transport layer; WireGuard stays encrypted, but verify anyway —
    /// Stealth already requires a real domain + certificate).
    pub fn client_command(&self) -> String {
        format!("wstunnel client -L 'udp://{}:127.0.0.1:{}?timeout_sec=0' \
                 --http-upgrade-path-prefix {} --tls-verify-certificate \
                 wss://{}:{}",
                self.local_port, self.wg_port,
                self.path.trim_start_matches('/'), self.domain, self.port)
    }
    /// What the WireGuard client config must use as Endpoint.
    pub fn wg_endpoint(&self) -> String { format!("127.0.0.1:{}", self.local_port) }
    pub fn systemd_unit(&self) -> String {
        format!("[Unit]\nDescription=Grandgetta Stealth (WireGuard over WSS/443)\n\
                 After=network.target\n\n[Service]\nExecStart={}\n\
                 Restart=on-failure\nRestartSec=3\nNoNewPrivileges=true\n\
                 ProtectSystem=strict\nReadOnlyPaths=/etc/grandgetta\n\n\
                 [Install]\nWantedBy=multi-user.target\n", self.server_command())
    }
    pub fn json(&self) -> String {
        // domain/path are validated to a safe charset, no escaping needed.
        format!("{{\"ok\":true,\"stealth\":{{\"transport\":\"wstunnel-wss\",\
                 \"domain\":\"{}\",\"port\":{},\"path\":\"{}\",\"wg_port\":{},\
                 \"local_port\":{},\"wg_endpoint\":\"{}\",\
                 \"server_command\":\"{}\",\"client_command\":\"{}\",\
                 \"needs\":[\"domain\",\"tls_certificate\",\"wstunnel binary (external, not bundled)\"],\
                 \"note\":\"TCP head-of-line blocking: slower than native WireGuard; \
                 use only where UDP/WireGuard is blocked\"}}}}",
                self.domain, self.port, self.path, self.wg_port, self.local_port,
                self.wg_endpoint(),
                self.server_command().replace('"', "\\\""),
                self.client_command().replace('"', "\\\""))
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn env_or(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.to_string()) }

/// `grandgetta stealth [--domain D] [--port 443] [--path /stealth]
///                     [--wg-port 51820] [--local-port 51821]
///                     [--json | --systemd | --client]`
/// Defaults come from GAK_STEALTH_DOMAIN / GAK_DOMAIN, GAK_STEALTH_PORT,
/// GAK_STEALTH_PATH, GAK_WG_PORT, GAK_STEALTH_LOCAL_PORT.
pub fn run(args: &[String]) -> i32 {
    let mut cfg = StealthCfg {
        domain: env_or("GAK_STEALTH_DOMAIN", &env_or("GAK_DOMAIN", "")),
        port: env_or("GAK_STEALTH_PORT", "443").parse().unwrap_or(443),
        path: env_or("GAK_STEALTH_PATH", "/stealth"),
        wg_port: env_or("GAK_WG_PORT", "51820").parse().unwrap_or(51820),
        local_port: env_or("GAK_STEALTH_LOCAL_PORT", "51821").parse().unwrap_or(51821),
    };
    if let Some(v) = arg(args, "--domain") { cfg.domain = v.to_string(); }
    if let Some(v) = arg(args, "--path") { cfg.path = v.to_string(); }
    for (name, slot) in [("--port", &mut cfg.port), ("--wg-port", &mut cfg.wg_port),
                         ("--local-port", &mut cfg.local_port)] {
        if let Some(v) = arg(args, name) {
            match v.parse::<u16>() {
                Ok(p) if p > 0 => *slot = p,
                _ => { eprintln!("usage: grandgetta stealth {name} <1-65535>"); return 2; }
            }
        }
    }
    if let Err(e) = cfg.validate() { eprintln!("error: {e}"); return 2; }
    if args.iter().any(|a| a == "--systemd") { print!("{}", cfg.systemd_unit()); }
    else if args.iter().any(|a| a == "--client") {
        println!("{}\n# WireGuard Endpoint = {}", cfg.client_command(), cfg.wg_endpoint());
    } else if args.iter().any(|a| a == "--json") { println!("{}", cfg.json()); }
    else {
        println!("# Stealth: WireGuard over WSS (TCP/{}) — optional, off by default", cfg.port);
        println!("# server:\n{}", cfg.server_command());
        println!("# client:\n{}", cfg.client_command());
        println!("# WireGuard Endpoint = {}", cfg.wg_endpoint());
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cfg() -> StealthCfg {
        StealthCfg { domain: "vpn.example.com".into(), ..Default::default() }
    }
    #[test] fn defaults_are_443_and_off_path() {
        let c = cfg();
        assert_eq!(c.port, 443);
        assert!(c.server_command().contains("wss://0.0.0.0:443"));
        assert!(c.client_command().contains("wss://vpn.example.com:443"));
    }
    #[test] fn server_is_pinned_to_local_wireguard() {
        // Never an open relay: forwarding restricted to 127.0.0.1:wg_port.
        assert!(cfg().server_command().contains("--restrict-to 127.0.0.1:51820"));
        // wstunnel >= 10 server flag (verified live vs 11.1.0); the old
        // --http-upgrade-path-prefix is client-only and errors on server.
        assert!(cfg().server_command()
            .contains("--restrict-http-upgrade-path-prefix stealth"));
    }
    #[test] fn client_maps_udp_and_endpoint_is_local() {
        let c = cfg();
        assert!(c.client_command().contains("udp://51821:127.0.0.1:51820"));
        assert!(c.client_command().contains("--tls-verify-certificate"));
        assert_eq!(c.wg_endpoint(), "127.0.0.1:51821");
    }
    #[test] fn domain_and_path_are_validated() {
        assert!(StealthCfg::default().validate().is_err()); // no domain
        let mut c = cfg(); c.domain = "bad;rm -rf".into();
        assert!(c.validate().is_err());
        let mut c = cfg(); c.path = "/x$(reboot)".into();
        assert!(c.validate().is_err());
        let mut c = cfg(); c.port = 0;
        assert!(c.validate().is_err());
    }
    #[test] fn json_and_unit_shape() {
        let c = cfg();
        assert!(c.json().contains("\"transport\":\"wstunnel-wss\""));
        assert!(c.systemd_unit().contains("ExecStart=wstunnel server"));
    }
}
