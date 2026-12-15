//! IPv6-over-tunnel for IPv4-only nodes: the mirror of
//! `ipv4tunnel`. Give tunnel users working IPv6 internet when the
//! server itself has no IPv6 address (Gak's order, 2026-12-15:
//! «برعکسشم باشه v4 را v6 کنه تو تنظیمات اضافه کن»).
//!
//! Optional module, OFF by default (`ipv6_tunnel` toggle /
//! `GAK_IPV6_TUNNEL=1`). Like Stealth/ipv4-tunnel it only GENERATES
//! the exact setup (script, configs, systemd unit, client snippet);
//! it never runs anything by itself, so it is safe to inspect first.
//!
//! Engine choice:
//!   * `auto` / `warp` (default, for truly IPv4-only nodes):
//!     Cloudflare WARP as the IPv6 outbound. A wgcf WireGuard profile
//!     connects over the node's native IPv4 to a WARP IPv4 endpoint;
//!     only tunnel clients' IPv6 traffic is policy-routed into it
//!     (table 667, fail-closed) and masqueraded to the WARP address.
//!     IPv4 destinations stay on the node's native IPv4. No account
//!     or routed prefix needed, works behind NAT (UDP out only).
//!   * `broker` (6in4, e.g. Hurricane Electric TunnelBroker): for
//!     owners who already have a tunnel account and want a real
//!     routed prefix / own IPv6 addresses. Needs a PUBLIC IPv4 on
//!     the node and IP protocol 41 passing (no NAT, some providers
//!     block it); the generated script refuses without a global
//!     IPv4 on the egress interface and warns if the broker side
//!     does not answer. Client ULA is NAT66-masqueraded to
//!     `<routed-prefix>::1` on the sit interface.
//!   * Not offered: 6to4 (2002::/16, relays effectively dead) and
//!     Teredo (dead, UDP/NAT games) — they would blackhole traffic.
//!
//! WireGuard clients get a private IPv4 (10.66.67.0/24) AND a ULA
//! IPv6 (fd66:67::/64) — deliberately different from ipv4-tunnel's
//! 10.66.66.0/24 + fd66:66::/64, table 667 vs 666, gak-warp6 vs
//! gak-warp — so both modules can run on one node without clashing.
//! A local Unbound answers only tunnel clients and forwards over
//! DoT via the node's native IPv4 (real A/AAAA, no synthesis).
//!
//! Honest limits: WARP exit IP/country is Cloudflare's choice and
//! some destinations block WARP ranges; wgcf is an unofficial client
//! (usque/MASQUE is the alternative if WireGuard UDP is blocked).
//! Broker mode exposes the node's public IPv4 as the tunnel endpoint
//! and dies if the provider filters protocol 41. Needs root on the
//! node: impossible on shared hosting / no-root.

#[derive(Clone, Debug, PartialEq)]
pub struct Ipv6TunnelCfg {
    pub engine: String,        // auto (= warp) | warp | broker
    pub broker_server: String, // 6in4 server IPv4 (broker engine)
    pub broker_prefix: String, // routed IPv6 prefix, e.g. 2001:470:1f07:123::/64
    pub wg_subnet: String,     // private IPv4 for WG clients
    pub wg6_subnet: String,    // ULA IPv6 for WG clients
    pub wg_iface: String,      // WireGuard interface name
    pub egress_iface: String,  // WAN interface (masquerade target)
    pub wg_port: u16,
}

impl Default for Ipv6TunnelCfg {
    fn default() -> Self {
        Ipv6TunnelCfg {
            engine: "auto".into(),
            broker_server: String::new(),
            broker_prefix: String::new(),
            wg_subnet: "10.66.67.0/24".into(),
            wg6_subnet: "fd66:67::/64".into(),
            wg_iface: "wg0".into(),
            egress_iface: "eth0".into(),
            wg_port: 51820,
        }
    }
}

fn valid_iface(s: &str) -> bool {
    !s.is_empty() && s.len() <= 15
        && s.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
}
fn valid_private_v4_subnet(s: &str) -> bool {
    let Some((addr, len)) = s.split_once('/') else { return false };
    let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() else { return false };
    let Ok(len) = len.parse::<u8>() else { return false };
    ip.is_private() && (8..=30).contains(&len)
}
fn valid_ula_subnet(s: &str) -> bool {
    let Some((addr, len)) = s.split_once('/') else { return false };
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else { return false };
    let Ok(len) = len.parse::<u8>() else { return false };
    (ip.segments()[0] & 0xfe00) == 0xfc00 && (48..=126).contains(&len)
}
/// Broker server must be a public IPv4 (a private/NAT address can
/// never be the far end of a 6in4 tunnel).
fn valid_broker_server(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>()
        .map(|ip| !ip.is_private() && !ip.is_loopback() && !ip.is_link_local()
                  && !ip.is_unspecified() && !ip.is_broadcast())
        .unwrap_or(false)
}
/// Routed prefix: global unicast /48../64 (HE gives a routed /64,
/// /48 on request). ULA/link-local/documentation prefixes are
/// rejected — copying the docs example must fail loudly, not
/// blackhole client IPv6.
fn valid_broker_prefix(s: &str) -> bool {
    let Some((addr, len)) = s.split_once('/') else { return false };
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else { return false };
    let Ok(len) = len.parse::<u8>() else { return false };
    let seg = ip.segments();
    (48..=64).contains(&len)
        && (seg[0] & 0xe000) == 0x2000          // global unicast 2000::/3
        && !(seg[0] == 0x2001 && seg[1] == 0x0db8) // documentation
        && u128::from(ip) & ((1u128 << (128 - len)) - 1) == 0 // host bits zero
}

impl Ipv6TunnelCfg {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.engine.as_str(), "auto" | "warp" | "broker") {
            return Err("ipv6-tunnel engine must be auto, warp or broker".into());
        }
        if self.resolved_engine() == "broker" {
            if !valid_broker_server(&self.broker_server) {
                return Err("broker engine needs --broker-server <public IPv4 of the \
                            6in4 server, e.g. from tunnelbroker.net>".into());
            }
            if !valid_broker_prefix(&self.broker_prefix) {
                return Err("broker engine needs --broker-prefix <routed global IPv6 \
                            /48../64, e.g. 2001:470:1f07:123::/64>".into());
            }
        }
        if !valid_private_v4_subnet(&self.wg_subnet) {
            return Err("wg subnet must be a private IPv4 CIDR, e.g. 10.66.67.0/24".into());
        }
        if !valid_ula_subnet(&self.wg6_subnet) {
            return Err("wg6 subnet must be a ULA IPv6 CIDR, e.g. fd66:67::/64".into());
        }
        if !valid_iface(&self.wg_iface) || !valid_iface(&self.egress_iface) {
            return Err("interface names: letters, digits, . _ - (max 15 chars)".into());
        }
        if self.wg_port == 0 {
            return Err("wg port must be 1-65535".into());
        }
        Ok(())
    }
    /// Server addresses inside the tunnel: first host of each subnet.
    fn server_v4(&self) -> String {
        let base = self.wg_subnet.split('/').next().unwrap_or("10.66.67.0");
        let mut o: Vec<&str> = base.split('.').collect();
        if o.len() == 4 { o[3] = "1"; }
        o.join(".")
    }
    fn server_v6(&self) -> String {
        let base = self.wg6_subnet.split('/').next().unwrap_or("fd66:67::");
        if base.ends_with("::") { format!("{base}1") } else { format!("{base}::1") }
    }
    /// `auto` resolves to WARP: works on any IPv4-only node, no
    /// account, no public-IP/protocol-41 requirement like broker.
    fn resolved_engine(&self) -> &str {
        if self.engine == "auto" { "warp" } else { &self.engine }
    }
    fn is_warp(&self) -> bool { self.resolved_engine() == "warp" }
    /// Outbound interface client IPv6 is masqueraded onto.
    fn out_iface(&self) -> &'static str {
        if self.is_warp() { "gak-warp6" } else { "gak-6in4" }
    }
    /// Server address inside the broker's routed prefix (::1).
    fn broker_addr(&self) -> String {
        let base = self.broker_prefix.split('/').next().unwrap_or("");
        if base.ends_with("::") { format!("{base}1") } else { format!("{base}::1") }
    }
    fn broker_len(&self) -> &str {
        self.broker_prefix.split('/').nth(1).unwrap_or("64")
    }

    /// Local resolver: normal DNS (real A/AAAA), forwarded over DoT
    /// via native IPv4. Only tunnel clients may query it.
    pub fn unbound_conf(&self) -> String {
        format!("# /etc/unbound/unbound.conf.d/grandgetta-ipv6-dns.conf\n\
                 server:\n\
                 \x20   interface: {}\n\
                 \x20   interface: {}\n\
                 \x20   ip-transparent: yes\n\
                 \x20   access-control: {} allow\n\
                 \x20   access-control: {} allow\n\
                 \x20   hide-identity: yes\n\
                 \x20   hide-version: yes\n\
                 \x20   tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt\n\
                 forward-zone:\n\
                 \x20   name: \".\"\n\
                 \x20   forward-tls-upstream: yes\n\
                 \x20   forward-addr: 1.1.1.1@853#cloudflare-dns.com\n\
                 \x20   forward-addr: 1.0.0.1@853#cloudflare-dns.com\n",
                self.server_v4(), self.server_v6(), self.wg_subnet, self.wg6_subnet)
    }
    /// Full root setup script. Generated, never auto-run: the owner
    /// reviews and runs it on the IPv4-only node.
    pub fn setup_script(&self) -> String {
        let engine_block = if self.is_warp() {
            self.warp_block()
        } else {
            format!("{}\n{}", self.require_ipv4_egress(), self.broker_block())
        };
        let ready = if self.is_warp() {
            "ipv6-tunnel: WARP IPv6 egress (table 667, fail-closed) + native IPv4 ready".to_string()
        } else {
            format!("ipv6-tunnel: 6in4 via {} prefix {} ready", self.broker_server, self.broker_prefix)
        };
        format!("#!/usr/bin/env bash\n\
                 # Grandgetta IPv6-over-tunnel — run as root on the node.\n\
                 # Engine: {engine} (auto = warp). WARP gives real IPv6 egress\n\
                 # over native IPv4; broker is 6in4 to your tunnel provider\n\
                 # (public IPv4 + IP protocol 41 required, no NAT).\n\
                 set -euo pipefail\n\n\
                 # 1. Forwarding (persisted)\n\
                 cat > /etc/sysctl.d/99-grandgetta-ipv6-tunnel.conf <<'EOF'\n\
                 net.ipv4.ip_forward = 1\n\
                 net.ipv6.conf.all.forwarding = 1\n\
                 EOF\n\
                 sysctl -p /etc/sysctl.d/99-grandgetta-ipv6-tunnel.conf\n\n\
                 # 2. IPv6 egress engine ({engine})\n\
                 {engine_block}\n\n\
                 # 3. Local resolver (Unbound; clients use {dns})\n\
                 mkdir -p /etc/unbound/unbound.conf.d\n\
                 cat > /etc/unbound/unbound.conf.d/grandgetta-ipv6-dns.conf <<'EOF'\n\
                 {unbound}EOF\n\
                 systemctl restart unbound 2>/dev/null || service unbound restart\n\n\
                 # 4. NAT masquerade for tunnel clients\n\
                 nft add table inet grandgetta_ipv6 2>/dev/null || true\n\
                 nft 'add chain inet grandgetta_ipv6 postrouting {{ type nat hook postrouting priority srcnat; }}' 2>/dev/null || true\n\
                 nft add rule inet grandgetta_ipv6 postrouting ip6 saddr {wg6_subnet} oifname \"{out_iface}\" masquerade\n\
                 nft add rule inet grandgetta_ipv6 postrouting ip saddr {wg_subnet} oifname \"{egress}\" masquerade\n\n\
                 # 5. Verify (from a tunnel client):\n\
                 #    curl -6 https://ifconfig.co      # IPv6 egress via {engine}\n\
                 #    curl -4 https://ifconfig.co      # native IPv4 egress\n\
                 #    curl https://ipv6.google.com     # IPv6-only site works\n\
                 echo \"{ready}\"\n",
                engine = self.resolved_engine(),
                engine_block = engine_block,
                dns = self.server_v4(),
                unbound = self.unbound_conf(),
                wg6_subnet = self.wg6_subnet,
                wg_subnet = self.wg_subnet,
                out_iface = self.out_iface(),
                egress = self.egress_iface,
                ready = ready)
    }
    /// 6in4 is useless behind NAT — fail loudly instead of
    /// blackholing client IPv6.
    fn require_ipv4_egress(&self) -> String {
        format!("EGRESS_V4=$(ip -4 -o addr show dev {egress} scope global | awk '{{split($4,a,\"/\"); print a[1]; exit}}')\n\
                 if [ -z \"$EGRESS_V4\" ]; then\n\
                 \x20 echo \"ipv6-tunnel: broker (6in4) needs a public IPv4 on {egress} (no NAT). This node has none: use --engine warp (auto) instead.\" >&2\n\
                 \x20 exit 1\n\
                 fi",
                egress = self.egress_iface)
    }
    /// WARP outbound via wgcf: WireGuard to a WARP IPv4 endpoint,
    /// IPv6-only AllowedIPs, Table=off + policy routing so ONLY
    /// tunnel clients' IPv6 enters WARP (server IPv4/inbound stays
    /// native; if WARP dies, client IPv6 fails closed, never leaks).
    /// Separate account dir/interface from ipv4-tunnel's WARP so both
    /// modules can run together.
    fn warp_block(&self) -> String {
        format!("for c in wgcf wg-quick nft ip awk getent; do\n\
                 \x20 command -v \"$c\" >/dev/null 2>&1 || {{ echo \"ipv6-tunnel: missing $c (install wgcf + wireguard-tools + nftables + iproute2)\" >&2; exit 1; }}\n\
                 done\n\
                 install -d -m 700 /etc/grandgetta/warp6 /etc/wireguard\n\
                 cd /etc/grandgetta/warp6\n\
                 [ -f wgcf-account.toml ] || wgcf register --accept-tos\n\
                 wgcf generate\n\
                 WARP_ENDPOINT_V4=$(getent ahostsv4 engage.cloudflareclient.com | awk 'NR==1{{print $1}}')\n\
                 [ -n \"$WARP_ENDPOINT_V4\" ] || WARP_ENDPOINT_V4=162.159.192.1\n\
                 WARP_ENDPOINT_PORT=$(awk -F: '/^Endpoint[[:space:]]*=/{{print $NF; exit}}' wgcf-profile.conf)\n\
                 [ -n \"$WARP_ENDPOINT_PORT\" ] || WARP_ENDPOINT_PORT=2408\n\
                 awk -v ep=\"$WARP_ENDPOINT_V4:$WARP_ENDPOINT_PORT\" '\n\
                 \x20 /^DNS[[:space:]]*=/{{next}}\n\
                 \x20 /^AllowedIPs[[:space:]]*=/{{if(!seen++) print \"AllowedIPs = ::/0\"; next}}\n\
                 \x20 /^Endpoint[[:space:]]*=/{{print \"Endpoint = \" ep; next}}\n\
                 \x20 /^\\[Interface\\]/{{print; print \"Table = off\"; next}}\n\
                 \x20 {{print}}' wgcf-profile.conf > /etc/wireguard/gak-warp6.conf\n\
                 chmod 600 /etc/wireguard/gak-warp6.conf wgcf-account.toml wgcf-profile.conf\n\
                 wg-quick down gak-warp6 2>/dev/null || true\n\
                 wg-quick up gak-warp6\n\
                 ip -6 rule del from {wg6_subnet} table 667 2>/dev/null || true\n\
                 ip -6 rule add from {wg6_subnet} table 667 priority 667\n\
                 ip -6 route replace {wg6_subnet} dev {wg_iface} table 667\n\
                 ip -6 route replace default dev gak-warp6 table 667\n\
                 sleep 2\n\
                 curl -6 -s --max-time 10 --interface gak-warp6 https://www.cloudflare.com/cdn-cgi/trace | grep -q '^warp=on' \\\n\
                 \x20 || {{ echo \"ipv6-tunnel: WARP handshake/trace failed (UDP blocked? try usque MASQUE or another endpoint port)\" >&2; exit 1; }}",
                wg6_subnet = self.wg6_subnet, wg_iface = self.wg_iface)
    }
    /// 6in4 sit tunnel to the broker + policy routing (table 667)
    /// so only tunnel clients' IPv6 uses it; NAT66 in step 4 maps
    /// their ULA onto the routed prefix.
    fn broker_block(&self) -> String {
        format!("ip tunnel del gak-6in4 2>/dev/null || true\n\
                 ip tunnel add gak-6in4 mode sit remote {server} local \"$EGRESS_V4\" ttl 255\n\
                 ip link set gak-6in4 up mtu 1480\n\
                 ip addr add {addr}/{len} dev gak-6in4\n\
                 ip -6 rule del from {wg6_subnet} table 667 2>/dev/null || true\n\
                 ip -6 rule add from {wg6_subnet} table 667 priority 667\n\
                 ip -6 route replace {wg6_subnet} dev {wg_iface} table 667\n\
                 ip -6 route replace default dev gak-6in4 table 667\n\
                 ping -6 -c 2 -W 3 -I {addr} 2606:4700:4700::1111 >/dev/null 2>&1 \\\n\
                 \x20 || echo \"ipv6-tunnel: WARNING broker side did not answer ping — provider may block IP protocol 41, or the broker still has your old endpoint IPv4\" >&2",
                server = self.broker_server, addr = self.broker_addr(),
                len = self.broker_len(), wg6_subnet = self.wg6_subnet,
                wg_iface = self.wg_iface)
    }
    pub fn systemd_unit(&self) -> String {
        "[Unit]\nDescription=Grandgetta IPv6-over-tunnel setup\n\
                 After=network-online.target\nWants=network-online.target\n\n\
                 [Service]\nType=oneshot\nRemainAfterExit=yes\n\
                 ExecStart=/usr/local/lib/grandgetta/ipv6-tunnel-setup.sh\n\n\
                 [Install]\nWantedBy=multi-user.target\n".to_string()
    }
    /// WireGuard server snippet: dual private addressing inside the
    /// tunnel, so clients have both stacks whatever the node has.
    pub fn wg_server_snippet(&self) -> String {
        format!("# WireGuard server ({}) — merge into the existing [Interface]\n\
                 [Interface]\n\
                 Address = {}/24, {}/64\n\
                 ListenPort = {}\n\
                 # PrivateKey = <server key, stays on the server>\n",
                self.wg_iface, self.server_v4(), self.server_v6(), self.wg_port)
    }
    pub fn wg_client_snippet(&self) -> String {
        format!("# WireGuard client — IPv6 exits via {engine}, IPv4 stays native;\n\
                 # DNS is the local tunnel resolver (real A/AAAA, DoT upstream).\n\
                 [Interface]\n\
                 Address = {}.2/32, {}2/128\n\
                 DNS = {}\n\
                 MTU = 1280\n\
                 # PrivateKey = <client key>\n\n\
                 [Peer]\n\
                 # PublicKey = <server key>\n\
                 # Endpoint = <node IPv4>:{}\n\
                 AllowedIPs = 0.0.0.0/0, ::/0\n\
                 PersistentKeepalive = 25\n",
                self.server_v4().rsplit_once('.').map(|(p, _)| p).unwrap_or("10.66.67"),
                self.server_v6().trim_end_matches('1'),
                self.server_v4(), self.wg_port,
                engine = if self.is_warp() { "WARP" } else { "the 6in4 broker" })
    }
    pub fn json(&self) -> String {
        // All fields are validated to safe charsets, no escaping needed
        // beyond the generated script, which is not embedded here.
        let (needs, note) = if self.is_warp() {
            ("[\"root on the node\",\"native IPv4 egress\",\"wgcf + wireguard-tools\",\"unbound for local DNS\"]",
             "WARP is the IPv6 outbound (auto default for IPv4-only nodes); IPv4 stays native, client IPv6 fails closed if WARP dies. Exit IP/country is Cloudflare's choice. 6to4/Teredo are not offered (relays dead).")
        } else {
            ("[\"root on the node\",\"public IPv4 (no NAT), IP protocol 41 passing\",\"tunnel broker account with routed prefix\",\"unbound for local DNS\"]",
             "6in4 broker: real routed prefix, client ULA NAT66-masqueraded to prefix::1. Dies behind NAT or if the provider filters protocol 41; keep the broker endpoint IPv4 updated.")
        };
        format!("{{\"ok\":true,\"ipv6_tunnel\":{{\"engine\":\"{}\",\"resolved_engine\":\"{}\",\
                 \"broker_server\":\"{}\",\"broker_prefix\":\"{}\",\
                 \"wg_subnet\":\"{}\",\"wg6_subnet\":\"{}\",\
                 \"wg_iface\":\"{}\",\"egress_iface\":\"{}\",\"wg_port\":{},\
                 \"dns\":\"{}\",\"server_v4\":\"{}\",\"server_v6\":\"{}\",\
                 \"needs\":{},\"note\":\"{}\"}}}}",
                self.engine, self.resolved_engine(), self.broker_server,
                self.broker_prefix, self.wg_subnet, self.wg6_subnet,
                self.wg_iface, self.egress_iface, self.wg_port,
                self.server_v4(), self.server_v4(), self.server_v6(),
                needs, note)
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn env_or(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.to_string()) }

/// `grandgetta ipv6-tunnel [--engine auto|warp|broker]
///   [--broker-server 216.66.80.26] [--broker-prefix 2001:470:1f07:123::/64]
///   [--wg-subnet 10.66.67.0/24] [--wg6-subnet fd66:67::/64]
///   [--wg-iface wg0] [--iface eth0] [--wg-port 51820]
///   [--json|--script|--systemd|--client]`
/// Defaults from GAK_IPV6_TUNNEL_ENGINE / GAK_IPV6_BROKER_SERVER /
/// GAK_IPV6_BROKER_PREFIX / GAK_IPV6_WG_SUBNET / GAK_IPV6_WG6_SUBNET /
/// GAK_IPV6_WG_IFACE / GAK_EGRESS_IFACE / GAK_WG_PORT (subnet envs are
/// module-specific so ipv4-tunnel and ipv6-tunnel never collide).
/// Generates only; never runs the setup itself.
pub fn run(args: &[String]) -> i32 {
    let mut cfg = Ipv6TunnelCfg {
        engine: env_or("GAK_IPV6_TUNNEL_ENGINE", "auto").to_ascii_lowercase(),
        broker_server: env_or("GAK_IPV6_BROKER_SERVER", ""),
        broker_prefix: env_or("GAK_IPV6_BROKER_PREFIX", ""),
        wg_subnet: env_or("GAK_IPV6_WG_SUBNET", "10.66.67.0/24"),
        wg6_subnet: env_or("GAK_IPV6_WG6_SUBNET", "fd66:67::/64"),
        wg_iface: env_or("GAK_IPV6_WG_IFACE", "wg0"),
        egress_iface: env_or("GAK_EGRESS_IFACE", "eth0"),
        wg_port: env_or("GAK_WG_PORT", "51820").parse().unwrap_or(51820),
    };
    if let Some(v) = arg(args, "--engine") { cfg.engine = v.to_ascii_lowercase(); }
    if let Some(v) = arg(args, "--broker-server") { cfg.broker_server = v.to_string(); }
    if let Some(v) = arg(args, "--broker-prefix") { cfg.broker_prefix = v.to_string(); }
    if let Some(v) = arg(args, "--wg-subnet") { cfg.wg_subnet = v.to_string(); }
    if let Some(v) = arg(args, "--wg6-subnet") { cfg.wg6_subnet = v.to_string(); }
    if let Some(v) = arg(args, "--wg-iface") { cfg.wg_iface = v.to_string(); }
    if let Some(v) = arg(args, "--iface") { cfg.egress_iface = v.to_string(); }
    if let Some(v) = arg(args, "--wg-port") {
        match v.parse::<u16>() {
            Ok(p) if p > 0 => cfg.wg_port = p,
            _ => { eprintln!("usage: grandgetta ipv6-tunnel --wg-port <1-65535>"); return 2; }
        }
    }
    if let Err(e) = cfg.validate() { eprintln!("error: {e}"); return 2; }
    if args.iter().any(|a| a == "--json") { println!("{}", cfg.json()); }
    else if args.iter().any(|a| a == "--script") { print!("{}", cfg.setup_script()); }
    else if args.iter().any(|a| a == "--systemd") { print!("{}", cfg.systemd_unit()); }
    else if args.iter().any(|a| a == "--client") { print!("{}", cfg.wg_client_snippet()); }
    else {
        println!("# IPv6-over-tunnel for IPv4-only nodes — optional, off by default");
        println!("# toggle: GAK_IPV6_TUNNEL=1 · engine: {} (resolved: {}) · dns: {}",
                 cfg.engine, cfg.resolved_engine(), cfg.server_v4());
        println!("\n{}", cfg.wg_server_snippet());
        println!("{}", cfg.wg_client_snippet());
        println!("# Full root setup script: grandgetta ipv6-tunnel --script");
        println!("# systemd unit:           grandgetta ipv6-tunnel --systemd");
    }
    0
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    fn broker_cfg() -> Ipv6TunnelCfg {
        let mut c = Ipv6TunnelCfg::default();
        c.engine = "broker".into();
        c.broker_server = "216.66.80.26".into();
        c.broker_prefix = "2001:470:1f07:123::/64".into();
        c
    }
    #[test] fn defaults_auto_resolves_to_warp_no_clash_with_ipv4() {
        let c = Ipv6TunnelCfg::default();
        assert!(c.validate().is_ok());
        assert_eq!(c.engine, "auto");
        assert_eq!(c.resolved_engine(), "warp");
        // Distinct from ipv4-tunnel (10.66.66.0/24, fd66:66::/64):
        assert_eq!(c.server_v4(), "10.66.67.1");
        assert_eq!(c.server_v6(), "fd66:67::1");
    }
    #[test] fn warp_script_is_ipv4_endpoint_policy_routed_fail_closed() {
        let s = Ipv6TunnelCfg::default().setup_script();
        assert!(s.contains("net.ipv6.conf.all.forwarding = 1"));
        assert!(s.contains("wgcf register --accept-tos"));
        assert!(s.contains("getent ahostsv4 engage.cloudflareclient.com"));
        assert!(s.contains("162.159.192.1")); // IPv4 endpoint fallback
        assert!(s.contains("AllowedIPs = ::/0"));
        assert!(s.contains("Table = off"));
        assert!(s.contains("ip -6 rule add from fd66:67::/64 table 667"));
        assert!(s.contains("ip -6 route replace default dev gak-warp6 table 667"));
        assert!(s.contains("ip6 saddr fd66:67::/64 oifname \"gak-warp6\" masquerade"));
        assert!(s.contains("forward-addr: 1.1.1.1@853#cloudflare-dns.com"));
        assert!(!s.contains("mode sit") && !s.contains("dns64-prefix"));
    }
    #[test] fn broker_script_is_6in4_with_routed_prefix_and_nat66() {
        let c = broker_cfg();
        assert!(c.validate().is_ok());
        let s = c.setup_script();
        assert!(s.contains("needs a public IPv4"));
        assert!(s.contains("ip tunnel add gak-6in4 mode sit remote 216.66.80.26"));
        assert!(s.contains("ip addr add 2001:470:1f07:123::1/64 dev gak-6in4"));
        assert!(s.contains("ip -6 route replace default dev gak-6in4 table 667"));
        assert!(s.contains("ip6 saddr fd66:67::/64 oifname \"gak-6in4\" masquerade"));
        assert!(s.contains("protocol 41"));
        assert!(!s.contains("wgcf register"));
    }
    #[test] fn client_and_server_snippets() {
        let c = Ipv6TunnelCfg::default();
        let cl = c.wg_client_snippet();
        assert!(cl.contains("Address = 10.66.67.2/32, fd66:67::2/128"));
        assert!(cl.contains("DNS = 10.66.67.1"));
        assert!(cl.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        assert!(cl.contains("Endpoint = <node IPv4>:51820"));
        assert!(c.wg_server_snippet().contains("Address = 10.66.67.1/24, fd66:67::1/64"));
        assert!(broker_cfg().wg_client_snippet().contains("6in4 broker"));
    }
    #[test] fn validation_rejects_junk() {
        let mut c = Ipv6TunnelCfg::default();
        c.engine = "broker".into(); // no server/prefix yet
        assert!(c.validate().is_err());
        c = broker_cfg();
        c.broker_server = "192.168.1.1".into(); // private: behind NAT
        assert!(c.validate().is_err());
        c = broker_cfg();
        c.broker_prefix = "2001:db8::/64".into(); // documentation prefix
        assert!(c.validate().is_err());
        c = broker_cfg();
        c.broker_prefix = "fd66:67::/64".into(); // ULA is not routed
        assert!(c.validate().is_err());
        c = Ipv6TunnelCfg::default();
        c.egress_iface = "eth0;reboot".into();
        assert!(c.validate().is_err());
        c.engine = "6to4".into(); // dead relays: not offered
        assert!(c.validate().is_err());
    }
    #[test] fn json_shape_and_honest_limits() {
        let j = Ipv6TunnelCfg::default().json();
        assert!(j.contains("\"resolved_engine\":\"warp\""));
        assert!(j.contains("fails closed"));
        assert!(j.contains("6to4/Teredo are not offered"));
        assert!(broker_cfg().json().contains("protocol 41"));
        assert!(Ipv6TunnelCfg::default().systemd_unit()
            .contains("ExecStart=/usr/local/lib/grandgetta/ipv6-tunnel-setup.sh"));
    }
}
