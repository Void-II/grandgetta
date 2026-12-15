//! IPv4-over-tunnel for IPv6-only nodes: give tunnel users working
//! IPv4 internet when the server itself has no IPv4 address.
//!
//! Optional module, OFF by default (`ipv4_tunnel` toggle /
//! `GAK_IPV4_TUNNEL=1`). Like Stealth it only GENERATES the exact
//! setup (script, configs, systemd unit, client snippet); it never
//! runs anything by itself, so it is safe to inspect first.
//!
//! Engine choice (Gak delegated it, 2026-12-15: «هرچی خودت میدونی»):
//!   * `auto` / `warp` (default, for truly IPv6-only nodes like Hax):
//!     Cloudflare WARP as the IPv4 outbound. A wgcf WireGuard profile
//!     connects over the node's native IPv6 to a WARP IPv6 endpoint;
//!     only tunnel clients' IPv4 traffic is policy-routed into it
//!     (table 666, fail-closed) and masqueraded to the WARP address.
//!     IPv6 destinations stay on the node's native IPv6. Raw IPv4
//!     literals work too — no DNS64 synthesis is involved.
//!   * `jool` / `tayga` (NAT64 + DNS64): only for DUAL-STACK nodes.
//!     A local NAT64 translator cannot invent IPv4: Jool needs an
//!     IPv4 pool4 and Tayga needs IPv4 NAT egress, so on an
//!     IPv6-only node they have nowhere to send translated packets.
//!     The generated script refuses to run without a global IPv4 on
//!     the egress interface instead of silently blackholing traffic.
//!     (A provider/public NAT64 gateway is the other fallback; that
//!     is just a DNS64 resolver + the provider's prefix route.)
//!
//! WireGuard clients get a private IPv4 (10.66.66.0/24) AND a ULA
//! IPv6 (fd66:66::/64) either way; the server does ip_forward + NAT
//! masquerade, and a local Unbound answers only tunnel clients
//! (plain DoT-forwarding resolver for WARP, DNS64 for NAT64).
//!
//! Honest limits: WARP exit IP/country is Cloudflare's choice and
//! some destinations block WARP ranges; wgcf is an unofficial client
//! (usque/MASQUE is the alternative if WireGuard UDP is blocked).
//! WARP fixes egress only — a user with no IPv6 still needs a
//! Cloudflare CDN / IPv4 relay in front of the node to connect in.
//! Needs root on the node: impossible on shared hosting / no-root.

#[derive(Clone, Debug, PartialEq)]
pub struct Ipv4TunnelCfg {
    pub engine: String,       // auto (= warp) | warp | jool | tayga
    pub nat64_prefix: String, // e.g. 64:ff9b::/96
    pub wg_subnet: String,    // private IPv4 for WG clients
    pub wg6_subnet: String,   // ULA IPv6 for WG clients
    pub wg_iface: String,     // WireGuard interface name
    pub egress_iface: String, // WAN interface (masquerade target)
    pub wg_port: u16,
}

impl Default for Ipv4TunnelCfg {
    fn default() -> Self {
        Ipv4TunnelCfg {
            engine: "auto".into(),
            nat64_prefix: "64:ff9b::/96".into(),
            wg_subnet: "10.66.66.0/24".into(),
            wg6_subnet: "fd66:66::/64".into(),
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
/// NAT64 prefix: only the well-known 64:ff9b::/96 or a /96 inside the
/// local-use 64:ff9b:1::/48 — anything else is almost surely a typo
/// and would blackhole synthesized traffic.
fn valid_nat64_prefix(s: &str) -> bool {
    let Some((addr, len)) = s.split_once('/') else { return false };
    if len != "96" { return false; }
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else { return false };
    let seg = ip.segments();
    seg[0] == 0x64 && seg[1] == 0xff9b && (seg[2] == 0 || seg[2] == 1)
        && seg[3..].iter().all(|x| *x == 0)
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

impl Ipv4TunnelCfg {
    pub fn validate(&self) -> Result<(), String> {
        if !matches!(self.engine.as_str(), "auto" | "warp" | "jool" | "tayga") {
            return Err("ipv4-tunnel engine must be auto, warp, jool or tayga".into());
        }
        if !valid_nat64_prefix(&self.nat64_prefix) {
            return Err("nat64 prefix must be 64:ff9b::/96 or a /96 inside \
                        64:ff9b:1::/48 (local-use)".into());
        }
        if !valid_private_v4_subnet(&self.wg_subnet) {
            return Err("wg subnet must be a private IPv4 CIDR, e.g. 10.66.66.0/24".into());
        }
        if !valid_ula_subnet(&self.wg6_subnet) {
            return Err("wg6 subnet must be a ULA IPv6 CIDR, e.g. fd66:66::/64".into());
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
        let base = self.wg_subnet.split('/').next().unwrap_or("10.66.66.0");
        let mut o: Vec<&str> = base.split('.').collect();
        if o.len() == 4 { o[3] = "1"; }
        o.join(".")
    }
    fn server_v6(&self) -> String {
        let base = self.wg6_subnet.split('/').next().unwrap_or("fd66:66::");
        if base.ends_with("::") { format!("{base}1") } else { format!("{base}::1") }
    }
    fn dns64_addr(&self) -> String { self.server_v6() }
    /// `auto` resolves to WARP: the only engine that works on a
    /// truly IPv6-only node (local NAT64 needs an IPv4 pool/egress).
    fn resolved_engine(&self) -> &str {
        if self.engine == "auto" { "warp" } else { &self.engine }
    }
    fn is_warp(&self) -> bool { self.resolved_engine() == "warp" }
    /// Resolver address handed to clients: normal DNS for WARP,
    /// DNS64 (synthesized AAAA) for NAT64 engines.
    fn dns_addr(&self) -> String {
        if self.is_warp() { self.server_v4() } else { self.dns64_addr() }
    }

    /// Tayga userspace NAT64 config (engine=tayga, or auto fallback).
    pub fn tayga_conf(&self) -> String {
        format!("# /etc/tayga.conf — Grandgetta IPv4-over-tunnel (NAT64)\n\
                 tun-device nat64\n\
                 ipv4-addr 192.168.255.1\n\
                 prefix {}\n\
                 dynamic-pool 192.168.255.0/24\n\
                 data-dir /var/lib/tayga\n",
                self.nat64_prefix)
    }
    /// Local resolver for the WARP engine: normal DNS (real A/AAAA),
    /// forwarded over DoT via native IPv6. Only tunnel clients.
    pub fn unbound_warp_conf(&self) -> String {
        format!("# /etc/unbound/unbound.conf.d/grandgetta-ipv4-dns.conf\n\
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
                 \x20   forward-addr: 2606:4700:4700::1111@853#cloudflare-dns.com\n\
                 \x20   forward-addr: 2606:4700:4700::1001@853#cloudflare-dns.com\n",
                self.server_v4(), self.server_v6(), self.wg_subnet, self.wg6_subnet)
    }
    /// Local DNS64 resolver: synthesizes AAAA under the NAT64 prefix
    /// from A records. Only tunnel clients may query it.
    pub fn unbound_dns64_conf(&self) -> String {
        format!("# /etc/unbound/unbound.conf.d/grandgetta-ipv4-dns.conf\n\
                 server:\n\
                 \x20   interface: {}\n\
                 \x20   ip-transparent: yes\n\
                 \x20   access-control: {} allow\n\
                 \x20   module-config: \"dns64 validator iterator\"\n\
                 \x20   dns64-prefix: {}\n\
                 \x20   hide-identity: yes\n\
                 \x20   hide-version: yes\n",
                self.dns64_addr(), self.wg6_subnet, self.nat64_prefix)
    }
    /// Full root setup script. Generated, never auto-run: the owner
    /// reviews and runs it on the IPv6-only node.
    pub fn setup_script(&self) -> String {
        let engine_block = match self.resolved_engine() {
            "warp" => self.warp_block(),
            "jool" => format!("{}\n{}", self.require_ipv4_egress(), self.jool_block()),
            _ => format!("{}\n{}", self.require_ipv4_egress(), self.tayga_block()),
        };
        let (nat_rules, verify, ready) = if self.is_warp() {
            (format!("nft add rule inet grandgetta_ipv4 postrouting ip saddr {} oifname \"gak-warp\" masquerade\n\
                      nft add rule inet grandgetta_ipv4 postrouting ip6 saddr {} oifname \"{}\" masquerade",
                     self.wg_subnet, self.wg6_subnet, self.egress_iface),
             "#    curl -4 https://ifconfig.co      # WARP IPv4 egress\n\
                      #    curl -6 https://ifconfig.co      # native IPv6 egress\n\
                      #    curl https://203.0.113.10        # raw IPv4 literal works too".to_string(),
             "ipv4-tunnel: WARP IPv4 egress (table 666, fail-closed) + native IPv6 ready".to_string())
        } else {
            let tayga_pool = if self.resolved_engine() == "tayga" {
                format!("\nnft add rule inet grandgetta_ipv4 postrouting ip saddr 192.168.255.0/24 oifname \"{}\" masquerade", self.egress_iface)
            } else { String::new() };
            (format!("nft add rule inet grandgetta_ipv4 postrouting ip saddr {} oifname \"{}\" masquerade\n\
                      nft add rule inet grandgetta_ipv4 postrouting ip6 saddr {} oifname \"{}\" masquerade{}",
                     self.wg_subnet, self.egress_iface, self.wg6_subnet, self.egress_iface, tayga_pool),
             format!("#    dig AAAA ipv4only.arpa @{}   # synthesized {} address\n\
                      #    curl -6 https://ifconfig.co      # native IPv6 egress\n\
                      #    curl https://example.com         # IPv4-only site via NAT64",
                     self.dns64_addr(), self.nat64_prefix),
             format!("ipv4-tunnel: NAT64 {} + DNS64 {} ready", self.nat64_prefix, self.dns64_addr()))
        };
        let unbound = if self.is_warp() { self.unbound_warp_conf() } else { self.unbound_dns64_conf() };
        format!("#!/usr/bin/env bash\n\
                 # Grandgetta IPv4-over-tunnel — run as root on the node.\n\
                 # Engine: {engine} (auto = warp). WARP gives real IPv4 egress\n\
                 # over native IPv6; jool/tayga NAT64 need dual-stack egress.\n\
                 set -euo pipefail\n\n\
                 # 1. Forwarding (persisted)\n\
                 cat > /etc/sysctl.d/99-grandgetta-ipv4-tunnel.conf <<'EOF'\n\
                 net.ipv4.ip_forward = 1\n\
                 net.ipv6.conf.all.forwarding = 1\n\
                 EOF\n\
                 sysctl -p /etc/sysctl.d/99-grandgetta-ipv4-tunnel.conf\n\n\
                 # 2. IPv4 egress engine ({engine})\n\
                 {engine_block}\n\n\
                 # 3. Local resolver (Unbound; clients use {dns})\n\
                 mkdir -p /etc/unbound/unbound.conf.d\n\
                 cat > /etc/unbound/unbound.conf.d/grandgetta-ipv4-dns.conf <<'EOF'\n\
                 {unbound}EOF\n\
                 systemctl restart unbound 2>/dev/null || service unbound restart\n\n\
                 # 4. NAT masquerade for tunnel clients\n\
                 nft add table inet grandgetta_ipv4 2>/dev/null || true\n\
                 nft 'add chain inet grandgetta_ipv4 postrouting {{ type nat hook postrouting priority srcnat; }}' 2>/dev/null || true\n\
                 {nat_rules}\n\n\
                 # 5. Verify (from a tunnel client):\n\
                 {verify}\n\
                 echo \"{ready}\"\n",
                engine = self.resolved_engine(),
                engine_block = engine_block,
                dns = self.dns_addr(),
                unbound = unbound,
                nat_rules = nat_rules,
                verify = verify,
                ready = ready)
    }
    /// NAT64 engines are useless without IPv4 egress — fail loudly
    /// and point at WARP instead of blackholing client traffic.
    fn require_ipv4_egress(&self) -> String {
        format!("EGRESS_V4=$(ip -4 -o addr show dev {egress} scope global | awk '{{split($4,a,\"/\"); print a[1]; exit}}')\n\
                 if [ -z \"$EGRESS_V4\" ]; then\n\
                 \x20 echo \"ipv4-tunnel: engine {engine} needs a global IPv4 on {egress} (dual-stack). This node looks IPv6-only: use --engine warp (auto) instead.\" >&2\n\
                 \x20 exit 1\n\
                 fi",
                egress = self.egress_iface, engine = self.resolved_engine())
    }
    /// WARP outbound via wgcf: WireGuard to a WARP IPv6 endpoint,
    /// IPv4-only AllowedIPs, Table=off + policy routing so ONLY
    /// tunnel clients' IPv4 enters WARP (server IPv6/inbound stays
    /// native; if WARP dies, client IPv4 fails closed, never leaks).
    fn warp_block(&self) -> String {
        format!("for c in wgcf wg-quick nft ip awk getent; do\n\
                 \x20 command -v \"$c\" >/dev/null 2>&1 || {{ echo \"ipv4-tunnel: missing $c (install wgcf + wireguard-tools + nftables + iproute2)\" >&2; exit 1; }}\n\
                 done\n\
                 install -d -m 700 /etc/grandgetta/warp /etc/wireguard\n\
                 cd /etc/grandgetta/warp\n\
                 [ -f wgcf-account.toml ] || wgcf register --accept-tos\n\
                 wgcf generate\n\
                 WARP_ENDPOINT_V6=$(getent ahostsv6 engage.cloudflareclient.com | awk 'NR==1{{print $1}}')\n\
                 [ -n \"$WARP_ENDPOINT_V6\" ] || WARP_ENDPOINT_V6=2606:4700:d0::a29f:c001\n\
                 WARP_ENDPOINT_PORT=$(awk -F: '/^Endpoint[[:space:]]*=/{{print $NF; exit}}' wgcf-profile.conf)\n\
                 [ -n \"$WARP_ENDPOINT_PORT\" ] || WARP_ENDPOINT_PORT=2408\n\
                 awk -v ep=\"[$WARP_ENDPOINT_V6]:$WARP_ENDPOINT_PORT\" '\n\
                 \x20 /^DNS[[:space:]]*=/{{next}}\n\
                 \x20 /^AllowedIPs[[:space:]]*=/{{if(!seen++) print \"AllowedIPs = 0.0.0.0/0\"; next}}\n\
                 \x20 /^Endpoint[[:space:]]*=/{{print \"Endpoint = \" ep; next}}\n\
                 \x20 /^\\[Interface\\]/{{print; print \"Table = off\"; next}}\n\
                 \x20 {{print}}' wgcf-profile.conf > /etc/wireguard/gak-warp.conf\n\
                 chmod 600 /etc/wireguard/gak-warp.conf wgcf-account.toml wgcf-profile.conf\n\
                 wg-quick down gak-warp 2>/dev/null || true\n\
                 wg-quick up gak-warp\n\
                 ip rule del from {wg_subnet} table 666 2>/dev/null || true\n\
                 ip rule add from {wg_subnet} table 666 priority 666\n\
                 ip route replace {wg_subnet} dev {wg_iface} table 666\n\
                 ip route replace default dev gak-warp table 666\n\
                 sleep 2\n\
                 curl -4 -s --max-time 10 --interface gak-warp https://www.cloudflare.com/cdn-cgi/trace | grep -q '^warp=on' \\\n\
                 \x20 || {{ echo \"ipv4-tunnel: WARP handshake/trace failed (UDP blocked? try usque MASQUE or another endpoint port)\" >&2; exit 1; }}",
                wg_subnet = self.wg_subnet, wg_iface = self.wg_iface)
    }
    fn jool_block(&self) -> String {
        format!("modprobe jool\n\
                 jool instance add grandgetta --netfilter --pool6 {} 2>/dev/null || true\n\
                 jool -i grandgetta global update lowest-ipv6-mtu 1280\n\
                 jool -i grandgetta pool4 add \"$EGRESS_V4\" 61001-65535 --tcp 2>/dev/null || true\n\
                 jool -i grandgetta pool4 add \"$EGRESS_V4\" 61001-65535 --udp 2>/dev/null || true\n\
                 jool -i grandgetta pool4 add \"$EGRESS_V4\" 61001-65535 --icmp 2>/dev/null || true",
                self.nat64_prefix)
    }
    fn tayga_block(&self) -> String {
        format!("mkdir -p /var/lib/tayga\n\
                 cat > /etc/tayga.conf <<'EOF'\n{}EOF\n\
                 tayga --mktun\n\
                 ip link set nat64 up\n\
                 ip addr add 192.168.255.1 dev nat64\n\
                 ip route add {} dev nat64\n\
                 ip route add 192.168.255.0/24 dev nat64\n\
                 systemctl enable --now tayga 2>/dev/null || tayga",
                self.tayga_conf(), self.nat64_prefix)
    }
    pub fn systemd_unit(&self) -> String {
        "[Unit]\nDescription=Grandgetta IPv4-over-tunnel setup\n\
                 After=network-online.target\nWants=network-online.target\n\n\
                 [Service]\nType=oneshot\nRemainAfterExit=yes\n\
                 ExecStart=/usr/local/lib/grandgetta/ipv4-tunnel-setup.sh\n\n\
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
        let dns_note = if self.is_warp() {
            "# WireGuard client — IPv4 exits via WARP, IPv6 stays native;\n\
             # DNS is the local tunnel resolver (real A/AAAA, DoT upstream)."
        } else {
            "# WireGuard client — DNS MUST be the tunnel DNS64 resolver,\n\
             # otherwise IPv4-only sites never get a synthesized AAAA."
        };
        format!("{dns_note}\n\
                 [Interface]\n\
                 Address = {}.2/32, {}2/128\n\
                 DNS = {}\n\
                 MTU = 1280\n\
                 # PrivateKey = <client key>\n\n\
                 [Peer]\n\
                 # PublicKey = <server key>\n\
                 # Endpoint = [<node IPv6>]:{}\n\
                 AllowedIPs = 0.0.0.0/0, ::/0\n\
                 PersistentKeepalive = 25\n",
                self.server_v4().rsplit_once('.').map(|(p, _)| p).unwrap_or("10.66.66"),
                self.server_v6().trim_end_matches('1'),
                self.dns_addr(), self.wg_port, dns_note = dns_note)
    }
    pub fn json(&self) -> String {
        // All fields are validated to safe charsets, no escaping needed
        // beyond the generated script, which is not embedded here.
        let (needs, note) = if self.is_warp() {
            ("[\"root on the node\",\"native IPv6 egress\",\"wgcf + wireguard-tools\",\"unbound for local DNS\"]",
             "WARP is the IPv4 outbound (auto default for IPv6-only nodes); raw IPv4 literals work, IPv6 stays native, client IPv4 fails closed if WARP dies. Exit IP/country is Cloudflare's choice. Inbound for IPv4-only users still needs a CDN/IPv4 relay in front.")
        } else {
            ("[\"root on the node\",\"dual-stack egress with global IPv4\",\"jool kernel module OR tayga + /dev/net/tun\",\"unbound for DNS64\"]",
             "Local NAT64 needs an IPv4 pool/egress: jool/tayga cannot work on a truly IPv6-only node (use engine warp/auto there). IPv4 literals/apps bypassing DNS need 464XLAT (client CLAT).")
        };
        format!("{{\"ok\":true,\"ipv4_tunnel\":{{\"engine\":\"{}\",\"resolved_engine\":\"{}\",\
                 \"nat64_prefix\":\"{}\",\"wg_subnet\":\"{}\",\"wg6_subnet\":\"{}\",\
                 \"wg_iface\":\"{}\",\"egress_iface\":\"{}\",\"wg_port\":{},\
                 \"dns\":\"{}\",\"dns64\":\"{}\",\"server_v4\":\"{}\",\"server_v6\":\"{}\",\
                 \"needs\":{},\"note\":\"{}\"}}}}",
                self.engine, self.resolved_engine(), self.nat64_prefix,
                self.wg_subnet, self.wg6_subnet, self.wg_iface,
                self.egress_iface, self.wg_port, self.dns_addr(),
                self.dns64_addr(), self.server_v4(), self.server_v6(),
                needs, note)
    }
}

fn arg<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].as_str())
}
fn env_or(k: &str, d: &str) -> String { std::env::var(k).unwrap_or_else(|_| d.to_string()) }

/// `grandgetta ipv4-tunnel [--engine auto|warp|jool|tayga]
///   [--nat64-prefix 64:ff9b::/96] [--wg-subnet 10.66.66.0/24]
///   [--wg6-subnet fd66:66::/64] [--wg-iface wg0] [--iface eth0]
///   [--wg-port 51820] [--json|--script|--systemd|--client]`
/// Defaults from GAK_IPV4_TUNNEL_ENGINE / GAK_NAT64_PREFIX /
/// GAK_WG_SUBNET / GAK_WG6_SUBNET / GAK_WG_IFACE / GAK_EGRESS_IFACE /
/// GAK_WG_PORT. Generates only; never runs the setup itself.
pub fn run(args: &[String]) -> i32 {
    let mut cfg = Ipv4TunnelCfg {
        engine: env_or("GAK_IPV4_TUNNEL_ENGINE", "auto").to_ascii_lowercase(),
        nat64_prefix: env_or("GAK_NAT64_PREFIX", "64:ff9b::/96"),
        wg_subnet: env_or("GAK_WG_SUBNET", "10.66.66.0/24"),
        wg6_subnet: env_or("GAK_WG6_SUBNET", "fd66:66::/64"),
        wg_iface: env_or("GAK_WG_IFACE", "wg0"),
        egress_iface: env_or("GAK_EGRESS_IFACE", "eth0"),
        wg_port: env_or("GAK_WG_PORT", "51820").parse().unwrap_or(51820),
    };
    if let Some(v) = arg(args, "--engine") { cfg.engine = v.to_ascii_lowercase(); }
    if let Some(v) = arg(args, "--nat64-prefix") { cfg.nat64_prefix = v.to_string(); }
    if let Some(v) = arg(args, "--wg-subnet") { cfg.wg_subnet = v.to_string(); }
    if let Some(v) = arg(args, "--wg6-subnet") { cfg.wg6_subnet = v.to_string(); }
    if let Some(v) = arg(args, "--wg-iface") { cfg.wg_iface = v.to_string(); }
    if let Some(v) = arg(args, "--iface") { cfg.egress_iface = v.to_string(); }
    if let Some(v) = arg(args, "--wg-port") {
        match v.parse::<u16>() {
            Ok(p) if p > 0 => cfg.wg_port = p,
            _ => { eprintln!("usage: grandgetta ipv4-tunnel --wg-port <1-65535>"); return 2; }
        }
    }
    if let Err(e) = cfg.validate() { eprintln!("error: {e}"); return 2; }
    if args.iter().any(|a| a == "--json") { println!("{}", cfg.json()); }
    else if args.iter().any(|a| a == "--script") { print!("{}", cfg.setup_script()); }
    else if args.iter().any(|a| a == "--systemd") { print!("{}", cfg.systemd_unit()); }
    else if args.iter().any(|a| a == "--client") { print!("{}", cfg.wg_client_snippet()); }
    else {
        println!("# IPv4-over-tunnel for IPv6-only nodes — optional, off by default");
        println!("# toggle: GAK_IPV4_TUNNEL=1 · engine: {} (resolved: {}) · dns: {}",
                 cfg.engine, cfg.resolved_engine(), cfg.dns_addr());
        println!("\n{}", cfg.wg_server_snippet());
        println!("{}", cfg.wg_client_snippet());
        println!("# Full root setup script: grandgetta ipv4-tunnel --script");
        println!("# systemd unit:           grandgetta ipv4-tunnel --systemd");
    }
    0
}

#[cfg(test)]
#[allow(clippy::field_reassign_with_default)]
mod tests {
    use super::*;
    #[test] fn defaults_auto_resolves_to_warp() {
        let c = Ipv4TunnelCfg::default();
        assert!(c.validate().is_ok());
        assert_eq!(c.engine, "auto");
        assert_eq!(c.resolved_engine(), "warp");
        assert_eq!(c.dns_addr(), "10.66.66.1");
        assert_eq!(c.server_v4(), "10.66.66.1");
        assert_eq!(c.server_v6(), "fd66:66::1");
    }
    #[test] fn warp_script_is_ipv6_endpoint_policy_routed_fail_closed() {
        let s = Ipv4TunnelCfg::default().setup_script();
        assert!(s.contains("net.ipv4.ip_forward = 1"));
        assert!(s.contains("wgcf register --accept-tos"));
        assert!(s.contains("engage.cloudflareclient.com"));
        assert!(s.contains("2606:4700:d0::a29f:c001")); // IPv6 endpoint fallback
        assert!(s.contains("AllowedIPs = 0.0.0.0/0"));
        assert!(s.contains("Table = off"));
        assert!(s.contains("ip rule add from 10.66.66.0/24 table 666"));
        assert!(s.contains("ip route replace default dev gak-warp table 666"));
        assert!(s.contains("ip saddr 10.66.66.0/24 oifname \"gak-warp\" masquerade"));
        assert!(s.contains("forward-tls-upstream: yes"));
        assert!(!s.contains("jool instance") && !s.contains("dns64-prefix"));
    }
    #[test] fn nat64_engines_require_ipv4_egress_and_pool4() {
        let mut c = Ipv4TunnelCfg::default();
        c.engine = "jool".into();
        let s = c.setup_script();
        assert!(s.contains("needs a global IPv4"));
        assert!(s.contains("jool instance add grandgetta --netfilter --pool6 64:ff9b::/96"));
        assert!(s.contains("pool4 add \"$EGRESS_V4\" 61001-65535 --tcp"));
        assert!(s.contains("dns64-prefix: 64:ff9b::/96"));
        assert!(!s.contains("wgcf register"));
        c.engine = "tayga".into();
        let s = c.setup_script();
        assert!(s.contains("tayga --mktun") && !s.contains("jool instance"));
        assert!(s.contains("ip saddr 192.168.255.0/24"));
        c.engine = "warp".into();
        assert!(c.setup_script().contains("wgcf register"));
    }
    #[test] fn client_dns_matches_engine() {
        let c = Ipv4TunnelCfg::default();
        let cl = c.wg_client_snippet();
        assert!(cl.contains("Address = 10.66.66.2/32, fd66:66::2/128"));
        assert!(cl.contains("DNS = 10.66.66.1")); // warp: normal DNS
        assert!(cl.contains("AllowedIPs = 0.0.0.0/0, ::/0"));
        let mut c = Ipv4TunnelCfg::default();
        c.engine = "tayga".into();
        assert!(c.wg_client_snippet().contains("DNS = fd66:66::1")); // DNS64
        assert!(c.wg_server_snippet().contains("Address = 10.66.66.1/24, fd66:66::1/64"));
    }
    #[test] fn validation_rejects_junk() {
        let mut c = Ipv4TunnelCfg::default();
        c.nat64_prefix = "2001:db8::/96".into();
        assert!(c.validate().is_err());
        c = Ipv4TunnelCfg::default();
        c.nat64_prefix = "64:ff9b:1::/96".into(); // local-use: allowed
        assert!(c.validate().is_ok());
        c.wg_subnet = "8.8.8.0/24".into(); // not private
        assert!(c.validate().is_err());
        c = Ipv4TunnelCfg::default();
        c.egress_iface = "eth0;reboot".into();
        assert!(c.validate().is_err());
        c.engine = "openvpn".into();
        assert!(c.validate().is_err());
    }
    #[test] fn json_shape_and_honest_limits() {
        let j = Ipv4TunnelCfg::default().json();
        assert!(j.contains("\"resolved_engine\":\"warp\""));
        assert!(j.contains("fails closed"));
        let mut c = Ipv4TunnelCfg::default();
        c.engine = "jool".into();
        assert!(c.json().contains("464XLAT"));
        assert!(Ipv4TunnelCfg::default().systemd_unit()
            .contains("ExecStart=/usr/local/lib/grandgetta/ipv4-tunnel-setup.sh"));
    }
}
