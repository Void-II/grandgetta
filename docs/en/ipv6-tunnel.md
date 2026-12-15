# IPv6-over-tunnel for IPv4-only nodes (the mirror of ipv4-tunnel)

Optional, off by default. Turn it on with the `ipv6_tunnel` toggle
(`GAK_IPV6_TUNNEL=1`) when the node has native IPv4 but no IPv6
address and tunnel users still need IPv6 internet. It mirrors
[ipv4-tunnel](ipv4-tunnel.md) and both can run on one node at the
same time: their subnets and routing tables are separate
(`10.66.67.0/24` + `fd66:67::/64`, table 667, vs `10.66.66.0/24` +
`fd66:66::/64`, table 666).

## Engine choice

1. **`auto` / `warp` — default, for truly IPv4-only nodes.**
   Cloudflare WARP is the IPv6 outbound: a wgcf WireGuard profile
   connects over the node's native IPv4 to a WARP IPv4 endpoint
   (`engage.cloudflareclient.com`, A record). Only tunnel clients'
   IPv6 traffic is policy-routed into WARP (table 667, `Table =
   off`, masqueraded to the WARP address); IPv4 destinations stay
   on the node's native IPv4 and the server's own routing/inbound
   is untouched. If WARP dies, client IPv6 fails closed and never
   leaks. No account or routed prefix needed, works behind NAT
   (outbound UDP only). DNS is a local Unbound (tunnel clients
   only) forwarding over DoT via native IPv4.
2. **`broker` — 6in4 tunnel (e.g. Hurricane Electric
   TunnelBroker).** For owners who already have a tunnel account
   and want a real routed prefix / their own IPv6 addresses. Needs
   a public IPv4 on the node and IP protocol 41 passing (no NAT;
   some providers block protocol 41). The generated script refuses
   to run without a global IPv4 on the egress interface and warns
   if the broker side does not answer. Client ULA is
   NAT66-masqueraded to `<prefix>::1` on the sit interface.

6to4 and Teredo are deliberately not offered: their relays are
effectively dead and would blackhole traffic.

WireGuard clients get a private IPv4 (`10.66.67.0/24`) AND a ULA
IPv6 (`fd66:67::/64`) either way; the server does `ip_forward` +
NAT masquerade.

## Commands

```bash
grandgetta ipv6-tunnel                 # overview + WG server/client snippets
grandgetta ipv6-tunnel --script        # full root setup script (review, then run on the node)
grandgetta ipv6-tunnel --systemd       # oneshot unit that runs the script at boot
grandgetta ipv6-tunnel --client        # WireGuard client snippet
grandgetta ipv6-tunnel --json          # machine-readable plan
grandgetta ipv6-tunnel --engine broker --broker-server 216.66.80.26 --broker-prefix 2001:470:1f07:123::/64
```

The core only generates; it never runs the setup itself. Settings:
`ipv6_tunnel_engine` (`auto|warp|broker`, env
`GAK_IPV6_TUNNEL_ENGINE`), `ipv6_broker_server` (env
`GAK_IPV6_BROKER_SERVER`) and `ipv6_broker_prefix` (env
`GAK_IPV6_BROKER_PREFIX`) are editable in the panel settings like
every other field. `auto` means `warp`. The broker prefix must be
global unicast /48../64; ULA or documentation (2001:db8) prefixes
are rejected.

WARP prerequisites on the node: root, `wgcf`, `wireguard-tools`,
`nftables`, `iproute2`, `unbound`. If WireGuard UDP to WARP is
blocked, usque (MASQUE) is the alternative WARP client.

## Verify (from inside the tunnel)

```bash
curl -6 https://ifconfig.co   # IPv6 egress via WARP or broker
curl -4 https://ifconfig.co   # native IPv4 egress
curl https://ipv6.google.com  # IPv6-only site
```

## Honest limits

- WARP exit IP/country is Cloudflare's choice and some
  destinations block WARP ranges. wgcf is an unofficial client.
- Broker mode exposes the node's public IPv4 as the tunnel
  endpoint and dies behind NAT or protocol-41 filtering; keep the
  endpoint IPv4 updated in the broker panel.
- Needs root on the node (sysctl, nftables, WireGuard/sit):
  impossible on shared hosting / no-root mode.
- The egress (WARP or broker) sees destination IPs — the same
  trust as any VPN exit. The local resolver answers tunnel
  clients only, so queries never leak in plain text.
