# IPv4-over-tunnel for IPv6-only nodes (WARP first, NAT64 fallback)

Optional, off by default. Turn it on with the `ipv4_tunnel` toggle
(`GAK_IPV4_TUNNEL=1`) when the node has native IPv6 but no IPv4
address, and tunnel users still need IPv4 internet.

## Engine choice

1. **`auto` / `warp` — default, for truly IPv6-only nodes (Hax).**
   Cloudflare WARP is the IPv4 outbound: a wgcf WireGuard profile
   connects over the node's native IPv6 to a WARP IPv6 endpoint
   (`engage.cloudflareclient.com`, resolved to AAAA). Only tunnel
   clients' IPv4 traffic is policy-routed into WARP (routing table
   666, `Table = off`, masquerade to the WARP address); IPv6
   destinations stay on the node's native IPv6, and the server's own
   routing/inbound is untouched. If WARP dies, client IPv4 fails
   closed instead of leaking. Raw IPv4 literals work — no DNS64
   synthesis is involved. DNS is a local Unbound (tunnel clients
   only) forwarding over DoT via native IPv6.
2. **`jool` / `tayga` — NAT64 + DNS64, dual-stack nodes only.**
   A local NAT64 translator cannot invent IPv4: Jool needs an IPv4
   `pool4`, Tayga needs IPv4 NAT egress. On an IPv6-only node they
   have nowhere to send translated packets, so the generated script
   refuses to run without a global IPv4 on the egress interface.
   Jool (kernel) is faster than Tayga (userspace TUN). Clients must
   use the DNS64 resolver (`fd66:66::1`); raw IPv4 literals still
   need 464XLAT (client CLAT). A provider/public NAT64 gateway is
   the other fallback: DNS64 resolver + the provider's prefix route,
   or chain to an IPv4 node (Solare/Woiden) for a fixed exit.

WireGuard clients get a private IPv4 (`10.66.66.0/24`) and a ULA
IPv6 (`fd66:66::/64`) either way; the server enables `ip_forward`
and NAT masquerade.

## Commands

```bash
grandgetta ipv4-tunnel                 # overview + WG server/client snippets
grandgetta ipv4-tunnel --script        # full root setup script (review, then run on the node)
grandgetta ipv4-tunnel --systemd       # oneshot unit that runs the script at boot
grandgetta ipv4-tunnel --client        # WireGuard client snippet (DNS per engine)
grandgetta ipv4-tunnel --json          # machine-readable plan
grandgetta ipv4-tunnel --engine jool --iface ens3 --wg-port 51820
```

The core only generates; it never runs the setup by itself. Settings:
`ipv4_tunnel_engine` (`auto|warp|jool|tayga`, env
`GAK_IPV4_TUNNEL_ENGINE`) and `nat64_prefix` (env
`GAK_NAT64_PREFIX`) are editable in the panel settings like every
other field. `auto` = `warp`.

Prerequisites on the node for WARP: root, `wgcf`, `wireguard-tools`,
`nftables`, `iproute2`, `unbound`. If WireGuard UDP to WARP is
blocked, usque (MASQUE) is the alternative WARP client.

## Verify (from a tunnel client)

```bash
curl -4 https://ifconfig.co   # WARP IPv4 egress (auto/warp)
curl -6 https://ifconfig.co   # native IPv6 egress
curl https://example.com      # IPv4-only site
```

## Honest limits

- WARP exit IP/country is Cloudflare's choice; some destinations
  block WARP ranges. wgcf is an unofficial WARP client.
- WARP fixes egress only: a user with no IPv6 still needs a
  Cloudflare CDN / IPv4 relay in front of the node to connect in.
- Needs root on the node (sysctl, nftables, WireGuard/TUN): impossible
  on shared hosting / no-root mode.
- The exit (WARP or NAT64 gateway) sees destination IPs — the same
  trust as any VPN exit. The local resolver only answers tunnel
  clients, so queries do not leak to a public resolver in plain text.

The mirror exists too: [ipv6-tunnel](ipv6-tunnel.md) for IPv4-only nodes.
