# Protocols

| Protocol | Transport | Needs UDP | Notes |
|---|---|---|---|
| VLESS + Reality | TCP 443 | No | Main config, hardest to detect |
| VLESS + XHTTP + Reality | TCP | No | Backup for heavy filtering |
| VLESS + WS + TLS (CDN) | TCP 443/8443/2053/2083/2087 | No | Behind Cloudflare, hides origin IP |
| Trojan | TCP | No | TLS-based fallback |
| Shadowsocks 2022 | TCP/UDP | Optional | Simple, fast |
| Hysteria2 | UDP | Yes | Fast on lossy links; impossible on NAT without UDP |
| WireGuard | UDP | Yes | Native VPN; impossible on NAT without UDP |
| TUIC v5 | UDP | Yes | Client export |
| MTProto | TCP | No | Telegram proxy only |
| SOCKS5 / HTTP | TCP | No | Per-app proxy |
| Stealth (WireGuard over WSS) | TCP 443 | No (client side) | Optional, off by default: WireGuard UDP wrapped in WebSocket+TLS (WStunnel), Windscribe-style, for networks blocking UDP/WireGuard. Needs a domain + TLS cert; slower than native WireGuard (TCP head-of-line blocking). `grandgetta stealth --domain vpn.example.com` prints server/client commands; `GAK_PROTO_STEALTH=1` enables the toggle and implies the WireGuard inbound. wstunnel binary is external, not bundled. |
| IPv4-over-tunnel (WARP/NAT64) | IPv6 egress | No | Optional, off by default: gives tunnel users IPv4 internet on an IPv6-only node. Default `auto` = Cloudflare WARP outbound over native IPv6 (wgcf WireGuard, policy-routed table 666, fail-closed; raw IPv4 literals work, IPv6 stays native). `jool`/`tayga` NAT64+DNS64 only on dual-stack nodes (local NAT64 needs an IPv4 pool/egress). WireGuard clients get private IPv4 + ULA IPv6; local Unbound DNS; ip_forward + masquerade included. `grandgetta ipv4-tunnel --script` generates the root setup; `GAK_IPV4_TUNNEL=1` enables the toggle. Needs root. See docs/en/ipv4-tunnel.md. |
| IPv6-over-tunnel (WARP/6in4) | IPv4 egress | No | Optional, off by default: gives tunnel users IPv6 internet on an IPv4-only node (mirror of IPv4-over-tunnel). Default `auto` = Cloudflare WARP outbound over native IPv4 (wgcf WireGuard, policy-routed table 667, fail-closed; IPv4 stays native, works behind NAT). `broker` = 6in4 to a tunnel broker (e.g. Hurricane Electric) with a real routed prefix + NAT66; needs public IPv4 and IP protocol 41. WireGuard clients get private IPv4 + ULA IPv6 (10.66.67.0/24, fd66:67::/64 — no clash with ipv4-tunnel); local Unbound DNS; ip_forward + masquerade included. `grandgetta ipv6-tunnel --script` generates the root setup; `GAK_IPV6_TUNNEL=1` enables the toggle. Needs root. See docs/en/ipv6-tunnel.md. |

Rule: on NAT servers without UDP forwarding, Hysteria2, WireGuard and
TUIC will not work. Use TCP configs. Say this to the user plainly.
