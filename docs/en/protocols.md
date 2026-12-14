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

Rule: on NAT servers without UDP forwarding, Hysteria2, WireGuard and
TUIC will not work. Use TCP configs. Say this to the user plainly.
