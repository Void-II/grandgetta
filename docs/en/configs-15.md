# The exact 15 configs — quality profile

Kasra's exact list, nothing added, nothing removed. No operator names.

| # | Config | Role | Protocol |
|---|---|---|---|
| 1 | Canada · Toronto 01 | main | VLESS + Reality + Vision, TCP 443 |
| 2 | America · New York 01 | main | VLESS + Reality + Vision, TCP 443 |
| 3 | America · Los Angeles 02 | heavy-filter backup | VLESS + XHTTP + Reality |
| 4 | America · Chicago 03 | fast UDP | Hysteria2 (QUIC/UDP, BBR) |
| 5 | Germany · Frankfurt 01 | main | VLESS + Reality + Vision, TCP 443 |
| 6 | Germany · Frankfurt 02 | heavy-filter backup | VLESS + XHTTP + Reality |
| 7 | Germany · Berlin 03 | CDN-ready | VLESS + WS + TLS 443 |
| 8 | Sweden · Stockholm 01 | main | VLESS + Reality + Vision, TCP 443 |
| 9 | Japan · Tokyo 01 | heavy-filter backup | VLESS + XHTTP + Reality |
| 10 | France · Paris 01 | main | VLESS + Reality + Vision, TCP 443 |
| 11 | Finland · Helsinki 01 | fast UDP | Hysteria2 (QUIC/UDP, BBR) |
| 12 | Italy · Milan 01 | TLS fallback | Trojan + TLS 443 |
| 13 | Britain · London 01 | main | VLESS + Reality + Vision, TCP 443 |
| 14 | Turkey · Istanbul 01 | gaming, low ping | VLESS + Reality + Vision, TCP 443 |
| 15 | Turkey · Istanbul 02 | gaming, low ping | Hysteria2 (QUIC/UDP, BBR) |

Machine-readable profile: `grandgetta configs15` (JSON).

## Quality rules

- **Main = Reality + Vision on 443**, fingerprint `chrome`, ALPN `h2,http/1.1`,
  SNI from a real high-traffic site, rotated when blocked.
- **Fragment** (tlshello, length 10-20, interval 10-20) on non-gaming configs
  against DPI. **Gaming configs: fragment/mux/padding/Tor all off** — every
  added delay hurts ping.
- **Mux off** everywhere: Vision and Hysteria2 are faster without it.
- **DNS**: fake-ip, DoH inside the tunnel, DoT fallback, plain port 53 blocked.
- **Routing**: private/LAN direct, ads/trackers blocked, gaming UDP via the
  Turkey pair only, kill switch on, sniffing route-only.
- **Healthcheck/failover**: `generate_204` urltest groups — auto-main,
  auto-backup, auto-fast, auto-gaming; tolerance 150 ms (50 ms gaming),
  existing connections are not interrupted on switch.
- **Server**: BBR, `tcp_fastopen`, `tcp_nodelay`, UDP relay on, MTU auto.

## Honest limits

Quality settings cannot beat physics: ping depends on distance and the
user's route. Turkey is the lowest-ping exit from Iran; America and Japan
are for content, not gaming. Hysteria2 needs forwarded UDP — on a NAT
server without UDP it cannot work, use the TCP configs there.
