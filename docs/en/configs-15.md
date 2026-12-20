# The exact 15 configs — quality profile

Gak's exact list, nothing added, nothing removed. No operator names.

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

Machine-readable profile: `grandgetta configs15` (JSON, metadata only —
it contains no servers/keys and cannot connect by itself).

Real client config from the 15 subscription links (exactly 15 required;
fewer/more is an error, never a partial auto group):

```bash
grandgetta configs15 --sub-file links.txt --format clash    # all 15 incl. XHTTP (Mihomo)
grandgetta configs15 --sub-file links.txt --format singbox  # 15 outbounds + auto urltest
```

Both build 15 real proxies/outbounds plus an `auto`/`AUTO` url-test
group containing all 15 (generate_204 every 60s, tolerance 50ms), with
group members matching the proxy names/tags exactly. sing-box cannot
run XHTTP transport, so `--format singbox` fails loudly listing those
slots instead of emitting a broken config — use Clash/Mihomo or an
Xray client for the full 15.

## Quality rules

- **Main = Reality + Vision on 443**, fingerprint `chrome`, ALPN `h2,http/1.1`,
  SNI from a real high-traffic site, rotated when blocked.
- **Fragment** (tlshello, length 10-20, interval 10-20) on non-gaming configs
  against DPI. **Gaming configs: fragment/mux/padding/Tor all off** — every
  added delay hurts ping.
- **Mux off** everywhere: Vision and Hysteria2 are faster without it.
- **DNS**: fake-ip, DoH inside the tunnel, DoT fallback, plain port 53 blocked.
- **Routing**: private/LAN direct, ads/trackers blocked, gaming UDP via the
  Turkey pair only, sniffing route-only. (No tunnel-tested kill-switch
  guarantee yet.)
- **Healthcheck/failover**: `generate_204` urltest groups — auto-main,
  auto-backup, auto-fast, auto-gaming; tolerance 150 ms (50 ms gaming),
  existing connections are not interrupted on switch.
- **Server**: BBR, `tcp_fastopen`, `tcp_nodelay`, UDP relay on, MTU auto.

## Honest limits

Quality settings cannot beat physics: ping depends on distance and the
user's route. Turkey is the lowest-ping exit from Iran; America and Japan
are for content, not gaming. Hysteria2 needs forwarded UDP — on a NAT
server without UDP it cannot work, use the TCP configs there.

## Unlimited configs, any style/method (`grandgetta configs`)

The exact-15 profile above stays exact. Separately, you can add **as
many configs as you want, in any style or method**, and all of them go
into one AUTO url-test group (fastest healthy wins, dead/filtered
switches automatically):

```bash
# repeat --link forever; any scheme
grandgetta configs --link 'vless://...' --link 'vmess://...' \
  --link 'trojan://...' --link 'hysteria2://...' --format clash

# files and subscriptions accumulate (plain or base64), plus stdin
grandgetta configs --sub-file a.txt --sub-file b.txt \
  --sub https://example.com/sub --stdin --format singbox

# raw, any protocol the client knows, pasted verbatim
grandgetta configs --sub-file links.txt \
  --singbox-outbound-file outbounds.json --format singbox
grandgetta configs --sub-file links.txt \
  --clash-proxy-file proxies.yaml --format clash
```

Schemes: vless, vmess (classic base64-JSON and new style), trojan, ss,
hysteria2, tuic, anytls, socks5, http, https. Formats: `clash`,
`singbox`, `links`, `json`. Options: `--out FILE`, `--privacy`,
`--ultra tor`, `--auto-interval SECONDS` (default 60), `--strict`
(refuse partial sing-box output, e.g. XHTTP). `grandgetta gen` accepts
the same unlimited inputs and writes both sing-box and Clash files.
Panel API: `GET /api/configs`.
