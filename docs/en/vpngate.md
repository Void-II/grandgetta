# Free residential IP with VPNGate — automatic, inside the panel

⭐ If Grandgetta helps you, star it on GitHub: https://github.com/tastk90/grandgetta

## For users

VPNGate lists volunteers sharing their home internet. In the Grandgetta panel, open “Free residential IP (VPNGate)”, pick a country and turn it on. No signup; the rest is automatic.

- A volunteer is found and connected.
- Exit IP and ISP are checked; it is labelled “verified residential” only when `hosting=false` and the exit country matches.
- A dead volunteer is replaced automatically with another from the same country.
- It is not static and speed varies; never sell it as a static IP.

## Technical

- Module `rust/src/vpngate.rs`; public list `https://www.vpngate.net/api/iphone/` fetched with curl, filtered by country, sorted by score/speed/ping.
- The OpenVPN config (base64 field) is sanitized: code-execution/routing directives (`script-security`, `up`/`down`, `plugin`, `management`, `redirect-gateway`, `route`, …) are stripped — volunteer configs are untrusted input.
- Connect: `openvpn --route-nopull --auth-user-pass` with `vpn`/`vpn`; files under `vpngate/` beside the panel, mode 0600.
- No manual install: missing `openvpn`/`curl` are auto-installed via apt-get/apk/dnf when the panel runs as root and the user enables the feature. Without root or a package manager, status honestly returns `needs_openvpn`/`needs_curl` with the reason; a fake connection is never reported.
- Exit verification through the tunnel (`curl --interface tunX` to ip-api): `residential=true` only with `hosting=false` and exit-country match. Up to 5 volunteers are tried in order.
- Health check every 60s (process + exit); a dead volunteer is auto-replaced.
- State in `vpngate/state.json`: country, volunteer, `tun`, exit IP, ISP, `residential`, attempts, last error. Route Grandgetta outbound traffic via that `tun` device.

## Panel API (admin auth)

- `GET /api/vpngate` — status
- `POST /api/vpngate/enable` with `{"country":"JP"}`
- `POST /api/vpngate/refresh` — fresh volunteer
- `POST /api/vpngate/disable`

## Limits and trust

Exit traffic passes through the volunteer's home; the volunteer sees destinations and unencrypted traffic. This is a free/cheap residential exit, not privacy and not a static IP.

## Security risks — complete, no sugar-coating

- **The volunteer sees the exit traffic:** your server IP, destinations (domain/IP), timing/volume metadata, and any unencrypted content (HTTP). HTTPS hides content, not destinations/metadata.
- **The volunteer may be malicious:** sniffing, tampering with unencrypted traffic, fake pages, or logging. You do not know who they are and have no contract.
- **Never for sensitive use:** banking, primary accounts/email, passwords, admin panels — nothing whose exposure would hurt.
- **DNS leak:** DNS outside the tunnel leaks destinations and breaks country consistency. VPNGate is **not routed to user traffic yet** (`not_routed_to_configs_yet`), so there is no tunnel DNS enforcement or DNS-leak proof today.
- **Selected configs only:** only configs explicitly marked residential use the VPNGate tunnel (`scope=selected_residential_configs_only`); all other configs are untouched.
- **No kill-switch proof yet:** auto-disable exists in the feature logic (`auto_disabled=true`), but with VPNGate not routed to user configs there is no tunnel-tested kill-switch or fail-closed guarantee for user traffic.
- **Residential label only when verified:** `residential=true` only with `hosting=false` and exit-country match; otherwise it is unverified and must not be sold/advertised as residential.
- **Not static, no guarantee:** volunteers vanish, IPs change, speed/ping vary. Not suitable for paid subscriptions claiming static/guaranteed service.
- **One-click enable:** pick a country in the panel and press the one-click auto-enable button; OpenVPN install (when the panel is root), volunteer fetch, connect, verification and auto-replacement all happen from that click.

⭐ If Grandgetta helps you, star it on GitHub: https://github.com/tastk90/grandgetta
