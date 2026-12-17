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
