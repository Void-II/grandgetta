# Auth & user-management security audit (v1.0.8 deep audit)

Scope: panel login, sessions, user tokens, users API. Code reviewed,
not production-proven.

## Verified in code + tests
- Panel token compared constant-time (`ct_eq`); never a CLI flag.
- Login exchanges panel token once for a random 32-byte session
  token (12h expiry, bounded store, logout revokes); browser stores
  only the session token.
- Login rate limit: 10 failures / peer IP / 5 min → 429.
- CSRF: state-changing POSTs require `Content-Type: application/json`
  (415 otherwise); no cookies, Bearer header only.
- DNS-rebinding guard when no token: exact loopback Host only,
  duplicate Host rejected.
- Non-loopback bind without token: refused. Short token (<16) on
  network bind: refused. Plain-HTTP warning printed.
- User tokens: shown once, only SHA-256 stored, constant-time hash
  compare; user token reaches only `/api/me` + configs15, never the
  users/settings APIs; token hash never appears in list output.

## Findings
- **F-01 (high, conditional):** loopback bind + no token + reverse
  proxy rewriting Host to a loopback value = unauthenticated admin.
  Mitigation now: loud startup warning. Real fix for operators:
  always set `GAK_PANEL_TOKEN` when any proxy fronts the panel.
  Code cannot distinguish a local browser from a Host-rewriting
  proxy, so this stays an operator requirement, documented here.
- Session tokens are bearer credentials in sessionStorage: XSS in
  the panel would steal them. Panel renders user data via
  textContent/escaping; keep it that way.
- Login rate limit is per peer IP: behind a proxy all users share
  one bucket (lockout DoS) unless the proxy is trusted to pass the
  real IP — currently not read, by design (spoofable otherwise).

## Not proven
- No penetration test, no Windows/ARM64 runtime auth test, no
  production deployment evidence. Code-complete + test-verified
  only.
