# Panel

## Layout
- **Panel UI**: the **original Sanaei 3x-ui UI**, exactly as shipped
  inside 3x-ui (root install), with no custom Grandgetta theme on
  top — temporary, until the final Grandgetta UI is designed.
  `scripts/apply-theme.sh` now applies nothing and only warns about
  old theme leftovers; `ui/gak-theme.css` is intentionally empty.
- **Standalone status pages** (`ui/preview.html` at `/` and `/admin`,
  `ui/subscription.html`): only for the no-root/shared-hosting Rust
  core, which has no 3x-ui of its own. Plain live data from the Rust
  API — health, exact RSS, load, active toggles, the exact 15
  configs, auto-switch status. No sample/fake data, no custom theme.
- **Intro site**: `docs/index.html`.

## Auto-switch
The `auto` urltest/url-test group is first in sing-box/clash subs and
contains ALL 15 configs: whichever route works on the current network
connects, fastest healthy wins (generate_204 every 60s, tolerance
50ms), and death/filtering switches automatically. Never exclude the
CDN/Vision/Direct routes from auto.

## API (Rust core, `grandgetta serve`)
| Route | What it returns |
|---|---|
| `/` or `/admin` | Standalone status page (Rust core) |
| `/subscription.html` | Standalone subscription list (exact 15 configs) |
| `/api/health` | `{"ok":true,"core":"rust"}` |
| `/api/system` | Exact live RSS, system RAM, load, uptime |
| `/api/toggles` | All 38 resolved toggles as JSON |
| `/api/configs15` | Exact 15-config profile + auto-switch group |

Login: the panel binds `127.0.0.1` by default. Serving on a
non-loopback address **requires** a token — without one the server
refuses to start (fail closed):

```bash
GAK_PANEL_TOKEN='<long-random-token>' grandgetta serve --bind 0.0.0.0 --port 8787 --root ui
curl -H 'Authorization: Bearer <long-random-token>' http://<server>:8787/api/system
```

With a token set, every route except `/api/health` needs
`Authorization: Bearer <token>` (or `X-Grandgetta-Token`). The token is
read from the environment only, never a CLI flag. Put TLS (reverse
proxy / CDN) in front before exposing it to the internet — the token
travels in a header. No-root mode binds localhost.

Country labels must match the real exit country — verify each exit
after any routing change; never trust the label alone.
