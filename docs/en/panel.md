# Panel

## Layout
- **Admin panel** (`ui/preview.html`, also `/admin`): distinct small
  dashboard with live data from the Rust API — health, exact RSS,
  load, active toggles, the exact 15 configs, auto-switch status.
  No sample/fake data.
- **Subscription page + intro site**: Gak's exact **DLN Liquid
  Circle** UI. It has ONE source file, `docs/index.html`;
  `ui/subscription.html` is a tiny loader and the Rust panel server
  serves `docs/index.html` for the subscription route. No duplicated
  179 KB copies. It is not the Sanaei/3x-ui panel UI.

## Auto-switch
The `auto` urltest/url-test group is first in sing-box/clash subs and
contains ALL 15 configs: whichever route works on the current network
connects, fastest healthy wins (generate_204 every 60s, tolerance
50ms), and death/filtering switches automatically. Never exclude the
CDN/Vision/Direct routes from auto.

## API (Rust core, `grandgetta serve`)
| Route | What it returns |
|---|---|
| `/` or `/admin` | Admin panel (distinct) |
| `/subscription.html` | Exact DLN Liquid Circle UI |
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
