# Panel

## Layout
- **Admin panel** (`ui/preview.html`, also `/admin`): distinct small
  dashboard with live data from the Rust API — health, exact RSS,
  load, active toggles, the exact 15 configs, auto-switch status.
  No sample/fake data.
- **Subscription page + intro site**: Kasra's exact **DLN Liquid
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

The panel server has no built-in login. Bind it to `127.0.0.1`
(`grandgetta serve --bind 127.0.0.1`) or keep it behind a firewall /
reverse proxy with authentication. No-root mode binds localhost.

Country labels must match the real exit country — verify each exit
after any routing change; never trust the label alone.
