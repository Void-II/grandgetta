# Panel

## Layout
The panel, subscription page and intro site use Kasra's exact
**DLN Liquid Circle** UI (`ui/preview.html`, `ui/subscription.html`,
`docs/index.html` are identical copies) — liquid usage circle, glass
cards, floating dock, Vazirmatn font, SVG icons, no emoji, dark/light.
It is not the Sanaei/3x-ui panel UI.

## API (Rust core, `grandgetta serve`)
| Route | What it returns |
|---|---|
| `/` | Exact DLN Liquid Circle UI |
| `/api/health` | `{"ok":true,"core":"rust"}` |
| `/api/system` | Exact live RSS, system RAM, load, uptime |
| `/api/toggles` | All 38 resolved toggles as JSON |
| `/api/configs15` | The exact 15-config profile as JSON |

The panel server has no built-in login. Bind it to `127.0.0.1`
(`grandgetta serve --bind 127.0.0.1`) or keep it behind a firewall /
reverse proxy with authentication. No-root mode binds localhost by default.

## Files
- `ui/preview.html` — panel (exact DLN Liquid Circle).
- `ui/subscription.html` — page end users see (identical UI).
- `docs/index.html` — intro site (identical UI).
- Mascot: `assets/grandgetta.webp`.
