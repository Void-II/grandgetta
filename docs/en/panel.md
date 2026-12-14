# Panel

## Layout
Plain admin panel in the style of 3x-ui: dark sidebar, top bar, tables.
No gradients, no glass effects. SVG icons only, no emoji.
Font: Vazirmatn. Languages are separate views: English, Persian, Russian.

## Sections
| Section | What it shows |
|---|---|
| Dashboard | Users online, usage today, ping, Tor exit, service status |
| Configs | Inbound list: protocol, port, status, copy button |
| Clients | User table: used, remaining, expiry, status, search |
| Privacy | Privacy switches (see [privacy](privacy.md)) |
| Ultra | Multilayer switches (see [multilayer](multilayer.md)) |
| Settings | Feature switches, language |
| Logs | Service log lines |

## Files
- `ui/preview.html` — panel preview / shell.
- `ui/subscription.html` — page end users see.
- `ui/gak-theme.css` — theme for Ant Design components.
- `ui/gak-i18n.js` — translations, key parity enforced by tests.
- Mascot: `assets/grandgetta.webp`, small in the sidebar header.
