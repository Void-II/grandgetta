# Grandgetta Roadmap

Honest, short, and in priority order. No dates promised. Potential is
not current maturity: anything below "Now" is a goal, not a claim.

## Positioning

Grandgetta's differentiator is a smart, lightweight, AI-friendly
management layer for weak and no-root servers — rule-based automation
with honest limits, not an autonomous AI. The long-term goal is
managing other panels (3x-ui, Marzban, Hiddify) from one place, rather
than only competing as another panel. Fewer fully-stable protocols
beat many half-done ones. The Rust core is a means, not language
dogma: a component moves to another language when that is measurably
better for weak servers.

Philosophy: fully free forever, including commercial use. No paid
tier, no per-server fee, no user cap — ever. Voluntary, transparent
donations may be mentioned as a future option only; there are no
payment links and donating never unlocks features. Compatibility
reports, if ever added, are anonymous and only with explicit opt-in,
with no sensitive data. Community goals: more maintainers, a clear
contributor onboarding path, and review capacity before feature
growth.

## Version plan

- **1.0.6** — security and install fixes: fail-closed privacy,
  encrypted scheduled backups, real health, protocol toggles that
  take effect, user management in the standalone panel, ARM64 +
  musl release assets with build-provenance attestations, acceptance
  tests and an honest test matrix. (This release.)
- **1.1** — stable daily use: clean-VPS install matrix (Ubuntu/Debian,
  root and no-root), reboot/crash recovery proven, longer soak tests,
  real protocol handshakes in the checker.
- **1.2** — modular architecture and a standard, documented API.
- **1.5** — manage other panels (3x-ui first, then Marzban/Hiddify).
- **2.0** — smart infrastructure agent with admin approval and
  rollback guardrails for every sensitive change; nothing sensitive
  applies without explicit approval and a way back.
- **2.5** — plugin ecosystem.
- **3.0** — unified multi-server management.

## Now (trust & install)
- [x] Release binaries match installer names, mandatory SHA256 checks
- [x] Panel token login + per-session token, CSRF on settings reset
- [x] CI on every push/PR, tagged releases built automatically
- [x] Authenticated backups (encrypt-then-MAC, PBKDF2), fail-closed randomness
- [x] Release build-provenance attestations (GitHub) + SHA256SUMS
- [x] ARM64 and musl-static release assets, automatic selection
- [ ] Real screenshot set from a live panel (fa/en, mobile)
- [ ] Signed releases (minisign/cosign) in addition to attestations

## Next (proof)
- [ ] End-to-end install test on a clean weak VPS in CI/manual matrix
- [ ] Checker: real protocol handshake per config type (WS+TLS done; Reality/XHTTP/Hysteria2/WireGuard next)
- [ ] 24h soak and Iran-carrier measurements (not claimed until run)

## Later
- [ ] Final Grandgetta UI (exact DLN Liquid Circle) replacing stock panel UI
- [ ] EU free-server profile with measured low ping from Iran
- [ ] Multi-server management, admin roles, history charts

## Website synchronization policy (permanent)

GitHub (tastk90/grandgetta) is the single source of truth. The public
site (grandgetta.xmx.lat) must be updated automatically from GitHub
evidence only: versions, documentation, changelog entries, test
results, and feature status shown on the site must each link back to
the commit, release, or CI run that proves them. The site must never
claim more than the linked evidence shows.

The structured data source for this synchronization is
`site/website-data.json`. Every result recorded there carries its test
time, commit hash, execution environment, status
(PASS/FAIL/SKIP/BLOCKED), and a link or path to the raw evidence.
The site is to render from that file instead of hand-written claims,
so a number without evidence cannot reach the page. Until that wiring
exists — as of 2026-12-16 the public site is hand-written HTML and does
not read this file — every claim on the site must be checked against
this file and its linked evidence before publishing.

Release-candidate / experimental results (RC artifacts, PR builds,
unreleased branches, soak tests still running) must never be presented
as features of a public release; in `website-data.json` they carry an
explicit `experimental: true` label and the exact commit/run they came
from, and the current public release is recorded separately. A feature
counts as shipped only when it is in a tagged public GitHub Release.
Until then it is described as in-progress or experimental, however
green its tests look. Experimental results are not published to the
public site from an unmerged branch; they reach the site only through
the normal reviewed merge of the data file.

## Never
- Paid tier, per-server fee, user cap, fake configs, fake residential labels
- Autonomous changes to sensitive settings without admin approval + rollback
- Telemetry or compatibility reports without explicit opt-in

## Community: first 30 days after 1.0.6

- Week 1: publish 1.0.6, enable branch protection/ruleset, create the
  labels and open issues from docs/en/community-issues.md, answer
  every issue/discussion within a few days.
- Week 2: clean-VPS install matrix results (Ubuntu/Debian, root and
  no-root), fix what it finds, real screenshot set.
- Week 3: invite technical critique (Rust community, forums) with
  engineering-problem framing; Kasra approves every announcement
  before posting. No advertising, no bounty promises.
- Week 4: 1.1 scope freeze from real reports; recognize every
  contributor in README and release notes; recruit a second reviewer
  for sensitive paths.
