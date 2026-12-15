# Grandgetta Roadmap

Honest, short, and in priority order. No dates promised.

## Now (trust & install)
- [x] Release binaries match installer names, mandatory SHA256 checks
- [x] Panel token login UI, CSRF on settings reset
- [x] CI on every push/PR, tagged releases built automatically
- [x] Authenticated backups (encrypt-then-MAC), fail-closed randomness
- [ ] Signed releases (minisign/cosign) in addition to SHA256SUMS
- [ ] Real screenshot set from a live panel (fa/en, mobile)

## Next (proof)
- [ ] End-to-end install test on a clean weak VPS in CI/manual matrix
- [ ] Checker: real protocol handshake per config type (WS done; Reality/XHTTP next)
- [ ] Split helpers.rs further (checker / backup / agent modules)

## Later
- [ ] Final Grandgetta UI (exact DLN Liquid Circle) replacing stock panel UI
- [ ] EU free-server profile with measured low ping from Iran
- [ ] Discussions + topics + About on GitHub (maintainer settings)

## Never
- Paid tier, per-server fee, user cap, fake configs, fake residential labels
