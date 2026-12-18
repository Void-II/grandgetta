# Release Policy

Grandgetta follows [Semantic Versioning 2.0.0](https://semver.org).

## Versions

- **Latest stable** is recorded in `STABLE_VERSION` (currently `1.0.9.5`, released 2026-12-18 as GitHub Latest).
  Every public default — installer pin, install docs, README badge,
  website — points at the latest stable, never at an unreleased
  development version.
- **Development version**: fixes for the next patch land on `main`
  after review; `VERSION`/`STABLE_VERSION` and the Go core constant
  move only in the release-preparation change. Public versions may
  be four-part (e.g. `1.0.9.5`); `rust/Cargo.toml` carries the SemVer
  core (`1.0.9`) and the binary reports the public version.
  Unreleased work must never be advertised as a release.
- **Internal candidates** use the prerelease sequence
  `1.0.9-rc.1`, `1.0.9-rc.2`, … They exist only as short-lived
  GitHub Actions artifacts (binaries, source, `MANIFEST.json`,
  `SHA256SUMS.txt`, attestation where the trigger allows it).
  No public tag and no GitHub Release is created for a candidate,
  and no candidate is published without the maintainer's explicit
  approval.
- The public version is **not** incremented for individual fixes or
  commits. Promotion `1.0.9-rc.N → 1.0.9` happens once, with explicit
  maintainer approval, after the release gates below pass; at that
  moment `STABLE_VERSION`, the installer pin, docs, README and site
  move together in the same change.

## SemVer rules

- **PATCH** (`1.0.x`): backward-compatible bug and security fixes.
- **MINOR** (`1.x.0`): backward-compatible functionality.
- **MAJOR** (`x.0.0`): incompatible public interfaces or
  architectural changes.
- Prerelease precedence follows SemVer: `1.0.9-rc.1 < 1.0.9-rc.2 <
  1.0.9`. The updater implements this ordering.

## Changelog

`CHANGELOG.md` / `CHANGELOG.fa.md` separate **Unreleased** changes
from **Released** versions. Nothing under Unreleased may be worded
as shipped.

## Release gates (all required, evidence bound to commit + binary SHA256)

1. Unit/integration/operational/security tests green in CI on the
   exact candidate commit; SKIP/BLOCKED items listed with reasons,
   never counted as PASS.
2. Real-engine traffic tests (Xray; sing-box within its verified
   capability limits) with negative controls.
3. A continuous 24-hour soak of the exact candidate binary on
   stable infrastructure (see `tests/soak.sh`), followed by a
   72-hour soak when infrastructure allows. A reboot invalidates an
   uninterrupted soak; interrupted runs are classified separately
   and never combined. Recovery-after-reboot is tested separately
   (service restart), never by rebooting a production host.
4. No unresolved HIGH audit finding; undefined findings are
   reported as UNDEFINED, never invented or marked fixed.
5. Performance measured against the previous stable (binary size,
   idle/peak RSS, CPU, startup, API latency, 1/10/50 users).
   A 128 MB compatibility claim requires full-stack testing under
   an enforced memory limit.
6. Website and docs synchronized with verified capabilities only;
   experimental results labelled experimental, never attributed to
   the public release (`site/website-data.json`).

## Restrictions

No merge to `main`, no public tag, no public release and no
force-push without explicit maintainer approval. Security is never
weakened to make tests pass, and evidence is never fabricated: an
unrun test is not a passed test.

## Branch protection

`main` should be protected (required CI checks, no force-push).
Enabling protection needs the maintainer's GitHub approval and is
tracked as a maintainer action; until it is enabled, merges to
`main` require green CI by policy, not by enforcement.
