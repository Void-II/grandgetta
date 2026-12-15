# Open community issues after 1.0.6

These are the real open work items after the 1.0.6 release, written so a
contributor can pick one up without prior context. They follow the
version plan: 1.1 stable daily use, 1.2 modular + standard API, 1.5
manage other panels, 2.0 smart agent with admin approval + rollback, 2.5
plugins, 3.0 multi-server.

**Maintainer note:** the labels and GitHub issues below still need to be
created on GitHub by the maintainer (the tooling used to prepare this
file could not create them). Until then, this file is the canonical list:
claim an item by opening an issue with the exact title below, or comment
on the issue once it exists. Labels used: `good first issue`,
`help wanted`, `architecture`, `testing`, `ui`.

General rules for every item: no secrets, real server IPs, or live
subscription links in reports; measured numbers only, with the machine
described; fa/en/ru documentation stays in separate files, never mixed;
`docs/index.html` (the exact DLN Liquid Circle UI) is not redesigned.
Grandgetta is fully free forever including commercial use; there is no
bounty or payment promise attached to any item — contributors are
credited in the README and release notes.

## 1. Clean-VPS install matrix: Ubuntu and Debian, root and no-root

- **Labels:** `testing`, `help wanted`
- **Scope:** Run `install.sh` from scratch on clean Ubuntu 22.04/24.04 and
  Debian 11/12 images, in root mode and in no-root user mode, on the
  weakest size available (ideally 512 MB RAM / 1 core). Record every
  prompt, failure, and manual step. Fix installer bugs found, or file them
  as separate bug reports with evidence. This is the core 1.1 gate.
- **Acceptance:** A results table (OS × mode × pass/fail) added to the
  test-matrix doc, with the exact commands used and panel health output
  per cell; every failure either fixed in a PR or filed as a linked bug;
  no cell claimed as passing without a run behind it.

## 2. ARM64 hardware test

- **Labels:** `testing`, `help wanted`
- **Scope:** 1.0.6 ships ARM64 release assets, but they need a run on real
  ARM64 hardware (or a real ARM64 VPS, not emulation): install, panel
  login, user creation, checker run, backup create/restore, update check.
  Note CPU model, RAM, OS, and binary size/RSS from
  `tests/benchmark.sh`.
- **Acceptance:** A report with machine details and the commands above
  passing, or bug reports for whatever fails; benchmark row for ARM64
  added from measured output only.

## 3. Checker: real Reality handshake

- **Labels:** `help wanted`
- **Scope:** The checker (`rust/src/helpers/checker.rs`) probes TCP/TLS/WS
  today. Add a real Reality handshake check so a Reality config is only
  reported working when the handshake actually completes. Zero
  dependencies: native implementation or delegation to a present system
  tool, fail-closed and honestly reported when neither is possible.
- **Acceptance:** Unit tests with recorded fixtures (valid handshake,
  wrong key/short-id, unreachable dest); checker output distinguishes
  "handshake ok", "handshake failed", and "not checked" — never reports
  ok for a probe it did not run; docs updated in en, with fa/ru follow-ups
  listed.

## 4. End-to-end Hysteria2 and WireGuard tests

- **Labels:** `testing`, `help wanted`
- **Scope:** Prove the generated Hysteria2 and WireGuard configs work end
  to end: generate from a local panel, connect a real client on loopback
  or a test VPS, pass traffic, and confirm the checker agrees with
  reality. Include the UDP-blocked failure case so the error message is
  honest.
- **Acceptance:** A repeatable script or documented procedure in `tests/`
  (skipping cleanly when binaries are absent), plus a report of one real
  run per protocol with versions; generated-config bugs found are fixed
  or filed.

## 5. 24-hour soak test on a weak server

- **Labels:** `testing`
- **Scope:** Run the panel plus a core on a 512 MB / 1-core server (or a
  cgroup-limited equivalent) for 24 hours with periodic checker,
  autoheal, and user traffic. Track RSS over time, restarts, log growth,
  and whether cron jobs (checker 15 min, autoheal 5 min, backup, update
  check) behave. `tests/acceptance.sh` soak (`GG_SOAK_SECS`) is the short
  version; this is the long one.
- **Acceptance:** A soak report with start/end RSS, peak RSS, restart
  count, and any leak or failure reproduced as a bug; results added to
  the test-matrix doc. No "stable" claim without the 24 hours behind it.

## 6. Iran carrier measurements

- **Labels:** `testing`, `help wanted`
- **Scope:** Measure, from real Iranian networks (mobile carriers and
  fixed-line), which generated configs connect, handshake latency, and
  how carrier-aware ordering (`rust/src/carrier.rs`) performs versus the
  original order. Measurements only — no user IPs, no subscription links,
  no personal data in the report.
- **Acceptance:** A dated table per carrier: config type, connect
  success, latency range, sample count; ordering rules adjusted only
  where the data supports it, with the data linked in the PR. Unknown or
  unmeasured carriers stay in original order.

## 7. Screenshot set: fa/en, desktop and mobile

- **Labels:** `ui`, `good first issue`
- **Scope:** Capture a real screenshot set from a live panel (demo data
  only, no real users/IPs): dashboard, users, settings/toggles,
  subscription page — in Persian (RTL) and English, desktop and mobile
  widths. Replace placeholder imagery in the READMEs.
- **Acceptance:** Images committed under `assets/` with descriptive
  names, referenced from the fa and en READMEs respectively (never
  mixed), each showing demo data only; file sizes kept reasonable for
  slow connections.

## 8. Signed releases: minisign or cosign

- **Labels:** `architecture`, `help wanted`
- **Scope:** Releases already carry SHA256SUMS and build-provenance
  attestations. Add independent signing (minisign or cosign — propose
  which, with reasoning about key custody and offline verification) and
  teach `install.sh` / `update.rs` to verify the signature fail-closed
  when present, without breaking existing installs.
- **Acceptance:** Design agreed in the issue before code; signed release
  assets; installer refuses a bad signature in a test; verification
  instructions documented for users in en, fa/ru follow-ups listed. This
  is a sensitive area: extra review applies.

## 9. Split helpers.rs further

- **Labels:** `architecture`, `good first issue`
- **Scope:** `rust/src/helpers.rs` is the largest file in the tree
  (~3,300 lines) even after checker/backup were split out. Extract one
  coherent module at a time (for example JSON, profiles, config
  generation, guards) with behavior unchanged — the 1.2 modularization
  groundwork. One module per PR.
- **Acceptance:** `cargo test` and `tests/run-tests.sh` pass unchanged;
  no behavior diff (same CLI output for the touched commands); each PR
  moves one module and updates `ARCHITECTURE.md`'s module list.

## 10. Standard API design for 1.2

- **Labels:** `architecture`, `help wanted`
- **Scope:** Design the standard, documented management API planned for
  1.2: resource model (server, users, configs, health, settings), auth
  (panel token vs scoped tokens), versioning, error format, and how an
  external assistant or another panel talks to Grandgetta safely.
  Design document first, implementation after agreement.
- **Acceptance:** An RFC-style doc in `docs/en/` covering the points
  above, with explicit non-goals and the approval/rollback rules for
  sensitive operations; maintainer sign-off recorded in the issue before
  implementation PRs start.

## 11. 3x-ui adapter research for 1.5

- **Labels:** `architecture`, `help wanted`
- **Scope:** Research how Grandgetta would manage an existing 3x-ui
  install (the 1.5 goal, before Marzban/Hiddify): its API/database
  surface, auth model, what can be read safely (inbounds, clients,
  traffic) versus written, upgrade/rollback risks, and license
  considerations. Read-only research; no code that mutates a 3x-ui
  install yet.
- **Acceptance:** A research doc with a capability matrix (read/write per
  resource), the safest integration route, open questions, and a
  proposed first read-only milestone; claims backed by 3x-ui docs or a
  test install, with versions named.

## 12. History charts in the panel

- **Labels:** `ui`, `help wanted`
- **Scope:** The panel shows live stats from `/proc`; add lightweight
  history (RAM, CPU load, traffic per user where available) with storage
  that fits weak servers: bounded ring buffer or small append file, no
  database, no chart library dependency. Respect the exact DLN Liquid
  Circle UI direction; do not redesign `docs/index.html`.
- **Acceptance:** History survives panel restart, storage is capped and
  documented, overhead measured with `tests/benchmark.sh` on a weak
  profile; fa/en labels both correct (separate language files).

## 13. Multi-server design (3.0 groundwork)

- **Labels:** `architecture`
- **Scope:** Design unified multi-server management before any code: trust
  model between a controller and managed nodes, what state lives where,
  how approval + rollback (2.0) extends across servers, failure behavior
  when a node is unreachable, and how this composes with managing other
  panels (1.5). Design only.
- **Acceptance:** A design doc with threat model, state ownership table,
  and phased milestones that do not require rewriting the single-server
  core; open questions listed explicitly instead of papered over.

## 14. fa/ru documentation parity audit

- **Labels:** `good first issue`, `help wanted`
- **Scope:** Compare `docs/fa/` and the Russian README against
  `docs/en/` page by page: missing pages, stale instructions (old
  version numbers, changed commands), and untranslated sections. Fix
  what you can write correctly; list the rest. Languages stay in
  separate files, never mixed.
- **Acceptance:** A parity checklist (page × fa status × ru status)
  committed or linked in the issue; every "done" cell verified against
  current behavior; remaining gaps filed as follow-up issues.

## 15. Clippy warnings cleanup

- **Labels:** `good first issue`
- **Scope:** Run `cargo clippy` on the Rust core and fix the warnings in
  small, reviewable batches (one module or one warning class per PR).
  Behavior must not change; where a warning points at a real bug, say so
  and add a regression test. Note: clippy is a dev tool only — the core
  keeps zero dependencies.
- **Acceptance:** Warning count before/after in the PR description,
  `cargo test` green, no `#[allow(...)]` added without a comment
  explaining why the warning is wrong for this code.
