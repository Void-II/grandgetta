# Contributing to Grandgetta

Grandgetta is a smart, lightweight, AI-friendly management layer for weak
and no-root servers: rule-based automation with honest limits, not an
autonomous AI. It is fully free forever, including commercial use. There
is no paid tier, no bounty program, and no payment promise for
contributions — people contribute because the tool is useful to them, and
contributors are credited (see Recognition below).

Project: https://github.com/tastk90/grandgetta
Persian version of this guide: [CONTRIBUTING.fa.md](CONTRIBUTING.fa.md)

## Ways to contribute

You do not need to write Rust to help. In rough order of how much the
project needs them right now:

- **Test on real hardware.** A clean-VPS install report (Ubuntu/Debian,
  root and no-root), an ARM64 run, a 24-hour soak, or carrier
  measurements from a real network are worth more than most features.
  See [docs/en/community-issues.md](docs/en/community-issues.md) for the
  current open list.
- **Report bugs with evidence.** Version, OS, install mode (root /
  no-root / shared hosting), exact command, exact output. Never include
  secrets (see below).
- **Fix bugs and small issues.** Issues labeled `good first issue` are
  scoped to be finishable without knowing the whole codebase.
- **Improve documentation.** Each language lives in its own file (see
  Language rules). A parity fix between the fa/en/ru docs is a real
  contribution.
- **Review pull requests.** Especially in the sensitive areas listed
  below.

## Development setup (one command)

Requirements: `bash`, and a Rust toolchain (`cargo`) for the core. The
core has zero dependencies, so it builds offline once the toolchain is
installed. Go is optional and only needed for the fallback core.

```bash
git clone https://github.com/tastk90/grandgetta
cd grandgetta
bash scripts/dev.sh
```

`scripts/dev.sh` builds the release binary, runs the Rust unit tests,
then starts the panel on loopback with throwaway settings/users files in
a temp directory and prints the URL:

```text
http://127.0.0.1:8787
```

Nothing in your checkout or home directory is used as live state: the
script points `GAK_SETTINGS_FILE` and `GAK_USERS_FILE` at the temp
directory and deletes it on exit. Press Ctrl-C to stop. Useful variants:

```bash
bash scripts/dev.sh --no-test        # skip cargo test, just build + serve
GG_DEV_PORT=8899 bash scripts/dev.sh # different loopback port
```

## Tests

Run the checks that match what you touched; run all of them before a
release-facing change.

```bash
cd rust && cargo test                 # unit tests (offline, std only)
bash tests/run-tests.sh               # offline suite; must end ALL TESTS PASSED
bash tests/acceptance.sh              # local acceptance: temp dir, loopback only
bash tests/benchmark.sh               # measured numbers only; no invented figures
```

Notes:

- `tests/acceptance.sh` binds 127.0.0.1 on an ephemeral port and kills
  its children on exit. Set `GG_OFFLINE=1` to skip its one network check
  (the GitHub release-asset check), and `GG_SOAK_SECS` to change the soak
  length.
- If you change behavior, add or extend a test that fails without your
  change. A fix without a regression test will be asked for one.
- Performance claims need `tests/benchmark.sh` output from the machine
  you measured on, with the machine described. Numbers that were not
  measured must be reported as not measured.

## Pull request rules

- One logical change per PR. Small PRs get reviewed; large mixed PRs
  wait.
- Describe what changed, why, and how you tested it (paste the test
  commands and their result lines, not whole logs).
- Link the issue you are fixing, if there is one. For anything larger
  than a small fix, open an issue first so the design is agreed before
  you spend time on code.
- Keep the zero-dependency rule: the Rust core (`rust/`) and the Go
  fallback (`go/`) use only the standard library. A new dependency needs
  an issue with measured justification (binary size, RAM, audit surface)
  and maintainer approval before the PR.
- Do not redesign `docs/index.html`. It is the exact DLN Liquid Circle
  UI chosen by the maintainer; changes to it need explicit maintainer
  approval in an issue first. The same applies to replacing the panel UI
  wholesale.
- No emoji in the UI or README, and please avoid emoji in docs and
  commit messages too.
- Never commit secrets, tokens, passwords, private keys, real server
  IPs, real subscription links, or personal data. If you accidentally
  commit one, say so in the PR immediately so it can be rotated —
  removing it from the diff is not enough.
- Update the docs for the behavior you changed, in the language files
  you can write correctly (see Language rules), and note in the PR which
  languages still need the same update.
- Version numbers, `VERSION`, and release tags are the maintainer's job;
  do not bump them in a PR unless asked.

## Sensitive areas (extra review)

Changes in these areas get slower, stricter review and need tests. That
is deliberate: a bug here can lock users out, leak traffic, or break
every subscription at once.

- **Crypto and randomness** — `rust/src/crypto.rs`, backup encryption
  (`rust/src/helpers/backup.rs`): SHA-256/HMAC, token generation,
  fail-closed randomness from `/dev/urandom`, encrypt-then-MAC backups.
- **Authentication and sessions** — panel token login, per-session
  tokens, CSRF checks, user tokens in `users.json` (stored hashed).
- **Self-update** — `rust/src/update.rs`: signature/checksum
  verification, rollback, never overwriting settings or user data.
- **Installer** — `install.sh`, `scripts/gak_user_mode.sh`: runs as root
  on user machines, downloads binaries, writes systemd units and cron.
- **Privacy defaults** — anything that could log user IPs, send data to
  a third party, or weaken fail-closed behavior. Telemetry and
  compatibility reports are opt-in only, forever.
- **Config generation** — a wrong generated config breaks every user of
  a server at once; generated output must be tested, not eyeballed.

If your PR touches one of these, say so at the top of the description
and explain the failure mode you considered.

## Language rules

Persian (fa), English (en), and Russian (ru) documentation are kept in
separate files and are never mixed in one file:

- `README.md` / `README.en.md`, `README.fa_IR.md`, `README.ru_RU.md`
- `docs/en/…`, `docs/fa/…` (and ru equivalents where they exist)
- `CONTRIBUTING.md` (English) and `CONTRIBUTING.fa.md` (Persian)

Write in the language you write well; a correct page in one language
beats a machine-mixed page in three. Code identifiers, commands, file
paths, and config keys stay as they are in every language. If you update
behavior docs in one language, list the other languages that need the
same change in your PR so someone can follow up.

Issues and PR discussion are welcome in Persian, English, or Russian.

## Security reports

Do not open a public issue for a vulnerability, and never post a secret,
token, private key, real server IP, or live subscription link in an
issue or PR. Follow [SECURITY.md](SECURITY.md): contact the maintainer
privately through GitHub.

## Recognition

Contributors are credited by name or GitHub handle in the README
contributors section and in the release notes of the version their work
lands in. Testing reports, documentation, translations, and reviews
count the same as code for this. If your name is missing or wrong, open
an issue and it will be fixed.

## Version plan (so you can aim your work)

- **1.1** — stable daily use: install matrix, recovery, soak, real
  protocol handshakes in the checker.
- **1.2** — modular architecture and a standard, documented API.
- **1.5** — manage other panels (3x-ui first, then Marzban/Hiddify).
- **2.0** — smart infrastructure agent with admin approval and rollback
  guardrails; nothing sensitive applies without explicit approval.
- **2.5** — plugin ecosystem.
- **3.0** — unified multi-server management.

See [ROADMAP.md](ROADMAP.md) and
[docs/en/community-issues.md](docs/en/community-issues.md) for the
concrete open work behind each step.
