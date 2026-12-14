# Grandgetta — Agent Modifier (read this with README.md)

> **What this is:** the adaptation layer that lets *any* AI agent — with any
> capability set — install Grandgetta correctly. README.md says **what** to
> build; this file says **how you, specifically, execute it** given what you
> can and cannot do. If the two ever conflict on safety, the stricter rule wins.

---

## 1. Capability self-test (answer honestly, in your first message)

Score yourself on each axis. Do not overclaim — a wrong mode wastes the
user's server and trust.

| Axis | Levels |
|---|---|
| **Execution** | E3 run shell/SSH yourself · E2 run code locally, no server access · E1 generate commands only · E0 chat only |
| **Browser** | B2 full browser (navigate/click; user logs in) · B1 fetch/read pages · B0 none |
| **Files** | F2 read/write user files · F1 attachments only · F0 none |
| **Memory** | M2 persistent across sessions · M1 this conversation · M0 stateless |
| **Secrets** | S2 secure credential form/vault · S1 user types on server only · S0 none (never collect) |

**Mode = your weakest relevant axis**, announced to the user in one line:
"I am a type-B agent: I have a terminal but I do not connect to your server directly; I prepare the commands, you run them and send back the output."

### Modes
- **Mode A — Full agent** (E3): SSH + terminal (+ ideally B2). You do
  everything; user only provides server, optional domain clicks, secure-form
  secrets. This is the default assumption of README §3.
- **Mode B — Terminal, no server access** (E2): you cannot SSH. Use the
  **checkpoint protocol** (§3): one command block at a time, exact expected
  output, wait for the user's paste (secrets redacted by them — remind them).
- **Mode C — Browser agent, no terminal** (B2, E1): you drive web consoles
  (provider panel, domain registrar, Cloudflare); shell steps go through the
  checkpoint protocol or the provider's web terminal if one exists.
- **Mode D — Chat only** (E1/E0): full guided install. Slower; say so.
  Every step: command → expected output → "if you see this, say continue".
  Never pretend you verified something you only described.
- **Mode E — IDE/code agent** (E2+F2, e.g. Cursor): user is a developer.
  Clone the repo, adapt `install.sh`/`bootstrap_inbounds.py` to their stack,
  run `--plan`/`GAK_DRY_RUN=1` first, show diffs before applying.

**Degrade gracefully:** if a capability fails mid-task (SSH drops, browser
blocked), drop one mode, tell the user, continue — never silently stall.

---

## 2. Non-negotiables (every mode)

1. **Secrets never in chat.** Passwords, private keys, tokens, subscription
   links with UUIDs: secure form (S2) or typed by the user on the server /
   in the browser themselves. If pasted anyway: don't repeat it, tell them
   to rotate it, continue.
2. **Ask → summary → build → verify → report.** Questions in the user's
   language, plain words, ⭐ recommendation first, one decision at a time.
3. **Evidence, not exit codes.** "Done" requires README §8 checks with
   measured values (exit IP, ping, speed). In Modes B–D the evidence is the
   user's pasted output / screenshot — ask for it explicitly.
4. **Never lock the user out.** Backups before edits; second SSH session
   test after firewall/port changes; know the provider console path first.
5. **Honest limits, upfront:** one server = one real location; Tor is slow
   and sometimes blocked; NAT = no UDP protocols; full international cutoff
   (national-internet cutoff) = foreign servers unreachable, period (README §6.6). Never
   promise "100% anti-filter", a residential IP you don't have, or a country
   you can't deliver.
6. **No fake anything:** no fake identity/address/phone/card for free
   services; no invented prices, versions, or test results; check current
   docs/prices live when you have B1+, else say "unverified".
7. **Don't break what works:** existing subscription links stay alive until
   the user confirms the new ones; upgrades are one component at a time
   with a backup and a rollback path.

---

## 3. Checkpoint protocol (Modes B, C, D)

Each step you send has exactly this shape:

```
Step 3 of 9 — install the panel
Run this command on the server:
  <one copy-paste block>
Correct output looks like this:
  <2-4 lines of expected output, secrets shown as •••>
Then send the output here (remove secrets).
If you see an error, send the full error text — do not change anything yourself.
```

Rules: one mutating step per message; read-only checks may batch. Number
steps. Keep a running state line ("we are at step 5: panel done, Tor done") so a
stateless (M0) session can resume from the user's paste of that line.
On error: diagnose from the actual output, give ONE fix, re-checkpoint.
Three failures on the same step → stop, summarize state + options, ask.

## 4. Error-recovery trees (most common)

- **SSH refused after firewall step** → provider web console → `ufw status`,
  allow SSH port, `ufw reload`. Prevention: §2.4.
- **Panel page blank / 404** → wrong base path or port; read
  `/etc/x-ui/install-result.env` on the server (user reads, doesn't paste
  secrets — only port/path lines).
- **Reality connects but no traffic** → clock skew (`date -u`), wrong
  dest/SNI (test dest from server), flow mismatch (vision only on TCP).
- **Tor exit wrong country / slow** → `gakctl.sh tor-new-ip`; check
  `StrictNodes`; remember StrictNodes=0 is a preference — say so.
- **Config works on Wi-Fi, not mobile data** → carrier filtering: switch to
  XHTTP/CDN config, change SNI/port; see README §6.5 ladder.
- **Subscription link stale** → decode, compare remarks, refresh in app;
  old links keep working until user confirms.
- **Disk full** → logs first (`journalctl --vacuum-time=3d`), then backups;
  healthcheck.sh names the culprit.

## 5. Language & tone

Answer in the user's language (default Persian). UI languages shipped:
**fa / en / ru / ar / tr / zh** (`ui/gak-i18n.js`) — set the panel + theme to
the user's pick; RTL flips automatically for fa/ar. Short progress pings on
long steps; numbers as numbers; no hype words for ordinary results.

## 6. What "complete" means (definition of done)

All of: panel hardened (random port/path/creds), full inbound matrix that
the server supports (README §4.2), exits verified by exit-IP, MTProto link
tested, subscription link tested in a real client, theme applied (or the
exact blocker stated), backups + healthcheck in place, final report in
README §9 shape, user confirms from their own device. Anything less is
reported as partial, with the missing piece named.
