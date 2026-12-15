<!--
Thanks for contributing to Grandgetta. Keep this PR to one logical
change. Discussion is welcome in Persian, English, or Russian.
Never include secrets, tokens, private keys, real server IPs, or live
subscription links in the code, tests, or this description.
-->

## What changed

<!-- What this PR does, in a few sentences. Link the issue it fixes. -->

Fixes #

## Why

<!-- The problem this solves. If this is a design change, link the issue
where the design was agreed. -->

## How it was tested

<!-- Paste the commands you ran and their result lines, not whole logs.
Examples:
  cd rust && cargo test
  bash tests/run-tests.sh        (must end ALL TESTS PASSED)
  bash tests/acceptance.sh
  bash tests/benchmark.sh        (for any performance claim)
If you measured performance, describe the machine. Numbers that were not
measured must be reported as not measured. -->

## Checklist

- [ ] One logical change; no unrelated edits mixed in
- [ ] Tests added or updated for the behavior change (a regression test
      for a bug fix), and the relevant suites pass
- [ ] Zero-dependency rule kept: no new crates/modules in `rust/` or
      `go/` (or a linked issue with measured justification and maintainer
      approval)
- [ ] `docs/index.html` (exact DLN Liquid Circle UI) not redesigned, or
      maintainer approval linked
- [ ] No emoji added to UI/README/docs
- [ ] No secrets, tokens, private keys, real IPs, subscription links, or
      personal data anywhere in the diff
- [ ] Docs updated for changed behavior; languages still needing the
      same update are listed below (fa/en/ru are separate files, never
      mixed)
- [ ] Version numbers / `VERSION` untouched, unless the maintainer asked

## Sensitive areas

<!-- Delete this section if it does not apply. If the PR touches crypto
or randomness, authentication/sessions, self-update, the installer,
privacy defaults, or config generation, say so here and explain the
failure mode you considered. These areas get extra review. -->

## Docs languages still needing this update

<!-- e.g. "fa done in this PR; en and ru still needed", or "none". -->
