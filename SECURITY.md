# Security Policy

## Supported versions

Only the latest release is supported. Please update before reporting.

## Reporting a vulnerability

Do not open a public issue for a security problem. Contact the maintainer
(Gak) privately through GitHub: https://github.com/tastk90

Include: affected version, how to reproduce, and the impact you observed.
You should get a reply within a few days. Please give us a reasonable
window to fix the issue before public disclosure.

## Notes

- Panel secrets (for example `GAK_PANEL_TOKEN`) belong only on your server:
  never in Git, logs, issues, or chat.
- Release binaries are published with `SHA256SUMS.txt`; the installer
  refuses downloads it cannot verify.

## Release integrity

Release assets ship with `SHA256SUMS.txt` (mandatory verification in
the installer and updater) and GitHub build-provenance attestations:

    gh attestation verify grandgetta-<version>-linux-x86_64 --repo tastk90/grandgetta

## Review process for sensitive areas

Changes to the installer, update system, CI workflows, crypto/auth
code, backup code, or anything handling user data require maintainer
review (see `.github/CODEOWNERS`) and must pass CI, clippy
(`-D warnings`), ShellCheck, gitleaks secret scanning and CodeQL
(`.github/workflows/security.yml`). Dependabot watches GitHub
Actions, Cargo and Go modules weekly.

Branch protection for `main` (PR required, required status checks,
force-push and deletion blocked, stale approvals dismissed, admin
bypass for releases) is enabled by the maintainer after the v1.0.6
release is published, so the release itself is not locked out.
