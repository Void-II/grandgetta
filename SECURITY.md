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
