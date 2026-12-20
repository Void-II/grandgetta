# Privacy

Privacy profile (`GAK_PRIVACY=1`):
- Encrypted inbounds only: Reality/TLS, Shadowsocks 2022, Hysteria2, WireGuard.
- Plain HTTP (port 80) egress blocked.
- Encrypted DNS only: DoH/DoT. Plain DNS port 53 blocked.
- No-log: aggregate statistics only, logs in RAM with rotation.
- Signed config hash, so tampering is visible.
- Each privacy child switch can be turned off separately.

Honest limits: the server owner with root can always inspect the machine
itself. Privacy profile removes logs and plaintext; it cannot remove
root access. For that, use [multilayer](multilayer.md) ultra mode.

Install counter: opt-in only, off by default. The one-line installer
sends nothing unless you run it with `GG_TELEMETRY=1`; then one
anonymous ping (no body, empty user agent) is counted in a daily
total. `GG_NO_TELEMETRY=1` always wins.
