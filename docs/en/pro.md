# Grandgetta — Pro guide

For professionals. Switch the panel to **Pro** mode (top bar).

- All 38 toggles, grouped: privacy, ultra, core, guards, IP shield, protocols.
- Privacy: encrypted inbounds only, plain HTTP/DNS blocked, no-log.
- Ultra multilayer: Tor / two-server / auto, fail-closed, health check.
  The server owner sees only the incoming IP and encrypted data.
- IP shield: CDN fronting, clean-IP scan, fragment, backup failover, rotation.
- Logs and System sections: live exact RAM (`/api/system`), load, uptime.
- Core choice: Rust (default, smallest) or Go (`go/`), Python fallback.
- Change ONE toggle at a time, then verify. See toggles.md and AI-GUIDE.md.
