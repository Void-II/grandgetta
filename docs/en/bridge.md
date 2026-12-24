# GrandBridge — standard upstream exits

GrandBridge turns every connection source into one standard "exit" so a server admin can pick a different upstream route per user or group; the end user keeps a normal subscription.

Sources: Firefox VPN, WebRTC (experimental adapter), Tor, WARP, SSH, VPNGate, HTTP proxy, and SOCKS5.

## Capability truth

- **Firefox VPN**: SOCKS5 CONNECT only, TCP only, web ports 80/443/8080/8443 only, no UDP. Account quota is limited and sharing the connection must be checked against Mozilla's terms; no public-sale claim is made without that check.
- **Tor and SSH**: TCP only, no UDP.
- **WARP, VPNGate, SOCKS5**: TCP and UDP (configuration dependent).
- **WebRTC/uProxy**: an old project; present-day readiness is unverified, experimental adapter only.

## Safe behavior

- **OFF by default**; a disabled module costs zero extra RAM/CPU.
- UDP never lands on a TCP-only exit (Firefox/Tor/SSH); non-web ports never land on Firefox.
- DNS is resolved only at the upstream; an exit without remote DNS is never selected.
- **Fail-closed**: with no healthy exit the route is blocked and traffic never goes Direct, unless the admin explicitly allowed it.
- Exhausted quota is skipped automatically; 3 consecutive failures mark an exit unhealthy, with automatic recovery after a successful probe.
- The pick is stable per user (steady IP while the exit is healthy) and groups are isolated.
- Exit health is probed with a real TCP connect to the local adapter.

## Ultra-optimized

One exit is exactly 32 bytes; the whole 64-exit table with precomputed masks is ~2.6 KB. Selection is bitmask AND + popcount with zero heap allocation (core benchmark: ~21.5 ns per resolve).

## Honest: not proven yet

In sandbox mode the active exit is routed through sing-box (`routed_via_singbox`, fail-closed) and can be exit-tested from the panel; WARP can be registered in one click or imported as a WireGuard config, Firefox as a SOCKS adapter or WireGuard import, Tor via the local daemon, Psiphon via a user-supplied tunnel-core binary (not bundled). Outside sandbox mode GrandBridge remains exit manager/prober/resolver only (`not_routed_to_configs_yet`). Live Firefox account/quota and WebRTC remain unverified.

If Grandgetta helps you, star it on GitHub ⭐
