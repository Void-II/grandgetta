# Toggles

41 switches. Every feature and protocol can be turned on or off alone.
Groups: privacy children, core choice (auto/manual), each protocol,
padding, SNI rotation, fingerprint, leak test, kill switch, per-user
cap, rate limit, encrypted backup, update rollback, IP shield
(CDN fronting, clean-IP scan, fragment, backup failover, IP rotation),
Stealth (WireGuard over WSS/443), IPv4-over-tunnel (WARP outbound,
NAT64 fallback, for IPv6-only nodes, see [ipv4-tunnel](ipv4-tunnel.md))
and IPv6-over-tunnel (WARP outbound, 6in4 broker fallback, for
IPv4-only nodes, see [ipv6-tunnel](ipv6-tunnel.md)).

Rule for agents: change ONE toggle at a time, then re-run verification.
Full table with env names: [configuration](../CONFIGURATION.md).
