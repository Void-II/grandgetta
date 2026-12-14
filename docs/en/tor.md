# Tor optimization (ultra multilayer)

Template: `config/torrc.optimized` — one low-RAM Tor client per exit
country (`ExitNodes {us}`, StrictNodes), circuit tuning
(build timeout 20s, dirtiness 600s, new circuit 30s), stable entry
guards (3 guards, 60-day lifetime), `MaxMemInQueues 64 MB`, client-only,
no disk writes where avoidable.

Bridges: when Tor itself is filtered, enable obfs4 or snowflake in the
template with fresh bridges from bridges.torproject.org. Never ship
stale hardcoded bridge lists.

Wiring: `GAK_ULTRA=tor|auto`, `GAK_PROTO_TOR_EXIT=1`,
`GAK_ULTRA_FAIL_CLOSED=1` (connection drops if Tor drops — no silent
direct fallback), `GAK_ULTRA_HEALTHCHECK=1` (probe + auto-failover to
backup config). Server owner sees only incoming IP + encrypted data.
