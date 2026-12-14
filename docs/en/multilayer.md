# Multilayer (Ultra)

Ultra mode adds a second layer after your server:
- `GAK_ULTRA=tor` — exit through Tor.
- `GAK_ULTRA=two-server` — exit through a second, differently-owned server.
- `GAK_ULTRA=off` — default.

Result: the first server owner sees only the incoming IP and encrypted
data. The destination sees the second layer, not your server.
Fail-closed is on by default: if layer 2 dies, traffic stops instead of
leaking through layer 1. Health checks and failover run automatically.
Cost: Tor is slower. Use ultra for privacy, normal configs for speed.
