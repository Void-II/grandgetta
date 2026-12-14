# IP Shield

Goal: the server IP should not be visible or easy to block.
- CDN fronting (`GAK_CDN_FRONTING=1`): configs point at Cloudflare edge
  IPs (ports 443, 8443, 2053, 2083, 2087), never at the origin IP.
- Clean-IP scan: test several edge IPs, keep the working ones.
- Fragment: split the TLS ClientHello to fight SNI filtering.
- Backup failover: if one edge IP dies, the next config still works.
- IP rotation: change edge IPs without reinstalling the server.

Honest limits: direct configs still contain the server IP and can be
blocked. Cloudflare sees the origin. A custom domain on Cloudflare is
more stable than a workers.dev address.
