# Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| SSH permission denied | Wrong key/port | Recheck IP and SSH port; never brute-force |
| Hysteria2/WireGuard dead | UDP blocked / NAT | Expected; use TCP configs |
| Direct configs timeout, server up | Server IP filtered | Use CDN configs; add custom domain; do not reinstall |
| Subscription 404/502 | Wrong link or panel down | Copy link again; check service status |
| Tor exit slow | Normal | Light browsing only |
| Nothing works at all | National net cut | No foreign config works without in-country relay; say so |
| Port in use | Another service | `ss -tlnp`, pick a free port, re-verify |

Order: backup, change one thing, verify, rollback if broken.
