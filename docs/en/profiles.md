# Profiles

Smart intake picks one profile. Run `grandgetta intake-full`.
Inputs: budget, country/carrier, user count, volume, root access,
RAM/CPU, clean IP, domain, personal vs selling, risk level.

| Profile | For whom | Notes |
|---|---|---|
| economic | Smallest budget | Cheapest server, basic configs |
| balanced | Most users | Default mix of speed and stability |
| antifilter | Heavy filtering | Xray core, XHTTP/Reality, fragment, CDN |
| selling | Selling to others | Per-user caps, rate limit, more inbounds |
| privacy | Maximum privacy | Encrypted only, no-log, ultra available |

Core choice: sing-box for nano/no-root servers, Xray for the hardest
anti-filter cases. The intake prints estimated monthly cost and warns
when the plan exceeds the stated budget.

## Automatic carrier detection

The subscription server detects the user's carrier at fetch time and
orders the same configs best-first for that carrier: locally from the
client ASN (e.g. an `X-Client-ASN` header set by a reverse proxy /
Cloudflare Worker `request.cf.asn`), ASN organisation name, or PTR
hostname. No user IP is sent to a third-party lookup and nothing is
logged. Main Iranian ASNs: Irancell 44244, MCI 197207, Mokhaberat
58224, Rightel 57218, Shatel 31549, Asiatech 43754, Mobinnet 50810.

Ordering only — no config is ever dropped and the auto url-test group
still picks the fastest healthy one. CDN on 443 always outranks
Reality on a non-standard port; Reality earns first place only on 443;
UDP is demoted (never dropped) on mobile carriers. Unknown carrier =
the original order, unchanged, so failed detection can never break a
subscription.

```bash
grandgetta carrier detect --asn 44244
grandgetta carrier order --carrier irancell --sub-file links.txt
grandgetta carrier profiles
# panel: GET /api/carrier?asn=44244  (or X-Client-ASN header)
```
