# Profiles

Smart intake picks one profile. Run `python3 scripts/intake.py`.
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
