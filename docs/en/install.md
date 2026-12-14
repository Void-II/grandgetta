# Install

## Requirements
- Linux server: Ubuntu 22.04/24.04 or Debian recommended.
- RAM: ultra-nano 128-256 MB (panel only), nano 512 MB / 1 core, 1 GB+ comfortable. Disk: ~1 MB for Grandgetta itself, 5 GB+ comfortable with cores/logs.
- Root access for full install; no-root mode uses ports above 1024.
- Public IP, or NAT with forwarded TCP ports. UDP only if forwarded.

## Steps
```bash
git clone https://github.com/tastk90/grandgetta.git
cd grandgetta
bash install.sh --dry-run   # plan only, changes nothing
sudo bash install.sh
```
Read the dry-run plan first. Check profile, ports, domain, Tor country.
After install, credentials are in `/root/gak-panel-summary.txt` (chmod 600).
Never paste that file into chat or Git.

## Variants
```bash
sudo GAK_PRIVACY=1 bash install.sh        # privacy profile
sudo GAK_DOMAIN=example.com bash install.sh
sudo GAK_TOR_COUNTRY=off bash install.sh  # no Tor exit
sudo GAK_WARP=1 bash install.sh
```
Full options: [configuration](../CONFIGURATION.md).

## Verify
```bash
bash scripts/healthcheck.sh
grandgetta checker
curl -s -o /dev/null -w '%{http_code}\n' <SUBSCRIPTION_LINK>   # expect 200
```
