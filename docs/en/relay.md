# Relay tutorial: free sites, step by step

A relay is a middleman: the user connects to the relay, the relay passes
traffic to your main server and returns the answer. The main server's IP
never appears in the config.

![Step 1 choose relay type](images/relay/step1.svg)

## When do you need a relay?

- The main server's IP is filtered, or you do not want it visible.
- The main server is IPv6-only or has no open inbound port.
- A middleman closer to the user gives lower ping.

## The rule before you start

No relay stops the relay itself from being identified or accessed. A relay
is disposable: if it burns, you replace it and the main server stays put.
So **never put the panel, database, private keys or main password on the
relay** — forwarding only. The relay (and any CDN) does see the main
server's IP.

In every example replace: `YOUR_DOMAIN` your domain, `ORIGIN_IP` the main
server IP, `ORIGIN_PORT` the config port on the main server, `RELAY_PORT`
the port on the relay.

## Which relay fits you?

| Type | Where | Carries | Does not carry |
|---|---|---|---|
| CDN front | Cloudflare / Gcore | WS and XHTTP configs over TLS | REALITY, UDP, Hysteria2 |
| Linux relay | Altare / Solare / Vertex / KataBump / switched.cloud | TCP (UDP if the host allows) | whatever the host blocks |
| Worker | Cloudflare Workers | HTTP and WebSocket | raw TCP, UDP, REALITY |
| Shared hosting | PythonAnywhere / alwaysdata / InfinityFree / HelioHost / Serv00 | subscription page / redirect only | the VPN itself |
| Serverless HTTP | Cloudflare Pages / Deno Deploy / Vercel / Netlify / Render | limited HTTP and WebSocket | raw TCP, UDP, REALITY |
| Static page | GitHub Pages / Cloudflare Pages / Netlify / Vercel | subscription page and download links | any VPN traffic |
| cPanel + Grandgetta C | PHP hosting | XHTTP, TCP only (beta) | UDP, REALITY |

---

## 1) CDN front with Cloudflare (free)

![Step 2 CDN front](images/relay/step2.svg)

For **VLESS+WS+TLS** and **XHTTP+TLS** configs. REALITY does not pass a CDN.

1. You need a domain; the Persian guide lists free options:
   [free domains](../fa/free-domains.md).
2. Create an account at cloudflare.com (email + password, no card),
   click **Add a site**, enter the domain, pick the **Free** plan.
3. Put the nameservers it gives you in your domain panel and wait for activation.
4. In Cloudflare, **DNS → Records → Add record**:
   - Type: `A` — Name: `relay` — IPv4: `ORIGIN_IP` — Proxy status: **Proxied (orange)**
5. **SSL/TLS → Overview**: set mode to **Full** (the main server needs a certificate).
6. On the main server, enable the WS/XHTTP config on port 443 and set the
   panel CDN domain to `relay.YOUR_DOMAIN`
   (or env `GAK_CDN_FRONTING=1` and `GAK_CDN=relay.YOUR_DOMAIN`).
7. User config: Address = `relay.YOUR_DOMAIN`, Port = `443`,
   SNI and Host = `relay.YOUR_DOMAIN`, Path = your WS/XHTTP path.

Allowed Cloudflare ports: 443, 8443, 2053, 2083, 2087.
Limits: Cloudflare sees the origin IP, and its terms prohibit running a
VPN/proxy service on its network — account-ban risk is real. A custom
domain is steadier than `workers.dev`.

## 2) CDN front with Gcore (free up to 1 TB/month)

Gcore's free allowance (checked December 2026): **1 TB** of CDN traffic
per month, no card to start. That usually covers a personal relay or a
few light users; heavy users burn it fast. Beyond 1 TB it bills, so set
a usage alert and check consumption weekly in the Gcore panel; near the
cap, swap the relay or stop the traffic.

Step by step:

1. Create an account at gcore.com (email + password; if it demands a
   card, that path is closed) and open **CDN → Resources**.
2. Click **Create CDN resource**:
   - Domain: `relay.YOUR_DOMAIN`
   - Origin: `ORIGIN_IP` or the main server domain, port `443`
   - Origin protocol HTTPS; enable **SSL** between user and Gcore
     (Gcore's Let's Encrypt certificate or your own).
3. Turn cache off for the config path: **Cache → Cache rules**, set the
   WS/XHTTP path (e.g. `/ws*`) to **Bypass / No cache** — caching a
   WebSocket breaks the connection. Keep the `Host` header as
   `relay.YOUR_DOMAIN` and enable WebSocket in the resource settings.
4. In your domain DNS add a CNAME: `relay` → the address Gcore gives
   you (like `cl-xxxx.gcorecdn.com`), then wait for activation:

```bash
dig +short relay.YOUR_DOMAIN
curl -I https://relay.YOUR_DOMAIN/
```

5. On the main server, **VLESS+WS+TLS** or **XHTTP+TLS** must listen on 443.
6. User config as with Cloudflare: Address, SNI and Host =
   `relay.YOUR_DOMAIN`, Port = `443`, Path = your WS/XHTTP path.
7. Run the final test below and watch **CDN → Statistics**; that usage
   number is what counts against the 1 TB cap.

⚠️ Never hand users the raw `*.gcorecdn.com` address; it is filtered in
Iran. Always front it with your own domain. WS/XHTTP only, no REALITY/UDP.

### Free CDNs like Gcore

![Free CDN step](images/relay/step2.svg)

| Site | Free cap (checked December 2026) | Relay note |
|---|---|---|
| Gcore | 1 TB CDN traffic/month | section above; your domain in front, never the raw address |
| Tencent EdgeOne | Free limited beta: unmetered traffic/requests, no SLA, 1 site, Edge Functions up to 3M | Cloudflare-like; WS/XHTTP, read the proxy terms |
| QUIC.cloud | Free plan: unmetered bandwidth on the restricted US/EU network | mostly WordPress sites; test WS before trusting it |
| ArvanCloud | free plan around 50 GB traffic and 1M requests/month (exact figure in panel) | Iranian CDN, good domestic ping; its own terms/verification |
| Amazon CloudFront | always free: 1 TB data transfer out + 10M requests/month | AWS account requires a card; no card = path closed |
| Bunny.net / Fastly / KeyCDN / CDN77 | no permanent free tier; trial/limited credit | short tests only |
| jsDelivr / Statically | free static files from GitHub | not a relay; subscription page/files only |

Every CDN follows the same steps: register `relay.YOUR_DOMAIN` in the
CDN panel, set the origin to the main server on 443, disable cache for
the WS/XHTTP path, put the record the CDN gives you in DNS, and test:

```bash
dig +short relay.YOUR_DOMAIN
curl -I https://relay.YOUR_DOMAIN/
# User config: Address/SNI/Host = relay.YOUR_DOMAIN, Port = 443
# Path = main server WS/XHTTP path; REALITY and UDP never pass a CDN
```

Check traffic weekly; a free CDN either cuts off or bills when the cap
ends. Turn the usage alert on the first day.

---

## 3) Linux relay on a free server (TCP/UDP)

![Step 3 Linux relay](images/relay/step3.svg)

The most complete relay: a small Linux box that only forwards traffic.
Get the free server from one of these (you sign up yourself, no card,
never fake details):

- **Altare**: free Ubuntu sandbox, 4 GB RAM — step-by-step: [altare.md](altare.md)
- **Solare** (me.solare.cc): free VPS with root SSH; shared IP with NAT
  forwarded ports and no UDP forwarding. Your `RELAY_PORT` is the forwarded port.
- **Vertex Nodes** (vertexnodes.top): free tier is IPv6-only and login is
  via Discord; for IPv4 users put Cloudflare in front (section 1).
- **KataBump** (dashboard.katabump.com): very small (~308 MB RAM), manual
  renewal every 4 days; miss it and the server sleeps.
- **switched.cloud**: free only for the first days, then daily tokens;
  fine for testing, not for customers.
- **Oracle / Google / AWS**: free tiers exist but require a card; if you
  will not give one, that path is closed.

### Step by step on the relay

1. SSH in: `ssh root@RELAY_IP` (address and port from that site's panel).
2. Install HAProxy (the TCP forwarder):

```bash
apt update && apt install -y haproxy
```

3. Create `/etc/haproxy/haproxy.cfg` (`nano /etc/haproxy/haproxy.cfg`, paste):

```haproxy
global
    maxconn 4096
defaults
    mode tcp
    timeout connect 10s
    timeout client 1h
    timeout server 1h
frontend relay_in
    bind *:RELAY_PORT
    default_backend main_server
backend main_server
    server main ORIGIN_IP:ORIGIN_PORT check
```

4. Start it and make it stick:

```bash
haproxy -c -f /etc/haproxy/haproxy.cfg   # config test; must say valid
systemctl enable --now haproxy
```

No root? Run `haproxy -f ~/haproxy.cfg -D`, put it in an `@reboot` cron,
and pick a port above 1024.

5. UDP too (only if the host allows UDP; Solare does not):

```bash
apt install -y socat
socat UDP4-LISTEN:RELAY_PORT,fork,reuseaddr UDP4:ORIGIN_IP:ORIGIN_PORT &
```

6. Nothing changes on the main Grandgetta server; only the user config:
   Address = relay IP or domain, Port = `RELAY_PORT`, everything else
   (UUID, SNI, REALITY key) stays the same.

### Main server has no inbound? Reverse SSH tunnel

If the main server sits behind NAT, connect out from it to the relay so
the relay sends traffic back through that tunnel:

```bash
# on the main server:
ssh -N -R RELAY_PORT:127.0.0.1:ORIGIN_PORT root@RELAY_IP
```

Now anyone connecting to `RELAY_IP:RELAY_PORT` reaches the main config.
For persistence, wrap the same command in a systemd service or `autossh`.

---

## 4) Cloudflare Worker relay (HTTP/WebSocket only)

![Step 4 worker and shared hosting](images/relay/step4.svg)

Workers free plan (checked December 2026): **100,000 requests/day**.
Cloudflare's terms prohibit building a VPN/proxy on its network; this
route carries account-ban risk and only fits WS/XHTTP, not REALITY/UDP.

1. In the Cloudflare dashboard: **Workers & Pages → Create → Create Worker**,
   name it (e.g. `relay`) and click **Deploy**.
2. Click **Edit code**, delete everything, paste this; change only line 1:

```js
const ORIGIN = "https://ORIGIN_DOMAIN:ORIGIN_PORT";
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const target = new URL(ORIGIN);
    url.hostname = target.hostname;
    url.port = target.port;
    return fetch(url, request);
  }
};
```

3. Click **Deploy**. Your worker address is `relay.YOUR_SUBDOMAIN.workers.dev`.
4. User config: Address, SNI and Host = that worker address, Port = `443`,
   Path = the main server WS/XHTTP path. A custom domain on the worker
   (Workers → Settings → Domains & Routes) is steadier than `workers.dev`.

## 5) PythonAnywhere and shared hosting: not a VPN relay

PythonAnywhere's free plan (checked December 2026): one web app, one
worker, outbound internet only to allowlisted sites over HTTP(S), and the
web app sleeps after a month unless renewed. **VPN configs do not pass
through it** — no raw TCP, no UDP, no REALITY.

Its right job: subscription page and redirect. Steps:

1. Create a free **Beginner** account at pythonanywhere.com (no card).
2. **Web → Add a new web app → Manual configuration → Python 3.x**.
3. Open the WSGI file from that page and paste:

```python
def application(environ, start_response):
    start_response("302 Found", [("Location", "https://YOUR_DOMAIN/sub/YOUR_TOKEN")])
    return [b""]
```

4. Click **Reload**. Now `YOUR_NAME.pythonanywhere.com` sends users to the
   main server's subscription page. VPN traffic itself goes via the main server.

## 6) cPanel/PHP hosting with Grandgetta C (beta)

The C edition is for shared PHP hosting; its engine is XHTTP packet-up:
real VLESS/Trojan traffic, **TCP only**, no UDP, no REALITY. It is beta,
and every live session holds one PHP worker — the host worker cap is your
concurrency cap. Some hosts forbid proxying and suspend the account.

1. Upload the Grandgetta C ZIP in cPanel **File Manager** into your domain
   folder and Extract it.
2. Open the domain, finish install, answer the goal question.
3. Create a user; then turn the Engine on in settings (off by default).
4. Give users the C panel subscription link; the XHTTP config is inside.

## 7) alwaysdata: subscription page only, not a VPN relay

alwaysdata is shared web hosting (PHP/Python/Node, limited SSH, databases).
It fits a subscription page and redirect, but it is not a VPN relay: no
arbitrary inbound ports, no raw TCP/UDP, and proxying on the free plan is
prohibited. Our account was suspended for proxy hosting in December 2026
and later deleted, and that same month an alwaysdata security breach
targeted hosted secrets — so put **no key, password, token or sensitive
file** on it.

Correct steps (subscription redirect only):

1. Create a free account at alwaysdata.com (no card; if it demands one, that path is closed).
2. In the panel: **Web → Sites → Add a site**, pick your domain or the free subdomain.
3. Choose PHP or Python and create `index.php` in the site folder:

```php
<?php
header("Location: https://YOUR_DOMAIN/sub/YOUR_TOKEN", true, 302);
exit;
```

4. Open the site; it must land on the main server subscription page. VPN
   traffic itself goes via the main server, not alwaysdata.
5. Do not run Grandgetta C there as a proxy; suspension and deletion risk.

## 8) The other free sites: complete map

Plans change; read the current caps and terms before signing up. Fixed
rules: card demanded = path closed, never fake details, and never put
main keys on any of them.

### A) CDN fronts and static pages

| Site | Good for | Limit |
|---|---|---|
| Cloudflare | WS/XHTTP front, Worker, Pages | proxying prohibited by its terms, ban risk |
| Gcore | CDN front up to the free cap | raw address filtered in Iran; front your own domain |
| Bunny.net / Fastly / KeyCDN | pro CDN | no permanent free tier; trial/limited credit |
| GitHub Pages | static subscription/tutorial page | static files only, no VPN traffic |
| Cloudflare Pages / Netlify / Vercel | static page + light functions | functions are HTTP-only, request/time caps |
| jsDelivr | static files from GitHub | files only, not a relay |

### B) Serverless and free apps (HTTP/WebSocket only)

| Site | Quick step | Limit |
|---|---|---|
| Deno Deploy | create project, adapt the section-4 fetch code to Deno, Deploy | HTTP/WS only, request caps |
| Vercel / Netlify Functions | connect repo, add redirect/HTTP-forward function | short runtime, no raw TCP |
| Render | free Web Service from a repo | sleeps when idle, slow wake |
| Railway / Fly.io | container app | trial credit or card; not permanently free |
| Hugging Face Spaces | Python/Node space for page/light API | not for VPN, resource/terms caps |
| Replit / CodeSandbox | short test/demo | sleep and caps; not for customers |

The generic HTTP-forward code is the section-4 pattern: change the target
and return `fetch(request)`. REALITY and UDP pass through none of these.

### C) Free shared hosting (subscription page only)

| Site | Note |
|---|---|
| alwaysdata | section 7; proxy prohibited, our account suspended and deleted |
| PythonAnywhere | section 5; allowlisted outbound only |
| InfinityFree / ByetHost / ProFreeHost | free PHP/MySQL, ads and caps; page only |
| HelioHost | free hosting, limited signup/queue; page only |
| Serv00 / CT8 | shared hosting with limited SSH; read proxy terms first |
| AwardSpace | limited free plan; static page/redirect only |

On all of these put only the section-5 or section-7 redirect file.

### D) Free Linux servers

| Site | Note |
|---|---|
| Altare / Solare / Vertex / KataBump / switched.cloud | section 3; the most complete relay |
| smolmachines | had credit but restart demanded a card; path closed |
| Oracle / Google / AWS / Azure | free tiers exist but require a card |
| Weeny and waitlists | do not count on them until invited |

Choosing: WS/XHTTP config → Cloudflare/Gcore; REALITY or UDP → Linux
relay in section 3 only; subscription link only →
alwaysdata/PythonAnywhere/Pages.

---

## Final test: prove traffic really passes

![Step 5 verify traffic](images/relay/step5.svg)

1. On the relay: `ss -tlnp | grep RELAY_PORT` — the port must be listening.
2. From outside: `curl -I https://relay.YOUR_DOMAIN/` — for CDN/Worker you
   must get an HTTP answer (even 404 means the path is open; timeout = closed).
3. Import the config in your app (Hiddify/Streisand/…), connect, open a site.
4. Check the exit IP (e.g. ipinfo.io): it must be the **main server's**
   IP/country — not the relay's, not your own. Your own IP means not connected.
5. In the Grandgetta panel, that user's usage must go up.

Common failures:

- **Timeout:** relay port closed or HAProxy down; check step 1 and the host firewall.
- **Connects but no site opens:** wrong `ORIGIN_PORT`, or the config is off
  on the main server; test the main server directly.
- **CDN error 522/525:** origin not answering or certificate trouble; set
  SSL/TLS to Full and check the main server certificate.
- **Worker error 1027:** the 100k daily request cap is used up; wait for midnight UTC.
- **Relay burned/filtered:** build a fresh relay, change only the config
  Address, update the subscription; main server and users stay untouched.

## Give it to your agent

```text
Set up a free relay in front of my main Grandgetta server.
First ask which type: CDN (Cloudflare/Gcore), Linux relay (Altare/Solare),
or Worker. Signup and captcha are mine; take passwords only via the secure
box, never ask in chat, never use fake details. If a site demands a card,
close that path. On the relay put forwarding only (HAProxy) — no panel,
database or main keys. At the end connect with a real config, check the
exit IP, and report exactly what was tested and what was not. Pay nothing.
```

Safety rules: passwords and keys only in the secure box/vault, never in
chat; put nothing on the relay whose leak would burn the main server;
keep the relay disposable.

Related: [Free servers](free-servers.md) · [Altare](altare.md) ·
[IP shield](ip-shield.md) · [Shared hosting](shared-hosting.md)
