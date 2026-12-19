# Relay tutorial: all free fronts + Grandgetta

A relay means the user connects to a free front, and the front forwards
traffic to your origin server; the origin IP never appears in the config.
Written for complete beginners. Every command is in a code block — hit
GitHub's copy button and paste.

## The map

![Step 1: Grandgetta origin server](images/relay/1-origin.svg)

| Free front | Use | Note |
|---|---|---|
| Cloudflare Workers | WebSocket relay | Free, no card; workers.dev is filtered on some networks |
| Cloudflare Pages | Subscription/site page | Does not carry VPN traffic |
| Gcore CDN | CDN relay | Bare gcorecdn.com is filtered in Iran; attach your own domain |
| GitHub Pages | Site/docs | Static files only |
| Altare / Solare | Free origin server | Altare guide: [altare.md](altare.md) |

Rule: create accounts yourself, never fake details, and if a site demands
a card you do not want to give, close that path.

## Step 1: prepare the origin

On the origin server (root or no-root, auto-detected):

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

Create a VLESS + WebSocket inbound and note its port, WS path (e.g. `/ws`)
and UUID. Local check:

```bash
curl -i http://127.0.0.1:<port>/
```

## Step 2: Cloudflare Worker relay

![Step 2: Cloudflare Worker relay](images/relay/2-cloudflare.svg)

1. Create a free account at dash.cloudflare.com.
2. Workers & Pages → Create → Worker, name it, Deploy.
3. Edit code, delete everything, paste this (change only `ORIGIN`):

```js
const ORIGIN = "origin.example.com:443";
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const target = new URL("https://" + ORIGIN + url.pathname + url.search);
    return fetch(target, request);
  }
};
```

4. Deploy. Your relay is `https://<name>.<account>.workers.dev`.
5. Own a domain? Attach it under Settings → Domains; a personal domain
   is filtered far less than workers.dev.

## Step 3: Gcore CDN relay

![Step 3: Gcore CDN relay](images/relay/3-gcore.svg)

1. Create a free account at gcore.com.
2. CDN → Create resource; origin = your server domain/IP, HTTPS, inbound port.
3. Enable WebSocket on the resource and turn caching fully off.
4. Point your own domain at the CDN with a CNAME and get the free cert.
   Never hand out the bare `*.gcorecdn.com` host; it is filtered in Iran.

## Step 4: user config

![Step 4: user config](images/relay/4-config.svg)

Address = relay domain, port 443, transport WS, same path as step 1,
TLS on, SNI = relay domain:

```text
vless://<UUID>@<relay-domain>:443?encryption=none&security=tls&sni=<relay-domain>&type=ws&host=<relay-domain>&path=%2Fws#Grandgetta-Relay
```

## Step 5: test

![Step 5: ping test](images/relay/5-test.svg)

```bash
curl -I https://<relay-domain>/
```

Import the config into the client app (v2rayNG / Streisand / Hiddify) and
ping it. The real test is from inside Iran; healthy from outside is not
enough. Zero ping means that domain is filtered on that network — change
the domain/front, leave the origin alone.

## Let your agent do it

Give your agent this text:

```text
Build me a Grandgetta relay: install the origin with
curl -fsSL grandgetta.xmx.lat/i|bash, put a free front
(Cloudflare Worker or Gcore) in front of it, hand me a
VLESS+WS+TLS config and test its ping. Take passwords only
through the secure box; never fake details.
```

## Troubleshooting

- **No 101:** WS path or Host mismatch; match step 1 exactly.
- **Zero ping in Iran:** the front domain is filtered; use your own domain or another front.
- **Connects but slow:** front is far from origin; pick a nearer region.
- **Gcore cache breaks it:** disable resource caching completely.
