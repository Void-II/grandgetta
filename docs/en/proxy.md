# Proxy in Grandgetta

A proxy sends your traffic through a middleman first, so sites see the
proxy's IP, not your server's.

**Easiest way:** install the Grandgetta panel, paste the proxy inside the
panel, and the rest is automatic: a real traffic test, exit verification,
and an honest label.

## Inside the Grandgetta panel (automatic)

1. Open "Proxy outbound (SOCKS5 / HTTP)" in the panel.
2. Paste the proxy: `socks5://user:pass@host:port` or `http://host:port`.
3. Optionally set the expected country (e.g. `JP`) and click test & enable.
4. The panel passes real traffic through the proxy and shows the exit IP,
   country, and ISP. It is labelled "residential" only when the ISP is
   residential and `hosting=false`.
5. If the test fails, the outbound auto-disables and the selected configs
   stay blocked; they never go direct without the proxy.

The proxy password is stored only on the server with private permissions
and is never returned by the API.

## Where do I get a proxy?

- **Static residential (for selling):** buy **Static ISP** or **Sticky**
  from a residential proxy seller, never rotating. You get a host, port,
  username, and password; country and stickiness are usually encoded in
  the username. Start with a small trial, verify the exit in the panel,
  then sell. Some sellers pass datacenter IPs off as residential; trust
  the panel check, not the product name.
- **Free:** free proxy lists exist, but the owner is a stranger: slow,
  unstable, and possibly sniffing. The panel does not auto-fetch those
  lists; if you paste one yourself it will test it, at your own risk.
  For a free residential IP, [VPNGate](residential-ip.md) is cleaner.
- **Your own home:** run a proxy on an always-on home device and connect
  from the server; the exit becomes your home IP. Personal use only.

## ⚠️ Security risk

The proxy owner can see which sites you connect to and read unencrypted
traffic. Never use it for banking, main accounts, or passwords, especially
a free proxy. Rotating proxies are also bad for subscriptions: the IP
changes mid-session and sites log you out.

## Ads and monetization

The admin can place ads in config names, the subscription page, and the
panel. The admin chooses the ad label: **"تبلیغ"** (ad) or **"اسپانسر"**
(sponsor). The same choice lives in the panel's proxy section and is
stored on the outbound.

## For agents and AIs

- Enable + automatic test: `POST /api/proxy/enable` with
  `{"proxy":"socks5://user:pass@host:port","country":"JP","ad_label":"تبلیغ"}`
  (admin auth required; `ad_label` is only "تبلیغ", "اسپانسر", or empty).
- Status: `GET /api/proxy` — exit, country, ISP, verified-residential or
  not, and an Xray outbound template with the password masked. The real
  password is never returned.
- Re-test: `POST /api/proxy/test` — disable: `POST /api/proxy/disable` —
  remove completely: `POST /api/proxy/remove`.
- Hard rule: label "residential" only after `hosting=false` and country
  match; when the proxy fails, never send traffic direct.

---

⭐ **Please star the project** so others can find it:
https://github.com/tastk90/grandgetta
