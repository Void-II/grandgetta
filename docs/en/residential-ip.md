# Residential and static IPs in Grandgetta

Some sites recognise datacenter IPs instantly and answer with captchas or
a hard block. A residential IP means traffic exits through a real
household connection, not a server. This page explains exactly how to
get one, how to wire it into Grandgetta, and how to prove it is really
residential before you label it that way.

## Know the difference first

- **Residential:** the exit is a household ISP. The destination sees a
  home, not a datacenter.
- **Static:** you keep the same IP every time. Matters for accounts that
  react badly to IP changes.
- **Rotating:** the IP changes per request or every few minutes. Bad for
  a subscription VPN; sites log users out mid-session.
- No software turns a server IP residential. The exit must really be a
  household connection; Grandgetta does not perform magic, it routes
  your configs through that exit cleanly.

## Route 1: free, with VPNGate

Volunteers share their home connections through VPNGate. Free, but the
owner can switch it off at any moment.

1. Pick a country from the VPNGate list and take its OpenVPN file.
2. Connect to it from the Grandgetta server (a separate OpenVPN tunnel,
   not inside the panel).
3. Check the exit IP: country, ISP and ASN must be residential and
   `hosting=false`. A datacenter exit does not count as "home".
4. Hand the tunnel to Grandgetta as an outbound so the "home" config
   exits through it; see "Wiring into Grandgetta" below.
5. Add a health check: when a volunteer dies, find another in the same
   country and verify again. Without this, your home config dies silently.

Great for personal use. Not enough on its own for selling; a dead
volunteer becomes a support ticket.

## Route 2: buy a static or sticky residential proxy

The most stable route for selling, but it costs money.

1. Buy **Static ISP** or **Sticky** from a residential proxy vendor.
   Do not buy rotating.
2. You do not get a list of IPs; you get one host, port, username and
   password, with country and stickiness usually encoded in the username.
3. Start with the smallest trial amount. Test the exit yourself before
   selling: IP, country, residential ISP, real speed.
4. Check for several days that the IP does not change; "static" on the
   vendor's page is not proof.
5. Put the gateway credentials into Grandgetta as a SOCKS5 or HTTP outbound.

Honest warning: some vendors sell datacenter IPs labelled residential.
Run the `hosting=false` and ISP check yourself; do not trust the
product name.

## Route 3: your own home connection

1. Leave an always-on device at home; a mini-PC or Raspberry Pi is enough.
2. Install WireGuard or a proxy on it.
3. Connect from the server back home with a reverse tunnel, so no open
   port or public IP is needed.
4. Traffic exits with your home IP: truly residential, and static until
   your ISP changes it.

Personal use only. A power or ISP outage kills the exit, selling it is
not fair to customers, and your home IP is exposed.

## Wiring into Grandgetta

Grandgetta treats a residential exit like any other outbound:

1. Bring the tunnel or gateway up on the same server that runs Grandgetta.
2. Create a SOCKS5 or HTTP outbound with the gateway host, port,
   username and password; for a VPNGate or home tunnel, route the
   outbound through the tunnel interface.
3. Add a routing rule so only the "home" config uses this outbound and
   other configs keep their normal path; if the home exit dies, the
   whole subscription does not go down with it.
4. Name the config "home" only after the checklist below passes.

## Verification checklist before saying "residential" or "static"

- What is the exact exit IP, and does its country match the config name?
- Is the ISP residential with `hosting=false`?
- Does real traffic pass, not just ping?
- Does the sensitive site you bought it for actually open?
- If you claim "static", has the same IP held for several days?
- When the exit dies, does the config stop, or silently fall back to a
  datacenter? The second makes your label a lie.

If any of these is unknown, do not write "residential" or "static" on
the config. A fake label kills customer trust, and that is not what
Grandgetta is for.

## Personal or seller?

- **Personal:** free VPNGate or your own home is enough; you notice and
  fix occasional drops yourself.
- **Seller:** only paid Static ISP or Sticky, with a health check and a
  fallback exit. Price it into the subscription, and never sell an exit
  you have not verified yourself.

> Also automatic inside the panel: [VPNGate guide and technical docs](vpngate.md) — ⭐ star Grandgetta on GitHub if it helps you.

> Have a SOCKS5 or HTTP proxy? [Proxy guide](proxy.md) — tested and verified automatically inside the panel.
