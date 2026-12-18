# Ads (monetization)

The server owner can place their own ad in Grandgetta — for example selling subscriptions, a channel, or another service.

## How do I turn it on?

In the panel, open **Ads (monetization)**: set the text, link (`https://` only), optional image, places and schedule, then save.

**Off by default** — no ad is shown until you enable it.

## Places

| Place | What it does |
|---|---|
| Subscription page | Above the user's usage on the sub page |
| Panel | Top of the dashboard |
| Login | Top of the panel page, before login |
| Config names | With your template, e.g. `⭐ {text} — {name}` or `{name} \| {text}` |
| Subscription title | Next to the subscription page title |

Each place has its own toggle.

## Schedule and stats

Start/end are optional; outside the window the ad is not served. Views, clicks and reports are counted **in aggregate only** — no user identifier or IP is stored. To stop fake stats and server pressure, each counter counts at most 120 events per minute, aggregates in memory, and flushes to disk at most once a minute; past the cap the sponsor is still shown but the counter does not rise.

## Honest with users

- The ad always carries a visible **«تبلیغ» / «اسپانسر»** label (admin chooses).
- Viewers can close it and disable ads in their own browser.
- Ad text can never inject HTML; link/image must be `https://`.

⭐ If Grandgetta helps you, star it on GitHub: https://github.com/tastk90/grandgetta

> ⚠️ Image privacy: the visitor browser downloads an external ad image directly from its host, so that host sees the visitor IP (the page URL is not sent). Self-host the image on your own domain to avoid this.

## GrandSponsor — local sponsors and free subscription

Each server owner gets their own sponsors independently; there is no central market and no user-data sale.

- Up to 10 local sponsors, rotating every 60 seconds to 24 hours (one hour by default); everyone sees the same sponsor inside a window so config names and saved client selection stay stable. The original config name always remains.
- Sponsored free subscription: configurable quota/days (e.g. 100 GB / 30 days) shown on the subscription banner.
- Revenue simulator in the panel: users, server cost, sponsor count and pay per sponsor; outputs revenue, surplus, cost coverage and cost per 1,000 users. Numbers are hypothetical, not market rates.
- Fixed principles: no user-data sale, no traffic manipulation, no tracking, aggregate counters only, harmful-ad report button, module fully optional and off by default.
- Display inside external clients cannot be guaranteed; users can rename configs.
- Internal technical names are neutral and first-party (`/api/note`, `gg-note`) so ad-blockers do not false-positive the owner's clearly labelled sponsor; the visible «Sponsor/Ad» label always stays in front of the user and nothing is hidden.
