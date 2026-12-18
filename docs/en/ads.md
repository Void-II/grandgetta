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

Start/end are optional; outside the window the ad is not served. Views and clicks are counted **in aggregate only** — no user identifier or IP is stored.

## Honest with users

- The ad always carries a visible **«تبلیغ» / «اسپانسر»** label (admin chooses).
- Viewers can close it and disable ads in their own browser.
- Ad text can never inject HTML; link/image must be `https://`.

⭐ If Grandgetta helps you, star it on GitHub: https://github.com/tastk90/grandgetta

> ⚠️ Image privacy: the visitor browser downloads an external ad image directly from its host, so that host sees the visitor IP (the page URL is not sent). Self-host the image on your own domain to avoid this.
