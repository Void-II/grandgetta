# Grandgetta v1.0.9.7

Fully free, smart, multilayer VPN panel by Gak. GPL-3.0-or-later, free
for personal and commercial use — no paid tier, no user cap.

Install (one line, root/no-root auto-detected):

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

## English

Fix release: subscription-link fix and install-counter opt-in.

- Dual-purpose subscription link `/sub/<token>`: browser opens the
  subscription page, apps (Hiddify etc.) get raw configs — importing the
  copied link no longer fails. Subscription-link button on every user
  row (rotates token, old link stops working).
- Auto-update toggle in Settings, default on.
- Install counter opt-in only (`GG_TELEMETRY=1`); measured numbers
  corrected (1.44 MiB x86_64; idle RAM 3.19–3.35 MiB).
- Honest state: VPNGate/GrandBridge not routed to user traffic yet;
  `kill_switch=false`.

## فارسی

انتشار اصلاحی: فیکس لینک اشتراک و opt-in شدن شمارندهٔ نصب.

- لینک اشتراک دوکارهٔ `/sub/<token>`: مرورگر صفحهٔ اشتراک، اپ‌ها
  کانفیگ خام؛ دکمهٔ لینک اشتراک برای هر کاربر.
- سوییچ آپدیت خودکار در تنظیمات، پیش‌فرض روشن.
- شمارندهٔ نصب فقط با رضایت (`GG_TELEMETRY=1`).

Verify: `sha256sum -c SHA256SUMS.txt` and
`gh attestation verify grandgetta-1.0.9.7-linux-x86_64 --repo tastk90/grandgetta`.
