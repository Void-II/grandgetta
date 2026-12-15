# حالت هاست اشتراکی (alwaysdata) — Rust

برای کاربری که **فقط هاست اشتراکی** دارد (مثل alwaysdata) و سرور ندارد.

## چه چیزی آنجا اجرا می‌شود
- هسته Rust به‌صورت **باینری استاتیک musl** (حدود ۱ مگ)، بدون روت.
- صفحه‌های وضعیت/اشتراک پنل و لینک‌های ساب. (رابط پنل در نصب با روت، UI اصلی ثنایی 3x-ui است؛ هاست اشتراکی 3x-ui ندارد.)
- API: ‏`/grandgetta/api/health` و `/grandgetta/api/configs15` و `/grandgetta/api/toggles`
  (ورودی WSGI باینری را برای هر درخواست صدا می‌زند و ۵ دقیقه کش می‌کند).
- ساخت کانفیگ، intake، پلن هوشمند، چکر.

## محدودیت صادقانه
هاست اشتراکی **پورت عمومی و پروسه ماندگار ندارد**؛ پس هسته پروکسی
(Xray/sing-box) آنجا اجرا نمی‌شود و خروجی VPN از IP هاست نداریم. ترافیک
باید از سرور خارجی (VPS رایگان) یا Cloudflare Worker/CDN رد شود؛
alwaysdata فقط پنل + اشتراک را نگه می‌دارد.

## نصب روی alwaysdata
```bash
cargo build --release --target x86_64-unknown-linux-musl
# آپلود: باینری -> ~/grandgetta/grandgetta
#        ui/subscription.html -> ~/grandgetta/ui/index.html
#        ui/preview.html (ادمین) -> ~/grandgetta/ui/admin.html
grandgetta shared-hosting          # پلن به‌صورت JSON
grandgetta shared-hosting --wsgi   # شیم WSGI برای ادغام در www/app.py
```
بعد سایت را در ادمین alwaysdata ری‌استارت کنید. نمونه زنده:
`https://<your-account>.alwaysdata.net/grandgetta`
