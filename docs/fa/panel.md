# پنل

## چیدمان
پنل، صفحه اشتراک و سایت معرفی دقیقاً UI **DLN Liquid Circle** کسرا هستند
(`ui/preview.html` و `ui/subscription.html` و `docs/index.html` کپی یکسان‌اند):
دایره مایع مصرف، کارت شیشه‌ای، داک شناور، فونت وزیرمتن، آیکون SVG، بدون ایموجی،
دارک/لایت. این UI پنل ثنایی/3x-ui نیست.

## API (هسته Rust، دستور `grandgetta serve`)
| مسیر | خروجی |
|---|---|
| `/` | دقیق UI Liquid Circle |
| `/api/health` | سلامت هسته |
| `/api/system` | رم دقیق زنده، رم سیستم، لود، آپتایم |
| `/api/toggles` | هر ۳۸ سوییچ به صورت JSON |
| `/api/configs15` | پروفایل دقیق ۱۵ کانفیگ به صورت JSON |

سرور پنل لاگین داخلی ندارد. آن را به `127.0.0.1` ببندید
(`grandgetta serve --bind 127.0.0.1`) یا پشت فایروال/ریورس‌پروکسی با احراز هویت
بگذارید. حالت بدون روت به صورت پیش‌فرض فقط لوکال‌هاست است.

## فایل‌ها
- `ui/preview.html` — پنل (دقیق DLN Liquid Circle)
- `ui/subscription.html` — صفحه کاربر نهایی (همان UI)
- `docs/index.html` — سایت معرفی (همان UI)
- عکس Grandgetta: `assets/grandgetta.webp`
