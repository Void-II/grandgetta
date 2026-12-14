# DNS + پروکسی همهٔ اپ‌ها + چکر — Grandgetta v1

## ۱) DNS (ضدفیلتر، رمزنگاری‌شده، بدون نشتی)

اینستالر با `GAK_DNS=1` (پیش‌فرض در پروفایل full) یک سرویس `gak-dns`
(dnsproxy از AdGuard) بالا می‌آورد:

| حالت | پورت | برای کی | پیش‌شرط |
|---|---|---|---|
| DNS محلی (UDP/TCP) | 127.0.0.1:5353 | خود سرور + Xray (جلوگیری از DNS leak) | هیچ |
| DoH | 443 مسیر `/dns-query` روی دامنه | آیفون/اندروید/مرورگر/ویندوز | دامنه + گواهی |
| DoT (Private DNS) | 853 | اندروید (تنظیمات ← Private DNS) | دامنه + گواهی |
| DNS عمومی UDP/53 | 53 | فقط اگر خودت بخوای | `GAK_DNS_PUBLIC=1` ⚠️ |

⚠️ **قانون امنیتی:** DNS بازِ عمومی (open resolver) ممنوعه مگر آگاهانه:
برای حملهٔ amplification سوءاستفاده می‌شه و IP سرورت بلاک می‌شه.
پیش‌فرض فقط محلی + DoH/DoT با دامنه‌ست. اگه `GAK_DNS_PUBLIC=1` زدی،
rate-limit و مانیتورینگ با خودته.

- آپ‌استریم‌ها: DoH کلادفلر + گوگل + Quad9 (هر سه، با fallback و کش).
- ضدتبلیغ/ضدردگیری اختیاری: `GAK_DNS_ADBLOCK=1` (لیست AdGuard).
- پروفایل آیفون: `gen_client_configs.py --dns-domain dns.example.com`
  فایل `.mobileconfig` می‌سازه (DoH و DoT)؛ کاربر فقط نصبش می‌کنه.
- اندروید: Settings ← Network ← Private DNS ← نام دامنهٔ DNS.
- ویندوز ۱۱/مرورگر: DoH با آدرس `https://<domain>/dns-query`.
- داخل کانفیگ‌ها: DNS ریموت از داخل تونل حل می‌شه (fake-ip در Clash/sing-box
  خروجی `gen_client_configs.py`) تا DNS leak نداشته باشی. تست نشتی:
  `checker.py --doh https://<domain>/dns-query --dot <domain>`.

**DNS tunneling (پشتیبان روزهای قطع):** dnstt/slipstream در ماتریس روش‌ها
(`docs/fa/methods-matrix.md`) هست؛ خیلی کنده (کیلوبیت) و فقط برای متن/تلگرام
سبک. پیش‌فرض نصب نمی‌شه چون به دامنه و NS delegation جدا نیاز داره؛
ایجنت فقط وقتی کاربر صریحاً خواست راهش می‌اندازه و تستش می‌کنه.

## ۲) پروکسی برای همهٔ اپ‌ها (مثل اپ‌های دیگه)

علاوه بر کانفیگ‌های VPN و MTProto تلگرام، دو پروکسی کلاسیکِ احراز هویت‌شده
ساخته می‌شه (`GAK_PROXY=1` پیش‌فرض؛ بستن با `GAK_PROXY=0`):

| پروکسی | پورت پیش‌فرض | کاربرد |
|---|---|---|
| SOCKS5 (TCP+UDP، user/pass) | 1080 | تلگرام، مرورگر، بازی، دانلودر، هر اپی که SOCKS می‌فهمه |
| HTTP/HTTPS proxy (user/pass) | 2081 | مرورگر، ویندوز، اپ‌های اداری، pip/npm/git |

- لینک یک‌کلیکی تلگرام: `tg://socks?server=…&port=1080&user=…&pass=…`
  (`gakctl.sh links` همهٔ لینک‌ها رو با QR نشون می‌ده).
- **هرگز پروکسی بدون رمز باز نکن** — اسکنرها پیداش می‌کنن و IPت می‌سوزه.
  یوزر/پس خودکار ساخته و فقط توی فایل root-only روی سرور ذخیره می‌شه.
- پورت‌ها با `GAK_SOCKS_PORT` / `GAK_HTTP_PROXY_PORT` عوض می‌شن
  (سرور NAT: پورت فورواردشده‌ت رو بده).

## ۳) پروکسی تلگرام (MTProto)

- mtg با FakeTLS (پورت 8446)، دامنهٔ پوششی با `GAK_MTG_DOMAIN`
  (پیش‌فرض یک دامنهٔ واقعیِ پرترافیک؛ بهتره دامنهٔ خودت باشه).
- لینک‌ها: `tg://proxy?…` و `https://t.me/proxy?…` — `gakctl.sh links`.
- تگ تبلیغاتی کانال (اختیاری): `GAK_MTG_ADTAG` از @MTProxybot.
- چکرش: `checker.py --mtproto host:8446:ee…` (هندشیک FakeTLS واقعی).

## ۴) چکر (checker.py)

همه‌چیز رو واقعاً تست می‌کنه، نه فقط «پورت بازه»:

```bash
python3 scripts/checker.py --sub <subscription-url>        # تک‌تک کانفیگ‌ها
python3 scripts/checker.py --sub-file links.txt --json
python3 scripts/checker.py --mtproto host:8446:eeSECRET
python3 scripts/checker.py --socks host:1080:user:pass     # CONNECT واقعی
python3 scripts/checker.py --http-proxy host:2081:user:pass
python3 scripts/checker.py --dns 1.1.1.1 --doh https://dns.example.com/dns-query --dot dns.example.com
python3 scripts/checker.py --self                          # روی خود سرور
```

خروجی: ✅/❌ + تأخیر میلی‌ثانیه + دلیل دقیق؛ کد خروجی = تعداد خطا
(برای cron و آلارم). اینستالر کرون ۱۵ دقیقه‌ای چکر + healthcheck می‌ذاره
و `scripts/autoheal.sh` سرویس خوابیده رو یک بار خودش ری‌استارت می‌کنه
و لاگ می‌ندازه (حلقهٔ ری‌استارت بی‌نهایت نداره).

## ۵) خروجی برای همهٔ کلاینت‌ها

`scripts/gen_client_configs.py` از لینک اشتراک این‌ها رو می‌سازه:
sing-box JSON (Hiddify/NekoBox) با urltest خودکار، Clash Meta YAML با
گروه AUTO، پروفایل DNS آیفون، و لینک‌های تلگرام. یعنی کاربر هر اپی
داشته باشه، یک فایل/لینک آماده داره.
