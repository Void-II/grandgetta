# دقیقاً همان ۱۵ کانفیگ — پروفایل کیفیت

لیست دقیق Gak، نه اضافه نه کم. بدون اسم اپراتور.

| # | کانفیگ | نقش | پروتکل |
|---|---|---|---|
| ۱ | کانادا · تورنتو 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۲ | آمریکا · نیویورک 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۳ | آمریکا · لس‌آنجلس 02 | پشتیبان فیلتر سنگین | VLESS + XHTTP + Reality |
| ۴ | آمریکا · شیکاگو 03 | UDP سریع | Hysteria2 (QUIC/UDP، BBR) |
| ۵ | آلمان · فرانکفورت 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۶ | آلمان · فرانکفورت 02 | پشتیبان فیلتر سنگین | VLESS + XHTTP + Reality |
| ۷ | آلمان · برلین 03 | آماده CDN | VLESS + WS + TLS 443 |
| ۸ | سوئد · استکهلم 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۹ | ژاپن · توکیو 01 | پشتیبان فیلتر سنگین | VLESS + XHTTP + Reality |
| ۱۰ | فرانسه · پاریس 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۱۱ | فنلاند · هلسینکی 01 | UDP سریع | Hysteria2 (QUIC/UDP، BBR) |
| ۱۲ | ایتالیا · میلان 01 | پشتیبان TLS | Trojan + TLS 443 |
| ۱۳ | انگلیس · لندن 01 | اصلی | VLESS + Reality + Vision، پورت 443 |
| ۱۴ | ترکیه · استانبول 01 | گیم، پینگ پایین | VLESS + Reality + Vision، پورت 443 |
| ۱۵ | ترکیه · استانبول 02 | گیم، پینگ پایین | Hysteria2 (QUIC/UDP، BBR) |

پروفایل ماشینی: `grandgetta configs15` (JSON، فقط متادیتا — سرور/کلید
ندارد و خودش وصل نمی‌شود).

کانفیگ واقعی کلاینت از ۱۵ لینک اشتراک (دقیقاً ۱۵ تا لازم است؛ کمتر/بیشتر
خطاست، هیچ‌وقت گروه auto ناقص ساخته نمی‌شود):

```bash
grandgetta configs15 --sub-file links.txt --format clash    # هر ۱۵ تا با XHTTP (Mihomo)
grandgetta configs15 --sub-file links.txt --format singbox  # ۱۵ خروجی + auto
```

هر دو ۱۵ پروکسی/خروجی واقعی + گروه `auto`/`AUTO` با هر ۱۵ کانفیگ
می‌سازند (هلث‌چک generate_204 هر ۶۰ ثانیه، تحمل 50ms) و اسم‌های گروه
دقیقاً با اسم/تگ پروکسی‌ها یکی‌اند. sing-box ترانسپورت XHTTP ندارد؛
پس `--format singbox` با خطای صریح و لیست آن اسلات‌ها متوقف می‌شود و
کانفیگ خراب نمی‌سازد — برای هر ۱۵ تا از Clash/Mihomo یا کلاینت Xray
استفاده کنید.

## قانون‌های کیفیت

- **اصلی = Reality + Vision روی 443**، فینگرپرینت `chrome`، ALPN ‏`h2,http/1.1`،
  SNI از یک سایت واقعی پرترافیک و چرخش هنگام بلاک.
- **فرگمنت** (tlshello، طول 10-20، فاصله 10-20) روی کانفیگ‌های غیرگیم ضد DPI.
  **کانفیگ گیم: فرگمنت/ماكس/پدینگ/Tor همه خاموش** — هر تأخیر اضافه پینگ را خراب می‌کند.
- **Mux خاموش** همه‌جا: Vision و Hysteria2 بدون آن سریع‌ترند.
- **DNS**: ‏fake-ip، ‏DoH داخل تونل، پشتیبان DoT، پورت 53 ساده بلاک.
- **مسیریابی**: شبکه خصوصی مستقیم، تبلیغ/ردیاب بلاک، UDP گیم فقط از جفت ترکیه،
  kill switch روشن، اسنیفینگ فقط برای مسیریابی.
- **سلامت/جایگزینی خودکار**: گروه‌های urltest با `generate_204` — اصلی، پشتیبان،
  سریع، گیم؛ تحمل 150 میلی‌ثانیه (گیم 50)، اتصال‌های موجود هنگام سوییچ قطع نمی‌شوند.
- **سرور**: ‏BBR، ‏`tcp_fastopen`، ‏`tcp_nodelay`، رله UDP روشن، MTU خودکار.

## حد صادقانه

تنظیمات کیفیت فیزیک را شکست نمی‌دهد: پینگ به فاصله و مسیر کاربر بستگی دارد.
ترکیه از ایران کم‌پینگ‌ترین خروجی است؛ آمریکا و ژاپن برای محتوا هستند نه گیم.
Hysteria2 به UDP فورواردشده نیاز دارد — روی سرور NAT بدون UDP کار نمی‌کند،
آنجا از کانفیگ‌های TCP استفاده کن.

## کانفیگ نامحدود، هر سبک و روشی (`grandgetta configs`)

پروفایل دقیق ۱۵تایی بالا سر جایش است. جدا از آن، می‌توانید **هر چقدر
خواستید کانفیگ، با هر سبک و روشی** اضافه کنید و همه‌شان داخل یک گروه
AUTO قرار می‌گیرند (سریع‌ترین سالم وصل می‌شود، مرده/فیلترشده خودکار
عوض می‌شود):

```bash
# --link را هر چقدر خواستید تکرار کنید؛ هر اسکیمی
grandgetta configs --link 'vless://...' --link 'vmess://...' \
  --link 'trojan://...' --link 'hysteria2://...' --format clash

# فایل‌ها و اشتراک‌ها روی هم جمع می‌شوند (ساده یا base64) + stdin
grandgetta configs --sub-file a.txt --sub-file b.txt \
  --sub https://example.com/sub --stdin --format singbox

# خام، هر پروتکلی که کلاینت بشناسد، عیناً
grandgetta configs --sub-file links.txt \
  --singbox-outbound-file outbounds.json --format singbox
grandgetta configs --sub-file links.txt \
  --clash-proxy-file proxies.yaml --format clash
```

اسکیم‌ها: vless، vmess (کلاسیک base64-JSON و سبک جدید)، trojan، ss،
hysteria2، tuic، anytls، socks5، http، https. فرمت‌ها: `clash`،
`singbox`، `links`، `json`. گزینه‌ها: `--out FILE`، `--privacy`،
`--ultra tor`، `--auto-interval SECONDS` (پیش‌فرض ۶۰)، `--strict`
(خروجی ناقص sing-box را قبول نمی‌کند، مثل XHTTP). دستور
`grandgetta gen` هم همین ورودی نامحدود را می‌گیرد و هر دو فایل
sing-box و Clash را می‌نویسد. API پنل: `GET /api/configs`.
