# گرندگتا روی ویندوز سرور

هستهٔ Rust گرندگتا روی ویندوز (x86_64) هم ساخته و اجرا می‌شود: یک فایل
`grandgetta.exe` تنها — همان پنل، همان ۳۸ تاگل و همان کانفیگ‌های لینوکس.
هیچ ران‌تایمی لازم نیست نصب شود؛ exe فقط از DLLهای خود ویندوز استفاده می‌کند.

## نصب (Windows Server 2016+ / ویندوز ۱۰ و ۱۱ نسخهٔ x64)

۱. توجه: هنوز zip ویندوز در Releases منتشر نشده است (فایل‌های v1.0.7 فقط باینری‌های لینوکس، MANIFEST.json و SHA256SUMS.txt هستند). `grandgetta.exe` را از سورس بسازید یا منتظر فایل رسمی بمانید؛ از جای دیگری دانلود نکنید.
۲. PowerShell را **با دسترسی Administrator** در همان پوشه باز کنید.
۳. اجرا کنید:

```powershell
powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
```

نصب در `C:\ProgramData\Grandgetta` انجام می‌شود، یک سرویس واقعی ویندوزی به
نام **Grandgetta** ثبت می‌شود (استارت خودکار + ری‌استارت هنگام خطا)، فایروال
ویندوز برای پورت پنل (8787) و پورت ورودی 443 به‌صورت TCP/UDP باز می‌شود،
سرویس استارت می‌خورد و سلامت پنل با `/api/health` بررسی می‌شود.

گزینه‌ها:

```powershell
.\install-windows.ps1 -Port 8787 -InboundPorts 443,8443   # پورت‌های ورودی بیشتر
.\install-windows.ps1 -Bind 127.0.0.1 -NoFirewall          # فقط لوکال (پشت ریورس‌پروکسی)
.\install-windows.ps1 -PanelToken "your-long-token"        # توکن دلخواه خودتان
.\install-windows.ps1 -Uninstall                           # حذف سرویس و فایروال، داده می‌ماند
.\install-windows.ps1 -Uninstall -Purge                    # حذف کامل
```

## توکن ورود پنل

پنل روی آدرس غیرلوکال بدون لاگین بالا نمی‌آید (fail-closed، مثل لینوکس). اگر
`-PanelToken` ندهید، نصاب یک توکن تصادفی می‌سازد، آن را در مقدار رجیستری
`Environment` سرویس به‌نام `GAK_PANEL_TOKEN` ذخیره می‌کند (هرگز روی خط فرمان
نمی‌رود) و فقط یک بار چاپش می‌کند — نگهش دارید. در درخواست‌ها بفرستید:
`Authorization: Bearer <token>`.

## اجرای دستی / قابل‌حمل (بدون سرویس)

```powershell
.\grandgetta.exe version
.\grandgetta.exe toggles
.\grandgetta.exe serve --bind 127.0.0.1 --port 8787 --root ui
.\grandgetta.exe service --bind 127.0.0.1 --port 8787 --root ui   # اگر SCM اجراش نکرده باشد، جلوی چشم اجرا می‌شود
```

## تفاوت‌ها با لینوکس — صادقانه

- **سرویس**: سرویس ویندوزی با SCM به‌جای systemd. خود exe پروتکل SCM را حرف
  می‌زند (`grandgetta service`)؛ توقف و ری‌استارت با `Stop-Service Grandgetta`
  و `Restart-Service Grandgetta`.
- **مسیرها**: `C:\ProgramData\Grandgetta` به‌جای `/etc` و `/opt`.
- **فایروال**: قانون‌های Windows Firewall (نصاب) به‌جای iptables/nft.
  کیل‌سوییچ لینوکسی (iptables) معادل مستقیم اینجا ندارد و روی ویندوز صادقانه
  خاموش می‌ماند، نه اینکه تظاهر کند؛ برای بستن خروجی هنگام قطع لایهٔ دوم از
  قانون‌های outbound فایروال ویندوز استفاده کنید.
- **هسته‌های پروکسی**: Xray و sing-box هر دو بیلد رسمی ویندوز دارند؛
  `xray.exe` / `sing-box.exe` را کنار `grandgetta.exe` بگذارید و کانفیگ‌های
  تولیدشده را به آن‌ها بدهید. خود پروتکل‌ها (Reality، XHTTP، Hysteria2،
  TUIC، WireGuard و…) روی ویندوز همان‌طور کار می‌کنند.
- **لایهٔ Tor**: Tor روی ویندوز هم اجرا می‌شود؛ مثال‌های torrc در `config/`
  با مسیرهای ویندوزی قابل استفاده‌اند.
- **آپدیت خودکار زمان‌بندی‌شده**: فعلاً فقط لینوکس (systemd timer / cron).
  روی ویندوز نصاب را با zip جدیدتر دوباره اجرا کنید؛ exe جایگزین و سرویس
  ری‌استارت می‌شود و داده‌ها می‌مانند.
- **آمار**: فیلدهای RSS/load در `/api/system` روی لینوکس از `/proc` خوانده
  می‌شوند و روی ویندوز ۰ گزارش می‌دهند؛ بقیهٔ APIها (سلامت، تاگل‌ها،
  کانفیگ‌ها، تنظیمات) دقیقاً یکی‌اند.

## ساخت از سورس

```powershell
# روی ویندوز، یا کراس‌کامپایل از لینوکس با mingw-w64:
cargo build --release --target x86_64-pc-windows-gnu
# -> target\x86_64-pc-windows-gnu\release\grandgetta.exe
```
