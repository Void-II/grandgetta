# نصب

## پیش‌نیاز
- سرور لینوکس: اوبونتو 22.04/24.04 یا دبیان.
- رم: ultra-nano ‏۱۲۸ تا ۲۵۶ مگ (فقط پنل)، nano ‏۵۱۲ مگ/۱ هسته، ۱ گیگ به بالا راحت. دیسک خود Grandgetta حدود ۱ مگ؛ با هسته‌ها/لاگ ۵ گیگ راحت.
- دسترسی روت برای نصب کامل؛ حالت بدون روت با پورت بالای 1024.
- آی‌پی عمومی، یا NAT با پورت TCP فورواردشده. UDP فقط اگر فوروارد شده باشد.

## مراحل
```bash
git clone https://github.com/tastk90/grandgetta.git
cd grandgetta
bash install.sh --dry-run
sudo bash install.sh
```
اول خروجی dry-run را بخوان: پروفایل، پورت‌ها، دامنه و کشور Tor را چک کن.
بعد از نصب، اطلاعات ورود در `/root/gak-panel-summary.txt` است (chmod 600).
این فایل را هرگز در چت یا گیت نفرست.

## نصب بدون روت (بدون sudo)
اگر روت نداری (سرور رایگان)، همان `bash install.sh` بدون sudo خودش به
حالت بدون‌روت می‌رود؛ نیازی به apt/dnf/apk نیست. یا مستقیم:
```bash
bash scripts/gak_user_mode.sh install
bash scripts/gak_user_mode.sh start
bash scripts/gak_user_mode.sh status
bash scripts/gak_user_mode.sh stop
```
حتی با یک خط هم می‌شود (فایل‌های ریپو زیر خانه‌ات دانلود می‌شوند):
```bash
curl -fsSL https://raw.githubusercontent.com/tastk90/grandgetta/v1.0.9.6/install.sh | bash
```
همه‌چیز در `~/.gak-panel` نصب می‌شود و پنل روی
`http://127.0.0.1:12053` است (پورت با `GAK_PANEL_PORT` عوض می‌شود؛ برای
دسترسی از بیرون `GAK_PANEL_BIND=0.0.0.0` بگذار — توکن ورود خودکار در
`~/.gak-panel/etc/panel-token` ساخته می‌شود). همهٔ پورت‌ها بالای 1024
هستند. باینری خودش گرفته می‌شود (نسخهٔ آمادهٔ ریلیز، وگرنه ساخت با
cargo/go، وگرنه rustup بدون روت) و نیازی به cargo نیست. این فقط پنل
نیست، VPN واقعی است: باینری رسمی sing-box بدون روت دانلود می‌شود،
UUID و کلید Reality ساخته می‌شود (در نصب مجدد عوض نمی‌شود) و لینک
کاربر در `~/.gak-panel/etc/client-link.txt` می‌نشیند (پورت Reality
یعنی 18443، با `GAK_REALITY_PORT` قابل تغییر؛ `GAK_HOST` را آی‌پی یا
دامنهٔ سرورت بگذار؛ با `GAK_NO_SINGBOX=1` رد می‌شود). برای زنده ماندن
بعد از ری‌استارت: یونیت systemd --user اگر باشد، وگرنه keepalive کرون
(@reboot و هر ۵ دقیقه)، وگرنه خط دقیق برای اضافه کردن چاپ می‌شود.

محدودیت‌های صادقانه: بدون روت یعنی بدون BBR، فایروال و fail2ban
(قابلیت‌های کرنل/روت) و بدون پورت 443 مگر اینکه ارائه‌دهنده آن را
فوروارد کند. هاست اشتراکی‌ای که پروسه‌های طولانی را می‌کشد اصلاً
نمی‌تواند پروکسی اجرا کند.

## حالت‌های نصب
```bash
sudo GAK_PRIVACY=1 bash install.sh
sudo GAK_DOMAIN=example.com bash install.sh
sudo GAK_TOR_COUNTRY=off bash install.sh
sudo GAK_WARP=1 bash install.sh
```

## بررسی
```bash
bash scripts/healthcheck.sh
grandgetta checker
curl -s -o /dev/null -w '%{http_code}\n' <SUBSCRIPTION_LINK>
```
خروجی مورد انتظار: 200.

## شمارندهٔ نصب (opt-in، پیش‌فرض خاموش)
دستور یک‌خطی (`curl -fsSL grandgetta.xmx.lat/i|bash`) به‌صورت پیش‌فرض
**هیچ چیزی** نمی‌فرستد. اگر می‌خواهی شمرده شوی، صریح فعالش کن:
`curl -fsSL grandgetta.xmx.lat/i | GG_TELEMETRY=1 bash`
آن‌وقت یک پینگ ناشناس فرستاده می‌شود (بدون بدنه، User-Agent خالی) و
فقط عدد روزانه نگه داشته می‌شود. `GG_NO_TELEMETRY=1` همیشه بر opt-in مقدم است.
