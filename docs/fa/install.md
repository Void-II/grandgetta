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
