# Grandgetta v1.0.9.6

Fully free, smart, multilayer VPN panel by Gak. GPL-3.0-or-later, free
for personal and commercial use — no paid tier, no user cap.

Install (one line, root/no-root auto-detected):

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

## English

Fix release: everything merged since v1.0.9.5 now reaches the one-line
install.

- Altare/sandbox fix: root without systemd running (proot/sandbox)
  auto-falls-back to sandbox mode instead of attempting a full x-ui
  install that cannot work there. Panel on localhost + tunnel;
  `GG_PORT` = your allocated public port.
- Atomic x-ui install: the previous install is snapshotted and restored
  byte-for-byte if extraction fails — a failed update never destroys a
  working install.
- Lighter auto-backups (30-day retention, configurable in panel),
  relay tutorial completed (fa/en).
- Transparent install counter: the one-line script sends one anonymous
  ping; no IP, user agent or personal data is stored, only a daily
  total. Opt out: `curl -fsSL grandgetta.xmx.lat/i | GG_NO_TELEMETRY=1 bash`
- Honest state: GG-59/71/04 are improved-partial, not fixed;
  VPNGate/GrandBridge exits are not routed to user traffic yet;
  `kill_switch=false`.

Verify: `sha256sum -c SHA256SUMS.txt` and
`gh attestation verify grandgetta-1.0.9.6-linux-x86_64 --repo tastk90/grandgetta`.

## فارسی

انتشار اصلاحی: همهٔ فیکس‌های بعد از v1.0.9.5 حالا با همان دستور
یک‌خطی می‌رسند.

- فیکس Altare/سندباکس: روت بدون systemd در حال اجرا (proot/سندباکس)
  خودکار می‌رود روی حالت سندباکس، به‌جای نصب کامل x-ui که آنجا کار
  نمی‌کند. پنل روی localhost + تانل؛ `GG_PORT` یعنی پورت عمومی
  تخصیص‌یافتهٔ تو.
- نصب اتمیک x-ui: نصب قبلی اسنپ‌شات گرفته می‌شود و اگر استخراج خراب
  شود بایت‌به‌بایت برمی‌گردد — آپدیت ناموفق نصب سالم را خراب نمی‌کند.
- بکاپ خودکار سبک‌تر (نگهداری ۳۰ روز، قابل تنظیم در پنل)، آموزش رله
  کامل شد (fa/en).
- شمارندهٔ شفاف نصب: اسکریپت یک‌خطی یک پینگ ناشناس می‌فرستد؛ هیچ IP،
  User-Agent یا دادهٔ شخصی ذخیره نمی‌شود، فقط عدد روزانه. خاموش‌کردن:
  `curl -fsSL grandgetta.xmx.lat/i | GG_NO_TELEMETRY=1 bash`
- وضعیت صادقانه: GG-59/71/04 بهبودیافتهٔ جزئی‌اند، فیکس کامل
  نشده‌اند؛ خروجی‌های VPNGate/GrandBridge هنوز به ترافیک کاربر روت
  نشده‌اند؛ `kill_switch=false`.

## Русский

Исправляющий релиз: все исправления после v1.0.9.5 теперь доходят
через ту же однострочную установку.

- Исправление Altare/песочницы: root без запущенного systemd
  (proot/песочница) автоматически переходит в режим песочницы вместо
  полной установки x-ui, которая там не работает. Панель на
  localhost + туннель; `GG_PORT` — ваш выделенный публичный порт.
- Атомарная установка x-ui: предыдущая установка сохраняется и
  восстанавливается байт-в-байт при сбое распаковки — неудачное
  обновление не разрушает рабочую установку.
- Более лёгкие автобэкапы (хранение 30 дней, настраивается в панели),
  завершён учебник по релеям (fa/en).
- Прозрачный счётчик установок: однострочный скрипт шлёт один
  анонимный пинг; без хранения IP, User-Agent или личных данных,
  только дневной итог. Отключение:
  `curl -fsSL grandgetta.xmx.lat/i | GG_NO_TELEMETRY=1 bash`
- Честное состояние: GG-59/71/04 улучшены частично, не исправлены
  полностью; выходы VPNGate/GrandBridge ещё не маршрутизируются в
  пользовательский трафик; `kill_switch=false`.
