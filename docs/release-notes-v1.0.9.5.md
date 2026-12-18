# Grandgetta v1.0.9.5

Fully free, smart, multilayer proxy/VPN panel by Gak — GPL-3.0-or-later,
free for personal and commercial use. No paid tier, no per-server fee,
no user cap.

## English

Since v1.0.8: exact v27 panel shell with smart goal presets and
automatic root/no-root runtime labels (no manual choice); redesigned
site and subscription page (copy/QR, three-step connect, honest
status); GrandSponsor local rotating sponsors with a free sponsored
plan, income simulator and optional donate/support link (off by
default, clearly labelled, no user tracking); GrandRescue
mutual-consent subscription failover between admins (off by default,
only token hashes sync); GrandBridge standard upstream exits
(Firefox/Tor/WARP/SSH/VPNGate/HTTP/SOCKS5, off by default); VPNGate
one-click residential-IP activation and SOCKS5/HTTP exit proxy in the
panel; dual JSON/SQLite user storage with reversible migration;
streaming user scan, token index and pagination (1M users: JSON RSS
~95 MB, SQLite ~6 MB in local benchmarks); panel gzip/ETag; SQLite
lock fix; sponsor images hosted locally by default; compatibility
and root/no-root install matrices in CI.

Honest limits: VPNGate/proxy traffic is not yet routed to user
configs (`not_routed_to_configs_yet`), there is no proven real Kill
Switch or DNS-leak packet-capture proof yet, and a VPNGate volunteer
can see destinations and unencrypted content — never use it for
banking or main accounts.

Install: see README. The installer verifies `SHA256SUMS.txt` and
refuses unverified downloads. Verify:
`sha256sum -c SHA256SUMS.txt` and
`gh attestation verify grandgetta-1.0.9.5-linux-x86_64 --repo tastk90/grandgetta`.
Full changelog: CHANGELOG.md.

## فارسی

از v1.0.8 تا امروز: پوستهٔ دقیق v27 پنل با پریست‌های هوشمند هدف و
برچسب خودکار روت/بدون‌روت (بدون انتخاب دستی)؛ سایت و صفحهٔ اشتراک
بازطراحی‌شده (کپی/QR، اتصال سه‌قدمه، وضعیت صادقانه)؛ GrandSponsor
اسپانسر محلی چرخشی با اشتراک رایگان اسپانسری، شبیه‌ساز درآمد و لینک
حمایت اختیاری (پیش‌فرض خاموش، برچسب روشن، بدون ردیابی کاربر)؛
GrandRescue نجات اشتراک با رضایت دوطرفهٔ مدیرها (پیش‌فرض خاموش، فقط
هش توکن همگام می‌شود)؛ GrandBridge خروجی‌های استاندارد بالادستی
(Firefox/Tor/WARP/SSH/VPNGate/HTTP/SOCKS5، پیش‌فرض خاموش)؛ فعال‌سازی
یک‌کلیکی آی‌پی خانگی VPNGate و پروکسی خروجی SOCKS5/HTTP در پنل؛
ذخیرهٔ دوحالتهٔ JSON/SQLite با مهاجرت برگشت‌پذیر؛ اسکن جریانی
کاربران، ایندکس توکن و صفحه‌بندی (یک میلیون کاربر در بنچمارک محلی:
JSON حدود ۹۵ مگابایت رم، SQLite حدود ۶ مگابایت)؛ gzip/ETag پنل؛ رفع
قفل SQLite؛ میزبانی محلی پیش‌فرض عکس اسپانسر؛ ماتریس سازگاری و نصب
روت/بدون‌روت در CI.

محدودیت صادقانه: ترافیک VPNGate/پروکسی هنوز به کانفیگ کاربر مسیریابی
نشده (`not_routed_to_configs_yet`)، Kill Switch واقعی و اثبات نشت DNS
با ضبط پکت هنوز ثابت نشده، و داوطلب VPNGate مقصدها و محتوای
رمزنشده را می‌بیند — برای بانک و حساب اصلی هرگز استفاده نکنید.

نصب: README را ببینید. نصب‌کننده `SHA256SUMS.txt` را بررسی می‌کند و
دانلود تأییدنشده را رد می‌کند. تغییرات کامل: CHANGELOG.fa.md.

## Русский

С версии v1.0.8: точная оболочка панели v27 с умными пресетами цели и
автоматическими метками root/no-root (без ручного выбора); обновлённые
сайт и страница подписки (копия/QR, подключение в три шага, честный
статус); GrandSponsor — локальные ротирующиеся спонсоры, бесплатный
спонсорский план, симулятор дохода и необязательная ссылка поддержки
(по умолчанию выключено, явная метка, без трекинга пользователей);
GrandRescue — failover подписки между администраторами по взаимному
согласию (по умолчанию выключено, синхронизируются только хэши
токенов); GrandBridge — стандартные upstream-выходы
(Firefox/Tor/WARP/SSH/VPNGate/HTTP/SOCKS5, по умолчанию выключено);
активация домашнего IP VPNGate в один клик и исходящий прокси
SOCKS5/HTTP в панели; двойное хранилище JSON/SQLite с обратимой
миграцией; потоковое сканирование пользователей, индекс токенов и
пагинация (1 млн пользователей в локальных бенчмарках: JSON ~95 МБ
RSS, SQLite ~6 МБ); gzip/ETag панели; исправление блокировки SQLite;
локальный хостинг изображений спонсора по умолчанию; матрицы
совместимости и установки root/no-root в CI.

Честные ограничения: трафик VPNGate/прокси пока не маршрутизируется в
конфиги пользователей (`not_routed_to_configs_yet`), доказанного
настоящего Kill Switch и проверки утечки DNS захватом пакетов пока
нет, а доброволец VPNGate видит назначения и незашифрованный контент —
никогда не используйте для банка и основных аккаунтов.

Установка: см. README. Установщик проверяет `SHA256SUMS.txt` и
отклоняет непроверенные загрузки. Полный список изменений:
CHANGELOG.ru.md.
