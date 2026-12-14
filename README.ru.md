# Grandgetta — панель прокси/VPN (v1)

![Gak](https://github.com/tastk90.png)

> ###  Если Grandgetta помог, поставьте проекту **Star** 
> **https://github.com/tastk90/grandgetta** — нажмите **Star** вверху справа.
> Точная пошаговая инструкция для простых языковых моделей / новичков: [docs/AI-GUIDE.md](docs/AI-GUIDE.md)
> Сайт проекта: https://tastk90.github.io/grandgetta/


**Полностью бесплатно для всех** — для личного и коммерческого использования, без платной версии и без лимита пользователей с нашей стороны. Просим только сохранить подпись Gak / «Powered by Grandgetta».

Grandgetta — умная панель прокси/VPN на форке Sanaei 3x-ui (ядро GPL-3.0, см. [LICENSE.md](LICENSE.md)). Версия навсегда **v1**.

## Что внутри

- **Умный intake**: бюджет, страна/оператор, пользователи/трафик, root, RAM/CPU, чистый IP, домен, личное или продажа, риск → автоматический профиль (economic / balanced / antifilter / selling / privacy) с оценкой месячной стоимости и предупреждениями о лимите бюджета.
- **Профиль Privacy**: только зашифрованные входы (Reality/TLS, Shadowsocks 2022, Hysteria2, WireGuard), блокировка исходящего plain HTTP, только зашифрованный DNS (DoH/DoT, plain 53 закрыт), настоящий no-log, подписанный хэш конфига, опциональный многослойный режим (Tor / два сервера). Честные ограничения: [docs/PRIVACY-FA.md](docs/PRIVACY-FA.md).
- **Выбор ядра**: sing-box — лёгкое ядро по умолчанию для nano/без root (порты >1024), Xray — только самый жёсткий антифильтр (XHTTP/Reality). Выбор автоматический, по мощности сервера.
- **Протоколы**: Reality, XHTTP, gRPC, Trojan, Shadowsocks 2022, Hysteria2, WireGuard, TUIC v5 (экспорт клиента), MTProto, SOCKS5+HTTP, зашифрованный DNS.
- **Безопасное применение**: probe → plan → apply → verify → rollback, dry-run по умолчанию, снапшот перед применением, авто-откат при ошибке, необратимые шаги — только с явным подтверждением, секреты никогда не попадают в планы и логи.
- **Самолечение**: настоящий чекер + autoheal, зашифрованный бэкап и миграция одной командой.
- **Стеклянный интерфейс в стиле iPhone**: fa/en/ru/ar/tr/zh, RTL/LTR, тёмная и светлая темы.

## Установка

```bash
bash install.sh --dry-run   # сначала показать план
bash install.sh             # применить
```

Настройки: [docs/CONFIGURATION.md](docs/CONFIGURATION.md) · Риски и решения: [docs/RISKS-FA.md](docs/RISKS-FA.md) · Бесплатные серверы: [docs/FREE-SERVER-FA.md](docs/FREE-SERVER-FA.md)

## Честно

- Владелец одного сервера с root видит IP пользователя, IP/домен назначения и время/объём трафика; содержимое HTTPS прочитать нельзя. Plain HTTP читаем и изменяем, автоматически зашифровать его до сайта нельзя — профиль Privacy его блокирует.
- При полном отключении международного интернета без релея внутри страны не работает ни один конфиг; фейковые конфиги мы не делаем.
- Секреты — только на вашем сервере, никогда в Git, логах или чате.

## Лицензия

Полностью бесплатно для всех. Ядро 3x-ui — GPL-3.0 (см. [LICENSE.md](LICENSE.md)).

## Сверхбезопасный многослойный режим и переключатели
С `GAK_ULTRA=tor|two-server|auto` трафик идёт: пользователь → сервер
Grandgetta (его владелец видит только входящий IP и шифрованные данные, а
не назначение и не содержимое) → Tor или второй сервер другого владельца →
назначение. DNS идёт по той же цепочке. Проверка здоровья и автовыбор
второго слоя; по умолчанию блокировка при сбое (второй слой упал — трафик
блокируется, а не утекает напрямую). Честная цена: медленнее. Есть
переключатель и на каждого пользователя. Каждая функция включается и
выключается отдельно (приватность, блокировка HTTP, шифрованный DNS, без
логов, сверхбезопасный режим, ядро auto/sing-box/xray, каждый протокол,
паддинг, ротация SNI, случайный отпечаток, тест утечек, хеш целостности,
аварийный выключатель, лимит на пользователя, ограничение скорости,
шифрованный бэкап, автооткат обновления) через env/флаг/переключатель UI —
полная таблица в [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

## IP shield — hide the origin IP (fa/en/ru)

| Toggle | Env | Default |
|---|---|---|
| cdn_fronting | GAK_CDN_FRONTING | on |
| clean_ip_scan | GAK_CLEAN_IP_SCAN | on |
| fragment | GAK_FRAGMENT | off |
| backup_failover | GAK_BACKUP_FAILOVER | on |
| ip_rotation | GAK_IP_ROTATION | off |

**فارسی:** کانفیگ مستقیم IP سرور را نشان می‌دهد و فیلتر می‌تواند همان IP را ببندد. راه درست: CDN کلادفلر (Worker یا دامنه اختصاصی روی کلادفلر) جلوی سرور؛ توی کانفیگ کاربر فقط IP کلادفلر هست و IP اصلی هیچ‌جا نیست. چند IP تمیز کلادفلر با پورت‌های 443/8443/2053/2083/2087 بگذار تا بلاک یکی، همه را نخواباند. دامنه اختصاصی از workers.dev پایدارتر است. فرگمنت و چرخش SNI برای فیلتر SNI است، نه بلاک IP. وقتی IP یا دامنه سوخت، با آپدیت ساب به پشتیبان بچرخ؛ سرور را از نو نصب نکن. صادقانه: کلادفلر IP اصلی را می‌بیند.

**English:** Direct configs expose the server IP and a censor can block that IP. Put Cloudflare CDN (Worker or a custom domain on Cloudflare) in front: client configs contain only Cloudflare edge IPs, never the origin. Ship several clean edge IPs across ports 443/8443/2053/2083/2087 so one blocked edge does not kill the pack. A custom domain survives better than workers.dev. Fragment and SNI rotation fight SNI filtering, not IP blocking. When an IP/domain is burned, rotate via subscription update to a backup; never reinstall. Honestly: Cloudflare sees the origin IP.

**Русский:** Прямые конфиги показывают IP сервера, и цензор может заблокировать именно его. Поставьте впереди CDN Cloudflare (Worker или свой домен на Cloudflare): в конфигах клиентов только edge-IP Cloudflare, origin нигде нет. Давайте несколько чистых edge-IP на портах 443/8443/2053/2083/2087, чтобы блокировка одного не убивала весь пакет. Свой домен живёт дольше, чем workers.dev. Фрагментация и ротация SNI — против SNI-фильтрации, а не блокировки IP. Когда IP/домен сгорел, переключайтесь обновлением подписки на резерв; не переустанавливайте сервер. Честно: Cloudflare видит origin IP.

---

 **Star Grandgetta:** https://github.com/tastk90/grandgetta
## Ядро на Rust (быстро, мало RAM)

Ядро панели/агента переписано на **Rust** (`rust/`, ноль зависимостей)
ради скорости и низкого потребления памяти. Python остаётся запасным.
Измерено: **бинарник 402 КБ, ~2.4 МБ RAM** при раздаче панели.

```bash
cd rust && cargo build --release
./target/release/grandgetta serve --port 8787 --root ../ui
./target/release/grandgetta toggles --json
```
