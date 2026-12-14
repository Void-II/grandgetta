# Grandgetta — تنظیمات کامل / Configuration reference

همهٔ تنظیم‌ها با متغیر محیطی (env) یا فلگ خط فرمان انجام می‌شن. هیچ سکرتی رو توی گیت، لاگ یا چت نذارید؛ سکرت‌ها فقط روی سرور خودتون و با دسترسی محدود (chmod 600) بمونن.

## متغیرهای محیطی

| متغیر | کاربرد | پیش‌فرض |
|---|---|---|
| `GAK_PROFILE` | پروفایل: `economic` / `balanced` / `antifilter` / `selling` / `privacy` | خودکار از intake |
| `GAK_PRIVACY` | `1` = پروفایل Privacy (فقط ورودی رمزنگاری‌شده، بلاک HTTP/80 و DNS ساده، No-Log) | خاموش |
| `GAK_DOMAIN` | دامنهٔ پنل/ساب | — |
| `GAK_SITE_NAME` / `GAK_SITE_DOMAIN` | نام و دامنهٔ سایت نمایشی (اختیاری) | خالی |
| `GAK_SUPPORT_ID` | آیدی پشتیبانی برای نمایش در پنل (اختیاری) | خالی |
| `GAK_POWERED_BY_REQUIRED` | نمایش «Powered by Grandgetta» | درخواست مؤدبانه، اجباری نیست |
| `GAK_BRAND` | نام برند نمایشی | Grandgetta |
| `GAK_USER_GB` / `GAK_USER_DAYS` | حجم و مدت پیش‌فرض هر کاربر | از intake |
| `GAK_BUDGET_MONTHLY_USD` | سقف بودجهٔ ماهانه (هشدار هنگام عبور) | — |
| `GAK_BUDGET_RAM_MB` / `GAK_BUDGET_TRAFFIC_GB` | سقف رم/ترافیک برای انتخاب هوشمند | — |
| `GAK_DNS` / `GAK_DNS_ADBLOCK` / `GAK_DNS_PUBLIC` | DNS رمزنگاری‌شده DoH/DoT، ادبلاک، عمومی/خصوصی | DoH/DoT داخل تونل |
| `GAK_PROXY` / `GAK_SOCKS_PORT` / `GAK_HTTP_PROXY_PORT` | پروکسی SOCKS5+HTTP برای همهٔ اپ‌ها | — |
| `GAK_PROXY_USER` / `GAK_PROXY_PASS` | نام کاربری/رمز پروکسی (سکرت، فقط روی سرور) | — |
| `GAK_MTPROTO` / `GAK_MTG_DOMAIN` / `GAK_MTG_ADTAG` | پروکسی MTProto تلگرام | — |
| `GAK_HYSTERIA` | Hysteria2 (UDP لازم دارد) | — |
| `GAK_WG` / `GAK_WG_PORT` / `GAK_WG_SECRET_KEY` | WireGuard (کلید سکرت، فقط روی سرور) | خاموش |
| `GAK_CDN` | فرانتینگ CDN برای فرار از فیلتر IP | — |
| `GAK_WARP` | خروجی WARP | خاموش |
| `GAK_TOR_COUNTRY` / `GAK_TOR_STRICT` | کشور خروجی Tor و حالت سخت‌گیرانه | آمریکا |
| `GAK_REALITY_DEST` | مقصد Reality (SNI) | خودکار |
| `GAK_SIGNING_KEY` | کلید امضای کانفیگ برای تشخیص دستکاری (سکرت) | بدون کلید = امضا احراز هویت نمی‌کند |
| `GAK_BACKUP_PASSPHRASE` | رمز بکاپ رمزنگاری‌شده (سکرت) | — |
| `GAK_DRY_RUN` | `1` = فقط نمایش برنامه، بدون اعمال | خاموش |
| `GAK_BOOTSTRAP` / `GAK_SKIP_PANEL` | بوت‌استرپ اینباندها / رد کردن پنل | — |
| `GAK_HOME` / `GAK_ENV_FILE` | مسیر نصب و فایل env | — |
| `GAK_REPO` / `GAK_FORK_REPO` | ریپوی منبع/فورک | — |
| `GAK_USER_EMAIL` | ایمیل کاربر برای گواهی TLS | — |

## فلگ‌های مهم

- نصب: `install.sh` با `--dry-run` اول برنامه را نشان می‌دهد.
- Privacy: `--privacy` و استثنای HTTP فقط با `--allow-http-exception` بعد از هشدار صریح.
- فوق‌امن: `--ultra tor` یا `--ultra two-server` (اختیاری، کندتر).
- intake هوشمند: `scripts/intake.py` با `--budget --country --carriers --clean-ip --risk --ram-mb --cpu --root --goal`.
- اعمال امن: `scripts/gak_apply.py` — probe → plan → apply → verify → rollback؛ پیش‌فرض dry-run، قدم برگشت‌ناپذیر بدون تأیید صریح اجرا نمی‌شود.

## پروفایل‌ها

- **economic** — ارزان‌ترین چیدمان برای بودجهٔ کم.
- **balanced** — تعادل سرعت/پایداری/هزینه (پیش‌فرض معمول).
- **antifilter** — سخت‌ترین پروتکل‌ها (Reality/XHTTP و…) برای فیلترینگ سنگین.
- **selling** — برای فروش اشتراک: سقف حجم/دستگاه/IP، محدودیت نرخ و قطع خودکار سوءاستفاده.
- **privacy** — فقط ورودی رمزنگاری‌شده، بلاک خروجی HTTP ساده و DNS ساده، No-Log واقعی. جزئیات صادقانه: [PRIVACY-FA.md](PRIVACY-FA.md)

## انتخاب هسته

- **sing-box** — سبک، پیش‌فرض سرورهای nano و حالت بدون روت (پورت‌های بالای ۱۰۲۴).
- **Xray** — فقط پروفایل سخت‌ترین ضدفیلتر (XHTTP/Reality).
- انتخاب خودکار بر اساس قدرت سرور و پاسخ‌های intake انجام می‌شود؛ ناشناخته‌ها حدس زده نمی‌شوند («اول اندازه بگیر»).

## سوییچ‌ها (همه‌چیز روشن/خاموش) / Toggles / Переключатели

هر قابلیت سوییچ جدا دارد: env، فلگ، سوییچ UI و برای فوق‌امن حتی به‌ازای هر
کاربر. ترتیب اعمال: override صریح ← override کاربر ← env ← پیش‌فرض.
Privacy بچه‌هایش (بلاک HTTP، DNS رمزنگاری‌شده، No-Log) را روشن می‌کند ولی
هرکدام جدا خاموش می‌شوند. سوییچ ناشناخته خطا می‌دهد، بی‌صدا رد نمی‌شود.
رجیستری کامل: `scripts/toggles.py`.

| سوییچ | env | پیش‌فرض | fa / en / ru |
|---|---|---|---|
| `privacy` | `GAK_PRIVACY` | False | پروفایل حریم خصوصی / Privacy profile / Профиль приватности |
| `block_http` | `GAK_BLOCK_HTTP` | دنبال Privacy | بلاک HTTP ساده / Block plain HTTP / Блокировать обычный HTTP |
| `dns_encrypted_only` | `GAK_DNS_ENCRYPTED_ONLY` | دنبال Privacy | DNS فقط رمزنگاری‌شده / Encrypted DNS only / Только шифрованный DNS |
| `no_log` | `GAK_NO_LOG` | دنبال Privacy | بدون لاگ / No-Log / Без логов |
| `ultra` | `GAK_ULTRA` | off | فوق‌امن چندلایه / Ultra multi-layer / Сверхбезопасный многослойный |
| `ultra_fail_closed` | `GAK_ULTRA_FAIL_CLOSED` | True | قطع امن هنگام خرابی لایه دوم / Fail-closed if layer 2 is down / Блокировка при сбое второго слоя |
| `ultra_healthcheck` | `GAK_ULTRA_HEALTHCHECK` | True | چک سلامت و جابه‌جایی خودکار / Health check + auto-failover / Проверка здоровья и автовыбор |
| `core` | `GAK_CORE` | auto | هسته / Core / Ядро |
| `smart` | `GAK_SMART` | True | حالت هوشمند / Smart mode / Умный режим |
| `padding` | `GAK_PADDING` | False | پدینگ ترافیک / Traffic padding / Паддинг трафика |
| `sni_rotation` | `GAK_SNI_ROTATION` | False | چرخش SNI / SNI rotation / Ротация SNI |
| `fingerprint_random` | `GAK_FP_RANDOM` | False | اثر انگشت تصادفی / Random fingerprint / Случайный отпечаток |
| `leak_test` | `GAK_LEAK_TEST` | True | تست نشت / Leak self-test / Тест утечек |
| `integrity_hash` | `GAK_INTEGRITY_HASH` | True | هش سلامت کانفیگ / Config integrity hash / Хеш целостности конфига |
| `kill_switch` | `GAK_KILL_SWITCH` | True | کلید قطع اضطراری / Panic kill-switch / Аварийный выключатель |
| `per_user_cap` | `GAK_PER_USER_CAP` | True | سقف حجم هر کاربر / Per-user data cap / Лимит трафика на пользователя |
| `rate_limit` | `GAK_RATE_LIMIT` | True | محدودیت نرخ / Rate limit / Ограничение скорости |
| `encrypted_backup` | `GAK_ENCRYPTED_BACKUP` | True | بکاپ رمزنگاری‌شده / Encrypted backup / Шифрованный бэкап |
| `update_rollback` | `GAK_UPDATE_ROLLBACK` | True | بازگشت خودکار آپدیت / Update auto-rollback / Автооткат обновления |
| `proto_reality` | `GAK_PROTO_REALITY` | True | proto_reality / proto_reality / proto_reality |
| `proto_xhttp` | `GAK_PROTO_XHTTP` | True | proto_xhttp / proto_xhttp / proto_xhttp |
| `proto_grpc` | `GAK_PROTO_GRPC` | True | proto_grpc / proto_grpc / proto_grpc |
| `proto_trojan` | `GAK_PROTO_TROJAN` | True | proto_trojan / proto_trojan / proto_trojan |
| `proto_ss2022` | `GAK_PROTO_SS2022` | True | proto_ss2022 / proto_ss2022 / proto_ss2022 |
| `proto_hysteria2` | `GAK_PROTO_HYSTERIA2` | True | proto_hysteria2 / proto_hysteria2 / proto_hysteria2 |
| `proto_wireguard` | `GAK_PROTO_WIREGUARD` | True | proto_wireguard / proto_wireguard / proto_wireguard |
| `proto_tuic` | `GAK_PROTO_TUIC` | True | proto_tuic / proto_tuic / proto_tuic |
| `proto_mtproto` | `GAK_PROTO_MTPROTO` | True | proto_mtproto / proto_mtproto / proto_mtproto |
| `proto_socks` | `GAK_PROTO_SOCKS` | True | proto_socks / proto_socks / proto_socks |
| `proto_http_proxy` | `GAK_PROTO_HTTP_PROXY` | True | proto_http_proxy / proto_http_proxy / proto_http_proxy |
| `proto_cdn` | `GAK_PROTO_CDN` | True | proto_cdn / proto_cdn / proto_cdn |
| `proto_warp` | `GAK_PROTO_WARP` | True | proto_warp / proto_warp / proto_warp |
| `proto_tor_exit` | `GAK_PROTO_TOR_EXIT` | True | proto_tor_exit / proto_tor_exit / proto_tor_exit |

پروتکل‌ها هم جدا سوییچ دارند: `GAK_PROTO_REALITY`، `GAK_PROTO_XHTTP`،
`GAK_PROTO_GRPC`، `GAK_PROTO_TROJAN`، `GAK_PROTO_SS2022`،
`GAK_PROTO_HYSTERIA2`، `GAK_PROTO_WIREGUARD`، `GAK_PROTO_TUIC`،
`GAK_PROTO_MTPROTO`، `GAK_PROTO_SOCKS`، `GAK_PROTO_HTTP_PROXY`،
`GAK_PROTO_CDN`، `GAK_PROTO_WARP`، `GAK_PROTO_TOR_EXIT` (پیش‌فرض روشن؛
SOCKS/HTTP ساده داخل Privacy پیش‌فرض خاموش).

### فوق‌امن چندلایه (`GAK_ULTRA=off|tor|two-server|auto`)
کاربر ← سرور Grandgetta (لایه ۱: صاحبش فقط IP ورودی و دادهٔ رمز شده را
می‌بیند، نه مقصد نه محتوا) ← Tor یا سرور دوم با صاحب متفاوت (لایه ۲) ← مقصد.
`auto` سالم‌ترین/سریع‌ترین لایهٔ دوم را با چک سلامت انتخاب می‌کند و هنگام
خرابی جابه‌جا می‌شود. `GAK_ULTRA_FAIL_CLOSED=1` (پیش‌فرض): اگر لایهٔ دوم
خوابید، ترافیک بلاک می‌شود، مستقیم نشت نمی‌کند. هزینه صادقانه: کندتر است.
به‌ازای هر کاربر هم قابل تنظیم است. پیاده‌سازی: `scripts/multilayer.py`؛
گاردهای اضافه (تست نشت، قطع اضطراری، سقف حجم، محدودیت نرخ، پدینگ، چرخش
SNI، اثر انگشت تصادفی): `scripts/guard.py`.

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
## Rust core

`GAK_CORE_IMPL=rust|python` selects the implementation (default: rust when
the binary exists, python fallback). Build: `cd rust && cargo build --release`.
Binary: `rust/target/release/grandgetta` (406 KB, ~2.2 MB RAM serving ui/, v1.0.1).
Commands: `serve --port 8787 --root ui`, `toggles [--json]`, `intake`,
`plan --privacy --ultra auto`, `cdn --uuid U --host H`, `check host:port`,
`guard cap USED CAP`, `version`. Same env toggles as Python.
