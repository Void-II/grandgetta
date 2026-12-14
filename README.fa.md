<div align="center">

# Grandgetta

<img src="https://github.com/tastk90.png" alt="Gak" width="180">

**پنل هوشمند، کاملاً رایگان و چندلایهٔ پروکسی/VPN — ساختهٔ Gak**

[![Version](https://img.shields.io/badge/version-v1-blue)](VERSION)
[![Free](https://img.shields.io/badge/free-for%20everyone-brightgreen)](LICENSE.md)
[![Stars](https://img.shields.io/github/stars/tastk90/grandgetta?style=social)](https://github.com/tastk90/grandgetta/stargazers)
[![Languages](https://img.shields.io/badge/fa%20%7C%20en%20%7C%20ru-3%20languages-orange)](README.en.md)

###  اگه Grandgetta به کارت اومد، همین حالا بالای صفحه روی **Star** بزن 

**[ Star در GitHub](https://github.com/tastk90/grandgetta)** ·
[ سایت معرفی](https://tastk90.github.io/grandgetta/) ·
[English](README.md) · [Русский](README.ru.md)

</div>

> **کاملاً رایگان برای همه** — شخصی و تجاری، بدون نسخهٔ پولی، بدون سقف کاربر از طرف ما.
> نسخه همیشه **v1** است. فقط لطفاً اعتبار Gak و «Powered by Grandgetta» را نگه دارید.

## Grandgetta چیست؟

یک پنل کامل پروکسی/VPN روی فورک ثنایی 3x-ui (هسته GPL-3.0) با لایهٔ هوشمند Gak:
مدیریت کاربر (حجم/مدت/دستگاه)، لینک اشتراک، کانفیگ‌های ضدفیلتر، پروکسی تلگرام،
DNS رمزنگاری‌شده و رابط شیشه‌ای آیفونی. لینک این ریپو را به هر ایجنت هوش مصنوعی
بده و بگو «این رو نصب کن» — یا خودت با یک دستور نصبش کن.

**راهنمای دقیق برای مدل‌های زبانی ساده و مبتدی‌ها: [docs/AI-GUIDE.md](docs/AI-GUIDE.md)**
(قدم‌به‌قدم، دستور دقیق، چک و جدول خطاها — بدون ابهام.)

## نصب سریع

```bash
git clone https://github.com/tastk90/grandgetta.git
cd grandgetta
bash install.sh --dry-run   # اول فقط برنامه را ببین، چیزی عوض نمی‌شود
sudo bash install.sh        # نصب واقعی
```

شروع هوشمند (پروفایل بر اساس بودجه/کشور/اپراتور/ریسک):

```bash
python3 scripts/intake.py
```

## امکانات

- **هوشمند:** intake کامل → پروفایل خودکار (economic / balanced / antifilter / selling / privacy)
  با برآورد هزینهٔ ماهانه و هشدار سقف بودجه؛ انتخاب خودکار هسته (sing-box سبک / Xray سخت‌ترین ضدفیلتر).
- **Privacy:** فقط ورودی رمزنگاری‌شده (Reality/TLS، Shadowsocks 2022، Hysteria2، WireGuard)،
  بلاک خروجی HTTP ساده و DNS ساده، No-Log واقعی، هش امضاشدهٔ کانفیگ.
- **فوق‌امن چندلایه:** کاربر ← سرور Grandgetta (صاحبش فقط IP ورودی و دادهٔ رمز شده می‌بیند)
  ← Tor یا سرور دوم ← مقصد؛ قطع امن هنگام خرابی لایهٔ دوم، بدون نشت مستقیم.
- **IP shield:** مخفی‌کردن IP سرور پشت CDN کلادفلر با چند IP تمیز و پورت، فرگمنت،
  چرخش IP/دامنه بدون نصب مجدد.
- **پروتکل‌ها:** Reality، XHTTP، gRPC، Trojan، Shadowsocks 2022، Hysteria2، WireGuard،
  TUIC v5، MTProto تلگرام، SOCKS5+HTTP، DNS رمزنگاری‌شده (DoH/DoT).
- **همه‌چیز سوییچ دارد:** ۳۸ سوییچ جدا برای هر قابلیت و هر پروتکل — جدول کامل در
  [docs/CONFIGURATION.md](docs/CONFIGURATION.md).
- **خودترمیمی:** چکر واقعی + autoheal، بک‌آپ رمزنگاری‌شده و مهاجرت یک‌دستوری،
  اعمال امن probe → plan → apply → verify → rollback با dry-run پیش‌فرض.
- **رابط آیفونی شیشه‌ای:** داک شناور با نشانگر لغزنده، روشن/تیره،
  فارسی/انگلیسی/روسی (+ عربی/ترکی/چینی)، راست‌چین و چپ‌چین.

## پروفایل‌ها

| پروفایل | برای کی؟ |
|---|---|
| economic | ارزان‌ترین حالت، سرور ضعیف/رایگان |
| balanced | استفادهٔ معمولی خانواده/دوستان  |
| antifilter | سخت‌ترین فیلترینگ، Xray + Reality/XHTTP |
| selling | فروش، سقف حجم و محدودیت ضدسوءاستفاده |
| privacy | حریم خصوصی حداکثری، No-Log، بلاک HTTP/DNS ساده |

## سوییچ‌های مهم (نمونه)

| سوییچ | Env | پیش‌فرض |
|---|---|---|
| فوق‌امن چندلایه | `GAK_ULTRA=off\|tor\|two-server\|auto` | off |
| Privacy | `GAK_PRIVACY=1` | off |
| CDN fronting | `GAK_CDN_FRONTING` | on |
| فرگمنت | `GAK_FRAGMENT` | off |
| WireGuard | `GAK_WG=1` | off |

جدول کامل ۳۸ سوییچ: [docs/CONFIGURATION.md](docs/CONFIGURATION.md)

## حقیقت‌های صادقانه

- یک سرور = یک IP و یک لوکیشن واقعی. خروجی کشور دیگر یعنی Tor/WARP/سرور دوم/CDN.
- صاحب روت یک سرور، IP کاربر و مقصد و حجم/زمان را می‌بیند؛ محتوای HTTPS را نه.
  حالت فوق‌امن چندلایه مقصد را هم از صاحب سرور اول پنهان می‌کند (کندتر است).
- اگه نت بین‌الملل کامل قطع بشه (نت ملی)، هیچ کانفیگ خارجی بدون رلهٔ داخل کشور کار نمی‌کند.
- هیچ‌کس «ضدفیلتر صددرصدی» نمی‌تواند قول بدهد. کانفیگ فیک هم نمی‌سازیم.
- رازها فقط روی سرور خودت می‌مانند؛ هرگز در چت، لاگ یا Git.

## سرور رایگان

راهنمای سرورهای رایگان بدون کارت، با گیر و ریسک حذف هرکدام:
[docs/FREE-SERVER-FA.md](docs/FREE-SERVER-FA.md)

## مستندات

| سند | توضیح |
|---|---|
| [docs/AI-GUIDE.md](docs/AI-GUIDE.md) | راهنمای دقیق قدم‌به‌قدم برای مدل ساده/مبتدی |
| [docs/CONFIGURATION.md](docs/CONFIGURATION.md) | همهٔ تنظیمات و سوییچ‌ها |
| [docs/PRIVACY-FA.md](docs/PRIVACY-FA.md) | حریم خصوصی، صادقانه |
| [docs/RISKS-FA.md](docs/RISKS-FA.md) | ریسک‌ها و راه‌حل‌ها |
| [docs/FREE-SERVER-FA.md](docs/FREE-SERVER-FA.md) | سرورهای رایگان |
| [docs/FAQ-FA.md](docs/FAQ-FA.md) | پرسش‌های پرتکرار |
| [docs/BEGINNER-FA.md](docs/BEGINNER-FA.md) | راهنمای مبتدی |
| [README.en.md](README.en.md) / [README.ru.md](README.ru.md) | English / Русский |

## سایت معرفی (GitHub Pages)

صفحهٔ معرفی در `docs/index.html` آماده است. برای فعال‌سازی:
GitHub → Settings → Pages → Source: `main` branch, `/docs` folder.
بعد از فعال‌سازی: https://tastk90.github.io/grandgetta/

## پرسش پرتکرار

**رایگانه؟** بله، کاملاً — شخصی و تجاری، بدون نسخهٔ پولی.
**روی سرور رایگان کار می‌کند؟** بله، پروفایل nano تا medium و حالت بدون روت دارد.
**IP سرورم فیلتر شد؟** کانفیگ‌های CDN را بزن؛ سرور را از نو نصب نکن.
**مدل زبانی ساده می‌تواند نصبش کند؟** بله، [docs/AI-GUIDE.md](docs/AI-GUIDE.md) دقیقاً برای همین نوشته شده.

## مشارکت

Issue و Pull Request خوش‌آمد است. قبل از PR تست‌ها را اجرا کن:

```bash
bash tests/run-tests.sh   # باید ALL TESTS PASSED بدهد
```

## لایسنس

کاملاً رایگان برای همه ([LICENSE.md](LICENSE.md)). هستهٔ 3x-ui با لایسنس GPL-3.0 است.

---

###  ستاره یادت نره — Star Grandgetta 
**https://github.com/tastk90/grandgetta**

---

# راهنمای کامل نصب برای ایجنت‌ها

# Grandgetta — پنل جامع پروکسی/VPN (فورک ثنایی 3x-ui)

![Gak](https://github.com/tastk90.png)

**Grandgetta v1** — ساختهٔ Gak. نسخه فقط v1 است؛ هر آپدیتی هم v1 می‌مونه.
شروع هوشمند: `python3 scripts/intake.py` (بودجه/تیپ رو می‌پرسه و پروفایل پیشنهاد می‌ده) · خطرها و راه‌حل‌ها: `docs/RISKS-FA.md` · لایسنس: **کاملاً رایگان برای همه** — شخصی و تجاری، بدون نسخهٔ پولی (`LICENSE.md`).
تنظیمات کامل: `docs/CONFIGURATION.md` · پرسش‌های پرتکرار: `docs/FAQ-FA.md` · حریم خصوصی صادقانه: `docs/PRIVACY-FA.md` · English: `README.en.md`


> **کاملاً رایگان برای همه** (شخصی و تجاری، بدون نسخهٔ پولی) · intake کامل: بودجه/کشور/اپراتور/حجم/RAM/CPU/IP تمیز/ریسک → پروفایل + هزینهٔ تقریبی (`scripts/intake.py`) · اعمال امن ماژولار probe→plan→apply→verify→rollback با dry-run پیش‌فرض (`scripts/gak_apply.py`).

> **این فایل چیه؟** یک فایل MD کامل و خودکفاست. لینکش رو به هر ایجنت هوش مصنوعی بده
> (Muse، ChatGPT، Gemini، Cursor یا هر ایجنت دیگه) و بگو: **«این رو نصب کن»** —
> ایجنت قدم‌به‌قدم روی سرورت یک پنل کامل می‌سازه: پنل مدیریت کاربر (حجم/مدت/دستگاه)،
> کانفیگ‌های ضدفیلتر، خروجی آمریکا با Tor، پروکسی تلگرام و لینک اشتراک.
> آدم هم می‌تونه خودش اجراش کنه: فقط **یک دستور** روی سرور (بخش ۳).
>
> **نسخه ۱:** بهینه برای هر سرور رایگان (پروفایل nano تا medium + تشخیص خودکار روت/بدون روت با `scripts/server_probe.py`)، بک‌آپ/بازیابی کامل رمزنگاری‌شده (`scripts/gak_backup.py`) و حالت بدون روت (`scripts/gak_user_mode.sh`) — `docs/FREE-SERVER-FA.md`.
>
> **در v1 همچنین:** DNS رمزنگاری‌شده (DoH/DoT/Private DNS + پروفایل آیفون)،
> پروکسی SOCKS5 و HTTP برای همهٔ اپ‌ها، پروکسی تلگرام، **چکر** واقعی
> (`scripts/checker.py`) + autoheal، رتبه‌بندی سخت‌ترین پروتکل‌ها و
> ژنراتور کانفیگ sing-box/Clash — جزئیات: `docs/dns-proxy-checker.md`
> و `docs/protocols-hardest.md` و بخش ۹ همین فایل.
>
> **نسخه ۱:** یوآی آیفونی کامل (همهٔ بخش‌های پنل، حتی کم‌استفاده‌ها)، سه‌زبانهٔ اصلی
> فارسی/انگلیسی/روسی (+ عربی/ترکی/چینی)، ماتریس کامل پروتکل‌ها و خروجی‌ها،
> مدیفایر حرفه‌ای برای هر نوع ایجنت (`docs/AGENT-MODIFIER.md`) و ماتریس روش‌ها
> شامل نت ملی (`docs/methods-matrix.md`).
>
> **قانون طلایی:** تقریباً همه‌چیز خودکاره. کار دستی فقط این‌هاست:
> ۱) دادن سرور، ۲) (اختیاری) ثبت دامنهٔ رایگان با کلیک خودت، ۳) وارد کردن رمزها فقط در فرم امن.
> رمز و کلید رو **هیچ‌وقت توی چت پیست نکن**.

**حقیقت‌های صادقانه (ایجنت موظفه بگه):**
- یک سرور = یک IP و یک لوکیشن واقعی. خروجی آمریکا روی همون سرور یعنی Tor/WARP (محدودیت داره، بخش ۶).
- Tor کنده و بعضی سایت‌ها بلاکش می‌کنن؛ برای IP آمریکایی و وب‌گردی سبکه، نه دانلود/بازی.
- اگه نت بین‌الملل کامل قطع بشه (نت ملی)، هیچ پروتکلی سرور خارجی رو نمی‌رسونه.
- هیچ‌کس نمی‌تونه «ضدفیلتر صددرصدی» قول بده.

---

## 0. Instructions to the executing agent — read fully before acting

You are the executing agent (Muse / ChatGPT / Gemini / Cursor / any coding or chat agent).
The user gave you this file (or its GitHub link) and said "install this".
Your job: **build a complete, working, tested proxy/VPN panel on the user's own server** —
not a tutorial. Deliver ready-to-use subscription + MTProto links at the end.

**This project is a fork-based setup of [MHSanaei/3x-ui](https://github.com/MHSanaei/3x-ui)**
(the "Sanaei" panel, GPL-3.0). Do NOT write a panel from scratch and do NOT invent a custom
panel UI. The panel is 3x-ui itself, with the Gak theme layer in `ui/` applied on top (§7).
Everything around it (one-command installer, Tor-US exit, free-domain flow, automation)
is what this repo adds.

### Capability modes — detect yours, tell the user which one you are in
Full adaptation layer: **`docs/AGENT-MODIFIER.md`** (capability self-test,
checkpoint protocol, error-recovery trees). Summary:
- **Mode A — full agent** (SSH + terminal + browser): you connect, install, test live, deliver links.
- **Mode B — terminal, no server access:** checkpoint protocol — one command
  block, exact expected output, user pastes result (secrets redacted).
- **Mode C — browser, no terminal:** you drive web consoles; shell via checkpoints/web terminal.
- **Mode D — chat only:** guided install, step by step; never claim verification you didn't do.
- **Mode E — IDE/code agent:** clone, adapt, `--plan`/`GAK_DRY_RUN=1` first, diffs before applying.
Your mode is your weakest relevant axis. Degrade one mode on failure, say so, continue.

### Ground rules (non-negotiable)
1. **Ask first (§1), build second, verify always (§8).** Short questions, plain language,
   user's language (default Persian), one decision at a time — never a wall of jargon.
2. **Never ask for secrets in chat.** No passwords/private keys/tokens in plain chat.
   Secure credential form if the platform has one; otherwise the user types secrets
   only into the server/browser themselves. If pasted anyway: never repeat it, tell them to rotate.
3. **Automate everything automatable.** The default path is the one-command installer (§3).
   Manual steps are only: providing the server, optional free-domain registration clicks (§5),
   and entering secrets in secure forms. If you find yourself asking the user to click through
   panel menus, stop — use the panel API (§4.3) instead.
4. **Verify with evidence.** "Done" = live test passed (§8): service up, client connects,
   exit IP checked. Never claim success because a script exited 0.
5. **Don't lock the user out.** Back up configs before edits; keep the current SSH session open
   while changing firewall/ports; test a second session; know the provider's web-console path.
6. **Current upstream docs win.** If this file and the official 3x-ui/Xray/Tor docs disagree,
   follow the docs and tell the user what changed.
7. **Progress pings** on long steps; report failures exactly, with the next move.

---

## 1. Question phase — ask ALL before building (user's language,  = recommendation)

**Q1 — Server?** «سرور (VPS) داری؟» Yes → collect IP, SSH port, OS (Ubuntu 22.04/24.04 ),
location, RAM/CPU/disk, and **port situation**: full public IP, or NAT with few forwarded
TCP ports (which ports? UDP forwarded?). Root access?
No → §1.1 helps them pick; user creates/pays themselves.

**Q2 — Purpose?** «۱) فقط تلگرام ۲) همه‌ی اپ‌ها ۳) هر دو »

**Q3 — Who uses it?** «فقط خودت، خانواده/دوستا، یا فروش؟» → default package (GB / days / devices).

**Q4 — Exits / locations?** Explain honestly: «سرورت یه IP داره. خروجی اضافه این‌هاست:»
-  **Tor exit — USA** (free, auto-installed by §3): «IP آمریکایی می‌گیری، ولی کنده.»
  Country is configurable (`GAK_TOR_COUNTRY=us|de|nl|...`).
- **WARP exit** (free): IP عوض می‌شه، کشور دست تو نیست.
- **Second server** (paid): only real chosen-country full-speed option.
- **CDN fronting** (needs domain §5): hides server IP when it's blocked.

**Q5 — Domain?** «دامنه داری؟ برای HTTPS پنل و لینک اشتراک تمیز خوبه؛ بدون دامنه هم همه‌چیز کار می‌کنه.»
No → offer the free options in §5 (agent suggests, user clicks to register, agent wires DNS via API).

**Q6 — Brand name for configs?** Default `Gak` → configs named `Gak-Reality`, `Gak-Tor-US`, …

**Q7 — Client apps?** Android/iOS/Windows → recommend Hiddify (all), v2rayNG (Android),
Streisand/Happ (iOS). Subscription link works in all; MTProto link opens Telegram directly.

Then show a 5-line build summary and wait for «بساز / go». If the user already said
"just install it", show the summary with defaults and proceed in the same turn.

### 1.1 No server yet — help them pick (you never pay or sign up as them)
Criteria in plain words + 2–3 concrete current options checked live (never prices from memory):
nearest low-ping country first; 1 vCPU / 1–2 GB RAM / 10–20 GB disk is plenty personal;
must have root SSH, Ubuntu 22.04/24.04, public IPv4, UDP open if Hysteria2/WireGuard wanted.
NAT-only servers work (§3.2) but lose UDP protocols — warn before they buy.
Free tiers: only if truly free — **no card, no fake address/phone, ever**; if a service
demands what the user won't give, drop it and move to the next option.

---

## 2. What gets built (the default stack)

| Piece | What | How |
|---|---|---|
| Panel | 3x-ui (Sanaei fork) + Gak theme | official installer, non-interactive |
| Main config | VLESS + Reality (TCP 443)  | panel API |
| Fallbacks | VLESS+XHTTP+Reality, Trojan+Reality, Shadowsocks-2022 | panel API |
| CDN escape | VLESS+WS+TLS and gRPC+TLS behind Cloudflare (needs domain) | panel API |
| Speed (if UDP) | Hysteria2 (opt-in, needs cert) | panel API |
| Telegram | MTProto FakeTLS (mtg) | systemd service |
| US exit  | Tor client, `ExitNodes {us}`, routing applied via API | auto, §6.1 |
| IP-change exit | Cloudflare WARP (optional), routing applied via API | §6.2 |
| Users | volume / expiry / device limit + subscription link + iOS sub page | panel + `ui/subscription.html` |
| UI | iOS glass theme, ALL panel screens, fa/en/ru/ar/tr/zh, dark/light, RTL/LTR | `ui/` §7 |
| Tuning | BBR + fq, buffers, NTP, swap, fail2ban, firewall, log rotation, backup cron, healthcheck | installer |
Full method matrix incl. national-net reality: `docs/methods-matrix.md`.

---

## 3. One-command install (the automated path)

On the server, as root (Ubuntu/Debian):

```bash
bash <(curl -Ls https://raw.githubusercontent.com/<OWNER>/gak-panel/main/install.sh)
```

Non-interactive with options (all optional, defaults shown):

```bash
GAK_BRAND=Gak GAK_TOR_COUNTRY=us GAK_WARP=1 GAK_MTPROTO=1 GAK_DOMAIN= GAK_REPO=<OWNER>/gak-panel \
  bash <(curl -Ls https://raw.githubusercontent.com/<OWNER>/gak-panel/main/install.sh)
```

Preview first, change nothing: `GAK_DRY_RUN=1 bash install.sh` prints the
full plan (detected OS/arch/RAM/UDP + every step). Supported: Ubuntu/Debian ,
RHEL-family (dnf), Alpine (best-effort); NAT/no-UDP servers detected and
reported, UDP protocols skipped honestly.

What `install.sh` does automatically, in order:
1. Detects OS/arch; updates packages; installs curl/jq/ufw/fail2ban/qrencode.
2. NTP on; BBR+fq sysctl; 1 GB swap if RAM ≤ 1 GB and no swap.
3. Installs 3x-ui via the **official** installer in non-interactive mode
   (`XUI_NONINTERACTIVE=1`), random panel port/path/username/password/API token.
   Reads `/etc/x-ui/install-result.env` (root-only) — never prints secrets to logs.
4. Installs Tor as a **client only**, SOCKS on `127.0.0.1:9050`,
   `ExitNodes {us}` + `StrictNodes 0`, control port with cookie auth (IP rotation).
5. Optional WARP (`GAK_WARP=1`) in SOCKS proxy mode.
6. Firewall: opens only SSH + chosen protocol ports + panel port; re-tests SSH.
7. Writes a summary file `/root/gak-panel-summary.txt` (panel URL, where credentials live,
   next steps) and prints the panel URL + what to do next.
8. Runs `scripts/bootstrap_inbounds.py` (panel API) to create the default inbounds
   and the first user + subscription link — no manual panel clicking.

Idempotency: re-running must not duplicate inbounds or reset credentials; check before creating.
If any step fails, the script stops, says exactly which step and why, and leaves the server
reachable (SSH untouched until firewall step, which is verified before finishing).

### 3.1 Fork note
Until the Gak fork of 3x-ui publishes its own releases, `install.sh` installs upstream
MHSanaei/3x-ui and applies the Gak theme (§7). Set `GAK_FORK_REPO=<owner>/3x-ui` to install
from the fork's releases instead. The fork must stay GPL-3.0 and keep upstream attribution.

### 3.2 NAT servers (single/few forwarded TCP ports)
No UDP → no Hysteria2/WireGuard; say so plainly. Put HAProxy on the public TCP port and
route by SNI: SSH banner → SSH, panel/subscription HTTP → panel, Reality SNI → Reality
inbound, MTProto FakeTLS SNI → mtg. Enable PROXY protocol to Xray inbounds so real client
IPs survive (device counting depends on it). Verify each route from outside before the next.
Keep a known-good HAProxy backup — a bad edit here locks everything including SSH.

---

## 4. Panel configuration (via API, not clicking)

### 4.1 Hardening (immediately after install)
Random port + random web base path + strong generated credentials (installer does this —
verify, never leave defaults). Domain exists → Let's Encrypt cert + panel/subscription HTTPS.
Set timezone, subscription remark template = brand, enable Xray access log + rotation
(device counting), enable subscription service.

### 4.2 Default inbounds (create only what Q2/Q4 selected)
- **VLESS+Reality**  main: TCP 443, flow `xtls-rprx-vision`, camouflage dest/SNI = a real
  fast TLS1.3+HTTP/2 site, tested from the server before committing; fresh x25519 keys + short IDs.
- **Fallback**: Trojan+Reality or VLESS+XHTTP+Reality, different SNI — one fingerprint block
  must not kill everything.
- **Hysteria2** (UDP only): real cert if domain, else self-signed + tell the user what
  `insecure=1` means; masquerade = real site; honest bandwidth hints.
- **Shadowsocks-2022** light backup. **WireGuard** only if asked (UDP, easy to throttle).
- **Tor-US variant**: duplicate of the main inbound routed to the Tor SOCKS outbound (§6.1),
  named `Gak-Tor-US`. Same pattern for WARP.
- Never: plain VMess without TLS, open unauthenticated SOCKS/HTTP proxy.

### 4.3 Panel API automation
All endpoints under `<base-path>/panel/api/`, `Authorization: Bearer <XUI_API_TOKEN>`
(token from `/etc/x-ui/install-result.env`). Useful calls (verify against current upstream
docs before use — endpoints evolve): server status, new x25519 cert, new UUID,
inbounds list/add, clients add, xray config template (outbounds/routing for Tor/WARP).
`scripts/bootstrap_inbounds.py` implements the default flow; adapt it, don't click menus.

### 4.4 Users & subscription
Per person: one client on all inbounds, volume (GB) + expiry (days) + optional IP/device limit.
Deliver the **subscription link** as the main artifact + individual links/QR as backup.
Explain device counting honestly: it's IP-based approximation (mobile IPs change, household
NAT hides devices); behind HAProxy it needs PROXY protocol or it's fiction.
Teach: add/renew/disable user, reset traffic, see online devices — 3 lines each, plain words.

---

## 5. Free domains — agent suggests, user registers, agent wires it up

The agent **cannot** register accounts in the user's name (CAPTCHA/identity/ToS) and must
never invent fake details. The flow is: agent suggests 2–3 options below with one-line
pros/cons → user registers with their own clicks (agent narrates screen-by-screen in Mode A)
→ user gives the DNS API token via secure form → agent sets records + cert automatically.

| Option | What you get | Agent automation |
|---|---|---|
| **DuckDNS** (duckdns.org) | `name.duckdns.org`, free forever | update via token URL — fully automatic |
| **deSEC** (desec.io) | `name.dedyn.io`, free, DNSSEC | REST API with token — fully automatic |
| **sslip.io / nip.io** | `1-2-3-4.sslip.io` resolves to your IP, **no signup at all** | instant; good for quick HTTPS tests |
| **FreeDNS** (afraid.org) | free subdomains on shared domains | manual-ish; dynamic update URL exists |
| **EU.org** | real free domain (`name.eu.org`) | approval can take days/weeks |
| **is-a.dev / js.org** | free subdomain via GitHub PR | for dev sites, not panels |
| **GitHub Student Pack** | free `.me` domain (Namecheap) if student | user claims; agent then uses Cloudflare DNS API |
| **Cloudflare** (free plan) | DNS + CDN for a domain you own | API token → agent manages records + CDN config (§6.3) |

 Freenom is dead — never suggest it. Any "free domain" asking for a card = drop it.
DNS records: `panel`/`sub` A → server IP, proxy OFF (grey) for panel/Reality,
ON (orange) only for the CDN config. Verify resolution before issuing certs.

---

## 6. Exits: USA / different IP / different country

Explain first: «کانفیگ ورودی روی سرور توئه؛ خروجی می‌تونه عوض بشه. هر خروجی یه کانفیگ
جدا توی اشتراکه با اسم خودش.» Pattern: duplicate inbound → routing rule → special outbound.

### 6.1 Tor exit — USA by default  (auto-installed)
Tor **client only** (never a relay/exit node unless the user explicitly wants that and
understands abuse complaints). `SocksPort 127.0.0.1:9050`, `ExitNodes {us}`,
`StrictNodes 0` (preference, not a hard pin — hard pinning shrinks the pool and breaks
circuits; if the user insists on strict, warn and set it). Xray outbound `socks → 127.0.0.1:9050`
tag `tor`; routing: inbound `*-tor` → `tor`. Config named `Gak-Tor-US`.
New IP on demand: control-port `NEWNYM` (respect ~10 s rate limit) via `scripts/gakctl.sh tor-new-ip`.
Verify: exit IP is a Tor exit in/near the US, speed measured and reported honestly (often 1–10 Mbps).
Warn: slow; some sites block/CAPTCHA Tor; never banking; not for MTProto/downloads.
Country variants (`Gak-Tor-DE`): separate Tor instance/SOCKS port each, max 2–3.

### 6.2 WARP exit (optional)
WARP in SOCKS proxy mode (doesn't hijack server routing). Outbound tag `warp`, config `Gak-WARP`.
Verify exit is Cloudflare + `warp=on` on the trace endpoint. Country is Cloudflare's choice.

### 6.3 CDN fronting (IP-block escape hatch)
Needs user domain on Cloudflare (free OK), proxied record. Only WS/gRPC/XHTTP pass the CDN —
create VLESS-WS-TLS or gRPC-TLS inbound behind the domain, name `Gak-CDN`.
Warn: Cloudflare sees metadata, can terminate; check current ToS stance, tell the user plainly.

### 6.4 Second server (real second location)
Repeat §3 on server 2, merge both into ONE subscription (external links in panel or merged
subscription file), enable client url-test/lowest-ping auto-select. Only true chosen-country
full-speed option — say the cost plainly.

---

### 6.5 IP/domain blocked — escape ladder (try in order, test each)
1. Change SNI/dest + port. 2. Switch protocol (Reality → XHTTP → Trojan → SS2022).
3. CDN config (WS/gRPC) — hides server IP. 4. New free domain + cert (§5).
5. New IP / second server merged into the same subscription.
6. Client-side fragment/ECH where the app supports it (carrier-dependent, no guarantee).
Tor/WARP change the exit; they do NOT fix inbound blocking.

### 6.6 National internet / international cutoff (نت ملی) — say it plainly
If international connectivity is fully cut, **no protocol reaches a foreign
server** — not Reality, not Tor, not a foreign CDN. Possibly-working, limited
fallbacks (prepare + test them BEFORE a cutoff, as backup configs):
domestic relay/server (only as good as its own uplink), CDN/domestic-whitelisted
fronts (fragile, check ToS), DNS tunneling via dnstt/slipstream (very slow,
text-grade, usually dead in a full cutoff), SNI-whitelist tricks
(carrier-dependent). Never sell/promise around this. Details:
`docs/methods-matrix.md` layer 4.

## 7. UI — iPhone-grade, complete coverage (not a shell)

**Design language:** iOS — SF-like system font stack (zero webfont downloads,
works offline), frosted glass over an animated aurora, iOS system colors,
large-radius cards (22–28px), bottom dock on phones, safe-area insets, 44px
touch targets, dark-first + full light mode.

**Coverage rule:** `ui/gak-theme.css` overrides **every** Ant Design Vue
component the panel can render — layout/sider/header, menus (incl. collapsed
+ submenus), dashboard cards/statistics, inbound & client tables (filters,
sorters, pagination, expanded rows, fixed columns), every form control
(input, select, cascader, tree-select, date/time pickers, switch, checkbox,
radio, segmented, slider, upload, color picker, OTP), modals, drawers,
popovers, tooltips, dropdowns, notifications, alerts, tags/badges, progress,
skeleton/empty/result states, tabs, collapse, steps, timeline, login —
including rarely-used screens. Tokens are CSS variables, so new upstream
screens inherit the look automatically; coverage does not rot.
Optimized: aurora animates transform/opacity only, `backdrop-filter` only on
floating surfaces, `content-visibility` on tables, reduced-motion and
reduced-transparency respected.

**Languages:** `ui/gak-i18n.js` — **فارسی / English / Русский** (+ العربية /
Türkçe / 中文), instant switching, `dir` flips for RTL, persisted choice,
`?lang=ru` deep-link. Covers all Gak surfaces; the panel's own translations
handle panel strings. Set both to the user's language.

**Surfaces shipped:**
- `ui/gak-theme.css` — the complete theme layer (apply: `scripts/apply-theme.sh`
  — fork hook, or nginx `sub_filter` injection with backup + auto-rollback;
  if neither is possible it says so plainly instead of faking "themed").
- `ui/preview.html` — interactive demo of ALL screens (dashboard, configs,
  clients, settings, logs, login) with language + theme switchers and dock.
- `ui/subscription.html` — the end-user page: usage ring, remaining/expiry,
  copy-link, config list with fastest/backup tags, MTProto button, 6 languages.

**Fork path:** in the 3x-ui fork, bake the same tokens into the Vue source so
the theme is built-in; keep every upstream screen/function identical, rebase
on upstream releases. A React rebuild (React Bits/Magic UI/Aceternity) is
only on explicit user order — warn about maintenance cost; default is the
theme layer, which already delivers the look on the real panel.

## 8. Verification checklist — all must pass before "done"

- [ ] SSH works in a fresh session after firewall/port changes.
- [ ] Services active+enabled: panel, Xray, Tor, mtg, HAProxy (as applicable).
- [ ] Listening sockets match the port plan; nothing extra exposed.
- [ ] Panel loads from outside, login works, theme applied, Xray core running.
- [ ] Subscription link HTTP 200, decodes to expected configs with correct names/order.
- [ ] Each config connects from a real client; exit IP = expected (server / Tor-US / WARP).
- [ ] Speed + ping measured per main config, reported as numbers.
- [ ] MTProto link connects in Telegram; ping noted.
- [ ] Tor variant: exit is Tor, country ≈ chosen, speed measured; `tor-new-ip` changes IP.
- [ ] User volume/expiry/limit correct; app shows remaining via subscription.
- [ ] Reboot/restart test: everything returns without manual help (warn before rebooting live).
- [ ] Backups exist; credentials delivered securely; no defaults anywhere.

## 9. Final delivery report (exactly this shape, user's language)
1. What was built (server location, panel, protocols, exits, brand).
2. Your links: subscription (main), MTProto, panel URL. Credentials only via secure channel.
3. How to connect: 3–5 lines per platform the user has; switch location; update subscription.
4. How to manage users: add/renew/disable; where online/usage is seen.
5. Test evidence: per config connected?, exit IP/location, ping, speed — measured, not invented.
6. Honest limits (UDP unavailable, Tor speed, one server = one real location, national-net).
7. Backups + recovery (paths, provider console, what to do if SSH/panel dies).
8. Real next options only (domain+HTTPS, second location, CDN) with one-line cost/benefit.
Then ask: «وصل شدی؟ کدوم کانفیگ سریع‌تره؟» — job ends when the user confirms from their device.

## 10. Maintenance & troubleshooting
Monthly: check panel/Xray/Tor versions; back up panel DB before upgrades; upgrade one
component at a time; re-run §8. Watchdog: `Restart=always` everywhere + optional health cron
reporting only failures. Rotate logs (full disk = silent death). Weekly encrypted backup of
panel DB + configs to a place the user controls; test restore once.
IP blocked → escape order: switch SNI/dest → fallback protocol → CDN config → new IP/second
server (Tor/WARP exits don't fix inbound blocking). Locked out of SSH → provider console.
Subscription stale → open link, decode, compare, refresh in app. Tor slow/blocked → new
circuit, fewer pinned countries, or direct/WARP for that site.

## Appendix — build order cheat sheet
1. Ask Q1–Q7 → summary → user confirms. 2. Server ready (§1.1/§5 clicks if needed).
3. One command (§3): panel + Tor-US + tuning + firewall + inbounds + first user.
4. Domain + HTTPS if chosen (§5). 5. Theme (§7). 6. Verify (§8). 7. Report (§9).
8. Confirm from user's device. 9. Maintenance notes (§10).

---
*Grandgetta — fork-based on MHSanaei/3x-ui (GPL-3.0). Panel UI © upstream; theme & automation in this repo.*


---

## 9. در v1 — DNS، پروکسی همهٔ اپ‌ها، چکر، سخت‌ترین پروتکل‌ها

ایجنت موظفه این‌ها رو هم بسازه و با چکر تست کنه، نه فقط اسمشون رو بیاره:

- **DNS:** سرویس `gak-dns` (اینستالر، `GAK_DNS=1` پیش‌فرض full):
  محلی `127.0.0.1:5353` برای سرور/Xray (بدون DNS leak)؛ با دامنه+گواهی
  **DoH** (`/dns-query`) و **DoT** (پورت ۸۵۳، Private DNS اندروید) عمومی؛
  پروفایل آیفون با `scripts/gen_client_configs.py --dns-domain …`.
   DNS عمومی UDP/53 فقط با `GAK_DNS_PUBLIC=1` و هشدار open resolver.
- **پروکسی همهٔ اپ‌ها:** SOCKS5 احراز هویت‌شده (۱۰۸۰، TCP+UDP) + HTTP/HTTPS
  proxy (۲۰۸۱) از بوت‌استرپ (`GAK_PROXY=1`)؛ لینک `tg://socks` برای تلگرام؛
  `gakctl.sh links` همهٔ لینک‌ها + QR. پروکسی بدون رمز هرگز.
- **پروکسی تلگرام:** MTProto FakeTLS (mtg، ۸۴۴۶) + لینک `tg://proxy`.
- **چکر:** `python3 scripts/checker.py --sub <url>` تک‌تک کانفیگ‌ها رو با
  TCP+TLS/SNI و تأخیر تست می‌کنه؛ `--mtproto/--socks/--http-proxy/--dns/
  --doh/--dot/--self` هم داره؛ خروجی JSON و کد خروجی = تعداد خطا.
  کرون ۱۵ دقیقه‌ای + `scripts/autoheal.sh` (ری‌استارت یک‌بارهٔ سرویس
  خوابیده با cooldown نیم‌ساعته، بدون حلقهٔ ری‌استارت).
- **سخت‌ترین پروتکل‌ها:** رتبه‌بندی S تا D در `docs/protocols-hardest.md`
  (Reality+Vision و XHTTP+Reality و Trojan+Reality اصلی؛ CDN-WS/gRPC فرار؛
  Hysteria2 سرعت؛ SS2022/SOCKS/HTTP پشتیبان). فقط پروتکل ساخته+تست‌شده
  وارد اشتراک می‌شه.
- **همهٔ کلاینت‌ها:** `gen_client_configs.py` خروجی sing-box (urltest)،
  Clash Meta (گروه AUTO)، پروفایل DNS آیفون و لینک‌های تلگرام می‌سازه.
- **گیت‌هاب:** CI در `.github/workflows/tests.yml` با هر push تست کامل +
  dry-run اینستالر رو اجرا می‌کنه.


---

## 10. در v1 — ایجنت‌فرندلی، کارت هزینه/بودجه، راهنمای مبتدی، اپراتورها

ایجنت موظف است **قبل از هر حرکت** کارت هزینهٔ همان حرکت را بگیرد و به کاربر
نشان دهد؛ هیچ حرکتی بدون هزینه/ریسک/قطعی/راه‌برگشتِ مشخص انجام نمی‌شود:

```bash
python3 scripts/gak_agent.py capabilities        # همهٔ حرکت‌ها + قرارداد ایجنت
python3 scripts/gak_agent.py plan install --fa   # کارت فارسی: پول/RAM/دیسک/زمان/ریسک/verify/rollback
export GAK_BUDGET_MONTHLY_USD=5 GAK_BUDGET_RAM_MB=1024
python3 scripts/gak_agent.py budget              # چه چیزی داخل بودجه است (خروج ۲ = رد شدن از بودجه)
python3 scripts/gak_agent.py health --online     # سلامت + مشکل‌ها + راه‌حل‌ها (JSON)
python3 scripts/gak_agent.py doctor "وصل نمیشه"   # علامت ← علت محتمل ← نردبان راه‌حل از ارزان‌ترین
python3 scripts/gak_agent.py explain reality     # واژه‌نامهٔ ساده برای مبتدی
python3 scripts/gak_agent.py carriers            # پروفایل مخابرات/ایرانسل/همراه‌اول/رایتل/نت‌ملی
python3 scripts/gak_agent.py prompt refused      # متن آماده وقتی مدل گیر داد
bash scripts/gakctl.sh plan add-cdn              # همین‌ها از gakctl هم در دسترس است
```

- **آدمِ هیچی‌بلد‌نبوده:** `docs/BEGINNER-FA.md` — از صفر، هر اصطلاح معنی‌شده،
  قدم‌به‌قدم نصب/استفاده/دکتر/بودجه/امنیت.
- **اپراتورها:** `docs/CARRIERS-FA.md` — پروفایل حرفه‌ای مخابرات (ثابت/فیبر)،
  ایرانسل، همراه اول، رایتل، شاتل/آسیاتک و نت ملی؛ ترتیب تست هرکدام +
  چک‌لیست تست عددی. رفتار فیلترینگ منطقه‌ای/ساعتی است؛ ملاک تست واقعی است.
- **مدل گیر داد:** `docs/AGENT-PROMPTS.md` — متن‌های آمادهٔ نصب/رفع‌خرابی/
  مبتدی + نردبان جایگزین مشروع (زمینهٔ «سرور خودم» ← کوچک‌کردن کار ←
  مراحل دستی ← عوض‌کردن مدل ← نصب بدون مدل). عمداً جیلبریک نیست.


## 11. در v1 — پروفایل Privacy + هوشمند + WireGuard/TUIC
`GAK_PRIVACY=1`: فقط ورودی رمزنگاری‌شده (Reality/TLS، SS2022، Hysteria2،
WireGuard)، حذف SOCKS/HTTP ساده، بلاک خروجی HTTP/80 و DNS ساده/53،
DNS فقط DoH/DoT داخل تونل، No-Log واقعی (دسترسی خاموش، آمار تجمیعی، لاگ
روی RAM+چرخش) با هش کانفیگ و نسخهٔ امضاشده برای دیدن دستکاری، گزینهٔ
«فوق‌امن» چندلایه (Tor/دو سرور، کندتر، پیش‌فرض نیست) و انتخاب هستهٔ
هوشمند (sing-box سبک برای nano/بدون‌روت، Xray فقط سخت‌ترین ضدفیلتر).
صادقانه: صاحب روت تک‌سروره IP کاربر/مقصد/زمان/حجم رو می‌بینه، محتوای
HTTPS رو نه؛ HTTP ساده خوانا و دستکاری‌پذیره. جزئیات: `docs/PRIVACY-FA.md`.
هوشمند: `scripts/smart.py` (پروفایل/هسته/ترتیب پروتکل بر اساس اپراتور و
خودترمیمی اولویت‌بندی‌شده از روی چکر). TUIC v5 در خروجی کلاینت.

## 12. در v1 — فوق‌امن چندلایه + همه‌چیز سوییچ دارد
`GAK_ULTRA=off|tor|two-server|auto`: کاربر ← سرور Grandgetta (صاحبش فقط
IP ورودی و دادهٔ رمز شده می‌بیند، نه مقصد نه محتوا) ← Tor یا سرور دوم با
صاحب متفاوت ← مقصد؛ DNS هم از همین زنجیره. چک سلامت + جابه‌جایی خودکار،
قطع امن پیش‌فرض (لایهٔ دوم خوابید = بلاک، نه نشت مستقیم)، سوییچ به‌ازای هر
کاربر. هزینه صادقانه: کندتر.
همهٔ قابلیت‌ها سوییچ جدا دارند (env/فلگ/UI): Privacy، بلاک HTTP، DNS
رمزنگاری‌شده، No-Log، فوق‌امن، هسته auto/sing-box/xray، هر پروتکل جدا،
پدینگ، چرخش SNI، اثر انگشت تصادفی، تست نشت با گزارش، هش سلامت کانفیگ،
کلید قطع اضطراری، سقف حجم هر کاربر، محدودیت نرخ، بکاپ رمزنگاری‌شده،
بازگشت خودکار آپدیت. جدول کامل سه‌زبانه: `docs/CONFIGURATION.md`؛
رجیستری: `scripts/toggles.py`؛ چندلایه: `scripts/multilayer.py`؛
گاردها: `scripts/guard.py`.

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
## هسته راست (سریع، رم کم)

هسته پنل/ایجنت با **Rust** بازنویسی شده (`rust/`، بدون هیچ وابستگی) برای
سرعت و رم کم. پایتون به‌عنوان پشتیبان می‌ماند.
اندازه واقعی: **باینری ۴۰۲ کیلوبایت، حدود ۲.۴ مگابایت رم** هنگام سرو پنل
(فقط intake پایتون حدود ۱۶.۶ مگابایت رم می‌گیرد).

```bash
cd rust && cargo build --release
./target/release/grandgetta serve --port 8787 --root ../ui
./target/release/grandgetta toggles --json
./target/release/grandgetta plan --privacy --ultra auto
```
