# آموزش کامل رله‌زدن با سایت‌های رایگان

رله یعنی واسطه: کاربر به رله وصل می‌شود، رله ترافیک را به سرور اصلی
می‌رساند و جواب را برمی‌گرداند. آی‌پی سرور اصلی در کانفیگ دیده نمی‌شود.

![قدم ۱ انتخاب نوع رله](images/relay/step1.svg)

## کی رله لازم است؟

- آی‌پی سرور اصلی فیلتر شده یا نمی‌خواهی دیده شود.
- سرور اصلی فقط IPv6 دارد یا پورت ورودی‌اش بسته است.
- یک واسطه نزدیک‌تر به کاربر پینگ را بهتر می‌کند.

## قانون مهم قبل از شروع

هیچ رله‌ای جلوی شناسایی یا «اکسس» خودِ رله را نمی‌گیرد. رله یک واسطهٔ
قابل‌تعویض است: اگر سوخت، عوضش می‌کنی و سرور اصلی سر جایش می‌ماند.
پس روی رله **پنل، دیتابیس، کلید خصوصی و رمز اصلی را نگذار**؛ فقط فوروارد.
رله هم آی‌پی سرور اصلی را می‌بیند (CDN و صاحب رله هر دو).

در همهٔ مثال‌ها این‌ها را با مقدار خودت عوض کن:
`YOUR_DOMAIN` دامنهٔ تو، `ORIGIN_IP` آی‌پی سرور اصلی، `ORIGIN_PORT`
پورت کانفیگ روی سرور اصلی، `RELAY_PORT` پورت روی رله.

## کدام رله برای توست؟

| نوع | کجا | چی رد می‌شود | چی رد نمی‌شود |
|---|---|---|---|
| فرانت CDN | Cloudflare / Gcore | کانفیگ WS و XHTTP روی TLS | REALITY، UDP، Hysteria2 |
| رلهٔ لینوکسی | Altare / Solare / Vertex / KataBump / switched.cloud | TCP (و UDP اگر هاست بدهد) | هرچه هاست ببندد |
| Worker | Cloudflare Workers | HTTP و WebSocket | TCP خام، UDP، REALITY |
| هاست اشتراکی | PythonAnywhere / alwaysdata / InfinityFree / HelioHost / Serv00 | فقط صفحهٔ اشتراک/ریدایرکت | خودِ VPN |
| سرورلس HTTP | Cloudflare Pages / Deno Deploy / Vercel / Netlify / Render | HTTP و WebSocket محدود | TCP خام، UDP، REALITY |
| صفحهٔ ثابت | GitHub Pages / Cloudflare Pages / Netlify / Vercel | صفحهٔ اشتراک و لینک دانلود | هر ترافیک VPN |
| cPanel + Grandgetta C | هاست PHP | XHTTP، فقط TCP (بتا) | UDP، REALITY |

---

## ۱) فرانت CDN با Cloudflare (رایگان)

![قدم ۲ فرانت CDN](images/relay/step2.svg)

برای کانفیگ‌های **VLESS+WS+TLS** و **XHTTP+TLS** است. REALITY از CDN رد نمی‌شود.

1. دامنه لازم است؛ نداری؟ [دامنهٔ رایگان](free-domains.md) را ببین.
2. در cloudflare.com حساب بساز (ایمیل + رمز، بدون کارت)، **Add a site**
   را بزن، دامنه را وارد کن و پلن **Free** را انتخاب کن.
3. نیم‌سرورهایی (Nameserver) که می‌دهد را در پنل دامنه‌ات بگذار و صبر کن فعال شود.
4. در Cloudflare بخش **DNS ← Records ← Add record**:
   - Type: `A` — Name: `relay` — IPv4: `ORIGIN_IP` — Proxy status: **Proxied (نارنجی)**
5. بخش **SSL/TLS ← Overview**: حالت را **Full** بگذار (سرور اصلی باید گواهی داشته باشد).
6. روی سرور اصلی در Grandgetta کانفیگ WS/XHTTP را با پورت ۴۴۳ فعال کن و
   در تنظیمات CDN پنل، دامنه را `relay.YOUR_DOMAIN` بگذار
   (یا متغیر محیطی `GAK_CDN_FRONTING=1` و `GAK_CDN=relay.YOUR_DOMAIN`).
7. کانفیگ کاربر: Address = `relay.YOUR_DOMAIN`، Port = `443`،
   SNI و Host = `relay.YOUR_DOMAIN`، Path = همان مسیر کانفیگ WS/XHTTP.

پورت‌های مجاز Cloudflare: 443، 8443، 2053، 2083، 2087.
محدودیت: Cloudflare آی‌پی اصلی را می‌بیند و قوانینش استفاده به‌عنوان
VPN/پروکسی را ممنوع می‌داند؛ یعنی ریسک بستن حساب هست. دامنهٔ اختصاصی
از `workers.dev` پایدارتر است.

## ۲) فرانت CDN با Gcore (رایگان تا ۱ ترابایت در ماه)

پلن رایگان Gcore (بررسی‌شده دسامبر ۲۰۲۶): ماهی **۱ ترابایت (۱TB)**
ترافیک CDN رایگان، بدون کارت برای شروع. یعنی برای یک رلهٔ شخصی یا
چند کاربر سبک معمولاً کافی است؛ کاربر پرمصرف سقف را زود تمام می‌کند.
بیشتر از ۱TB صورتحساب می‌شود، پس حتماً هشدار مصرف بگذار و مصرف را
هفتگی در پنل Gcore چک کن؛ نزدیک سقف شدی یا رله را عوض کن یا مصرف را ببند.

قدم‌به‌قدم:

1. در gcore.com حساب بساز (ایمیل + رمز؛ کارت خواست مسیر بسته است) و
   بخش **CDN ← Resources** را باز کن.
2. **Create CDN resource** را بزن:
   - Domain: `relay.YOUR_DOMAIN`
   - Origin: `ORIGIN_IP` یا دامنهٔ سرور اصلی، پورت `443`
   - پروتکل Origin: HTTPS، و **SSL** بین کاربر و Gcore را فعال کن
     (گواهی Let's Encrypt خود Gcore یا گواهی خودت).
3. کش را برای مسیر کانفیگ خاموش کن: **Cache ← Cache rules** برای
   مسیر WS/XHTTP (مثلاً `/ws*`) روی **Bypass / No cache**؛ کش روی
   WebSocket یعنی اتصال خراب. هدر `Host` را روی `relay.YOUR_DOMAIN`
   نگه دار و WebSocket را در تنظیمات Resource فعال کن.
4. در DNS دامنه‌ات رکورد CNAME بساز: `relay` ← آدرسی که Gcore می‌دهد
   (مثل `cl-xxxx.gcorecdn.com`) و صبر کن فعال شود:

```bash
dig +short relay.YOUR_DOMAIN
curl -I https://relay.YOUR_DOMAIN/
```

5. روی سرور اصلی کانفیگ **VLESS+WS+TLS** یا **XHTTP+TLS** روی ۴۴۳ فعال باشد.
6. کانفیگ کاربر مثل Cloudflare: Address و SNI و Host =
   `relay.YOUR_DOMAIN`، Port = `443`، Path = مسیر WS/XHTTP سرور اصلی.
7. تست نهایی بخش آخر را انجام بده و مصرف را در **CDN ← Statistics**
   ببین؛ عدد مصرف همان چیزی است که از سقف ۱TB کم می‌شود.

⚠️ آدرس خام `*.gcorecdn.com` را مستقیم به کاربر نده؛ در ایران فیلتر است.
همیشه دامنهٔ خودت را جلو بگذار. فقط WS/XHTTP رد می‌شود، نه REALITY/UDP.

---

## ۳) رلهٔ لینوکسی روی سرور رایگان (TCP/UDP)

![قدم ۳ رله لینوکسی](images/relay/step3.svg)

این کامل‌ترین رله است: یک لینوکس کوچک فقط ترافیک را فوروارد می‌کند.
سرور رایگان را از یکی از این‌ها بگیر (ثبت‌نام با خودت، بدون کارت،
اطلاعات جعلی هرگز):

- **Altare**: سندباکس اوبونتو رایگان، ۴ گیگ رم — آموزش قدم‌به‌قدم: [altare.md](altare.md)
- **Solare** (me.solare.cc): VPS رایگان با SSH روت؛ آی‌پی اشتراکی و پورت
  فورواردی NAT دارد و UDP فوروارد نمی‌کند. پس `RELAY_PORT` همان پورت فورواردی توست.
- **Vertex Nodes** (vertexnodes.top): رایگانش فقط IPv6 است و ورود با
  دیسکورد می‌خواهد؛ برای کاربر IPv4 باید جلویش Cloudflare بگذاری (بخش ۱).
- **KataBump** (dashboard.katabump.com): خیلی کوچک (حدود ۳۰۸ مگ رم) و
  هر ۴ روز تمدید دستی می‌خواهد؛ جا بمانی سرور می‌خوابد.
- **switched.cloud**: فقط چند روز اول رایگان است، بعد توکن روزانه می‌خواهد؛
  برای تست خوب است، برای مشتری نه.
- **Oracle / Google / AWS**: رایگان دارند ولی کارت می‌خواهند؛ اگر کارت
  نمی‌دهی این مسیر بسته است.

### قدم‌به‌قدم روی رله

1. با SSH وارد رله شو: `ssh root@RELAY_IP` (آدرس و پورت از پنل همان سایت).
2. HAProxy را نصب کن (برنامهٔ فوروارد TCP):

```bash
apt update && apt install -y haproxy
```

3. این فایل را بساز: `/etc/haproxy/haproxy.cfg`
   (با `nano /etc/haproxy/haproxy.cfg` بازش کن و بچسبان):

```haproxy
global
    maxconn 4096
defaults
    mode tcp
    timeout connect 10s
    timeout client 1h
    timeout server 1h
frontend relay_in
    bind *:RELAY_PORT
    default_backend main_server
backend main_server
    server main ORIGIN_IP:ORIGIN_PORT check
```

4. اجراش کن و ماندگارش کن:

```bash
haproxy -c -f /etc/haproxy/haproxy.cfg   # تست کانفیگ؛ باید بگوید valid
systemctl enable --now haproxy
```

روت نداری؟ به‌جای systemd این را بزن و در کرون `@reboot` بگذار:
`haproxy -f ~/haproxy.cfg -D` و پورت را بالای ۱۰۲۴ انتخاب کن.

5. UDP هم می‌خواهی (فقط اگر هاست UDP بدهد؛ Solare نمی‌دهد):

```bash
apt install -y socat
socat UDP4-LISTEN:RELAY_PORT,fork,reuseaddr UDP4:ORIGIN_IP:ORIGIN_PORT &
```

6. در Grandgetta سرور اصلی هیچ تغییری لازم نیست؛ فقط کانفیگ کاربر را
   عوض کن: Address = آی‌پی یا دامنهٔ رله، Port = `RELAY_PORT`،
   بقیه (UUID، SNI، کلید REALITY) همان قبلی.

### سرور اصلی ورودی ندارد؟ تونل معکوس SSH

اگر سرور اصلی پشت NAT است و از بیرون دیده نمی‌شود، از روی سرور اصلی
به رله وصل شو تا رله ترافیک را از همان تونل برگرداند:

```bash
# روی سرور اصلی:
ssh -N -R RELAY_PORT:127.0.0.1:ORIGIN_PORT root@RELAY_IP
```

حالا هرکس به `RELAY_IP:RELAY_PORT` وصل شود، به کانفیگ سرور اصلی می‌رسد.
برای ماندگاری، همین دستور را در یک سرویس systemd یا `autossh` بگذار.

---

## ۴) رله با Cloudflare Worker (فقط HTTP/WebSocket)

![قدم ۴ ورکر و هاست اشتراکی](images/relay/step4.svg)

پلن رایگان Workers (بررسی‌شده دسامبر ۲۰۲۶): روزی **۱۰۰ هزار درخواست**.
قوانین Cloudflare ساخت VPN/پروکسی روی شبکه‌اش را ممنوع می‌داند؛ این راه
ریسک بستن حساب دارد و فقط برای WS/XHTTP است، نه REALITY و UDP.

1. در داشبورد Cloudflare: **Workers & Pages ← Create ← Create Worker**،
   اسم بگذار (مثلاً `relay`) و **Deploy** را بزن.
2. **Edit code** را بزن، همه را پاک کن و این را بچسبان؛ فقط خط اول را عوض کن:

```js
const ORIGIN = "https://ORIGIN_DOMAIN:ORIGIN_PORT";
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const target = new URL(ORIGIN);
    url.hostname = target.hostname;
    url.port = target.port;
    return fetch(url, request);
  }
};
```

3. **Deploy** را بزن. آدرس ورکرت می‌شود `relay.YOUR_SUBDOMAIN.workers.dev`.
4. کانفیگ کاربر: Address و SNI و Host = همان آدرس ورکر، Port = `443`،
   Path = مسیر WS/XHTTP سرور اصلی. دامنهٔ اختصاصی روی ورکر پایدارتر از
   `workers.dev` است (Workers ← Settings ← Domains & Routes).

## ۵) PythonAnywhere و هاست اشتراکی: رلهٔ VPN نمی‌شود

پلن رایگان PythonAnywhere (بررسی‌شده دسامبر ۲۰۲۶): یک وب‌اپ، یک ورکر،
خروجی اینترنت فقط به سایت‌های مجاز (allowlist) و فقط HTTP(S)، وب‌اپ بعد
از یک ماه بدون تمدید می‌خوابد. یعنی **کانفیگ VPN از آن رد نمی‌شود**؛
نه TCP خام، نه UDP، نه REALITY.

کار درستش: صفحهٔ اشتراک و ریدایرکت. قدم‌ها:

1. در pythonanywhere.com حساب **Beginner** رایگان بساز (بدون کارت).
2. تب **Web ← Add a new web app ← Manual configuration ← Python 3.x**.
3. فایل WSGI را از همان صفحه باز کن و این را بچسبان:

```python
def application(environ, start_response):
    start_response("302 Found", [("Location", "https://YOUR_DOMAIN/sub/YOUR_TOKEN")])
    return [b""]
```

4. **Reload** را بزن. حالا `YOUR_NAME.pythonanywhere.com` کاربر را به
   صفحهٔ اشتراک سرور اصلی می‌فرستد. خودِ ترافیک VPN از سرور اصلی می‌رود.

## ۶) هاست cPanel/PHP با Grandgetta C (بتا)

نسخهٔ C برای هاست اشتراکی PHP است و موتورش XHTTP packet-up دارد:
ترافیک واقعی VLESS/Trojan، **فقط TCP**، بدون UDP و REALITY. بتا است و
هر اتصال زنده یک ورکر PHP نگه می‌دارد؛ سقف ورکر هاست = سقف اتصال هم‌زمان.
بعضی هاست‌ها پروکسی را ممنوع می‌دانند و حساب را می‌بندند.

1. فایل ZIP نسخهٔ C را در cPanel از **File Manager** در پوشهٔ دامنه‌ات
   آپلود و Extract کن.
2. آدرس دامنه را باز کن، نصب را کامل کن و سؤال هدف را جواب بده.
3. کاربر بساز؛ بعد در تنظیمات، موتور (Engine) را روشن کن (پیش‌فرض خاموش است).
4. لینک اشتراک همان پنل C را به کاربر بده؛ کانفیگ XHTTP داخلش هست.

## ۷) alwaysdata: فقط صفحهٔ اشتراک، نه رلهٔ VPN

alwaysdata هاست اشتراکی وب است (PHP/Python/Node، SSH محدود، دیتابیس).
برای صفحهٔ اشتراک و ریدایرکت خوب است، ولی رلهٔ VPN نیست: پورت ورودی
دلخواه و TCP/UDP خام نمی‌دهد و پروکسی روی پلن رایگان ممنوع است.
حساب ما در دسامبر ۲۰۲۶ برای هاستینگ پروکسی تعلیق و بعد حذف شد و در
همان ماه رخنهٔ امنیتی alwaysdata اسرار هاست‌شده را هدف گرفت؛ پس روی آن
**هیچ کلید، رمز، توکن یا فایل حساسی نگذار**.

قدم‌های درست (فقط ریدایرکت اشتراک):

1. در alwaysdata.com حساب رایگان بساز (بدون کارت؛ اگر کارت خواست، مسیر بسته است).
2. در پنل: **Web ← Sites ← Add a site**، دامنه یا زیردامنهٔ رایگان را انتخاب کن.
3. نوع سایت را PHP یا Python بگذار و در پوشهٔ سایت فایل `index.php` بساز:

```php
<?php
header("Location: https://YOUR_DOMAIN/sub/YOUR_TOKEN", true, 302);
exit;
```

4. سایت را باز کن؛ باید به صفحهٔ اشتراک سرور اصلی برود. خودِ ترافیک VPN
   از سرور اصلی می‌رود، نه از alwaysdata.
5. Grandgetta C روی آن برای پروکسی نزن؛ ریسک تعلیق و حذف حساب دارد.

## ۸) بقیهٔ سایت‌های رایگان: نقشهٔ کامل

پلن‌ها عوض می‌شوند؛ قبل از ثبت‌نام سقف و قوانین همان روز را در سایت
بخوان. قانون ثابت: کارت خواست = مسیر بسته، اطلاعات جعلی هرگز، و روی
هیچ‌کدام کلید اصلی را نگذار.

### الف) فرانت CDN و صفحهٔ ثابت

| سایت | به درد چی می‌خورد | محدودیت |
|---|---|---|
| Cloudflare | فرانت WS/XHTTP، Worker، Pages | پروکسی در قوانینش ممنوع، ریسک بستن حساب |
| Gcore | فرانت CDN تا سقف رایگان | آدرس خامش در ایران فیلتر است؛ دامنهٔ خودت را جلو بگذار |
| Bunny.net / Fastly / KeyCDN | CDN حرفه‌ای | رایگان دائمی نیست؛ تریال/اعتبار محدود |
| GitHub Pages | صفحهٔ ثابت اشتراک و آموزش | فقط فایل ثابت، هیچ ترافیک VPN |
| Cloudflare Pages / Netlify / Vercel | صفحهٔ ثابت + فانکشن سبک | فانکشن فقط HTTP، سقف درخواست و زمان اجرا |
| jsDelivr | پخش فایل ثابت از گیت‌هاب | فقط فایل، رله نیست |

### ب) سرورلس و اپ رایگان (فقط HTTP/WebSocket)

| سایت | قدم سریع | محدودیت |
|---|---|---|
| Deno Deploy | پروژه بساز، کد fetch بخش ۴ را با سینتکس Deno بگذار، Deploy | فقط HTTP/WS، سقف درخواست |
| Vercel / Netlify Functions | ریپو را وصل کن، فانکشن ریدایرکت/فوروارد HTTP بگذار | زمان اجرای کوتاه، TCP خام ندارد |
| Render | Web Service رایگان از ریپو | خوابیدن بعد از بیکاری، بیداری کند |
| Railway / Fly.io | اپ کانتینری | اعتبار تریال یا کارت؛ رایگان دائمی نیست |
| Hugging Face Spaces | اسپیس Python/Node برای صفحه و API سبک | برای VPN نیست، سقف منابع و قوانین |
| Replit / CodeSandbox | تست و دموی کوتاه | خواب، سقف و قوانین؛ برای مشتری نه |

کد عمومی فوروارد HTTP برای این‌ها همان الگوی بخش ۴ است: آدرس مقصد را
عوض کن و درخواست را با `fetch` برگردان. REALITY و UDP از هیچ‌کدام رد نمی‌شود.

### ج) هاست اشتراکی رایگان (فقط صفحهٔ اشتراک)

| سایت | نکته |
|---|---|
| alwaysdata | بخش ۷؛ پروکسی ممنوع، حساب ما تعلیق و حذف شد |
| PythonAnywhere | بخش ۵؛ خروجی فقط allowlist |
| InfinityFree / ByetHost / ProFreeHost | PHP و MySQL رایگان، تبلیغ و سقف منابع؛ فقط صفحه |
| HelioHost | هاست رایگان با ثبت‌نام محدود و صف؛ فقط صفحه |
| Serv00 / CT8 | هاست اشتراکی با SSH محدود؛ قوانین پروکسی را اول بخوان |
| AwardSpace | پلن رایگان محدود؛ فقط صفحهٔ ثابت/ریدایرکت |

روی همهٔ این‌ها فقط فایل ریدایرکت بخش ۵ یا ۷ را بگذار.

### د) سرور لینوکسی رایگان

| سایت | نکته |
|---|---|
| Altare / Solare / Vertex / KataBump / switched.cloud | بخش ۳؛ کامل‌ترین رله |
| smolmachines | اعتبار داشت ولی استارت دوباره کارت خواست؛ مسیر بسته |
| Oracle / Google / AWS / Azure | رایگان دارند ولی کارت می‌خواهند |
| Weeny و لیست انتظارها | تا دعوت نیامده روی آن حساب نکن |

جمع‌بندی انتخاب: کانفیگ WS/XHTTP داری ← Cloudflare/Gcore؛ REALITY یا
UDP می‌خواهی ← فقط رلهٔ لینوکسی بخش ۳؛ فقط لینک اشتراک می‌خواهی ←
alwaysdata/PythonAnywhere/Pages.

---

## تست نهایی: ثابت کن ترافیک واقعاً رد می‌شود

![قدم ۵ تست ترافیک](images/relay/step5.svg)

1. روی رله: `ss -tlnp | grep RELAY_PORT` — باید پورت را در حال گوش‌دادن ببینی.
2. از بیرون: `curl -I https://relay.YOUR_DOMAIN/` — برای CDN/Worker باید
   جواب HTTP بگیری (حتی 404 یعنی مسیر باز است؛ timeout یعنی بسته است).
3. کانفیگ را در اپ (Hiddify/Streisand/…) وارد کن، وصل شو و یک سایت باز کن.
4. آی‌پی خروجی را چک کن (مثلاً ipinfo.io): باید آی‌پی/کشور **سرور اصلی**
   باشد، نه رله و نه اینترنت خودت. اگر آی‌پی خودت بود، وصل نیستی.
5. در پنل Grandgetta مصرف همان کاربر باید بالا برود.

خرابی‌های رایج:

- **timeout:** پورت رله بسته است یا HAProxy بالا نیست؛ قدم ۱ و فایروال هاست را چک کن.
- **وصل می‌شود ولی سایت باز نمی‌شود:** `ORIGIN_PORT` اشتباه است یا کانفیگ
  روی سرور اصلی خاموش است؛ مستقیم به سرور اصلی تست کن.
- **CDN خطای 522/525 می‌دهد:** سرور اصلی جواب نمی‌دهد یا گواهی‌اش مشکل
  دارد؛ SSL/TLS را روی Full بگذار و گواهی سرور اصلی را چک کن.
- **Worker خطای 1027:** سقف ۱۰۰ هزار درخواست روزانه تمام شده؛ تا نیمه‌شب UTC صبر کن.
- **رله سوخت/فیلتر شد:** رلهٔ تازه بساز، فقط Address کانفیگ را عوض کن و
  اشتراک را آپدیت کن؛ سرور اصلی و کاربرها دست نخورده می‌مانند.

## بده ایجنتت برات انجام بدهد

```text
برای من یک رلهٔ رایگان جلوی سرور اصلی Grandgetta بزن.
اول بپرس کدام نوع: CDN (Cloudflare/Gcore)، رلهٔ لینوکسی (Altare/Solare)،
یا Worker. ثبت‌نام و کپچا با خودم است؛ رمز را فقط از کادر امن بگیر،
هرگز در چت نخواه و اطلاعات جعلی نده. اگر سایتی کارت خواست، آن مسیر را ببند.
روی رله فقط فوروارد بگذار (HAProxy)، پنل و دیتابیس و کلید اصلی روی رله نباشد.
در پایان با کانفیگ واقعی وصل شو، آی‌پی خروجی را چک کن و دقیق گزارش بده
چه چیزی تست شد و چه چیزی تست نشد. هیچ پرداختی نکن.
```

قانون‌های امن: رمز و کلید فقط در کادر امن/گاوصندوق، نه در چت؛ روی رله
چیزی نگذار که لو رفتنش سرور اصلی را بسوزاند؛ رله را قابل‌تعویض نگه دار.

راهنمای مرتبط: [سرور رایگان](free-servers.md) ·
[Altare](altare.md) · [دامنهٔ رایگان](free-domains.md) ·
[سپر آی‌پی](ip-shield.md) · [هاست اشتراکی](shared-hosting.md)
