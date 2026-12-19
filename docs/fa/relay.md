# آموزش کامل رله با سایت‌های رایگان + Grandgetta

رله یعنی کاربر به یک فرانت رایگان وصل می‌شود و فرانت ترافیک را به سرور
اصلی (origin) می‌رساند؛ IP سرور اصلی داخل کانفیگ دیده نمی‌شود.
این آموزش برای کسی است که هیچی بلد نیست. همهٔ دستورها در بلاک کدند؛
روی دکمهٔ کپی گیت‌هاب بزن و پیست کن.

## نقشهٔ راه

![قدم ۱: سرور اصلی Grandgetta](images/relay/1-origin.svg)

| فرانت رایگان | برای چه کاری | نکته |
|---|---|---|
| Cloudflare Workers | رلهٔ WebSocket | رایگان، بدون کارت؛ workers.dev در بعضی شبکه‌ها فیلتر است |
| Cloudflare Pages | صفحهٔ اشتراک/سایت | ترافیک VPN از آن رد نمی‌شود |
| Gcore CDN | رلهٔ CDN | دامنهٔ خام gcorecdn.com در ایران فیلتر است؛ دامنهٔ خودت را وصل کن |
| GitHub Pages | سایت/آموزش | فقط فایل ثابت |
| Altare / Solare | سرور اصلی رایگان | آموزش Altare: [altare.md](altare.md) |

قانون: حساب را خودت بساز، اطلاعات جعلی نده، کارت خواست و نخواستی همان‌جا ببند.

## قدم ۱: سرور اصلی را آماده کن

روی سرور اصلی (روت یا بدون روت، خودش تشخیص می‌دهد):

```bash
curl -fsSL grandgetta.xmx.lat/i|bash
```

یک inbound از نوع VLESS + WebSocket بساز و این‌ها را یادداشت کن:
پورت، مسیر WS (مثل `/ws`) و UUID. بعد تست محلی:

```bash
curl -i http://127.0.0.1:<پورت>/
```

## قدم ۲: رلهٔ Cloudflare Worker

![قدم ۲: رلهٔ Cloudflare Worker](images/relay/2-cloudflare.svg)

1. در dash.cloudflare.com حساب رایگان بساز.
2. Workers & Pages ← Create ← Worker، اسم بگذار و Deploy کن.
3. Edit code را بزن، همه را پاک کن و این را پیست کن
   (فقط `ORIGIN` را با دامنه/IP سرور اصلی عوض کن):

```js
const ORIGIN = "origin.example.com:443";
export default {
  async fetch(request) {
    const url = new URL(request.url);
    const target = new URL("https://" + ORIGIN + url.pathname + url.search);
    return fetch(target, request);
  }
};
```

4. Deploy کن. آدرس ورکر می‌شود `https://<اسم>.<حساب>.workers.dev`.
5. دامنهٔ خودت داری؟ از Settings ← Domains وصلش کن؛ دامنهٔ شخصی
   از workers.dev کمتر فیلتر می‌شود.

## قدم ۳: رلهٔ Gcore CDN

![قدم ۳: رلهٔ Gcore CDN](images/relay/3-gcore.svg)

1. در gcore.com حساب رایگان بساز.
2. CDN ← Create resource، origin را دامنه/IP سرور اصلی بگذار،
   پروتکل HTTPS و پورت همان پورت inbound.
3. WebSocket را در تنظیمات resource روشن کن و کش را خاموش کن.
4. دامنهٔ خودت را با CNAME به آدرس CDN وصل کن و گواهی رایگان بگیر.
   دامنهٔ خام `*.gcorecdn.com` را به کاربر نده؛ در ایران فیلتر است.

## قدم ۴: کانفیگ کاربر

![قدم ۴: کانفیگ کاربر](images/relay/4-config.svg)

در کانفیگ، آدرس = دامنهٔ رله، پورت 443، ترنسپورت WS، مسیر همان مسیر
قدم ۱، TLS روشن و SNI = دامنهٔ رله:

```text
vless://<UUID>@<relay-domain>:443?encryption=none&security=tls&sni=<relay-domain>&type=ws&host=<relay-domain>&path=%2Fws#Grandgetta-Relay
```

## قدم ۵: تست

![قدم ۵: تست پینگ](images/relay/5-test.svg)

```bash
curl -I https://<relay-domain>/
```

بعد کانفیگ را در اپ کاربر (v2rayNG / Streisand / Hiddify) وارد کن و
پینگ بگیر. تست واقعی از داخل ایران است؛ از بیرون سالم بودن کافی نیست.
پینگ صفر شد یعنی همان دامنه در آن شبکه فیلتر است؛ دامنه/فرانت را عوض کن،
سرور اصلی را دست نزن.

## بده ایجنتت انجام بدهد

این متن را به ایجنتت بده:

```text
برای من رلهٔ Grandgetta بساز: اول سرور اصلی را با
curl -fsSL grandgetta.xmx.lat/i|bash نصب کن، بعد یک فرانت رایگان
(Cloudflare Worker یا Gcore) جلویش بگذار، کانفیگ VLESS+WS+TLS بده
و پینگش را تست کن. رمزها را فقط از کادر امن بگیر، اطلاعات جعلی نده.
```

## عیب‌یابی

- **101 نمی‌گیری:** مسیر WS یا Host اشتباه است؛ با قدم ۱ یکی کن.
- **پینگ صفر در ایران:** دامنهٔ فرانت فیلتر است؛ دامنهٔ شخصی یا فرانت دیگر.
- **وصل می‌شود ولی کند است:** فرانت از سرور اصلی دور است؛ منطقهٔ نزدیک‌تر بگیر.
- **کش Gcore خراب می‌کند:** کش resource را کامل خاموش کن.
