"use strict";
/* Grandgetta admin panel v27 — live API only, no sample data. */

"use strict";
/* ================= helpers ================= */
const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ================= i18n (EN default, FA toggle) =================
   English source strings are the keys: t("Dashboard") returns the
   Persian string in FA mode and the English string itself otherwise,
   so a missing translation falls back to English, never blank.
   tf() substitutes {0}, {1}, ... after translation, so word order
   can differ per language. Static HTML uses data-i18n* attributes
   whose values are the same English keys. The language persists in
   localStorage "gg-lang"; unset or invalid means English. Server
   data (user names, last_error, ...) is shown as-is, untranslated. */
let ggLang = "en";
try { if (localStorage.getItem("gg-lang") === "fa") ggLang = "fa"; } catch (_) {}
const I18N_FA = {
  "Grandgetta | Admin panel": "Grandgetta | پنل مدیریت",
  "Main": "اصلی",
  "Exit": "خروجی",
  "Revenue": "درآمد",
  "System": "سیستم",
  "Dashboard": "داشبورد",
  "Users": "کاربران",
  "Routes": "مسیرها",
  "Residential IP": "آی‌پی خانگی",
  "Proxy": "پروکسی",
  "Ads": "تبلیغات",
  "Subscription rescue": "نجات اشتراک",
  "Settings": "تنظیمات",
  "Checking service health…": "در حال بررسی سلامت سرویس…",
  "Service overview": "نمای کلی سرویس",
  "Runtime mode is detected automatically from the server; there is no manual choice": "حالت اجرا خودکار از سرور تشخیص داده می‌شود؛ انتخاب دستی ندارد",
  "Detecting runtime mode…": "در حال تشخیص حالت اجرا…",
  "Light/dark theme": "تم روشن/تیره",
  "Refresh": "بازخوانی",
  "CPU": "پردازنده",
  "RAM": "حافظه",
  "MB": "مگابایت",
  "up": "فعال از",
  "data": "داده",
  "conn": "اتصال",
  "Total": "مجموع",
  "of limit": "از سقف",
  "CPU% sampled between polls (first poll after panel start shows —); RAM = RSS. Data = clash_api bytes attributed by outbound tag since panel start (resets on panel restart); connections opening+closing between 1s polls may be missed, so idle-tunnel keepalive data is a lower bound.": "درصد پردازنده بین دو بازخوانی نمونه‌برداری می‌شود (اولین بازخوانی بعد از شروع پنل — نشان می‌دهد)؛ حافظه = RSS. داده = بایت‌های clash_api بر اساس برچسب خروجی از شروع پنل (با ری‌استارت پنل صفر می‌شود)؛ اتصال‌هایی که بین دو نمونهٔ ۱ ثانیه‌ای باز و بسته شوند ممکن است جا بیفتند، پس دادهٔ keepalive تونل بی‌کار کفِ مقدار واقعی است.",
  "Language": "زبان",
  "Everything is fine": "همه‌چیز مرتب است",
  "Loading service status…": "در حال دریافت وضعیت سرویس…",
  "Add user": "افزودن کاربر",
  "View routes": "مشاهده مسیرها",
  "Total usage": "مصرف کلی",
  "of total quota": "مصرف از سقف کلی",
  "Create a new subscription with volume and time limits": "ساخت اشتراک جدید با سقف حجم و زمان",
  "15 ready-made configs across different protocols": "۱۵ کانفیگ آماده روی پروتکل‌های مختلف",
  "Residential exit from VPNGate volunteers": "خروجی مسکونی از داوطلب‌های VPNGate",
  "Modules, server specs and runtime mode": "ماژول‌ها، مشخصات سرور و حالت اجرا",
  "Active users": "کاربران فعال",
  "System health": "سلامت سیستم",
  "Usage and protocols": "مصرف و پروتکل‌ها",
  "Based on live user and route data": "بر اساس دادهٔ زندهٔ کاربران و مسیرها",
  "Top users by usage": "پرمصرف‌ترین کاربران",
  "Routes by protocol": "مسیرها به تفکیک پروتکل",
  "Loading…": "در حال بارگذاری…",
  "Needs attention": "نیازمند اقدام",
  "Things that need your attention right now": "مواردی که همین حالا به توجه شما نیاز دارند",
  "Checking…": "در حال بررسی…",
  "Create, disable and delete subscriptions; each user's usage is read from real Xray traffic.": "ساخت، غیرفعال‌سازی و حذف اشتراک‌ها؛ مصرف هر کاربر از ترافیک واقعی Xray خوانده می‌شود.",
  "New user": "کاربر جدید",
  "Set the name, volume cap and subscription duration.": "نام، سقف حجم و مدت اشتراک را مشخص کنید.",
  "Username": "نام کاربر",
  "e.g. ali": "مثلاً ali",
  "Volume cap (GB)": "سقف حجم (گیگابایت)",
  "Custom UUID (optional)": "UUID دلخواه (اختیاری)",
  "Empty = random": "خالی = تصادفی",
  "Duration (days)": "مدت (روز)",
  "Create user": "ساخت کاربر",
  "User list": "فهرست کاربران",
  "Name": "نام",
  "Usage": "مصرف",
  "Cap": "سقف",
  "Status": "وضعیت",
  "Expiry": "انقضا",
  "Actions": "عملیات",
  "No users created yet.": "هنوز کاربری ساخته نشده است.",
  "15 ready-made subscription configs; if one doesn't work on a network, try another.": "۱۵ کانفیگ آمادهٔ اشتراک؛ اگر یکی روی شبکه‌ای کار نکرد، دیگری را امتحان کنید.",
  "Search routes and protocols…": "جست‌وجو در مسیرها و پروتکل‌ها…",
  "Route": "مسیر",
  "Protocol": "پروتکل",
  "Port": "پورت",
  "Transport": "انتقال",
  "No route matched this search.": "مسیری با این جست‌وجو پیدا نشد.",
  "Exit via VPNGate volunteers; these are real people's home computers, so don't use it for sensitive work.": "خروجی داوطلب‌های VPNGate؛ کامپیوتر خانگی اشخاص حقیقی است، پس برای کار حساس استفاده نکن.",
  "Loading residential IP module…": "در حال بارگذاری ماژول آی‌پی خانگی…",
  "Paste your own SOCKS5 and HTTP exit; the panel runs a real test.": "خروجی SOCKS5 و HTTP خودت را بچسبان؛ پنل تست واقعی می‌گیرد.",
  "Loading proxy module…": "در حال بارگذاری ماژول پروکسی…",
  "Show ads on the subscription page and manage their revenue.": "نمایش تبلیغ در صفحهٔ اشتراک و مدیریت درآمد آن.",
  "Loading ads module…": "در حال بارگذاری ماژول تبلیغات…",
  "Subscription rescue (GrandRescue)": "نجات اشتراک (GrandRescue)",
  "Backup server with both admins' consent; if the main server goes down, users' subscriptions stay alive on the backup. Off by default.": "سرور پشتیبان با رضایت هر دو مدیر؛ اگر سرور اصلی بیفتد، اشتراک کاربران روی پشتیبان زنده می‌ماند. پیش‌فرض خاموش است.",
  "Every module can be fully turned off; changes apply with the Save button.": "هر ماژول کاملاً قابل خاموش‌کردن است؛ تغییرها با دکمهٔ ذخیره اعمال می‌شوند.",
  "Goal and panel layout": "هدف و چیدمان پنل",
  "The panel configures itself from your goal; change it here any time. Personal and team are simple and don't see the sales section; seller, reseller and pro are full.": "پنل از روی هدفت خودش را تنظیم می‌کند؛ هر وقت خواستی همین‌جا عوضش کن. شخصی و تیمی ساده‌اند و بخش فروش را نمی‌بینند؛ فروشنده، نماینده و حرفه‌ای کامل‌اند.",
  "Your goal": "هدف تو",
  "Personal — just me": "شخصی — فقط خودم",
  "Team / family": "تیمی / خانوادگی",
  "Seller — I sell subscriptions": "فروشنده — اشتراک می‌فروشم",
  "Reseller / representative": "نماینده / ری‌سلر",
  "Pro — everything, full": "حرفه‌ای — همه‌چیز کامل",
  "Current layout": "چیدمان فعلی",
  "Runtime mode (automatic)": "حالت اجرا (خودکار)",
  "The panel detects root or no-root from the server itself; there is no manual choice and the panel is the same in both modes, only the capability labels differ.": "Root یا بدون روت را خود پنل از سرور تشخیص می‌دهد؛ انتخاب دستی ندارد و پنل در هر دو حالت یکی است، فقط برچسب قابلیت‌ها فرق می‌کند.",
  "Detecting…": "در حال تشخیص…",
  "Give an agent a prompt": "به ایجنت پرامپت بده",
  "Ready-made prompts for an external agent; create a limited token in Settings — the agent doesn't run on the server and uses no RAM.": "پرامپت‌های آماده برای ایجنت بیرونی؛ توکن محدود را از تنظیمات بساز، ایجنت روی سرور اجرا نمی‌شود و رم نمی‌گیرد.",
  "“Report expired users”": "«کاربران منقضی را گزارش کن»",
  "“Find broken routes and replace them”": "«مسیرهای خراب را پیدا و جایگزین کن»",
  "“Summarize today's usage”": "«مصرف امروز را خلاصه کن»",
  "Modules and service behaviour": "ماژول‌ها و رفتار سرویس",
  "Current status read from the server.": "وضعیت فعلی از سرور خوانده شده است.",
  "Save settings": "ذخیرهٔ تنظیمات",
  "Reload from server": "بازگردانی از سرور",
  "Server specs": "مشخصات سرور",
  "Live info about this device": "اطلاعات زندهٔ همین دستگاه",
  "B": "بایت",
  "KB": "کیلوبایت",
  "MB": "مگابایت",
  "GB": "گیگابایت",
  "TB": "ترابایت",
  "{0} days and {1} hours": "{0} روز و {1} ساعت",
  "{0} hours and {1} minutes": "{0} ساعت و {1} دقیقه",
  "{0} minutes": "{0} دقیقه",
  "Admin session unavailable; open this page from inside the panel.": "نشست مدیریت در دسترس نیست؛ صفحه را از داخل پنل باز کنید.",
  "Enter the panel token": "توکن پنل را وارد کنید",
  "Request failed ({0})": "درخواست ناموفق بود ({0})",
  "Manage subscriptions": "مدیریت اشتراک‌ها",
  "15 subscription configs": "۱۵ کانفیگ اشتراک",
  "Residential VPNGate exit": "خروجی مسکونی VPNGate",
  "MTProto and SOCKS": "MTProto و SOCKS",
  "Subscription page revenue": "درآمد صفحهٔ اشتراک",
  "Backup server with mutual consent": "سرور پشتیبان با رضایت دوطرفه",
  "Modules and server specs": "ماژول‌ها و مشخصات سرور",
  "Personal": "شخصی",
  "Seller": "فروشنده",
  "Reseller": "نماینده / ری‌سلر",
  "Pro": "حرفه‌ای",
  "Just me": "فقط خودم",
  "Up to 10 people": "تا ۱۰ نفر",
  "Up to 50 people": "تا ۵۰ نفر",
  "Up to 100 people": "تا ۱۰۰ نفر",
  "Up to 500 people": "تا ۵۰۰ نفر",
  "Up to 1,000 people": "تا ۱۰۰۰ نفر",
  "Up to 3,000 people": "تا ۳۰۰۰ نفر",
  "Simple layout": "چیدمان ساده",
  "Full layout": "چیدمان کامل",
  "I only use it myself; simple and uncluttered": "فقط خودم استفاده می‌کنم؛ ساده و خلوت",
  "A few regular people; simple, no sales section": "چند نفر ثابت؛ ساده، بدون بخش فروش",
  "I sell subscriptions; full sponsor and revenue": "اشتراک می‌فروشم؛ اسپانسر و درآمد کامل",
  "Several servers and many users; full": "چند سرور و کاربر زیاد؛ کامل",
  "All modules and technical settings": "همهٔ ماژول‌ها و تنظیمات فنی",
  "Full layout: all sections and technical settings are visible": "چیدمان کامل: همهٔ بخش‌ها و تنظیمات فنی دیده می‌شوند",
  "Simple layout: cleaner, bigger buttons": "چیدمان ساده: خلوت‌تر، دکمه‌های بزرگ‌تر",
  "Sales, ads/sponsor and charts are on and configurable": "بخش فروش، تبلیغات/اسپانسر و نمودارها فعال و قابل تنظیم‌اند",
  "Sales, ads and charts are hidden; not deleted": "بخش فروش و تبلیغات و نمودارها پنهان‌اند؛ حذف نمی‌شوند",
  "Approximate cap for this goal: {0}": "سقف تقریبی این هدف: {0}",
  "The goal can be changed any time in Settings; no data is deleted": "هدف هر وقت از تنظیمات قابل تغییر است؛ داده‌ای پاک نمی‌شود",
  "What is your goal for this panel?": "هدف تو از این پنل چیست؟",
  "Just this one question; the panel configures itself to your goal and it can be changed later in Settings.": "همین یک سؤال؛ پنل خودش را با هدفت تنظیم می‌کند و بعداً از تنظیمات قابل تغییر است.",
  "Exact details": "جزئیات دقیق",
  "Close details": "بستن جزئیات",
  "About how many users?": "تقریباً چند کاربر؟",
  "Only for tuning suggestions; no exact number needed.": "فقط برای تنظیم پیشنهادها؛ عدد دقیق لازم نیست.",
  "Skip; go to the panel": "رد کن؛ برو سراغ پنل",
  "Goal changed; panel layout updated.": "هدف عوض شد؛ چیدمان پنل تنظیم شد.",
  "Low ports (443)": "پورت‌های پایین (۴۴۳)",
  "Firewall / Kill Switch": "فایروال / Kill Switch",
  "systemd service": "سرویس systemd",
  "Package install (OpenVPN)": "نصب بسته (OpenVPN)",
  "High port": "پورت بالا",
  "User folder, no systemd": "پوشهٔ کاربر، بدون systemd",
  "Runtime mode: <b>{0}</b> (automatic)": "حالت اجرا: <b>{0}</b> (خودکار)",
  "No-root": "بدون روت",
  "Checking status": "در حال بررسی وضعیت",
  "Service needs attention": "سرویس نیازمند بررسی است",
  "Service is healthy": "سرویس سالم است",
  "Service problem": "اختلال در سرویس",
  "The server health response is abnormal; details are in the “Needs attention” card.": "پاسخ سلامت سرور طبیعی نیست؛ جزئیات در کارت «نیازمند اقدام» آمده است.",
  "Subscriptions are managed from this panel; runtime mode (Root or no-root) is detected automatically and the panel is the same in both.": "اشتراک‌ها از همین پنل مدیریت می‌شوند؛ حالت اجرا (Root یا بدون روت) خودکار تشخیص داده می‌شود و پنل در هر دو یکی است.",
  "Version": "نسخه",
  "Uptime": "آپ‌تایم",
  "Runtime mode": "حالت اجرا",
  "Active routes": "مسیر فعال",
  "Registered subscriptions": "اشتراک ثبت‌شده",
  "No users yet": "هنوز کاربری نیست",
  "{0} disabled or expired": "{0} غیرفعال یا منقضی",
  "of total cap {0}": "از سقف کلی {0}",
  "No cap recorded": "سقفی ثبت نشده",
  "Healthy": "سالم",
  "Problem": "اختلال",
  "CPU {0}{1}": "پردازنده {0}{1}",
  " · Memory {0}{1}": " · حافظه {0}{1}",
  "No data to show.": "داده‌ای برای نمایش نیست.",
  "Unknown": "نامشخص",
  "{0} routes": "{0} مسیر",
  "Service health not confirmed": "سلامت سرویس تأیید نشد",
  "The /api/health response is abnormal; check the service log.": "پاسخ /api/health طبیعی نیست؛ لاگ سرویس را بررسی کنید.",
  "Subscription “{0}” has expired": "اشتراک «{0}» منقضی شده",
  "Expiry: {0}": "انقضا: {0}",
  "Volume cap of “{0}” is used up": "سقف حجم «{0}» تمام شده",
  "{0} of {1}": "{0} از {1}",
  "“{0}” is close to its volume cap": "«{0}» به سقف حجم نزدیک است",
  "{0}{1} used": "{0}{1} مصرف شده",
  "No routes received": "هیچ مسیری دریافت نشد",
  "The /api/configs15 response is empty.": "پاسخ /api/configs15 خالی است.",
  "No users created yet": "هنوز کاربری ساخته نشده",
  "Create the first subscription in the Users section.": "از بخش کاربران اولین اشتراک را بسازید.",
  "Nothing needs attention. 🎉": "موردی نیازمند اقدام نیست. 🎉",
  "{0} users registered.": "{0} کاربر ثبت شده است.",
  "The list is empty.": "فهرست خالی است.",
  "Expired": "منقضی",
  "Active": "فعال",
  "Disabled": "غیرفعال",
  "Unlimited": "نامحدود",
  "Subscription link": "لینک اشتراک",
  "Disable": "غیرفعال‌سازی",
  "Enable": "فعال‌سازی",
  "Delete": "حذف",
  "Token (only this once): {0}": "توکن (فقط همین یک بار): {0}",
  "User created.": "کاربر ساخته شد.",
  "Creating the user failed.": "ساخت کاربر ناموفق بود.",
  "Current UUID of {0}:\n{1}\n\nEnter a custom UUID, or leave empty to generate a random one.\nWarning: changing the UUID breaks the user's old link.": "UUID فعلی {0}:\n{1}\n\nUUID دلخواه را وارد کن، یا خالی بگذار تا تصادفی ساخته شود.\nهشدار: با تغییر UUID لینک قبلی کاربر از کار می‌افتد.",
  "Reality link copied": "لینک Reality کپی شد",
  "Change the UUID of user “{0}”? The old link will stop working.": "UUID کاربر «{0}» عوض شود؟ لینک قبلی از کار می‌افتد.",
  "New UUID: {0}": "UUID جدید: {0}",
  " — Reality link copied": " — لینک Reality کپی شد",
  "Create a fresh subscription link? The user's old link will stop working.": "لینک اشتراک تازه ساخته شود؟ لینک قبلی کاربر از کار می‌افتد.",
  "Subscription link copied: {0}": "لینک اشتراک کپی شد: {0}",
  "Subscription link: {0}": "لینک اشتراک: {0}",
  "User status changed.": "وضعیت کاربر تغییر کرد.",
  "Delete user “{0}”? This cannot be undone.": "کاربر «{0}» حذف شود؟ این کار برگشت‌پذیر نیست.",
  "User deleted.": "کاربر حذف شد.",
  "Operation failed.": "عملیات ناموفق بود.",
  "<b>{0}</b> of {1} routes": "<b>{0}</b> از {1} مسیر",
  "Open registration": "ثبت‌نام آزاد",
  "New users create subscriptions without an invite": "کاربران جدید بدون دعوت‌نامه اشتراک بسازند",
  "Residential IP (VPNGate)": "آی‌پی خانگی (VPNGate)",
  "MTProto and SOCKS for Telegram and others": "MTProto و SOCKS برای تلگرام و دیگران",
  "Show ads on the subscription page": "نمایش تبلیغ در صفحهٔ اشتراک",
  "Automatic route switching": "تعویض خودکار مسیر",
  "If a route doesn't work on a network, a healthy route replaces it": "اگر مسیری روی شبکه‌ای کار نکرد، مسیر سالم جایگزین شود",
  "Traffic counting": "شمارش ترافیک",
  "Cut the subscription automatically when the volume cap is used up": "قطع خودکار اشتراک هنگام تمام‌شدن سقف حجم",
  "Daily auto-update": "آپدیت خودکار روزانه",
  "Check for and install a fresh version every day (on by default)": "هر روز نسخهٔ تازه بررسی و نصب شود (پیش‌فرض روشن)",
  "Privacy": "حریم خصوصی",
  "Block HTTP": "بستن HTTP",
  "Encrypted DNS only": "فقط DNS رمزنگاری‌شده",
  "No logging": "بدون لاگ",
  "Ultra mode": "حالت Ultra",
  "Ultra fail-closed": "Ultra بسته هنگام خطا",
  "Ultra health check": "بررسی سلامت Ultra",
  "Engine core": "هستهٔ موتور",
  "Smart selection": "انتخاب هوشمند",
  "Traffic padding": "پدینگ ترافیک",
  "SNI rotation": "چرخش SNI",
  "Random fingerprint": "اثر انگشت تصادفی",
  "Leak test": "تست نشت",
  "Integrity hash": "هش یکپارچگی",
  "Per-user cap": "سقف هر کاربر",
  "Rate limit": "محدودیت نرخ",
  "Encrypted backup": "بکاپ رمزنگاری‌شده",
  "Automatic backup": "بکاپ خودکار",
  "Update rollback": "بازگشت آپدیت",
  "CDN fronting": "فرانت CDN",
  "Clean IP scan": "اسکن آی‌پی تمیز",
  "Fragment": "فرگمنت",
  "Backup exit": "خروجی پشتیبان",
  "IP rotation": "چرخش آی‌پی",
  "Reality protocol": "پروتکل Reality",
  "XHTTP protocol": "پروتکل XHTTP",
  "gRPC protocol": "پروتکل gRPC",
  "Trojan protocol": "پروتکل Trojan",
  "Shadowsocks 2022 protocol": "پروتکل Shadowsocks 2022",
  "Hysteria2 protocol": "پروتکل Hysteria2",
  "WireGuard protocol": "پروتکل WireGuard",
  "TUIC protocol": "پروتکل TUIC",
  "MTProto protocol": "پروتکل MTProto",
  "SOCKS protocol": "پروتکل SOCKS",
  "HTTP proxy": "پروکسی HTTP",
  "CDN protocol": "پروتکل CDN",
  "WARP exit": "خروجی WARP",
  "Tor exit": "خروجی Tor",
  "Stealth protocol": "پروتکل Stealth",
  "IPv4 tunnel": "تونل IPv4",
  "IPv6 tunnel": "تونل IPv6",
  "Backup interval (hours)": "فاصلهٔ بکاپ (ساعت)",
  "Backup retention (days)": "نگهداری بکاپ (روز)",
  "Max number of backups": "حداکثر تعداد بکاپ",
  "Compression": "فشرده‌سازی",
  "Max delay when busy (hours)": "حداکثر تعویق هنگام شلوغی (ساعت)",
  "Idle load threshold": "آستانهٔ بار خلوت",
  "Backup destination": "مقصد بکاپ",
  "Backup folder": "پوشهٔ بکاپ",
  "Saved; applies on restart or next install.": "ذخیره شد؛ با ری‌استارت یا نصب بعدی اعمال می‌شود.",
  "Saving settings failed.": "ذخیرهٔ تنظیمات ناموفق بود.",
  "Settings reloaded from the server.": "تنظیمات از سرور بازخوانی شد.",
  "Reload failed.": "بازخوانی ناموفق بود.",
  "Core": "هسته",
  "Root (automatic)": "Root (خودکار)",
  "No-root (automatic)": "بدون روت (خودکار)",
  "Panel RAM": "رم پنل",
  "Free system RAM": "رم آزاد سیستم",
  "Server load": "لود سرور",
  "CPU": "پردازنده",
  "Memory": "حافظه",
  "Disk": "دیسک",
  "Hostname": "نام میزبان",
  "Domain": "دامنه",
  "No specs received from the server.": "مشخصاتی از سرور دریافت نشد.",
  "Could not connect to the server.": "اتصال به سرور برقرار نشد.",
  "Some data was not received ({0} items).": "بخشی از داده‌ها دریافت نشد ({0} مورد).",
  "Free residential IP (VPNGate)": "آی‌پی خانگی رایگان (VPNGate)",
  "Pick a country and turn it on; the rest is automatic: a volunteer is found, connected, and only labelled “residential” once the exit IP is really confirmed residential. The volunteer may disconnect; it is replaced automatically. Not fixed.": "کشور را انتخاب کن و روشن کن؛ بقیه‌اش خودکار است: داوطلب پیدا می‌شود، وصل می‌شود و فقط وقتی آی‌پی خروجی واقعاً خانگی تأیید شد برچسب «خانگی» می‌گیرد. داوطلب ممکن است قطع شود؛ خودکار جایگزین می‌شود. ثابت نیست.",
  "Japan": "ژاپن",
  "South Korea": "کرهٔ جنوبی",
  "Canada": "کانادا",
  "United States": "آمریکا",
  "Germany": "آلمان",
  "United Kingdom": "انگلیس",
  "France": "فرانسه",
  "Netherlands": "هلند",
  "Thailand": "تایلند",
  "Vietnam": "ویتنام",
  "Enable automatically with one click": "فعال‌سازی خودکار با یک کلیک",
  "Turn off": "خاموش کن",
  "Status: —": "وضعیت: —",
  "Status: ": "وضعیت: ",
  "⚠️ Security risk: the volunteer sees traffic destinations, metadata and unencrypted content and may be malicious; do not use for sensitive work (banking, main account, passwords). Note: routing user configs into this tunnel and the Kill Switch are not yet implemented or proven; for now only connection and exit verification happen, so do not rely on it for sensitive traffic.": "⚠️ ریسک امنیتی: داوطلب مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند و می‌تواند بدخواه باشد؛ برای کار حساس (بانک، حساب اصلی، رمز) استفاده نکن. توجه: مسیریابی کانفیگ‌های کاربران به این تونل و Kill Switch هنوز پیاده‌سازی و اثبات نشده‌اند؛ فعلاً فقط اتصال و تأیید خروجی انجام می‌شود، پس روی آن برای ترافیک حساس حساب نکن.",
  "⭐ If Grandgetta helped you, star it on GitHub": "⭐ اگر Grandgetta به کارت آمد، در GitHub استار بده",
  "Status: connecting and verifying…": "وضعیت: در حال اتصال و تأیید…",
  "Status: error — {0}": "وضعیت: خطا — {0}",
  "Status: connected — exit {0} ({1}) {2}": "وضعیت: وصل — خروجی {0} ({1}) {2}",
  "· verified residential ✅": "· خانگیِ تأییدشده ✅",
  "· residential not verified": "· خانگی تأیید نشده",
  "Status: off": "وضعیت: خاموش",
  "GrandSponsor — sponsor and monetization": "GrandSponsor — اسپانسر و درآمدزایی",
  "Put your own ad here; off by default. Wherever you turn it on it is shown with an “Ad” or “Sponsor” label and the user can close it. Stats are only total views and clicks, with no user tracking.": "تبلیغ خودت را اینجا بگذار؛ پیش‌فرض خاموش است. هرجا روشنش کنی با برچسب «تبلیغ» یا «اسپانسر» نشان داده می‌شود و کاربر می‌تواند ببنددش. آمار فقط مجموع نمایش و کلیک است، بدون ردیابی کاربر.",
  "e.g. Buy a high-speed subscription — right now": "مثلاً: خرید اشتراک پرسرعت — همین حالا",
  "https://…/banner.png (optional)": "https://…/banner.png (اختیاری)",
  "Ad": "تبلیغ",
  "Sponsor": "اسپانسر",
  "One sponsor per line: name | text | https link | https image (max 10, rotating)": "هر خط یک اسپانسر: نام | متن | لینک https | عکس https (حداکثر ۱۰، چرخشی)",
  "Support free internet": "حمایت از اینترنت آزاد",
  "Ad is on": "تبلیغ روشن باشد",
  "Off means no ad is shown anywhere.": "خاموش یعنی هیچ تبلیغی هیچ‌جا نشان داده نمی‌شود.",
  "Subscription page": "صفحهٔ اشتراک",
  "Panel": "پنل",
  "Login": "ورود",
  "Config names": "نام کانفیگ‌ها",
  "Subscription title": "عنوان اشتراک",
  "Save ad": "ذخیرهٔ تبلیغ",
  "Your ad text will appear here": "متن تبلیغ تو اینجا دیده می‌شود",
  "View": "مشاهده",
  "This free VPN stays alive with user support.": "این VPN رایگان با حمایت کاربران زنده می‌ماند.",
  "Live preview": "پیش‌نمایش زنده",
  "Views": "نمایش",
  "Clicks": "کلیک",
  "Ad reports": "گزارش تبلیغ",
  "Live now": "الان زنده است",
  "Not shown now": "الان نشان داده نمی‌شود",
  "Saved ✅": "ذخیره شد ✅",
  "Error: check the text and https links (including the support link)": "خطا: متن و لینک‌های https (از جمله لینک حمایت) را بررسی کن",
  "Ad text": "متن تبلیغ",
  "Link": "لینک",
  "Image (optional)": "عکس (اختیاری)",
  "Label": "برچسب",
  "Config name template — {name} and {text}": "قالب نام کانفیگ — {name} و {text}",
  "Start (optional)": "شروع (اختیاری)",
  "End (optional)": "پایان (اختیاری)",
  "Rotating local sponsors — one per line: name | text | link": "اسپانسرهای محلی چرخشی — هر خط: نام | متن | لینک",
  "Sponsor rotation (hours)": "چرخش اسپانسر (ساعت)",
  "Sponsored free subscription — volume GB (0 = off)": "اشتراک رایگان اسپانسری — حجم گیگ (۰ = خاموش)",
  "Free subscription — days": "اشتراک رایگان — روز",
  "Support/donate link next to the free subscription — https only": "لینک حمایت/دونیت کنار اشتراک رایگان — فقط https",
  "Support button text (optional)": "متن دکمهٔ حمایت (اختیاری)",
  "Show the support link on the subscription page (even without a sponsor)": "لینک حمایت در صفحهٔ اشتراک نشان داده شود (حتی بدون اسپانسر)",
  "Monthly server cost ($)": "هزینهٔ ماهانهٔ سرور ($)",
  "Number of sponsors": "تعداد اسپانسر",
  "Payment per sponsor ($)": "پرداخت هر اسپانسر ($)",
  "Sponsor revenue simulator — the numbers are hypothetical, not real market rates.": "شبیه‌ساز درآمد اسپانسر — اعداد فرضی‌اند، نرخ واقعی بازار نیستند.",
  "Calculate simulator": "محاسبهٔ شبیه‌ساز",
  "Monthly revenue ${0} · surplus ${1} · cost coverage {2}{3} · per thousand users ${4} (hypothetical)": "درآمد ماهانه ${0} · مازاد ${1} · پوشش هزینه {2}{3} · به‌ازای هزار کاربر ${4} (فرضی)",
  "Simulator error": "خطا در شبیه‌ساز",
  "Load the image directly from an external server (optional — off by default)": "بارگذاری مستقیم عکس از سرور خارجی (اختیاری — پیش‌فرض خاموش)",
  "⚠️ Image privacy: by default the sponsor image is hosted and cached on this server and visitors download it only from this domain; the external image host does not see the visitor's IP. Only if you turn the option above on yourself does the user's browser fetch the image directly from the external server, and that host sees the visitor's IP.": "⚠️ حریم خصوصی عکس: پیش‌فرض، عکس اسپانسر روی همین سرور میزبانی و کش می‌شود و بازدیدکننده فقط از همین دامنه دانلودش می‌کند؛ میزبان خارجی عکس آی‌پی بازدیدکننده را نمی‌بیند. فقط اگر گزینهٔ بالا را خودت روشن کنی، مرورگر کاربر عکس را مستقیم از سرور خارجی می‌گیرد و آن میزبان آی‌پی بازدیدکننده را می‌بیند.",
  "Where should it be shown?": "کجاها نشان داده شود؟",
  "Revenue simulator": "شبیه‌ساز درآمد",
  "Outbound proxy (SOCKS5 / HTTP)": "پروکسی خروجی (SOCKS5 / HTTP)",
  "Paste the proxy; the panel itself runs a real traffic test and only labels it “residential” once the exit is really confirmed residential. For a fixed IP get a Static ISP or Sticky proxy, not rotating.": "پروکسی را بچسبان؛ پنل خودش تست ترافیک واقعی می‌گیرد و فقط وقتی خروجی واقعاً خانگی تأیید شد برچسب «خانگی» می‌دهد. برای آی‌پی ثابت، پروکسی Static ISP یا Sticky بگیر، نه چرخشی.",
  "Expected country (optional, e.g. JP)": "کشور مورد انتظار (اختیاری، مثل JP)",
  "Ad label: Ad": "برچسب تبلیغ: تبلیغ",
  "Ad label: Sponsor": "برچسب تبلیغ: اسپانسر",
  "No ad label": "بدون برچسب تبلیغ",
  "Test and enable automatically": "تست و فعال‌سازی خودکار",
  "Test again": "تست دوباره",
  "Remove proxy": "حذف پروکسی",
  "⚠️ Security risk: the proxy owner sees traffic destinations, metadata and unencrypted content; a stranger's free proxy can eavesdrop and is forbidden for banking and main accounts. The panel does not take proxies from free lists itself; it only tests the proxy you pasted. If the test fails, the exit turns off automatically. In sandbox mode this proxy really becomes the sing-box exit (fail-closed); outside sandbox it is only an outbound template. Ads are also shown in the config name, subscription and panel with your chosen label (“Ad” or “Sponsor”).": "⚠️ ریسک امنیتی: صاحب پروکسی مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند؛ پروکسی رایگانِ غریبه‌ها می‌تواند شنود کند و برای بانک و حساب اصلی ممنوع است. پنل خودش از فهرست‌های رایگان پروکسی برنمی‌دارد؛ فقط پروکسی‌ای را که خودت چسبانده‌ای تست می‌کند. اگر تست شکست بخورد، خروجی خودکار خاموش می‌شود. در حالت سندباکس این پروکسی واقعاً خروجی sing-box می‌شود (fail-closed)؛ بیرون سندباکس فقط قالب خروجی است. تبلیغ هم در اسم کانفیگ و اشتراک و پنل با برچسب انتخابی تو («تبلیغ» یا «اسپانسر») نشان داده می‌شود.",
  "Status: active — exit {0} ({1}) {2}": "وضعیت: فعال — خروجی {0} ({1}) {2}",
  "Status: saved but off": "وضعیت: ذخیره شده ولی خاموش",
  "Status: no proxy configured": "وضعیت: پروکسی‌ای تنظیم نشده",
  "Upstream exits (GrandBridge)": "خروجی‌های بالادستی (GrandBridge)",
  "Every connection source becomes a “standard exit”: Firefox VPN, Tor, WARP, SSH, VPNGate, WebRTC, HTTP or SOCKS5. Give each user group its own exit; the choice stays fixed per user. Real limits: Firefox is TCP and web ports only (80/443/8080/8443) with no UDP, and Tor has no UDP either; DNS is resolved only via the upstream and if the exit is unhealthy the route is blocked and never goes direct. Off by default, and while off it uses no extra RAM or CPU. In sandbox mode the active exit really is routed through sing-box; Psiphon needs a separate binary and WARP/Firefox work with a WireGuard config or automatic WARP registration.": "هر منبع اتصال یک «خروجی استاندارد» می‌شود: Firefox VPN، Tor، WARP، SSH، VPNGate، WebRTC، HTTP یا SOCKS5. برای هر گروه کاربر خروجی جدا بگذار؛ انتخاب برای هر کاربر ثابت می‌ماند. محدودیت واقعی: Firefox فقط TCP و پورت‌های وب (۸۰/۴۴۳/۸۰۸۰/۸۴۴۳) است و UDP ندارد، Tor هم UDP ندارد؛ DNS فقط از بالادستی حل می‌شود و اگر خروجی سالم نباشد مسیر بسته می‌شود و مستقیم نمی‌رود. پیش‌فرض خاموش است و وقتی خاموش است هیچ رم و CPU اضافه‌ای مصرف نمی‌کند. در حالت سندباکس خروجی فعال واقعاً از sing-box مسیریابی می‌شود؛ Psiphon باینری جداگانه می‌خواهد و WARP/Firefox با کانفیگ WireGuard یا ثبت خودکار WARP کار می‌کنند.",
  "Firefox VPN (web only, no UDP)": "Firefox VPN (فقط وب، بدون UDP)",
  "Tor (no UDP)": "Tor (بدون UDP)",
  "SSH (no UDP)": "SSH (بدون UDP)",
  "WebRTC (experimental)": "WebRTC (آزمایشی)",
  "Psiphon (separate binary, no UDP)": "Psiphon (باینری جدا، بدون UDP)",
  "Exit name, e.g. firefox-de": "نام خروجی، مثل firefox-de",
  "WireGuard config for WARP/Firefox (optional) — [Interface]...": "کانفیگ WireGuard برای WARP/Firefox (اختیاری) — [Interface]...",
  "Save module": "ذخیرهٔ ماژول",
  "Add and test exit": "افزودن و تست خروجی",
  "Activate exit": "فعال‌سازی خروجی",
  "Deactivate active exit": "خاموش‌کردن خروجی فعال",
  "Test real exit": "تست خروجی واقعی",
  "Register WARP automatically": "ثبت خودکار WARP",
  "Health-test all": "تست سلامت همه",
  " ●active": " ●فعال",
  "group {0}": "گروه {0}",
  "healthy ✅": "سالم ✅",
  "unhealthy ❌": "ناسالم ❌",
  " · exit {0} ({1})": " · خروجی {0} ({1})",
  "Status: {0} — {1} healthy exits of {2}": "وضعیت: {0} — {1} خروجی سالم از {2}",
  "on": "روشن",
  "off": "خاموش",
  " · no exits yet": " · هنوز خروجی‌ای نیست",
  "Allow direct on error (dangerous)": "اجازهٔ مستقیم هنگام خطا (خطرناک)",
  "Source type": "نوع منبع",
  "Exit name": "نام خروجی",
  "Adapter host": "میزبان آداپتر",
  "Group (0 = all)": "گروه (۰ = همه)",
  "Quota (MB)": "سهمیه (مگابایت)",
  "WireGuard (WARP/Firefox)": "WireGuard (WARP/Firefox)",
  "Charts and stats": "نمودار و آمار",
  "Stats: —": "آمار: —",
  "The chart is drawn from real user usage and live configs; it is not fake data. The VPNGate residential IP and outbound proxy are enabled with one click in the sections below in this panel.": "نمودار از مصرف واقعی کاربران و کانفیگ‌های زنده کشیده می‌شود؛ دادهٔ ساختگی نیست. آی‌پی خانگی VPNGate و پروکسی خروجی در بخش‌های پایین همین پنل با یک کلیک فعال می‌شوند.",
  "Users: {0} · total usage: {1} GB · configs: {2} · countries: {3}": "کاربران: {0} · مصرف کل: {1} GB · کانفیگ: {2} · کشور: {3}",
  "User usage (GB)": "مصرف کاربران (GB)",
  "Configs by protocol": "کانفیگ‌ها بر اساس پروتکل",
  "No data for a chart yet.": "هنوز داده‌ای برای نمودار نیست.",
  "Stats unavailable": "آمار در دسترس نیست",
  "Off by default. Both admins must turn it on and pair with a one-time invite code. The main server only sends the token hash and volume/expiry (not the raw token, not config keys); the backup provides its own config and the backup admin sets the user/volume/day caps. Either side can revoke at any moment.": "پیش‌فرض خاموش. هر دو مدیر باید روشن کنند و با کد دعوت یک‌بارمصرف جفت شوند. سرور اصلی فقط هش توکن و حجم/انقضا را می‌فرستد (نه توکن خام، نه کلید کانفیگ)؛ پشتیبان کانفیگ خودش را می‌دهد و سقف کاربر/حجم/روز را مدیر پشتیبان تعیین می‌کند. هرکدام هر لحظه می‌توانند لغو کنند.",
  "Backup (rescues)": "پشتیبان (نجات می‌دهد)",
  "Primary (is rescued)": "اصلی (نجات داده می‌شود)",
  "Peer server name": "نام سرور مقابل",
  "Peer admin's invite code": "کد دعوت مدیر مقابل",
  "Save": "ذخیره",
  "Create invite code": "ساخت کد دعوت",
  "Invite code (only this once, 15 minutes): {0}": "کد دعوت (فقط همین یک بار، ۱۵ دقیقه): {0}",
  "Accept invite and pair": "قبول دعوت و جفت‌شدن",
  "Send snapshot now": "ارسال اسنپ‌شات الان",
  "Check main server health": "بررسی سلامت سرور اصلی",
  "Drill: simulate a crash": "تمرین: شبیه‌سازی سقوط",
  "End drill": "پایان تمرین",
  "Revoke completely (immediate)": "لغو کامل (فوری)",
  "on, not paired yet": "روشن، هنوز جفت نشده",
  "Rescue is active{0} — {1} rescued users": "نجات فعال است{0} — {1} کاربر نجات‌یافته",
  " (drill)": " (تمرین)",
  "Paired with {0} — {1} users in snapshot, consecutive failures: {2}": "جفت‌شده با {0} — {1} کاربر در اسنپ‌شات، خطای پیاپی: {2}",
  "peer server": "سرور مقابل",
  " · last error: {0}": " · آخرین خطا: {0}",
  "Role": "نقش",
  "Peer server address": "آدرس سرور مقابل",
  "Rescued user cap": "سقف کاربر نجات‌یافته",
  "Rescue volume per user (GB)": "حجم نجات هر کاربر (گیگ)",
  "Rescue days": "روزهای نجات",
  "Consecutive failures before activation": "خطای پیاپی تا فعال‌شدن",
  "Invite code": "کد دعوت",
  "On": "روشن",
  "Panel token (GAK_PANEL_TOKEN):": "توکن پنل (GAK_PANEL_TOKEN):"
};
const t = (str) => (ggLang === "fa" ? (I18N_FA[str] ?? str) : str);
const tf = (str, ...args) => t(str).replace(/\{(\d+)\}/g, (m, i) => args[i] ?? m);
const locale = () => (ggLang === "fa" ? "fa-IR" : "en-US");
const pctSign = () => (ggLang === "fa" ? "٪" : "%");
function applyStaticI18n() {
  document.documentElement.lang = ggLang;
  document.documentElement.dir = ggLang === "fa" ? "rtl" : "ltr";
  document.title = t("Grandgetta | Admin panel");
  $$("[data-i18n]").forEach((el) => { el.textContent = t(el.dataset.i18n); });
  $$("[data-i18n-title]").forEach((el) => { el.title = t(el.dataset.i18nTitle); });
  $$("[data-i18n-aria-label]").forEach((el) => { el.setAttribute("aria-label", t(el.dataset.i18nAriaLabel)); });
  $$("[data-i18n-placeholder]").forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });
  $$("#lang-toggle [data-lang]").forEach((b) => {
    const on = b.dataset.lang === ggLang;
    b.classList.toggle("active", on);
    b.setAttribute("aria-pressed", String(on));
  });
}
function applyLanguage(lang) {
  ggLang = lang === "fa" ? "fa" : "en";
  try { localStorage.setItem("gg-lang", ggLang); } catch (_) {}
  applyStaticI18n();
  const active = $(".page.active");
  if (active) showPage(active.id.replace("page-", ""));
  if (state.goal) applyGoal(state.goal);
  renderAll();
  rebuildModuleSections();
}
applyStaticI18n();
$("#lang-toggle")?.addEventListener("click", (e) => {
  const b = e.target.closest("[data-lang]");
  if (b && b.dataset.lang !== ggLang) applyLanguage(b.dataset.lang);
});

const faNum = (n) => (n == null || isNaN(n)) ? "—" : Number(n).toLocaleString(locale());
const faDate = (v) => {
  if (!v) return "—";
  const d = new Date(v);
  return isNaN(d) ? esc(v) : d.toLocaleDateString(locale(), { year: "numeric", month: "short", day: "numeric" });
};
function fmtBytes(bytes) {
  const b = Number(bytes);
  if (!isFinite(b) || b < 0) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"].map((u) => t(u));
  let v = b, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return faNum(Math.round(v * 10) / 10) + " " + units[i];
}
function fmtUptime(sec) {
  const s = Number(sec);
  if (!isFinite(s) || s < 0) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d) return tf("{0} days and {1} hours", faNum(d), faNum(h));
  if (h) return tf("{0} hours and {1} minutes", faNum(h), faNum(m));
  return tf("{0} minutes", faNum(m));
}
/* Per-instance resource line: CPU% (sampled between polls),
   RAM RSS, uptime, data since panel start, open connections. */
function fmtMetrics(svc) {
  const parts = [];
  const m = svc.metrics, d = svc.data;
  if (m) {
    parts.push(t("CPU") + " " + (m.cpu_percent == null ? "—"
      : faNum(m.cpu_percent) + "%"));
    parts.push(t("RAM") + " " + faNum(m.ram_mb) + " " + t("MB"));
    if (m.uptime_secs) parts.push(t("up") + " " + fmtUptime(m.uptime_secs));
  }
  if (d) {
    parts.push(t("data") + " ↑" + fmtBytes(d.up_bytes || 0)
      + " ↓" + fmtBytes(d.down_bytes || 0));
    parts.push(faNum(d.open_connections || 0) + " " + t("conn"));
  }
  return parts.join(" · ");
}
let toastTimer = null;
function toast(msg, isErr) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.toggle("err", !!isErr);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 3400);
}
function slotError(slot, title, e, retry) {
  if (!slot) return;
  const box = element("section", "", "card");
  box.append(element("h2", title));
  box.append(element("p", (e && e.message) || String(e || ""), "hint"));
  if (retry) {
    const b = element("button", t("Retry"), "btn");
    b.type = "button";
    b.addEventListener("click", retry);
    box.append(b);
  }
  slot.replaceChildren(box);
}
async function api(path, options) {
  if (!window.GGSession || typeof GGSession.request !== "function") {
    throw new Error(t("Admin session unavailable; open this page from inside the panel."));
  }
  const opt = { ...(options || {}) };
  if (opt.body && typeof opt.body === "object") {
    opt.headers = { "Content-Type": "application/json", ...(opt.headers || {}) };
    opt.body = JSON.stringify(opt.body);
  }
  const r = await GGSession.request(path, opt, t("Enter the panel token"));
  if (!r.ok) {
    let msg = "";
    try { msg = (await r.json()).error || ""; } catch (_) {}
    throw new Error(msg || tf("Request failed ({0})", r.status));
  }
  return r.json();
}
const asList = (v, key) => Array.isArray(v) ? v : (v && Array.isArray(v[key]) ? v[key] : []);

/* ================= state ================= */
const state = { health: null, system: null, users: [], configs: [], settings: null, runtime: null, goal: null };
const userUsed  = (u) => Number(u.used_bytes ?? u.used ?? u.traffic_bytes ?? 0) || 0;
const userQuota = (u) => Number(u.quota_bytes ?? u.quota ?? u.limit_bytes ?? ((u.volume_gb || 0) * 1073741824)) || 0;
const userName  = (u) => u.name ?? u.username ?? u.id ?? "—";
const userOn    = (u) => u.enabled !== false && u.disabled !== true && u.status !== "disabled";
const userExpiry = (u) => u.expiry_unix ? new Date(u.expiry_unix*1000) : (u.expires_at ? new Date(u.expires_at) : null);
const userExpired = (u) => { const d=userExpiry(u); return d && d.getTime()>0 && d < new Date(); };

/* ================= navigation ================= */
const PAGE_META = {
  dash:     ["Dashboard", "Service overview"],
  users:    ["Users", "Manage subscriptions"],
  routes:   ["Routes", "15 subscription configs"],
  vpngate:  ["Residential IP", "Residential VPNGate exit"],
  proxy:    ["Proxy", "MTProto and SOCKS"],
  inbounds: ["Inbounds", "Allocation ports and protocols"],
  outbounds:["Outbounds", "Exits, per-user routing, subscription"],
  logs:     ["Logs", "Panel and service logs"],
  services: ["Services", "Start, stop, nuclear restart"],
  ads:      ["Ads", "Subscription page revenue"],
  rescue:   ["Subscription rescue", "Backup server with mutual consent"],
  settings: ["Settings", "Modules and server specs"],
};
function showPage(id) {
  if (!PAGE_META[id]) {
    // Never silent: a nav item the JS does not know means stale
    // panel.js against newer HTML (or vice versa). Say so.
    toast(tf("Unknown page '{0}' — panel files are out of sync; hard-refresh (Ctrl+Shift+R) or reinstall.", id), true);
    return;
  }
  $$(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + id));
  $$("#side-nav .nav-item, #bottom-nav button").forEach((b) =>
    b.classList.toggle("active", b.dataset.page === id));
  if (id === "outbounds") { loadOutbounds(); loadSubSettings(); }
  if (id === "routes") loadRoutesPage();
  if (id === "inbounds") loadInbounds();
  if (id === "logs") loadLogs();
  if (id === "services") loadServices();
  $("#top-title").textContent = t(PAGE_META[id][0]);
  $("#top-crumb").textContent = t(PAGE_META[id][1]);
  window.scrollTo({ top: 0 });
}
document.addEventListener("click", (e) => {
  const nav = e.target.closest("[data-page]");
  if (nav) { showPage(nav.dataset.page); return; }
  const go = e.target.closest("[data-goto]");
  if (go) showPage(go.dataset.goto);
});

/* ================= theme & mode ================= */
function applyTheme(t) {
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("gg-theme", t); } catch (_) {}
}
(function initTheme() {
  let saved = null;
  try { saved = localStorage.getItem("gg-theme"); } catch (_) {}
  const prefersDark = window.matchMedia("(prefers-color-scheme: dark)").matches;
  applyTheme(saved || (prefersDark ? "dark" : "light"));
})();
$("#theme-btn").addEventListener("click", () =>
  applyTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
/* ===== smart goal presets (v27): goal detected once, switchable in
   Settings. Personal/team = simple, never see sales/commercial.
   Seller/reseller/pro = full. Root/no-root is NOT a choice here:
   it is auto-detected by the server and shown as capability labels. */
const GOALS = {
  personal: { label: "Personal", preset: "simple", scales: ["Just me", "Up to 10 people", "Up to 100 people"] },
  team:     { label: "Team / family", preset: "simple", scales: ["Up to 10 people", "Up to 50 people", "Up to 500 people"] },
  seller:   { label: "Seller", preset: "full", scales: ["Up to 100 people", "Up to 500 people", "Up to 3,000 people"] },
  reseller: { label: "Reseller", preset: "full", scales: ["Up to 500 people", "Up to 1,000 people", "Up to 3,000 people"] },
  pro:      { label: "Pro", preset: "full", scales: ["Up to 100 people", "Up to 1,000 people", "Up to 3,000 people"] },
};
function applyGoal(goal) {
  if (!GOALS[goal]) return;
  state.goal = goal;
  const preset = GOALS[goal].preset;
  document.documentElement.dataset.goal = goal;
  document.documentElement.dataset.preset = preset;
  try { localStorage.setItem("gg-goal", goal); } catch (_) {}
  const sel = $("#goal-select"); if (sel) sel.value = goal;
  const pl = $("#preset-label");
  if (pl) pl.textContent = t(GOALS[goal].label) + " · " + t(preset === "simple" ? "Simple layout" : "Full layout");
  if (preset === "simple" && $("#page-ads")?.classList.contains("active")) showPage("dash");
}
function initGoal() {
  let saved = null;
  try { saved = localStorage.getItem("gg-goal"); } catch (_) {}
  if (saved && GOALS[saved]) { applyGoal(saved); return; }
  // First open: goal question is mandatory (no close, no skip).
  const overlay = document.createElement("div");
  overlay.className = "goal-overlay"; overlay.id = "goal-overlay";
  overlay.setAttribute("role", "dialog"); overlay.setAttribute("aria-modal", "true");
  const GOAL_DESC = { personal: "I only use it myself; simple and uncluttered",
    team: "A few regular people; simple, no sales section",
    seller: "I sell subscriptions; full sponsor and revenue",
    reseller: "Several servers and many users; full",
    pro: "All modules and technical settings" };
  const goalDetail = (g) => {
    const full = GOALS[g].preset === "full";
    const items = [
      full ? "Full layout: all sections and technical settings are visible"
           : "Simple layout: cleaner, bigger buttons",
      full ? "Sales, ads/sponsor and charts are on and configurable"
           : "Sales, ads and charts are hidden; not deleted",
      tf("Approximate cap for this goal: {0}", t(GOALS[g].scales[GOALS[g].scales.length - 1])),
      "The goal can be changed any time in Settings; no data is deleted",
    ];
    return '<ul class="goal-detail" hidden>' +
      items.map((item) => "<li>" + esc(t(item)) + "</li>").join("") + "</ul>";
  };
  overlay.innerHTML = '<div class="goal-box card"><div id="goal-step-goal">' +
    "<h2>" + t("What is your goal for this panel?") + "</h2>" +
    '<p class="card-sub">' + t("Just this one question; the panel configures itself to your goal and it can be changed later in Settings.") + '</p>' +
    '<div class="goal-grid" id="goal-grid">' +
    Object.keys(GOALS).map((g) => '<div class="goal-card"><button class="goal-pick" data-goal="' + g + '"><b>' +
      t(GOALS[g].label) + "</b><span>" + t(GOAL_DESC[g]) + "</span></button>" +
      '<button class="goal-detail-btn" type="button" aria-expanded="false">' + t("Exact details") + '</button>' +
      goalDetail(g) + "</div>").join("") +
    '</div></div><div id="goal-step-scale" hidden><h2>' + t("About how many users?") + '</h2>' +
    '<p class="card-sub">' + t("Only for tuning suggestions; no exact number needed.") + '</p>' +
    '<div class="goal-grid" id="scale-grid"></div>' +
    '<button class="btn btn-ghost" id="scale-skip" type="button">' + t("Skip; go to the panel") + '</button></div></div>';
  document.body.append(overlay);
  $("#goal-grid").addEventListener("click", (e) => {
    const detailBtn = e.target.closest(".goal-detail-btn");
    if (detailBtn) {
      const list = detailBtn.parentElement.querySelector(".goal-detail");
      const open = list.hidden;
      list.hidden = !open;
      detailBtn.setAttribute("aria-expanded", String(open));
      detailBtn.textContent = t(open ? "Close details" : "Exact details");
      return;
    }
    const btn = e.target.closest("[data-goal]");
    if (!btn) return;
    applyGoal(btn.dataset.goal);
    $("#goal-step-goal").hidden = true;
    const scaleStep = $("#goal-step-scale");
    scaleStep.hidden = false;
    $("#scale-grid").innerHTML = GOALS[btn.dataset.goal].scales
      .map((scale) => '<button class="goal-card" data-scale="' + esc(scale) + '"><b>' + esc(t(scale)) + "</b></button>").join("");
  });
  const finish = () => { overlay.remove(); };
  $("#scale-grid").addEventListener("click", (e) => {
    const btn = e.target.closest("[data-scale]");
    if (!btn) return;
    try { localStorage.setItem("gg-scale", btn.dataset.scale); } catch (_) {}
    finish();
  });
  $("#scale-skip").addEventListener("click", finish);
}
$("#goal-select")?.addEventListener("change", (e) => {
  applyGoal(e.target.value);
  toast(t("Goal changed; panel layout updated."));
});
initGoal();

/* Runtime capability labels: same unified panel, root or no-root. */
const CAP_FA = { low_ports: "Low ports (443)", firewall: "Firewall / Kill Switch",
  systemd: "systemd service", package_install: "Package install (OpenVPN)",
  high_port: "High port", user_folder: "User folder, no systemd" };
function renderRuntime() {
  const sys = state.system || {};
  state.runtime = sys.runtime || null;
  const label = $("#runtime-label");
  const chips = $("#capability-chips");
  if (!state.runtime) {
    if (label) label.textContent = t("Detecting runtime mode…");
    return;
  }
  const root = state.runtime === "root";
  if (label) label.innerHTML = tf("Runtime mode: <b>{0}</b> (automatic)", root ? "Root" : t("No-root"));
  if (chips) {
    const caps = sys.capabilities || {};
    chips.innerHTML = Object.keys(CAP_FA).map((k) =>
      '<span class="chip">' + (caps[k] ? "✅ " : "— ") + t(CAP_FA[k]) + "</span>").join("");
  }
}

/* ================= render: hero / stats ================= */
function healthOk() {
  const h = state.health;
  if (!h) return null;
  if (typeof h === "object") return h.ok === true;
  return true;
}
function renderHero() {
  const ok = healthOk();
  const dot = $("#hero-dot"), sideDot = $("#side-dot");
  dot.className = "dot" + (ok === null ? "" : ok ? " ok" : " err");
  sideDot.className = dot.className;
  $("#hero-title").textContent =
    t(ok === null ? "Checking status" : ok ? "Everything is fine" : "Service needs attention");
  $("#side-health").textContent =
    t(ok === null ? "Checking service health…" : ok ? "Service is healthy" : "Service problem");
  const sys = state.system || {};
  $("#hero-sub").textContent = t(ok === false
    ? "The server health response is abnormal; details are in the “Needs attention” card."
    : "Subscriptions are managed from this panel; runtime mode (Root or no-root) is detected automatically and the panel is the same in both.");
  const chips = [];
  if (sys.version || (state.health && state.health.version))
    chips.push([t("Version"), esc(sys.version || state.health.version)]);
  if (sys.uptime_s != null || sys.uptime_seconds != null || sys.uptime != null)
    chips.push([t("Uptime"), fmtUptime(sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime)]);
  if (state.runtime) chips.push([t("Runtime mode"), state.runtime === "root" ? "Root" : t("No-root")]);
  if (state.configs.length) chips.push([t("Active routes"), faNum(state.configs.length)]);
  $("#hero-chips").innerHTML = chips.map(([k, v]) =>
    '<span class="chip">' + esc(k) + " <b>" + v + "</b></span>").join("");
  const used = state.users.reduce((a, u) => a + userUsed(u), 0);
  const quota = state.users.reduce((a, u) => a + userQuota(u), 0);
  const pct = quota > 0 ? Math.min(100, Math.round(used / quota * 100)) : null;
  $("#usage-pct").textContent = pct === null ? "—" : faNum(pct) + pctSign();
  const C = 351.86;
  $("#usage-arc").style.strokeDashoffset = String(C - C * (pct || 0) / 100);
}
function renderStats() {
  const users = state.users, ok = healthOk(), sys = state.system || {};
  const active = users.filter((u) => userOn(u) && !userExpired(u)).length;
  const used = users.reduce((a, u) => a + userUsed(u), 0);
  const quota = users.reduce((a, u) => a + userQuota(u), 0);
  $("#stat-users").textContent = faNum(users.length);
  $("#stat-users-hint").textContent = t(users.length ? "Registered subscriptions" : "No users yet");
  $("#stat-active").textContent = faNum(active);
  $("#stat-active-hint").textContent = users.length
    ? tf("{0} disabled or expired", faNum(users.length - active)) : "";
  $("#stat-traffic").textContent = fmtBytes(used);
  $("#stat-traffic-hint").textContent = quota > 0 ? tf("of total cap {0}", fmtBytes(quota)) : t("No cap recorded");
  $("#stat-health").textContent = ok === null ? "—" : t(ok ? "Healthy" : "Problem");
  $("#stat-health-hint").textContent =
    (sys.cpu_percent != null ? tf("CPU {0}{1}", faNum(Math.round(sys.cpu_percent)), pctSign()) : "") +
    (sys.memory_percent != null ? tf(" · Memory {0}{1}", faNum(Math.round(sys.memory_percent)), pctSign()) : "");
  $("#badge-users").textContent = users.length ? faNum(users.length) : "";
  $("#badge-routes").textContent = state.configs.length ? faNum(state.configs.length) : "";
}

/* ================= render: charts & decisions ================= */
function barRows(rows) {
  if (!rows.length) return '<div class="empty">' + t("No data to show.") + '</div>';
  const max = Math.max(...rows.map((r) => r.value), 1);
  return rows.map((r) =>
    '<div class="bar-row"><span class="bar-name" title="' + esc(r.name) + '">' + esc(r.name) + "</span>" +
    '<span class="bar-track"><span class="bar-fill' + (r.alt ? " alt" : "") +
    '" style="display:block;width:' + Math.round(r.value / max * 100) + '%"></span></span>' +
    '<span class="bar-val num">' + esc(r.label) + "</span></div>").join("");
}
function topUsers(users, n, usedOf) {
  const top = [];
  for (const u of users) {
    const v = usedOf(u);
    if (!(v > 0)) continue;
    if (top.length < n) { top.push(u); }
    else {
      let min = 0;
      for (let i = 1; i < top.length; i++) if (usedOf(top[i]) < usedOf(top[min])) min = i;
      if (v > usedOf(top[min])) top[min] = u; else continue;
    }
  }
  return top.sort((a, b) => usedOf(b) - usedOf(a));
}
function renderCharts() {
  const top = topUsers(state.users, 6, userUsed)
    .map((u) => ({ name: userName(u), value: userUsed(u), label: fmtBytes(userUsed(u)) }));
  $("#user-bars").innerHTML = barRows(top);
  const byProto = {};
  state.configs.forEach((c) => {
    const p = String(c.protocol || c.type || t("Unknown")).toUpperCase();
    byProto[p] = (byProto[p] || 0) + 1;
  });
  $("#proto-bars").innerHTML = barRows(Object.entries(byProto)
    .sort((a, b) => b[1] - a[1])
    .map(([name, value], i) => ({ name, value, label: tf("{0} routes", faNum(value)), alt: i % 2 === 1 })));
}
function renderDecisions() {
  const items = [];
  if (healthOk() === false)
    items.push({ level: "err", title: t("Service health not confirmed"),
      sub: t("The /api/health response is abnormal; check the service log.") });
  state.users.forEach((u) => {
    const q = userQuota(u), used = userUsed(u);
    if (userExpired(u))
      items.push({ level: "warn", title: tf("Subscription “{0}” has expired", userName(u)),
        sub: tf("Expiry: {0}", faDate(userExpiry(u))) });
    else if (q > 0 && used >= q)
      items.push({ level: "err", title: tf("Volume cap of “{0}” is used up", userName(u)),
        sub: tf("{0} of {1}", fmtBytes(used), fmtBytes(q)) });
    else if (q > 0 && used / q >= 0.9)
      items.push({ level: "warn", title: tf("“{0}” is close to its volume cap", userName(u)),
        sub: tf("{0}{1} used", faNum(Math.round(used / q * 100)), pctSign()) });
  });
  if (!state.configs.length && state.health)
    items.push({ level: "warn", title: t("No routes received"),
      sub: t("The /api/configs15 response is empty.") });
  if (!state.users.length && state.health)
    items.push({ level: "warn", title: t("No users created yet"),
      sub: t("Create the first subscription in the Users section.") });
  $("#decisions").innerHTML = items.length
    ? items.slice(0, 8).map((d) =>
        '<div class="decision"><span class="dot ' + d.level + '"></span><div>' +
        esc(d.title) + "<small>" + esc(d.sub) + "</small></div></div>").join("")
    : '<div class="empty">' + t("Nothing needs attention. 🎉") + '</div>';
}

/* ================= render: users ================= */
function renderUsers() {
  const body = $("#users-body");
  $("#users-empty").hidden = state.users.length > 0;
  $("#users-sub").textContent = state.users.length
    ? tf("{0} users registered.", faNum(state.users.length)) : t("The list is empty.");
  body.innerHTML = state.users.map((u) => {
    const used = userUsed(u), quota = userQuota(u);
    const pct = quota > 0 ? Math.min(100, Math.round(used / quota * 100)) : 0;
    const expired = userExpired(u), on = userOn(u);
    const pill = expired ? '<span class="pill warn">' + t("Expired") + '</span>'
      : on ? '<span class="pill ok">' + t("Active") + '</span>' : '<span class="pill err">' + t("Disabled") + '</span>';
    const id = esc(u.id ?? userName(u));
    return "<tr><td><b>" + esc(userName(u)) + "</b></td>" +
      '<td class="usage-cell"><span class="num">' + fmtBytes(used) + "</span>" +
      '<small class="num" style="display:block">↑ ' + fmtBytes(u.up_bytes || 0) +
      " ↓ " + fmtBytes(u.down_bytes || 0) +
      (u.last_seen_unix ? " · " + t("seen") + " " + faDate(new Date(u.last_seen_unix * 1000)) : "") +
      (u.outbound_id ? " · " + esc(u.outbound_id) : "") + "</small>" +
      (quota > 0 ? '<span class="bar-track" style="display:block"><span class="bar-fill" style="display:block;width:' +
        pct + '%"></span></span>' : "") + "</td>" +
      '<td class="num">' + (quota > 0 ? fmtBytes(quota) : t("Unlimited")) + "</td>" +
      "<td>" + pill + "</td>" +
      '<td class="num">' + faDate(userExpiry(u)) + "</td>" +
      '<td><div class="row-actions">' +
      '<button class="btn btn-ghost btn-sm" data-user-sub="' + id + '">' + t("Subscription link") + '</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-uuidsub="' + id + '">' + t("Sub /uuid") + '</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-uuid="' + id + '">UUID</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-ob="' + id + '">' + t("Outbound/Sub") + '</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-toggle="' + id + '">' +
        t(on ? "Disable" : "Enable") + "</button>" +
      '<button class="btn btn-danger btn-sm" data-user-delete="' + id + '">' + t("Delete") + '</button>' +
      "</div></td></tr>";
  }).join("");
}
$("#create-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = $("#create-btn");
  btn.disabled = true;
  try {
    const created = await api("/api/users", { method: "POST", body: {
      name: $("#f-name").value.trim(),
      volume_gb: Number($("#f-quota").value),
      days: Number($("#f-days").value),
      uuid: ($("#f-uuid")?.value || "").trim(),
    }});
    toast(created && created.token ? tf("Token (only this once): {0}", created.token) : t("User created."));
    e.target.reset();
    $("#f-quota").value = 50; $("#f-days").value = 30;
    await loadUsers();
    renderAll();
  } catch (err) { toast(err.message || t("Creating the user failed."), true); }
  finally { btn.disabled = false; }
});
$("#users-body").addEventListener("click", async (e) => {
  const sub = e.target.closest("[data-user-sub]");
  const uuidSub = e.target.closest("[data-user-uuidsub]");
  const tgl = e.target.closest("[data-user-toggle]");
  const del = e.target.closest("[data-user-delete]");
  const uuidBtn = e.target.closest("[data-user-uuid]");
  try {
    if (uuidBtn) {
      const name = uuidBtn.dataset.userUuid;
      const cur = await api("/api/users/uuid?name=" + encodeURIComponent(name));
      const input = prompt(
        tf("Current UUID of {0}:\n{1}\n\nEnter a custom UUID, or leave empty to generate a random one.\nWarning: changing the UUID breaks the user's old link.", name, cur.uuid || "—"),
        cur.uuid || "");
      if (input === null) return;
      if (input.trim() === (cur.uuid || "")) {
        // Unchanged: just copy the current Reality link.
        try {
          if (cur.reality_link) await navigator.clipboard.writeText(cur.reality_link);
          toast(cur.reality_link ? t("Reality link copied") : "UUID: " + (cur.uuid || "—"));
        } catch { toast(cur.reality_link || ("UUID: " + (cur.uuid || "—"))); }
        return;
      }
      if (!confirm(tf("Change the UUID of user “{0}”? The old link will stop working.", name))) return;
      const r = await api("/api/users/uuid", { method: "POST",
        body: { name, uuid: input.trim() } });
      const link = r.reality_link || "";
      try {
        if (link) await navigator.clipboard.writeText(link);
        toast(tf("New UUID: {0}", r.uuid) + (link ? t(" — Reality link copied") : ""));
      } catch { toast(tf("New UUID: {0}", r.uuid) + (link ? " — " + link : "")); }
      await loadUsers(); renderAll();
      return;
    } else if (uuidSub) {
      const u = state.users.find((x) => String(x.id ?? userName(x)) === uuidSub.dataset.userUuidsub);
      if (!u || !u.uuid) { toast(t("No UUID for this user yet."), true); return; }
      const link = location.origin + "/" + u.uuid;
      try { await navigator.clipboard.writeText(link); toast(tf("Subscription link copied: {0}", link)); }
      catch { toast(tf("Subscription link: {0}", link)); }
      return;
    } else if (sub) {
      if (!confirm(t("Create a fresh subscription link? The user's old link will stop working."))) return;
      const r = await api("/api/users/sub-link", { method: "POST", body: { name: sub.dataset.userSub } });
      const link = location.origin + r.sub_path;
      try { await navigator.clipboard.writeText(link); toast(tf("Subscription link copied: {0}", link)); }
      catch { toast(tf("Subscription link: {0}", link)); }
      return;
    } else if (tgl) {
      const u = state.users.find((x) => String(x.id ?? userName(x)) === tgl.dataset.userToggle);
      await api("/api/users/disable", { method: "POST", body: { name: tgl.dataset.userToggle, disabled: !(u && userOn(u)) } });
      toast(t("User status changed."));
    } else if (del) {
      if (!confirm(tf("Delete user “{0}”? This cannot be undone.", del.dataset.userDelete))) return;
      await api("/api/users/delete", { method: "POST", body: { name: del.dataset.userDelete } });
      toast(t("User deleted."));
    } else return;
    await loadUsers();
    renderAll();
  } catch (err) { toast(err.message || t("Operation failed."), true); }
});

/* ================= render: routes ================= */
function renderRoutes() {
  const q = $("#route-search").value.trim().toLowerCase();
  const rows = state.configs.filter((c) => !q ||
    [c.name, c.name_fa, c.country, c.role, c.protocol, c.type, c.transport, c.port].join(" ").toLowerCase().includes(q));
  $("#routes-count").innerHTML = tf("<b>{0}</b> of {1} routes", faNum(rows.length), faNum(state.configs.length));
  $("#routes-empty").hidden = rows.length > 0;
  $("#routes-body").innerHTML = rows.map((c) => {
    const on = c.enabled !== false && c.status !== "disabled";
    return "<tr><td><b>" + esc((ggLang === "fa" ? (c.name_fa || c.name || c.remark) : (c.name || c.remark)) || "—") + "</b></td>" +
      '<td><span class="mono">' + esc(String(c.protocol || c.type || "—").toUpperCase()) + "</span></td>" +
      '<td class="num">' + (c.port != null ? faNum(c.port) : "—") + "</td>" +
      '<td><span class="mono">' + esc(c.transport || c.network || "—") + "</span></td>" +
      "<td>" + (on ? '<span class="pill ok">' + t("Active") + '</span>' : '<span class="pill err">' + t("Disabled") + '</span>') + "</td></tr>";
  }).join("");
}
$("#route-search").addEventListener("input", renderRoutes);

/* Sandbox Routes tab = real routing rules (domain/IP/port ->
   outbound). Non-sandbox keeps the 15-configs list above. */
let routesState = null;
async function loadRoutesPage() {
  try {
    routesState = await request("/api/routes");
  } catch (e) { routesState = null; }
  const slot = byId("routes-rules-slot");
  const legacy = byId("routes-legacy-card");
  if (!slot) return;
  if (!routesState || !routesState.sandbox) {
    slot.replaceChildren();
    if (legacy) legacy.hidden = false;
    return;
  }
  if (legacy) legacy.hidden = true;
  const badge = byId("badge-routes");
  if (badge) badge.textContent = routesState.rules.length
    ? faNum(routesState.rules.length) : "";
  renderRouteRules();
}
function renderRouteRules() {
  const slot = byId("routes-rules-slot");
  if (!slot || !routesState) return;
  const box = element("section", "", "card");
  box.append(element("h2", t("Routing rules")));
  box.append(element("p", t(
    "Rules run in order, before per-user outbound assignment: matching traffic goes to the rule outbound (whoever the user is), everything else keeps the user's assigned/active outbound. A rule pointing at a disabled, unhealthy or deleted outbound BLOCKS matching traffic (fail-closed), never direct."),
    "hint"));
  const obName = (id) => {
    if (id === "blocked") return t("Block");
    const o = (routesState.outbounds || []).find((x) => x.id === id);
    return o ? o.name + " (" + o.type + ")" : id + " (" + t("deleted") + ")";
  };
  const list = element("div", "");
  (routesState.rules || []).forEach((r, i) => {
    const row = element("div", "", "switch-row");
    const info = element("div", "", "switch-text");
    info.append(
      element("b", (i + 1) + ". " + (r.name || r.value) +
        (r.enabled ? "" : " — " + t("disabled"))),
      element("span", r.match_type + " " + r.value + " → " + obName(r.outbound_id)));
    const actions = element("div", "", "row-actions");
    const mkBtn = (label, fn, cls) => {
      const b = element("button", label, cls || "btn btn-ghost btn-sm");
      b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        try { routesState = await fn(); renderRouteRules(); }
        catch (e) { toast(e.message, true); }
        finally { b.disabled = false; }
      });
      return b;
    };
    actions.append(
      mkBtn("↑", () => obPost("/api/routes/move", { id: r.id, dir: -1 })),
      mkBtn("↓", () => obPost("/api/routes/move", { id: r.id, dir: 1 })),
      mkBtn(r.enabled ? t("Disable") : t("Enable"),
        () => obPost("/api/routes/toggle", { id: r.id, enabled: !r.enabled })),
      mkBtn(t("Delete"), async () => {
        if (!confirm(tf("Delete rule “{0}”?", r.name || r.value))) return routesState;
        return obPost("/api/routes/delete", { id: r.id });
      }, "btn btn-danger btn-sm"));
    row.append(info, actions);
    list.append(row);
  });
  if (!(routesState.rules || []).length) {
    list.append(element("p", t("No routing rules yet. Add one below — e.g. domain_suffix example.com → Tor NL."), "hint"));
  }
  box.append(list);
  box.append(element("h3", t("Add rule")));
  const mtSel = document.createElement("select");
  [["domain_suffix", "Domain suffix (example.com)"],
   ["domain_keyword", "Domain keyword"],
   ["ip_cidr", "IP CIDR (203.0.113.0/24)"],
   ["port", "Port (443 or 8000:9000)"]].forEach(([v, n]) => {
    const o = element("option", t(n)); o.value = v; mtSel.append(o);
  });
  const val = document.createElement("input");
  val.placeholder = "example.com"; val.dir = "ltr";
  const obSel = document.createElement("select");
  (routesState.outbounds || []).forEach((o) => {
    const opt = element("option", o.name + " (" + o.type + ")" +
      (o.enabled && o.healthy ? "" : " — " + t("unhealthy/disabled")));
    opt.value = o.id; obSel.append(opt);
  });
  const blockOpt = element("option", t("Block")); blockOpt.value = "blocked";
  obSel.append(blockOpt);
  const grid = element("div", "", "form-grid");
  grid.append(obField(t("Match"), mtSel), obField(t("Value"), val),
              obField(t("Outbound"), obSel));
  const add = element("button", t("Add rule"), "btn btn-primary");
  add.type = "button";
  add.addEventListener("click", async () => {
    add.disabled = true;
    try {
      routesState = await obPost("/api/routes", {
        match_type: mtSel.value, value: val.value.trim(),
        outbound_id: obSel.value,
      });
      toast(t("Rule saved."));
      renderRouteRules();
    } catch (e) { toast(e.message, true); }
    finally { add.disabled = false; }
  });
  box.append(grid, add);
  slot.replaceChildren(box);
}

/* ================= render: settings & specs ================= */
const SETTING_DEFS = [
  ["registration_open", "Open registration", "New users create subscriptions without an invite"],
  ["vpngate_enabled", "Residential IP (VPNGate)", "Residential exit from VPNGate volunteers"],
  ["proxy_enabled", "Proxy", "MTProto and SOCKS for Telegram and others"],
  ["ads_enabled", "Ads", "Show ads on the subscription page"],
  ["auto_switch", "Automatic route switching", "If a route doesn't work on a network, a healthy route replaces it"],
  ["traffic_counting", "Traffic counting", "Cut the subscription automatically when the volume cap is used up"],
  ["auto_update", "Daily auto-update", "Check for and install a fresh version every day (on by default)"],
];
const SETTING_FA = {privacy:"Privacy",block_http:"Block HTTP",dns_encrypted_only:"Encrypted DNS only",no_log:"No logging",ultra:"Ultra mode",ultra_fail_closed:"Ultra fail-closed",ultra_healthcheck:"Ultra health check",core:"Engine core",smart:"Smart selection",padding:"Traffic padding",sni_rotation:"SNI rotation",fingerprint_random:"Random fingerprint",leak_test:"Leak test",integrity_hash:"Integrity hash",kill_switch:"Kill Switch",per_user_cap:"Per-user cap",rate_limit:"Rate limit",encrypted_backup:"Encrypted backup",auto_backup:"Automatic backup",auto_update:"Daily auto-update",update_rollback:"Update rollback",cdn_fronting:"CDN fronting",clean_ip_scan:"Clean IP scan",fragment:"Fragment",backup_failover:"Backup exit",ip_rotation:"IP rotation",proto_reality:"Reality protocol",proto_xhttp:"XHTTP protocol",proto_grpc:"gRPC protocol",proto_trojan:"Trojan protocol",proto_ss2022:"Shadowsocks 2022 protocol",proto_hysteria2:"Hysteria2 protocol",proto_wireguard:"WireGuard protocol",proto_tuic:"TUIC protocol",proto_mtproto:"MTProto protocol",proto_socks:"SOCKS protocol",proto_http_proxy:"HTTP proxy",proto_cdn:"CDN protocol",proto_warp:"WARP exit",proto_tor_exit:"Tor exit",proto_stealth:"Stealth protocol",ipv4_tunnel:"IPv4 tunnel",ipv6_tunnel:"IPv6 tunnel"};
let draftSettings = {};
function renderSettings() {
  const s = state.settings || {};
  draftSettings = { ...s };
  const defs = Object.keys(s).filter((k) => typeof s[k] === "boolean").length
    ? Object.keys(s).filter((k) => typeof s[k] === "boolean").map((k) => [k, SETTING_FA[k] || k, ""])
    : SETTING_DEFS;
  $("#settings-rows").innerHTML = defs.map(([key, title, desc]) => {
    const on = s[key] === true;
    return '<div class="switch-row"><div class="switch-text"><b>' + esc(t(title)) + "</b><span>" +
      esc(t(desc)) + '</span></div><button class="switch" role="switch" aria-checked="' + on +
      '" data-setting="' + key + '" aria-label="' + esc(t(title)) + '"></button></div>';
  }).join("") + backupFieldsHtml();
}
const BACKUP_FIELDS = [
  ["auto_backup_interval_hours","Backup interval (hours)","24","number"],
  ["auto_backup_retention_days","Backup retention (days)","30","number"],
  ["auto_backup_keep","Max number of backups","30","number"],
  ["auto_backup_compression","Compression","auto","select:auto,zstd,xz,gzip"],
  ["auto_backup_max_delay_hours","Max delay when busy (hours)","6","number"],
  ["auto_backup_idle_load","Idle load threshold","1","number"],
  ["auto_backup_destination","Backup destination","local","select:local,drive,s3,webdav"],
  ["auto_backup_dir","Backup folder","","text"],
];
function backupFieldsHtml(){
  const fields = state.fields || {};
  return '<h3>' + t("Automatic backup") + '</h3>' + BACKUP_FIELDS.map(([key,title,def,kind])=>{
    const v = fields[key] != null && fields[key] !== "" ? fields[key] : def;
    const input = kind.startsWith("select:")
      ? '<select data-backup-field="'+key+'">'+kind.slice(7).split(",").map(o=>'<option value="'+o+'"'+(o===v?" selected":"")+'>'+o+'</option>').join("")+'</select>'
      : '<input data-backup-field="'+key+'" type="'+kind+'" value="'+esc(v)+'" placeholder="'+esc(def)+'">';
    return '<label class="switch-row"><span class="switch-text"><b>'+esc(t(title))+'</b></span>'+input+'</label>';
  }).join("");
}
$("#settings-rows").addEventListener("click", (e) => {
  const sw = e.target.closest("[data-setting]");
  if (!sw) return;
  const next = sw.getAttribute("aria-checked") !== "true";
  sw.setAttribute("aria-checked", String(next));
  draftSettings[sw.dataset.setting] = next;
});
$("#save-settings").addEventListener("click", async () => {
  try {
    const body = { ...draftSettings };
    document.querySelectorAll("[data-backup-field]").forEach((el)=>{ body[el.dataset.backupField] = el.value; });
    await api("/api/settings", { method: "POST", body });
    await loadSettings(); renderSettings();
    toast(t("Saved; applies on restart or next install."));
  } catch (err) { toast(err.message || t("Saving settings failed."), true); }
});
$("#reset-settings").addEventListener("click", async () => {
  try { await loadSettings(); renderSettings(); toast(t("Settings reloaded from the server.")); }
  catch (err) { toast(err.message || t("Reload failed."), true); }
});
function renderSpecs() {
  const sys = state.system || {};
  const rows = [
    ["Version", sys.version], ["Core", sys.core],
    ["Runtime mode", sys.runtime ? t(sys.runtime === "root" ? "Root (automatic)" : "No-root (automatic)") : null],
    ["Panel RAM", sys.rss_mb != null ? faNum(sys.rss_mb) + " MB" : null],
    ["Free system RAM", sys.mem_available_kb ? faNum(Math.round(sys.mem_available_kb/1024)) + " MB" : null],
    ["Server load", sys.load1 != null ? faNum(sys.load1) : null],
    ["Uptime", (sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime) != null ? fmtUptime(sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime) : null],
    ["CPU", sys.cpu_percent != null ? faNum(Math.round(sys.cpu_percent)) + pctSign() : null],
    ["Memory", sys.memory_percent != null ? faNum(Math.round(sys.memory_percent)) + pctSign() : null],
    ["Disk", sys.disk_percent != null ? faNum(Math.round(sys.disk_percent)) + pctSign() : null],
    ["Hostname", sys.hostname], ["Domain", sys.domain],
  ].filter(([, v]) => v != null && v !== "");
  $("#specs").innerHTML = rows.length
    ? rows.map(([k, v]) => '<div class="spec"><dt>' + esc(t(k)) + "</dt><dd>" + esc(v) + "</dd></div>").join("")
    : '<div class="empty">' + t("No specs received from the server.") + '</div>';
}

/* ================= data loading ================= */
async function loadUsers() {
  state.users = asList(await api("/api/users"), "users");
}
async function loadSettings() {
  const s = await api("/api/settings");
  state.settings = (s && typeof s === "object") ? (s.toggles || s.settings || s) : {};
  state.fields = (s && s.fields) || {};
}
function renderAll() {
  renderRuntime();
  renderHero(); renderStats(); renderCharts(); renderDecisions();
  renderUsers(); renderRoutes(); renderSettings(); renderSpecs();
}
async function loadAll() {
  const btn = $("#refresh-btn");
  btn.classList.add("spinning");
  const jobs = [
    api("/api/health").then((v) => { state.health = v; }),
    api("/api/system").then((v) => { state.system = v; }),
    loadUsers(),
    api("/api/configs15").then((v) => { state.configs = asList(v, "configs"); }),
    loadSettings(),
  ];
  const results = await Promise.allSettled(jobs);
  btn.classList.remove("spinning");
  renderAll();
  const failed = results.filter((r) => r.status === "rejected");
  if (failed.length === results.length)
    toast(failed[0].reason?.message || t("Could not connect to the server."), true);
  else if (failed.length)
    toast(tf("Some data was not received ({0} items).", faNum(failed.length)), true);
}
$("#refresh-btn").addEventListener("click", loadAll);
renderAll();
loadAll();

// --- module sections (VPNGate / ads / proxy) into their v27 slots ---
const dashboard = document.querySelector("[data-dashboard]");
const byId = (id) => document.getElementById(id);
const number = { format: (v) => new Intl.NumberFormat(locale(), { maximumFractionDigits: 2 }).format(v) };

/* ================= inbounds (sandbox multi-port) ================= */
let inboundState = { inbounds: [], sandbox: false };
const IN_PROTOCOLS = [
  ["vless-reality", "VLESS Reality+Vision"], ["vless-ws", "VLESS WS+TLS"],
  ["vless-grpc", "VLESS gRPC+TLS"], ["trojan", "Trojan+TLS"],
  ["shadowsocks", "Shadowsocks 2022"], ["anytls", "AnyTLS"],
  ["hysteria2", "Hysteria2 (UDP)"], ["tuic", "TUIC (UDP)"],
];
async function loadInbounds() {
  try {
    inboundState = await request("/api/inbounds");
    renderInbounds();
  } catch (e) { slotError(byId("inbounds-slot"), t("Loading inbounds failed."), e, loadInbounds); toast(e.message, true); }
}
function renderInbounds() {
  const slot = byId("inbounds-slot");
  if (!slot) return;
  const badge = byId("badge-inbounds");
  if (badge) badge.textContent = faNum((inboundState.inbounds || []).length);
  const box = element("section", "", "card");
  box.append(element("h2", t("Inbounds")));
  box.append(element("p", t(
    "Add an allocation port in Altare first, then add an inbound here with that exact port. "
    + "TLS inbounds use a self-signed certificate, pinned in subscriptions (pinSHA256 / embedded cert — no allowInsecure). "
    + "Hysteria2/TUIC need a UDP allocation — 'listening' only means the local socket is up; "
    + "if UDP is not forwarded they simply will not connect from clients. Test from a client to find out. "
    + "One allocation port hosts at most ONE TCP + ONE UDP inbound (Shadowsocks uses both) — "
    + "every extra inbound needs its own new allocation port in Altare."),
    "hint"));
  if (!inboundState.sandbox) {
    box.append(element("p", t("Inbounds are managed in sandbox mode; this install uses the engine inbounds."), "hint"));
  }
  const protoName = (p) => (IN_PROTOCOLS.find(([v]) => v === p) || [p, p])[1];
  (inboundState.inbounds || []).forEach((ib) => {
    const row = element("div", "", "switch-row");
    const info = element("div", "", "switch-text");
    const tags = [
      protoName(ib.protocol),
      faNum(ib.port) + "/" + (ib.transports || (ib.udp ? "udp" : "tcp")).toUpperCase(),
      ib.primary ? t("primary") : "",
      ib.udp ? t("needs UDP allocation — test from client") : "",
      ib.self_signed ? t("self-signed cert") : "",
      ib.enabled ? (ib.listening ? t("listening") : t("not listening")) : t("disabled"),
      ib.in_sub ? t("in sub") : t("not in sub"),
      ib.sni || "",
    ].filter(Boolean).join(" · ");
    info.append(element("strong", ib.name), element("small", tags));
    const actions = element("div", "", "row-actions");
    const mkBtn = (label, fn) => {
      const b = element("button", label, "btn small ghost");
      b.type = "button";
      b.addEventListener("click", async () => {
        try { inboundState = await fn(); renderInbounds(); }
        catch (e) { toast(e.message, true); }
      });
      return b;
    };
    actions.append(mkBtn(ib.enabled ? t("Disable") : t("Enable"),
      () => obPost("/api/inbounds/toggle", { id: ib.id, enabled: !ib.enabled })));
    actions.append(mkBtn(ib.in_sub ? t("Hide from sub") : t("Show in sub"),
      () => obPost("/api/inbounds", { ...ib, in_sub: !ib.in_sub })));
    if (!ib.primary) {
      actions.append(mkBtn(t("Delete"), () => {
        if (!confirm(tf("Delete inbound {0}?", ib.name))) return inboundState;
        return obPost("/api/inbounds/delete", { id: ib.id });
      }));
    }
    row.append(info, actions);
    box.append(row);
  });
  // add form
  const form = element("div", "", "form-grid");
  const nameIn = element("input"); nameIn.placeholder = t("Name, e.g. 🇳🇱 Hy2 ⚡");
  const protoSel = element("select");
  IN_PROTOCOLS.forEach(([v, label]) => {
    const opt = element("option", t(label)); opt.value = v; protoSel.append(opt);
  });
  const portIn = element("input"); portIn.type = "number";
  portIn.placeholder = t("Allocation port");
  const sniIn = element("input"); sniIn.placeholder = "www.microsoft.com";
  const addBtn = element("button", t("Add inbound"), "btn primary");
  addBtn.type = "button";
  addBtn.addEventListener("click", async () => {
    try {
      inboundState = await obPost("/api/inbounds", {
        name: nameIn.value.trim(), protocol: protoSel.value,
        port: Number(portIn.value), sni: sniIn.value.trim(),
      });
      renderInbounds();
      toast(t("Inbound added — test its link from a client."));
    } catch (e) { toast(e.message, true); }
  });
  form.append(obField(t("Name"), nameIn), obField(t("Protocol"), protoSel),
    obField(t("Port"), portIn), obField(t("SNI / dest"), sniIn), addBtn);
  box.append(form);
  slot.replaceChildren(box, cloudflaredCard());
}

// --- Cloudflare Tunnel reverse proxy for a WS inbound ---
let cloudflaredState = null;
function cloudflaredCard() {
  const box = element("section", "", "card");
  box.append(element("h2", t("Cloudflare Tunnel")));
  box.append(element("p", t(
    "Expose a WS inbound through Cloudflare's edge: clients connect to the tunnel hostname on 443 "
    + "instead of this server's IP — useful when the direct path is throttled or blocked. "
    + "Quick mode needs no account but the *.trycloudflare.com hostname changes on every restart. "
    + "Token mode uses your own hostname: create the tunnel in the Cloudflare dashboard, paste its token, "
    + "and point the dashboard ingress at https://localhost:<target port> with 'No TLS Verify' on. "
    + "While the tunnel runs, subscriptions gain '· CF' variants of the target WS configs."),
    "hint"));
  const status = element("p", t("Status: —"), "hint");
  const form = element("div", "", "form-grid");
  const modeSel = element("select");
  [["quick", "Quick (no account)"], ["token", "Token (own hostname)"]].forEach(([v, label]) => {
    const opt = element("option", t(label)); opt.value = v; modeSel.append(opt);
  });
  const tokenIn = element("input"); tokenIn.type = "password";
  tokenIn.placeholder = t("Tunnel token (token mode)");
  const hostIn = element("input");
  hostIn.placeholder = "cf.example.com";
  const targetSel = element("select");
  const apply = (st) => {
    cloudflaredState = st;
    modeSel.value = st.mode || "quick";
    hostIn.value = st.mode === "token" ? (st.hostname || "") : hostIn.value;
    tokenIn.placeholder = st.has_token
      ? t("Token saved — leave blank to keep") : t("Tunnel token (token mode)");
    targetSel.replaceChildren();
    (st.ws_inbounds || []).forEach((w) => {
      const opt = element("option", `${w.name} (${w.protocol}:${w.port})`);
      opt.value = String(w.port); targetSel.append(opt);
    });
    if (st.target_port) targetSel.value = String(st.target_port);
    status.textContent = tf("Status: {0}{1}{2}",
      st.running ? t("running") : (st.enabled ? t("enabled, not running") : t("off")),
      st.url ? " · " + st.url : "",
      st.version ? " · " + st.version : "");
  };
  const payload = (action) => ({
    action, mode: modeSel.value,
    token: tokenIn.value.trim(), hostname: hostIn.value.trim(),
    target_port: Number(targetSel.value || 0),
  });
  const mkBtn = (label, action, cls) => {
    const b = element("button", t(label), "btn " + (cls || "small ghost"));
    b.type = "button";
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        apply(await obPost("/api/cloudflared", payload(action)));
        tokenIn.value = "";
        toast(tf("Cloudflare Tunnel: {0}", action));
        if (action === "enable" || action === "restart") {
          setTimeout(() => request("/api/cloudflared").then(apply, () => {}), 4000);
        }
      } catch (e) { toast(e.message, true); }
      b.disabled = false;
    });
    return b;
  };
  const copyBtn = element("button", t("Copy URL"), "btn small ghost");
  copyBtn.type = "button";
  copyBtn.addEventListener("click", () => {
    const url = cloudflaredState && cloudflaredState.url;
    if (url && navigator.clipboard) navigator.clipboard.writeText(url);
    toast(url || t("No tunnel URL yet"), !url);
  });
  form.append(obField(t("Mode"), modeSel), obField(t("Token"), tokenIn),
    obField(t("Hostname"), hostIn), obField(t("Target WS inbound"), targetSel));
  const actions = element("div", "", "row-actions");
  actions.append(mkBtn("Save + Enable", "enable", "primary"),
    mkBtn("Disable", "disable"), mkBtn("Restart", "restart"), copyBtn);
  box.append(status, form, actions);
  request("/api/cloudflared").then(apply, (e) => {
    status.textContent = tf("Status: {0}", e.message);
  });
  return box;
}

function element(tag, value, className) { const n=document.createElement(tag); n.textContent=value; if(className)n.className=className; return n; }
async function request(path){ const r=await GGSession.request(path,{cache:"no-store",timeoutMs:8000},t("Enter the panel token")); if(!r.ok)throw new Error(String(r.status)); return r.json(); }
// --- VPNGate residential exit (automatic, in-panel) ---
async function vpngatePost(path, payload) {
  const response = await GGSession.request(path, {
    method: "POST", cache: "no-store", timeoutMs: 15000,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }, t("Panel token (GAK_PANEL_TOKEN):"));
  if (!response.ok) throw new Error("vpngate request failed");
  return response.json();
}
function vpngateSection() {
  if (!dashboard || byId("vpngate")) return;
  const box = element("section", "", "card");
  box.id = "vpngate";
  const title = element("h2", t("Free residential IP (VPNGate)"));
  const hint = element("p", t("Pick a country and turn it on; the rest is automatic: a volunteer is found, connected, and only labelled “residential” once the exit IP is really confirmed residential. The volunteer may disconnect; it is replaced automatically. Not fixed."));
  const select = document.createElement("select");
  select.id = "vpngate-country";
  [["JP","Japan"],["KR","South Korea"],["CA","Canada"],["US","United States"],["DE","Germany"],["GB","United Kingdom"],["FR","France"],["NL","Netherlands"],["TH","Thailand"],["VN","Vietnam"]].forEach(([code, name]) => {
    const o = element("option", t(name)); o.value = code; select.append(o);
  });
  const on = element("button", t("Enable automatically with one click")); on.type = "button";
  const off = element("button", t("Turn off")); off.type = "button";
  const status = element("p", t("Status: —")); status.id = "vpngate-status";
  const risks = element("p", t("⚠️ Security risk: the volunteer sees traffic destinations, metadata and unencrypted content and may be malicious; do not use for sensitive work (banking, main account, passwords). Note: routing user configs into this tunnel and the Kill Switch are not yet implemented or proven; for now only connection and exit verification happen, so do not rely on it for sensitive traffic."));
  const star = element("p", "");
  const link = element("a", t("⭐ If Grandgetta helped you, star it on GitHub"));
  link.href = "https://github.com/tastk90/grandgetta";
  link.target = "_blank"; link.rel = "noopener";
  star.append(link);
  const show = (data) => {
    const v = data?.vpngate || {};
    status.textContent = v.connecting ? t("Status: connecting and verifying…")
      : v.last_error ? tf("Status: error — {0}", v.last_error)
      : v.running ? tf("Status: connected — exit {0} ({1}) {2}", v.exit_ip || "—", v.isp || "—",
          t(v.residential ? "· verified residential ✅" : "· residential not verified"))
      : t("Status: off");
  };
  const poll = () => request("/api/vpngate").then(show, () => {});
  on.addEventListener("click", () => vpngatePost("/api/vpngate/enable", { country: select.value }).then(show, poll));
  off.addEventListener("click", () => vpngatePost("/api/vpngate/disable").then(show, poll));
  box.append(title, hint, select, on, off, status, risks, star);
  document.getElementById("vpngate-slot")?.replaceChildren(box);
  poll();
  window.__ggVpngateTimer = setInterval(() => { if (!document.hidden) poll(); }, 10000);
}
vpngateSection();

// --- Owner ads (monetization): admin settings ---
function adsSection() {
  if (!dashboard || byId("gg-note-admin")) return;
  const box = element("section", "", "card");
  box.id = "gg-note-admin";
  const title = element("h2", t("GrandSponsor — sponsor and monetization"));
  const hint = element("p", t("Put your own ad here; off by default. Wherever you turn it on it is shown with an “Ad” or “Sponsor” label and the user can close it. Stats are only total views and clicks, with no user tracking."), "hint");
  const field = (label, input, wide) => {
    const wrap = element("label", "", "f" + (wide ? " full" : ""));
    wrap.append(element("span", label), input);
    return wrap;
  };
  const text = document.createElement("input"); text.id = "ad-text"; text.maxLength = 280;
  text.placeholder = t("e.g. Buy a high-speed subscription — right now");
  const link = document.createElement("input"); link.id = "ad-link"; link.dir = "ltr";
  link.placeholder = "https://example.com/buy";
  const image = document.createElement("input"); image.id = "ad-image"; image.dir = "ltr";
  image.placeholder = t("https://…/banner.png (optional)");
  const template = document.createElement("input"); template.id = "ad-template"; template.dir = "ltr";
  template.placeholder = "{name} | {text}";
  const label = document.createElement("select"); label.id = "ad-label";
  [["تبلیغ", "Ad"], ["اسپانسر", "Sponsor"]].forEach(([v, n]) => {
    const o = element("option", t(n)); o.value = v; label.append(o);
  });
  const starts = document.createElement("input"); starts.type = "datetime-local"; starts.id = "ad-starts";
  const ends = document.createElement("input"); ends.type = "datetime-local"; ends.id = "ad-ends";
  const sponsors = document.createElement("textarea"); sponsors.id = "note-sponsors"; sponsors.rows = 4;
  sponsors.placeholder = t("One sponsor per line: name | text | https link | https image (max 10, rotating)");
  const rotateH = document.createElement("input"); rotateH.type = "number"; rotateH.min = "1"; rotateH.max = "24"; rotateH.value = "1";
  const freeGb = document.createElement("input"); freeGb.type = "number"; freeGb.min = "0"; freeGb.placeholder = faNum(100);
  const freeDays = document.createElement("input"); freeDays.type = "number"; freeDays.min = "0"; freeDays.placeholder = faNum(30);
  const donateEnabled = document.createElement("input"); donateEnabled.type = "checkbox"; donateEnabled.id = "note-donate-enabled";
  const donateLink = document.createElement("input"); donateLink.id = "note-donate-link"; donateLink.dir = "ltr";
  donateLink.placeholder = "https://example.com/support";
  const donateText = document.createElement("input"); donateText.id = "note-donate-text"; donateText.maxLength = 120;
  donateText.placeholder = t("Support free internet");
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "ad-enabled";
  const imageExternal = document.createElement("input");
  imageExternal.type = "checkbox"; imageExternal.id = "ad-image-external";
  const switchRow = element("div", "", "set-row");
  const switchTx = element("div", "", "tx");
  switchTx.append(element("b", t("Ad is on")),
    element("span", t("Off means no ad is shown anywhere.")));
  const switchLabel = element("label", "", "switch");
  switchLabel.append(enabled, element("i", ""));
  switchRow.append(switchTx, switchLabel);
  const places = {};
  const placeRow = element("div", "", "checks");
  [["sub", "Subscription page"], ["panel", "Panel"], ["login", "Login"],
   ["config_name", "Config names"], ["sub_title", "Subscription title"]].forEach(([key, name]) => {
    const c = document.createElement("input"); c.type = "checkbox"; c.id = "ad-place-" + key;
    places[key] = c;
    const l = element("label", "", "check-chip");
    l.append(c, element("span", t(name)));
    placeRow.append(l);
  });
  const stats = element("div", "", "stats-row"); stats.id = "ad-stats";
  const statCard = (value, name) => {
    const d = element("div", "", "stat");
    d.append(element("div", name, "lbl"), element("div", value, "val"));
    return d;
  };
  const live = element("span", "—", "pill");
  const save = element("button", t("Save ad"), "btn"); save.type = "button";
  const msg = element("span", "", "mut");
  const actions = element("div", "", "row");
  actions.append(save, live, msg);
  // Live preview: exactly the banner users will see.
  const preview = element("div", "", "note-preview");
  const previewBanner = element("aside", "", "gg-note");
  const previewLabel = element("span", t("Ad"), "pill gg-note-label");
  const previewBody = element("div", "", "gg-note-body");
  const previewText = element("div", t("Your ad text will appear here"), "gg-note-text");
  const previewCta = element("span", t("View"), "gg-note-cta");
  const previewCol = element("div", "", "gg-note-col");
  previewCol.append(previewLabel, previewText);
  previewBody.append(previewCol, previewCta);
  const previewSupport = element("div", "", "gg-note-support");
  const previewSupportTx = element("span", t("This free VPN stays alive with user support."));
  const previewSupportCta = element("span", t("Support free internet"), "gg-note-support-cta");
  previewSupport.append(previewSupportTx, previewSupportCta);
  previewBanner.append(previewBody, previewSupport);
  preview.append(element("span", t("Live preview"), "lbl"), previewBanner);
  const paintPreview = () => {
    previewLabel.textContent = t(label.value === "اسپانسر" ? "Sponsor" : "Ad");
    previewText.textContent = text.value || t("Your ad text will appear here");
    previewBanner.style.opacity = enabled.checked || donateEnabled.checked ? "1" : ".45";
    previewSupport.style.display = donateEnabled.checked ? "" : "none";
    previewSupportCta.textContent = donateText.value || t("Support free internet");
  };
  [text, label, enabled, donateEnabled, donateText].forEach((n) => n.addEventListener("input", paintPreview));
  const toLocal = (unix) => unix ? new Date(unix * 1000).toISOString().slice(0, 16) : "";
  const show = (data) => {
    const ad = data?.ad || {};
    enabled.checked = !!ad.enabled;
    text.value = ad.text || ""; link.value = ad.link || ""; image.value = ad.image || "";
    imageExternal.checked = !!ad.image_external;
    template.value = ad.name_template || "{name} | {text}";
    label.value = ad.label || "تبلیغ";
    starts.value = toLocal(ad.starts_unix); ends.value = toLocal(ad.ends_unix);
    Object.keys(places).forEach((k) => { places[k].checked = !!ad.places?.[k]; });
    sponsors.value = (ad.sponsors || []).map((sp) =>
      [sp.name, sp.text, sp.link, sp.image].filter(Boolean).join(" | ")).join("\n");
    rotateH.value = Math.max(1, Math.round((ad.rotate_seconds || 3600) / 3600));
    freeGb.value = ad.free_quota_gb || ""; freeDays.value = ad.free_days || "";
    donateEnabled.checked = !!ad.donate_enabled;
    donateLink.value = ad.donate_link || ""; donateText.value = ad.donate_text || "";
    stats.replaceChildren(
      statCard(number.format(ad.views || 0), t("Views")),
      statCard(number.format(ad.clicks || 0), t("Clicks")),
      statCard(number.format(ad.reports || 0), t("Ad reports")));
    live.className = "pill" + (data?.live_now ? " ok" : "");
    live.textContent = t(data?.live_now ? "Live now" : "Not shown now");
    paintPreview();
  };
  request("/api/note/admin").then(show, () => paintPreview());
  save.addEventListener("click", async () => {
    const payload = {
      enabled: enabled.checked, text: text.value, link: link.value, image: image.value,
      image_external: imageExternal.checked,
      name_template: template.value, label: label.value,
      places: Object.fromEntries(Object.entries(places).map(([k, c]) => [k, c.checked])),
      sponsors: sponsors.value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
        const [name, text2, link2, image2] = l.split("|").map((x) => (x || "").trim());
        return { name, text: text2 || "", link: link2 || "", image: image2 || "" };
      }),
      rotate_seconds: Math.min(24, Math.max(1, Number(rotateH.value) || 1)) * 3600,
      free_quota_gb: Number(freeGb.value) || 0,
      free_days: Number(freeDays.value) || 0,
      donate_enabled: donateEnabled.checked,
      donate_link: donateLink.value, donate_text: donateText.value,
      starts_unix: starts.value ? Math.floor(new Date(starts.value).getTime() / 1000) : 0,
      ends_unix: ends.value ? Math.floor(new Date(ends.value).getTime() / 1000) : 0,
    };
    try {
      const response = await GGSession.request("/api/note/admin", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }, t("Panel token (GAK_PANEL_TOKEN):"));
      if (!response.ok) throw new Error("save failed");
      msg.textContent = t("Saved ✅");
      request("/api/note/admin").then(show, () => {});
    } catch { msg.textContent = t("Error: check the text and https links (including the support link)"); }
  });
  const grid = element("div", "", "form-grid");
  grid.append(field(t("Ad text"), text, true), field(t("Link"), link), field(t("Image (optional)"), image),
    field(t("Label"), label), field(t("Config name template — {name} and {text}"), template),
    field(t("Start (optional)"), starts), field(t("End (optional)"), ends),
    field(t("Rotating local sponsors — one per line: name | text | link"), sponsors, true),
    field(t("Sponsor rotation (hours)"), rotateH),
    field(t("Sponsored free subscription — volume GB (0 = off)"), freeGb),
    field(t("Free subscription — days"), freeDays),
    field(t("Support/donate link next to the free subscription — https only"), donateLink),
    field(t("Support button text (optional)"), donateText));
  const donateRow = element("label", "", "check-chip");
  donateRow.append(donateEnabled, element("span", t("Show the support link on the subscription page (even without a sponsor)")));
  // Revenue simulator (hypothetical numbers, not market rates).
  const sim = element("div", "", "form-grid");
  const simIn = {};
  [["users", "Active users", 1000], ["server_cost", "Monthly server cost ($)", 20],
   ["sponsors", "Number of sponsors", 3], ["pay_each", "Payment per sponsor ($)", 5]
  ].forEach(([k, name, v]) => {
    const i = document.createElement("input"); i.type = "number"; i.min = "0"; i.value = v;
    simIn[k] = i; sim.append(field(t(name), i));
  });
  const simOut = element("p", t("Sponsor revenue simulator — the numbers are hypothetical, not real market rates."), "hint");
  const simBtn = element("button", t("Calculate simulator"), "btn"); simBtn.type = "button";
  simBtn.addEventListener("click", async () => {
    try {
      const r = await GGSession.request("/api/note/simulate", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(
          Object.entries(simIn).map(([k, i]) => [k, Number(i.value) || 0]))),
      }, t("Panel token (GAK_PANEL_TOKEN):"));
      const d = await r.json();
      simOut.textContent = r.ok
        ? tf("Monthly revenue ${0} · surplus ${1} · cost coverage {2}{3} · per thousand users ${4} (hypothetical)",
            d.revenue, d.surplus, Math.round(d.coverage_pct), pctSign(), d.per_1000_users.toFixed(2))
        : t("Simulator error");
    } catch { simOut.textContent = t("Simulator error"); }
  });
  box.append(title, hint, switchRow, grid, donateRow,
    (() => { const l = element("label", "", "check-chip");
      l.append(imageExternal, element("span",
        t("Load the image directly from an external server (optional — off by default)"))); return l; })(),
    element("p", t("⚠️ Image privacy: by default the sponsor image is hosted and cached on this server and visitors download it only from this domain; the external image host does not see the visitor's IP. Only if you turn the option above on yourself does the user's browser fetch the image directly from the external server, and that host sees the visitor's IP."), "hint"),
    element("p", t("Where should it be shown?"), "lbl"), placeRow,
    stats, actions, preview,
    element("p", t("Revenue simulator"), "lbl"), sim, simBtn, simOut);
  document.getElementById("ads-slot")?.replaceChildren(box);
}
adsSection();
// --- Proxy outbound (SOCKS5 / HTTP, automatic test) ---
function proxySection() {
  if (!dashboard || byId("proxy")) return;
  const box = element("section", "", "card");
  box.id = "proxy";
  const title = element("h2", t("Outbound proxy (SOCKS5 / HTTP)"));
  const hint = element("p", t("Paste the proxy; the panel itself runs a real traffic test and only labels it “residential” once the exit is really confirmed residential. For a fixed IP get a Static ISP or Sticky proxy, not rotating."));
  const input = document.createElement("input");
  input.id = "proxy-input"; input.type = "password";
  input.placeholder = "socks5://user:pass@host:port";
  input.autocomplete = "off"; input.dir = "ltr";
  const country = document.createElement("input");
  country.id = "proxy-country"; country.placeholder = t("Expected country (optional, e.g. JP)");
  country.maxLength = 2; country.dir = "ltr";
  const adLabel = document.createElement("select");
  adLabel.id = "proxy-ad-label";
  [["تبلیغ", "Ad label: Ad"], ["اسپانسر", "Ad label: Sponsor"], ["", "No ad label"]].forEach(([value, name]) => {
    const o = element("option", t(name)); o.value = value; adLabel.append(o);
  });
  const on = element("button", t("Test and enable automatically")); on.type = "button";
  const test = element("button", t("Test again")); test.type = "button";
  const off = element("button", t("Turn off")); off.type = "button";
  const remove = element("button", t("Remove proxy")); remove.type = "button";
  const status = element("p", t("Status: —")); status.id = "proxy-status";
  const risks = element("p", t("⚠️ Security risk: the proxy owner sees traffic destinations, metadata and unencrypted content; a stranger's free proxy can eavesdrop and is forbidden for banking and main accounts. The panel does not take proxies from free lists itself; it only tests the proxy you pasted. If the test fails, the exit turns off automatically. In sandbox mode this proxy really becomes the sing-box exit (fail-closed); outside sandbox it is only an outbound template. Ads are also shown in the config name, subscription and panel with your chosen label (“Ad” or “Sponsor”)."));
  const star = element("p", "");
  const link = element("a", t("⭐ If Grandgetta helped you, star it on GitHub"));
  link.href = "https://github.com/tastk90/grandgetta";
  link.target = "_blank"; link.rel = "noopener";
  star.append(link);
  const show = (data) => {
    const v = data?.proxy || {};
    if (v.ad_label !== undefined) adLabel.value = v.ad_label || "";
    status.textContent = v.last_error && !v.enabled ? tf("Status: error — {0}", v.last_error)
      : v.enabled ? tf("Status: active — exit {0} ({1}) {2}", v.exit_ip || "—", v.isp || "—",
          t(v.residential ? "· verified residential ✅" : "· residential not verified"))
      : v.host ? t("Status: saved but off")
      : t("Status: no proxy configured");
  };
  const poll = () => request("/api/proxy").then(show, () => {});
  on.addEventListener("click", () => vpngatePost("/api/proxy/enable", {
    proxy: input.value, country: country.value.trim(), ad_label: adLabel.value,
  }).then((d) => { input.value = ""; show(d); }, poll));
  test.addEventListener("click", () => vpngatePost("/api/proxy/test").then(show, poll));
  off.addEventListener("click", () => vpngatePost("/api/proxy/disable").then(show, poll));
  remove.addEventListener("click", () => vpngatePost("/api/proxy/remove").then(show, poll));
  box.append(title, hint, input, country, adLabel, on, test, off, remove, status, risks, star);
  document.getElementById("proxy-slot")?.replaceChildren(box);
  poll();
}
proxySection();

// --- GrandBridge: standard upstream exits (Firefox/Tor/WARP/SSH/
// VPNGate/WebRTC/HTTP/SOCKS5), ultra-light, OFF by default ---
function bridgeSection() {
  if (!dashboard || byId("bridge")) return;
  const box = element("section", "", "card");
  box.id = "bridge";
  const title = element("h2", t("Upstream exits (GrandBridge)"));
  const hint = element("p", t("Every connection source becomes a “standard exit”: Firefox VPN, Tor, WARP, SSH, VPNGate, WebRTC, HTTP or SOCKS5. Give each user group its own exit; the choice stays fixed per user. Real limits: Firefox is TCP and web ports only (80/443/8080/8443) with no UDP, and Tor has no UDP either; DNS is resolved only via the upstream and if the exit is unhealthy the route is blocked and never goes direct. Off by default, and while off it uses no extra RAM or CPU. In sandbox mode the active exit really is routed through sing-box; Psiphon needs a separate binary and WARP/Firefox work with a WireGuard config or automatic WARP registration."));
  const mk = (label, input) => { const w = element("div", "", "field");
    w.append(element("label", label), input); return w; };
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "bridge-enabled";
  const allowDirect = document.createElement("input"); allowDirect.type = "checkbox"; allowDirect.id = "bridge-allow-direct";
  const kind = document.createElement("select"); kind.id = "bridge-kind";
  [["firefox", "Firefox VPN (web only, no UDP)"], ["tor", "Tor (no UDP)"],
   ["warp", "WARP"], ["ssh", "SSH (no UDP)"], ["vpngate", "VPNGate"],
   ["webrtc", "WebRTC (experimental)"], ["http", "HTTP Proxy"], ["socks5", "SOCKS5"],
   ["psiphon", "Psiphon (separate binary, no UDP)"]]
    .forEach(([v, n]) => { const o = element("option", t(n)); o.value = v; kind.append(o); });
  const label = document.createElement("input"); label.id = "bridge-label";
  label.placeholder = t("Exit name, e.g. firefox-de");
  const host = document.createElement("input"); host.id = "bridge-host";
  host.placeholder = "127.0.0.1"; host.dir = "ltr";
  const num = (id, val) => { const i = document.createElement("input");
    i.type = "number"; i.id = id; i.value = val; i.min = "0"; return i; };
  const port = num("bridge-port", 1080);
  const group = num("bridge-group", 0);
  const quota = num("bridge-quota", 50000);
  const wg = document.createElement("textarea"); wg.id = "bridge-wg";
  wg.placeholder = t("Paste the whole WireGuard .conf for WARP/Firefox (optional) — keys are 44-char base64 ending in =");
  wg.dir = "ltr"; wg.rows = 4; wg.autocomplete = "off";
  const status = element("p", t("Status: —")); status.id = "bridge-status";
  const btn = (text, fn) => { const b = element("button", text, "btn"); b.type = "button";
    b.addEventListener("click", () => fn().then(show, poll)); return b; };
  const save = btn(t("Save module"), () => vpngatePost("/api/bridge/admin", {
    enabled: enabled.checked, allow_direct: allowDirect.checked,
  }));
  const add = btn(t("Add and test exit"), () => vpngatePost("/api/bridge/exit", {
    kind: kind.value, label: label.value.trim(), host: host.value.trim(),
    port: Number(port.value), group: Number(group.value),
    quota_mb: Number(quota.value), wg_config: wg.value.trim(),
  }).then((d) => { wg.value = ""; return d; }));
  const activate = btn(t("Activate exit"), () => vpngatePost("/api/bridge/activate", {
    label: label.value.trim(),
  }));
  const deactivate = btn(t("Deactivate active exit"), () =>
    vpngatePost("/api/bridge/deactivate", {}));
  const exitTest = btn(t("Test real exit"), () => vpngatePost("/api/bridge/test", {
    label: label.value.trim(),
  }));
  const warpReg = btn(t("Register WARP automatically"), () => vpngatePost("/api/bridge/warp-register", {
    label: label.value.trim() || "warp",
  }));
  const probe = btn(t("Health-test all"), () => vpngatePost("/api/bridge/probe", {}));
  const show = (data) => {
    const v = data?.bridge || data;
    if (!v || typeof v !== "object" || !("exits" in v)) { poll(); return; }
    enabled.checked = !!v.enabled;
    allowDirect.checked = !!v.allow_direct;
    const rows = (v.exits || []).map((e) =>
      `${e.label} (${e.kind})${v.active_label === e.label ? t(" ●active") : ""} ${tf("group {0}", faNum(e.group))} — ${t(e.healthy ? "healthy ✅" : "unhealthy ❌")}${e.exit_ip ? tf(" · exit {0} ({1})", e.exit_ip, e.exit_country || "—") : ""}${e.last_error ? " · " + e.last_error : ""}`);
    status.textContent = tf("Status: {0} — {1} healthy exits of {2}",
        t(v.enabled ? "on" : "off"), faNum(v.healthy_count), faNum((v.exits || []).length))
      + (rows.length ? " · " + rows.join(" | ") : t(" · no exits yet"));
  };
  const poll = () => request("/api/bridge").then(show, () => {});
  const grid = element("div", "", "form-grid");
  grid.append(mk(t("On"), enabled), mk(t("Allow direct on error (dangerous)"), allowDirect),
    mk(t("Source type"), kind), mk(t("Exit name"), label), mk(t("Adapter host"), host),
    mk(t("Port"), port), mk(t("Group (0 = all)"), group), mk(t("Quota (MB)"), quota),
    mk(t("WireGuard (WARP/Firefox)"), wg));
  const actions = element("div", "", "row");
  actions.append(save, add, probe, activate, deactivate, exitTest, warpReg);
  box.append(title, hint, grid, actions, status);
  document.getElementById("proxy-slot")?.append(box);
  poll();
}
bridgeSection();

// --- Charts & stats (real API data only) ---
function chartsSection() {
  if (!dashboard || byId("charts")) return;
  const box = element("section", "", "card");
  box.id = "charts";
  box.append(element("h2", t("Charts and stats")));
  const stats = element("p", t("Stats: —")); stats.id = "chart-stats";
  const bars = element("div", ""); bars.id = "chart-bars";
  const note = element("p", t("The chart is drawn from real user usage and live configs; it is not fake data. The VPNGate residential IP and outbound proxy are enabled with one click in the sections below in this panel."));
  box.append(stats, bars, note);
  dashboard.append(box);
  const bar = (label, value, max, suffix) => {
    const row = element("div", "");
    row.style.cssText = "display:grid;grid-template-columns:110px 1fr 90px;gap:10px;align-items:center;margin:6px 0;font-size:13px";
    const track = element("div", "");
    track.dir="ltr"; track.style.cssText = "background:var(--line,#dde5dc);border-radius:99px;height:12px;overflow:hidden";
    const fill = element("div", "");
    fill.style.cssText = "height:100%;border-radius:99px;background:#173F3B;width:" +
      (value > 0 && max > 0 ? Math.max(2, Math.min(100, value / max * 100)) : 0) + "%";
    track.append(fill);
    row.append(element("span", label), track,
      element("span", number.format(value) + suffix));
    return row;
  };
  // Reuse the users/configs loadAll() already fetched: no extra
  // /api/users request (and no full sort) every 30s, however many
  // users exist. Redraw only when the section is on screen.
  const draw = () => {
    try {
      const users = state.users || [], configs = state.configs || [];
      const usedGb = users.reduce((a, x) => a + (x.used_bytes || 0), 0) / 1073741824;
      const countries = new Set(configs.map((x) => x.country)).size;
      stats.textContent = tf("Users: {0} · total usage: {1} GB · configs: {2} · countries: {3}", number.format(u.total ?? users.length), number.format(usedGb), number.format(configs.length), number.format(countries));
      bars.replaceChildren();
      const top = topUsers(users, 8, (x) => x.used_bytes || 0);
      const max = Math.max(0, ...top.map((x) => (x.used_bytes || 0) / 1073741824));
      if (top.length) {
        bars.append(element("h3", t("User usage (GB)")));
        top.forEach((x) => bars.append(bar(x.name, (x.used_bytes || 0) / 1073741824, max, " GB")));
      }
      const byProto = {};
      configs.forEach((x) => { const k = (x.protocol || "?").toUpperCase(); byProto[k] = (byProto[k] || 0) + 1; });
      const pmax = Math.max(0, ...Object.values(byProto));
      if (pmax) {
        bars.append(element("h3", t("Configs by protocol")));
        Object.entries(byProto).forEach(([k, v]) => bars.append(bar(k, v, pmax, "")));
      }
      if (!top.length && !pmax) bars.append(element("p", t("No data for a chart yet.")));
    } catch { stats.textContent = t("Stats unavailable"); }
  };
  draw();
  window.__ggChartsTimer = setInterval(() => {
    if (document.hidden) return;
    const r = box.getBoundingClientRect();
    if (r.bottom > 0 && r.top < innerHeight) draw();
  }, 30000);
}
chartsSection();

// --- GrandRescue: mutual-consent backup server, default off ---
function rescueSection() {
  if (!dashboard || byId("rescue-admin")) return;
  const box = element("section", "", "card");
  box.id = "rescue-admin";
  const title = element("h2", t("Subscription rescue (GrandRescue)"));
  const hint = element("p", t("Off by default. Both admins must turn it on and pair with a one-time invite code. The main server only sends the token hash and volume/expiry (not the raw token, not config keys); the backup provides its own config and the backup admin sets the user/volume/day caps. Either side can revoke at any moment."));
  const mk = (label, input) => { const w = element("div", "", "field");
    w.append(element("label", label), input); return w; };
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "rescue-enabled";
  const role = document.createElement("select"); role.id = "rescue-role";
  [["backup", "Backup (rescues)"], ["primary", "Primary (is rescued)"]].forEach(([v, n]) => {
    const o = element("option", t(n)); o.value = v; role.append(o);
  });
  const peerUrl = document.createElement("input"); peerUrl.id = "rescue-peer-url";
  peerUrl.placeholder = "https://panel.example.com"; peerUrl.dir = "ltr";
  const peerName = document.createElement("input"); peerName.id = "rescue-peer-name";
  peerName.placeholder = t("Peer server name");
  const num = (id, val) => { const i = document.createElement("input");
    i.type = "number"; i.id = id; i.value = val; i.min = "0"; return i; };
  const maxUsers = num("rescue-max-users", 100);
  const rescueGb = num("rescue-gb", 10);
  const rescueDays = num("rescue-days", 7);
  const threshold = num("rescue-threshold", 3);
  const inviteCode = document.createElement("input"); inviteCode.id = "rescue-invite-code";
  inviteCode.placeholder = t("Peer admin's invite code"); inviteCode.dir = "ltr";
  const status = element("p", t("Status: —")); status.id = "rescue-status";
  const btn = (label, fn) => { const b = element("button", label, "btn"); b.type = "button";
    b.addEventListener("click", () => fn().then(show, poll)); return b; };
  const save = btn(t("Save"), () => vpngatePost("/api/rescue/admin", {
    enabled: enabled.checked, role: role.value,
    peer_url: peerUrl.value.trim(), peer_name: peerName.value.trim(),
    max_rescued_users: Number(maxUsers.value), rescue_gb: Number(rescueGb.value),
    rescue_days: Number(rescueDays.value), fail_threshold: Number(threshold.value),
  }));
  const invite = btn(t("Create invite code"), async () => {
    const r = await vpngatePost("/api/rescue/invite", {});
    inviteCode.value = r.invite_code || "";
    status.textContent = tf("Invite code (only this once, 15 minutes): {0}", r.invite_code || "—");
    return r;
  });
  const accept = btn(t("Accept invite and pair"), () => vpngatePost("/api/rescue/accept", {
    peer_url: peerUrl.value.trim(), invite_code: inviteCode.value.trim(),
  }));
  const sync = btn(t("Send snapshot now"), () => vpngatePost("/api/rescue/sync-now", {}));
  const check = btn(t("Check main server health"), () => vpngatePost("/api/rescue/check-now", {}));
  const drill = btn(t("Drill: simulate a crash"), () => vpngatePost("/api/rescue/simulate", { down: true }));
  const drillOff = btn(t("End drill"), () => vpngatePost("/api/rescue/simulate", { down: false }));
  const revoke = btn(t("Revoke completely (immediate)"), () => vpngatePost("/api/rescue/revoke", {}));
  const show = (st) => {
    if (!st || typeof st !== "object" || !("enabled" in st)) { poll(); return; }
    enabled.checked = !!st.enabled; role.value = st.role || "backup";
    if (document.activeElement !== peerUrl) peerUrl.value = st.peer_url || "";
    if (document.activeElement !== peerName) peerName.value = st.peer_name || "";
    maxUsers.value = st.max_rescued_users ?? 100;
    rescueGb.value = st.rescue_gb ?? 10;
    rescueDays.value = st.rescue_days ?? 7;
    threshold.value = st.fail_threshold ?? 3;
    status.textContent = t("Status: ") + (!st.enabled ? t("off")
      : !st.paired ? t("on, not paired yet")
      : st.rescue_active ? tf("Rescue is active{0} — {1} rescued users",
          st.drill ? t(" (drill)") : "", faNum(st.rescued_users))
      : tf("Paired with {0} — {1} users in snapshot, consecutive failures: {2}",
          st.peer_name || t("peer server"), faNum(st.rescued_users), faNum(st.consecutive_failures)))
      + (st.last_error ? tf(" · last error: {0}", st.last_error) : "");
  };
  const poll = () => request("/api/rescue/admin").then(show, () => {});
  const grid = element("div", "", "form-grid");
  grid.append(mk(t("On"), enabled), mk(t("Role"), role),
    mk(t("Peer server address"), peerUrl), mk(t("Peer server name"), peerName),
    mk(t("Rescued user cap"), maxUsers),
    mk(t("Rescue volume per user (GB)"), rescueGb), mk(t("Rescue days"), rescueDays),
    mk(t("Consecutive failures before activation"), threshold), mk(t("Invite code"), inviteCode));
  const actions = element("div", "", "row");
  actions.append(save, invite, accept, sync, check, drill, drillOff, revoke);
  box.append(title, hint, grid, actions, status);
  document.getElementById("rescue-slot")?.replaceChildren(box);
  poll();
}
rescueSection();

/* Rebuild the imperative module sections in the new language.
   Their poll timers are cleared first so switching back and forth
   does not stack intervals; unsaved module form input is dropped. */
function rebuildModuleSections() {
  clearInterval(window.__ggVpngateTimer);
  clearInterval(window.__ggChartsTimer);
  ["vpngate", "gg-note-admin", "proxy", "bridge", "charts", "rescue-admin", "outbounds-box", "sub-settings-box", "logs-box"]
    .forEach((id) => byId(id)?.remove());
  vpngateSection(); adsSection(); proxySection();
  bridgeSection(); chartsSection(); rescueSection();
  outboundsSection(); subSettingsSection(); logsSection();
}

/* ================= outbounds / sub settings / logs ================= */
let obState = { outbounds: [], active_id: "direct" };
let obImportReport = "";
const OB_TYPES = [
  ["direct", "Direct"], ["socks", "SOCKS5"], ["http", "HTTP"],
  ["warp", "WARP (WireGuard)"], ["tor", "Tor"], ["psiphon", "Psiphon"],
  ["firefox", "Firefox VPN"], ["wireguard", "WireGuard"],
  ["vless", "VLESS"], ["vmess", "VMess"], ["trojan", "Trojan"],
  ["shadowsocks", "Shadowsocks"], ["hysteria2", "Hysteria2"],
  ["tuic", "TUIC"], ["anytls", "AnyTLS"],
];
const OB_LINKABLE = ["socks", "http", "wireguard", "vless", "vmess",
  "trojan", "shadowsocks", "hysteria2", "tuic", "anytls"];
async function obPost(path, body) {
  const r = await GGSession.request(path, {
    method: "POST", cache: "no-store", timeoutMs: 180000,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  }, t("Enter the panel token"));
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || tf("Request failed ({0})", r.status));
  return data;
}
async function loadOutbounds() {
  try {
    obState = await request("/api/outbounds");
    renderOutbounds();
  } catch (e) { slotError(byId("outbounds-slot"), t("Loading outbounds failed."), e, loadOutbounds); toast(e.message, true); }
}
function obField(label, input) {
  const w = element("div", "", "field");
  w.append(element("label", label), input);
  return w;
}
function wgProfilesPayload(text) {
  const raw = (text || "").trim();
  if (!raw) return { wg_config: "" };
  let parts = raw.split(/^\s*-{3,}\s*$/m).map((x) => x.trim()).filter(Boolean);
  if (parts.length === 1) {
    // Also split concatenated .conf pastes at each [Interface].
    const blocks = raw.split(/(?=^\[Interface\])/m).map((x) => x.trim()).filter(Boolean);
    if (blocks.length > 1) parts = blocks;
  }
  if (parts.length === 1) return { wg_config: parts[0] };
  return { profiles: parts.map((c, i) => ({ name: "profile-" + (i + 1), wg_config: c })) };
}
function renderOutbounds() {
  const slot = byId("outbounds-slot");
  if (!slot) return;
  const box = element("section", "", "card");
  box.id = "outbounds-box";
  box.append(element("h2", t("Outbounds")));
  const traffic = element("p", "", "hint"); traffic.id = "traffic-status";
  box.append(traffic);
  request("/api/traffic").then((d) => {
    traffic.textContent = tf(
      "Traffic counting: {0} · open connections {1} · unattributed ↑{2} ↓{3}",
      d.method || "", faNum(d.open_connections || 0),
      fmtBytes(d.unattributed_up || 0), fmtBytes(d.unattributed_down || 0))
      + (d.controller_reachable === false && d.last_error
          ? " · ⚠ " + d.last_error
          : (d.last_error ? " · " + d.last_error : ""));
  }, () => { traffic.textContent = ""; });

  const list = element("div", "");
  (obState.outbounds || []).forEach((o) => {
    const row = element("div", "", "switch-row");
    const info = element("div", "", "switch-text");
    const status = o.active ? t("ACTIVE") + " · " : "";
    const health = o.type === "direct" ? t("healthy")
      : o.healthy ? t("healthy") : t("unhealthy");
    const exit = o.exit_ip ? " · " + t("exit") + " " + o.exit_ip +
      (o.exit_country ? " (" + o.exit_country + ")" : "") : "";
    const err = o.last_error ? " · " + o.last_error : "";
    const addr = o.host ? " · " + o.host + ":" + o.port : "";
    const region = o.region ? " · " + o.region : "";
    const profs = (o.profile_count > 1
      ? " · " + tf("{0} profiles", faNum(o.profile_count)) : "")
      + (o.awg_profile_count > 0
        ? " · AWG" + (o.awg_profile_count > 1
            ? " ×" + faNum(o.awg_profile_count) : "") : "");
    info.append(
      element("b", o.name + " (" + o.type + ")" + (o.enabled ? "" : " — " + t("disabled"))),
      element("span", status + health + addr + region + profs + exit + err));
    const met = fmtMetrics(o);
    if (met) info.append(element("span", met));
    if ((o.type === "tor" || o.type === "psiphon") && o.sleep) {
      const sl = o.sleep;
      const parts = [t("sleep") + ": " + t(sl.state),
        sl.sleep_after_minutes
          ? tf("after {0} min idle", faNum(sl.sleep_after_minutes))
          : t("always on")];
      if (sl.state === "awake" && sl.sleeps_in_secs != null)
        parts.push(tf("sleeps in {0}", fmtUptime(sl.sleeps_in_secs)));
      if (sl.wake_count) parts.push(tf("wakes {0}", faNum(sl.wake_count)));
      info.append(element("span", parts.join(" · ")));
    }
    const actions = element("div", "", "row-actions");
    const mkBtn = (label, fn, cls) => {
      const b = element("button", label, cls || "btn btn-ghost btn-sm");
      b.type = "button";
      b.addEventListener("click", async () => {
        b.disabled = true;
        try { await fn(); await loadOutbounds(); }
        catch (e) { toast(e.message, true); await loadOutbounds(); }
        finally { b.disabled = false; }
      });
      return b;
    };
    if (!o.active) actions.append(mkBtn(t("Activate"),
      () => obPost("/api/outbounds/activate", { id: o.id })));
    actions.append(mkBtn(t("Test"), async () => {
      await obPost("/api/outbounds/test", { id: o.id });
      toast(t("Exit test passed."));
    }));
    if (OB_LINKABLE.includes(o.type)) actions.append(mkBtn(t("Copy link"), async () => {
      const d = await obPost("/api/outbounds/link", { id: o.id });
      try { await navigator.clipboard.writeText(d.link); toast(t("Share link copied.")); }
      catch (e) { prompt(t("Copy the share link:"), d.link); }
    }));
    if (o.type === "tor" || o.type === "psiphon") {
      const sleeping = o.sleep && o.sleep.state === "sleeping";
      actions.append(mkBtn(sleeping ? t("Wake now") : t("Sleep now"),
        () => obPost(sleeping ? "/api/outbounds/wake" : "/api/outbounds/sleep",
          { id: o.id })));
    }
    if (o.type === "tor") actions.append(mkBtn(t("New circuit"), async () => {
      await obPost("/api/outbounds/tor-newnym", { id: o.id });
      toast(t("Fresh Tor circuits requested. New connections use them; give it a few seconds."));
    }));
    actions.append(mkBtn(t("Edit"), async () => { fillObForm(o); }));
    actions.append(mkBtn(o.enabled ? t("Disable") : t("Enable"),
      () => obPost("/api/outbounds/toggle", { id: o.id, enabled: !o.enabled })));
    if (o.id !== "direct") actions.append(mkBtn(t("Delete"), async () => {
      if (!confirm(tf("Delete outbound “{0}”?", o.name))) return;
      await obPost("/api/outbounds/delete", { id: o.id });
    }, "btn btn-danger btn-sm"));
    row.append(info, actions);
    list.append(row);
  });
  box.append(list);

  // Add / edit form
  box.append(element("h3", t("Add / edit outbound")));
  const f = {};
  const mkInput = (id, ph, type) => {
    const i = document.createElement("input");
    i.id = id; i.placeholder = ph || ""; i.dir = "ltr";
    if (type) i.type = type;
    f[id] = i; return i;
  };
  const typeSel = document.createElement("select"); typeSel.id = "ob-type";
  OB_TYPES.forEach(([v, n]) => {
    const o = element("option", t(n)); o.value = v; typeSel.append(o);
  });
  f["ob-type"] = typeSel;
  const wg = document.createElement("textarea");
  wg.id = "ob-wg"; wg.rows = 5; wg.dir = "ltr"; wg.autocomplete = "off";
  wg.placeholder = "[Interface]\nPrivateKey = <44-char base64 key ending in =>\nAddress = ...\n[Peer]\nPublicKey = <44-char base64 key ending in =>\nEndpoint = host:port";
  f["ob-wg"] = wg;
  const grid = element("div", "", "form-grid");
  grid.append(
    obField(t("Name"), mkInput("ob-name", "e.g. 🇳🇱 WARP DE ⚡")),
    obField(t("Type"), typeSel),
    obField(t("Host"), mkInput("ob-host", "127.0.0.1")),
    obField(t("Port"), mkInput("ob-port", "1080", "number")),
    obField(t("Username"), mkInput("ob-username", "")),
    obField(t("Password"), mkInput("ob-password", "", "password")),
    obField(t("Region (Psiphon/Tor, e.g. DE; empty = any)"), mkInput("ob-region", "DE")),
    obField(t("Sleep after idle minutes (Tor/Psiphon; 0 = always on)"), mkInput("ob-sleep", "10", "number")),
    obField(t("WireGuard/AmneziaWG config(s) — paste .conf profile(s) or awg:// / wg:// link(s), multiple separated by a line with --- for fastest-ping failover"), wg),
    obField(t("VLESS UUID"), mkInput("ob-uuid", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx")),
    obField(t("VLESS security (none|tls|reality)"), mkInput("ob-security", "reality")),
    obField(t("VLESS transport (tcp|ws|grpc)"), mkInput("ob-transport", "tcp")),
    obField(t("VLESS flow (xtls-rprx-vision or empty)"), mkInput("ob-flow", "xtls-rprx-vision")),
    obField(t("VLESS SNI"), mkInput("ob-sni", "www.microsoft.com")),
    obField(t("VLESS fingerprint"), mkInput("ob-fingerprint", "chrome")),
    obField(t("VLESS reality public key"), mkInput("ob-public-key", "")),
    obField(t("VLESS reality short id"), mkInput("ob-short-id", "")),
    obField(t("VLESS ws path / grpc service name"), mkInput("ob-path", "/ws")),
    obField(t("VLESS ws Host header"), mkInput("ob-ws-host", "")),
    obField(t("Shadowsocks method"), mkInput("ob-method", "aes-256-gcm")),
    obField(t("VMess cipher"), mkInput("ob-cipher", "auto")),
    obField(t("VMess alterId"), mkInput("ob-alter-id", "0", "number")),
    obField(t("ALPN (comma-separated)"), mkInput("ob-alpn", "h2,http/1.1")),
    obField(t("Allow insecure TLS (true/false)"), mkInput("ob-allow-insecure", "false")),
    obField(t("pinSHA256 (cert fingerprint)"), mkInput("ob-pin", "")),
    obField(t("Hysteria2 obfs (salamander or empty)"), mkInput("ob-obfs", "")),
    obField(t("Hysteria2 obfs password"), mkInput("ob-obfs-password", "", "password")),
    obField(t("Hysteria2 up Mbps"), mkInput("ob-up", "0", "number")),
    obField(t("Hysteria2 down Mbps"), mkInput("ob-down", "0", "number")),
    obField(t("TUIC congestion (cubic|new_reno|bbr)"), mkInput("ob-cc", "cubic")),
    obField(t("TUIC UDP relay (native|quic)"), mkInput("ob-udp-mode", "native")),
    obField(t("TUIC disable SNI (true/false)"), mkInput("ob-disable-sni", "false")),
    obField(t("TUIC 0-RTT (true/false)"), mkInput("ob-reduce-rtt", "false")),
  );
  const hint = element("p", t(
    "Psiphon: binary downloads automatically, region selectable, tunnel health is a real SOCKS CONNECT. Tor: auto-installed via apt when missing (exit country selectable — pinning a country is the biggest Tor slowdown; empty region = fastest. Use New circuit to rotate a slow circuit). WARP: Auto-register or paste a WireGuard config — location is automatic (nearest Cloudflare PoP, not selectable); use Psiphon region / Tor country / SOCKS / HTTP for location choice. Saving a Tor/Psiphon outbound starts it; Psiphon bootstrap can take up to ~3 min. WireGuard/WARP/Firefox: paste the whole .conf file — keys must be 44-char base64 ending in '=' (only the value after 'PrivateKey =', no quotes); WireGuard needs UDP egress from the sandbox, Test proves it (handshake timeout = UDP blocked). Multiple Tor/Psiphon outbounds are allowed — one per exit country/region (Tor DE + Tor NL + Psiphon US…), each its own process with its own port; each extra instance costs RAM and bootstrap time on the sandbox. Tor/Psiphon sleep when idle (Psiphon stays awake 10 min after the last connection request, Tor 30 min default; 0 = always on): the process stops, a wake proxy holds the port, and the first request directed to it wakes it and waits for bootstrap — Psiphon wake can take up to ~3 min, so a client with a short timeout may need one retry."), "hint");
  const actions = element("div", "", "row");
  const save = element("button", t("Save outbound"), "btn btn-primary");
  save.type = "button";
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      await obPost("/api/outbounds", {
        id: f["ob-name"].dataset.editId || "",
        name: f["ob-name"].value.trim(),
        type: typeSel.value,
        host: f["ob-host"].value.trim(),
        port: Number(f["ob-port"].value) || 0,
        username: f["ob-username"].value,
        password: f["ob-password"].value,
        region: f["ob-region"].value.trim(),
        uuid: f["ob-uuid"].value.trim(),
        security: f["ob-security"].value.trim(),
        transport: f["ob-transport"].value.trim(),
        flow: f["ob-flow"].value.trim(),
        sni: f["ob-sni"].value.trim(),
        fingerprint: f["ob-fingerprint"].value.trim(),
        public_key: f["ob-public-key"].value.trim(),
        short_id: f["ob-short-id"].value.trim(),
        path: f["ob-transport"].value.trim() === "grpc" ? "" : f["ob-path"].value.trim(),
        service_name: f["ob-transport"].value.trim() === "grpc" ? f["ob-path"].value.trim() : "",
        ws_host: f["ob-ws-host"].value.trim(),
        method: f["ob-method"].value.trim(),
        cipher: f["ob-cipher"].value.trim(),
        alter_id: Number(f["ob-alter-id"].value) || 0,
        alpn: f["ob-alpn"].value.trim(),
        allow_insecure: f["ob-allow-insecure"].value.trim() === "true",
        pin_sha256: f["ob-pin"].value.trim(),
        obfs: f["ob-obfs"].value.trim(),
        obfs_password: f["ob-obfs-password"].value,
        up_mbps: Number(f["ob-up"].value) || 0,
        down_mbps: Number(f["ob-down"].value) || 0,
        congestion_control: f["ob-cc"].value.trim(),
        udp_relay_mode: f["ob-udp-mode"].value.trim(),
        disable_sni: f["ob-disable-sni"].value.trim() === "true",
        reduce_rtt: f["ob-reduce-rtt"].value.trim() === "true",
        sleep_after_minutes: f["ob-sleep"].value === "" ? undefined
          : Number(f["ob-sleep"].value),
        ...wgProfilesPayload(wg.value),
      });
      toast(t("Outbound saved."));
      f["ob-name"].dataset.editId = "";
      await loadOutbounds();
    } catch (e) { toast(e.message, true); }
    finally { save.disabled = false; }
  });
  const warpBtn = element("button", t("Auto-register WARP"), "btn");
  warpBtn.type = "button";
  warpBtn.addEventListener("click", async () => {
    warpBtn.disabled = true;
    try {
      await obPost("/api/outbounds/warp-register",
        { name: f["ob-name"].value.trim() || "WARP" });
      toast(t("WARP registered. Activate it, then Test."));
      await loadOutbounds();
    } catch (e) { toast(e.message, true); }
    finally { warpBtn.disabled = false; }
  });
  const clearBtn = element("button", t("Clear form"), "btn btn-ghost");
  clearBtn.type = "button";
  clearBtn.addEventListener("click", () => loadOutbounds());
  actions.append(save, warpBtn, clearBtn);
  box.append(grid, hint, actions);
  // Share-link / config import (append-only, per-item report).
  box.append(element("h3", t("Import share links / config")));
  box.append(element("p", t(
    "Paste share links (vless/vmess/trojan/ss/socks/http/hysteria2/tuic/anytls/wg/awg, one per line), a base64 subscription, or an Xray / sing-box JSON config. Exact duplicates are skipped, name collisions renamed, unsupported items reported with reasons — nothing is overwritten."), "hint"));
  const linkPaste = document.createElement("textarea");
  linkPaste.rows = 4; linkPaste.dir = "ltr"; linkPaste.autocomplete = "off";
  linkPaste.placeholder = "vless://…";
  const linkFile = document.createElement("input");
  linkFile.type = "file"; linkFile.accept = ".txt,.json,text/plain,application/json";
  const linkStatus = element("p", obImportReport, "hint");
  linkStatus.style.whiteSpace = "pre-wrap";
  const linkBtn = element("button", t("Import links"), "btn btn-primary");
  linkBtn.type = "button";
  linkBtn.addEventListener("click", async () => {
    let text = linkPaste.value.trim();
    if (!text && linkFile.files && linkFile.files[0])
      text = await linkFile.files[0].text();
    if (!text) { toast(t("Paste links/config or choose a file first."), true); return; }
    linkBtn.disabled = true;
    try {
      const d = await obPost("/api/outbounds/import", { text });
      const lines = [
        tf("{0} imported, {1} skipped", faNum((d.imported || []).length),
           faNum((d.skipped || []).length)),
        ...(d.imported || []).map((x) => "+ " + x),
        ...(d.skipped || []).map((x) => "= " + x),
      ];
      obImportReport = lines.join("\n");
      linkStatus.textContent = obImportReport;
      toast(t("Import done."));
      await loadOutbounds();
    } catch (e) { linkStatus.textContent = e.message; toast(e.message, true); }
    finally { linkBtn.disabled = false; }
  });
  const linkRow = element("div", "", "row");
  linkRow.append(linkFile, linkBtn);
  box.append(linkRow, linkPaste, linkStatus);
  // Backup / restore: export carries SECRETS (WG keys, passwords).
  box.append(element("h3", t("Backup / restore outbounds")));
  box.append(element("p", t(
    "Export downloads all outbounds (with secrets: WireGuard private keys, proxy passwords), routing rules and per-user assignments as JSON — keep the file private. Import validates every entry; Merge skips exact duplicates and renames collisions, Replace wipes current outbounds first and is all-or-nothing."), "hint"));
  const bkRow = element("div", "", "row");
  const exportBtn = element("button", t("Export backup"), "btn");
  exportBtn.type = "button";
  exportBtn.addEventListener("click", async () => {
    if (!confirm(t("The backup file contains secrets (WireGuard private keys, proxy passwords). Download it anyway?"))) return;
    try {
      const d = await request("/api/outbounds/export");
      const blob = new Blob([JSON.stringify(d, null, 2)],
        { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "grandgetta-outbounds-backup.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
      toast(t("Backup downloaded. Keep it private — it contains secrets."));
    } catch (e) { toast(e.message, true); }
  });
  const fileIn = document.createElement("input");
  fileIn.type = "file"; fileIn.accept = ".json,application/json";
  const paste = document.createElement("textarea");
  paste.rows = 4; paste.dir = "ltr"; paste.autocomplete = "off";
  paste.placeholder = t("…or paste backup JSON here");
  const modeSel = document.createElement("select");
  [["merge", "Merge (skip duplicates)"], ["replace", "Replace all"]]
    .forEach(([v, n]) => {
      const o = element("option", t(n)); o.value = v; modeSel.append(o);
    });
  const bkStatus = element("p", "", "hint");
  const readBackup = async () => {
    let text = paste.value.trim();
    if (!text && fileIn.files && fileIn.files[0])
      text = await fileIn.files[0].text();
    if (!text) throw new Error(t("Choose a backup file or paste its JSON first."));
    return JSON.parse(text);
  };
  const showReport = (d) => {
    const lines = [
      tf("{0}: {1} imported, {2} skipped, {3} errors, active {4}",
        d.dry_run ? t("Preview") : t("Done"),
        faNum((d.imported || []).length), faNum((d.skipped || []).length),
        faNum((d.errors || []).length), d.active_id || ""),
      ...(d.imported || []).map((x) => "+ " + x),
      ...(d.skipped || []).map((x) => "= " + x),
      ...(d.errors || []).map((x) => "✗ " + x.name + ": " + x.error),
    ];
    bkStatus.textContent = lines.join("\n");
    bkStatus.style.whiteSpace = "pre-wrap";
  };
  const previewBtn = element("button", t("Preview import"), "btn");
  previewBtn.type = "button";
  previewBtn.addEventListener("click", async () => {
    try {
      showReport(await obPost("/api/outbounds/import",
        { mode: modeSel.value, dry_run: true, backup: await readBackup() }));
    } catch (e) { bkStatus.textContent = e.message; toast(e.message, true); }
  });
  const importBtn = element("button", t("Import"), "btn btn-primary");
  importBtn.type = "button";
  importBtn.addEventListener("click", async () => {
    if (modeSel.value === "replace" && !confirm(t(
      "Replace ALL current outbounds, routing rules and assignments with this backup?"))) return;
    importBtn.disabled = true;
    try {
      showReport(await obPost("/api/outbounds/import",
        { mode: modeSel.value, dry_run: false, backup: await readBackup() }));
      toast(t("Import done."));
      await loadOutbounds();
    } catch (e) { bkStatus.textContent = e.message; toast(e.message, true); }
    finally { importBtn.disabled = false; }
  });
  bkRow.append(exportBtn, fileIn, modeSel, previewBtn, importBtn);
  box.append(bkRow, paste, bkStatus);
  slot.replaceChildren(box);

  function fillObForm(o) {
    f["ob-name"].value = o.name;
    f["ob-name"].dataset.editId = o.id;
    typeSel.value = o.type;
    f["ob-host"].value = o.host || "";
    f["ob-port"].value = o.port || "";
    f["ob-username"].value = o.username || "";
    if (f["ob-sleep"]) f["ob-sleep"].value =
      o.sleep_after_minutes != null ? o.sleep_after_minutes : "";
    f["ob-password"].value = "";
    f["ob-password"].placeholder = o.has_password ? t("(unchanged)") : "";
    f["ob-region"].value = o.region || "";
    f["ob-uuid"].value = "";
    f["ob-uuid"].placeholder = o.has_uuid ? t("(unchanged)") : "";
    f["ob-security"].value = o.security || "";
    f["ob-transport"].value = o.transport || "";
    f["ob-flow"].value = o.flow || "";
    f["ob-sni"].value = o.sni || "";
    f["ob-fingerprint"].value = o.fingerprint || "";
    f["ob-public-key"].value = o.public_key || "";
    f["ob-short-id"].value = o.short_id || "";
    f["ob-path"].value = o.transport === "grpc" ? (o.service_name || "") : (o.path || "");
    f["ob-ws-host"].value = o.ws_host || "";
    f["ob-method"].value = o.method || "";
    f["ob-cipher"].value = o.cipher || "";
    f["ob-alter-id"].value = o.alter_id || 0;
    f["ob-alpn"].value = o.alpn || "";
    f["ob-allow-insecure"].value = o.allow_insecure ? "true" : "false";
    f["ob-pin"].value = o.pin_sha256 || "";
    f["ob-obfs"].value = o.obfs || "";
    f["ob-obfs-password"].value = "";
    f["ob-obfs-password"].placeholder = o.has_obfs_password ? t("(unchanged)") : "";
    f["ob-up"].value = o.up_mbps || 0;
    f["ob-down"].value = o.down_mbps || 0;
    f["ob-cc"].value = o.congestion_control || "";
    f["ob-udp-mode"].value = o.udp_relay_mode || "";
    f["ob-disable-sni"].value = o.disable_sni ? "true" : "false";
    f["ob-reduce-rtt"].value = o.reduce_rtt ? "true" : "false";
    wg.value = "";
    wg.placeholder = o.has_wg_config
      ? tf("({0} WireGuard profile(s) saved — paste to replace; separate multiple with a --- line)", faNum(o.profile_count || 1))
      : wg.placeholder;
    box.scrollIntoView({ behavior: "smooth" });
  }
}
function outboundsSection() { if (byId("outbounds-slot")) loadOutbounds(); }

async function loadSubSettings() {
  try {
    const s = await request("/api/sub-settings");
    renderSubSettings(s);
  } catch (e) { toast(e.message || t("Loading subscription settings failed."), true); }
}
function renderSubSettings(s) {
  const slot = byId("sub-settings-slot");
  if (!slot) return;
  const box = element("section", "", "card");
  box.id = "sub-settings-box";
  box.append(element("h2", t("Subscription settings")));
  box.append(element("p", tf(
    "Effective now: host {0} · port {1} · SNI {2}. Empty fields = automatic. Changes apply to generated links immediately.",
    s.effective_host || "—", faNum(s.effective_port || 0), s.effective_sni || "—"), "hint"));
  const f = {};
  const mkInput = (id, val, ph, type) => {
    const i = document.createElement("input");
    i.id = id; i.value = val ?? ""; i.placeholder = ph || ""; i.dir = "ltr";
    if (type) i.type = type;
    f[id] = i; return i;
  };
  const fpSel = document.createElement("select"); fpSel.id = "sub-fp";
  ["chrome", "firefox", "safari", "ios", "android", "edge", "random"].forEach((v) => {
    const o = element("option", v); o.value = v; fpSel.append(o);
  });
  fpSel.value = s.fingerprint || "chrome";
  const fmtSel = document.createElement("select"); fmtSel.id = "sub-format";
  [["base64", "Base64 VLESS list"], ["plain", "Plain links"],
   ["singbox", "sing-box JSON"], ["clash", "Clash YAML"]].forEach(([v, n]) => {
    const o = element("option", t(n)); o.value = v; fmtSel.append(o);
  });
  fmtSel.value = s.format || "base64";
  const flowSel = document.createElement("select"); flowSel.id = "sub-flow";
  [["xtls-rprx-vision", "xtls-rprx-vision"], ["", t("(none)")]].forEach(([v, n]) => {
    const o = element("option", n); o.value = v; flowSel.append(o);
  });
  flowSel.value = s.flow ?? "xtls-rprx-vision";
  const grid = element("div", "", "form-grid");
  grid.append(
    obField(t("Public host"), mkInput("sub-host", s.host, s.effective_host || "")),
    obField(t("Port (0 = auto)"), mkInput("sub-port", s.port || 0, "", "number")),
    obField(t("SNI / server name"), mkInput("sub-sni", s.sni, s.effective_sni || "")),
    obField(t("Fingerprint"), fpSel),
    obField(t("Flow"), flowSel),
    obField(t("Remark template {user} {outbound}"),
      mkInput("sub-remark", s.remark_template ?? "Grandgetta-{user}", "⚡ {user} {outbound} — empty = outbound name")),
    obField(t("Subscription format"), fmtSel),
    obField(t("Variant SNIs (comma list, optional)"),
      mkInput("sub-variant-snis", s.variant_snis || "", "www.microsoft.com,www.apple.com")),
    obField(t("Variant fingerprints (comma list, optional)"),
      mkInput("sub-variant-fps", s.variant_fingerprints || "", "chrome,firefox")),
  );
  const variantHint = element("p", t(
    "Variants add extra links per outbound with alternate SNI/fingerprint over the same Reality inbound (15-configs-style variety on one server). Empty = one link per outbound."),
    "hint");
  const save = element("button", t("Save subscription settings"), "btn btn-primary");
  save.type = "button";
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      const r = await obPost("/api/sub-settings", {
        host: f["sub-host"].value.trim(),
        port: Number(f["sub-port"].value) || 0,
        sni: f["sub-sni"].value.trim(),
        fingerprint: fpSel.value,
        flow: flowSel.value,
        remark_template: f["sub-remark"].value.trim(),
        format: fmtSel.value,
        variant_snis: f["sub-variant-snis"].value.trim(),
        variant_fingerprints: f["sub-variant-fps"].value.trim(),
      });
      toast(t("Subscription settings saved."));
      renderSubSettings(r);
    } catch (e) { toast(e.message, true); }
    finally { save.disabled = false; }
  });
  box.append(grid, variantHint, save);
  slot.replaceChildren(box);
}
function subSettingsSection() { if (byId("sub-settings-slot")) loadSubSettings(); }

/* Per-user outbound/sub editor (opened from the Users table). */
async function userObEditor(name) {
  if (!obState.outbounds.length) await loadOutbounds();
  const u = state.users.find((x) => userName(x) === name) || {};
  const slot = byId("users-sub");
  let box = byId("user-ob-editor");
  if (box) box.remove();
  box = element("section", "", "card");
  box.id = "user-ob-editor";
  box.append(element("h3", tf("Outbound / subscription — {0}", name)));
  const sel = document.createElement("select");
  const def = element("option", t("(active outbound)")); def.value = ""; sel.append(def);
  (obState.outbounds || []).forEach((o) => {
    const opt = element("option", o.name + " (" + o.type + ")");
    opt.value = o.id; sel.append(opt);
  });
  sel.value = u.outbound_id || "";
  const subOn = document.createElement("input");
  subOn.type = "checkbox"; subOn.checked = u.sub_enabled !== false;
  const extraWrap = element("div", "", "field");
  extraWrap.append(element("label",
    t("Extra subscription links (one per outbound, routed server-side)")));
  const extraChecks = [];
  (obState.outbounds || []).forEach((o) => {
    const l = element("label", "", "check-chip");
    const c = document.createElement("input");
    c.type = "checkbox"; c.value = o.id;
    c.checked = (u.sub_outbounds || []).includes(o.id);
    extraChecks.push(c);
    l.append(c, element("span", o.name));
    extraWrap.append(l);
  });
  const grid = element("div", "", "form-grid");
  grid.append(obField(t("Assigned outbound"), sel),
    obField(t("Subscription enabled"), subOn), extraWrap);
  const save = element("button", t("Save"), "btn btn-primary");
  save.type = "button";
  save.addEventListener("click", async () => {
    save.disabled = true;
    try {
      await obPost("/api/users/sub-settings", {
        name,
        outbound_id: sel.value,
        sub_enabled: subOn.checked,
        sub_outbounds: extraChecks.filter((c) => c.checked).map((c) => c.value),
      });
      toast(t("Saved."));
      box.remove();
      await loadUsers(); renderAll();
    } catch (e) { toast(e.message, true); }
    finally { save.disabled = false; }
  });
  const regen = element("button", t("Regenerate sub token"), "btn");
  regen.type = "button";
  regen.addEventListener("click", async () => {
    if (!confirm(t("Create a fresh subscription link? The user's old link will stop working."))) return;
    try {
      const r = await obPost("/api/users/sub-link", { name });
      const link = location.origin + r.sub_path;
      try { await navigator.clipboard.writeText(link); toast(tf("Subscription link copied: {0}", link)); }
      catch { toast(tf("Subscription link: {0}", link)); }
    } catch (e) { toast(e.message, true); }
  });
  const actions = element("div", "", "row");
  actions.append(save, regen);
  box.append(grid, actions);
  slot.after(box);
  box.scrollIntoView({ behavior: "smooth" });
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-user-ob]");
  if (b) userObEditor(b.dataset.userOb);
});

/* Logs */
async function loadLogs() {
  const slot = byId("logs-slot");
  if (!slot) return;
  let box = byId("logs-box");
  if (!box) {
    box = element("section", "", "card");
    box.id = "logs-box";
    const sel = document.createElement("select"); sel.id = "logs-source";
    [["panel", "Panel events"], ["singbox", "sing-box"], ["psiphon", "Psiphon"],
     ["tor", "Tor"], ["panel-service", "Panel service"]].forEach(([v, n]) => {
      const o = element("option", t(n)); o.value = v; sel.append(o);
    });
    sel.addEventListener("change", loadLogs);
    const refresh = element("button", t("Refresh"), "btn");
    refresh.type = "button";
    refresh.addEventListener("click", loadLogs);
    const pre = element("pre", t("Loading…"));
    pre.id = "logs-pre"; pre.dir = "ltr";
    pre.style.cssText = "white-space:pre-wrap;word-break:break-word;font-size:12px;max-height:60vh;overflow:auto";
    const row = element("div", "", "row");
    row.append(sel, refresh);
    box.append(row, pre);
    slot.replaceChildren(box);
  }
  const source = byId("logs-source")?.value || "panel";
  try {
    const d = await request("/api/logs?limit=300&source=" + encodeURIComponent(source));
    const pre = byId("logs-pre");
    pre.textContent = (d.lines || []).join("\n") || t("(empty)");
    pre.scrollTop = pre.scrollHeight;
  } catch (e) {
    const pre = byId("logs-pre");
    if (pre) pre.textContent = t("Loading logs failed.") + " " + (e.message || e);
    toast(e.message, true);
  }
}
function logsSection() { if (byId("logs-slot")) loadLogs(); }
outboundsSection(); subSettingsSection();

/* ================= services (sandbox) ================= */
let servicesState = null;
let servicesResult = "";
let servicesTimer = null;
async function loadServices() {
  if (!servicesTimer) {
    servicesTimer = setInterval(() => {
      const page = byId("page-services");
      if (page && page.classList.contains("active")) loadServices();
    }, 5000);
  }
  const slot = byId("services-slot");
  if (!slot) return;
  if (!servicesState) slot.replaceChildren(element("div", t("Loading services…"), "card slot-note"));
  try {
    servicesState = await api("/api/services");
    renderServices();
  } catch (e) {
    slotError(slot, t("Loading services failed."), e, loadServices);
    toast(e.message, true);
  }
}
async function serviceAction(action, service) {
  const d = await api("/api/services/action", {
    method: "POST", body: { action, service: service || "" },
  });
  servicesResult = d.message || action + " done";
  if ((d.killed || []).length) servicesResult += " · killed: " + d.killed.join(", ");
  if ((d.started || []).length) servicesResult += " · " + d.started.join("; ");
  if ((d.errors || []).length) servicesResult += " · ERRORS: " + d.errors.join("; ");
  toast(servicesResult, (d.errors || []).length > 0);
  await loadServices();
}
function renderServices() {
  const slot = byId("services-slot");
  if (!slot || !servicesState) return;
  const box = element("section", "", "card");
  box.append(element("h2", t("Services")));
  if (!servicesState.sandbox) {
    box.append(element("p", t("Service controls are for sandbox mode; this install uses the engine services."), "hint"));
  }
  if ((servicesState.stopped || []).length) {
    box.append(element("p", t("Stopped flag set") + ": " + servicesState.stopped.join(", ")
      + " — " + t("self-heal/autostart will NOT restart these until you press Start."), "hint"));
  }
  (servicesState.services || []).forEach((svc) => {
    const row = element("div", "", "switch-row");
    const info = element("div", "", "switch-text");
    const tags = [
      svc.kind,
      svc.running ? t("running") : t("stopped"),
      svc.pid ? "pid " + svc.pid : "",
      svc.port ? t("port") + " " + svc.port : "",
      svc.stopped_flag ? t("stopped flag") : "",
      svc.sleep_state ? t("sleep") + ": " + t(svc.sleep_state)
        + (svc.sleep_after_minutes
            ? " (" + tf("after {0} min idle", faNum(svc.sleep_after_minutes)) + ")"
            : " (" + t("always on") + ")") : "",
      svc.detail || "",
    ].filter(Boolean).join(" · ");
    info.append(element("strong", svc.name), element("small", tags));
    const met = fmtMetrics(svc);
    if (met) info.append(element("small", met));
    const actions = element("div", "", "row-actions");
    if (svc.controllable) {
      const acts = [["Start", "start"], ["Stop", "stop"], ["Restart", "restart"]];
      if (svc.sleep_state) acts.push(svc.sleep_state === "sleeping"
        ? ["Wake now", "wake"] : ["Sleep now", "sleep"]);
      acts.forEach(([label, act]) => {
        const b = element("button", t(label), "btn small ghost");
        b.type = "button";
        b.addEventListener("click", async () => {
          try { await serviceAction(act, svc.id); }
          catch (e) { toast(e.message, true); }
        });
        actions.append(b);
      });
    }
    row.append(info, actions);
    box.append(row);
  });
  const tot = servicesState.totals;
  if (tot) {
    const lim = (v, unit) => v == null ? "" : " / " + faNum(v) + " " + unit;
    const pct = (v) => v == null ? "" : " (" + faNum(v) + "% " + t("of limit") + ")";
    box.append(element("p",
      t("Total") + ": " + t("CPU") + " "
      + (tot.cpu_percent == null ? "—" : faNum(tot.cpu_percent) + "%")
      + pct(tot.cpu_pct_of_limit)
      + " · " + t("RAM") + " " + faNum(tot.ram_mb) + " " + t("MB")
      + lim(tot.ram_limit_mb, t("MB")) + pct(tot.ram_pct_of_limit)
      + " · " + t("data") + " ↑" + fmtBytes(tot.data_up_bytes || 0)
      + " ↓" + fmtBytes(tot.data_down_bytes || 0), "hint"));
  }
  if (servicesState.metrics_note) {
    box.append(element("p", t(servicesState.metrics_note), "hint"));
  }
  const nuclear = element("div", "", "row");
  const mkNuclear = (label, act, confirmText) => {
    const b = element("button", t(label), "btn danger");
    b.type = "button";
    b.addEventListener("click", async () => {
      if (!window.confirm(t(confirmText))) return;
      try { await serviceAction(act, ""); }
      catch (e) { toast(e.message, true); }
    });
    return b;
  };
  nuclear.append(
    mkNuclear("Nuclear stop all", "nuclear-stop",
      "Force-kill (SIGKILL) every sing-box, Tor and Psiphon process, including stale orphans not in pidfiles, and clear pidfiles? Everything stays down (self-heal suppressed) until you press Start. The panel stays up."),
    mkNuclear("Nuclear restart all", "nuclear-restart",
      "Force-kill (SIGKILL) every sing-box, Tor and Psiphon process, including stale orphans, clear pidfiles, wait for ports to free, then start sing-box clean and bootstrap Tor/Psiphon? The panel stays up."),
  );
  const refresh = element("button", t("Refresh"), "btn");
  refresh.type = "button";
  refresh.addEventListener("click", loadServices);
  nuclear.append(refresh);
  box.append(nuclear);
  box.append(element("p", t(
    "Panel itself is not restarted by these buttons. Full nuclear including the panel (for when the panel is down): "
    + "bash ~/.gak-panel/gak_user_mode.sh nuclear-stop | nuclear-start | nuclear-restart"), "hint"));
  if (servicesResult) box.append(element("p", servicesResult, "hint"));
  slot.replaceChildren(box);
}
