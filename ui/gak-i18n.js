/* Grandgetta i18n — fa / en / ru (+ ar / tr / zh)
   Covers every Gak-owned surface (subscription page, preview, dock, pills).
   The 3x-ui panel itself ships its own translations; this layer sets
   <html lang/dir> so RTL/LTR, fonts and layout flip correctly everywhere,
   and translates any element carrying data-gak-i18n="key".
   Zero dependencies, works offline. Usage:
     <script src="gak-i18n.js"></script>
     GakI18n.set('ru');            // switch + persist
     GakI18n.t('online');          // -> "Онлайн"
   Language resolution: ?lang= > localStorage > navigator.language > fa. */
(function (global) {
  "use strict";
  var DICT = {
    fa: { dir: "rtl", name: "فارسی",
      panel: "پنل Gak", dashboard: "داشبورد", inbounds: "کانفیگ‌ها", clients: "کاربرها",
      settings: "تنظیمات", xray: "هسته Xray", logs: "لاگ‌ها", login: "ورود",
      username: "نام کاربری", password: "رمز عبور", online: "آنلاین", offline: "آفلاین",
      usersOnline: "کاربر آنلاین", todayUsage: "مصرف امروز", ping: "پینگ",
      usExit: "خروجی آمریکا (Tor)", active: "فعال", disabled: "غیرفعال",
      addUser: "ساخت کاربر", subscription: "لینک اشتراک", copy: "کپی", copied: "کپی شد ✓",
      newTorIp: "IP جدید Tor", remaining: "باقی‌مانده", expires: "انقضا", days: "روز",
      unlimited: "نامحدود", download: "دانلود", upload: "آپلود", total: "کل",
      connect: "وصل شو", updateSub: "به‌روزرسانی اشتراک", qrHint: "اسکن کن یا لینک رو کپی کن",
      telegramProxy: "پروکسی تلگرام", openTelegram: "باز کردن در تلگرام",
      yourConfigs: "کانفیگ‌های تو", fastest: "سریع‌ترین", backup: "پشتیبان",
      server: "سرور", status: "وضعیت", save: "ذخیره", cancel: "لغو", delete: "حذف",
      edit: "ویرایش", search: "جستجو", theme: "تم", language: "زبان",
      welcome: "خوش آمدی", usageOf: "از", used: "مصرف‌شده", freeForAll: "کاملاً رایگان برای همه", profile: "پروفایل", risk: "خطر", budget: "بودجه", privacy: "حریم خصوصی", noLog: "بدون لاگ", ultra: "فوق‌امن", smart: "هوشمند", poweredBy: "Powered by Grandgetta", toggles: "سوییچ‌ها", ultraTor: "فوق‌امن Tor", ultraTwo: "فوق‌امن دو سرور", failClosed: "قطع امن", blockHttp: "بلاک HTTP ساده", dnsOnly: "DNS فقط رمزنگاری‌شده", killSwitch: "قطع اضطراری", leakTest: "تست نشت", padding: "پدینگ ترافیک", sniRotation: "چرخش SNI", rateLimit: "محدودیت نرخ", perUserCap: "سقف حجم کاربر", ownerSeesIpOnly: "صاحب سرور فقط IP ورودی را می‌بیند", simple: "ساده", pro: "حرفه‌ای" },
    en: { dir: "ltr", name: "English",
      panel: "Grandgetta", dashboard: "Dashboard", inbounds: "Configs", clients: "Clients",
      settings: "Settings", xray: "Xray Core", logs: "Logs", login: "Sign in",
      username: "Username", password: "Password", online: "Online", offline: "Offline",
      usersOnline: "Users online", todayUsage: "Usage today", ping: "Ping",
      usExit: "US exit (Tor)", active: "Active", disabled: "Disabled",
      addUser: "Add user", subscription: "Subscription link", copy: "Copy", copied: "Copied ✓",
      newTorIp: "New Tor IP", remaining: "Remaining", expires: "Expires", days: "days",
      unlimited: "Unlimited", download: "Download", upload: "Upload", total: "Total",
      connect: "Connect", updateSub: "Update subscription", qrHint: "Scan or copy the link",
      telegramProxy: "Telegram proxy", openTelegram: "Open in Telegram",
      yourConfigs: "Your configs", fastest: "Fastest", backup: "Backup",
      server: "Server", status: "Status", save: "Save", cancel: "Cancel", delete: "Delete",
      edit: "Edit", search: "Search", theme: "Theme", language: "Language",
      welcome: "Welcome", usageOf: "of", used: "used", freeForAll: "Fully free for everyone", profile: "Profile", risk: "Risk", budget: "Budget", privacy: "Privacy", noLog: "No-Log", ultra: "Ultra-secure", smart: "Smart", poweredBy: "Powered by Grandgetta", toggles: "Toggles", ultraTor: "Ultra Tor", ultraTwo: "Ultra two-server", failClosed: "Fail-closed", blockHttp: "Block plain HTTP", dnsOnly: "Encrypted DNS only", killSwitch: "Panic kill-switch", leakTest: "Leak self-test", padding: "Traffic padding", sniRotation: "SNI rotation", rateLimit: "Rate limit", perUserCap: "Per-user cap", ownerSeesIpOnly: "Server owner sees only the incoming IP", simple: "Simple", pro: "Pro" },
    ru: { dir: "ltr", name: "Русский",
      panel: "Панель Gak", dashboard: "Обзор", inbounds: "Конфиги", clients: "Клиенты",
      settings: "Настройки", xray: "Ядро Xray", logs: "Журналы", login: "Войти",
      username: "Имя пользователя", password: "Пароль", online: "Онлайн", offline: "Офлайн",
      usersOnline: "Пользователей онлайн", todayUsage: "Трафик сегодня", ping: "Пинг",
      usExit: "Выход США (Tor)", active: "Активно", disabled: "Отключено",
      addUser: "Добавить пользователя", subscription: "Ссылка подписки", copy: "Копировать", copied: "Скопировано ✓",
      newTorIp: "Новый IP Tor", remaining: "Осталось", expires: "Истекает", days: "дней",
      unlimited: "Безлимит", download: "Загрузка", upload: "Отдача", total: "Всего",
      connect: "Подключиться", updateSub: "Обновить подписку", qrHint: "Сканируйте или скопируйте ссылку",
      telegramProxy: "Прокси Telegram", openTelegram: "Открыть в Telegram",
      yourConfigs: "Ваши конфиги", fastest: "Самый быстрый", backup: "Резервный",
      server: "Сервер", status: "Статус", save: "Сохранить", cancel: "Отмена", delete: "Удалить",
      edit: "Изменить", search: "Поиск", theme: "Тема", language: "Язык",
      welcome: "Добро пожаловать", usageOf: "из", used: "использовано", freeForAll: "Полностью бесплатно для всех", profile: "Профиль", risk: "Риск", budget: "Бюджет", privacy: "Приватность", noLog: "Без логов", ultra: "Сверхбезопасно", smart: "Умный", poweredBy: "Powered by Grandgetta", toggles: "Переключатели", ultraTor: "Сверхбезопасный Tor", ultraTwo: "Сверхбезопасный два сервера", failClosed: "Блокировка при сбое", blockHttp: "Блокировать обычный HTTP", dnsOnly: "Только шифрованный DNS", killSwitch: "Аварийный выключатель", leakTest: "Тест утечек", padding: "Паддинг трафика", sniRotation: "Ротация SNI", rateLimit: "Ограничение скорости", perUserCap: "Лимит на пользователя", ownerSeesIpOnly: "Владелец сервера видит только входящий IP", simple: "Простой", pro: "Про" },
    ar: { dir: "rtl", name: "العربية",
      panel: "لوحة Gak", dashboard: "لوحة المعلومات", inbounds: "الإعدادات", clients: "المستخدمون",
      settings: "الإعدادات", xray: "نواة Xray", logs: "السجلات", login: "تسجيل الدخول",
      username: "اسم المستخدم", password: "كلمة المرور", online: "متصل", offline: "غير متصل",
      usersOnline: "مستخدمون متصلون", todayUsage: "استهلاك اليوم", ping: "بينغ",
      usExit: "مخرج أمريكا (Tor)", active: "نشط", disabled: "معطّل",
      addUser: "إضافة مستخدم", subscription: "رابط الاشتراك", copy: "نسخ", copied: "تم النسخ ✓",
      newTorIp: "IP جديد Tor", remaining: "المتبقي", expires: "ينتهي", days: "يوم",
      unlimited: "غير محدود", download: "تنزيل", upload: "رفع", total: "المجموع",
      connect: "اتصل", updateSub: "تحديث الاشتراك", qrHint: "امسح أو انسخ الرابط",
      telegramProxy: "بروكسي تيليغرام", openTelegram: "افتح في تيليغرام",
      yourConfigs: "إعداداتك", fastest: "الأسرع", backup: "احتياطي",
      server: "الخادم", status: "الحالة", save: "حفظ", cancel: "إلغاء", delete: "حذف",
      edit: "تعديل", search: "بحث", theme: "المظهر", language: "اللغة",
      welcome: "مرحباً", usageOf: "من", used: "مستخدم", freeForAll: "مجاني بالكامل للجميع", profile: "الملف", risk: "المخاطر", budget: "الميزانية", privacy: "الخصوصية", noLog: "بدون سجلات", ultra: "فائق الأمان", smart: "ذكي", poweredBy: "Powered by Grandgetta", toggles: "المفاتيح", ultraTor: "فائق الأمان Tor", ultraTwo: "فائق الأمان خادمان", failClosed: "إغلاق آمن", blockHttp: "حظر HTTP العادي", dnsOnly: "DNS مشفر فقط", killSwitch: "مفتاح الطوارئ", leakTest: "اختبار التسرب", padding: "حشو الحركة", sniRotation: "تدوير SNI", rateLimit: "حد المعدل", perUserCap: "حد المستخدم", ownerSeesIpOnly: "صاحب الخادم يرى IP الوارد فقط", simple: "بسيط", pro: "احترافي" },
    tr: { dir: "ltr", name: "Türkçe",
      panel: "Grandgettai", dashboard: "Panel", inbounds: "Yapılandırmalar", clients: "Kullanıcılar",
      settings: "Ayarlar", xray: "Xray Çekirdeği", logs: "Günlükler", login: "Giriş yap",
      username: "Kullanıcı adı", password: "Parola", online: "Çevrimiçi", offline: "Çevrimdışı",
      usersOnline: "Çevrimiçi kullanıcı", todayUsage: "Bugünkü kullanım", ping: "Ping",
      usExit: "ABD çıkışı (Tor)", active: "Aktif", disabled: "Devre dışı",
      addUser: "Kullanıcı ekle", subscription: "Abonelik bağlantısı", copy: "Kopyala", copied: "Kopyalandı ✓",
      newTorIp: "Yeni Tor IP", remaining: "Kalan", expires: "Bitiş", days: "gün",
      unlimited: "Sınırsız", download: "İndirme", upload: "Yükleme", total: "Toplam",
      connect: "Bağlan", updateSub: "Aboneliği güncelle", qrHint: "Tara veya bağlantıyı kopyala",
      telegramProxy: "Telegram proxy", openTelegram: "Telegram'da aç",
      yourConfigs: "Yapılandırmaların", fastest: "En hızlı", backup: "Yedek",
      server: "Sunucu", status: "Durum", save: "Kaydet", cancel: "İptal", delete: "Sil",
      edit: "Düzenle", search: "Ara", theme: "Tema", language: "Dil",
      welcome: "Hoş geldin", usageOf: "/", used: "kullanıldı", freeForAll: "Herkes için tamamen ücretsiz", profile: "Profil", risk: "Risk", budget: "Bütçe", privacy: "Gizlilik", noLog: "Kayıtsız", ultra: "Ultra güvenli", smart: "Akıllı", poweredBy: "Powered by Grandgetta", toggles: "Anahtarlar", ultraTor: "Ultra Tor", ultraTwo: "Ultra iki sunucu", failClosed: "Güvenli kapatma", blockHttp: "Düz HTTP engelle", dnsOnly: "Yalnızca şifreli DNS", killSwitch: "Acil kapatma", leakTest: "Sızıntı testi", padding: "Trafik dolgusu", sniRotation: "SNI rotasyonu", rateLimit: "Hız sınırı", perUserCap: "Kullanıcı limiti", ownerSeesIpOnly: "Sunucu sahibi yalnızca gelen IPyi görür", simple: "Basit", pro: "Pro" },
    zh: { dir: "ltr", name: "中文",
      panel: "Gak 面板", dashboard: "仪表盘", inbounds: "配置", clients: "用户",
      settings: "设置", xray: "Xray 内核", logs: "日志", login: "登录",
      username: "用户名", password: "密码", online: "在线", offline: "离线",
      usersOnline: "在线用户", todayUsage: "今日用量", ping: "延迟",
      usExit: "美国出口 (Tor)", active: "已启用", disabled: "已禁用",
      addUser: "添加用户", subscription: "订阅链接", copy: "复制", copied: "已复制 ✓",
      newTorIp: "新 Tor IP", remaining: "剩余", expires: "到期", days: "天",
      unlimited: "不限量", download: "下载", upload: "上传", total: "总计",
      connect: "连接", updateSub: "更新订阅", qrHint: "扫码或复制链接",
      telegramProxy: "Telegram 代理", openTelegram: "在 Telegram 中打开",
      yourConfigs: "你的配置", fastest: "最快", backup: "备用",
      server: "服务器", status: "状态", save: "保存", cancel: "取消", delete: "删除",
      edit: "编辑", search: "搜索", theme: "主题", language: "语言",
      welcome: "欢迎", usageOf: "/", used: "已用", freeForAll: "对所有人完全免费", profile: "配置", risk: "风险", budget: "预算", privacy: "隐私", noLog: "无日志", ultra: "超安全", smart: "智能", poweredBy: "Powered by Grandgetta", toggles: "开关", ultraTor: "超安全 Tor", ultraTwo: "超安全双服务器", failClosed: "故障关闭", blockHttp: "阻止明文 HTTP", dnsOnly: "仅加密 DNS", killSwitch: "紧急开关", leakTest: "泄漏自检", padding: "流量填充", sniRotation: "SNI 轮换", rateLimit: "速率限制", perUserCap: "用户上限", ownerSeesIpOnly: "服务器所有者只能看到入站 IP", simple: "简单", pro: "专业" }
  };
  var current = "fa";
  function resolve() {
    try {
      var q = new URLSearchParams(global.location.search).get("lang");
      if (q && DICT[q]) return q;
      var saved = global.localStorage.getItem("gak-lang");
      if (saved && DICT[saved]) return saved;
      var nav = (global.navigator.language || "fa").slice(0, 2).toLowerCase();
      if (DICT[nav]) return nav;
    } catch (e) { /* file:// or privacy mode — fall through */ }
    return "fa";
  }
  function t(key) {
    return (DICT[current] && DICT[current][key]) || DICT.en[key] || key;
  }
  function apply(root) {
    root = root || global.document;
    if (!root || !root.querySelectorAll) return;
    root.querySelectorAll("[data-gak-i18n]").forEach(function (el) {
      el.textContent = t(el.getAttribute("data-gak-i18n"));
    });
    root.querySelectorAll("[data-gak-i18n-ph]").forEach(function (el) {
      el.setAttribute("placeholder", t(el.getAttribute("data-gak-i18n-ph")));
    });
    root.querySelectorAll(".gak-lang-switch button").forEach(function (b) {
      b.classList.toggle("active", b.getAttribute("data-lang") === current);
    });
  }
  function set(lang) {
    if (!DICT[lang]) lang = "fa";
    current = lang;
    try { global.localStorage.setItem("gak-lang", lang); } catch (e) {}
    if (global.document && global.document.documentElement) {
      global.document.documentElement.lang = lang;
      global.document.documentElement.dir = DICT[lang].dir;
    }
    apply();
    return lang;
  }
  global.GakI18n = {
    dict: DICT, t: t, set: set, apply: apply,
    get lang() { return current; },
    languages: Object.keys(DICT)
  };
  if (global.document) {
    if (global.document.readyState === "loading") {
      global.document.addEventListener("DOMContentLoaded", function () { set(resolve()); });
    } else { set(resolve()); }
  }
})(typeof window !== "undefined" ? window : globalThis);
