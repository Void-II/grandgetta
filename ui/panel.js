"use strict";

const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("fa-IR", { maximumFractionDigits: 2 });
const dashboard = document.querySelector("[data-dashboard]");
const refresh = byId("refresh");
const search = byId("search");
const protocol = byId("protocol");
const routeDialog = byId("route-dialog");
const dash = "—";

const countries = {
  Canada: ["CA", "کانادا"],
  America: ["US", "آمریکا"],
  Germany: ["DE", "آلمان"],
  Sweden: ["SE", "سوئد"],
  Japan: ["JP", "ژاپن"],
  France: ["FR", "فرانسه"],
  Finland: ["FI", "فنلاند"],
  Italy: ["IT", "ایتالیا"],
  Britain: ["GB", "انگلیس"],
  Turkey: ["TR", "ترکیه"],
};

const roles = {
  main: "مسیر اصلی",
  "heavy-filter-backup": "مسیر پشتیبان",
  "fast-udp": "مسیر UDP",
  "cdn-ready": "سازگار با CDN",
  "tls-fallback": "پشتیبان TLS",
  "gaming-low-ping": "مسیر بازی",
};

let configs = [];
let refreshing = false;
let metricsRequest;

function element(tag, value, className) {
  const node = document.createElement(tag);
  node.textContent = value;
  if (className) node.className = className;
  return node;
}

async function request(path) {
  // Shared session/login (ui/session.js, loaded before this file
  // and also used by preview.html inline): single-flight prompt
  // across both layers; a delayed 401 arriving after login retries
  // with the stored session instead of prompting again.
  const response = await GGSession.request(
    path,
    { cache: "no-store", timeoutMs: 8000 },
    "Panel token (GAK_PANEL_TOKEN):"
  );
  if (!response.ok) {
    throw new Error(response.status === 401 ? "unauthorized" : "unavailable");
  }
  return response.json();
}

function setText(id, value) {
  const node = byId(id);
  if (node) node.textContent = value;
}

function localeName(config) {
  return config.name_fa || config.city || config.id || dash;
}

function countryName(config) {
  return (Object.hasOwn(countries, config.country) && countries[config.country][1]) || config.country || dash;
}

function roleName(config) {
  return (Object.hasOwn(roles, config.role) && roles[config.role]) || config.role || dash;
}

function protocolName(config) {
  return [config.protocol, config.transport].filter(Boolean).join(" / ").toUpperCase() || dash;
}

function normalized(value) {
  return String(value ?? "").toLowerCase().normalize("NFKC")
    .replace(/[يى]/g, "ی").replace(/ك/g, "ک")
    .replace(/[‌\s]+/g, " ").trim();
}

function showDetails(config) {
  setText("detail-title", localeName(config));
  const fields = [
    ["کشور", countryName(config)],
    ["شهر", config.city],
    ["پروتکل", config.protocol?.toUpperCase()],
    ["انتقال", config.transport?.toUpperCase()],
    ["نقش", roleName(config)],
    ["امنیت", config.security?.toUpperCase()],
    ["پورت", config.port == null ? null : number.format(config.port)],
    ["شناسه", config.id],
  ];
  const entries = fields.filter(([, value]) => value).map(([label, value]) => {
    const row = element("div", "", "detail-row");
    const text = element("bdi", value);
    const description = document.createElement("dd");
    description.append(text);
    row.append(element("dt", label), description);
    return row;
  });
  byId("detail-values").replaceChildren(...entries);
  routeDialog.showModal();
}

function routeRow(config) {
  const row = element("li", "", "route route-grid");
  const name = element("div", "", "route-name");
  const code = Object.hasOwn(countries, config.country) ? countries[config.country][0] : "·";
  const mark = element("span", code, "country-code");
  mark.setAttribute("aria-hidden", "true");
  name.append(mark, element("bdi", localeName(config), "route-label"));

  const protocolLabel = element("bdi", protocolName(config), "protocol-tag");
  const details = element("button", "جزئیات", "button button-outline details-button");
  details.type = "button";
  details.setAttribute("aria-label", `جزئیات ${localeName(config)}`);
  details.addEventListener("click", () => showDetails(config));
  row.append(name, protocolLabel, element("bdi", roleName(config), "route-role"), details);
  return row;
}

function renderRoutes() {
  const query = normalized(search?.value);
  const selected = protocol?.value;
  const visible = configs.filter((config) => {
    const label = [localeName(config), countryName(config), config.country, config.city, config.id,
      protocolName(config), roleName(config)].map(normalized).join(" ");
    return (!selected || selected === config.protocol) && label.includes(query);
  });

  byId("rows").replaceChildren(...visible.map(routeRow));
  byId("route-list").hidden = visible.length === 0;
  setText("route-status", visible.length
    ? `نمایش ${number.format(visible.length)} از ${number.format(configs.length)} مسیر`
    : configs.length ? "مسیری مطابق جست‌وجو پیدا نشد." : "هیچ مسیری در پروفایل تعریف نشده است.");
}

function updateProtocols() {
  if (!protocol) return;
  const selected = protocol.value;
  const values = [...new Set(configs.map((config) => config.protocol).filter(Boolean))].sort();
  protocol.replaceChildren(
    new Option("همهٔ پروتکل‌ها", ""),
    ...values.map((value) => new Option(value.toUpperCase(), value))
  );
  protocol.value = values.includes(selected) ? selected : "";
}

async function loadRoutes() {
  const status = byId("route-status");
  status.removeAttribute("data-error");
  try {
    const profile = await request("/api/configs15");
    if (!Array.isArray(profile.configs)) throw new Error("unavailable");
    configs = profile.configs;
    const auto = profile.auto_switch?.selector_default;
    setText("route-count", number.format(configs.length));
    setText("country-count", number.format(new Set(configs.map((config) => config.country).filter(Boolean)).size));
    setText("auto-tag", auto || dash);
    setText("routes-description", profile.metadata_only
      ? "این فهرست مشخصات مسیرها را نشان می‌دهد. برای اتصال، لینک اشتراک را از ارائه‌دهنده بگیرید."
      : "مشخصات هر مسیر را در جزئیات آن ببینید.");
    if (dashboard) byId("dashboard-meta").hidden = !auto;
    if (search) byId("filters").hidden = configs.length === 0;
    updateProtocols();
    renderRoutes();
  } catch (error) {
    configs = [];
    setText("route-count", dash);
    setText("country-count", dash);
    setText("auto-tag", dash);
    byId("route-list").hidden = true;
    byId("rows").replaceChildren();
    if (dashboard) byId("dashboard-meta").hidden = true;
    if (search) byId("filters").hidden = true;
    status.setAttribute("data-error", "");
    status.textContent = error.message === "unauthorized"
      ? "دسترسی به مسیرها نیاز به احراز هویت دارد."
      : "بارگذاری مسیرها انجام نشد. دوباره تازه‌سازی کنید.";
  }
}

function updateHealth(data) {
  const node = byId("health");
  const healthy = data?.ok === true;
  const state = healthy ? "healthy" : "unavailable";
  if (node.dataset.state !== state) {
    node.dataset.state = state;
    node.textContent = healthy ? "هسته در دسترس است" : "هسته در دسترس نیست";
  }
}

function formatUptime(seconds) {
  const units = [[86400, "روز"], [3600, "ساعت"], [60, "دقیقه"]];
  const [size, label] = units.find(([size]) => seconds >= size) || [1, "ثانیه"];
  return `${number.format(Math.floor(seconds / size))} ${label}`;
}

function updateSystem(data) {
  setText("rss", data ? `${number.format(data.rss_mb)} MB` : dash);
  setText("memory", data ? `حافظهٔ در دسترس سیستم: ${number.format(Math.round(data.mem_available_kb / 1024))} مگابایت` : "");
  setText("load", data ? number.format(data.load1) : dash);
  setText("uptime", data ? `زمان کارکرد: ${formatUptime(data.uptime_s)}` : "");
  setText("version", data?.version || dash);
}

function updateToggles(data) {
  const values = Object.values(data ?? {});
  setText("toggles", data ? number.format(values.filter((value) => value === true).length) : dash);
  setText("toggle-total", data ? `از ${number.format(values.filter((value) => typeof value === "boolean").length)} گزینهٔ روشن/خاموش` : "");
}

function loadMetrics() {
  if (!metricsRequest) {
    metricsRequest = Promise.all([
      request("/api/health").then(updateHealth, () => updateHealth()),
      request("/api/system").then(updateSystem, () => updateSystem()),
      request("/api/toggles").then(updateToggles, () => updateToggles()),
    ]).finally(() => { metricsRequest = undefined; });
  }
  return metricsRequest;
}

async function refreshPage() {
  if (refreshing) return;
  refreshing = true;
  refresh?.setAttribute("aria-disabled", "true");
  try {
    await Promise.all([loadRoutes(), dashboard ? loadMetrics() : undefined]);
  } finally {
    refresh?.removeAttribute("aria-disabled");
    refreshing = false;
  }
}

byId("filters")?.addEventListener("submit", (event) => event.preventDefault());
search?.addEventListener("input", renderRoutes);
protocol?.addEventListener("change", renderRoutes);
refresh?.addEventListener("click", refreshPage);
refreshPage();
if (dashboard) {
  setInterval(() => {
    if (!document.hidden) loadMetrics();
  }, 5000);
}

// --- VPNGate residential exit (automatic, in-panel) ---
async function vpngatePost(path, payload) {
  const response = await GGSession.request(path, {
    method: "POST", cache: "no-store", timeoutMs: 15000,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  }, "Panel token (GAK_PANEL_TOKEN):");
  if (!response.ok) throw new Error("vpngate request failed");
  return response.json();
}
function vpngateSection() {
  if (!dashboard || byId("vpngate")) return;
  const box = element("section", "", "card");
  box.id = "vpngate";
  const title = element("h2", "آی‌پی خانگی رایگان (VPNGate)");
  const hint = element("p", "کشور را انتخاب کن و روشن کن؛ بقیه‌اش خودکار است: داوطلب پیدا می‌شود، وصل می‌شود و فقط وقتی آی‌پی خروجی واقعاً خانگی تأیید شد برچسب «خانگی» می‌گیرد. داوطلب ممکن است قطع شود؛ خودکار جایگزین می‌شود. ثابت نیست.");
  const select = document.createElement("select");
  select.id = "vpngate-country";
  [["JP","ژاپن"],["KR","کرهٔ جنوبی"],["CA","کانادا"],["US","آمریکا"],["DE","آلمان"],["GB","انگلیس"],["FR","فرانسه"],["NL","هلند"],["TH","تایلند"],["VN","ویتنام"]].forEach(([code, name]) => {
    const o = element("option", name); o.value = code; select.append(o);
  });
  const on = element("button", "فعال‌سازی خودکار با یک کلیک"); on.type = "button";
  const off = element("button", "خاموش کن"); off.type = "button";
  const status = element("p", "وضعیت: —"); status.id = "vpngate-status";
  const risks = element("p", "⚠️ ریسک امنیتی: داوطلب مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند و می‌تواند بدخواه باشد؛ برای کار حساس (بانک، حساب اصلی، رمز) استفاده نکن. فقط کانفیگ‌های خانگیِ انتخاب‌شده از این خروجی می‌روند، DNS هم از تونل است، و اگر تونل قطع شود کیل‌سوییچ آن کانفیگ‌ها را می‌بندد و خودکار خاموش می‌شود — هرگز مستقیم و بدون تونل نمی‌روند.");
  const star = element("p", "");
  const link = element("a", "⭐ اگر Grandgetta به کارت آمد، در GitHub استار بده");
  link.href = "https://github.com/tastk90/grandgetta";
  link.target = "_blank"; link.rel = "noopener";
  star.append(link);
  const show = (data) => {
    const v = data?.vpngate || {};
    status.textContent = v.connecting ? "وضعیت: در حال اتصال و تأیید…"
      : v.last_error ? `وضعیت: خطا — ${v.last_error}`
      : v.running ? `وضعیت: وصل — خروجی ${v.exit_ip || "—"} (${v.isp || "—"}) ${v.residential ? "· خانگیِ تأییدشده ✅" : "· خانگی تأیید نشده"}`
      : "وضعیت: خاموش";
  };
  const poll = () => request("/api/vpngate").then(show, () => {});
  on.addEventListener("click", () => vpngatePost("/api/vpngate/enable", { country: select.value }).then(show, poll));
  off.addEventListener("click", () => vpngatePost("/api/vpngate/disable").then(show, poll));
  box.append(title, hint, select, on, off, status, risks, star);
  dashboard.append(box);
  poll();
  setInterval(() => { if (!document.hidden) poll(); }, 10000);
}
vpngateSection();

// --- Proxy outbound (SOCKS5 / HTTP, automatic test) ---
function proxySection() {
  if (!dashboard || byId("proxy")) return;
  const box = element("section", "", "card");
  box.id = "proxy";
  const title = element("h2", "پروکسی خروجی (SOCKS5 / HTTP)");
  const hint = element("p", "پروکسی را بچسبان؛ پنل خودش تست ترافیک واقعی می‌گیرد و فقط وقتی خروجی واقعاً خانگی تأیید شد برچسب «خانگی» می‌دهد. برای آی‌پی ثابت، پروکسی Static ISP یا Sticky بگیر، نه چرخشی.");
  const input = document.createElement("input");
  input.id = "proxy-input"; input.type = "password";
  input.placeholder = "socks5://user:pass@host:port";
  input.autocomplete = "off"; input.dir = "ltr";
  const country = document.createElement("input");
  country.id = "proxy-country"; country.placeholder = "کشور مورد انتظار (اختیاری، مثل JP)";
  country.maxLength = 2; country.dir = "ltr";
  const adLabel = document.createElement("select");
  adLabel.id = "proxy-ad-label";
  [["تبلیغ", "برچسب تبلیغ: تبلیغ"], ["اسپانسر", "برچسب تبلیغ: اسپانسر"], ["", "بدون برچسب تبلیغ"]].forEach(([value, name]) => {
    const o = element("option", name); o.value = value; adLabel.append(o);
  });
  const on = element("button", "تست و فعال‌سازی خودکار"); on.type = "button";
  const test = element("button", "تست دوباره"); test.type = "button";
  const off = element("button", "خاموش کن"); off.type = "button";
  const remove = element("button", "حذف پروکسی"); remove.type = "button";
  const status = element("p", "وضعیت: —"); status.id = "proxy-status";
  const risks = element("p", "⚠️ ریسک امنیتی: صاحب پروکسی مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند؛ پروکسی رایگانِ غریبه‌ها می‌تواند شنود کند و برای بانک و حساب اصلی ممنوع است. پنل خودش از فهرست‌های رایگان پروکسی برنمی‌دارد؛ فقط پروکسی‌ای را که خودت چسبانده‌ای تست می‌کند. اگر تست شکست بخورد، خروجی خودکار خاموش می‌شود و کانفیگ‌های انتخاب‌شده بسته می‌مانند — هرگز مستقیم نمی‌روند. تبلیغ هم در اسم کانفیگ و اشتراک و پنل با برچسب انتخابی تو («تبلیغ» یا «اسپانسر») نشان داده می‌شود.");
  const star = element("p", "");
  const link = element("a", "⭐ اگر Grandgetta به کارت آمد، در GitHub استار بده");
  link.href = "https://github.com/tastk90/grandgetta";
  link.target = "_blank"; link.rel = "noopener";
  star.append(link);
  const show = (data) => {
    const v = data?.proxy || {};
    if (v.ad_label !== undefined) adLabel.value = v.ad_label || "";
    status.textContent = v.last_error && !v.enabled ? `وضعیت: خطا — ${v.last_error}`
      : v.enabled ? `وضعیت: فعال — خروجی ${v.exit_ip || "—"} (${v.isp || "—"}) ${v.residential ? "· خانگیِ تأییدشده ✅" : "· خانگی تأیید نشده"}`
      : v.host ? "وضعیت: ذخیره شده ولی خاموش"
      : "وضعیت: پروکسی‌ای تنظیم نشده";
  };
  const poll = () => request("/api/proxy").then(show, () => {});
  on.addEventListener("click", () => vpngatePost("/api/proxy/enable", {
    proxy: input.value, country: country.value.trim(), ad_label: adLabel.value,
  }).then((d) => { input.value = ""; show(d); }, poll));
  test.addEventListener("click", () => vpngatePost("/api/proxy/test").then(show, poll));
  off.addEventListener("click", () => vpngatePost("/api/proxy/disable").then(show, poll));
  remove.addEventListener("click", () => vpngatePost("/api/proxy/remove").then(show, poll));
  box.append(title, hint, input, country, adLabel, on, test, off, remove, status, risks, star);
  dashboard.append(box);
  poll();
}
proxySection();

// --- Owner ads (monetization): admin settings ---
function adsSection() {
  if (!dashboard || byId("ads-admin")) return;
  const box = element("section", "", "card");
  box.id = "ads-admin";
  const title = element("h2", "تبلیغات (درآمدزایی)");
  const hint = element("p", "تبلیغ خودت را اینجا بگذار؛ پیش‌فرض خاموش است. هرجا روشنش کنی با برچسب «تبلیغ» نشان داده می‌شود و کاربر می‌تواند ببنددش. کلیک‌ها فقط به‌صورت مجموع شمرده می‌شوند، بدون ردیابی کاربر.");
  const field = (label, input) => {
    const wrap = element("label", label + " ");
    wrap.style.display = "block"; wrap.style.margin = "6px 0";
    wrap.append(input); return wrap;
  };
  const text = document.createElement("input"); text.id = "ad-text"; text.maxLength = 280;
  text.placeholder = "متن تبلیغ";
  const link = document.createElement("input"); link.id = "ad-link"; link.placeholder = "https://… لینک";
  const image = document.createElement("input"); image.id = "ad-image"; image.placeholder = "https://… عکس (اختیاری)";
  const template = document.createElement("input"); template.id = "ad-template";
  template.placeholder = "{name} | {text}";
  const label = document.createElement("select"); label.id = "ad-label";
  [["تبلیغ", "تبلیغ"], ["اسپانسر", "اسپانسر"]].forEach(([v, n]) => {
    const o = element("option", n); o.value = v; label.append(o);
  });
  const starts = document.createElement("input"); starts.type = "datetime-local"; starts.id = "ad-starts";
  const ends = document.createElement("input"); ends.type = "datetime-local"; ends.id = "ad-ends";
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "ad-enabled";
  const places = {};
  const placeRow = element("div", "");
  [["sub", "صفحهٔ اشتراک"], ["panel", "پنل"], ["login", "ورود"],
   ["config_name", "نام کانفیگ‌ها"], ["sub_title", "عنوان اشتراک"]].forEach(([key, name]) => {
    const c = document.createElement("input"); c.type = "checkbox"; c.id = "ad-place-" + key;
    places[key] = c;
    const l = element("label", " " + name + "  "); l.prepend(c); placeRow.append(l);
  });
  const stats = element("p", "آمار: —"); stats.id = "ad-stats";
  const save = element("button", "ذخیرهٔ تبلیغ"); save.type = "button";
  const msg = element("span", "");
  const toLocal = (unix) => unix ? new Date(unix * 1000).toISOString().slice(0, 16) : "";
  const show = (data) => {
    const ad = data?.ad || {};
    enabled.checked = !!ad.enabled;
    text.value = ad.text || ""; link.value = ad.link || ""; image.value = ad.image || "";
    template.value = ad.name_template || "{name} | {text}";
    label.value = ad.label || "تبلیغ";
    starts.value = toLocal(ad.starts_unix); ends.value = toLocal(ad.ends_unix);
    Object.keys(places).forEach((k) => { places[k].checked = !!ad.places?.[k]; });
    stats.textContent = `آمار: ${number.format(ad.views || 0)} نمایش، ${number.format(ad.clicks || 0)} کلیک` +
      (data?.live_now ? " · الان زنده است" : " · الان نشان داده نمی‌شود");
  };
  request("/api/ads/admin").then(show, () => {});
  save.addEventListener("click", async () => {
    const payload = {
      enabled: enabled.checked, text: text.value, link: link.value, image: image.value,
      name_template: template.value, label: label.value,
      places: Object.fromEntries(Object.entries(places).map(([k, c]) => [k, c.checked])),
      starts_unix: starts.value ? Math.floor(new Date(starts.value).getTime() / 1000) : 0,
      ends_unix: ends.value ? Math.floor(new Date(ends.value).getTime() / 1000) : 0,
    };
    try {
      const response = await GGSession.request("/api/ads/admin", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      }, "Panel token (GAK_PANEL_TOKEN):");
      if (!response.ok) throw new Error("save failed");
      msg.textContent = "ذخیره شد ✅";
      request("/api/ads/admin").then(show, () => {});
    } catch { msg.textContent = "خطا: متن و لینک https را بررسی کن"; }
  });
  box.append(title, hint, field("روشن باشد", enabled), field("متن", text),
    field("لینک", link), field("عکس", image),
    field("برچسب", label), field("قالب نام کانفیگ ({name} و {text})", template),
    element("p", "کجاها نشان داده شود:"), placeRow,
    field("شروع (اختیاری)", starts), field("پایان (اختیاری)", ends),
    stats, save, msg);
  dashboard.append(box);
}
adsSection();
