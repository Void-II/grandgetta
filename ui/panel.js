"use strict";
/* Grandgetta admin panel v27 — live API only, no sample data. */

"use strict";
/* ================= helpers ================= */
const $ = (s, r) => (r || document).querySelector(s);
const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const faNum = (n) => (n == null || isNaN(n)) ? "—" : Number(n).toLocaleString("fa-IR");
const faDate = (v) => {
  if (!v) return "—";
  const d = new Date(v);
  return isNaN(d) ? esc(v) : d.toLocaleDateString("fa-IR", { year: "numeric", month: "short", day: "numeric" });
};
function fmtBytes(bytes) {
  const b = Number(bytes);
  if (!isFinite(b) || b < 0) return "—";
  const units = ["بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"];
  let v = b, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return faNum(Math.round(v * 10) / 10) + " " + units[i];
}
function fmtUptime(sec) {
  const s = Number(sec);
  if (!isFinite(s) || s < 0) return "—";
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d) return faNum(d) + " روز و " + faNum(h) + " ساعت";
  if (h) return faNum(h) + " ساعت و " + faNum(m) + " دقیقه";
  return faNum(m) + " دقیقه";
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
async function api(path, options) {
  if (!window.GGSession || typeof GGSession.request !== "function") {
    throw new Error("نشست مدیریت در دسترس نیست؛ صفحه را از داخل پنل باز کنید.");
  }
  const opt = { ...(options || {}) };
  if (opt.body && typeof opt.body === "object") {
    opt.headers = { "Content-Type": "application/json", ...(opt.headers || {}) };
    opt.body = JSON.stringify(opt.body);
  }
  const r = await GGSession.request(path, opt, "توکن پنل را وارد کنید");
  if (!r.ok) throw new Error("درخواست ناموفق بود (" + r.status + ")");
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
  dash:     ["داشبورد", "نمای کلی سرویس"],
  users:    ["کاربران", "مدیریت اشتراک‌ها"],
  routes:   ["مسیرها", "۱۵ کانفیگ اشتراک"],
  vpngate:  ["آی‌پی خانگی", "خروجی مسکونی VPNGate"],
  proxy:    ["پروکسی", "MTProto و SOCKS"],
  ads:      ["تبلیغات", "درآمد صفحهٔ اشتراک"],
  rescue:   ["نجات اشتراک", "سرور پشتیبان با رضایت دوطرفه"],
  settings: ["تنظیمات", "ماژول‌ها و مشخصات سرور"],
};
function showPage(id) {
  if (!PAGE_META[id]) return;
  $$(".page").forEach((p) => p.classList.toggle("active", p.id === "page-" + id));
  $$("#side-nav .nav-item, #bottom-nav button").forEach((b) =>
    b.classList.toggle("active", b.dataset.page === id));
  $("#top-title").textContent = PAGE_META[id][0];
  $("#top-crumb").textContent = PAGE_META[id][1];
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
  personal: { label: "شخصی", preset: "simple", scales: ["فقط خودم", "تا ۱۰ نفر", "تا ۱۰۰ نفر"] },
  team:     { label: "تیمی / خانوادگی", preset: "simple", scales: ["تا ۱۰ نفر", "تا ۵۰ نفر", "تا ۵۰۰ نفر"] },
  seller:   { label: "فروشنده", preset: "full", scales: ["تا ۱۰۰ نفر", "تا ۵۰۰ نفر", "تا ۳۰۰۰ نفر"] },
  reseller: { label: "نماینده / ری‌سلر", preset: "full", scales: ["تا ۵۰۰ نفر", "تا ۱۰۰۰ نفر", "تا ۳۰۰۰ نفر"] },
  pro:      { label: "حرفه‌ای", preset: "full", scales: ["تا ۱۰۰ نفر", "تا ۱۰۰۰ نفر", "تا ۳۰۰۰ نفر"] },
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
  if (pl) pl.textContent = GOALS[goal].label + " · " + (preset === "simple" ? "چیدمان ساده" : "چیدمان کامل");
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
  const GOAL_DESC = { personal: "فقط خودم استفاده می‌کنم؛ ساده و خلوت",
    team: "چند نفر ثابت؛ ساده، بدون بخش فروش",
    seller: "اشتراک می‌فروشم؛ اسپانسر و درآمد کامل",
    reseller: "چند سرور و کاربر زیاد؛ کامل",
    pro: "همهٔ ماژول‌ها و تنظیمات فنی" };
  const goalDetail = (g) => {
    const full = GOALS[g].preset === "full";
    const items = [
      full ? "چیدمان کامل: همهٔ بخش‌ها و تنظیمات فنی دیده می‌شوند"
           : "چیدمان ساده: خلوت‌تر، دکمه‌های بزرگ‌تر",
      full ? "بخش فروش، تبلیغات/اسپانسر و نمودارها فعال و قابل تنظیم‌اند"
           : "بخش فروش و تبلیغات و نمودارها پنهان‌اند؛ حذف نمی‌شوند",
      "سقف تقریبی این هدف: " + GOALS[g].scales[GOALS[g].scales.length - 1],
      "هدف هر وقت از تنظیمات قابل تغییر است؛ داده‌ای پاک نمی‌شود",
    ];
    return '<ul class="goal-detail" hidden>' +
      items.map((t) => "<li>" + esc(t) + "</li>").join("") + "</ul>";
  };
  overlay.innerHTML = '<div class="goal-box card"><div id="goal-step-goal">' +
    "<h2>هدف تو از این پنل چیست؟</h2>" +
    '<p class="card-sub">همین یک سؤال؛ پنل خودش را با هدفت تنظیم می‌کند و بعداً از تنظیمات قابل تغییر است.</p>' +
    '<div class="goal-grid" id="goal-grid">' +
    Object.keys(GOALS).map((g) => '<div class="goal-card"><button class="goal-pick" data-goal="' + g + '"><b>' +
      GOALS[g].label + "</b><span>" + GOAL_DESC[g] + "</span></button>" +
      '<button class="goal-detail-btn" type="button" aria-expanded="false">جزئیات دقیق</button>' +
      goalDetail(g) + "</div>").join("") +
    '</div></div><div id="goal-step-scale" hidden><h2>تقریباً چند کاربر؟</h2>' +
    '<p class="card-sub">فقط برای تنظیم پیشنهادها؛ عدد دقیق لازم نیست.</p>' +
    '<div class="goal-grid" id="scale-grid"></div>' +
    '<button class="btn btn-ghost" id="scale-skip" type="button">رد کن؛ برو سراغ پنل</button></div></div>';
  document.body.append(overlay);
  $("#goal-grid").addEventListener("click", (e) => {
    const detailBtn = e.target.closest(".goal-detail-btn");
    if (detailBtn) {
      const list = detailBtn.parentElement.querySelector(".goal-detail");
      const open = list.hidden;
      list.hidden = !open;
      detailBtn.setAttribute("aria-expanded", String(open));
      detailBtn.textContent = open ? "بستن جزئیات" : "جزئیات دقیق";
      return;
    }
    const btn = e.target.closest("[data-goal]");
    if (!btn) return;
    applyGoal(btn.dataset.goal);
    $("#goal-step-goal").hidden = true;
    const scaleStep = $("#goal-step-scale");
    scaleStep.hidden = false;
    $("#scale-grid").innerHTML = GOALS[btn.dataset.goal].scales
      .map((t) => '<button class="goal-card" data-scale="' + esc(t) + '"><b>' + esc(t) + "</b></button>").join("");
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
  toast("هدف عوض شد؛ چیدمان پنل تنظیم شد.");
});
initGoal();

/* Runtime capability labels: same unified panel, root or no-root. */
const CAP_FA = { low_ports: "پورت‌های پایین (۴۴۳)", firewall: "فایروال / Kill Switch",
  systemd: "سرویس systemd", package_install: "نصب بسته (OpenVPN)",
  high_port: "پورت بالا", user_folder: "پوشهٔ کاربر، بدون systemd" };
function renderRuntime() {
  const sys = state.system || {};
  state.runtime = sys.runtime || null;
  const label = $("#runtime-label");
  const chips = $("#capability-chips");
  if (!state.runtime) {
    if (label) label.textContent = "در حال تشخیص حالت اجرا…";
    return;
  }
  const root = state.runtime === "root";
  if (label) label.innerHTML = "حالت اجرا: <b>" + (root ? "Root" : "بدون روت") + "</b> (خودکار)";
  if (chips) {
    const caps = sys.capabilities || {};
    chips.innerHTML = Object.keys(CAP_FA).map((k) =>
      '<span class="chip">' + (caps[k] ? "✅ " : "— ") + CAP_FA[k] + "</span>").join("");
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
    ok === null ? "در حال بررسی وضعیت" : ok ? "همه‌چیز مرتب است" : "سرویس نیازمند بررسی است";
  $("#side-health").textContent =
    ok === null ? "در حال بررسی سلامت سرویس…" : ok ? "سرویس سالم است" : "اختلال در سرویس";
  const sys = state.system || {};
  $("#hero-sub").textContent = ok === false
    ? "پاسخ سلامت سرور طبیعی نیست؛ جزئیات در کارت «نیازمند اقدام» آمده است."
    : "اشتراک‌ها از همین پنل مدیریت می‌شوند؛ حالت اجرا (Root یا بدون روت) خودکار تشخیص داده می‌شود و پنل در هر دو یکی است.";
  const chips = [];
  if (sys.version || (state.health && state.health.version))
    chips.push(["نسخه", esc(sys.version || state.health.version)]);
  if (sys.uptime_s != null || sys.uptime_seconds != null || sys.uptime != null)
    chips.push(["آپ‌تایم", fmtUptime(sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime)]);
  if (state.runtime) chips.push(["حالت اجرا", state.runtime === "root" ? "Root" : "بدون روت"]);
  if (state.configs.length) chips.push(["مسیر فعال", faNum(state.configs.length)]);
  $("#hero-chips").innerHTML = chips.map(([k, v]) =>
    '<span class="chip">' + esc(k) + " <b>" + v + "</b></span>").join("");
  const used = state.users.reduce((a, u) => a + userUsed(u), 0);
  const quota = state.users.reduce((a, u) => a + userQuota(u), 0);
  const pct = quota > 0 ? Math.min(100, Math.round(used / quota * 100)) : null;
  $("#usage-pct").textContent = pct === null ? "—" : faNum(pct) + "٪";
  const C = 351.86;
  $("#usage-arc").style.strokeDashoffset = String(C - C * (pct || 0) / 100);
}
function renderStats() {
  const users = state.users, ok = healthOk(), sys = state.system || {};
  const active = users.filter((u) => userOn(u) && !userExpired(u)).length;
  const used = users.reduce((a, u) => a + userUsed(u), 0);
  const quota = users.reduce((a, u) => a + userQuota(u), 0);
  $("#stat-users").textContent = faNum(users.length);
  $("#stat-users-hint").textContent = users.length ? "اشتراک ثبت‌شده" : "هنوز کاربری نیست";
  $("#stat-active").textContent = faNum(active);
  $("#stat-active-hint").textContent = users.length
    ? faNum(users.length - active) + " غیرفعال یا منقضی" : "";
  $("#stat-traffic").textContent = fmtBytes(used);
  $("#stat-traffic-hint").textContent = quota > 0 ? "از سقف کلی " + fmtBytes(quota) : "سقفی ثبت نشده";
  $("#stat-health").textContent = ok === null ? "—" : ok ? "سالم" : "اختلال";
  $("#stat-health-hint").textContent =
    (sys.cpu_percent != null ? "پردازنده " + faNum(Math.round(sys.cpu_percent)) + "٪" : "") +
    (sys.memory_percent != null ? " · حافظه " + faNum(Math.round(sys.memory_percent)) + "٪" : "");
  $("#badge-users").textContent = users.length ? faNum(users.length) : "";
  $("#badge-routes").textContent = state.configs.length ? faNum(state.configs.length) : "";
}

/* ================= render: charts & decisions ================= */
function barRows(rows) {
  if (!rows.length) return '<div class="empty">داده‌ای برای نمایش نیست.</div>';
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
    const p = String(c.protocol || c.type || "نامشخص").toUpperCase();
    byProto[p] = (byProto[p] || 0) + 1;
  });
  $("#proto-bars").innerHTML = barRows(Object.entries(byProto)
    .sort((a, b) => b[1] - a[1])
    .map(([name, value], i) => ({ name, value, label: faNum(value) + " مسیر", alt: i % 2 === 1 })));
}
function renderDecisions() {
  const items = [];
  if (healthOk() === false)
    items.push({ level: "err", title: "سلامت سرویس تأیید نشد",
      sub: "پاسخ /api/health طبیعی نیست؛ لاگ سرویس را بررسی کنید." });
  state.users.forEach((u) => {
    const q = userQuota(u), used = userUsed(u);
    if (userExpired(u))
      items.push({ level: "warn", title: "اشتراک «" + userName(u) + "» منقضی شده",
        sub: "انقضا: " + faDate(userExpiry(u)) });
    else if (q > 0 && used >= q)
      items.push({ level: "err", title: "سقف حجم «" + userName(u) + "» تمام شده",
        sub: fmtBytes(used) + " از " + fmtBytes(q) });
    else if (q > 0 && used / q >= 0.9)
      items.push({ level: "warn", title: "«" + userName(u) + "» به سقف حجم نزدیک است",
        sub: faNum(Math.round(used / q * 100)) + "٪ مصرف شده" });
  });
  if (!state.configs.length && state.health)
    items.push({ level: "warn", title: "هیچ مسیری دریافت نشد",
      sub: "پاسخ /api/configs15 خالی است." });
  if (!state.users.length && state.health)
    items.push({ level: "warn", title: "هنوز کاربری ساخته نشده",
      sub: "از بخش کاربران اولین اشتراک را بسازید." });
  $("#decisions").innerHTML = items.length
    ? items.slice(0, 8).map((d) =>
        '<div class="decision"><span class="dot ' + d.level + '"></span><div>' +
        esc(d.title) + "<small>" + esc(d.sub) + "</small></div></div>").join("")
    : '<div class="empty">موردی نیازمند اقدام نیست. 🎉</div>';
}

/* ================= render: users ================= */
function renderUsers() {
  const body = $("#users-body");
  $("#users-empty").hidden = state.users.length > 0;
  $("#users-sub").textContent = state.users.length
    ? faNum(state.users.length) + " کاربر ثبت شده است." : "فهرست خالی است.";
  body.innerHTML = state.users.map((u) => {
    const used = userUsed(u), quota = userQuota(u);
    const pct = quota > 0 ? Math.min(100, Math.round(used / quota * 100)) : 0;
    const expired = userExpired(u), on = userOn(u);
    const pill = expired ? '<span class="pill warn">منقضی</span>'
      : on ? '<span class="pill ok">فعال</span>' : '<span class="pill err">غیرفعال</span>';
    const id = esc(u.id ?? userName(u));
    return "<tr><td><b>" + esc(userName(u)) + "</b></td>" +
      '<td class="usage-cell"><span class="num">' + fmtBytes(used) + "</span>" +
      (quota > 0 ? '<span class="bar-track" style="display:block"><span class="bar-fill" style="display:block;width:' +
        pct + '%"></span></span>' : "") + "</td>" +
      '<td class="num">' + (quota > 0 ? fmtBytes(quota) : "نامحدود") + "</td>" +
      "<td>" + pill + "</td>" +
      '<td class="num">' + faDate(userExpiry(u)) + "</td>" +
      '<td><div class="row-actions">' +
      '<button class="btn btn-ghost btn-sm" data-user-sub="' + id + '">لینک اشتراک</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-uuid="' + id + '">UUID</button>' +
      '<button class="btn btn-ghost btn-sm" data-user-toggle="' + id + '">' +
        (on ? "غیرفعال‌سازی" : "فعال‌سازی") + "</button>" +
      '<button class="btn btn-danger btn-sm" data-user-delete="' + id + '">حذف</button>' +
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
    toast(created && created.token ? "توکن (فقط همین یک بار): " + created.token : "کاربر ساخته شد.");
    e.target.reset();
    $("#f-quota").value = 50; $("#f-days").value = 30;
    await loadUsers();
    renderAll();
  } catch (err) { toast(err.message || "ساخت کاربر ناموفق بود.", true); }
  finally { btn.disabled = false; }
});
$("#users-body").addEventListener("click", async (e) => {
  const sub = e.target.closest("[data-user-sub]");
  const tgl = e.target.closest("[data-user-toggle]");
  const del = e.target.closest("[data-user-delete]");
  const uuidBtn = e.target.closest("[data-user-uuid]");
  try {
    if (uuidBtn) {
      const name = uuidBtn.dataset.userUuid;
      const cur = await api("/api/users/uuid?name=" + encodeURIComponent(name));
      const input = prompt(
        "UUID فعلی " + name + ":\n" + (cur.uuid || "—") +
        "\n\nUUID دلخواه را وارد کن، یا خالی بگذار تا تصادفی ساخته شود." +
        "\nهشدار: با تغییر UUID لینک قبلی کاربر از کار می‌افتد.",
        cur.uuid || "");
      if (input === null) return;
      if (input.trim() === (cur.uuid || "")) {
        // Unchanged: just copy the current Reality link.
        try {
          if (cur.reality_link) await navigator.clipboard.writeText(cur.reality_link);
          toast(cur.reality_link ? "لینک Reality کپی شد" : "UUID: " + (cur.uuid || "—"));
        } catch { toast(cur.reality_link || ("UUID: " + (cur.uuid || "—"))); }
        return;
      }
      if (!confirm("UUID کاربر «" + name + "» عوض شود؟ لینک قبلی از کار می‌افتد.")) return;
      const r = await api("/api/users/uuid", { method: "POST",
        body: { name, uuid: input.trim() } });
      const link = r.reality_link || "";
      try {
        if (link) await navigator.clipboard.writeText(link);
        toast("UUID جدید: " + r.uuid + (link ? " — لینک Reality کپی شد" : ""));
      } catch { toast("UUID جدید: " + r.uuid + (link ? " — " + link : "")); }
      await loadUsers(); renderAll();
      return;
    } else if (sub) {
      if (!confirm("لینک اشتراک تازه ساخته شود؟ لینک قبلی کاربر از کار می‌افتد.")) return;
      const r = await api("/api/users/sub-link", { method: "POST", body: { name: sub.dataset.userSub } });
      const link = location.origin + r.sub_path;
      try { await navigator.clipboard.writeText(link); toast("لینک اشتراک کپی شد: " + link); }
      catch { toast("لینک اشتراک: " + link); }
      return;
    } else if (tgl) {
      const u = state.users.find((x) => String(x.id ?? userName(x)) === tgl.dataset.userToggle);
      await api("/api/users/disable", { method: "POST", body: { name: tgl.dataset.userToggle, disabled: !(u && userOn(u)) } });
      toast("وضعیت کاربر تغییر کرد.");
    } else if (del) {
      if (!confirm("کاربر «" + del.dataset.userDelete + "» حذف شود؟ این کار برگشت‌پذیر نیست.")) return;
      await api("/api/users/delete", { method: "POST", body: { name: del.dataset.userDelete } });
      toast("کاربر حذف شد.");
    } else return;
    await loadUsers();
    renderAll();
  } catch (err) { toast(err.message || "عملیات ناموفق بود.", true); }
});

/* ================= render: routes ================= */
function renderRoutes() {
  const q = $("#route-search").value.trim().toLowerCase();
  const rows = state.configs.filter((c) => !q ||
    [c.name, c.name_fa, c.country, c.role, c.protocol, c.type, c.transport, c.port].join(" ").toLowerCase().includes(q));
  $("#routes-count").innerHTML = "<b>" + faNum(rows.length) + "</b> از " + faNum(state.configs.length) + " مسیر";
  $("#routes-empty").hidden = rows.length > 0;
  $("#routes-body").innerHTML = rows.map((c) => {
    const on = c.enabled !== false && c.status !== "disabled";
    return "<tr><td><b>" + esc(c.name_fa || c.name || c.remark || "—") + "</b></td>" +
      '<td><span class="mono">' + esc(String(c.protocol || c.type || "—").toUpperCase()) + "</span></td>" +
      '<td class="num">' + (c.port != null ? faNum(c.port) : "—") + "</td>" +
      '<td><span class="mono">' + esc(c.transport || c.network || "—") + "</span></td>" +
      "<td>" + (on ? '<span class="pill ok">فعال</span>' : '<span class="pill err">غیرفعال</span>') + "</td></tr>";
  }).join("");
}
$("#route-search").addEventListener("input", renderRoutes);

/* ================= render: settings & specs ================= */
const SETTING_DEFS = [
  ["registration_open", "ثبت‌نام آزاد", "کاربران جدید بدون دعوت‌نامه اشتراک بسازند"],
  ["vpngate_enabled", "آی‌پی خانگی (VPNGate)", "خروجی مسکونی از داوطلب‌های VPNGate"],
  ["proxy_enabled", "پروکسی", "MTProto و SOCKS برای تلگرام و دیگران"],
  ["ads_enabled", "تبلیغات", "نمایش تبلیغ در صفحهٔ اشتراک"],
  ["auto_switch", "تعویض خودکار مسیر", "اگر مسیری روی شبکه‌ای کار نکرد، مسیر سالم جایگزین شود"],
  ["traffic_counting", "شمارش ترافیک", "قطع خودکار اشتراک هنگام تمام‌شدن سقف حجم"],
  ["auto_update", "آپدیت خودکار روزانه", "هر روز نسخهٔ تازه بررسی و نصب شود (پیش‌فرض روشن)"],
];
const SETTING_FA = {privacy:"حریم خصوصی",block_http:"بستن HTTP",dns_encrypted_only:"فقط DNS رمزنگاری‌شده",no_log:"بدون لاگ",ultra:"حالت Ultra",ultra_fail_closed:"Ultra بسته هنگام خطا",ultra_healthcheck:"بررسی سلامت Ultra",core:"هستهٔ موتور",smart:"انتخاب هوشمند",padding:"پدینگ ترافیک",sni_rotation:"چرخش SNI",fingerprint_random:"اثر انگشت تصادفی",leak_test:"تست نشت",integrity_hash:"هش یکپارچگی",kill_switch:"Kill Switch",per_user_cap:"سقف هر کاربر",rate_limit:"محدودیت نرخ",encrypted_backup:"بکاپ رمزنگاری‌شده",auto_backup:"بکاپ خودکار",auto_update:"آپدیت خودکار روزانه",update_rollback:"بازگشت آپدیت",cdn_fronting:"فرانت CDN",clean_ip_scan:"اسکن آی‌پی تمیز",fragment:"فرگمنت",backup_failover:"خروجی پشتیبان",ip_rotation:"چرخش آی‌پی",proto_reality:"پروتکل Reality",proto_xhttp:"پروتکل XHTTP",proto_grpc:"پروتکل gRPC",proto_trojan:"پروتکل Trojan",proto_ss2022:"پروتکل Shadowsocks 2022",proto_hysteria2:"پروتکل Hysteria2",proto_wireguard:"پروتکل WireGuard",proto_tuic:"پروتکل TUIC",proto_mtproto:"پروتکل MTProto",proto_socks:"پروتکل SOCKS",proto_http_proxy:"پروکسی HTTP",proto_cdn:"پروتکل CDN",proto_warp:"خروجی WARP",proto_tor_exit:"خروجی Tor",proto_stealth:"پروتکل Stealth",ipv4_tunnel:"تونل IPv4",ipv6_tunnel:"تونل IPv6"};
let draftSettings = {};
function renderSettings() {
  const s = state.settings || {};
  draftSettings = { ...s };
  const defs = Object.keys(s).filter((k) => typeof s[k] === "boolean").length
    ? Object.keys(s).filter((k) => typeof s[k] === "boolean").map((k) => [k, SETTING_FA[k] || k, ""])
    : SETTING_DEFS;
  $("#settings-rows").innerHTML = defs.map(([key, title, desc]) => {
    const on = s[key] === true;
    return '<div class="switch-row"><div class="switch-text"><b>' + esc(title) + "</b><span>" +
      esc(desc) + '</span></div><button class="switch" role="switch" aria-checked="' + on +
      '" data-setting="' + key + '" aria-label="' + esc(title) + '"></button></div>';
  }).join("") + backupFieldsHtml();
}
const BACKUP_FIELDS = [
  ["auto_backup_interval_hours","فاصلهٔ بکاپ (ساعت)","24","number"],
  ["auto_backup_retention_days","نگهداری بکاپ (روز)","30","number"],
  ["auto_backup_keep","حداکثر تعداد بکاپ","30","number"],
  ["auto_backup_compression","فشرده‌سازی","auto","select:auto,zstd,xz,gzip"],
  ["auto_backup_max_delay_hours","حداکثر تعویق هنگام شلوغی (ساعت)","6","number"],
  ["auto_backup_idle_load","آستانهٔ بار خلوت","1","number"],
  ["auto_backup_destination","مقصد بکاپ","local","select:local,drive,s3,webdav"],
  ["auto_backup_dir","پوشهٔ بکاپ","","text"],
];
function backupFieldsHtml(){
  const fields = state.fields || {};
  return '<h3>بکاپ خودکار</h3>' + BACKUP_FIELDS.map(([key,title,def,kind])=>{
    const v = fields[key] != null && fields[key] !== "" ? fields[key] : def;
    const input = kind.startsWith("select:")
      ? '<select data-backup-field="'+key+'">'+kind.slice(7).split(",").map(o=>'<option value="'+o+'"'+(o===v?" selected":"")+'>'+o+'</option>').join("")+'</select>'
      : '<input data-backup-field="'+key+'" type="'+kind+'" value="'+esc(v)+'" placeholder="'+esc(def)+'">';
    return '<label class="switch-row"><span class="switch-text"><b>'+esc(title)+'</b></span>'+input+'</label>';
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
    toast("ذخیره شد؛ با ری‌استارت یا نصب بعدی اعمال می‌شود.");
  } catch (err) { toast(err.message || "ذخیرهٔ تنظیمات ناموفق بود.", true); }
});
$("#reset-settings").addEventListener("click", async () => {
  try { await loadSettings(); renderSettings(); toast("تنظیمات از سرور بازخوانی شد."); }
  catch (err) { toast(err.message || "بازخوانی ناموفق بود.", true); }
});
function renderSpecs() {
  const sys = state.system || {};
  const rows = [
    ["نسخه", sys.version], ["هسته", sys.core],
    ["حالت اجرا", sys.runtime ? (sys.runtime === "root" ? "Root (خودکار)" : "بدون روت (خودکار)") : null],
    ["رم پنل", sys.rss_mb != null ? faNum(sys.rss_mb) + " MB" : null],
    ["رم آزاد سیستم", sys.mem_available_kb ? faNum(Math.round(sys.mem_available_kb/1024)) + " MB" : null],
    ["لود سرور", sys.load1 != null ? faNum(sys.load1) : null],
    ["آپ‌تایم", (sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime) != null ? fmtUptime(sys.uptime_s ?? sys.uptime_seconds ?? sys.uptime) : null],
    ["پردازنده", sys.cpu_percent != null ? faNum(Math.round(sys.cpu_percent)) + "٪" : null],
    ["حافظه", sys.memory_percent != null ? faNum(Math.round(sys.memory_percent)) + "٪" : null],
    ["دیسک", sys.disk_percent != null ? faNum(Math.round(sys.disk_percent)) + "٪" : null],
    ["نام میزبان", sys.hostname], ["دامنه", sys.domain],
  ].filter(([, v]) => v != null && v !== "");
  $("#specs").innerHTML = rows.length
    ? rows.map(([k, v]) => '<div class="spec"><dt>' + esc(k) + "</dt><dd>" + esc(v) + "</dd></div>").join("")
    : '<div class="empty">مشخصاتی از سرور دریافت نشد.</div>';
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
    toast(failed[0].reason?.message || "اتصال به سرور برقرار نشد.", true);
  else if (failed.length)
    toast("بخشی از داده‌ها دریافت نشد (" + faNum(failed.length) + " مورد).", true);
}
$("#refresh-btn").addEventListener("click", loadAll);
renderAll();
loadAll();

// --- module sections (VPNGate / ads / proxy) into their v27 slots ---
const dashboard = document.querySelector("[data-dashboard]");
const byId = (id) => document.getElementById(id);
const number = new Intl.NumberFormat("fa-IR", { maximumFractionDigits: 2 });
function element(tag, value, className) { const n=document.createElement(tag); n.textContent=value; if(className)n.className=className; return n; }
async function request(path){ const r=await GGSession.request(path,{cache:"no-store",timeoutMs:8000},"توکن پنل را وارد کنید"); if(!r.ok)throw new Error(String(r.status)); return r.json(); }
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
  const risks = element("p", "⚠️ ریسک امنیتی: داوطلب مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند و می‌تواند بدخواه باشد؛ برای کار حساس (بانک، حساب اصلی، رمز) استفاده نکن. توجه: مسیریابی کانفیگ‌های کاربران به این تونل و Kill Switch هنوز پیاده‌سازی و اثبات نشده‌اند؛ فعلاً فقط اتصال و تأیید خروجی انجام می‌شود، پس روی آن برای ترافیک حساس حساب نکن.");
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
  document.getElementById("vpngate-slot")?.replaceChildren(box);
  poll();
  setInterval(() => { if (!document.hidden) poll(); }, 10000);
}
vpngateSection();

// --- Owner ads (monetization): admin settings ---
function adsSection() {
  if (!dashboard || byId("gg-note-admin")) return;
  const box = element("section", "", "card");
  box.id = "gg-note-admin";
  const title = element("h2", "GrandSponsor — اسپانسر و درآمدزایی");
  const hint = element("p", "تبلیغ خودت را اینجا بگذار؛ پیش‌فرض خاموش است. هرجا روشنش کنی با برچسب «تبلیغ» یا «اسپانسر» نشان داده می‌شود و کاربر می‌تواند ببنددش. آمار فقط مجموع نمایش و کلیک است، بدون ردیابی کاربر.", "hint");
  const field = (label, input, wide) => {
    const wrap = element("label", "", "f" + (wide ? " full" : ""));
    wrap.append(element("span", label), input);
    return wrap;
  };
  const text = document.createElement("input"); text.id = "ad-text"; text.maxLength = 280;
  text.placeholder = "مثلاً: خرید اشتراک پرسرعت — همین حالا";
  const link = document.createElement("input"); link.id = "ad-link"; link.dir = "ltr";
  link.placeholder = "https://example.com/buy";
  const image = document.createElement("input"); image.id = "ad-image"; image.dir = "ltr";
  image.placeholder = "https://…/banner.png (اختیاری)";
  const template = document.createElement("input"); template.id = "ad-template"; template.dir = "ltr";
  template.placeholder = "{name} | {text}";
  const label = document.createElement("select"); label.id = "ad-label";
  [["تبلیغ", "تبلیغ"], ["اسپانسر", "اسپانسر"]].forEach(([v, n]) => {
    const o = element("option", n); o.value = v; label.append(o);
  });
  const starts = document.createElement("input"); starts.type = "datetime-local"; starts.id = "ad-starts";
  const ends = document.createElement("input"); ends.type = "datetime-local"; ends.id = "ad-ends";
  const sponsors = document.createElement("textarea"); sponsors.id = "note-sponsors"; sponsors.rows = 4;
  sponsors.placeholder = "هر خط یک اسپانسر: نام | متن | لینک https | عکس https (حداکثر ۱۰، چرخشی)";
  const rotateH = document.createElement("input"); rotateH.type = "number"; rotateH.min = "1"; rotateH.max = "24"; rotateH.value = "1";
  const freeGb = document.createElement("input"); freeGb.type = "number"; freeGb.min = "0"; freeGb.placeholder = "۱۰۰";
  const freeDays = document.createElement("input"); freeDays.type = "number"; freeDays.min = "0"; freeDays.placeholder = "۳۰";
  const donateEnabled = document.createElement("input"); donateEnabled.type = "checkbox"; donateEnabled.id = "note-donate-enabled";
  const donateLink = document.createElement("input"); donateLink.id = "note-donate-link"; donateLink.dir = "ltr";
  donateLink.placeholder = "https://example.com/support";
  const donateText = document.createElement("input"); donateText.id = "note-donate-text"; donateText.maxLength = 120;
  donateText.placeholder = "حمایت از اینترنت آزاد";
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "ad-enabled";
  const imageExternal = document.createElement("input");
  imageExternal.type = "checkbox"; imageExternal.id = "ad-image-external";
  const switchRow = element("div", "", "set-row");
  const switchTx = element("div", "", "tx");
  switchTx.append(element("b", "تبلیغ روشن باشد"),
    element("span", "خاموش یعنی هیچ تبلیغی هیچ‌جا نشان داده نمی‌شود."));
  const switchLabel = element("label", "", "switch");
  switchLabel.append(enabled, element("i", ""));
  switchRow.append(switchTx, switchLabel);
  const places = {};
  const placeRow = element("div", "", "checks");
  [["sub", "صفحهٔ اشتراک"], ["panel", "پنل"], ["login", "ورود"],
   ["config_name", "نام کانفیگ‌ها"], ["sub_title", "عنوان اشتراک"]].forEach(([key, name]) => {
    const c = document.createElement("input"); c.type = "checkbox"; c.id = "ad-place-" + key;
    places[key] = c;
    const l = element("label", "", "check-chip");
    l.append(c, element("span", name));
    placeRow.append(l);
  });
  const stats = element("div", "", "stats-row"); stats.id = "ad-stats";
  const statCard = (value, name) => {
    const d = element("div", "", "stat");
    d.append(element("div", name, "lbl"), element("div", value, "val"));
    return d;
  };
  const live = element("span", "—", "pill");
  const save = element("button", "ذخیرهٔ تبلیغ", "btn"); save.type = "button";
  const msg = element("span", "", "mut");
  const actions = element("div", "", "row");
  actions.append(save, live, msg);
  // Live preview: exactly the banner users will see.
  const preview = element("div", "", "note-preview");
  const previewBanner = element("aside", "", "gg-note");
  const previewLabel = element("span", "تبلیغ", "pill gg-note-label");
  const previewBody = element("div", "", "gg-note-body");
  const previewText = element("div", "متن تبلیغ تو اینجا دیده می‌شود", "gg-note-text");
  const previewCta = element("span", "مشاهده", "gg-note-cta");
  const previewCol = element("div", "", "gg-note-col");
  previewCol.append(previewLabel, previewText);
  previewBody.append(previewCol, previewCta);
  const previewSupport = element("div", "", "gg-note-support");
  const previewSupportTx = element("span", "این VPN رایگان با حمایت کاربران زنده می‌ماند.");
  const previewSupportCta = element("span", "حمایت از اینترنت آزاد", "gg-note-support-cta");
  previewSupport.append(previewSupportTx, previewSupportCta);
  previewBanner.append(previewBody, previewSupport);
  preview.append(element("span", "پیش‌نمایش زنده", "lbl"), previewBanner);
  const paintPreview = () => {
    previewLabel.textContent = label.value || "تبلیغ";
    previewText.textContent = text.value || "متن تبلیغ تو اینجا دیده می‌شود";
    previewBanner.style.opacity = enabled.checked || donateEnabled.checked ? "1" : ".45";
    previewSupport.style.display = donateEnabled.checked ? "" : "none";
    previewSupportCta.textContent = donateText.value || "حمایت از اینترنت آزاد";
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
      statCard(number.format(ad.views || 0), "نمایش"),
      statCard(number.format(ad.clicks || 0), "کلیک"),
      statCard(number.format(ad.reports || 0), "گزارش تبلیغ"));
    live.className = "pill" + (data?.live_now ? " ok" : "");
    live.textContent = data?.live_now ? "الان زنده است" : "الان نشان داده نمی‌شود";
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
      }, "Panel token (GAK_PANEL_TOKEN):");
      if (!response.ok) throw new Error("save failed");
      msg.textContent = "ذخیره شد ✅";
      request("/api/note/admin").then(show, () => {});
    } catch { msg.textContent = "خطا: متن و لینک‌های https (از جمله لینک حمایت) را بررسی کن"; }
  });
  const grid = element("div", "", "form-grid");
  grid.append(field("متن تبلیغ", text, true), field("لینک", link), field("عکس (اختیاری)", image),
    field("برچسب", label), field("قالب نام کانفیگ — {name} و {text}", template),
    field("شروع (اختیاری)", starts), field("پایان (اختیاری)", ends),
    field("اسپانسرهای محلی چرخشی — هر خط: نام | متن | لینک", sponsors, true),
    field("چرخش اسپانسر (ساعت)", rotateH),
    field("اشتراک رایگان اسپانسری — حجم گیگ (۰ = خاموش)", freeGb),
    field("اشتراک رایگان — روز", freeDays),
    field("لینک حمایت/دونیت کنار اشتراک رایگان — فقط https", donateLink),
    field("متن دکمهٔ حمایت (اختیاری)", donateText));
  const donateRow = element("label", "", "check-chip");
  donateRow.append(donateEnabled, element("span", "لینک حمایت در صفحهٔ اشتراک نشان داده شود (حتی بدون اسپانسر)"));
  // Revenue simulator (hypothetical numbers, not market rates).
  const sim = element("div", "", "form-grid");
  const simIn = {};
  [["users", "کاربران فعال", 1000], ["server_cost", "هزینهٔ ماهانهٔ سرور ($)", 20],
   ["sponsors", "تعداد اسپانسر", 3], ["pay_each", "پرداخت هر اسپانسر ($)", 5]
  ].forEach(([k, name, v]) => {
    const i = document.createElement("input"); i.type = "number"; i.min = "0"; i.value = v;
    simIn[k] = i; sim.append(field(name, i));
  });
  const simOut = element("p", "شبیه‌ساز درآمد اسپانسر — اعداد فرضی‌اند، نرخ واقعی بازار نیستند.", "hint");
  const simBtn = element("button", "محاسبهٔ شبیه‌ساز", "btn"); simBtn.type = "button";
  simBtn.addEventListener("click", async () => {
    try {
      const r = await GGSession.request("/api/note/simulate", {
        method: "POST", cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(Object.fromEntries(
          Object.entries(simIn).map(([k, i]) => [k, Number(i.value) || 0]))),
      }, "Panel token (GAK_PANEL_TOKEN):");
      const d = await r.json();
      simOut.textContent = r.ok
        ? `درآمد ماهانه $${d.revenue} · مازاد $${d.surplus} · پوشش هزینه ${Math.round(d.coverage_pct)}٪ · به‌ازای هزار کاربر $${d.per_1000_users.toFixed(2)} (فرضی)`
        : "خطا در شبیه‌ساز";
    } catch { simOut.textContent = "خطا در شبیه‌ساز"; }
  });
  box.append(title, hint, switchRow, grid, donateRow,
    (() => { const l = element("label", "", "check-chip");
      l.append(imageExternal, element("span",
        "بارگذاری مستقیم عکس از سرور خارجی (اختیاری — پیش‌فرض خاموش)")); return l; })(),
    element("p", "⚠️ حریم خصوصی عکس: پیش‌فرض، عکس اسپانسر روی همین سرور میزبانی و کش می‌شود و بازدیدکننده فقط از همین دامنه دانلودش می‌کند؛ میزبان خارجی عکس آی‌پی بازدیدکننده را نمی‌بیند. فقط اگر گزینهٔ بالا را خودت روشن کنی، مرورگر کاربر عکس را مستقیم از سرور خارجی می‌گیرد و آن میزبان آی‌پی بازدیدکننده را می‌بیند.", "hint"),
    element("p", "کجاها نشان داده شود؟", "lbl"), placeRow,
    stats, actions, preview,
    element("p", "شبیه‌ساز درآمد", "lbl"), sim, simBtn, simOut);
  document.getElementById("ads-slot")?.replaceChildren(box);
}
adsSection();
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
  const risks = element("p", "⚠️ ریسک امنیتی: صاحب پروکسی مقصد و متادیتای ترافیک و متن رمزنشده را می‌بیند؛ پروکسی رایگانِ غریبه‌ها می‌تواند شنود کند و برای بانک و حساب اصلی ممنوع است. پنل خودش از فهرست‌های رایگان پروکسی برنمی‌دارد؛ فقط پروکسی‌ای را که خودت چسبانده‌ای تست می‌کند. اگر تست شکست بخورد، خروجی خودکار خاموش می‌شود. در حالت سندباکس این پروکسی واقعاً خروجی sing-box می‌شود (fail-closed)؛ بیرون سندباکس فقط قالب خروجی است. تبلیغ هم در اسم کانفیگ و اشتراک و پنل با برچسب انتخابی تو («تبلیغ» یا «اسپانسر») نشان داده می‌شود.");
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
  const title = element("h2", "خروجی‌های بالادستی (GrandBridge)");
  const hint = element("p", "هر منبع اتصال یک «خروجی استاندارد» می‌شود: Firefox VPN، Tor، WARP، SSH، VPNGate، WebRTC، HTTP یا SOCKS5. برای هر گروه کاربر خروجی جدا بگذار؛ انتخاب برای هر کاربر ثابت می‌ماند. محدودیت واقعی: Firefox فقط TCP و پورت‌های وب (۸۰/۴۴۳/۸۰۸۰/۸۴۴۳) است و UDP ندارد، Tor هم UDP ندارد؛ DNS فقط از بالادستی حل می‌شود و اگر خروجی سالم نباشد مسیر بسته می‌شود و مستقیم نمی‌رود. پیش‌فرض خاموش است و وقتی خاموش است هیچ رم و CPU اضافه‌ای مصرف نمی‌کند. در حالت سندباکس خروجی فعال واقعاً از sing-box مسیریابی می‌شود؛ Psiphon باینری جداگانه می‌خواهد و WARP/Firefox با کانفیگ WireGuard یا ثبت خودکار WARP کار می‌کنند.");
  const mk = (label, input) => { const w = element("div", "", "field");
    w.append(element("label", label), input); return w; };
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "bridge-enabled";
  const allowDirect = document.createElement("input"); allowDirect.type = "checkbox"; allowDirect.id = "bridge-allow-direct";
  const kind = document.createElement("select"); kind.id = "bridge-kind";
  [["firefox", "Firefox VPN (فقط وب، بدون UDP)"], ["tor", "Tor (بدون UDP)"],
   ["warp", "WARP"], ["ssh", "SSH (بدون UDP)"], ["vpngate", "VPNGate"],
   ["webrtc", "WebRTC (آزمایشی)"], ["http", "HTTP Proxy"], ["socks5", "SOCKS5"],
   ["psiphon", "Psiphon (باینری جدا، بدون UDP)"]]
    .forEach(([v, n]) => { const o = element("option", n); o.value = v; kind.append(o); });
  const label = document.createElement("input"); label.id = "bridge-label";
  label.placeholder = "نام خروجی، مثل firefox-de";
  const host = document.createElement("input"); host.id = "bridge-host";
  host.placeholder = "127.0.0.1"; host.dir = "ltr";
  const num = (id, val) => { const i = document.createElement("input");
    i.type = "number"; i.id = id; i.value = val; i.min = "0"; return i; };
  const port = num("bridge-port", 1080);
  const group = num("bridge-group", 0);
  const quota = num("bridge-quota", 50000);
  const wg = document.createElement("textarea"); wg.id = "bridge-wg";
  wg.placeholder = "کانفیگ WireGuard برای WARP/Firefox (اختیاری) — [Interface]...";
  wg.dir = "ltr"; wg.rows = 4; wg.autocomplete = "off";
  const status = element("p", "وضعیت: —"); status.id = "bridge-status";
  const btn = (text, fn) => { const b = element("button", text, "btn"); b.type = "button";
    b.addEventListener("click", () => fn().then(show, poll)); return b; };
  const save = btn("ذخیرهٔ ماژول", () => vpngatePost("/api/bridge/admin", {
    enabled: enabled.checked, allow_direct: allowDirect.checked,
  }));
  const add = btn("افزودن و تست خروجی", () => vpngatePost("/api/bridge/exit", {
    kind: kind.value, label: label.value.trim(), host: host.value.trim(),
    port: Number(port.value), group: Number(group.value),
    quota_mb: Number(quota.value), wg_config: wg.value.trim(),
  }).then((d) => { wg.value = ""; return d; }));
  const activate = btn("فعال‌سازی خروجی", () => vpngatePost("/api/bridge/activate", {
    label: label.value.trim(),
  }));
  const deactivate = btn("خاموش‌کردن خروجی فعال", () =>
    vpngatePost("/api/bridge/deactivate", {}));
  const exitTest = btn("تست خروجی واقعی", () => vpngatePost("/api/bridge/test", {
    label: label.value.trim(),
  }));
  const warpReg = btn("ثبت خودکار WARP", () => vpngatePost("/api/bridge/warp-register", {
    label: label.value.trim() || "warp",
  }));
  const probe = btn("تست سلامت همه", () => vpngatePost("/api/bridge/probe", {}));
  const show = (data) => {
    const v = data?.bridge || data;
    if (!v || typeof v !== "object" || !("exits" in v)) { poll(); return; }
    enabled.checked = !!v.enabled;
    allowDirect.checked = !!v.allow_direct;
    const rows = (v.exits || []).map((e) =>
      `${e.label} (${e.kind})${v.active_label === e.label ? " ●فعال" : ""} گروه ${faNum(e.group)} — ${e.healthy ? "سالم ✅" : "ناسالم ❌"}${e.exit_ip ? " · خروجی " + e.exit_ip + " (" + (e.exit_country || "—") + ")" : ""}${e.last_error ? " · " + e.last_error : ""}`);
    status.textContent = "وضعیت: " + (v.enabled ? "روشن" : "خاموش")
      + ` — ${faNum(v.healthy_count)} خروجی سالم از ${faNum((v.exits || []).length)}`
      + (rows.length ? " · " + rows.join(" | ") : " · هنوز خروجی‌ای نیست");
  };
  const poll = () => request("/api/bridge").then(show, () => {});
  const grid = element("div", "", "form-grid");
  grid.append(mk("روشن", enabled), mk("اجازهٔ مستقیم هنگام خطا (خطرناک)", allowDirect),
    mk("نوع منبع", kind), mk("نام خروجی", label), mk("میزبان آداپتر", host),
    mk("پورت", port), mk("گروه (۰ = همه)", group), mk("سهمیه (مگابایت)", quota),
    mk("WireGuard (WARP/Firefox)", wg));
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
  box.append(element("h2", "نمودار و آمار"));
  const stats = element("p", "آمار: —"); stats.id = "chart-stats";
  const bars = element("div", ""); bars.id = "chart-bars";
  const note = element("p", "نمودار از مصرف واقعی کاربران و کانفیگ‌های زنده کشیده می‌شود؛ دادهٔ ساختگی نیست. آی‌پی خانگی VPNGate و پروکسی خروجی در بخش‌های پایین همین پنل با یک کلیک فعال می‌شوند.");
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
      stats.textContent = `کاربران: ${number.format(u.total ?? users.length)} · مصرف کل: ${number.format(usedGb)} GB · کانفیگ: ${number.format(configs.length)} · کشور: ${number.format(countries)}`;
      bars.replaceChildren();
      const top = topUsers(users, 8, (x) => x.used_bytes || 0);
      const max = Math.max(0, ...top.map((x) => (x.used_bytes || 0) / 1073741824));
      if (top.length) {
        bars.append(element("h3", "مصرف کاربران (GB)"));
        top.forEach((x) => bars.append(bar(x.name, (x.used_bytes || 0) / 1073741824, max, " GB")));
      }
      const byProto = {};
      configs.forEach((x) => { const k = (x.protocol || "?").toUpperCase(); byProto[k] = (byProto[k] || 0) + 1; });
      const pmax = Math.max(0, ...Object.values(byProto));
      if (pmax) {
        bars.append(element("h3", "کانفیگ‌ها بر اساس پروتکل"));
        Object.entries(byProto).forEach(([k, v]) => bars.append(bar(k, v, pmax, "")));
      }
      if (!top.length && !pmax) bars.append(element("p", "هنوز داده‌ای برای نمودار نیست."));
    } catch { stats.textContent = "آمار در دسترس نیست"; }
  };
  draw();
  setInterval(() => {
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
  const title = element("h2", "نجات اشتراک (GrandRescue)");
  const hint = element("p", "پیش‌فرض خاموش. هر دو مدیر باید روشن کنند و با کد دعوت یک‌بارمصرف جفت شوند. سرور اصلی فقط هش توکن و حجم/انقضا را می‌فرستد (نه توکن خام، نه کلید کانفیگ)؛ پشتیبان کانفیگ خودش را می‌دهد و سقف کاربر/حجم/روز را مدیر پشتیبان تعیین می‌کند. هرکدام هر لحظه می‌توانند لغو کنند.");
  const mk = (label, input) => { const w = element("div", "", "field");
    w.append(element("label", label), input); return w; };
  const enabled = document.createElement("input"); enabled.type = "checkbox"; enabled.id = "rescue-enabled";
  const role = document.createElement("select"); role.id = "rescue-role";
  [["backup", "پشتیبان (نجات می‌دهد)"], ["primary", "اصلی (نجات داده می‌شود)"]].forEach(([v, n]) => {
    const o = element("option", n); o.value = v; role.append(o);
  });
  const peerUrl = document.createElement("input"); peerUrl.id = "rescue-peer-url";
  peerUrl.placeholder = "https://panel.example.com"; peerUrl.dir = "ltr";
  const peerName = document.createElement("input"); peerName.id = "rescue-peer-name";
  peerName.placeholder = "نام سرور مقابل";
  const num = (id, val) => { const i = document.createElement("input");
    i.type = "number"; i.id = id; i.value = val; i.min = "0"; return i; };
  const maxUsers = num("rescue-max-users", 100);
  const rescueGb = num("rescue-gb", 10);
  const rescueDays = num("rescue-days", 7);
  const threshold = num("rescue-threshold", 3);
  const inviteCode = document.createElement("input"); inviteCode.id = "rescue-invite-code";
  inviteCode.placeholder = "کد دعوت مدیر مقابل"; inviteCode.dir = "ltr";
  const status = element("p", "وضعیت: —"); status.id = "rescue-status";
  const btn = (label, fn) => { const b = element("button", label, "btn"); b.type = "button";
    b.addEventListener("click", () => fn().then(show, poll)); return b; };
  const save = btn("ذخیره", () => vpngatePost("/api/rescue/admin", {
    enabled: enabled.checked, role: role.value,
    peer_url: peerUrl.value.trim(), peer_name: peerName.value.trim(),
    max_rescued_users: Number(maxUsers.value), rescue_gb: Number(rescueGb.value),
    rescue_days: Number(rescueDays.value), fail_threshold: Number(threshold.value),
  }));
  const invite = btn("ساخت کد دعوت", async () => {
    const r = await vpngatePost("/api/rescue/invite", {});
    inviteCode.value = r.invite_code || "";
    status.textContent = "کد دعوت (فقط همین یک بار، ۱۵ دقیقه): " + (r.invite_code || "—");
    return r;
  });
  const accept = btn("قبول دعوت و جفت‌شدن", () => vpngatePost("/api/rescue/accept", {
    peer_url: peerUrl.value.trim(), invite_code: inviteCode.value.trim(),
  }));
  const sync = btn("ارسال اسنپ‌شات الان", () => vpngatePost("/api/rescue/sync-now", {}));
  const check = btn("بررسی سلامت سرور اصلی", () => vpngatePost("/api/rescue/check-now", {}));
  const drill = btn("تمرین: شبیه‌سازی سقوط", () => vpngatePost("/api/rescue/simulate", { down: true }));
  const drillOff = btn("پایان تمرین", () => vpngatePost("/api/rescue/simulate", { down: false }));
  const revoke = btn("لغو کامل (فوری)", () => vpngatePost("/api/rescue/revoke", {}));
  const show = (st) => {
    if (!st || typeof st !== "object" || !("enabled" in st)) { poll(); return; }
    enabled.checked = !!st.enabled; role.value = st.role || "backup";
    if (document.activeElement !== peerUrl) peerUrl.value = st.peer_url || "";
    if (document.activeElement !== peerName) peerName.value = st.peer_name || "";
    maxUsers.value = st.max_rescued_users ?? 100;
    rescueGb.value = st.rescue_gb ?? 10;
    rescueDays.value = st.rescue_days ?? 7;
    threshold.value = st.fail_threshold ?? 3;
    status.textContent = "وضعیت: " + (!st.enabled ? "خاموش"
      : !st.paired ? "روشن، هنوز جفت نشده"
      : st.rescue_active ? `نجات فعال است${st.drill ? " (تمرین)" : ""} — ${faNum(st.rescued_users)} کاربر نجات‌یافته`
      : `جفت‌شده با ${st.peer_name || "سرور مقابل"} — ${faNum(st.rescued_users)} کاربر در اسنپ‌شات، خطای پیاپی: ${faNum(st.consecutive_failures)}`)
      + (st.last_error ? ` · آخرین خطا: ${st.last_error}` : "");
  };
  const poll = () => request("/api/rescue/admin").then(show, () => {});
  const grid = element("div", "", "form-grid");
  grid.append(mk("روشن", enabled), mk("نقش", role),
    mk("آدرس سرور مقابل", peerUrl), mk("نام سرور مقابل", peerName),
    mk("سقف کاربر نجات‌یافته", maxUsers),
    mk("حجم نجات هر کاربر (گیگ)", rescueGb), mk("روزهای نجات", rescueDays),
    mk("خطای پیاپی تا فعال‌شدن", threshold), mk("کد دعوت", inviteCode));
  const actions = element("div", "", "row");
  actions.append(save, invite, accept, sync, check, drill, drillOff, revoke);
  box.append(title, hint, grid, actions, status);
  document.getElementById("rescue-slot")?.replaceChildren(box);
  poll();
}
rescueSection();
