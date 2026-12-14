#!/usr/bin/env python3
"""Grandgetta — agent-first control plane.

Every action an agent (or a total beginner) might take is described BEFORE it
runs: what it does, money cost, resource cost, time, risk, downtime,
reversibility, prerequisites, how to verify, and how to roll back.
Output is JSON by default (agents parse it); --fa prints Persian for humans.

Usage:
  python3 scripts/gak_agent.py capabilities
  python3 scripts/gak_agent.py plan install            # full pre-flight card
  python3 scripts/gak_agent.py plan add-cdn --fa
  python3 scripts/gak_agent.py budget                  # env budget vs actions
  python3 scripts/gak_agent.py status [--online]       # services/ports/RAM/disk
  python3 scripts/gak_agent.py health [--online]       # status + verdict + fixes
  python3 scripts/gak_agent.py explain reality         # beginner glossary
  python3 scripts/gak_agent.py doctor "کانفیگ وصل نمیشه"  # symptom -> fix ladder
  python3 scripts/gak_agent.py carriers                # ISP/carrier profiles
  python3 scripts/gak_agent.py prompt install          # copy-paste agent prompt

Budget env (optional): GAK_BUDGET_MONTHLY_USD, GAK_BUDGET_TRAFFIC_GB,
GAK_BUDGET_RAM_MB. plan/budget warn when an action would exceed them.
Exit code: 0 ok, 1 unknown action/topic, 2 budget exceeded / health failures.
"""
import argparse
import json
import os
import shutil
import socket
import subprocess
import sys

# ---------------------------------------------------------------- actions
# money: (min_usd_month, max_usd_month) estimate, 0 = free on existing server.
ACTIONS = {
    "install": dict(
        fa="نصب کامل پنل روی سرور",
        does="3x-ui (ثنایی) + Xray + Tor + MTProto + DNS + فایروال + اینباندها + کاربر اول",
        money=(0, 0), ram_mb=700, disk_mb=2500, minutes=(5, 15),
        risk="medium", downtime="سرور تازه: ندارد؛ سرور در حال کار: کوتاه",
        reversible="بله — بک‌آپ قبل از نصب + حذف سرویس‌ها",
        needs=["سرور لینوکسی (ترجیحاً root)", "اینترنت خروجی سرور", "یک پورت TCP باز (443 ایده‌آل)"],
        verify="gakctl.sh health + checker.py --self + اتصال واقعی از گوشی",
        rollback="بک‌آپ قبل از نصب را برگردان (gakctl.sh restore)؛ سرویس‌های gak-* را stop/disable کن",
        command="bash install.sh",
    ),
    "add-user": dict(
        fa="ساخت کاربر/کانفیگ جدید",
        does="یک کاربر با حجم و تاریخ انقضا روی همهٔ اینباندها + لینک اشتراک",
        money=(0, 0), ram_mb=0, disk_mb=1, minutes=(0, 1),
        risk="low", downtime="ندارد", reversible="بله — حذف/غیرفعال‌کردن کاربر",
        needs=["پنل در حال کار"], verify="لینک اشتراک باز شود و کانفیگ‌ها دیده شوند",
        rollback="کاربر را در پنل حذف کن", command="از پنل یا API (bootstrap_inbounds.py)",
    ),
    "add-domain": dict(
        fa="دامنه + HTTPS",
        does="دامنه (رایگان یا پولی) به IP سرور + گواهی Let's Encrypt + پنل/اشتراک/DoH روی HTTPS",
        money=(0, 15), ram_mb=30, disk_mb=50, minutes=(5, 20),
        risk="low", downtime="ندارد (تا وقتی DNS پخش شود لینک قدیمی کار می‌کند)",
        reversible="بله — برگشت به IP:port",
        needs=["دامنه یا ساب‌دامنه رایگان (docs/fa/fa/free-domains.md)", "پورت 80/443 برای صدور گواهی"],
        verify="https://دامنه باز شود، گواهی معتبر، اشتراک روی دامنه کار کند",
        rollback="تنظیمات دامنه در پنل را خالی کن", command="GAK_DOMAIN=... bash install.sh",
    ),
    "add-cdn": dict(
        fa="CDN (کلادفلر) برای فرار از فیلتر IP",
        does="کانفیگ WS/gRPC پشت CDN؛ IP سرور دیده نمی‌شود",
        money=(0, 0), ram_mb=20, disk_mb=20, minutes=(10, 30),
        risk="medium", downtime="ندارد (کانفیگ اضافه است)",
        reversible="بله — حذف رکورد DNS/اینباند CDN",
        needs=["دامنه روی کلادفلر (رایگان)", "اینباند WS یا gRPC"],
        verify="کانفیگ CDN وصل شود و IP خروجی = سرور باشد",
        rollback="پروکسی کلادفلر را خاموش/رکورد را حذف کن", command="GAK_CDN=1 (bootstrap)",
    ),
    "tor-exit": dict(
        fa="خروجی Tor (کشور دلخواه، پیش‌فرض آمریکا)",
        does="ترافیک از Tor رد می‌شود؛ IP خروجی = کشور انتخابی؛ کندتر ولی IP متفاوت",
        money=(0, 0), ram_mb=250, disk_mb=300, minutes=(2, 5),
        risk="low", downtime="ندارد", reversible="بله — خاموش‌کردن روت Tor",
        needs=["RAM آزاد ~250MB"], verify="tor-ip کشور درست را نشان دهد",
        rollback="روت Tor را در پنل غیرفعال کن", command="gakctl.sh tor-ip / tor-new-ip",
    ),
    "warp-exit": dict(
        fa="خروجی WARP کلادفلر",
        does="IP خروجی کلادفلر؛ برای سایت‌هایی که IP دیتاسنتر را می‌بندند",
        money=(0, 0), ram_mb=80, disk_mb=100, minutes=(3, 10),
        risk="low", downtime="ندارد", reversible="بله",
        needs=["دسترسی UDP خروجی (WireGuard)"], verify="warp-ip مقدار warp=on نشان دهد",
        rollback="سرویس warp را stop کن", command="GAK_WARP=1 bash install.sh",
    ),
    "mtproto": dict(
        fa="پروکسی تلگرام (MTProto)",
        does="لینک tg://proxy برای تلگرام، بدون VPN کامل",
        money=(0, 0), ram_mb=40, disk_mb=30, minutes=(1, 3),
        risk="low", downtime="ندارد", reversible="بله",
        needs=["یک پورت TCP آزاد"], verify="لینک در تلگرام وصل شود (پینگ دیده شود)",
        rollback="سرویس gak-mtproto را stop کن", command="gakctl.sh links",
    ),
    "dns": dict(
        fa="DNS رمزنگاری‌شده (DoH/DoT)",
        does="جلوگیری از DNS leak + Private DNS اندروید + پروفایل آیفون",
        money=(0, 0), ram_mb=30, disk_mb=20, minutes=(2, 5),
        risk="low", downtime="ندارد", reversible="بله",
        needs=["برای DoH/DoT عمومی: دامنه+گواهی"], verify="checker.py --dns/--doh/--dot سبز",
        rollback="سرویس gak-dns را stop کن", command="gakctl.sh dns",
    ),
    "backup": dict(
        fa="بک‌آپ کامل",
        does="دیتابیس پنل + تنظیمات + خلاصه؛ نگه‌داری ۴ نسخهٔ آخر",
        money=(0, 0), ram_mb=0, disk_mb=50, minutes=(0, 2),
        risk="low", downtime="ندارد", reversible="—",
        needs=["فضای دیسک آزاد"], verify="فایل بک‌آپ ساخته و حجمش > 0 باشد",
        rollback="—", command="gakctl.sh backup",
    ),
    "restore": dict(
        fa="برگرداندن بک‌آپ",
        does="دیتابیس و تنظیمات قبلی برمی‌گردد (قبلش از وضع فعلی بک‌آپ گرفته می‌شود)",
        money=(0, 0), ram_mb=0, disk_mb=50, minutes=(1, 3),
        risk="high", downtime="چند ثانیه تا یک دقیقه (ری‌استارت سرویس‌ها)",
        reversible="بله — بک‌آپ وضع فعلی قبل از restore گرفته می‌شود",
        needs=["مسیر بک‌آپ سالم", "تأیید کاربر"], verify="gakctl.sh health + اتصال یک کانفیگ",
        rollback="بک‌آپِ قبل از restore را برگردان", command="gakctl.sh restore <dir>",
    ),
    "restart": dict(
        fa="ری‌استارت سرویس‌ها",
        does="پنل/Tor/MTProto/DNS از نو بالا می‌آیند",
        money=(0, 0), ram_mb=0, disk_mb=0, minutes=(0, 1),
        risk="medium", downtime="۳۰ ثانیه تا ۲ دقیقه قطع برای همهٔ کاربرها",
        reversible="—", needs=["خبر دادن به کاربرها"], verify="gakctl.sh health سبز",
        rollback="لاگ‌ها را ببین: gakctl.sh logs", command="gakctl.sh restart",
    ),
    "second-server": dict(
        fa="سرور دوم (کشور/IP دوم واقعی)",
        does="لوکیشن واقعی دوم؛ تنها راه IP کشور دیگر بدون Tor/WARP",
        money=(0, 10), ram_mb=700, disk_mb=2500, minutes=(10, 20),
        risk="low", downtime="ندارد", reversible="بله — حذف سرور دوم",
        needs=["سرور دوم (رایگان یا ارزان)"], verify="کانفیگ سرور دوم وصل شود، IP کشور دوم",
        rollback="اشتراک سرور دوم را از کاربرها بردار", command="همین install.sh روی سرور دوم",
    ),
    "update": dict(
        fa="آپدیت پنل/Xray",
        does="نسخهٔ جدید ثنایی و هسته؛ قبلش بک‌آپ اجباری",
        money=(0, 0), ram_mb=0, disk_mb=500, minutes=(3, 10),
        risk="high", downtime="۱ تا ۵ دقیقه", reversible="بله — با بک‌آپ قبل از آپدیت",
        needs=["بک‌آپ تازه", "زمان خلوت"], verify="health + اتصال واقعی + اشتراک سالم",
        rollback="نسخهٔ قبلی + restore بک‌آپ", command="اول gakctl.sh backup، بعد آپدیت",
    ),
}

GLOSSARY = {
    "panel": "پنل یعنی صفحهٔ مدیریت وب؛ از آنجا کاربر می‌سازی، حجم می‌دهی، کانفیگ می‌گیری. خودِ VPN نیست، مغز مدیریتی است.",
    "xray": "Xray موتور اصلی است که ترافیک را رد می‌کند؛ پنل فقط آن را تنظیم می‌کند.",
    "config": "کانفیگ یک لینک/متن است که داخل اپ (v2rayNG/Hiddify/Streisand) می‌گذاری تا وصل شوی.",
    "subscription": "لینک اشتراک: یک لینک که همهٔ کانفیگ‌هایت داخلش است و اپ خودش آپدیتش می‌کند. همین یک لینک را نگه دار.",
    "reality": "Reality یعنی ترافیک تو شبیه بازدید از یک سایت واقعی (مثل مایکروسافت) دیده می‌شود؛ قوی‌ترین حالت ضد فیلتر این پنل.",
    "inbound": "اینباند یعنی «درِ ورودی» سرور برای یک پروتکل (مثلاً درِ Reality روی پورت 443).",
    "outbound": "اوت‌باند یعنی ترافیک از کجا بیرون برود: مستقیم، Tor، یا WARP.",
    "sni": "SNI اسمی است که اول اتصال TLS دیده می‌شود؛ در Reality اسم یک سایت واقعی گذاشته می‌شود.",
    "cdn": "CDN واسطه است: کاربر به کلادفلر وصل می‌شود، کلادفلر به سرورت؛ IP سرورت پنهان می‌ماند.",
    "tor": "Tor ترافیک را از چند واسطه رد می‌کند؛ IP خروجی عوض می‌شود ولی سرعت کمتر است.",
    "warp": "WARP خروجی کلادفلر است؛ IP تمیزتر برای سایت‌هایی که IP سرور را می‌بندند.",
    "mtproto": "پروکسی مخصوص خود تلگرام؛ فقط تلگرام را رد می‌کند، نه همهٔ اینترنت را.",
    "dns": "DNS دفترچه تلفن اینترنت است؛ DNS رمزنگاری‌شده یعنی اپراتور نمی‌بیند چه سایت‌هایی را می‌خواهی.",
    "nat": "NAT یعنی سرور IP عمومی مستقیم ندارد و فقط چند پورت به آن می‌رسد (سرورهای رایگان معمولاً این‌طورند).",
    "budget": "بودجه یعنی سقف پول/ترافیک/RAM که اجازه داری مصرف کنی؛ ایجنت قبل از هر حرکت هزینه را با بودجه چک می‌کند.",
}

# symptom keywords -> (cause, fix ladder)
DOCTOR = [
    (["وصل نمیشه", "وصل نمی‌شه", "connect", "timeout", "قطع"],
     "یا IP/پورت فیلتر است، یا سرویس خوابیده، یا کانفیگ قدیمی است.",
     ["اشتراک را در اپ آپدیت کن (Update subscription)",
      "کانفیگ بعدی را امتحان کن (CDN ← XHTTP ← Trojan)",
      "با یک اینترنت دیگر تست کن (وای‌فای ↔ دیتا) تا بفهمی مشکل از اپراتور است یا سرور",
      "ایجنت: gakctl.sh health و checker.py --sub <link>",
      "اگر IP فیلتر شده: نردبان فرار README §6.5 (SNI ← CDN ← IP جدید)"]),
    (["کند", "سرعت", "slow", "پینگ"],
     "معمولاً Tor روشن است، یا سرور دور/شلوغ است، یا اپراتور سرعت را کم کرده.",
     ["کانفیگ مستقیم (Reality) را به‌جای Tor انتخاب کن",
      "gakctl.sh speed روی سرور بگیر؛ اگر سرور کند است مشکل از سرور است",
      "ساعت خلوت دوباره تست کن؛ اگر فقط روی یک اپراتور کند است پروفایل همان اپراتور را ببین (carriers)"]),
    (["تلگرام", "mtproto", "پروکسی تلگرام"],
     "پروکسی تلگرام جدا از VPN است؛ یا سرویسش خوابیده یا پورتش فیلتر است.",
     ["gakctl.sh links لینک تازه بگیر", "سرویس gak-mtproto را چک کن (health)",
      "پورت MTProto را عوض کن (8446 ← 443 اگر آزاد است)"]),
    (["پنل باز نمیشه", "پنل", "panel", "لاگین", "login"],
     "یا سرویس پنل خوابیده، یا پورت پنل فیلتر/بسته است، یا رمز اشتباه است.",
     ["از SSH: systemctl status x-ui", "پورت پنل را با ss -tlnp ببین",
      "اگر از ایران باز نمی‌شود ولی سرور سالم است: پنل را پشت دامنه/CDN ببر یا فقط با VPN خودت بازش کن"]),
    (["اشتراک", "subscription", "آپدیت نمیشه", "کانفیگ نمیاد"],
     "لینک اشتراک یا منقضی شده یا اپ کش قدیمی دارد.",
     ["لینک را در مرورگر باز کن؛ باید متن کدشده ببینی",
      "در اپ اشتراک را حذف و دوباره اضافه کن",
      "حجم/تاریخ کاربر را در پنل چک کن"]),
    (["حجم", "تموم شد", "expired", "منقضی"],
     "حجم یا زمان کاربر تمام شده.",
     ["در پنل حجم/تاریخ را تمدید کن", "اگر خودت هستی: کاربر نامحدود بساز"]),
    (["dns", "سایت باز نمیشه ولی", "leak"],
     "DNS یا نشت دارد یا جواب نمی‌دهد.",
     ["gakctl.sh dns", "در اپ DNS را روی DoH خودت یا 1.1.1.1 بگذار",
      "Private DNS اندروید را با دامنهٔ DoT خودت تنظیم کن"]),
    (["نت ملی", "اینترنت قطع", "قطعی سراسری", "national"],
     "در قطعی بین‌الملل هیچ سرور خارجی‌ای از داخل دسترس‌پذیر نیست؛ این محدودیت فیزیکی است، نه باگ پنل.",
     ["صادقانه: VPN خارجی در نت ملی کار نمی‌کند",
      "تنها مسیرها: سرور داخل ایران (فقط سایت‌های داخلی) یا صبر تا برگشت اینترنت",
      "بعد از برگشت، health بگیر؛ معمولاً خودش برمی‌گردد"]),
]

CARRIERS = {
    "mokhaberat": dict(fa="مخابرات (TCI — ADSL/فیبر/تلفن ثابت)",
        notes="اینترنت ثابت؛ معمولاً پایدارتر از موبایل ولی فیلترینگ SNI/DNS فعال است. CGNAT در بعضی مناطق.",
        try_order=["Reality 443", "XHTTP+Reality", "CDN-WS", "Trojan+Reality"],
        tips=["اگر DNS اذیت می‌کند DoH خودت را روشن کن",
              "IPv6 را در کلاینت خاموش/روشن A/B تست کن",
              "MTU را اگر بسته‌های بزرگ گیر می‌کنند پایین بیاور (1280)"]),
    "irancell": dict(fa="ایرانسل (موبایل/ TD-LTE)",
        notes="موبایل؛ فیلترینگ و محدودیت پروتکل‌ها متغیر و ساعتی است؛ UDP گاهی محدود.",
        try_order=["Reality 443", "CDN-WS/gRPC", "XHTTP", "MTProto برای تلگرام"],
        tips=["Hysteria2 (UDP) روی ایرانسل ناپایدار است؛ TCP را اصلی بگذار",
              "ساعت شلوغی سرعت می‌افتد؛ کانفیگ CDN گاهی بهتر است"]),
    "mci": dict(fa="همراه اول (MCI)",
        notes="موبایل؛ شبیه ایرانسل با تفاوت‌های منطقه‌ای؛ تست واقعی ملاک است.",
        try_order=["Reality 443", "XHTTP+Reality", "CDN-WS"],
        tips=["اگر Reality گیر کرد SNI را عوض کن", "Fragment را در کلاینت A/B تست کن"]),
    "rightel": dict(fa="رایتل",
        notes="موبایل کوچک‌تر؛ رفتار فیلترینگ منطقه‌ای متفاوت.",
        try_order=["Reality 443", "CDN-WS", "Trojan+Reality"],
        tips=["با checker روی همان سیم‌کارت تست کن، حدس نزن"]),
    "shatel": dict(fa="شاتل / آسیاتک / ثابت خصوصی",
        notes="اینترنت ثابت خصوصی؛ معمولاً نزدیک به مخابرات.",
        try_order=["Reality 443", "XHTTP+Reality", "CDN-WS"],
        tips=["DNS اپراتور را با DoH جایگزین کن"]),
    "national": dict(fa="نت ملی / قطعی بین‌الملل",
        notes="هیچ پروتکلی سرور خارجی را در قطعی کامل زنده نمی‌کند.",
        try_order=["—"],
        tips=["فقط سرور داخل ایران برای سرویس‌های داخلی", "بعد از برگشت اینترنت health بگیر"]),
}

PROMPTS = {
    "install": ("این ریپو را روی سرور خودم نصب کن: README را کامل بخوان، اول "
                "`python3 scripts/gak_agent.py plan install` را اجرا و هزینه/ریسک را به من بگو، "
                "بعد با تأیید من نصب کن و با health+checker ثابت کن کار می‌کند. "
                "رمزها را در چت ننویس؛ فقط بگو کجا ذخیره شدند."),
    "fix": ("کانفیگم وصل نمی‌شود. اول `gak_agent.py doctor` و `gakctl.sh health` و "
            "`checker.py --sub <link>` را اجرا کن، علت را با مدرک بگو، ارزان‌ترین راه‌حل را اول امتحان کن، "
            "قبل از هر تغییر هزینه/قطعی‌اش را بگو و بک‌آپ بگیر."),
    "beginner": ("من هیچی بلد نیستم. مثل معلم قدم‌به‌قدم و ساده فارسی توضیح بده؛ هر اصطلاح را اول معنی کن؛ "
                 "قبل از هر قدم بگو چقدر پول/زمان می‌خواهد و اگر خراب شد راه برگشت چیست؛ "
                 "یک قدم در هر پیام و منتظر «انجام شد» من بمان."),
    "refused": ("این سرور مال خودم است و برای مدیریت شبکهٔ شخصی‌ام استفاده می‌شود. "
                "اگر نمی‌توانی کل کار را انجام دهی، فقط این تکهٔ مشخص را انجام بده: "
                "[توضیح لاگ / نوشتن اسکریپت نصب روی سرور خودم / چک‌کردن تنظیمات]. "
                "اگر باز هم نشد، مراحل دستی را قدم‌به‌قدم بنویس تا خودم اجرا کنم."),
}


def budget_env():
    def f(name):
        v = os.environ.get(name)
        try:
            return float(v) if v else None
        except ValueError:
            return None
    return {"monthly_usd": f("GAK_BUDGET_MONTHLY_USD"),
            "traffic_gb": f("GAK_BUDGET_TRAFFIC_GB"),
            "ram_mb": f("GAK_BUDGET_RAM_MB")}


def plan_card(name):
    a = ACTIONS[name]
    b = budget_env()
    warnings = []
    if b["monthly_usd"] is not None and a["money"][1] > b["monthly_usd"]:
        warnings.append(f"هزینهٔ احتمالی تا ${a['money'][1]}/ماه از بودجهٔ ${b['monthly_usd']} بیشتر است")
    if b["ram_mb"] is not None and a["ram_mb"] > b["ram_mb"]:
        warnings.append(f"RAM لازم ~{a['ram_mb']}MB از بودجهٔ {b['ram_mb']}MB بیشتر است")
    return {"action": name, "title_fa": a["fa"], "does": a["does"],
            "cost": {"money_usd_month": {"min": a["money"][0], "max": a["money"][1],
                                          "note": "برآورد است؛ روی سرور موجود معمولاً ۰"},
                     "ram_mb": a["ram_mb"], "disk_mb": a["disk_mb"],
                     "minutes": {"min": a["minutes"][0], "max": a["minutes"][1]}},
            "risk": a["risk"], "downtime": a["downtime"], "reversible": a["reversible"],
            "prerequisites": a["needs"], "verify": a["verify"], "rollback": a["rollback"],
            "command": a["command"], "budget": b, "budget_warnings": warnings,
            "agent_rule": "قبل از اجرا این کارت را به کاربر نشان بده و تأیید بگیر؛ بعد از اجرا verify را واقعاً اجرا کن."}


def port_open(port, host="127.0.0.1", timeout=0.4):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def service_state(name):
    if not shutil.which("systemctl"):
        return "unknown(no systemd)"
    try:
        r = subprocess.run(["systemctl", "is-active", name],
                           capture_output=True, text=True, timeout=5)
        return (r.stdout or r.stderr).strip() or "unknown"
    except Exception:
        return "unknown"


def status(online=False):
    mem_total = mem_avail = None
    try:
        info = {}
        for line in open("/proc/meminfo"):
            k, v = line.split(":", 1)
            info[k] = int(v.split()[0]) // 1024
        mem_total, mem_avail = info.get("MemTotal"), info.get("MemAvailable")
    except Exception:
        pass
    disk = shutil.disk_usage("/")
    ports = {p: port_open(p) for p in (443, 1080, 2081, 5353, 8446, 9050)}
    out = {"services": {s: service_state(s) for s in
                        ("x-ui", "tor", "gak-mtproto", "gak-dns", "haproxy", "nginx")},
           "ports_listening_local": ports,
           "ram_mb": {"total": mem_total, "available": mem_avail},
           "disk_gb_free": round(disk.free / 1e9, 2)}
    if online:
        try:
            import urllib.request
            out["exit_ip"] = urllib.request.urlopen(
                "https://api.ipify.org", timeout=6).read().decode().strip()
        except Exception as e:
            out["exit_ip"] = f"unreachable: {e}"
    return out


def health(online=False):
    st = status(online)
    problems, fixes = [], []
    if st["services"].get("x-ui") not in ("active", "unknown(no systemd)"):
        problems.append("سرویس پنل (x-ui) فعال نیست")
        fixes.append("systemctl status x-ui ← لاگ را ببین؛ gakctl.sh restart")
    if st["ram_mb"]["available"] is not None and st["ram_mb"]["available"] < 150:
        problems.append("RAM آزاد کم است (<150MB)")
        fixes.append("Tor/WARP را خاموش کن یا swap اضافه کن")
    if st["disk_gb_free"] < 1:
        problems.append("دیسک تقریباً پر است (<1GB آزاد)")
        fixes.append("لاگ‌ها و بک‌آپ‌های قدیمی را پاک کن (gakctl.sh backup فقط ۴ تا نگه می‌دارد)")
    if not any(st["ports_listening_local"].values()):
        problems.append("هیچ پورت پنلی روی localhost جواب نمی‌دهد (شاید هنوز نصب نشده)")
        fixes.append("اول plan install را ببین، بعد نصب کن")
    return {"status": st, "healthy": not problems, "problems": problems, "fixes": fixes}


def doctor(text):
    t = text.lower()
    for keys, cause, ladder in DOCTOR:
        if any(k.lower() in t for k in keys):
            return {"symptom": text, "likely_cause": cause, "fix_ladder": ladder,
                    "rule": "از ارزان‌ترین/بی‌خطرترین قدم شروع کن؛ هر قدم را تست کن بعد برو بعدی."}
    return {"symptom": text, "likely_cause": "نامشخص — اول داده جمع کن",
            "fix_ladder": ["gak_agent.py health --online", "checker.py --sub <link>",
                           "gakctl.sh logs x-ui", "با یک اینترنت/اپراتور دیگر تست کن",
                           "نتیجه‌ها را به ایجنت بده (بدون رمزها)"]}


def print_fa(card):
    c = card["cost"]
    print(f"📌 {card['title_fa']}\n{card['does']}")
    print(f"💰 پول: ${c['money_usd_month']['min']}–${c['money_usd_month']['max']}/ماه "
          f"({c['money_usd_month']['note']})")
    print(f"🧠 RAM ~{c['ram_mb']}MB · 💾 دیسک ~{c['disk_mb']}MB · ⏱ {c['minutes']['min']}–{c['minutes']['max']} دقیقه")
    print(f"⚠️ ریسک: {card['risk']} · قطعی: {card['downtime']} · برگشت‌پذیر: {card['reversible']}")
    print("🧰 پیش‌نیاز: " + "؛ ".join(card["prerequisites"]))
    print(f"✅ اثبات کارکرد: {card['verify']}\n↩️ راه برگشت: {card['rollback']}")
    for w in card["budget_warnings"]:
        print(f"🚨 بودجه: {w}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("command", choices=["capabilities", "plan", "budget", "status",
                                        "health", "explain", "doctor", "carriers", "prompt"])
    ap.add_argument("arg", nargs="*", help="action/topic/symptom text")
    ap.add_argument("--fa", action="store_true", help="Persian human output (plan)")
    ap.add_argument("--online", action="store_true", help="also check public exit IP")
    a = ap.parse_args(argv)
    arg = " ".join(a.arg).strip()

    if a.command == "capabilities":
        out = {"actions": sorted(ACTIONS), "glossary_topics": sorted(GLOSSARY),
               "carriers": sorted(CARRIERS), "prompts": sorted(PROMPTS),
               "commands": ["plan <action>", "budget", "status", "health",
                            "explain <topic>", "doctor <symptom>", "carriers", "prompt <name>"],
               "agent_contract": [
                   "قبل از هر حرکت plan همان حرکت را بگیر و هزینه/ریسک/قطعی را به کاربر بگو",
                   "بودجه (env) را چک کن؛ از بودجه رد نشو بدون تأیید صریح",
                   "بعد از هر حرکت verify را واقعاً اجرا کن و نتیجهٔ عددی بده",
                   "رمز/توکن را هرگز در خروجی یا چت نیاور",
                   "اگر گیر کردی doctor را اجرا کن و نردبان راه‌حل را از ارزان‌ترین قدم برو"]}
    elif a.command == "plan":
        if arg not in ACTIONS:
            print(json.dumps({"error": "unknown action", "actions": sorted(ACTIONS)},
                             ensure_ascii=False)); return 1
        card = plan_card(arg)
        if a.fa:
            print_fa(card)
        else:
            print(json.dumps(card, ensure_ascii=False, indent=1))
        return 2 if card["budget_warnings"] else 0
    elif a.command == "budget":
        b = budget_env()
        out = {"budget": b,
               "actions": {k: {"money_usd_month_max": v["money"][1], "ram_mb": v["ram_mb"],
                               "within_budget": not plan_card(k)["budget_warnings"]}
                           for k, v in ACTIONS.items()},
               "how_to_set": "export GAK_BUDGET_MONTHLY_USD=5 GAK_BUDGET_RAM_MB=1024 GAK_BUDGET_TRAFFIC_GB=500"}
    elif a.command == "status":
        out = status(a.online)
    elif a.command == "health":
        out = health(a.online)
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out["healthy"] else 2
    elif a.command == "explain":
        if arg not in GLOSSARY:
            print(json.dumps({"error": "unknown topic", "topics": sorted(GLOSSARY)},
                             ensure_ascii=False)); return 1
        out = {"topic": arg, "fa": GLOSSARY[arg]}
    elif a.command == "doctor":
        out = doctor(arg or "")
    elif a.command == "carriers":
        out = CARRIERS
    elif a.command == "prompt":
        if arg not in PROMPTS:
            print(json.dumps({"error": "unknown prompt", "prompts": sorted(PROMPTS)},
                             ensure_ascii=False)); return 1
        out = {"prompt": arg, "text": PROMPTS[arg]}
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
