#!/usr/bin/env python3
"""Grandgetta v1 intake: ask budget/type, recommend a profile honestly.

Usage:
  python3 scripts/intake.py --budget 0 --users 5 --root yes --domain no \
      --goal personal --carriers mokhaberat,irancell
  python3 scripts/intake.py            # interactive (beginner friendly)
Output: profile + why + risks + next steps (fa). No invented prices:
budget is only compared in bands the user themselves gave.
"""
import argparse, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import privacy_profile as pp  # noqa: E402
import smart as smart_mod  # noqa: E402

PROFILES = {
    "economic": "اقتصادی — سرور رایگان/ارزان، فقط Reality + اشتراک، Tor خاموش مگر لازم",
    "balanced": "متعادل — Reality + CDN-WS + MTProto + DNS رمزنگاری‌شده + چکر",
    "antifilter": "ضدفیلتر — همه پروتکل‌ها، چند SNI/دامنه، CDN، خروجی Tor/WARP، autoheal",
    "selling": "فروش — پنل کامل، سقف حجم/دستگاه، بک‌آپ روزانه، مانیتورینگ و abuse-control",
}

# Rough monthly cost bands (USD) per profile — estimates, not quotes.
# Server+domain+CDN only; free tiers can make any of these 0.
COST_BANDS = {"economic": (0, 5), "balanced": (0, 10),
              "antifilter": (5, 25), "selling": (10, 60)}
RAM_NEED_MB = {"economic": 512, "balanced": 1024, "antifilter": 2048, "selling": 2048}

def recommend(budget, users, root, domain, goal, carriers, country="",
              volume_gb=0, ram_mb=0, cpu=0, clean_ip=None, risk="medium",
              privacy=False, ultra=None, udp_ok=True):
    """budget USD/mo, users, root/domain bool, goal personal|family|selling,
    carriers list; optional: country, volume_gb total/mo, ram_mb, cpu cores,
    clean_ip True/False/None(unknown), risk low|medium|high tolerance."""
    risks, steps, warnings = [], [], []
    if goal == "selling" or users > 30:
        profile = "selling"
        risks.append("مسئولیت قانونی و abuse: سقف حجم/دستگاه و شرایط استفاده بذار")
        steps.append("بک‌آپ روزانه + چکر + قطع خودکار کاربر پرمصرف فعال کن")
    elif budget and budget >= 10:
        profile = "antifilter"
        steps.append("دامنه تمیز + CDN روی 443 بگیر؛ چند کانفیگ پشتیبان بساز")
    elif budget and budget > 0:
        profile = "balanced"
    else:
        profile = "economic"
        risks.append("سرور رایگان ممکنه حذف بشه: بک‌آپ رمزنگاری‌شده خودکار روشن کن")
    if not root:
        risks.append("بدون روت: حالت کاربری، پورت بالای 1024، Hysteria2/پورت 443 مستقیم نمی‌شه")
        steps.append("از scripts/gak_user_mode.sh استفاده کن")
    if not domain:
        steps.append("دامنه رایگان از docs/fa/fa/free-domains.md بگیر (DuckDNS/deSEC) تا CDN/DoH داشته باشی")
    if any(c in carriers for c in ("mokhaberat", "mci", "irancell", "rightel")):
        steps.append("پروفایل اپراتورها رو از docs/fa/carriers-full.md اعمال کن؛ برای هر اپراتور یک کانفیگ تست بده")
    if country:
        steps.append(f"کشور سرور: {country} — پینگ از ایران و قانون محل سرور رو چک کن؛ نزدیک‌تر (اروپا) معمولاً سریع‌تره")
    if volume_gb and users:
        per = volume_gb / max(users, 1)
        steps.append(f"حجم: برای هر کاربر سقف ~{per:.0f} گیگ/ماه بذار تا یک نفر همه رو نخوره")
        if per > 200:
            risks.append("حجم سرانه خیلی بالاست: هزینه ترافیک/abuse رو سقف‌دار کن")
    if clean_ip is False:
        risks.append("IP تمیز نیست/فیلتره: مستقیم وصل نمی‌شه — CDN روی 443 یا IP/سرور دوم لازم داری")
        steps.append("کانفیگ CDN-WS و Reality با SNI معتبر رو جلو بذار، IP مستقیم رو پشتیبان کن")
    elif clean_ip is None:
        steps.append("تمیزی IP نامعلومه: اول با checker از اپراتورهای خودت تست کن، بعد بفروش/پخش کن")
    need = RAM_NEED_MB[profile]
    if ram_mb and ram_mb < need:
        warnings.append(f"RAM سرور {ram_mb}MB از نیاز تقریبی پروفایل ({need}MB) کمتره: Tor/WARP رو خاموش کن یا پروفایل سبک‌تر بگیر")
    if cpu and cpu < 1:
        warnings.append("CPU کمتر از ۱ هسته: رمزنگاری کند می‌شه، کاربر هم‌زمان رو کم کن")
    if risk == "low":
        steps.append("ریسک‌پذیری کم: بک‌آپ روزانه + سرور دوم آماده + دامنه تمیز؛ هیچ کانفیگ تکی پخش نکن")
    elif risk == "high" and goal == "selling":
        risks.append("ریسک‌پذیری بالا + فروش = ترکیب خطرناک: سقف بودجه و abuse-control رو حذف نکن")
    lo, hi = COST_BANDS[profile]
    if budget is not None and budget < lo:
        warnings.append(f"بودجه‌ت (${budget:g}) از کف تقریبی این پروفایل (${lo}–${hi}/ماه) کمتره: یا پروفایل سبک‌تر، یا سرور رایگان با بک‌آپ خودکار")
    if budget:
        warnings.append(f"سقف بودجه ماهانه ${budget:g} ثبت شد: قبل از هر خرید/ارتقا با gak_agent.py budget چک کن؛ از سقف رد نشو")
    risks.append("هیچ روشی ضدفیلتر صددرصدی نیست؛ نت ملی = سرور خارجی نمی‌رسه")
    smart = smart_mod.decide(
        {"budget": budget, "users": users, "root": root, "domain": domain,
         "goal": goal, "carriers": carriers, "ram_mb": ram_mb, "cpu": cpu,
         "volume_gb": volume_gb, "clean_ip": clean_ip, "risk": risk,
         "privacy": privacy, "udp_ok": udp_ok})
    if privacy:
        risks.append(pp.HONEST_NOTE_FA)
        steps.append("پروفایل Privacy: فقط ورودی رمزنگاری‌شده، بلاک HTTP/80 و DNS ساده/53، No-Log؛ استثنای HTTP فقط با هشدار صریح کاربر")
        if ultra:
            steps.append(pp.multilayer_client_option(ultra)["cost_fa"])
    return {"profile": profile, "profile_fa": PROFILES[profile],
            "privacy": pp.privacy_summary(ultra=ultra) if privacy else None,
            "core": smart["core"], "smart": smart,
            "estimated_monthly_usd": {"min": lo, "max": hi,
              "note_fa": "برآورد تقریبی سرور+دامنه+CDN؛ با سرور/دامنه رایگان می‌تونه صفر بشه"},
            "budget_warnings_fa": warnings,
            "risks_fa": risks, "next_steps_fa": steps, "version": "v1"}

def ask(q, default=""):
    try:
        return input(f"{q} [{default}]: ").strip() or default
    except EOFError:
        return default

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--budget", type=float, default=None, help="monthly budget USD (0=free)")
    ap.add_argument("--users", type=int, default=None)
    ap.add_argument("--root", choices=["yes", "no"], default=None)
    ap.add_argument("--domain", choices=["yes", "no"], default=None)
    ap.add_argument("--goal", choices=["personal", "family", "selling"], default=None)
    ap.add_argument("--carriers", default="")
    ap.add_argument("--country", default="", help="server country, e.g. NL/DE/FI")
    ap.add_argument("--volume-gb", type=float, default=0, help="total GB/month")
    ap.add_argument("--ram-mb", type=int, default=0)
    ap.add_argument("--cpu", type=float, default=0)
    ap.add_argument("--clean-ip", choices=["yes", "no", "unknown"], default="unknown")
    ap.add_argument("--risk", choices=["low", "medium", "high"], default="medium")
    ap.add_argument("--privacy", choices=["yes", "no"], default="no")
    ap.add_argument("--ultra", choices=["tor", "two-server"], default=None)
    ap.add_argument("--udp", choices=["yes", "no"], default="yes")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args()
    if a.budget is None and sys.stdin.isatty():
        a.budget = float(ask("بودجه ماهانه به دلار؟ 0 یعنی رایگان", "0") or 0)
        a.users = int(ask("چند کاربر؟", "5") or 5)
        a.root = ask("دسترسی روت داری؟ yes/no", "yes")
        a.domain = ask("دامنه داری؟ yes/no", "no")
        a.goal = ask("هدف؟ personal/family/selling", "personal")
        a.carriers = ask("اپراتورها؟ mokhaberat,irancell,mci", "")
        a.country = ask("کشور سرور؟ NL/DE/FI/…", "")
        a.volume_gb = float(ask("حجم کل ماهانه (گیگ)؟", "0") or 0)
        a.ram_mb = int(ask("RAM سرور (MB)؟ 0 یعنی نمی‌دونم", "0") or 0)
        a.cpu = float(ask("هسته CPU؟ 0 یعنی نمی‌دونم", "0") or 0)
        a.clean_ip = ask("IP تمیزه؟ yes/no/unknown", "unknown")
        a.risk = ask("ریسک‌پذیری؟ low/medium/high", "medium")
    r = recommend(a.budget or 0, a.users or 5, (a.root or "yes") == "yes",
                  (a.domain or "no") == "yes", a.goal or "personal",
                  [c.strip() for c in a.carriers.split(",") if c.strip()],
                  country=a.country, volume_gb=a.volume_gb, ram_mb=a.ram_mb,
                  cpu=a.cpu, clean_ip={"yes": True, "no": False}.get(a.clean_ip),
                  risk=a.risk, privacy=(a.privacy == "yes"),
                  ultra=a.ultra, udp_ok=(a.udp == "yes"))
    if a.json:
        print(json.dumps(r, ensure_ascii=False, indent=2))
    else:
        print(f"✅ پروفایل پیشنهادی Grandgetta v1: {r['profile_fa']}")
        e = r["estimated_monthly_usd"]
        print(f"💵 هزینه تقریبی ماهانه: ${e['min']}–${e['max']} ({e['note_fa']})")
        for x in r["budget_warnings_fa"]: print(f"🧾 بودجه: {x}")
        for x in r["risks_fa"]: print(f"⚠️ خطر: {x}")
        for x in r["next_steps_fa"]: print(f"➡️ قدم بعدی: {x}")
        print(f"🧠 هوشمند: هسته {r['core']['core']} — {r['core']['why_fa']}")
        print(f"🧠 ترتیب پروتکل: {' ← '.join(r['smart']['protocol_order'])}")

if __name__ == "__main__":
    main()
