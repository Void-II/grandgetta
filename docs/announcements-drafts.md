# Announcement drafts — DRAFT, NOT POSTED

**Status: DRAFT ONLY. Nothing in this file has been posted anywhere.**
Every text below needs Kasra's explicit approval before posting, and the
rules of each community must be re-checked at posting time (rules change;
the notes here are a starting point, not a guarantee). Framing for all of
them: an engineering problem and a request for technical critique — not
advertising. No download-count claims, no superlatives, no "best panel"
language, no calls to buy anything (there is nothing to buy: Grandgetta
is fully free forever, including commercial use, with no paid tier).

Facts every draft must stay consistent with:

- Smart, lightweight, AI-friendly management layer for weak and no-root
  servers; rule-based automation, not an autonomous AI.
- Rust core, zero dependencies (`std` only), small binary, tiny RAM;
  Go fallback core for the panel surface.
- Long-term goal: manage other panels (3x-ui, Marzban, Hiddify) from one
  place. Version plan: 1.1 stable daily use, 1.2 modular + standard API,
  1.5 manage other panels, 2.0 smart agent with admin approval +
  rollback, 2.5 plugins, 3.0 multi-server.
- Honest limits stated up front: checker handshakes still being added,
  no independent security audit, ARM64/soak/carrier measurements still
  open (see `docs/en/community-issues.md`).

---

## 1. Rust Iran community (Persian)

**Community rules note:** Iranian Rust community spaces (Telegram group /
forum) usually welcome project introductions from members, but
drive-by promotion from a non-participant is frowned on. Post as a
participant: introduce the engineering problem, ask specific questions,
and stay to answer replies in Persian. Check the group's pinned rules
first; if project posts need admin permission, ask an admin before
posting. Disclose that you are the author. If AI tools helped write the
code or the post, say so plainly if asked — do not present generated text
as hand-written.

**Draft (Persian):**

> سلام. روی یک پروژهٔ متن‌باز کار می‌کنم و برای چند تصمیم فنی‌اش نقد
> می‌خواهم، مخصوصاً از کسانی که روی سرورهای ضعیف کار کرده‌اند.
>
> مسئله: خیلی از سرورهای رایگان و ارزان حافظهٔ کمی دارند (۵۱۲ مگابایت یا
> کمتر)، روت ندارند، و پنل‌های معمول برایشان سنگین‌اند. گرندگتا یک لایهٔ
> مدیریت سبک است که روی چنین سرورهایی نصب می‌شود و هسته‌های پروکسی موجود
> (sing-box و xray) را نصب، پیکربندی، بررسی و تعمیر می‌کند؛ خودش پروتکل
> جدیدی نیست.
>
> تصمیم‌هایی که نقدشان را می‌خواهم:
>
> ۱. هستهٔ راست بدون هیچ وابستگی است، فقط کتابخانهٔ استاندارد. یعنی JSON
> و SHA-256 و HMAC را دستی نوشته‌ام و AES و TLS را به openssl سیستم
> واگذار کرده‌ام. مزیتش باینری کوچک، ساخت آفلاین و نبود درخت وابستگی
> برای حسابرسی است. به نظرتان این معامله کجا می‌شکند؟
>
> ۲. تصادفی‌سازی بسته‌شونده است: اگر `/dev/urandom` در دسترس نباشد،
> عملیات خطا می‌دهد و هیچ جایگزین قابل پیش‌بینی‌ای ندارد.
>
> ۳. مرتب‌سازی کانفیگ بر اساس اپراتور فقط از سیگنال‌های محلی استفاده
> می‌کند و هیچ آی‌پی‌ای به سرویس بیرونی نمی‌فرستد؛ اپراتور ناشناخته یعنی
> ترتیب اصلی، دست‌نخورده.
>
> محدودیت‌های صادقانه: دست‌دادن واقعی بعضی پروتکل‌ها در بررسی‌کننده هنوز
> کامل نیست، حسابرسی امنیتی مستقل انجام نشده، و تست روی ARM64 و تست
> پایداری ۲۴ ساعته هنوز باز است. فهرست کارهای باز و معیار پذیرش هرکدام
> در مخزن هست.
>
> پروژه برای همیشه کاملاً رایگان است، از جمله استفادهٔ تجاری؛ نسخهٔ پولی
> ندارد. اگر روی سرور ضعیف یا بدون روت تستش کردید، گزارش نصب (حتی
> ناموفق) از هر قابلیت جدیدی ارزشمندتر است.
>
> مخزن: https://github.com/tastk90/grandgetta

---

## 2. Rust Users Forum (users.rust-lang.org)

**Community rules note:** The Rust Users Forum allows project
announcements in the "announcements" category, but expects substance:
what it is, what is interesting technically, and engagement with replies.
Pure marketing posts are removed. Disclose authorship. The forum's
culture rewards honest limitations and specific questions over feature
lists. Check the category guidelines pinned at posting time. Note the
forum's stance on AI-generated content: posts should be written by the
author; if a tool helped draft, rewrite it in your own words and be
transparent if asked.

**Draft (English):**

> Title: Grandgetta — a zero-dependency Rust management layer for weak
> and no-root servers; critique welcome
>
> I maintain a small open-source project and I would like technical
> critique on a few design decisions, especially from people who have
> shipped Rust to constrained machines.
>
> The problem: free and cheap servers often have 512 MB of RAM or less,
> no root, and no systemd. The usual proxy panels are too heavy for
> them. Grandgetta is a lightweight management layer that installs,
> configures, health-checks, backs up, and repairs existing proxy cores
> (sing-box/xray) on such machines. It is not a new protocol, and the
> "smart" part is rule-based automation (profile selection by measured
> RAM, carrier-aware config ordering, self-healing checks), not an
> autonomous agent.
>
> Decisions I want critique on:
>
> 1. The Rust core has zero dependencies — `std` only. JSON parsing,
>    SHA-256/HMAC, and token generation are hand-rolled; AES/TLS are
>    delegated to system `openssl` when present, fail-closed otherwise.
>    The payoff is a small stripped binary, offline builds, and no
>    dependency tree to audit. Where does this trade-off break first?
> 2. Randomness fails closed: no `/dev/urandom`, no operation — never a
>    predictable fallback.
> 3. The panel server is a fixed small thread pool over `TcpListener`,
>    loopback by default, and it refuses a public bind without a token.
>    A Go fallback core implements the same panel surface for comparison;
>    measured numbers are in the repo, and unmeasured things are labeled
>    as such.
>
> Honest limits: real per-protocol handshakes in the checker are still
> being added (Reality next), there has been no independent security
> audit, and ARM64 hardware testing plus a 24h soak are still open
> issues with written acceptance criteria.
>
> It is fully free forever, including commercial use; there is no paid
> tier. The long-term direction is managing other panels (3x-ui,
> Marzban, Hiddify) from one lightweight layer rather than competing as
> another panel.
>
> Repo: https://github.com/tastk90/grandgetta — the open-issues list is
> in `docs/en/community-issues.md` if you want to see what is actually
> unfinished.

---

## 3. Reddit r/rust

**Community rules note:** r/rust has strict self-promotion rules:
project posts are expected to be substantive technical write-ups, the
author must participate in the discussion, and repeated promotional
posting gets removed. The subreddit also restricts AI-generated content
— posts and comments must be human-written; do not paste generated text.
Check the current subreddit rules and the weekly "what are you working
on" thread, which may be the right venue instead of a standalone post.
Disclose authorship in the post. Kasra must approve the final text and
post it himself or explicitly authorize posting.

**Draft (English), for a standalone post only if rules allow, otherwise
condense for the weekly thread:**

> Title: Zero-dependency Rust on 512 MB no-root servers: hand-rolled
> JSON/SHA-256, fail-closed randomness, and what I am unsure about
>
> I have been building Grandgetta, an open-source management layer for
> weak and no-root servers (the kind of free VPS/shared hosting where
> the usual panels do not fit). It manages existing proxy cores rather
> than being a new protocol. Posting because I want critique on the
> engineering trade-offs, not because it is finished — it is not.
>
> The constraint that shapes everything: the Rust core has zero
> dependencies. `std` only, `opt-level = "z"`, LTO, stripped. That means
> a hand-rolled JSON parser/renderer, native SHA-256/HMAC, randomness
> straight from `/dev/urandom` that errors instead of falling back, and
> AES/TLS delegated to system `openssl` with fail-closed behavior when
> it is absent. Builds work offline; there is no dependency tree to
> audit. The cost is obvious: hand-rolled parsing and crypto-adjacent
> code that has had no independent audit, and I say so in the README.
>
> Other choices: a fixed small thread pool panel server that binds
> loopback by default and refuses a public bind without a token; config
> ordering by detected carrier using only local signals (no IP lookups,
> unknown carrier = original order untouched); generated setups for
> opt-in transports that are printed for inspection and never executed
> silently; a Go fallback core implementing the panel surface so the
> size/RAM comparison is measured, not asserted.
>
> What is unfinished, honestly: real Reality/Hysteria2/WireGuard
> handshakes in the checker, ARM64 hardware validation, a 24h soak,
> signed releases. Each is an open issue with acceptance criteria.
>
> Questions for the subreddit: where would you draw the line on
> hand-rolling versus taking a dependency for a tool that must run on
> machines this small? And is fail-closed randomness with hard errors
> the right default for a panel, or does it create worse failure modes
> in the field?
>
> Fully free forever including commercial use, no paid tier. Repo:
> https://github.com/tastk90/grandgetta

---

## 4. Hacker News (Show HN)

**Community rules note:** Show HN requires that the project is something
people can try, that the submitter is the author (or closely involved),
and that the title is factual without marketing language or
superlatives. HN readers penalize hype and reward honest limitations and
technical depth in comments. Do not ask for upvotes anywhere; vote
manipulation gets domains banned. AI-generated submission text and
comments are against HN norms — the author writes and answers himself.
Post only when Kasra can stay and answer comments for several hours, and
only with his explicit approval.

**Draft:**

> Title: Show HN: Grandgetta – zero-dependency Rust panel layer for
> weak, no-root servers
>
> First comment (author):
>
> I built this because the servers many people actually have — free
> tiers, shared hosting, 512 MB VPSes without root — are exactly the
> ones existing proxy panels do not fit on. Grandgetta is a management
> layer, not a new protocol: it installs, configures, checks, backs up,
> and repairs sing-box/xray cores, picks a profile from measured
> RAM/disk, and orders configs by detected carrier using only local
> signals (nothing is sent to a third-party lookup).
>
> Technical choices I expect to be argued with, and want argued with:
> the Rust core has zero dependencies (hand-rolled JSON and SHA-256/HMAC,
> AES/TLS delegated to system openssl, fail-closed randomness from
> /dev/urandom), the panel binds loopback by default and refuses a
> public bind without a token, and automation is rule-based with admin
> approval planned for anything sensitive — no autonomous agent making
> unsupervised changes. A Go fallback implements the panel surface so
> size/RAM comparisons are measured.
>
> What is not done: real per-protocol handshakes in the checker are
> still being added, no independent security audit, ARM64 and 24h-soak
> validation are open issues with acceptance criteria in the repo.
>
> It is fully free forever, including commercial use; no paid tier. The
> long-term goal is managing other panels (3x-ui, Marzban, Hiddify) from
> one lightweight layer. Happy to answer questions about the
> zero-dependency trade-off or running on no-root hosts.

---

## Posting checklist (for Kasra, before any of these go out)

- [ ] Kasra has read and approved the exact final text for that community.
- [ ] The community's current rules were re-checked at posting time
      (self-promotion, AI-content, and announcement-category rules).
- [ ] Authorship is disclosed; the text is in the author's own words.
- [ ] Kasra can stay and answer replies for the first hours.
- [ ] No upvote requests, no cross-posting the same text everywhere at
      once, no claims beyond what the repo's test matrix supports.
