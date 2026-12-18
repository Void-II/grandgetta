# ذخیره‌سازی دوحالتهٔ کاربران

- **JSON (پیش‌فرض، سرور کوچک):** همان `users.json` قبلی، بدون وابستگی، سبک.
- **SQLite (سرور بزرگ):** ویرایش یک کاربر فقط همان ردیف را تغییر می‌دهد؛ کل فایل بازنویسی نمی‌شود. جستجوی توکن و نام با ایندکس است و فهرست صفحه‌بندی SQL دارد.

SQLite از کتابخانهٔ سیستمی `libsqlite3.so.0` در زمان اجرا بارگذاری می‌شود؛ باینری وابستگی جدیدی ندارد. اگر کتابخانه نباشد، حالت SQLite با خطای روشن متوقف می‌شود و JSON دست‌نخورده می‌ماند. نصب کتابخانه: Debian/Ubuntu: `apt install libsqlite3-0`، Alpine: `apk add sqlite-libs`.

## مهاجرت و بازگشت

```bash
grandgetta storage status   --users-file users.json
grandgetta storage migrate  --users-file users.json   # JSON -> SQLite، تراکنشی و راستی‌آزمایی‌شده
grandgetta storage rollback --users-file users.json   # SQLite -> JSON، اتمیک و راستی‌آزمایی‌شده
grandgetta storage bench --sizes 1000,10000,100000,1000000
```

مهاجرت فایل JSON را نگه می‌دارد و بازگشت پایگاه داده را؛ نشانگر `users.storage` حالت فعال را مشخص می‌کند. با `GAK_USERS_STORAGE=json|sqlite|auto` و `GAK_USERS_DB=مسیر` می‌توان حالت و مسیر را صریح کرد.

## محدودیت صادقانه

`engine-sync` هنوز `users.json` می‌خواند؛ پیش از اجرای آن در حالت SQLite، با `storage rollback` خروجی JSON بگیرید. یکپارچه‌سازی مستقیم engine-sync با SQLite هنوز انجام نشده است.
