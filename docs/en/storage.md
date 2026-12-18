# Dual user storage

- **JSON (default, small servers):** the existing `users.json`, zero dependencies.
- **SQLite (large servers):** editing one user updates one row; the whole file is never rewritten. Token/name lookups are indexed and listing is SQL-paginated.

SQLite is loaded at runtime from the system `libsqlite3.so.0`; the binary gains no dependency. Without the library, SQLite mode fails loudly and JSON is untouched. Install: Debian/Ubuntu `apt install libsqlite3-0`, Alpine `apk add sqlite-libs`.

```bash
grandgetta storage status   --users-file users.json
grandgetta storage migrate  --users-file users.json
grandgetta storage rollback --users-file users.json
grandgetta storage bench --sizes 1000,10000,100000,1000000
```

Migration keeps the JSON file, rollback keeps the database; the `users.storage` marker selects the active mode. Override with `GAK_USERS_STORAGE=json|sqlite|auto` and `GAK_USERS_DB=path`.

Honest limitation: `engine-sync` still reads `users.json`; run `storage rollback` to export JSON before it in SQLite mode. Direct engine-sync/SQLite integration is not done yet.
