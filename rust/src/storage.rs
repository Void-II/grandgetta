//! Dual user storage: JSON for small installs (default, zero deps),
//! SQLite for large installs. SQLite is loaded at runtime from the
//! system libsqlite3 (dlopen) so the binary stays dependency-free
//! and small; if the library is absent, SQLite mode fails loudly
//! and JSON mode is untouched. Single-row edits in SQLite mode
//! never rewrite the whole user file.
use crate::helpers::{self, J};
use std::ffi::{c_char, c_int, c_void, CString};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode { Json, Sqlite }

pub fn db_path(users_json: &Path) -> PathBuf {
    if let Ok(p) = std::env::var("GAK_USERS_DB") { return PathBuf::from(p); }
    users_json.with_extension("db")
}
fn marker_path(users_json: &Path) -> PathBuf { users_json.with_extension("storage") }

/// GAK_USERS_STORAGE=json|sqlite|auto (default auto). Auto uses the
/// marker written by migrate/rollback; no marker means JSON (small
/// installs stay exactly as before).
pub fn mode(users_json: &Path) -> Mode {
    match std::env::var("GAK_USERS_STORAGE").unwrap_or_default().to_ascii_lowercase().as_str() {
        "sqlite" => Mode::Sqlite,
        "json" => Mode::Json,
        _ => match std::fs::read_to_string(marker_path(users_json)) {
            Ok(m) if m.trim() == "sqlite" => Mode::Sqlite,
            _ => Mode::Json,
        },
    }
}
fn write_marker(users_json: &Path, m: &str) -> Result<(), String> {
    helpers::write_secret_file(&marker_path(users_json), m)
}

// ---------- minimal libsqlite3 FFI via dlopen ----------
type Db = c_void; type Stmt = c_void;
struct Api {
    open: unsafe extern "C" fn(*const c_char, *mut *mut Db) -> c_int,
    close: unsafe extern "C" fn(*mut Db) -> c_int,
    exec: unsafe extern "C" fn(*mut Db, *const c_char, Option<extern "C" fn(*mut c_void, c_int, *mut *mut c_char, *mut *mut c_char) -> c_int>, *mut c_void, *mut *mut c_char) -> c_int,
    prepare: unsafe extern "C" fn(*mut Db, *const c_char, c_int, *mut *mut Stmt, *mut *const c_char) -> c_int,
    bind_text: unsafe extern "C" fn(*mut Stmt, c_int, *const c_char, c_int, *mut c_void) -> c_int,
    bind_double: unsafe extern "C" fn(*mut Stmt, c_int, f64) -> c_int,
    bind_int64: unsafe extern "C" fn(*mut Stmt, c_int, i64) -> c_int,
    step: unsafe extern "C" fn(*mut Stmt) -> c_int,
    column_text: unsafe extern "C" fn(*mut Stmt, c_int) -> *const u8,
    column_double: unsafe extern "C" fn(*mut Stmt, c_int) -> f64,
    column_int64: unsafe extern "C" fn(*mut Stmt, c_int) -> i64,
    finalize: unsafe extern "C" fn(*mut Stmt) -> c_int,
    errmsg: unsafe extern "C" fn(*mut Db) -> *const c_char,
    changes: unsafe extern "C" fn(*mut Db) -> c_int,
}
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

#[cfg(unix)]
#[allow(clippy::missing_transmute_annotations)]
fn api() -> Result<&'static Api, String> {
    static API: OnceLock<Result<Api, String>> = OnceLock::new();
    API.get_or_init(|| unsafe {
        extern "C" { fn dlopen(name: *const c_char, flags: c_int) -> *mut c_void;
                      fn dlsym(h: *mut c_void, name: *const c_char) -> *mut c_void; }
        let mut handle: *mut c_void = std::ptr::null_mut();
        for name in ["libsqlite3.so.0", "libsqlite3.so", "libsqlite3.dylib"] {
            let c = CString::new(name).unwrap();
            handle = dlopen(c.as_ptr(), 1); // RTLD_LAZY
            if !handle.is_null() { break; }
        }
        if handle.is_null() {
            return Err("SQLite mode needs system libsqlite3 (libsqlite3.so.0); install sqlite3/libsqlite3-0 or stay on JSON storage".into());
        }
        macro_rules! sym { ($n:literal) => {{
            let c = CString::new($n).unwrap();
            let p = dlsym(handle, c.as_ptr());
            if p.is_null() { return Err(format!("libsqlite3 missing symbol {}", $n)); }
            std::mem::transmute(p)
        }}}
        Ok(Api {
            open: sym!("sqlite3_open"), close: sym!("sqlite3_close"),
            exec: sym!("sqlite3_exec"), prepare: sym!("sqlite3_prepare_v2"),
            bind_text: sym!("sqlite3_bind_text"), bind_double: sym!("sqlite3_bind_double"),
            bind_int64: sym!("sqlite3_bind_int64"), step: sym!("sqlite3_step"),
            column_text: sym!("sqlite3_column_text"), column_double: sym!("sqlite3_column_double"),
            column_int64: sym!("sqlite3_column_int64"), finalize: sym!("sqlite3_finalize"),
            errmsg: sym!("sqlite3_errmsg"), changes: sym!("sqlite3_changes"),
        })
    }).as_ref().map_err(|e| e.clone())
}
#[cfg(not(unix))]
fn api() -> Result<&'static Api, String> { Err("SQLite storage is Unix-only in this build; use JSON".into()) }

pub struct Conn { db: *mut Db, api: &'static Api }
unsafe impl Send for Conn {}
impl Drop for Conn { fn drop(&mut self) { unsafe { (self.api.close)(self.db); } } }

const ROW: c_int = 100; const DONE: c_int = 101;
impl Conn {
    pub fn open(path: &Path) -> Result<Conn, String> {
        let api = api()?;
        if let Some(dir) = path.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
        let c = CString::new(path.to_string_lossy().as_bytes()).map_err(|e| e.to_string())?;
        let mut db: *mut Db = std::ptr::null_mut();
        let rc = unsafe { (api.open)(c.as_ptr(), &mut db) };
        if rc != 0 || db.is_null() { return Err(format!("sqlite open {} failed rc={rc}", path.display())); }
        let conn = Conn { db, api };
        // ORDER MATTERS: busy_timeout MUST be set before journal_mode.
        // The old single-string pragma ran journal_mode=WAL first, so
        // concurrent openers of a fresh DB hit "database is locked"
        // instantly, before any busy handler existed (reproduced
        // 10/10 with 16 simultaneous opens). WAL switch + schema DDL
        // additionally retry on locked/busy: some libsqlite3 builds
        // do not invoke the busy handler for a journal-mode change.
        conn.exec("PRAGMA busy_timeout=15000;")?;
        conn.exec_retry_locked("PRAGMA journal_mode=WAL;")?;
        conn.exec("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA cache_size=-256; PRAGMA mmap_size=0; PRAGMA temp_store=FILE; PRAGMA wal_autocheckpoint=256;")?; // bounded RAM: 256 KiB page cache, no mmap
        conn.exec_retry_locked(SCHEMA)?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)); }
        Ok(conn)
    }
    fn err(&self) -> String {
        unsafe { let p = (self.api.errmsg)(self.db);
            if p.is_null() { "sqlite error".into() }
            else { std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned() } }
    }
    pub fn exec(&self, sql: &str) -> Result<(), String> {
        let c = CString::new(sql).map_err(|e| e.to_string())?;
        let rc = unsafe { (self.api.exec)(self.db, c.as_ptr(), None, std::ptr::null_mut(), std::ptr::null_mut()) };
        if rc != 0 { Err(format!("sqlite: {} ({sql})", self.err())) } else { Ok(()) }
    }
    /// Retry only transient lock contention (SQLITE_BUSY=5 /
    /// SQLITE_LOCKED=6, matched on the message our exec builds),
    /// with bounded backoff; every other error fails immediately.
    fn exec_retry_locked(&self, sql: &str) -> Result<(), String> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut wait = std::time::Duration::from_millis(5);
        loop {
            match self.exec(sql) {
                Ok(()) => return Ok(()),
                Err(e) if (e.contains("database is locked")
                    || e.contains("database table is locked")
                    || e.contains("database is busy"))
                    && std::time::Instant::now() < deadline => {
                    std::thread::sleep(wait);
                    wait = (wait * 2).min(std::time::Duration::from_millis(100));
                }
                Err(e) => return Err(e),
            }
        }
    }
    fn prepare(&self, sql: &str) -> Result<*mut Stmt, String> {
        let c = CString::new(sql).map_err(|e| e.to_string())?;
        let mut st: *mut Stmt = std::ptr::null_mut();
        let rc = unsafe { (self.api.prepare)(self.db, c.as_ptr(), -1, &mut st, std::ptr::null_mut()) };
        if rc != 0 { Err(format!("sqlite prepare: {}", self.err())) } else { Ok(st) }
    }
    fn bind_text(&self, st: *mut Stmt, i: i32, v: &str) {
        // SQLITE_TRANSIENT = -1 as destructor pointer.
        unsafe { (self.api.bind_text)(st, i, v.as_ptr() as *const c_char, v.len() as c_int, -1isize as *mut c_void); }
    }
    fn col_text(&self, st: *mut Stmt, i: i32) -> String {
        unsafe { let p = (self.api.column_text)(st, i);
            if p.is_null() { String::new() }
            else { std::ffi::CStr::from_ptr(p as *const c_char).to_string_lossy().into_owned() } }
    }
    fn changes(&self) -> i32 { unsafe { (self.api.changes)(self.db) } }

    pub fn count(&self) -> Result<i64, String> {
        let st = self.prepare("SELECT COUNT(*) FROM users")?;
        let rc = unsafe { (self.api.step)(st) };
        let n = if rc == ROW { unsafe { (self.api.column_int64)(st, 0) } } else { 0 };
        unsafe { (self.api.finalize)(st); }
        if rc == ROW { Ok(n) } else { Err(self.err()) }
    }
    pub fn insert(&self, u: &J) -> Result<(), String> {
        let st = self.prepare(INSERT)?;
        self.bind_user(st, u);
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(()) } else { Err(format!("sqlite insert: {}", self.err())) }
    }
    fn bind_user(&self, st: *mut Stmt, u: &J) {
        let s = |k: &str| u.get(k).map(|v| v.as_str().to_string()).unwrap_or_default();
        let n = |k: &str| u.get(k).map(|v| v.as_f64()).unwrap_or(0.0);
        self.bind_text(st, 1, &s("name"));
        self.bind_text(st, 2, &s("token_sha256"));
        unsafe {
            (self.api.bind_double)(st, 3, n("volume_gb"));
            (self.api.bind_double)(st, 4, n("used_bytes"));
            (self.api.bind_double)(st, 5, n("up_bytes"));
            (self.api.bind_double)(st, 6, n("down_bytes"));
            (self.api.bind_double)(st, 7, n("expiry_unix"));
            (self.api.bind_int64)(st, 8, u.get("disabled").map(|v| v.as_bool() as i64).unwrap_or(0));
        }
        self.bind_text(st, 9, &s("uuid"));
        unsafe { (self.api.bind_int64)(st, 10, u.get("engine_cut_pending").map(|v| v.as_bool() as i64).unwrap_or(0)); }
        self.bind_text(st, 11, &extra_json(u));
    }
    fn row_user(&self, st: *mut Stmt) -> J {
        let mut u = helpers::obj(vec![
            ("name", J::s(&self.col_text(st, 0))),
            ("token_sha256", J::s(&self.col_text(st, 1))),
            ("volume_gb", J::Num(unsafe { (self.api.column_double)(st, 2) })),
            ("used_bytes", J::Num(unsafe { (self.api.column_double)(st, 3) })),
            ("up_bytes", J::Num(unsafe { (self.api.column_double)(st, 4) })),
            ("down_bytes", J::Num(unsafe { (self.api.column_double)(st, 5) })),
            ("expiry_unix", J::Num(unsafe { (self.api.column_double)(st, 6) })),
            ("disabled", J::Bool(unsafe { (self.api.column_int64)(st, 7) } != 0)),
            ("uuid", J::s(&self.col_text(st, 8))),
            ("engine_cut_pending", J::Bool(unsafe { (self.api.column_int64)(st, 9) } != 0)),
        ]);
        if let Ok(J::Obj(extra)) = helpers::parse_json(&self.col_text(st, 10)) {
            for (k, v) in extra { u.set(&k, v); }
        }
        u
    }
    fn query_one(&self, sql: &str, key: &str) -> Result<Option<J>, String> {
        let st = self.prepare(sql)?;
        self.bind_text(st, 1, key);
        let rc = unsafe { (self.api.step)(st) };
        let out = if rc == ROW { Some(self.row_user(st)) } else { None };
        unsafe { (self.api.finalize)(st); }
        if rc == ROW || rc == DONE { Ok(out) } else { Err(self.err()) }
    }
    pub fn by_token_hash(&self, hash: &str) -> Result<Option<J>, String> {
        self.query_one(&format!("SELECT {COLS} FROM users WHERE token_sha256=?1"), hash)
    }
    pub fn by_uuid(&self, uuid: &str) -> Result<Option<J>, String> {
        self.query_one(&format!(
            "SELECT {COLS} FROM users WHERE lower(uuid)=lower(?1)"), uuid)
    }
    pub fn by_name(&self, name: &str) -> Result<Option<J>, String> {
        self.query_one(&format!("SELECT {COLS} FROM users WHERE name=?1"), name)
    }
    pub fn page(&self, offset: usize, limit: usize) -> Result<Vec<J>, String> {
        let st = self.prepare(&format!("SELECT {COLS} FROM users ORDER BY rowid LIMIT ?1 OFFSET ?2"))?;
        unsafe { (self.api.bind_int64)(st, 1, limit as i64); (self.api.bind_int64)(st, 2, offset as i64); }
        let mut out = Vec::with_capacity(limit.min(10000));
        loop {
            let rc = unsafe { (self.api.step)(st) };
            if rc == ROW { out.push(self.row_user(st)); }
            else if rc == DONE { break; }
            else { unsafe { (self.api.finalize)(st); } return Err(self.err()); }
        }
        unsafe { (self.api.finalize)(st); }
        Ok(out)
    }
    pub fn all(&self) -> Result<Vec<J>, String> { self.page(0, usize::MAX / 2) }
    pub fn delete(&self, name: &str) -> Result<bool, String> {
        let st = self.prepare("DELETE FROM users WHERE name=?1")?;
        self.bind_text(st, 1, name);
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    pub fn set_token_hash(&self, name: &str, hash: &str) -> Result<bool, String> {
        let st = self.prepare("UPDATE users SET token_sha256=?2 WHERE name=?1")?;
        self.bind_text(st, 1, name);
        self.bind_text(st, 2, hash);
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    pub fn set_uuid(&self, name: &str, uuid: &str) -> Result<bool, String> {
        let st = self.prepare("UPDATE users SET uuid=?2 WHERE name=?1")?;
        self.bind_text(st, 1, name);
        self.bind_text(st, 2, uuid);
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    pub fn set_disabled(&self, name: &str, dis: bool) -> Result<bool, String> {
        let st = self.prepare("UPDATE users SET disabled=?2, engine_cut_pending=?2 WHERE name=?1")?;
        self.bind_text(st, 1, name);
        unsafe { (self.api.bind_int64)(st, 2, dis as i64); }
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    /// Atomic traffic fold: up/down/used += deltas, last_seen set
    /// (in extra_json), cap reported. Returns (used, capped).
    pub fn add_traffic(&self, name: &str, up: f64, down: f64, now: f64)
        -> Result<Option<(f64, bool)>, String> {
        self.exec("BEGIN IMMEDIATE")?;
        let r = (|| {
            let Some(mut u) = self.by_name(name)? else { return Ok(None) };
            let total_up = u.get("up_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + up;
            let total_down = u.get("down_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + down;
            let used = total_up + total_down;
            let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
            let capped = cap > 0.0 && used >= cap * 1073741824.0;
            u.set("last_seen_unix", J::Num(now));
            let st = self.prepare(
                "UPDATE users SET up_bytes=?2, down_bytes=?3, used_bytes=?4, extra_json=?5 WHERE name=?1")?;
            self.bind_text(st, 1, name);
            unsafe {
                (self.api.bind_double)(st, 2, total_up);
                (self.api.bind_double)(st, 3, total_down);
                (self.api.bind_double)(st, 4, used);
            }
            self.bind_text(st, 5, &extra_json(&u));
            let rc = unsafe { (self.api.step)(st) };
            unsafe { (self.api.finalize)(st); }
            if rc != DONE { return Err(self.err()); }
            Ok(Some((used, capped)))
        })();
        match r { Ok(v) => { self.exec("COMMIT")?; Ok(v) }
                  Err(e) => { let _ = self.exec("ROLLBACK"); Err(e) } }
    }
    /// Rewrite one user row (all columns + extra_json) by name.
    pub fn update_row(&self, u: &J) -> Result<bool, String> {
        let st = self.prepare("UPDATE users SET token_sha256=?2, volume_gb=?3, used_bytes=?4, up_bytes=?5, down_bytes=?6, expiry_unix=?7, disabled=?8, uuid=?9, engine_cut_pending=?10, extra_json=?11 WHERE name=?1")?;
        self.bind_text(st, 1, u.get("name").map(|v| v.as_str()).unwrap_or(""));
        self.bind_text(st, 2, u.get("token_sha256").map(|v| v.as_str()).unwrap_or(""));
        let n = |k: &str| u.get(k).map(|v| v.as_f64()).unwrap_or(0.0);
        unsafe {
            (self.api.bind_double)(st, 3, n("volume_gb"));
            (self.api.bind_double)(st, 4, n("used_bytes"));
            (self.api.bind_double)(st, 5, n("up_bytes"));
            (self.api.bind_double)(st, 6, n("down_bytes"));
            (self.api.bind_double)(st, 7, n("expiry_unix"));
            (self.api.bind_int64)(st, 8, u.get("disabled").map(|v| v.as_bool() as i64).unwrap_or(0));
        }
        self.bind_text(st, 9, u.get("uuid").map(|v| v.as_str()).unwrap_or(""));
        unsafe { (self.api.bind_int64)(st, 10, u.get("engine_cut_pending").map(|v| v.as_bool() as i64).unwrap_or(0)); }
        self.bind_text(st, 11, &extra_json(u));
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    /// Merge fields into extra_json (outbound assignment, sub
    /// settings per user). Returns false when user is missing.
    pub fn update_extra(&self, name: &str, fields: &[(String, J)])
        -> Result<bool, String> {
        let Some(mut u) = self.by_name(name)? else { return Ok(false) };
        for (k, v) in fields { u.set(k, v.clone()); }
        let st = self.prepare("UPDATE users SET extra_json=?2 WHERE name=?1")?;
        self.bind_text(st, 1, name);
        self.bind_text(st, 2, &extra_json(&u));
        let rc = unsafe { (self.api.step)(st) };
        unsafe { (self.api.finalize)(st); }
        if rc == DONE { Ok(self.changes() > 0) } else { Err(self.err()) }
    }
    /// Atomic single-row usage add; returns (used, capped, expired).
    pub fn add_usage(&self, name: &str, add: f64) -> Result<Option<(f64, bool, bool)>, String> {
        self.exec("BEGIN IMMEDIATE")?;
        let r = (|| {
            let Some(u) = self.by_name(name)? else { return Ok(None) };
            let used = u.get("used_bytes").map(|v| v.as_f64()).unwrap_or(0.0) + add;
            let cap = u.get("volume_gb").map(|v| v.as_f64()).unwrap_or(0.0);
            let capped = cap > 0.0 && used >= cap * 1073741824.0;
            let exp = u.get("expiry_unix").map(|v| v.as_f64() as u64).unwrap_or(0);
            let expired = exp > 0 && exp < std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let st = self.prepare("UPDATE users SET used_bytes=?2, disabled=CASE WHEN ?3 THEN 1 ELSE disabled END WHERE name=?1")?;
            self.bind_text(st, 1, name);
            unsafe { (self.api.bind_double)(st, 2, used); (self.api.bind_int64)(st, 3, capped as i64); }
            let rc = unsafe { (self.api.step)(st) };
            unsafe { (self.api.finalize)(st); }
            if rc != DONE { return Err(self.err()); }
            Ok(Some((used, capped, expired)))
        })();
        match r { Ok(v) => { self.exec("COMMIT")?; Ok(v) }
                  Err(e) => { let _ = self.exec("ROLLBACK"); Err(e) } }
    }
}
const COLS: &str = "name,token_sha256,volume_gb,used_bytes,up_bytes,down_bytes,expiry_unix,disabled,uuid,engine_cut_pending,extra_json";
const INSERT: &str = "INSERT INTO users(name,token_sha256,volume_gb,used_bytes,up_bytes,down_bytes,expiry_unix,disabled,uuid,engine_cut_pending,extra_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)";
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL DEFAULT '', volume_gb REAL NOT NULL DEFAULT 0, used_bytes REAL NOT NULL DEFAULT 0, up_bytes REAL NOT NULL DEFAULT 0, down_bytes REAL NOT NULL DEFAULT 0, expiry_unix REAL NOT NULL DEFAULT 0, disabled INTEGER NOT NULL DEFAULT 0, uuid TEXT NOT NULL DEFAULT '', engine_cut_pending INTEGER NOT NULL DEFAULT 0, extra_json TEXT NOT NULL DEFAULT '{}'); CREATE INDEX IF NOT EXISTS idx_users_token ON users(token_sha256); CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);";
const KNOWN: [&str; 10] = ["name","token_sha256","volume_gb","used_bytes","up_bytes","down_bytes","expiry_unix","disabled","uuid","engine_cut_pending"];
fn extra_json(u: &J) -> String {
    if let J::Obj(m) = u {
        J::Obj(m.iter().filter(|(k, _)| !KNOWN.contains(&k.as_str())).cloned().collect()).render()
    } else { "{}".into() }
}

/// JSON -> SQLite, transactional, verified by count; JSON file is
/// kept untouched as the rollback source. Marker flips last.
pub fn migrate(users_json: &Path, users: &[J]) -> Result<String, String> {
    let db = db_path(users_json);
    let conn = Conn::open(&db)?;
    // One-time bulk migration: larger cache for speed; the serving
    // path keeps the bounded 256 KiB cache from Conn::open.
    let _ = conn.exec("PRAGMA cache_size=-8192");
    conn.exec("BEGIN IMMEDIATE")?;
    let r = (|| {
        conn.exec("DELETE FROM users")?;
        for u in users { conn.insert(u)?; }
        let n = conn.count()?;
        if n != users.len() as i64 { return Err(format!("migrate verify: {n} != {}", users.len())); }
        Ok(n)
    })();
    match r { Ok(n) => { conn.exec("COMMIT")?; drop(conn);
                write_marker(users_json, "sqlite")?;
                Ok(format!("{{\"ok\":true,\"storage\":\"sqlite\",\"users\":{n},\"db\":\"{}\",\"json_kept\":true}}", db.display())) }
              Err(e) => { let _ = conn.exec("ROLLBACK"); Err(e) } }
}
/// SQLite -> JSON, atomic rename, verified by re-parse; DB kept.
pub fn rollback(users_json: &Path) -> Result<String, String> {
    let conn = Conn::open(&db_path(users_json))?;
    let users = conn.all()?;
    drop(conn);
    let body = helpers::obj(vec![("users", J::Arr(users.clone()))]).render();
    let parsed = helpers::parse_users_json(&body)?;
    if parsed.len() != users.len() { return Err("rollback verify count mismatch".into()); }
    if let Some(dir) = users_json.parent() { std::fs::create_dir_all(dir).map_err(|e| e.to_string())?; }
    let tmp = users_json.with_extension(format!("json.tmp.{}", std::process::id()));
    helpers::write_secret_file(&tmp, &body)?;
    std::fs::rename(&tmp, users_json).map_err(|e| { let _ = std::fs::remove_file(&tmp); e.to_string() })?;
    write_marker(users_json, "json")?;
    Ok(format!("{{\"ok\":true,\"storage\":\"json\",\"users\":{},\"db_kept\":true}}", users.len()))
}
pub fn status(users_json: &Path) -> String {
    let m = mode(users_json);
    let db = db_path(users_json);
    let count = if m == Mode::Sqlite {
        Conn::open(&db).and_then(|c| c.count()).map(|n| n.to_string()).unwrap_or_else(|e| format!("\"error: {e}\""))
    } else { "null".into() };
    format!("{{\"storage\":\"{}\",\"db\":\"{}\",\"db_exists\":{},\"users\":{count},\"sqlite_lib\":{}}}",
        if m == Mode::Sqlite { "sqlite" } else { "json" }, db.display(), db.exists(), api().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("gg-storage-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d); std::fs::create_dir_all(&d).unwrap(); d
    }
    fn user(name: &str, hash: &str) -> J {
        helpers::obj(vec![("name", J::s(name)), ("token_sha256", J::s(hash)),
            ("volume_gb", J::Num(10.0)), ("used_bytes", J::Num(0.0)),
            ("expiry_unix", J::Num(0.0)), ("disabled", J::Bool(false)),
            ("uuid", J::s(&format!("u-{name}"))), ("custom_field", J::s("keep-me"))])
    }
    #[test] fn migrate_rollback_roundtrip_preserves_extra() {
        if api().is_err() { return; } // no libsqlite3: JSON-only host
        let dir = tmp("roundtrip"); let json = dir.join("users.json");
        let users = vec![user("ali", "hash-a"), user("sara", "hash-b")];
        std::fs::write(&json, helpers::obj(vec![("users", J::Arr(users.clone()))]).render()).unwrap();
        let out = migrate(&json, &users).unwrap();
        assert!(out.contains("\"users\":2"), "{out}");
        assert_eq!(mode(&json), Mode::Sqlite);
        let conn = Conn::open(&db_path(&json)).unwrap();
        let got = conn.by_token_hash("hash-b").unwrap().unwrap();
        assert_eq!(got.get("name").unwrap().as_str(), "sara");
        assert_eq!(got.get("custom_field").unwrap().as_str(), "keep-me");
        drop(conn);
        let out = rollback(&json).unwrap();
        assert!(out.contains("\"users\":2"), "{out}");
        assert_eq!(mode(&json), Mode::Json);
        let back = helpers::parse_users_json(&std::fs::read_to_string(&json).unwrap()).unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].get("custom_field").unwrap().as_str(), "keep-me");
        let _ = std::fs::remove_dir_all(&dir);
    }
    #[test] fn concurrent_read_write_delete_auth() {
        if api().is_err() { return; }
        // Stress-repeat the exact race that produced "database is
        // locked": many threads opening a FRESH database at the same
        // instant (WAL switch + schema DDL contend), then mixed
        // read/write/delete/auth. No pre-seeded schema to hide it.
        for round in 0..3 {
            let dir = tmp(&format!("conc{round}")); let db = dir.join("users.db");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(16));
            let mut hs = Vec::new();
            for t in 0..16 {
                let db = db.clone(); let barrier = barrier.clone();
                hs.push(std::thread::spawn(move || {
                    barrier.wait();
                    let c = Conn::open(&db).unwrap();
                    if t == 0 { c.insert(&user("seed", "hash-seed")).unwrap(); }
                    for i in 0..25 {
                        let name = format!("t{t}-u{i}");
                        c.insert(&user(&name, &format!("h-{t}-{i}"))).unwrap();
                        assert!(c.by_token_hash(&format!("h-{t}-{i}")).unwrap().is_some());
                        c.add_usage(&name, 10.0).unwrap().unwrap();
                        if i % 2 == 0 { assert!(c.delete(&name).unwrap()); }
                        let _ = c.page(0, 10).unwrap();
                    }
                }));
            }
            for h in hs { h.join().unwrap(); }
            let c = Conn::open(&db).unwrap();
            assert_eq!(c.count().unwrap(), 1 + 16 * 12, "round {round}");
            // busy_timeout must be in force and journal really WAL.
            let st = c.prepare("PRAGMA busy_timeout").unwrap();
            assert_eq!(unsafe { (c.api.step)(st) }, ROW);
            let busy = unsafe { (c.api.column_int64)(st, 0) };
            unsafe { (c.api.finalize)(st); }
            assert!(busy >= 5000, "busy_timeout={busy}");
            let st = c.prepare("PRAGMA journal_mode").unwrap();
            assert_eq!(unsafe { (c.api.step)(st) }, ROW);
            let jm = c.col_text(st, 0);
            unsafe { (c.api.finalize)(st); }
            assert_eq!(jm, "wal");
            drop(c);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
    #[test] fn single_edit_does_not_rewrite_all() {
        if api().is_err() { return; }
        let dir = tmp("edit"); let db = dir.join("users.db");
        let c = Conn::open(&db).unwrap();
        c.exec("BEGIN").unwrap();
        for i in 0..2000 { c.insert(&user(&format!("u{i}"), &format!("h{i}"))).unwrap(); }
        c.exec("COMMIT").unwrap();
        let before = std::fs::metadata(&db).unwrap().len();
        let (used, capped, _) = c.add_usage("u1999", 123.0).unwrap().unwrap();
        assert_eq!(used, 123.0); assert!(!capped);
        let after = std::fs::metadata(&db).unwrap().len();
        assert!(after <= before + 65536, "db grew {before}->{after} for one edit");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
