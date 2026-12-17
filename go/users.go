package main

// Standalone users API (GG-71 / GG-04), same contract and same
// on-disk format as the Rust core: GET/POST /api/users,
// POST /api/users/disable|delete|usage, GET /api/me (user token).
// Storage is users.json (GAK_USERS_FILE, else ../users.json
// relative to the ui root) holding {"users":[...]}; each entry
// keeps the Rust fields (name, token_sha256, volume_gb,
// used_bytes, expiry_unix, disabled, uuid, plus engine-sync's
// up_bytes/down_bytes/engine_cut_pending when present). Unknown
// fields and key order survive a rewrite untouched, exactly as
// the Rust J-object round-trip preserves them. The plaintext
// token is shown exactly once at creation; only its SHA-256 hex
// is stored. File accounting (used_bytes + cap disable) is
// implemented; engine traffic accounting and engine config
// regeneration are not — POST responses say so in the same
// config_saved/config_written/config_applied/config_verified
// fields the Rust core uses, never a bare ok.

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// Serializes users read-modify-write in-process (Rust USERS_LOCK);
// lockUsersFile adds the cross-process lock engine-sync shares.
var usersMu sync.Mutex

// jObj is an ordered JSON object with raw values, mirroring the
// Rust helpers::J object: get returns the first occurrence, set
// replaces the first occurrence or appends, rendering preserves
// order and untouched values byte for byte.
type jPair struct {
	key string
	val json.RawMessage
}
type jObj struct{ pairs []jPair }

func (o *jObj) get(k string) (json.RawMessage, bool) {
	for _, p := range o.pairs {
		if p.key == k {
			return p.val, true
		}
	}
	return nil, false
}

// asStr mirrors Rust J::as_str: non-strings read as "".
func (o *jObj) asStr(k string) string {
	raw, ok := o.get(k)
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return ""
	}
	return s
}

// asF64 mirrors Rust J::as_f64: non-numbers read as 0.
func (o *jObj) asF64(k string) float64 {
	raw, ok := o.get(k)
	if !ok {
		return 0
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
	if err != nil {
		return 0
	}
	return n
}

// asBool mirrors Rust J::as_bool: only JSON true is true.
func (o *jObj) asBool(k string) bool {
	raw, ok := o.get(k)
	return ok && strings.TrimSpace(string(raw)) == "true"
}

func (o *jObj) set(k string, v interface{}) {
	raw, err := json.Marshal(v)
	if err != nil {
		raw = json.RawMessage("null")
	}
	for i := range o.pairs {
		if o.pairs[i].key == k {
			o.pairs[i].val = raw
			return
		}
	}
	o.pairs = append(o.pairs, jPair{k, raw})
}

func (o *jObj) render() []byte {
	var buf bytes.Buffer
	buf.WriteByte('{')
	for i, p := range o.pairs {
		if i > 0 {
			buf.WriteByte(',')
		}
		kb, _ := json.Marshal(p.key)
		buf.Write(kb)
		buf.WriteByte(':')
		buf.Write(p.val)
	}
	buf.WriteByte('}')
	return buf.Bytes()
}

// parseJObj parses one JSON value; a non-object yields an empty
// object (Rust J::get on a non-object is always None), while
// malformed JSON or trailing data is an error.
func parseJObj(data []byte) (*jObj, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	obj := &jObj{}
	if delim, isDelim := tok.(json.Delim); isDelim && delim == '{' {
		for dec.More() {
			ktok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, _ := ktok.(string)
			var raw json.RawMessage
			if err := dec.Decode(&raw); err != nil {
				return nil, err
			}
			obj.pairs = append(obj.pairs, jPair{key, raw})
		}
		if _, err := dec.Token(); err != nil { // closing }
			return nil, err
		}
	} else {
		// Consume the rest of the non-object value so trailing
		// data is still detected below.
		if delim, isDelim := tok.(json.Delim); isDelim && delim == '[' {
			depth := 1
			for depth > 0 {
				t, err := dec.Token()
				if err != nil {
					return nil, err
				}
				if d, ok := t.(json.Delim); ok {
					if d == '[' || d == '{' {
						depth++
					} else {
						depth--
					}
				}
			}
		}
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("trailing data")
		}
		return nil, err
	}
	return obj, nil
}

func usersPath(root string) string {
	if p := os.Getenv("GAK_USERS_FILE"); p != "" {
		return p
	}
	// Rust: root.parent()/users.json, falling back to
	// root/users.json when root has no parent. filepath.Dir
	// never returns "" ("." for a bare name), which resolves
	// to the same ../users.json once joined.
	return filepath.Join(root, "..", "users.json")
}

// parseUsersJSON validates a users.json body like the Rust
// helpers::parse_users_json: missing/non-array users, non-object
// entries, empty/duplicate names and duplicate UUIDs are errors,
// never an empty user list.
func parseUsersJSON(data []byte) ([]*jObj, error) {
	top, err := parseJObj(data)
	if err != nil {
		return nil, err
	}
	raw, ok := top.get("users")
	if !ok {
		return nil, fmt.Errorf("users file: missing users[] array")
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || entries == nil {
		// Covers non-arrays; a JSON null also lands here, as in
		// Rust (only J::Arr matches). Note "users":[] unmarshals
		// to a non-nil empty slice and stays valid.
		if strings.TrimSpace(string(raw)) != "[]" {
			return nil, fmt.Errorf("users file: missing users[] array")
		}
		entries = []json.RawMessage{}
	}
	users := make([]*jObj, 0, len(entries))
	names := map[string]bool{}
	uuids := map[string]bool{}
	for _, entry := range entries {
		trimmed := bytes.TrimSpace(entry)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			return nil, fmt.Errorf("users file: entry is not an object")
		}
		u, err := parseJObj(entry)
		if err != nil {
			return nil, err
		}
		name := u.asStr("name")
		if name == "" {
			return nil, fmt.Errorf("users file: entry with empty name")
		}
		if names[name] {
			return nil, fmt.Errorf("users file: duplicate user name %s", name)
		}
		names[name] = true
		if uuid := u.asStr("uuid"); uuid != "" {
			if uuids[uuid] {
				return nil, fmt.Errorf("users file: duplicate uuid")
			}
			uuids[uuid] = true
		}
		users = append(users, u)
	}
	return users, nil
}

// usersRecoveryRequired mirrors the Rust check: a quarantined
// corrupt copy next to a MISSING users file means the database
// existed and broke — never fresh-empty. The Rust quarantine
// name replaces the extension (users.json -> users.json.corrupt.N
// for the default name, foo.db -> foo.json.corrupt.N for a custom
// GAK_USERS_FILE), so both prefixes are checked; the Rust
// recovery check only sees the first form.
func usersRecoveryRequired(path string) (string, bool) {
	if _, err := os.Stat(path); err == nil {
		return "", false
	}
	dir := filepath.Dir(path)
	base := filepath.Base(path)
	prefixes := []string{base + ".corrupt."}
	if stem := strings.TrimSuffix(base, filepath.Ext(base)); stem != base {
		prefixes = append(prefixes, stem+".json.corrupt.")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", false
	}
	for _, e := range entries {
		for _, prefix := range prefixes {
			if strings.HasPrefix(e.Name(), prefix) {
				return filepath.Join(dir, e.Name()), true
			}
		}
	}
	return "", false
}

// loadUsersChecked never treats corrupt storage as "no users":
// on parse failure the file is quarantined aside and an error is
// returned, so the next store cannot erase every account.
func loadUsersChecked(root string) ([]*jObj, error) {
	path := usersPath(root)
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if q, required := usersRecoveryRequired(path); required {
				return nil, fmt.Errorf(
					"users file missing but quarantined corrupt copy exists at %s — recovery required, refusing to start empty", q)
			}
			return []*jObj{}, nil
		}
		return nil, fmt.Errorf("users file unreadable: %v", err)
	}
	users, perr := parseUsersJSON(data)
	if perr != nil {
		// Rust quarantine name: with_extension("json.corrupt.<secs>").
		stem := strings.TrimSuffix(path, filepath.Ext(path))
		q := fmt.Sprintf("%s.json.corrupt.%d", stem, time.Now().Unix())
		if _, serr := os.Stat(q); serr == nil {
			// Same-second second corruption: keep both copies
			// instead of renaming over the first quarantine.
			rb := make([]byte, 6)
			if _, rerr := rand.Read(rb); rerr == nil {
				q += "-" + hex.EncodeToString(rb)
			}
		}
		_ = os.Rename(path, q)
		return nil, fmt.Errorf("users file corrupt; quarantined to %s", q)
	}
	return users, nil
}

// storeUsers writes {"users":[...]} atomically with 0600
// permissions (unpredictable O_EXCL temp in the same directory,
// fsync, chmod 0600 regardless of umask, rename, directory
// fsync), same as the Rust write_secret_file.
func storeUsers(root string, users []*jObj) error {
	path := usersPath(root)
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.WriteString(`{"users":[`)
	for i, u := range users {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(u.render())
	}
	buf.WriteString(`]}`)
	for attempt := 0; attempt < 16; attempt++ {
		rb := make([]byte, 9)
		if _, err := rand.Read(rb); err != nil {
			return err
		}
		tmp := filepath.Join(dir, "."+filepath.Base(path)+".tmp-"+
			strconv.Itoa(os.Getpid())+"-"+hex.EncodeToString(rb))
		f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return err
		}
		staged := func() error {
			if _, err := f.Write(buf.Bytes()); err != nil {
				return err
			}
			if err := f.Sync(); err != nil {
				return err
			}
			if err := f.Chmod(0o600); err != nil {
				return err
			}
			if err := f.Close(); err != nil {
				return err
			}
			if err := os.Rename(tmp, path); err != nil {
				return err
			}
			if d, err := os.Open(dir); err == nil {
				d.Sync()
				d.Close()
			}
			return nil
		}()
		if staged != nil {
			f.Close()
			os.Remove(tmp)
			return staged
		}
		return nil
	}
	return fmt.Errorf("write %s: temp file collision", path)
}

// userPublic is the only user shape that ever leaves the panel:
// no token hash, no uuid.
func userPublic(u *jObj) *jObj {
	out := &jObj{}
	field := func(k string, def interface{}) {
		if raw, ok := u.get(k); ok {
			out.pairs = append(out.pairs, jPair{k, raw})
		} else {
			out.set(k, def)
		}
	}
	field("name", nil)
	field("volume_gb", 0)
	field("used_bytes", 0)
	field("up_bytes", 0)
	field("down_bytes", 0)
	field("expiry_unix", 0)
	field("disabled", false)
	return out
}

func userExpired(u *jObj) bool {
	exp := u.asF64("expiry_unix")
	if exp <= 0 {
		return false
	}
	// Rust: (expiry as u64) > 0 && expiry < now (strict).
	return uint64(exp) < uint64(time.Now().Unix())
}

// userByToken resolves a plaintext user token to its public
// record, or nil when the token is unknown, disabled, expired
// or over its volume cap (Rust user_by_token).
func userByToken(root, tok string) *jObj {
	if tok == "" {
		return nil
	}
	sum := sha256.Sum256([]byte(tok))
	hash := hex.EncodeToString(sum[:])
	users, err := loadUsersChecked(root)
	if err != nil {
		return nil
	}
	var found *jObj
	for _, u := range users {
		stored := u.asStr("token_sha256")
		match := subtle.ConstantTimeCompare([]byte(stored), []byte(hash)) == 1
		if !match || found != nil {
			continue
		}
		capGB := u.asF64("volume_gb")
		if !u.asBool("disabled") && !userExpired(u) &&
			(capGB <= 0 || u.asF64("used_bytes") < capGB*1073741824.0) {
			found = u
		}
	}
	if found == nil {
		return nil
	}
	return userPublic(found)
}

func tokenURLSafe(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func uuid4() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

// usersRegenFields appends the saved/applied honesty fields to a
// successful POST response, same shape as the Rust
// users_regen_response. The Go panel never regenerates engine
// config: with no engine config configured that is the Rust
// not_configured state; with one configured it is an explicit
// engine_error, because the edit is saved but the engine has
// not picked it up.
func usersRegenFields(resp *jObj) {
	resp.set("config_saved", true)
	resp.set("config_written", false)
	if os.Getenv("GAK_ENGINE_CONFIG") != "" || os.Getenv("GAK_ENGINE_SINGBOX_CONFIG") != "" {
		resp.set("config_applied", false)
		resp.set("config_verified", "unknown")
		resp.set("engine_error",
			"engine config regeneration not implemented in the experimental Go panel; use the Rust core (engine-sync)")
		return
	}
	resp.set("config_applied", "not_configured")
	resp.set("config_verified", "unknown")
}

type usersAPIError struct {
	code int
	msg  string
}

// usersAPI is the Rust users_api: same routes, validation,
// status codes and response bodies.
func usersAPI(root, method, path string, body []byte) ([]byte, *usersAPIError) {
	usersMu.Lock()
	defer usersMu.Unlock()
	unlock, err := lockUsersFile(usersPath(root))
	if err != nil {
		return nil, &usersAPIError{503, err.Error()}
	}
	defer unlock()
	users, err := loadUsersChecked(root)
	if err != nil {
		return nil, &usersAPIError{500, err.Error()}
	}
	bad := func(m string) *usersAPIError { return &usersAPIError{400, m} }
	switch {
	case method == http.MethodGet && path == "/api/users":
		var buf bytes.Buffer
		buf.WriteString(`{"users":[`)
		for i, u := range users {
			if i > 0 {
				buf.WriteByte(',')
			}
			buf.Write(userPublic(u).render())
		}
		buf.WriteString(`]}`)
		return buf.Bytes(), nil
	case method == http.MethodPost && path == "/api/users":
		j, err := parseJObj(body)
		if err != nil {
			return nil, bad("bad JSON")
		}
		name := strings.TrimSpace(j.asStr("name"))
		if name == "" || utf8.RuneCountInString(name) > 64 ||
			strings.Contains(name, ">>>") ||
			strings.ContainsAny(name, "<>\"'`") ||
			strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return nil, bad("name required (max 64 chars)")
		}
		for _, u := range users {
			if u.asStr("name") == name {
				return nil, bad("user already exists")
			}
		}
		num := func(k string) (float64, *usersAPIError) {
			raw, ok := j.get(k)
			if !ok {
				return 0, nil
			}
			n, perr := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
			if perr != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n > 1e6 {
				return 0, bad("volume_gb/days must be numbers >= 0")
			}
			return n, nil
		}
		volumeGB, aerr := num("volume_gb")
		if aerr != nil {
			return nil, aerr
		}
		days, aerr := num("days")
		if aerr != nil {
			return nil, aerr
		}
		token, err := tokenURLSafe(24)
		if err != nil {
			return nil, &usersAPIError{500, "token generation failed"}
		}
		uuid, err := uuid4()
		if err != nil {
			return nil, &usersAPIError{500, "token generation failed"}
		}
		sum := sha256.Sum256([]byte(token))
		var expiry float64
		if days > 0 {
			expiry = float64(time.Now().Unix() + int64(days*86400.0))
		}
		u := &jObj{}
		u.set("name", name)
		u.set("token_sha256", hex.EncodeToString(sum[:]))
		u.set("volume_gb", volumeGB)
		u.set("used_bytes", 0)
		u.set("expiry_unix", expiry)
		u.set("disabled", false)
		u.set("uuid", uuid)
		users = append(users, u)
		if err := storeUsers(root, users); err != nil {
			return nil, &usersAPIError{500, err.Error()}
		}
		// Token shown exactly once, at creation.
		resp := &jObj{}
		resp.set("ok", true)
		resp.set("name", name)
		resp.set("token", token)
		resp.set("note", "token shown once; store it now")
		usersRegenFields(resp)
		return resp.render(), nil
	case method == http.MethodPost &&
		(path == "/api/users/disable" || path == "/api/users/delete" ||
			path == "/api/users/usage"):
		j, err := parseJObj(body)
		if err != nil {
			return nil, bad("bad JSON")
		}
		name := j.asStr("name")
		idx := -1
		for i, u := range users {
			if u.asStr("name") == name {
				idx = i
				break
			}
		}
		if idx < 0 {
			return nil, bad("no such user")
		}
		if path == "/api/users/delete" {
			users = append(users[:idx], users[idx+1:]...)
			if err := storeUsers(root, users); err != nil {
				return nil, &usersAPIError{500, err.Error()}
			}
			resp := &jObj{}
			resp.set("ok", true)
			resp.set("deleted", true)
			usersRegenFields(resp)
			return resp.render(), nil
		}
		if path == "/api/users/disable" {
			dis := true
			if raw, ok := j.get("disabled"); ok {
				switch strings.TrimSpace(string(raw)) {
				case "true":
					dis = true
				case "false":
					dis = false
				default:
					return nil, bad("disabled must be a boolean")
				}
			}
			users[idx].set("disabled", dis)
			// Manual disable also needs existing connections cut
			// (next engine-sync with a restart cmd); re-enable
			// cancels any pending cut.
			users[idx].set("engine_cut_pending", dis)
			if err := storeUsers(root, users); err != nil {
				return nil, &usersAPIError{500, err.Error()}
			}
			resp := &jObj{}
			resp.set("ok", true)
			resp.set("disabled", dis)
			usersRegenFields(resp)
			return resp.render(), nil
		}
		// usage: aggregate bytes only; cap enforced by disabling.
		raw, ok := j.get("add_bytes")
		add, perr := strconv.ParseFloat(strings.TrimSpace(string(raw)), 64)
		if !ok || perr != nil || math.IsNaN(add) || math.IsInf(add, 0) || add < 0 {
			return nil, bad("add_bytes must be a number >= 0")
		}
		used := users[idx].asF64("used_bytes") + add
		users[idx].set("used_bytes", used)
		capGB := users[idx].asF64("volume_gb")
		capped := capGB > 0 && used >= capGB*1073741824.0
		if capped {
			users[idx].set("disabled", true)
		}
		expired := userExpired(users[idx])
		if err := storeUsers(root, users); err != nil {
			return nil, &usersAPIError{500, err.Error()}
		}
		resp := &jObj{}
		resp.set("ok", true)
		resp.set("used_bytes", used)
		resp.set("cap_reached", capped)
		resp.set("expired", expired)
		usersRegenFields(resp)
		return resp.render(), nil
	default:
		return nil, &usersAPIError{404, "unknown users endpoint"}
	}
}

// registerUsers wires /api/users, /api/users/* and /api/me.
// Auth is the panel gate in panelHandler (admin token/session),
// with the Rust exception that a user token reaches only its
// own /api/me (and the configs15 profile); CSRF is the same
// strict JSON content-type guard as login/settings mutations.
func registerUsers(mux *http.ServeMux, root string) {
	usersHandler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		// Rust rejects non-GET/HEAD/POST before routing; HEAD
		// falls through to users_api and 404s there.
		if r.Method != http.MethodGet && r.Method != http.MethodHead &&
			r.Method != http.MethodPost {
			w.WriteHeader(405)
			fmt.Fprint(w, `{"error":"method not allowed"}`)
			return
		}
		var body []byte
		if r.Method == http.MethodPost {
			if !jsonContentType(r) {
				w.WriteHeader(415)
				fmt.Fprint(w, `{"error":"send Content-Type: application/json"}`)
				return
			}
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
			if err != nil {
				w.WriteHeader(413)
				fmt.Fprint(w, `{"error":"payload too large"}`)
				return
			}
			body = b
		}
		out, aerr := usersAPI(root, r.Method, r.URL.Path, body)
		if aerr != nil {
			w.WriteHeader(aerr.code)
			enc, _ := json.Marshal(map[string]string{"error": aerr.msg})
			w.Write(enc)
			return
		}
		w.Write(out)
	}
	mux.HandleFunc("/api/users", usersHandler)
	mux.HandleFunc("/api/users/", usersHandler)
	mux.HandleFunc("/api/me", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if u := userByToken(root, presentedToken(r)); u != nil {
			w.Write(u.render())
			return
		}
		w.WriteHeader(401)
		fmt.Fprint(w, `{"error":"unauthorized"}`)
	})
}
