package main

// Regression tests for the Go-fallback audit findings GG-65..GG-71
// (parity with the Rust core) and the Go side of GG-04 (users and
// file accounting implemented over the Rust users.json format;
// configs15/carrier stay explicit labeled 501s, never silent
// substitution).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var testToken = strings.Repeat("t", 32)

func resetAuthState() {
	sessionsMu.Lock()
	sessions = map[string]time.Time{}
	sessionsMu.Unlock()
	loginFailsMu.Lock()
	loginFails = map[string][]time.Time{}
	loginFailsMu.Unlock()
}

func testHandler(t *testing.T, token string) http.Handler {
	t.Helper()
	h, _ := usersTestHandler(t, token)
	return h
}

// usersTestHandler isolates settings.env and users.json in temp
// dirs and returns the users file path for on-disk assertions.
func usersTestHandler(t *testing.T, token string) (http.Handler, string) {
	t.Helper()
	resetAuthState()
	t.Cleanup(resetAuthState)
	t.Setenv("GAK_SETTINGS_FILE", filepath.Join(t.TempDir(), "settings.env"))
	usersFile := filepath.Join(t.TempDir(), "users.json")
	t.Setenv("GAK_USERS_FILE", usersFile)
	// No engine config: POST responses must report the Rust
	// not_configured regen state, whatever the host env holds.
	t.Setenv("GAK_ENGINE_CONFIG", "")
	t.Setenv("GAK_ENGINE_SINGBOX_CONFIG", "")
	return panelHandler(t.TempDir(), token), usersFile
}

func createUser(t *testing.T, h http.Handler, body string) (int, map[string]interface{}) {
	t.Helper()
	rec := doReq(h, "POST", "/api/users", body, "application/json", testToken)
	var out map[string]interface{}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func readUsersFile(t *testing.T, path string) []map[string]interface{} {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read users file: %v", err)
	}
	var doc struct {
		Users []map[string]interface{} `json:"users"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("users file is not Rust-format JSON: %v (%s)", err, b)
	}
	return doc.Users
}

func doReq(h http.Handler, method, path, body, contentType, bearer string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	r.RemoteAddr = "203.0.113.7:12345"
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func login(t *testing.T, h http.Handler, token string) (int, string) {
	t.Helper()
	rec := doReq(h, "POST", "/api/login", fmt.Sprintf(`{"token":%q}`, token), "application/json", "")
	var out struct {
		SessionToken string `json:"session_token"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out.SessionToken
}

// GG-65: 10 failed logins per peer per 5 minutes, then 429 — even
// for the correct token — and a success clears the counter.
func TestLoginRateLimitGG65(t *testing.T) {
	h := testHandler(t, testToken)
	for i := 0; i < 10; i++ {
		if code, _ := login(t, h, "wrong"); code != 401 {
			t.Fatalf("failed login %d: got %d, want 401", i+1, code)
		}
	}
	if code, _ := login(t, h, "wrong"); code != 429 {
		t.Fatalf("11th failed login: got %d, want 429", code)
	}
	if code, _ := login(t, h, testToken); code != 429 {
		t.Fatalf("correct token while blocked: got %d, want 429", code)
	}
	// A different peer is unaffected.
	r := httptest.NewRequest("POST", "/api/login", strings.NewReader(`{"token":"`+testToken+`"}`))
	r.RemoteAddr = "203.0.113.8:12345"
	r.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Fatalf("other peer login: got %d, want 200", rec.Code)
	}
	// Success clears: 9 fails, success, 9 more fails must not block.
	resetAuthState()
	for i := 0; i < 9; i++ {
		login(t, h, "wrong")
	}
	if code, _ := login(t, h, testToken); code != 200 {
		t.Fatalf("login after 9 fails: got %d, want 200", code)
	}
	for i := 0; i < 9; i++ {
		if code, _ := login(t, h, "wrong"); code != 401 {
			t.Fatalf("post-success fail %d: got %d, want 401 (counter not cleared?)", i+1, code)
		}
	}
	// Expired failures no longer count.
	loginFailsMu.Lock()
	loginFails["203.0.113.7"] = []time.Time{time.Now().Add(-6 * time.Minute)}
	loginFailsMu.Unlock()
	if loginBlocked("203.0.113.7") {
		t.Fatal("failure older than 5 minutes still blocks")
	}
}

// GG-66: session storage is capped at 64; issuing beyond the cap
// evicts the earliest-expiring session.
func TestSessionCapGG66(t *testing.T) {
	resetAuthState()
	t.Cleanup(resetAuthState)
	first, err := issueSession()
	if err != nil {
		t.Fatal(err)
	}
	// Make the first session unambiguously the earliest-expiring.
	sessionsMu.Lock()
	sessions[first] = time.Now().Add(time.Hour)
	sessionsMu.Unlock()
	var last string
	for i := 0; i < maxSessions; i++ {
		last, err = issueSession()
		if err != nil {
			t.Fatal(err)
		}
	}
	sessionsMu.Lock()
	n := len(sessions)
	sessionsMu.Unlock()
	if n != maxSessions {
		t.Fatalf("sessions after %d issues: got %d, want cap %d", maxSessions+1, n, maxSessions)
	}
	if sessionValid(first) {
		t.Fatal("earliest-expiring session was not evicted")
	}
	if !sessionValid(last) {
		t.Fatal("newest session should be valid")
	}
}

// GG-67: POST /api/logout revokes the presented session; it is
// idempotent and presenting the panel token revokes nothing.
func TestLogoutRevokesGG67(t *testing.T) {
	h := testHandler(t, testToken)
	code, sess := login(t, h, testToken)
	if code != 200 || sess == "" {
		t.Fatalf("login: code=%d session=%q", code, sess)
	}
	if rec := doReq(h, "GET", "/api/system", "", "", sess); rec.Code != 200 {
		t.Fatalf("session before logout: got %d, want 200", rec.Code)
	}
	if rec := doReq(h, "POST", "/api/logout", "", "", sess); rec.Code != 200 {
		t.Fatalf("logout: got %d, want 200", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/system", "", "", sess); rec.Code != 401 {
		t.Fatalf("session after logout: got %d, want 401", rec.Code)
	}
	if rec := doReq(h, "POST", "/api/logout", "", "", sess); rec.Code != 200 {
		t.Fatalf("second logout (idempotent): got %d, want 200", rec.Code)
	}
	if rec := doReq(h, "POST", "/api/logout", "", "", "never-issued"); rec.Code != 200 {
		t.Fatalf("logout unknown token: got %d, want 200", rec.Code)
	}
	// Panel token is not a session: logout with it changes nothing.
	if rec := doReq(h, "POST", "/api/logout", "", "", testToken); rec.Code != 200 {
		t.Fatalf("logout panel token: got %d, want 200", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/system", "", "", testToken); rec.Code != 200 {
		t.Fatalf("panel token after logout: got %d, want 200", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/logout", "", "", sess); rec.Code != 405 {
		t.Fatalf("GET logout: got %d, want 405", rec.Code)
	}
}

// GG-68: non-loopback bind requires a token of at least 16 chars;
// loopback stays allowed with no/short token (Rust parity).
func TestMinTokenGG68(t *testing.T) {
	cases := []struct {
		bind, token string
		ok          bool
	}{
		{"0.0.0.0", "", false},
		{"0.0.0.0", "short", false},
		{"0.0.0.0", "0123456789abcde", false}, // 15
		{"0.0.0.0", "0123456789abcdef", true}, // 16
		{"::", testToken, true},
		{"192.168.1.5", "short", false},
		{"127.0.0.2", "short", false}, // not a loopback bind name
		{"127.0.0.1", "", true},
		{"127.0.0.1", "short", true},
		{"::1", "", true},
		{"[::1]", "", true},
		{"localhost", "", true},
	}
	for _, c := range cases {
		err := validateServeBind(c.bind, c.token)
		if c.ok && err != nil {
			t.Errorf("bind=%q tokenlen=%d: unexpected error %v", c.bind, len(c.token), err)
		}
		if !c.ok && err == nil {
			t.Errorf("bind=%q tokenlen=%d: expected refusal, got nil", c.bind, len(c.token))
		}
	}
}

// GG-69: Host validation mirrors the Rust guard exactly.
func TestHostAllowedGG69(t *testing.T) {
	cases := []struct {
		host string
		ok   bool
	}{
		{"127.0.0.1", true},
		{"127.0.0.1:8787", true},
		{"127.0.0.2:8787", true},
		{"127.255.255.254", true},
		{"localhost", true},
		{"localhost:8787", true},
		{"LOCALHOST:8787", true},
		{"[::1]", true},
		{"[::1]:8787", true},
		{"evil.example", false},
		{"127.evil.example", false},
		{"127.0.0.1.evil.example:8787", false},
		{"127.0.0.999", false},
		{"127.1", false},
		{"127.0.0.1:abc", false},
		{"127.0.0.1:", false},
		{"::1", false}, // unbracketed: Rust rejects
		{"[::ffff:127.0.0.1]", false},
		{"[::1]x", false},
		{"[::1]:abc", false},
		{"localhost.", false},
		{"0.0.0.0", false},
		{"", false},
	}
	for _, c := range cases {
		r := httptest.NewRequest("GET", "/api/system", nil)
		r.Host = c.host
		if got := hostAllowed(r); got != c.ok {
			t.Errorf("host %q: got %v, want %v", c.host, got, c.ok)
		}
	}
	// Duplicate Host header values are rejected.
	r := httptest.NewRequest("GET", "/api/system", nil)
	r.Host = "127.0.0.1"
	r.Header["Host"] = []string{"127.0.0.1", "evil.example"}
	if hostAllowed(r) {
		t.Error("duplicate Host header accepted")
	}
	// End to end: no-token panel refuses a rebinding Host, serves loopback.
	h := testHandler(t, "")
	r = httptest.NewRequest("GET", "/api/system", nil)
	r.Host = "127.evil.example"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 403 {
		t.Errorf("rebinding Host: got %d, want 403", rec.Code)
	}
	r = httptest.NewRequest("GET", "/api/system", nil)
	r.Host = "127.0.0.1:8787"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	if rec.Code != 200 {
		t.Errorf("loopback Host: got %d, want 200", rec.Code)
	}
}

// GG-70: strict Content-Type — exact media type only, on login and
// settings mutations; the CORS-safelisted smuggle must fail.
func TestStrictContentTypeGG70(t *testing.T) {
	h := testHandler(t, testToken)
	for _, ct := range []string{
		"text/plain", "text/plain; application/json",
		"text/plain; x=application/json", "application/jsonx",
		"application/x-json", "",
	} {
		rec := doReq(h, "POST", "/api/login", `{"token":"`+testToken+`"}`, ct, "")
		if rec.Code != 415 {
			t.Errorf("login Content-Type %q: got %d, want 415", ct, rec.Code)
		}
	}
	for _, ct := range []string{"application/json", "application/json; charset=utf-8", "Application/JSON"} {
		resetAuthState()
		rec := doReq(h, "POST", "/api/login", `{"token":"`+testToken+`"}`, ct, "")
		if rec.Code != 200 {
			t.Errorf("login Content-Type %q: got %d, want 200", ct, rec.Code)
		}
	}
	// Settings mutations carry the same guard.
	if rec := doReq(h, "POST", "/api/settings", `{"brand":"x"}`, "text/plain", testToken); rec.Code != 415 {
		t.Errorf("settings text/plain: got %d, want 415", rec.Code)
	}
	if rec := doReq(h, "POST", "/api/settings/reset", `{}`, "text/plain; application/json", testToken); rec.Code != 415 {
		t.Errorf("settings/reset smuggled CT: got %d, want 415", rec.Code)
	}
}

// GG-71 / GG-04: users and file accounting are implemented over
// the Rust users.json format; configs15/carrier stay explicit
// labeled 501s and health reports the split honestly (file
// accounting implemented, engine accounting unknown).
func TestUsersImplementedGG71(t *testing.T) {
	h, _ := usersTestHandler(t, testToken)
	// Empty store lists as empty, behind the auth gate.
	if rec := doReq(h, "GET", "/api/users", "", "", testToken); rec.Code != 200 ||
		rec.Body.String() != `{"users":[]}` {
		t.Errorf("GET /api/users empty: got %d %q", rec.Code, rec.Body.String())
	}
	if rec := doReq(h, "GET", "/api/users", "", "", ""); rec.Code != 401 {
		t.Errorf("GET /api/users unauthenticated: got %d, want 401", rec.Code)
	}
	// /api/me needs a user token; the panel token is not one.
	if rec := doReq(h, "GET", "/api/me", "", "", testToken); rec.Code != 401 {
		t.Errorf("GET /api/me with panel token: got %d, want 401", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", ""); rec.Code != 401 {
		t.Errorf("GET /api/me unauthenticated: got %d, want 401", rec.Code)
	}
	// configs15/carrier: labeled 501, still behind the auth gate.
	for _, path := range []string{"/api/configs15", "/api/carrier"} {
		feature := strings.TrimPrefix(path, "/api/")
		rec := doReq(h, "GET", path, "", "", testToken)
		if rec.Code != 501 {
			t.Errorf("GET %s: got %d, want 501", path, rec.Code)
		}
		for _, want := range []string{`"feature":"` + feature + `"`,
			feature + " not implemented", "Rust core", `"experimental":true`} {
			if !strings.Contains(rec.Body.String(), want) {
				t.Errorf("GET %s: body %q missing %s", path, rec.Body.String(), want)
			}
		}
		if rec := doReq(h, "GET", path, "", "", ""); rec.Code != 401 {
			t.Errorf("GET %s unauthenticated: got %d, want 401", path, rec.Code)
		}
	}
	rec := doReq(h, "GET", "/api/health", "", "", "")
	body := rec.Body.String()
	for _, want := range []string{`"ok":false`, `"experimental":true`,
		`"users":"implemented"`, `"file_accounting":"implemented"`,
		`"engine_accounting":"unknown"`, `"accounting_operational":"unknown"`,
		`"configs15":"not_implemented"`, `"carrier":"not_implemented"`} {
		if !strings.Contains(body, want) {
			t.Errorf("health %q missing %s", body, want)
		}
	}
	if strings.Contains(body, `"users":"not_implemented"`) ||
		strings.Contains(body, `"accounting_operational":"not_implemented"`) {
		t.Errorf("health %q still claims users/accounting unimplemented", body)
	}
}

// GG-71 CRUD: create (token once, sha256 at rest), list/me never
// leak the hash, disable/re-enable, delete, unknown endpoints,
// CSRF + auth gates on mutations, 0600 atomic file.
func TestUsersCRUDGG71(t *testing.T) {
	h, usersFile := usersTestHandler(t, testToken)

	// Mutations: auth gate first, then strict JSON content-type.
	if rec := doReq(h, "POST", "/api/users", `{"name":"ali"}`, "application/json", ""); rec.Code != 401 {
		t.Errorf("create unauthenticated: got %d, want 401", rec.Code)
	}
	for _, ct := range []string{"text/plain", "text/plain; application/json", ""} {
		if rec := doReq(h, "POST", "/api/users", `{"name":"ali"}`, ct, testToken); rec.Code != 415 {
			t.Errorf("create Content-Type %q: got %d, want 415", ct, rec.Code)
		}
	}
	// Session tokens work too, same as every other endpoint.
	_, sess := login(t, h, testToken)
	if rec := doReq(h, "GET", "/api/users", "", "", sess); rec.Code != 200 {
		t.Errorf("GET /api/users with session: got %d, want 200", rec.Code)
	}

	code, created := createUser(t, h, `{"name":" ali ","volume_gb":2,"days":30}`)
	if code != 200 {
		t.Fatalf("create: got %d %v", code, created)
	}
	token, _ := created["token"].(string)
	if len(token) != 32 || strings.ContainsAny(token, "+/=") {
		t.Fatalf("token %q: want 32-char urlsafe (24 random bytes)", token)
	}
	if created["name"] != "ali" || created["note"] != "token shown once; store it now" {
		t.Errorf("create response: %v", created)
	}
	// Saved != applied honesty fields, Rust shape.
	if created["config_saved"] != true || created["config_written"] != false ||
		created["config_applied"] != "not_configured" ||
		created["config_verified"] != "unknown" {
		t.Errorf("create regen fields: %v", created)
	}
	// On disk: Rust format, sha256 hex only, no plaintext, 0600.
	raw, err := os.ReadFile(usersFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), token) {
		t.Errorf("plaintext token stored in users.json: %s", raw)
	}
	sum := sha256.Sum256([]byte(token))
	users := readUsersFile(t, usersFile)
	if len(users) != 1 {
		t.Fatalf("stored users: %v", users)
	}
	u := users[0]
	if u["name"] != "ali" || u["token_sha256"] != hex.EncodeToString(sum[:]) ||
		u["volume_gb"] != float64(2) || u["used_bytes"] != float64(0) ||
		u["disabled"] != false {
		t.Errorf("stored user: %v", u)
	}
	if exp, _ := u["expiry_unix"].(float64); exp < float64(time.Now().Add(29*24*time.Hour).Unix()) ||
		exp > float64(time.Now().Add(31*24*time.Hour).Unix()) {
		t.Errorf("expiry_unix %v not ~30 days out", u["expiry_unix"])
	}
	if uuid, _ := u["uuid"].(string); len(uuid) != 36 || uuid[14] != '4' {
		t.Errorf("uuid %q: want v4 shape", uuid)
	}
	if st, err := os.Stat(usersFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("users.json mode: %v %v, want 0600", st, err)
	}
	// No temp leftovers from the atomic write (the .lock stays).
	entries, _ := os.ReadDir(filepath.Dir(usersFile))
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temp leftover %s", e.Name())
		}
	}

	// Duplicate name rejected; list and /api/me hide hash+uuid.
	if code, out := createUser(t, h, `{"name":"ali"}`); code != 400 ||
		out["error"] != "user already exists" {
		t.Errorf("duplicate: got %d %v", code, out)
	}
	rec := doReq(h, "GET", "/api/users", "", "", testToken)
	if strings.Contains(rec.Body.String(), "token_sha256") ||
		strings.Contains(rec.Body.String(), "uuid") ||
		strings.Contains(rec.Body.String(), token) {
		t.Errorf("list leaks secrets: %s", rec.Body.String())
	}
	var list struct {
		Users []map[string]interface{} `json:"users"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Users) != 1 ||
		list.Users[0]["name"] != "ali" || list.Users[0]["up_bytes"] != float64(0) ||
		list.Users[0]["down_bytes"] != float64(0) {
		t.Errorf("list: %s (%v)", rec.Body.String(), err)
	}
	rec = doReq(h, "GET", "/api/me", "", "", token)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name":"ali"`) ||
		strings.Contains(rec.Body.String(), "token_sha256") {
		t.Errorf("/api/me with user token: %d %s", rec.Code, rec.Body.String())
	}
	// A user token reaches nothing else admin-side (configs15
	// gets its labeled 501, carrier stays 401, as in Rust).
	if rec := doReq(h, "GET", "/api/users", "", "", token); rec.Code != 401 {
		t.Errorf("user token on /api/users: got %d, want 401", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/configs15", "", "", token); rec.Code != 501 {
		t.Errorf("user token on /api/configs15: got %d, want 501", rec.Code)
	}
	if rec := doReq(h, "GET", "/api/carrier", "", "", token); rec.Code != 401 {
		t.Errorf("user token on /api/carrier: got %d, want 401", rec.Code)
	}

	// Disable (default true) cuts /api/me and records the pending
	// engine cut; re-enable clears both.
	post := func(path, body string) (int, map[string]interface{}) {
		rec := doReq(h, "POST", path, body, "application/json", testToken)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := post("/api/users/disable", `{"name":"ali"}`); code != 200 || out["disabled"] != true {
		t.Errorf("disable: %d %v", code, out)
	}
	if u := readUsersFile(t, usersFile)[0]; u["disabled"] != true || u["engine_cut_pending"] != true {
		t.Errorf("disabled stored: %v", u)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", token); rec.Code != 401 {
		t.Errorf("/api/me disabled: got %d, want 401", rec.Code)
	}
	if code, out := post("/api/users/disable", `{"name":"ali","disabled":"yes"}`); code != 400 {
		t.Errorf("disable non-bool: %d %v, want 400", code, out)
	}
	if code, out := post("/api/users/disable", `{"name":"ali","disabled":false}`); code != 200 || out["disabled"] != false {
		t.Errorf("re-enable: %d %v", code, out)
	}
	if u := readUsersFile(t, usersFile)[0]; u["disabled"] != false || u["engine_cut_pending"] != false {
		t.Errorf("re-enabled stored: %v", u)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", token); rec.Code != 200 {
		t.Errorf("/api/me re-enabled: got %d, want 200", rec.Code)
	}

	// Unknown users / endpoints / methods.
	if code, out := post("/api/users/delete", `{"name":"nobody"}`); code != 400 ||
		out["error"] != "no such user" {
		t.Errorf("delete unknown: %d %v", code, out)
	}
	if rec := doReq(h, "GET", "/api/users/delete", "", "", testToken); rec.Code != 404 {
		t.Errorf("GET /api/users/delete: got %d, want 404", rec.Code)
	}
	if code, _ := post("/api/users/nope", `{"name":"ali"}`); code != 404 {
		t.Errorf("POST /api/users/nope: got %d, want 404", code)
	}
	if rec := doReq(h, "PUT", "/api/users", `{}`, "application/json", testToken); rec.Code != 405 {
		t.Errorf("PUT /api/users: got %d, want 405", rec.Code)
	}

	// Delete removes the record and the token stops working.
	if code, out := post("/api/users/delete", `{"name":"ali"}`); code != 200 || out["deleted"] != true {
		t.Errorf("delete: %d %v", code, out)
	}
	if rec := doReq(h, "GET", "/api/users", "", "", testToken); rec.Body.String() != `{"users":[]}` {
		t.Errorf("list after delete: %s", rec.Body.String())
	}
	if rec := doReq(h, "GET", "/api/me", "", "", token); rec.Code != 401 {
		t.Errorf("/api/me after delete: got %d, want 401", rec.Code)
	}
}

// GG-71 validation: Rust name and volume_gb/days rules exactly.
func TestUsersValidationGG71(t *testing.T) {
	h, _ := usersTestHandler(t, testToken)
	badNames := []string{
		`{}`, `{"name":""}`, `{"name":"   "}`, `{"name":42}`,
		`{"name":"` + strings.Repeat("a", 65) + `"}`,
		`{"name":"a>>>b"}`, `{"name":"a<b"}`, `{"name":"a>b"}`,
		`{"name":"a\"b"}`, `{"name":"a'b"}`, "{\"name\":\"a`b\"}",
		`{"name":"a\tb"}`,
	}
	for _, body := range badNames {
		if code, out := createUser(t, h, body); code != 400 ||
			out["error"] != "name required (max 64 chars)" {
			t.Errorf("create %s: got %d %v, want 400 name error", body, code, out)
		}
	}
	badNums := []string{
		`{"name":"n1","volume_gb":-1}`, `{"name":"n2","days":-0.5}`,
		`{"name":"n3","volume_gb":"5"}`, `{"name":"n4","days":null}`,
		`{"name":"n5","volume_gb":true}`, `{"name":"n6","volume_gb":1000001}`,
		`{"name":"n7","days":1e999}`,
	}
	for _, body := range badNums {
		if code, out := createUser(t, h, body); code != 400 ||
			out["error"] != "volume_gb/days must be numbers >= 0" {
			t.Errorf("create %s: got %d %v, want 400 number error", body, code, out)
		}
	}
	if code, out := createUser(t, h, `not json`); code != 400 {
		t.Errorf("create bad JSON: got %d %v, want 400", code, out)
	}
	// Edges that must pass: 64 runes (multibyte), zero = unlimited
	// volume / no expiry, fractional days.
	if code, out := createUser(t, h, `{"name":"`+strings.Repeat("é", 64)+`"}`); code != 200 {
		t.Errorf("64-rune name: got %d %v", code, out)
	}
	code, out := createUser(t, h, `{"name":"free","volume_gb":0,"days":0}`)
	if code != 200 {
		t.Fatalf("zero volume/days: got %d %v", code, out)
	}
	rec := doReq(h, "GET", "/api/me", "", "", out["token"].(string))
	if !strings.Contains(rec.Body.String(), `"expiry_unix":0`) {
		t.Errorf("no-expiry user: %s", rec.Body.String())
	}
}

// GG-71 cap/expiry accounting: usage accumulates in the file,
// reaching the cap disables the user, expired users lose /api/me.
func TestUsersCapExpiryGG71(t *testing.T) {
	h, usersFile := usersTestHandler(t, testToken)
	// ~1 KB cap, same shape as the Rust users_cap_expiry_disable.
	_, created := createUser(t, h, `{"name":"ali","volume_gb":0.000001,"days":30}`)
	token := created["token"].(string)
	usage := func(body string) (int, map[string]interface{}) {
		rec := doReq(h, "POST", "/api/users/usage", body, "application/json", testToken)
		var out map[string]interface{}
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := usage(`{"name":"ali","add_bytes":512}`); code != 200 ||
		out["used_bytes"] != float64(512) || out["cap_reached"] != false ||
		out["expired"] != false {
		t.Errorf("usage under cap: %d %v", code, out)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", token); rec.Code != 200 {
		t.Errorf("/api/me under cap: got %d, want 200", rec.Code)
	}
	for _, body := range []string{
		`{"name":"ali"}`, `{"name":"ali","add_bytes":-1}`,
		`{"name":"ali","add_bytes":"10"}`, `{"name":"ghost","add_bytes":1}`,
	} {
		if code, _ := usage(body); code != 400 {
			t.Errorf("usage %s: got %d, want 400", body, code)
		}
	}
	// 512+2048 > cap -> cap reached + disabled, persisted.
	if code, out := usage(`{"name":"ali","add_bytes":2048}`); code != 200 ||
		out["used_bytes"] != float64(2560) || out["cap_reached"] != true {
		t.Errorf("usage over cap: %d %v", code, out)
	}
	if u := readUsersFile(t, usersFile)[0]; u["used_bytes"] != float64(2560) ||
		u["disabled"] != true {
		t.Errorf("capped stored: %v", u)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", token); rec.Code != 401 {
		t.Errorf("/api/me capped: got %d, want 401", rec.Code)
	}

	// Expired user (hand-written Rust-format file): usage reports
	// expired, /api/me refuses, unknown fields survive the rewrite.
	expiredToken := "expired-token"
	sum := sha256.Sum256([]byte(expiredToken))
	seed := fmt.Sprintf(`{"users":[{"name":"old","token_sha256":%q,"volume_gb":0,`+
		`"used_bytes":10,"up_bytes":4,"down_bytes":6,"expiry_unix":%d,`+
		`"disabled":false,"uuid":"11111111-2222-4333-8444-555555555555",`+
		`"engine_note":"keep-me"}]}`,
		hex.EncodeToString(sum[:]), time.Now().Add(-time.Hour).Unix())
	if err := os.WriteFile(usersFile, []byte(seed), 0o600); err != nil {
		t.Fatal(err)
	}
	if rec := doReq(h, "GET", "/api/me", "", "", expiredToken); rec.Code != 401 {
		t.Errorf("/api/me expired: got %d, want 401", rec.Code)
	}
	if code, out := usage(`{"name":"old","add_bytes":5}`); code != 200 ||
		out["expired"] != true || out["used_bytes"] != float64(15) ||
		out["cap_reached"] != false {
		t.Errorf("usage expired: %d %v", code, out)
	}
	if u := readUsersFile(t, usersFile)[0]; u["engine_note"] != "keep-me" ||
		u["up_bytes"] != float64(4) || u["down_bytes"] != float64(6) {
		t.Errorf("unknown/engine fields dropped on rewrite: %v", u)
	}
	rec := doReq(h, "GET", "/api/users", "", "", testToken)
	if !strings.Contains(rec.Body.String(), `"up_bytes":4`) ||
		!strings.Contains(rec.Body.String(), `"down_bytes":6`) {
		t.Errorf("list up/down: %s", rec.Body.String())
	}
}

// GG-71 corrupt storage: quarantine + 500, never an empty list,
// and recovery stays required until a human restores the file.
func TestUsersCorruptGG71(t *testing.T) {
	for _, seed := range []string{
		`not json at all`,
		`{"users":[{"name":"a"},{"name":"a"}]}`, // duplicate name
		`{"nope":[]}`,                           // missing users[]
		`{"users":[{"name":""}]}`,               // empty name
		``,                                      // empty file
	} {
		h, usersFile := usersTestHandler(t, testToken)
		if err := os.WriteFile(usersFile, []byte(seed), 0o600); err != nil {
			t.Fatal(err)
		}
		rec := doReq(h, "GET", "/api/users", "", "", testToken)
		if rec.Code != 500 || !strings.Contains(rec.Body.String(), "corrupt") ||
			strings.Contains(rec.Body.String(), `"users":[]`) {
			t.Errorf("seed %q: got %d %s, want 500 corrupt", seed, rec.Code, rec.Body.String())
		}
		if _, err := os.Stat(usersFile); !os.IsNotExist(err) {
			t.Errorf("seed %q: corrupt file not quarantined aside", seed)
		}
		quarantined, _ := filepath.Glob(usersFile + ".corrupt.*")
		if len(quarantined) != 1 {
			t.Errorf("seed %q: quarantine copies %v, want exactly 1", seed, quarantined)
		}
		// Still 500 (recovery required), and a create must not
		// silently start a fresh empty database over the evidence.
		if rec := doReq(h, "GET", "/api/users", "", "", testToken); rec.Code != 500 ||
			!strings.Contains(rec.Body.String(), "recovery required") {
			t.Errorf("seed %q second GET: %d %s", seed, rec.Code, rec.Body.String())
		}
		if code, _ := createUser(t, h, `{"name":"new"}`); code != 500 {
			t.Errorf("seed %q create over quarantine: got %d, want 500", seed, code)
		}
		if _, err := os.Stat(usersFile); !os.IsNotExist(err) {
			t.Errorf("seed %q: fresh users.json created over quarantine", seed)
		}
	}
}

// GG-71 default path: without GAK_USERS_FILE the file is
// ../users.json relative to the ui root, as in the Rust core.
func TestUsersDefaultPathGG71(t *testing.T) {
	resetAuthState()
	t.Cleanup(resetAuthState)
	dir := t.TempDir()
	root := filepath.Join(dir, "ui")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GAK_SETTINGS_FILE", filepath.Join(dir, "settings.env"))
	t.Setenv("GAK_ENGINE_CONFIG", "")
	t.Setenv("GAK_ENGINE_SINGBOX_CONFIG", "")
	old, hadOld := os.LookupEnv("GAK_USERS_FILE")
	os.Unsetenv("GAK_USERS_FILE")
	t.Cleanup(func() {
		if hadOld {
			os.Setenv("GAK_USERS_FILE", old)
		}
	})
	h := panelHandler(root, testToken)
	if code, out := createUser(t, h, `{"name":"ali"}`); code != 200 {
		t.Fatalf("create default path: %d %v", code, out)
	}
	if users := readUsersFile(t, filepath.Join(dir, "users.json")); len(users) != 1 ||
		users[0]["name"] != "ali" {
		t.Errorf("default-path users: %v", users)
	}
}
