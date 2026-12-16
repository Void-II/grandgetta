package main

// Regression tests for the Go-fallback audit findings GG-65..GG-71
// (parity with the Rust core) and the Go side of GG-04 (explicit
// not-implemented instead of silent substitution).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	resetAuthState()
	t.Cleanup(resetAuthState)
	t.Setenv("GAK_SETTINGS_FILE", filepath.Join(t.TempDir(), "settings.env"))
	return panelHandler(t.TempDir(), token)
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

// GG-71 / GG-04: user management and traffic accounting are not in
// the Go panel — it must say so explicitly (501 + honest health),
// never fake success or a bare static 404.
func TestUsersAccountingNotImplementedGG71(t *testing.T) {
	h := testHandler(t, testToken)
	for _, path := range []string{"/api/users", "/api/users/delete", "/api/me", "/api/configs15", "/api/carrier"} {
		rec := doReq(h, "GET", path, "", "", testToken)
		if rec.Code != 501 {
			t.Errorf("GET %s: got %d, want 501", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "not implemented") ||
			!strings.Contains(rec.Body.String(), "Rust core") {
			t.Errorf("GET %s: body %q does not name the gap", path, rec.Body.String())
		}
		// Still behind the auth gate.
		if rec := doReq(h, "GET", path, "", "", ""); rec.Code != 401 {
			t.Errorf("GET %s unauthenticated: got %d, want 401", path, rec.Code)
		}
	}
	if rec := doReq(h, "POST", "/api/users", `{"name":"x"}`, "application/json", testToken); rec.Code != 501 {
		t.Errorf("POST /api/users: got %d, want 501", rec.Code)
	}
	rec := doReq(h, "GET", "/api/health", "", "", "")
	body := rec.Body.String()
	for _, want := range []string{`"ok":false`, `"experimental":true`,
		`"users":"not_implemented"`, `"accounting_operational":"not_implemented"`} {
		if !strings.Contains(body, want) {
			t.Errorf("health %q missing %s", body, want)
		}
	}
}
