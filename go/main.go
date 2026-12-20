// Grandgetta — EXPERIMENTAL Go panel (not security-equivalent to
// the Rust core; do not expose in production). Panel server + toggles.
// Panel API: /api/health, /api/login, /api/logout, /api/system,
// /api/toggles, /api/settings, /api/configs, /api/users (+
// disable/delete/usage, /api/me) over the Rust users.json
// format, static ui/. Engine traffic accounting, engine config
// regeneration, configs15 and carrier are Rust-only (configs15
// and carrier answer an explicit labeled 501).
// Go wins on concurrency ergonomics (goroutine per connection,
// net/http keep-alive); Rust wins on binary size and RAM. Measured
// numbers: docs/en/rust-vs-go.md. Zero dependencies, stdlib only.
package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "1.0.9.7"

var startTime = time.Now()

type spec struct {
	name, env string
	def       interface{} // bool, string, or nil = follow privacy
	choices   []string
}

var registry = []spec{
	{"privacy", "GAK_PRIVACY", false, nil},
	{"block_http", "GAK_BLOCK_HTTP", nil, nil},
	{"dns_encrypted_only", "GAK_DNS_ENCRYPTED_ONLY", nil, nil},
	{"no_log", "GAK_NO_LOG", nil, nil},
	{"ultra", "GAK_ULTRA", "off", []string{"off", "tor", "two-server", "auto"}},
	{"ultra_fail_closed", "GAK_ULTRA_FAIL_CLOSED", true, nil},
	{"ultra_healthcheck", "GAK_ULTRA_HEALTHCHECK", true, nil},
	{"core", "GAK_CORE", "auto", []string{"auto", "sing-box", "xray"}},
	{"smart", "GAK_SMART", true, nil},
	{"padding", "GAK_PADDING", false, nil},
	{"sni_rotation", "GAK_SNI_ROTATION", false, nil},
	{"fingerprint_random", "GAK_FP_RANDOM", false, nil},
	{"leak_test", "GAK_LEAK_TEST", true, nil},
	{"integrity_hash", "GAK_INTEGRITY_HASH", true, nil},
	{"kill_switch", "GAK_KILL_SWITCH", true, nil},
	{"per_user_cap", "GAK_PER_USER_CAP", true, nil},
	{"rate_limit", "GAK_RATE_LIMIT", true, nil},
	{"encrypted_backup", "GAK_ENCRYPTED_BACKUP", true, nil},
	{"update_rollback", "GAK_UPDATE_ROLLBACK", true, nil},
	{"auto_update", "GAK_AUTO_UPDATE", true, nil},
	{"cdn_fronting", "GAK_CDN_FRONTING", true, nil},
	{"clean_ip_scan", "GAK_CLEAN_IP_SCAN", true, nil},
	{"fragment", "GAK_FRAGMENT", false, nil},
	{"backup_failover", "GAK_BACKUP_FAILOVER", true, nil},
	{"ip_rotation", "GAK_IP_ROTATION", false, nil},
	{"proto_reality", "GAK_PROTO_REALITY", true, nil},
	{"proto_xhttp", "GAK_PROTO_XHTTP", true, nil},
	{"proto_grpc", "GAK_PROTO_GRPC", true, nil},
	{"proto_trojan", "GAK_PROTO_TROJAN", true, nil},
	{"proto_ss2022", "GAK_PROTO_SS2022", true, nil},
	{"proto_hysteria2", "GAK_PROTO_HYSTERIA2", true, nil},
	{"proto_wireguard", "GAK_PROTO_WIREGUARD", true, nil},
	{"proto_tuic", "GAK_PROTO_TUIC", true, nil},
	{"proto_mtproto", "GAK_PROTO_MTPROTO", true, nil},
	{"proto_socks", "GAK_PROTO_SOCKS", true, nil},
	{"proto_http_proxy", "GAK_PROTO_HTTP_PROXY", true, nil},
	{"proto_cdn", "GAK_PROTO_CDN", true, nil},
	{"proto_warp", "GAK_PROTO_WARP", true, nil},
	{"proto_tor_exit", "GAK_PROTO_TOR_EXIT", true, nil},
	{"proto_stealth", "GAK_PROTO_STEALTH", false, nil},
	{"ipv4_tunnel", "GAK_IPV4_TUNNEL", false, nil},
	{"ipv6_tunnel", "GAK_IPV6_TUNNEL", false, nil},
}

func resolve() (map[string]interface{}, error) {
	out := make(map[string]interface{}, len(registry))
	explicit := map[string]bool{}
	for _, s := range registry {
		raw, ok := os.LookupEnv(s.env)
		if !ok {
			out[s.name] = s.def
			continue
		}
		explicit[s.name] = true
		v := strings.ToLower(strings.TrimSpace(raw))
		if s.choices != nil {
			found := false
			for _, c := range s.choices {
				if v == c {
					out[s.name] = c
					found = true
				}
			}
			if !found {
				return nil, fmt.Errorf("%s: %q not in %v", s.name, raw, s.choices)
			}
		} else {
			switch v {
			case "1", "true", "yes", "on", "y":
				out[s.name] = true
			case "", "0", "false", "no", "off", "n":
				out[s.name] = false
			default:
				return nil, fmt.Errorf("%s: not a boolean: %q", s.name, raw)
			}
		}
	}
	privacy, _ := out["privacy"].(bool)
	for _, child := range []string{"block_http", "dns_encrypted_only", "no_log"} {
		if out[child] == nil {
			out[child] = privacy
		}
	}
	if privacy {
		for _, plain := range []string{"proto_socks", "proto_http_proxy"} {
			if !explicit[plain] {
				out[plain] = false
			}
		}
	}
	return out, nil
}

var (
	cacheMu sync.RWMutex
	cache   = map[string][]byte{}
)

func cached(key, path string) ([]byte, bool) {
	cacheMu.RLock()
	b, ok := cache[key]
	cacheMu.RUnlock()
	if ok {
		return b, true
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	cacheMu.Lock()
	if len(cache) < 32 && len(b) <= 512*1024 {
		cache[key] = b
	}
	cacheMu.Unlock()
	return b, true
}

func mime(p string) string {
	switch {
	case strings.HasSuffix(p, ".html"):
		return "text/html"
	case strings.HasSuffix(p, ".css"):
		return "text/css"
	case strings.HasSuffix(p, ".js"):
		return "text/javascript"
	case strings.HasSuffix(p, ".png"):
		return "image/png"
	case strings.HasSuffix(p, ".webp"):
		return "image/webp"
	case strings.HasSuffix(p, ".svg"):
		return "image/svg+xml"
	case strings.HasSuffix(p, ".json"):
		return "application/json"
	}
	return "text/plain"
}

// Per-session tokens, same contract as the Rust core: POST /api/login
// exchanges the long-lived GAK_PANEL_TOKEN (presented once, JSON body)
// for a random session token (12h expiry). The browser stores only the
// session token, never the panel token.
var (
	sessionsMu sync.Mutex
	sessions   = map[string]time.Time{}
)

// maxSessions bounds session storage, same cap as the Rust core:
// issuing beyond it evicts the earliest-expiring session.
const maxSessions = 64

func issueSession() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	tok := hex.EncodeToString(b)
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	now := time.Now()
	for t, exp := range sessions {
		if !exp.After(now) {
			delete(sessions, t)
		}
	}
	for len(sessions) >= maxSessions {
		oldest, found := "", false
		var oldestExp time.Time
		for t, exp := range sessions {
			if !found || exp.Before(oldestExp) {
				oldest, oldestExp, found = t, exp, true
			}
		}
		if !found {
			break
		}
		delete(sessions, oldest)
	}
	sessions[tok] = now.Add(12 * time.Hour)
	return tok, nil
}

func revokeSession(tok string) {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	delete(sessions, tok)
}

// Login rate limit, same contract as the Rust core: max 10 failed
// attempts per peer IP per 5 minutes; a success clears the peer.
// The peer table is additionally capped so a flood of distinct
// source IPs cannot grow it without bound within the window.
const (
	loginMaxFails = 10
	loginWindow   = 5 * time.Minute
	loginMaxPeers = 4096
)

var (
	loginFailsMu sync.Mutex
	loginFails   = map[string][]time.Time{}
)

func peerIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func pruneLoginFailsLocked(now time.Time) {
	for peer, fails := range loginFails {
		kept := fails[:0]
		for _, t := range fails {
			if now.Sub(t) < loginWindow {
				kept = append(kept, t)
			}
		}
		if len(kept) == 0 {
			delete(loginFails, peer)
		} else {
			loginFails[peer] = kept
		}
	}
}

func loginBlocked(peer string) bool {
	loginFailsMu.Lock()
	defer loginFailsMu.Unlock()
	pruneLoginFailsLocked(time.Now())
	return len(loginFails[peer]) >= loginMaxFails
}

func loginFailed(peer string) {
	loginFailsMu.Lock()
	defer loginFailsMu.Unlock()
	if _, ok := loginFails[peer]; !ok && len(loginFails) >= loginMaxPeers {
		pruneLoginFailsLocked(time.Now())
		if len(loginFails) >= loginMaxPeers {
			return // table full of in-window peers; still a 401
		}
	}
	loginFails[peer] = append(loginFails[peer], time.Now())
}

func loginSucceeded(peer string) {
	loginFailsMu.Lock()
	defer loginFailsMu.Unlock()
	delete(loginFails, peer)
}

func sessionValid(tok string) bool {
	sessionsMu.Lock()
	defer sessionsMu.Unlock()
	exp, ok := sessions[tok]
	if !ok {
		return false
	}
	if !exp.After(time.Now()) {
		delete(sessions, tok)
		return false
	}
	return true
}

// presentedToken extracts Authorization: Bearer <t> (case-insensitive
// scheme) or X-Grandgetta-Token: <t>, same as the Rust core.
func presentedToken(r *http.Request) string {
	if v := r.Header.Get("Authorization"); v != "" {
		if len(v) > 7 && strings.EqualFold(v[:7], "Bearer ") {
			return strings.TrimSpace(v[7:])
		}
		return ""
	}
	return strings.TrimSpace(r.Header.Get("X-Grandgetta-Token"))
}

func authorized(r *http.Request, token string) bool {
	if token == "" {
		return true
	}
	got := presentedToken(r)
	if got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1 || sessionValid(got)
}

func isLoopbackBind(bind string) bool {
	switch strings.TrimSpace(bind) {
	case "127.0.0.1", "::1", "[::1]", "localhost":
		return true
	}
	return false
}

// jsonContentType requires the exact media type; a substring check
// would accept the CORS-safelisted "text/plain; application/json"
// and reopen cross-site CSRF.
func jsonContentType(r *http.Request) bool {
	media := strings.Split(r.Header.Get("Content-Type"), ";")[0]
	return strings.EqualFold(strings.TrimSpace(media), "application/json")
}

// hostAllowed mirrors the Rust DNS-rebinding guard for the no-token
// loopback panel, with the same parsing: exact loopback Host values
// only. A prefix match would let attacker domains such as
// 127.evil.example through, an unbracketed ::1 or a v4-mapped
// [::ffff:127.0.0.1] is rejected exactly as in the Rust core, and a
// duplicate Host header is ambiguous, so it is rejected too (the
// stdlib server also 400s duplicate/missing Host before this runs).
func hostAllowed(r *http.Request) bool {
	if len(r.Header.Values("Host")) > 1 {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if host == "" {
		return false
	}
	var name string
	if strings.HasPrefix(host, "[") {
		rest := host[1:]
		idx := strings.Index(rest, "]")
		if idx < 0 {
			return false
		}
		addr, tail := rest[:idx], rest[idx+1:]
		if tail != "" {
			port := strings.TrimPrefix(tail, ":")
			if tail == port || port == "" || !allDigits(port) {
				return false
			}
		}
		name = addr
	} else if idx := strings.LastIndex(host, ":"); idx >= 0 &&
		host[idx+1:] != "" && allDigits(host[idx+1:]) {
		name = host[:idx]
	} else {
		name = host
	}
	if name == "localhost" || name == "::1" {
		return true
	}
	// Numeric IPv4 in 127.0.0.0/8 only; hostnames never qualify.
	parts := strings.Split(name, ".")
	if len(parts) != 4 || parts[0] != "127" {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 || !allDigits(p) {
			return false
		}
		if n, err := strconv.Atoi(p); err != nil || n > 255 {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

// validateServeBind fails closed, same as the Rust core: no public
// panel without login, and a network-reachable panel token must be
// at least 16 characters. Loopback without a token stays allowed
// for local use (guarded by hostAllowed); a short token on loopback
// is allowed exactly as in the Rust core.
func validateServeBind(bind, token string) error {
	if isLoopbackBind(bind) {
		return nil
	}
	if token == "" {
		return fmt.Errorf("refusing to serve the panel on a non-loopback address without login: set GAK_PANEL_TOKEN (then send Authorization: Bearer <token>) or use --bind 127.0.0.1")
	}
	if len(token) < 16 {
		return fmt.Errorf("GAK_PANEL_TOKEN is too short for a network-reachable panel (min 16 chars)")
	}
	return nil
}

func panelHandler(root, token string) http.Handler {
	mux := http.NewServeMux()
	registerSettings(mux, root)
	registerUsers(mux, root)
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			fmt.Fprint(w, `{"error":"method not allowed"}`)
			return
		}
		// Rate limit first, same order as the Rust core: a blocked
		// peer gets 429 whatever it sends next.
		peer := peerIP(r)
		if loginBlocked(peer) {
			w.WriteHeader(429)
			fmt.Fprint(w, `{"error":"too many login attempts, retry in 5 minutes"}`)
			return
		}
		// JSON content-type required: blocks cross-site form CSRF.
		if !jsonContentType(r) {
			w.WriteHeader(415)
			fmt.Fprint(w, `{"error":"send Content-Type: application/json"}`)
			return
		}
		if token == "" {
			fmt.Fprint(w, `{"ok":true,"auth":"off (loopback only)"}`)
			return
		}
		var body struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body); err != nil ||
			subtle.ConstantTimeCompare([]byte(body.Token), []byte(token)) != 1 {
			loginFailed(peer)
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		loginSucceeded(peer)
		session, err := issueSession()
		if err != nil {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"error":"session issue failed"}`)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"session_token":%q,"expires_in":43200}`, session)
	})
	// Logout revokes the presented session token, same contract as
	// the Rust core: idempotent, no auth gate (an expired or unknown
	// token is still a 200), and the panel token itself is not a
	// session, so presenting it revokes nothing.
	mux.HandleFunc("/api/logout", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			fmt.Fprint(w, `{"error":"method not allowed"}`)
			return
		}
		if tok := presentedToken(r); tok != "" {
			revokeSession(tok)
		}
		fmt.Fprint(w, `{"ok":true}`)
	})
	// configs15 and carrier detection exist only in the Rust
	// core. Answer an explicit labeled 501 instead of a
	// static-file 404 so nobody mistakes this experimental
	// panel for a production replacement.
	notImplemented := func(feature string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(501)
			fmt.Fprintf(w, `{"ok":false,"error":"%s not implemented in the experimental Go panel; use the Rust core","feature":%q,"core":"go","experimental":true}`, feature, feature)
		}
	}
	mux.HandleFunc("/api/configs15", notImplemented("configs15"))
	mux.HandleFunc("/api/carrier", notImplemented("carrier"))
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		// Panel liveness only: the Go core runs no engine, so this
		// must never read as a healthy VPN. Users and file
		// accounting (users.json used_bytes + cap disable) are
		// implemented; whether the engine accounts real traffic
		// is unknown from here, so accounting_operational stays
		// "unknown" (same as the Rust core), never implied.
		fmt.Fprintf(w, `{"ok":false,"status":"degraded","panel":"running","core":"go","experimental":true,"users":"implemented","file_accounting":"implemented","engine_accounting":"unknown","accounting_operational":"unknown","configs15":"not_implemented","carrier":"not_implemented","engine_running":"unknown","config":"unknown","accepting_connections":"unknown","real_traffic":"not_verified","privacy_verified":"unknown","version":%q}`, version)
	})
	mux.HandleFunc("/api/configs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `{"profile":"configs-unlimited","limit":"none — add as many configs as you want, any style/method","cli":"grandgetta configs --link L --link L2 --sub-file F --sub URL --stdin --format clash|singbox|links|json","exact15":"grandgetta configs15 is the separate exact-15 profile"}`)
	})
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, r *http.Request) {
		rssKB := 0
		euid := -1
		if b, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					fmt.Sscanf(strings.TrimPrefix(line, "VmRSS:"), "%d", &rssKB)
				}
				if strings.HasPrefix(line, "Uid:") {
					var real, eff int
					fmt.Sscanf(strings.TrimPrefix(line, "Uid:"), "%d %d", &real, &eff)
					euid = eff
				}
			}
		}
		// Runtime auto-detected, never a manual panel choice.
		root := euid == 0
		runtimeName := "noroot"
		if root {
			runtimeName = "root"
		}
		mem := map[string]int{}
		if b, err := os.ReadFile("/proc/meminfo"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				var v int
				if strings.HasPrefix(line, "MemTotal:") {
					fmt.Sscanf(strings.TrimPrefix(line, "MemTotal:"), "%d", &v)
					mem["total"] = v
				}
				if strings.HasPrefix(line, "MemAvailable:") {
					fmt.Sscanf(strings.TrimPrefix(line, "MemAvailable:"), "%d", &v)
					mem["avail"] = v
				}
			}
		}
		load := "0"
		if b, err := os.ReadFile("/proc/loadavg"); err == nil {
			load = strings.Fields(string(b))[0]
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprintf(w, `{"ok":true,"core":"go","version":%q,"runtime":%q,"euid":%d,"capabilities":{"low_ports":%t,"firewall":%t,"systemd":%t,"package_install":%t,"high_port":true,"user_folder":%t},"rss_kb":%d,"rss_mb":%.2f,"mem_total_kb":%d,"mem_available_kb":%d,"load1":%s,"uptime_s":%d}`,
			version, runtimeName, euid, root, root, root, root, !root, rssKB, float64(rssKB)/1024, mem["total"], mem["avail"], load, int(time.Since(startTime).Seconds()))
	})
	mux.HandleFunc("/api/toggles", func(w http.ResponseWriter, r *http.Request) {
		t, err := resolve()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err != nil {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		// Stable order: emit in registry order.
		var sb strings.Builder
		sb.WriteByte('{')
		for i, s := range registry {
			if i > 0 {
				sb.WriteByte(',')
			}
			v, _ := json.Marshal(t[s.name])
			fmt.Fprintf(&sb, "%q:%s", s.name, v)
		}
		sb.WriteByte('}')
		w.Write([]byte(sb.String()))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		rel := strings.TrimPrefix(r.URL.Path, "/")
		if rel == "" || rel == "admin" {
			rel = "preview.html"
		}
		if strings.Contains(rel, "..") || strings.Contains(rel, "\\") || strings.Count(rel, "/") > 1 {
			http.Error(w, "forbidden", 403)
			return
		}
		file := filepath.Join(root, rel)
		if strings.HasPrefix(rel, "assets/") {
			file = filepath.Join(root, "..", rel)
		}
		b, ok := cached(rel, file)
		if !ok {
			http.Error(w, "not found", 404)
			return
		}
		w.Header().Set("Content-Type", mime(rel)+"; charset=utf-8")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
		w.Write(b)
	})
	// Public paths match the Rust core: health probe, the login page
	// shell and its assets, and the login/logout exchange itself.
	// Everything else needs the panel token or a valid session token.
	public := map[string]bool{
		"/api/health": true, "/api/login": true, "/api/logout": true,
		"/": true, "/admin": true,
		"/panel.js": true, "/session.js": true, "/panel.css": true, "/panel-v27.css": true, "/sub.css": true, "/qr.js": true, "/ads.js": true, "/note.js": true, "/preview.html": true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" && !hostAllowed(r) {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"forbidden host"}`)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		// Admin token/session = full access. A user token reaches
		// only its own usage (/api/me) and the configs15 profile
		// (here: its labeled 501), same exception as the Rust core.
		// Evaluated lazily so ordinary requests never touch
		// users.json.
		userTokenOK := func() bool {
			return (r.URL.Path == "/api/me" || r.URL.Path == "/api/configs15") &&
				userByToken(root, presentedToken(r)) != nil
		}
		if !public[r.URL.Path] && !authorized(r, token) && !userTokenOK() {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized: send Authorization: Bearer <GAK_PANEL_TOKEN>"}`)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serve(bind string, port int, root string) error {
	token := os.Getenv("GAK_PANEL_TOKEN")
	fmt.Fprintln(os.Stderr, "WARNING: experimental Go panel — not security-equivalent to the Rust core; do not expose in production")
	if err := validateServeBind(bind, token); err != nil {
		return err
	}
	auth := "off (loopback only)"
	if token != "" {
		auth = "token"
	}
	fmt.Printf("Grandgetta panel (Go, experimental, panel-only) v%s on http://%s:%d root=%s auth=%s\n", version, bind, port, root, auth)
	srv := &http.Server{
		Addr:              net.JoinHostPort(bind, strconv.Itoa(port)),
		Handler:           panelHandler(root, token),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16384,
	}
	return srv.ListenAndServe()
}

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 {
		cmd = args[0]
	}
	switch cmd {
	case "version", "--version", "-V":
		// Labeled, and deliberately not the Rust "grandgetta X.Y.Z
		// (rust core)" shape: a Go binary must never pass an
		// installer's Rust-core version check by accident.
		fmt.Printf("%s (go core, experimental, panel-only)\n", version)
	case "toggles":
		t, err := resolve()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		for _, s := range registry {
			fmt.Printf("%s=%v\n", s.name, t[s.name])
		}
	case "serve":
		bind, port, root := "127.0.0.1", 8787, "ui"
		for i := 1; i+1 < len(args); i++ {
			if args[i] == "--bind" {
				bind = args[i+1]
			}
			if args[i] == "--port" {
				port, _ = strconv.Atoi(args[i+1])
			}
			if args[i] == "--root" {
				root = args[i+1]
			}
		}
		if err := serve(bind, port, root); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	default:
		fmt.Fprintln(os.Stderr, "usage: grandgetta-go [serve|toggles|version]")
		fmt.Fprintln(os.Stderr, "note: the Go core is experimental and panel-only (serve/toggles/version); engine accounting/config regeneration, configs15/carrier and backup/bootstrap/checker/agent helpers need the Rust core")
		os.Exit(2)
	}
}
