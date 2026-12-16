// Grandgetta — EXPERIMENTAL Go panel (not security-equivalent to
// the Rust core; do not expose in production). Panel server + toggles.
// Panel API: /api/health, /api/system, /api/toggles, /api/settings, /api/configs, static ui/.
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

const version = "1.0.8"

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
	sessions[tok] = now.Add(12 * time.Hour)
	return tok, nil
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
// loopback panel: exact loopback Host values only.
func hostAllowed(r *http.Request) bool {
	if len(r.Header.Values("Host")) > 1 {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(r.Host))
	name, _, err := net.SplitHostPort(host)
	if err != nil {
		name = strings.Trim(host, "[]")
	}
	if name == "localhost" || name == "::1" {
		return true
	}
	ip := net.ParseIP(name)
	return ip != nil && ip.IsLoopback()
}

func serve(bind string, port int, root string) error {
	token := os.Getenv("GAK_PANEL_TOKEN")
	// Fail closed, same as the Rust core: no public panel without login.
	fmt.Fprintln(os.Stderr, "WARNING: experimental Go panel — not security-equivalent to the Rust core; do not expose in production")
	if !isLoopbackBind(bind) && len(token) < 16 {
		return fmt.Errorf("refusing to serve the panel on a non-loopback address without a GAK_PANEL_TOKEN of at least 16 characters")
	}
	if !isLoopbackBind(bind) && token == "" {
		return fmt.Errorf("refusing to serve the panel on a non-loopback address without login: set GAK_PANEL_TOKEN (then send Authorization: Bearer <token>) or use --bind 127.0.0.1")
	}
	mux := http.NewServeMux()
	registerSettings(mux, root)
	mux.HandleFunc("/api/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			fmt.Fprint(w, `{"error":"method not allowed"}`)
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
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		session, err := issueSession()
		if err != nil {
			w.WriteHeader(500)
			fmt.Fprint(w, `{"error":"session issue failed"}`)
			return
		}
		fmt.Fprintf(w, `{"ok":true,"session_token":%q,"expires_in":43200}`, session)
	})
	mux.HandleFunc("/api/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		// Panel liveness only: the Go core runs no engine, so this
		// must never read as a healthy VPN.
		fmt.Fprintf(w, `{"ok":false,"status":"degraded","panel":"running","core":"go","engine_running":"unknown","config":"unknown","accepting_connections":"unknown","real_traffic":"not_verified","privacy_verified":"unknown","accounting_operational":"unknown","version":%q}`, version)
	})
	mux.HandleFunc("/api/configs", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		fmt.Fprint(w, `{"profile":"configs-unlimited","limit":"none — add as many configs as you want, any style/method","cli":"grandgetta configs --link L --link L2 --sub-file F --sub URL --stdin --format clash|singbox|links|json","exact15":"grandgetta configs15 is the separate exact-15 profile"}`)
	})
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, r *http.Request) {
		rssKB := 0
		if b, err := os.ReadFile("/proc/self/status"); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					fmt.Sscanf(strings.TrimPrefix(line, "VmRSS:"), "%d", &rssKB)
				}
			}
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
		fmt.Fprintf(w, `{"ok":true,"core":"go","version":%q,"rss_kb":%d,"rss_mb":%.2f,"mem_total_kb":%d,"mem_available_kb":%d,"load1":%s,"uptime_s":%d}`,
			version, rssKB, float64(rssKB)/1024, mem["total"], mem["avail"], load, int(time.Since(startTime).Seconds()))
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
	auth := "off (loopback only)"
	if token != "" {
		auth = "token"
	}
	fmt.Printf("Grandgetta panel (Go) v%s on http://%s:%d root=%s auth=%s\n", version, bind, port, root, auth)
	// Public paths match the Rust core: health probe, the login page
	// shell and its assets, and the login exchange itself. Everything
	// else needs the panel token or a valid session token.
	public := map[string]bool{
		"/api/health": true, "/api/login": true,
		"/": true, "/admin": true,
		"/panel.js": true, "/panel.css": true, "/preview.html": true,
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if token == "" && !hostAllowed(r) {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"forbidden host"}`)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !public[r.URL.Path] && !authorized(r, token) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized: send Authorization: Bearer <GAK_PANEL_TOKEN>"}`)
			return
		}
		mux.ServeHTTP(w, r)
	})
	srv := &http.Server{
		Addr:              net.JoinHostPort(bind, strconv.Itoa(port)),
		Handler:           handler,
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
	case "version":
		fmt.Println(version)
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
		fmt.Fprintln(os.Stderr, "note: the Go core is panel-only (serve/toggles/version, with token+session auth parity); backup/bootstrap/checker/agent helpers need the Rust core")
		os.Exit(2)
	}
}
