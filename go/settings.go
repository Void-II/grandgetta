package main

// Complete settings API, same contract as the Rust core:
// GET/POST /api/settings (41 toggles + 31 non-secret fields),
// POST /api/settings/reset. Secrets are never accepted or returned.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// Serializes settings read-modify-write: concurrent saves with a
// shared fixed temp path interleaved and silently dropped keys.
var settingsMu sync.Mutex

type fieldSpec struct {
	name, env, kind string // text|bool|num|port|country|choice
	choices         []string
}

var fields = []fieldSpec{
	{"profile", "GAK_PROFILE", "choice", []string{"", "full", "lite", "nano", "ultra-nano"}},
	{"brand", "GAK_BRAND", "text", nil},
	{"domain", "GAK_DOMAIN", "text", nil},
	{"site_name", "GAK_SITE_NAME", "text", nil},
	{"site_domain", "GAK_SITE_DOMAIN", "text", nil},
	{"support_id", "GAK_SUPPORT_ID", "text", nil},
	{"powered_by_required", "GAK_POWERED_BY_REQUIRED", "bool", nil},
	{"user_gb", "GAK_USER_GB", "num", nil},
	{"user_days", "GAK_USER_DAYS", "num", nil},
	{"budget_monthly_usd", "GAK_BUDGET_MONTHLY_USD", "num", nil},
	{"budget_ram_mb", "GAK_BUDGET_RAM_MB", "num", nil},
	{"budget_traffic_gb", "GAK_BUDGET_TRAFFIC_GB", "num", nil},
	{"dns_service", "GAK_DNS", "bool", nil},
	{"dns_adblock", "GAK_DNS_ADBLOCK", "bool", nil},
	{"dns_public", "GAK_DNS_PUBLIC", "bool", nil},
	{"proxy", "GAK_PROXY", "bool", nil},
	{"socks_port", "GAK_SOCKS_PORT", "port", nil},
	{"http_proxy_port", "GAK_HTTP_PROXY_PORT", "port", nil},
	{"mtg_domain", "GAK_MTG_DOMAIN", "text", nil},
	{"wg_port", "GAK_WG_PORT", "port", nil},
	{"warp", "GAK_WARP", "bool", nil},
	{"tor_country", "GAK_TOR_COUNTRY", "country", nil},
	{"tor_strict", "GAK_TOR_STRICT", "bool", nil},
	{"reality_dest", "GAK_REALITY_DEST", "text", nil},
	{"panel_port", "GAK_PANEL_PORT", "port", nil},
	{"workers", "GAK_WORKERS", "num", nil},
	{"ipv4_tunnel_engine", "GAK_IPV4_TUNNEL_ENGINE", "choice", []string{"", "auto", "warp", "jool", "tayga"}},
	{"nat64_prefix", "GAK_NAT64_PREFIX", "text", nil},
	{"ipv6_tunnel_engine", "GAK_IPV6_TUNNEL_ENGINE", "choice", []string{"", "auto", "warp", "broker"}},
	{"ipv6_broker_server", "GAK_IPV6_BROKER_SERVER", "text", nil},
	{"ipv6_broker_prefix", "GAK_IPV6_BROKER_PREFIX", "text", nil},
}

func settingsPath(root string) string {
	if p := os.Getenv("GAK_SETTINGS_FILE"); p != "" {
		return p
	}
	return filepath.Join(root, "..", "settings.env")
}

func knownEnv(k string) bool {
	for _, s := range registry {
		if s.env == k {
			return true
		}
	}
	for _, f := range fields {
		if f.env == k {
			return true
		}
	}
	return false
}

func loadSettingsFile(root string) {
	b, err := os.ReadFile(settingsPath(root))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !knownEnv(k) {
			continue
		}
		if _, present := os.LookupEnv(k); present {
			continue // real env wins
		}
		v = strings.Trim(strings.TrimSpace(v), "'")
		v = strings.ReplaceAll(v, "'\\''", "'")
		os.Setenv(k, v)
	}
}

func validateField(f fieldSpec, raw string) (string, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", nil // empty = unset / auto
	}
	switch f.kind {
	case "bool":
		switch strings.ToLower(v) {
		case "1", "true", "yes", "on":
			return "1", nil
		case "0", "false", "no", "off":
			return "0", nil
		}
		return "", fmt.Errorf("%s: not a boolean", f.name)
	case "num":
		n, err := strconv.ParseFloat(v, 64)
		if err != nil || n < 0 {
			return "", fmt.Errorf("%s: must be a number >= 0", f.name)
		}
		if f.name == "workers" && (n < 1 || n > 8) {
			return "", fmt.Errorf("workers: must be 1-8")
		}
		return v, nil
	case "port":
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("%s: port 1-65535", f.name)
		}
		return strconv.Itoa(p), nil
	case "country":
		low := strings.ToLower(v)
		if low == "off" || (len(low) == 2 && low[0] >= 'a' && low[0] <= 'z' && low[1] >= 'a' && low[1] <= 'z') {
			return low, nil
		}
		return "", fmt.Errorf("%s: 2-letter country code or off", f.name)
	case "choice":
		for _, c := range f.choices {
			if strings.EqualFold(v, c) {
				return c, nil
			}
		}
		return "", fmt.Errorf("%s: not in %v", f.name, f.choices)
	default: // text
		if len([]rune(v)) > 128 || strings.ContainsAny(v, "\n\r\x00") {
			return "", fmt.Errorf("%s: too long or control characters", f.name)
		}
		return v, nil
	}
}

func envQuote(v string) string {
	return "'" + strings.ReplaceAll(v, "'", "'\\''") + "'"
}

// saveSettings validates and merges into settings.env (0600, atomic).
// A partial save never wipes settings it did not mention.
func saveSettings(root string, body map[string]interface{}) (int, error) {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	if len(body) == 0 {
		return 0, fmt.Errorf("empty settings")
	}
	type kv struct{ k, v string }
	var lines []kv
	for key, raw := range body {
		var val string
		switch t := raw.(type) {
		case string:
			val = t
		case bool:
			val = strconv.FormatBool(t)
		case float64:
			val = strconv.FormatFloat(t, 'f', -1, 64)
		case nil:
			val = ""
		default:
			return 0, fmt.Errorf("%s: bad value", key)
		}
		handled := false
		for _, s := range registry {
			if s.name != key {
				continue
			}
			handled = true
			if s.choices != nil {
				found := ""
				for _, c := range s.choices {
					if strings.EqualFold(strings.TrimSpace(val), c) {
						found = c
					}
				}
				if found == "" {
					return 0, fmt.Errorf("%s: not in %v", key, s.choices)
				}
				lines = append(lines, kv{s.env, found})
			} else {
				v, err := validateField(fieldSpec{name: key, kind: "bool"}, val)
				if err != nil {
					return 0, err
				}
				lines = append(lines, kv{s.env, v})
			}
		}
		if handled {
			continue
		}
		for _, f := range fields {
			if f.name != key {
				continue
			}
			handled = true
			v, err := validateField(f, val)
			if err != nil {
				return 0, err
			}
			lines = append(lines, kv{f.env, v})
		}
		if !handled {
			return 0, fmt.Errorf("unknown setting: %s (secrets are never accepted here)", key)
		}
	}
	path := settingsPath(root)
	if dir := filepath.Dir(path); dir != "" {
		os.MkdirAll(dir, 0o755)
	}
	var merged []kv
	b, readErr := os.ReadFile(path)
	if readErr != nil && !os.IsNotExist(readErr) {
		return 0, fmt.Errorf("existing settings unreadable (%v); refusing to overwrite", readErr)
	}
	if readErr == nil {
		for _, line := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			v = strings.ReplaceAll(strings.Trim(strings.TrimSpace(v), "'"), "'\\''", "'")
			merged = append(merged, kv{k, v})
		}
	}
	for _, l := range lines {
		next := merged[:0]
		for _, m := range merged {
			if m.k != l.k {
				next = append(next, m)
			}
		}
		merged = next
		if l.v != "" {
			merged = append(merged, l)
		}
	}
	var sb strings.Builder
	sb.WriteString("# Grandgetta settings — saved from the panel UI. No secrets in this file.\n")
	for _, m := range merged {
		sb.WriteString(m.k + "=" + envQuote(m.v) + "\n")
	}
	rb := make([]byte, 9)
	if _, err := rand.Read(rb); err != nil {
		return 0, err
	}
	tmp := path + ".tmp-" + hex.EncodeToString(rb)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	if _, err := f.WriteString(sb.String()); err != nil {
		f.Close()
		os.Remove(tmp)
		return 0, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return 0, err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return 0, err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		d.Sync()
		d.Close()
	}
	for _, l := range lines {
		if l.v == "" {
			os.Unsetenv(l.k)
		} else {
			os.Setenv(l.k, l.v)
		}
	}
	return len(lines), nil
}

func resetSettings(root string) error {
	settingsMu.Lock()
	defer settingsMu.Unlock()
	err := os.Remove(settingsPath(root))
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, s := range registry {
		os.Unsetenv(s.env)
	}
	for _, f := range fields {
		os.Unsetenv(f.env)
	}
	return nil
}

func registerSettings(mux *http.ServeMux, root string) {
	loadSettingsFile(root)
	mux.HandleFunc("/api/settings", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch r.Method {
		case http.MethodGet:
			toggles, err := resolve()
			if err != nil {
				w.WriteHeader(500)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			out := map[string]interface{}{}
			for _, f := range fields {
				v := os.Getenv(f.env)
				if f.kind == "bool" {
					lv := strings.ToLower(strings.TrimSpace(v))
					out[f.name] = lv == "1" || lv == "true" || lv == "yes" || lv == "on"
				} else {
					out[f.name] = v
				}
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"ok": true, "toggles": toggles, "fields": out,
				"secrets": "never stored here: set GAK_PANEL_TOKEN / proxy password / WG key on the server only",
			})
		case http.MethodPost:
			if !jsonContentType(r) {
				w.WriteHeader(415)
				json.NewEncoder(w).Encode(map[string]string{"error": "send Content-Type: application/json"})
				return
			}
			var body map[string]interface{}
			if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536)).Decode(&body); err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": "bad JSON"})
				return
			}
			n, err := saveSettings(root, body)
			if err != nil {
				w.WriteHeader(400)
				json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
				return
			}
			json.NewEncoder(w).Encode(map[string]interface{}{
				"ok": true, "saved": n, "file": "settings.env", "restart_required": true,
				"note": "saved; core/install settings apply on restart or reinstall",
			})
		default:
			w.WriteHeader(405)
			json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
		}
	})
	mux.HandleFunc("/api/settings/reset", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			json.NewEncoder(w).Encode(map[string]string{"error": "method not allowed"})
			return
		}
		// Same CSRF guard as POST /api/settings (and the Rust core):
		// a cross-site form cannot send application/json.
		if !jsonContentType(r) {
			w.WriteHeader(415)
			json.NewEncoder(w).Encode(map[string]string{"error": "send Content-Type: application/json"})
			return
		}
		if err := resetSettings(root); err != nil {
			w.WriteHeader(500)
			json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		json.NewEncoder(w).Encode(map[string]interface{}{
			"ok": true, "saved": 0, "file": "settings.env", "restart_required": true,
		})
	})
}
