package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestIsTrap(t *testing.T) {
	for path, want := range map[string]bool{
		"/wp-login.php": true, "/xmlrpc.php": true, "/wp-admin": true, "/wp-admin/install.php": true,
		"/.env": true, "/.git/config": true, "/wp-config.php": true,
		"/": false, "/robots.txt": false, "/wp-login.phpx": false, "/.environment": false, "/blog/wp-admin": false,
	} {
		if isTrap(path) != want {
			t.Errorf("isTrap(%q) = %v, want %v", path, !want, want)
		}
	}
}

// TestTrapBansOnceThroughAegisAPI checks the whole path: a probe gets a WordPress-looking answer, and
// the honeypot sends one ban for the visitor to the admin API with the token, not one per request.
func TestTrapBansOnceThroughAegisAPI(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]any
	var auth string
	aegis := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		got, auth = append(got, body), r.Header.Get("Authorization")
		mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	defer aegis.Close()
	tokenFile := filepath.Join(t.TempDir(), "admin.token")
	if err := os.WriteFile(tokenFile, []byte("secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config{adminURL: aegis.URL, tokenFile: tokenFile, banTTL: "24h"}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := newBanner(cfg, log)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.run(ctx)
	h := handler(b, log, time.Now)

	for _, tc := range []struct{ ip, method, path, want string }{
		{"203.0.113.9", http.MethodGet, "/", "Just another WordPress site"},
		{"203.0.113.9", http.MethodGet, "/wp-login.php", "Username or Email Address"},
		{"203.0.113.9", http.MethodPost, "/wp-login.php", "is incorrect"},
		{"203.0.113.9", http.MethodPost, "/xmlrpc.php", "faultCode"},
		{"10.0.0.7", http.MethodGet, "/.env", "Page Not Found"}, // private: served, never banned
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("log=admin&pwd=x"))
		req.Header.Set("X-Real-IP", tc.ip)
		h.ServeHTTP(rec, req)
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("%s %s: body lacks %q", tc.method, tc.path, tc.want)
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // a second, wrong ban would arrive by now
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0]["key"] != "203.0.113.9" || got[0]["scope"] != "ip" || got[0]["action"] != "deny" ||
		got[0]["ttl"] != "24h" || got[0]["reason"] != "honeypot: GET /wp-login.php" || got[0]["automated"] != true ||
		auth != "Bearer secret" {
		t.Fatalf("bans = %v auth=%q, want one deny for 203.0.113.9", got, auth)
	}
}

func TestNeverBanList(t *testing.T) {
	cfg, err := loadConfig(func(k string) string {
		return map[string]string{"HONEYPOT_NEVER_BAN": " 198.51.100.4 , 2001:db8::/32"}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	b := newBanner(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now()
	for ip, want := range map[string]bool{
		"198.51.100.4": false, "::ffff:198.51.100.4": false, "2001:db8::9": false, "198.51.100.5": true,
		"::ffff:10.0.0.1": false, "::ffff:198.51.100.5": false, // private once unmapped; already banned as 198.51.100.5
	} {
		if got := b.offer(ip, "t", now); got != want {
			t.Errorf("offer(%s) = %v, want %v", ip, got, want)
		}
	}
	if _, err := loadConfig(func(k string) string {
		return map[string]string{"HONEYPOT_NEVER_BAN": "home"}[k]
	}); err == nil {
		t.Fatal("bad HONEYPOT_NEVER_BAN accepted")
	}
}

// TestNothingInvitesCrawlersIntoATrap: pages a polite crawler reads must not point at a trap path.
func TestNothingInvitesCrawlersIntoATrap(t *testing.T) {
	h := handler(newBanner(config{banTTL: "1h"}, slog.New(slog.NewTextHandler(io.Discard, nil))), slog.New(slog.NewTextHandler(io.Discard, nil)), time.Now)
	for _, p := range []string{"/", "/robots.txt", "/nope"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		body := rec.Body.String()
		for _, line := range strings.Split(body, "\n") {
			if strings.HasPrefix(line, "Disallow:") {
				continue // robots.txt telling crawlers to stay out is fine
			}
			for _, trap := range []string{"/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-config.php", "/.env", "/.git/"} {
				if strings.Contains(line, trap) {
					t.Errorf("%s links to trap %s: %q", p, trap, line)
				}
			}
		}
	}
}
