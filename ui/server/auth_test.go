package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
)

func TestPasswordHashGenerationAndValidation(t *testing.T) {
	// 1. CLI runHashPassword piped roundtrip and empty rejection.
	var out, errOut bytes.Buffer
	if code := runHashPassword(strings.NewReader("correct-horse-99\n"), &out, &errOut); code != 0 {
		t.Fatalf("runHashPassword failed: code=%d stderr=%q", code, errOut.String())
	}
	phc := strings.TrimSpace(out.String())
	if !strings.HasPrefix(phc, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected PHC output: %q", phc)
	}
	if !verifyPasswordHash(phc, "correct-horse-99") {
		t.Fatal("generated Argon2id PHC did not verify matching password")
	}
	if verifyPasswordHash(phc, "wrong-password") {
		t.Fatal("Argon2id PHC verified wrong password")
	}

	out.Reset()
	errOut.Reset()
	if code := runHashPassword(strings.NewReader("\n"), &out, &errOut); code == 0 {
		t.Fatal("empty password should exit non-zero")
	}

	// 2. Bcrypt hash verification.
	bHash, err := bcrypt.GenerateFromPassword([]byte("bcrypt-secret-42"), bcrypt.MinCost)
	if err != nil {
		t.Fatalf("bcrypt hash: %v", err)
	}
	if !isValidPasswordHash(string(bHash)) || !verifyPasswordHash(string(bHash), "bcrypt-secret-42") || verifyPasswordHash(string(bHash), "nope") {
		t.Fatal("bcrypt verification failed")
	}

	if !isValidPasswordHash(dummyArgon2idHash) {
		t.Fatal("dummyArgon2idHash must parse cleanly")
	}

	// 3. Reject malformed, excessive-memory, and trailing-garbage Argon2id PHC strings.
	salt := "c2FsdHNhbHQxMjM0" // "saltsalt1234"
	sum := "aGFzaGhhc2hoYXNoaGFzaGhhc2g"
	badHashes := []string{
		"",
		"$argon2i$v=19$m=65536,t=3,p=1$" + salt + "$" + sum,
		"$argon2id$v=18$m=65536,t=3,p=1$" + salt + "$" + sum,
		"$argon2id$v=19$m=999999999,t=3,p=1$" + salt + "$" + sum,
		"$argon2id$v=19$m=65536,t=99,p=1$" + salt + "$" + sum,
		"$argon2id$v=19$m=65536,t=3,p=1x$" + salt + "$" + sum,
		"$argon2id$v=19$m=65536,t=3,p=1$short$" + sum,
		"$plaintext$pw",
	}
	for _, h := range badHashes {
		if isValidPasswordHash(h) || verifyPasswordHash(h, "x") {
			t.Fatalf("bad password hash %q was accepted", h)
		}
	}
}

func TestAuthStartupValidationFailures(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	goodHash, err := hashPasswordArgon2id("good-pass-1")
	if err != nil {
		t.Fatal(err)
	}

	writeAuthYAML := func(body string) string {
		p := filepath.Join(t.TempDir(), "auth.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	cases := []struct {
		name string
		cfg  config
	}{
		{
			name: "identical env admin and readonly password",
			cfg:  config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, password: "same", roPassword: "same"},
		},
		{
			name: "duplicate usernames case-insensitive",
			cfg: config{
				listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
				authConfig: writeAuthYAML("users:\n  - username: Alice\n    role: admin\n    password_hash: \"" + goodHash + "\"\n  - username: alice\n    role: read-only\n    password_hash: \"" + goodHash + "\"\n"),
			},
		},
		{
			name: "invalid role",
			cfg: config{
				listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
				authConfig: writeAuthYAML("users:\n  - username: bob\n    role: superuser\n    password_hash: \"" + goodHash + "\"\n"),
			},
		},
		{
			name: "missing password_hash",
			cfg: config{
				listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
				authConfig: writeAuthYAML("users:\n  - username: bob\n    role: read-only\n"),
			},
		},
		{
			name: "invalid non-hashed password_hash",
			cfg: config{
				listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
				authConfig: writeAuthYAML("users:\n  - username: bob\n    role: read-only\n    password_hash: plaintext\n"),
			},
		},
		{
			name: "multiple hash sources",
			cfg: config{
				listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
				authConfig: writeAuthYAML("users:\n  - username: bob\n    role: read-only\n    password_hash: \"" + goodHash + "\"\n    password_hash_env: FOO\n"),
			},
		},
	}

	for _, tc := range cases {
		if _, err := newServer(tc.cfg, nil); err == nil {
			t.Fatalf("%s: expected startup error, got nil", tc.name)
		}
	}
}

func setupMultiUserRBACServer(t *testing.T) *server {
	t.Helper()
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	aliceHash, err := hashPasswordArgon2id("alice-secret")
	if err != nil {
		t.Fatal(err)
	}
	bobHash, err := bcrypt.GenerateFromPassword([]byte("bob-secret"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	hashFile := filepath.Join(t.TempDir(), "bob.hash")
	if err := os.WriteFile(hashFile, append(bobHash, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(t.TempDir(), "auth.yaml")
	authYAML := "users:\n" +
		"  - username: alice\n    role: admin\n    password_hash: \"" + aliceHash + "\"\n" +
		"  - username: bob\n    role: read-only\n    password_hash_file: \"" + hashFile + "\"\n"
	if err := os.WriteFile(authPath, []byte(authYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/api/v1/capabilities" {
			_, _ = io.WriteString(w, `{"api_version":"v1","writable":true,"config_writable":true,"scopes":["ip"],"endpoints":["/api/v1/status"]}`)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "path": r.URL.Path})
	}))
	t.Cleanup(upstream.Close)

	srv, err := newServer(config{
		listen:     "127.0.0.1:9095",
		aegisAddr:  upstream.URL,
		staticDir:  staticDir,
		authConfig: authPath,
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func loginTestUser(t *testing.T, srv *server, user, pw string) *http.Cookie {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"username":"`+user+`","password":"`+pw+`"}`))
	req.Header.Set("Origin", "http://127.0.0.1:9095")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("login(%s) failed: status=%d body=%s", user, rec.Code, rec.Body.String())
	}
	return rec.Result().Cookies()[0]
}

func assertCapabilitiesMasking(t *testing.T, srv *server, aliceCookie, bobCookie *http.Cookie) {
	t.Helper()
	getCaps := func(ck *http.Cookie) map[string]any {
		req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/capabilities", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		req.AddCookie(ck)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("capabilities status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("decode capabilities: %v (raw=%q)", err, rec.Body.String())
		}
		return out
	}
	if bobCaps := getCaps(bobCookie); bobCaps["writable"] != false || bobCaps["config_writable"] != false {
		t.Fatalf("bob capabilities not masked read-only: %+v", bobCaps)
	}
	if aliceCaps := getCaps(aliceCookie); aliceCaps["writable"] != true || aliceCaps["config_writable"] != true {
		t.Fatalf("alice capabilities unexpectedly masked: %+v", aliceCaps)
	}
}

func TestMultiUserRBACCapabilitiesAndIsolatedLogout(t *testing.T) {
	srv := setupMultiUserRBACServer(t)

	// /auth/me unauthenticated advertises username_required=true.
	meRec := httptest.NewRecorder()
	srv.ServeHTTP(meRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil))
	var me authMeResponse
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil || !me.AuthRequired || me.Authenticated || !me.Methods.UsernameRequired || !me.Methods.Password {
		t.Fatalf("unexpected unauth /auth/me = %+v (err=%v)", me, err)
	}

	// Empty username rejected when users: list configured.
	noUserReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"password":"alice-secret"}`))
	noUserReq.Header.Set("Origin", "http://127.0.0.1:9095")
	noUserRec := httptest.NewRecorder()
	srv.ServeHTTP(noUserRec, noUserReq)
	if noUserRec.Code != http.StatusUnauthorized {
		t.Fatalf("missing username = %d, want 401", noUserRec.Code)
	}

	aliceCookie := loginTestUser(t, srv, "alice", "alice-secret")
	if aliceCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("session cookie SameSite = %v, want SameSiteStrictMode", aliceCookie.SameSite)
	}
	bobCookie := loginTestUser(t, srv, "bob", "bob-secret")

	// Verify /auth/me for bob shows read-only role.
	bobMeReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil)
	bobMeReq.AddCookie(bobCookie)
	bobMeRec := httptest.NewRecorder()
	srv.ServeHTTP(bobMeRec, bobMeReq)
	if err := json.Unmarshal(bobMeRec.Body.Bytes(), &me); err != nil || !me.Authenticated || me.User != "bob" || me.Role != roleReadOnly {
		t.Fatalf("bob /auth/me = %+v (err=%v)", me, err)
	}

	assertCapabilitiesMasking(t, srv, aliceCookie, bobCookie)
	assertRBACMatrix(t, srv, aliceCookie, bobCookie)
	assertIsolatedLogout(t, srv, aliceCookie, bobCookie)
}

func assertRBACMatrix(t *testing.T, srv *server, aliceCookie, bobCookie *http.Cookie) {
	t.Helper()
	rbacCases := []struct {
		method    string
		path      string
		bobCode   int
		aliceCode int
	}{
		{http.MethodGet, "/api/v1/status", http.StatusOK, http.StatusOK},
		{http.MethodGet, "/api/v1/events", http.StatusOK, http.StatusOK},
		{http.MethodGet, "/api/v1/events/stats", http.StatusOK, http.StatusOK},
		{http.MethodGet, "/api/v1/config", http.StatusOK, http.StatusOK},
		{http.MethodPost, "/api/v1/explain", http.StatusOK, http.StatusOK},
		{http.MethodPost, "/api/v1/decisions", http.StatusForbidden, http.StatusOK},
		{http.MethodDelete, "/api/v1/decisions?scope=ip&key=1.2.3.4", http.StatusForbidden, http.StatusOK},
		{http.MethodPut, "/api/v1/config", http.StatusForbidden, http.StatusOK},
		{http.MethodPost, "/api/v1/check", http.StatusForbidden, http.StatusOK},
		{http.MethodPost, "/api/v1/integrations/test", http.StatusForbidden, http.StatusOK},
		{http.MethodPost, "/api/v1/events", http.StatusForbidden, http.StatusOK},
		{http.MethodPost, "/api/v1/events/prune", http.StatusForbidden, http.StatusOK},
		{http.MethodGet, "/api/v1/plugins", http.StatusOK, http.StatusOK},
		{http.MethodPut, "/api/v1/plugins/test", http.StatusForbidden, http.StatusOK},
		{http.MethodPost, "/api/v1/plugins/test/actions/run", http.StatusForbidden, http.StatusOK},
	}
	for _, tc := range rbacCases {
		assertRoleStatus(t, srv, "bob", bobCookie, tc.method, tc.path, tc.bobCode)
		assertRoleStatus(t, srv, "alice", aliceCookie, tc.method, tc.path, tc.aliceCode)
	}
}

func assertRoleStatus(t *testing.T, srv *server, who string, ck *http.Cookie, method, reqPath string, want int) {
	t.Helper()
	req := httptest.NewRequest(method, "http://127.0.0.1:9095"+reqPath, strings.NewReader(`{}`))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.AddCookie(ck)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s %s = %d, want %d (body=%s)", who, method, reqPath, rec.Code, want, rec.Body.String())
	}
}

func assertIsolatedLogout(t *testing.T, srv *server, aliceCookie, bobCookie *http.Cookie) {
	t.Helper()
	// Per-session logout: bob logging out invalidates bob's cookie without disturbing alice!
	outReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/logout", nil)
	outReq.Header.Set("Sec-Fetch-Site", "same-origin")
	outReq.AddCookie(bobCookie)
	outRec := httptest.NewRecorder()
	srv.ServeHTTP(outRec, outReq)
	if outRec.Code != http.StatusNoContent {
		t.Fatalf("bob logout = %d, want 204", outRec.Code)
	}
	assertRoleStatus(t, srv, "bob-after-logout", bobCookie, http.MethodGet, "/api/v1/status", http.StatusUnauthorized)
	assertRoleStatus(t, srv, "alice-after-bob-logout", aliceCookie, http.MethodGet, "/api/v1/status", http.StatusOK)
}

func TestLegacyDualPasswordWithoutUsername(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer upstream.Close()

	srv, err := newServer(config{
		listen:     "127.0.0.1:9095",
		aegisAddr:  upstream.URL,
		staticDir:  staticDir,
		password:   "admin-pw",
		roPassword: "view-pw",
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"password":"view-pw"}`))
	req.Header.Set("Origin", "http://127.0.0.1:9095")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ro login = %d (%s)", rec.Code, rec.Body.String())
	}
	var resp authMeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || resp.Role != roleReadOnly || resp.User != "viewer" {
		t.Fatalf("unexpected ro login response: %+v", resp)
	}
}

func TestEmptyAuthConfigFailsStartup(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"", "# comments only\nusers: []\n"} {
		p := filepath.Join(t.TempDir(), "auth.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, authConfig: p}, nil); err == nil {
			t.Fatalf("auth config %q silently started with auth disabled", body)
		}
	}
}

func TestLoginConcurrencyCapAndRateLimitAdmission(t *testing.T) {
	srv := setupMultiUserRBACServer(t)

	// 1. Busy semaphore returns 503 and refunds the rate-limit slot.
	for range maxConcurrentLogins {
		srv.loginSlots <- struct{}{}
	}
	busyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"username":"alice","password":"wrong"}`))
	busyReq.Header.Set("Origin", "http://127.0.0.1:9095")
	busyRec := httptest.NewRecorder()
	srv.ServeHTTP(busyRec, busyReq)
	if busyRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("saturated login slots = %d, want 503", busyRec.Code)
	}
	failsAfterBusy := srv.loginLimiter.countFor("192.0.2.1", srv.currentTime())
	if failsAfterBusy != 0 {
		t.Fatalf("loginFails = %d after 503 busy, want 0 (refunded)", failsAfterBusy)
	}
	for range maxConcurrentLogins {
		<-srv.loginSlots
	}

	// 2. 20 concurrent wrong guesses: admitted (401) <= maxLoginFailures (10), zero bypass.
	var c401, c429, c503, cOther atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"username":"alice","password":"wrong"}`))
			req.Header.Set("Origin", "http://127.0.0.1:9095")
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, req)
			switch rec.Code {
			case http.StatusUnauthorized:
				c401.Add(1)
			case http.StatusTooManyRequests:
				c429.Add(1)
			case http.StatusServiceUnavailable:
				c503.Add(1)
			default:
				cOther.Add(1)
			}
		})
	}
	wg.Wait()
	if cOther.Load() != 0 || c401.Load() > maxLoginFailures || (c401.Load()+c429.Load()+c503.Load()) != 20 {
		t.Fatalf("unexpected concurrent login counts: 401=%d 429=%d 503=%d other=%d", c401.Load(), c429.Load(), c503.Load(), cOther.Load())
	}
}

func TestLoginRateLimitPerIPIsolation(t *testing.T) {
	srv := setupMultiUserRBACServer(t)
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }

	postLogin := func(remoteAddr, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(body))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Origin", "http://127.0.0.1:9095")
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	// Exhaust noisy IP's per-IP allowance.
	for i := range maxLoginFailures {
		if rec := postLogin("198.51.100.10:40000", `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("noisy IP fail %d = %d, want 401", i, rec.Code)
		}
	}
	if rec := postLogin("198.51.100.10:40001", `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("noisy IP over limit = %d, want 429", rec.Code)
	}

	// Legitimate admin from a different IP must not be locked out.
	if rec := postLogin("203.0.113.5:50000", `{"username":"alice","password":"alice-secret"}`); rec.Code != http.StatusOK {
		t.Fatalf("other IP valid login = %d (%s), want 200", rec.Code, rec.Body.String())
	}

	// Advancing past loginWindow unblocks the first IP.
	now = now.Add(loginWindow + time.Second)
	if rec := postLogin("198.51.100.10:40002", `{"username":"alice","password":"alice-secret"}`); rec.Code != http.StatusOK {
		t.Fatalf("first IP after window reset = %d, want 200", rec.Code)
	}

	// IPv6 addresses in the same /64 share one rate-limit bucket so cycling host IDs cannot hit the global cap.
	for i := range maxLoginFailures {
		addr := fmt.Sprintf("[2001:db8:abcd:1::%x]:41000", i+1)
		if rec := postLogin(addr, `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusUnauthorized {
			t.Fatalf("ipv6 /64 fail %d = %d, want 401", i, rec.Code)
		}
	}
	if rec := postLogin("[2001:db8:abcd:1::ffff]:41001", `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("same ipv6 /64 over limit = %d, want 429", rec.Code)
	}
	if rec := postLogin("[2001:db8:abcd:2::1]:41002", `{"username":"alice","password":"alice-secret"}`); rec.Code != http.StatusOK {
		t.Fatalf("different ipv6 /64 valid login = %d, want 200", rec.Code)
	}

	// Saturating the global cap across 10 IPs must NOT lock out a clean admin IP with 0 failures.
	now = now.Add(loginWindow + time.Second)
	for g := range maxLoginGlobalFailures / maxLoginFailures {
		for range maxLoginFailures {
			addr := fmt.Sprintf("198.51.100.%d:42000", 50+g)
			if rec := postLogin(addr, `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusUnauthorized {
				t.Fatalf("global flood ip %s = %d, want 401", addr, rec.Code)
			}
		}
	}
	if rec := postLogin("203.0.113.99:43000", `{"username":"alice","password":"alice-secret"}`); rec.Code != http.StatusOK {
		t.Fatalf("clean admin IP during global flood = %d (%s), want 200", rec.Code, rec.Body.String())
	}
	// A new IP that fails once during a saturated global window is throttled on its second guess.
	if rec := postLogin("203.0.113.100:43001", `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusUnauthorized {
		t.Fatalf("first fail during global flood = %d, want 401", rec.Code)
	}
	if rec := postLogin("203.0.113.100:43002", `{"username":"alice","password":"wrong"}`); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second fail during global flood = %d, want 429", rec.Code)
	}
}

func TestEmptyPasswordFileFailsStartup(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	emptyFile := filepath.Join(t.TempDir(), "empty.pw")
	if err := os.WriteFile(emptyFile, []byte("   \n\t  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, passwordFile: emptyFile}, nil); err == nil {
		t.Fatal("empty password_file silently started with auth disabled")
	}
	if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, password: "admin-pw", roPasswordFile: emptyFile}, nil); err == nil {
		t.Fatal("empty readonly_password_file silently succeeded")
	}
}

func TestTrustedProxiesLoginRateLimit(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, password: "pw", trustedProxies: "not-a-cidr"}, nil); err == nil {
		t.Fatal("invalid trusted-proxies CIDR should fail startup")
	}
	srv, err := newServer(config{
		listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir,
		password: "secret", trustedProxies: "10.0.0.0/8, 127.0.0.1",
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	post := func(peer, xff, pw string) int {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", strings.NewReader(`{"password":"`+pw+`"}`))
		req.RemoteAddr = peer
		req.Header.Set("Origin", "http://127.0.0.1:9095")
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec.Code
	}

	// Untrusted peer spoofing X-Forwarded-For cannot escape its own IP bucket.
	for i := range maxLoginFailures {
		if code := post("198.51.100.77:5000", fmt.Sprintf("203.0.113.%d", i+1), "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("untrusted spoof %d = %d, want 401", i, code)
		}
	}
	if code := post("198.51.100.77:5001", "203.0.113.99", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("untrusted spoof over limit = %d, want 429", code)
	}

	// Trusted proxy peer isolates clients by right-most untrusted X-Forwarded-For IP.
	for i := range maxLoginFailures {
		if code := post("10.0.0.2:6000", "198.51.100.1, 203.0.113.10, 10.0.0.5", "wrong"); code != http.StatusUnauthorized {
			t.Fatalf("proxied client A fail %d = %d, want 401", i, code)
		}
	}
	if code := post("10.0.0.2:6001", "203.0.113.10", "wrong"); code != http.StatusTooManyRequests {
		t.Fatalf("proxied client A over limit = %d, want 429", code)
	}
	if code := post("10.0.0.2:6002", "203.0.113.20", "secret"); code != http.StatusOK {
		t.Fatalf("proxied client B valid login = %d, want 200", code)
	}
}

func TestViewerLogoutFloodDoesNotRevokeAdmin(t *testing.T) {
	srv := setupMultiUserRBACServer(t)
	aliceCookie := loginTestUser(t, srv, "alice", "alice-secret")

	var firstBob *http.Cookie
	for i := range maxRevokedPerUser + 10 {
		bobCk := loginTestUser(t, srv, "bob", "bob-secret")
		if i == 0 {
			firstBob = bobCk
		}
		outReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/logout", nil)
		outReq.Header.Set("Sec-Fetch-Site", "same-origin")
		outReq.AddCookie(bobCk)
		outRec := httptest.NewRecorder()
		srv.ServeHTTP(outRec, outReq)
		if outRec.Code != http.StatusNoContent {
			t.Fatalf("bob logout %d = %d, want 204", i, outRec.Code)
		}
	}

	// Overflow bumped bob's user epoch without disturbing alice's admin session.
	assertRoleStatus(t, srv, "bob-old-session", firstBob, http.MethodGet, "/api/v1/status", http.StatusUnauthorized)
	assertRoleStatus(t, srv, "alice-admin", aliceCookie, http.MethodGet, "/api/v1/status", http.StatusOK)
}

func TestLogoutCancelsOpenSSEStream(t *testing.T) {
	for _, tc := range []struct {
		name   string
		path   string
		accept string
	}{
		{name: "query stream=1", path: "/api/v1/events?stream=1"},
		{name: "Accept text/event-stream", path: "/api/v1/events", accept: "text/event-stream"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertSSEStreamCancelledOnLogout(t, tc.path, tc.accept)
		})
	}
}

func assertSSEStreamCancelledOnLogout(t *testing.T, pathSuffix, acceptHdr string) {
	t.Helper()
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	canceled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if f, ok := w.(http.Flusher); ok {
			_, _ = io.WriteString(w, ": connected\n\n")
			f.Flush()
		}
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer upstream.Close()

	srv, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: upstream.URL, staticDir: staticDir, password: "pw"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Close() }()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	ck := loginTestUser(t, srv, "", "pw")
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+pathSuffix, nil)
	if err != nil {
		t.Fatal(err)
	}
	if acceptHdr != "" {
		req.Header.Set("Accept", acceptHdr)
	}
	req.AddCookie(ck)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for upstream SSE stream start")
	}

	outReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+"/auth/logout", nil)
	outReq.Header.Set("Sec-Fetch-Site", "same-origin")
	outReq.AddCookie(ck)
	outResp, err := ts.Client().Do(outReq)
	if err != nil || outResp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout failed: err=%v resp=%v", err, outResp)
	}
	_ = outResp.Body.Close()

	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("logout did not cancel open SSE stream context")
	}
}
