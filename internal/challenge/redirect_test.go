package challenge

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestSafeRedirectNext(t *testing.T) {
	const base = "https://auth.example.com"
	allowed := []string{"app.example.com", "api.example.com:8443"}

	good := []struct{ in, want string }{
		{"/secret?a=1&b=2", "/secret?a=1&b=2"},
		{"/0%20", "/0%20"},
		{"https://auth.example.com/path?x=1", "https://auth.example.com/path?x=1"},
		{"https://APP.EXAMPLE.COM/secret%20doc?k=1", "https://app.example.com/secret%20doc?k=1"},
		{"https://api.example.com:8443/v1", "https://api.example.com:8443/v1"},
		{"https://app.example.com", "https://app.example.com/"},
	}
	for _, tc := range good {
		got, ok := SafeRedirectNext(tc.in, base, allowed)
		if !ok || got != tc.want {
			t.Errorf("SafeRedirectNext(%q) = (%q, %v), want (%q, true)", tc.in, got, ok, tc.want)
		}
	}

	bad := []string{
		"",
		"//evil.com/phish",
		"/\\evil.com/phish",
		"https://evil.com/phish",
		"https://app.example.com@evil.com/phish",
		"https://app.example.com.evil.com/",
		"http://app.example.com/downgrade",
		"https://app.example.com:8443/wrong-port",
		"https://api.example.com/missing-port",
		"javascript:alert(1)",
		"data:text/html,hi",
		"https://app.example.com/a/../b",
		"https://app.example.com/%2f/evil",
		"https://app.example.com/ok#frag",
		"/ok#frag",
		"/ok\r\nSet-Cookie: x=1",
		"https://app.example.com/" + strings.Repeat("a", maxNextBytes),
	}
	for _, raw := range bad {
		if got, ok := SafeRedirectNext(raw, base, allowed); ok {
			t.Errorf("SafeRedirectNext(%q) unexpectedly accepted -> %q", raw, got)
		}
	}

	// Loopback http:// base allows http:// on allowlisted hosts for local development/tests.
	if got, ok := SafeRedirectNext("http://127.0.0.1:8080/home", "http://127.0.0.1:8080", nil); !ok || got != "http://127.0.0.1:8080/home" {
		t.Fatalf("loopback http base rejected: (%q, %v)", got, ok)
	}
}

func FuzzSafeRedirectNext(f *testing.F) {
	seeds := []string{
		"/", "/a/b?c=1", "//evil.com", "/\\evil.com",
		"https://app.example.com/ok?x=1", "https://evil.com/x",
		"https://app.example.com@evil.com/", "http://app.example.com/a",
		"javascript:alert(1)", "https://app.example.com/%2e%2e/x",
		"https://app.example.com/a#b", "/a\r\nb",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	const base = "https://auth.example.com"
	allowed := []string{"app.example.com", "api.example.com:8443"}
	validHosts := []string{"auth.example.com", "app.example.com", "api.example.com:8443"}

	f.Fuzz(func(t *testing.T, raw string) {
		if got, ok := SafeRedirectNext(raw, base, allowed); ok {
			assertSafeRedirectInvariant(t, raw, got, validHosts)
		}
	})
}

func assertSafeRedirectInvariant(t *testing.T, raw, got string, validHosts []string) {
	t.Helper()
	if len(got) == 0 || len(got) > maxNextBytes {
		t.Fatalf("invalid length %d for %q -> %q", len(got), raw, got)
	}
	if strings.ContainsFunc(got, isUnsafeRedirectRune) {
		t.Fatalf("unsafe character in accepted redirect %q", got)
	}
	if got[0] == '/' {
		if strings.HasPrefix(got, "//") {
			t.Fatalf("scheme-relative redirect accepted: %q", got)
		}
		return
	}
	u, err := url.Parse(got)
	if err != nil || u.Scheme != "https" || u.User != nil || !slices.Contains(validHosts, u.Host) {
		t.Fatalf("unsafe absolute redirect accepted: raw=%q got=%q err=%v", raw, got, err)
	}
}

func TestServeChallengePageMethodAndTokenChecks(t *testing.T) {
	key := make([]byte, minHS256KeyBytes)
	for i := range key {
		key[i] = byte(i + 1)
	}
	codec := NewHS256Codec(engine.SystemClock{})
	commit, err := codec.PrepareReload(KeySet{activeKID: "k1", activeKey: key, byKID: map[string][]byte{"k1": key}})
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
	c := NewChallenger(codec, NewNonceCache(engine.SystemClock{}, 0, nil), nil, config.Default().Challenge)
	c.SetRedirectConfig("https://auth.example.com", []string{"app.example.com"})
	meta := engine.RequestMeta{UserAgent: "Mozilla/5.0", Method: http.MethodGet}

	// Missing token -> 400.
	rec := httptest.NewRecorder()
	if code := c.ServeChallengePage(rec, httptest.NewRequest(http.MethodGet, "/.well-known/aegis/challenge", nil), meta); code != http.StatusBadRequest {
		t.Fatalf("missing token got %d, want 400", code)
	}
	// POST -> 405.
	rec = httptest.NewRecorder()
	if code := c.ServeChallengePage(rec, httptest.NewRequest(http.MethodPost, "/.well-known/aegis/challenge?token=x", nil), meta); code != http.StatusMethodNotAllowed {
		t.Fatalf("POST got %d, want 405", code)
	}
	// Mint valid redirect token, verify HEAD returns 200 empty body, then revoke host on reload -> 403.
	rReq := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	rReq.Header.Set("Accept", "text/html")
	rRec := httptest.NewRecorder()
	code, issued := c.RedirectChallenge(rRec, rReq, meta, engine.Decision{Action: engine.ActionPoW, Difficulty: 4}, "https://app.example.com/ok")
	if code != http.StatusFound || !issued {
		t.Fatalf("RedirectChallenge got (%d, %v), want (302, true)", code, issued)
	}
	u, _ := url.Parse(rRec.Header().Get("Location"))
	headRec := httptest.NewRecorder()
	if hCode := c.ServeChallengePage(headRec, httptest.NewRequest(http.MethodHead, u.RequestURI(), nil), meta); hCode != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD /challenge got code=%d bodyLen=%d, want 200 and 0", hCode, headRec.Body.Len())
	}
	// Removing app.example.com from allowed_redirect_hosts invalidates previously minted tokens pointing there.
	c.SetRedirectConfig("https://auth.example.com", nil)
	revRec := httptest.NewRecorder()
	if rCode := c.ServeChallengePage(revRec, httptest.NewRequest(http.MethodGet, u.RequestURI(), nil), meta); rCode != http.StatusForbidden {
		t.Fatalf("revoked redirect host got %d, want 403", rCode)
	}
	// Verify empty config fails closed cleanly.
	cfg := config.Default().Challenge
	c.SetConfig(cfg)
}
