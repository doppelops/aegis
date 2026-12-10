package challenge_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

//nolint:gosec // G101: fixed all-zero test-only HS256 key
const testKeys = `{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`

var (
	strongMeta = engine.RequestMeta{UserAgent: "Mozilla/5.0", JA4: "t13d1516h2_8daaf6152771_b0da82dd1658", ASN: 64500}
	powDec     = engine.Decision{Action: engine.ActionPoW, Difficulty: 4}
	nonceRe    = regexp.MustCompile(`data-nonce="([^"]+)" data-difficulty="(\d+)"`)
	tokenRe    = regexp.MustCompile(`name="token" value="([^"]+)"`)
)

type harness struct {
	clk     *stepClock
	codec   *challenge.HS256Codec
	chal    *challenge.Challenger
	metrics *telemetry.Metrics
}

func newHarness(t testing.TB, nonceCap int, mutate func(*config.ChallengeConfig)) harness {
	t.Helper()
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	ks, err := challenge.ParseKeySet([]byte(testKeys))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	commit, err := codec.PrepareReload(ks)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
	cfg := config.Default().Challenge
	if mutate != nil {
		mutate(&cfg)
	}
	metrics := telemetry.NewMetrics()
	return harness{clk: clk, codec: codec, metrics: metrics, chal: challenge.NewChallenger(codec, challenge.NewNonceCache(clk, nonceCap, metrics.IncNonceCacheFull), metrics, cfg)}
}

// issue serves a challenge for target and returns the recorder plus a valid (token, solution) form.
func (h harness) issue(t testing.TB, target string, meta engine.RequestMeta, dec engine.Decision) (*httptest.ResponseRecorder, url.Values) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	status, issued := h.chal.Challenge(rec, req, meta, dec)
	if status != http.StatusForbidden || !issued {
		t.Fatalf("Challenge = (%d, %v), want (403, true)", status, issued)
	}
	tok := tokenRe.FindStringSubmatch(rec.Body.String())
	if tok == nil {
		return rec, nil
	}
	form := url.Values{"token": {html.UnescapeString(tok[1])}}
	if m := nonceRe.FindStringSubmatch(rec.Body.String()); m != nil {
		bits, _ := strconv.Atoi(m[2])
		for i := 0; ; i++ {
			sum := sha256.Sum256([]byte(m[1] + ":" + strconv.Itoa(i)))
			if binary.BigEndian.Uint32(sum[:4])>>(32-bits) == 0 {
				form.Set("solution", strconv.Itoa(i))
				break
			}
		}
	}
	return rec, form
}

func (h harness) verify(method string, form url.Values, meta engine.RequestMeta) (*httptest.ResponseRecorder, engine.VerifyResult) {
	req := httptest.NewRequest(method, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if method == http.MethodGet {
		req = httptest.NewRequest(method, "/.well-known/aegis/verify?"+form.Encode(), nil)
	}
	rec := httptest.NewRecorder()
	return rec, h.chal.Verify(rec, req, meta)
}

func TestChallengerVerifyRejectsWithoutMinting(t *testing.T) {
	h := newHarness(t, 0, nil)
	_, form := h.issue(t, "/next?a=1", strongMeta, powDec)
	passTok, err := h.codec.Issue(engine.TokenClaims{ExpiresAt: h.clk.Now().Add(time.Hour)}, "x")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	movedMeta := strongMeta
	movedMeta.JA4 = "t13d0000h2_000000000000_000000000000"
	cases := []struct {
		name   string
		method string
		form   url.Values
		meta   engine.RequestMeta
		want   int
		reason string
	}{
		{"wrong method", http.MethodPut, form, strongMeta, http.StatusMethodNotAllowed, "method"},
		{"missing token", http.MethodPost, url.Values{}, strongMeta, http.StatusForbidden, string(engine.TokenMalformed)},
		{"pass token is not a challenge token", http.MethodPost, url.Values{"token": {passTok}, "solution": form["solution"]}, strongMeta, http.StatusForbidden, string(engine.TokenInvalidMAC)},
		{"tampered token", http.MethodPost, url.Values{"token": {form.Get("token") + "A"}, "solution": form["solution"]}, strongMeta, http.StatusForbidden, string(engine.TokenMalformed)},
		{"binding moved", http.MethodPost, form, movedMeta, http.StatusForbidden, string(engine.TokenBindingMismatch)},
		{"wrong solution", http.MethodPost, url.Values{"token": form["token"], "solution": {"-1"}}, strongMeta, http.StatusForbidden, "invalid-solution"},
		{"oversized solution", http.MethodPost, url.Values{"token": form["token"], "solution": {strings.Repeat("0", 17)}}, strongMeta, http.StatusForbidden, "invalid-solution"},
		{"oversized body", http.MethodPost, url.Values{"token": {strings.Repeat("a", 5000)}}, strongMeta, http.StatusBadRequest, string(engine.TokenMalformed)},
	}
	for _, tc := range cases {
		rec, res := h.verify(tc.method, tc.form, tc.meta)
		if res.Status != tc.want || rec.Code != tc.want || res.Solved || res.Reason != tc.reason || len(rec.Result().Cookies()) != 0 {
			t.Errorf("%s: res=%+v code=%d cookies=%v, want %d %q without cookie", tc.name, res, rec.Code, rec.Result().Cookies(), tc.want, tc.reason)
		}
		if rec.Header().Get("Cache-Control") != "no-store, private" {
			t.Errorf("%s: Cache-Control = %q", tc.name, rec.Header().Get("Cache-Control"))
		}
	}

	// Expiry is enforced from the signed exp, and a valid challenge token can never pose as a pass cookie.
	h.clk.now = h.clk.now.Add(config.Default().Challenge.ChallengeTTL.Duration())
	if _, res := h.verify(http.MethodPost, form, strongMeta); res.Status != http.StatusForbidden || res.Reason != string(engine.TokenExpired) {
		t.Fatalf("expired challenge = %+v, want 403 expired", res)
	}
	if _, status, _ := h.codec.Verify(form.Get("token"), "x"); status != engine.TokenInvalidMAC {
		t.Fatalf("challenge token as pass token = %q, want invalid_mac", status)
	}
}

func TestChallengerMintsWeakBindingAndFailsClosedWhenCacheFull(t *testing.T) {
	h := newHarness(t, 1, nil)
	weak := engine.RequestMeta{UserAgent: "Mozilla/5.0", IsTLS: true}
	_, first := h.issue(t, "/a", weak, powDec)
	_, second := h.issue(t, "/b", weak, powDec)

	rec, res := h.verify(http.MethodPost, first, weak)
	cookies := rec.Result().Cookies()
	if res.Status != http.StatusSeeOther || !res.Solved || res.TokenID == "" || len(cookies) != 1 || !cookies[0].Secure {
		t.Fatalf("first verify = %+v cookies=%v, want 303 with Secure pass cookie", res, cookies)
	}
	claims, status, err := h.codec.Verify(cookies[0].Value, mustBind(weak))
	if err != nil || status != engine.TokenValid || claims.ClearedTier != string(engine.ActionPoW) || claims.TokenID != res.TokenID {
		t.Fatalf("minted pass = %+v %q %v", claims, status, err)
	}
	rec, res = h.verify(http.MethodPost, second, weak)
	if res.Status != http.StatusServiceUnavailable || res.Reason != "nonce-cache-full" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("full cache verify = %+v, want 503 without cookie", res)
	}
	body := scrape(t, h.metrics)
	for _, want := range []string{"aegis_token_weak_bindings_total 1", "aegis_nonce_cache_full_total 1"} {
		if !strings.Contains(body, want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestChallengerCheckPassAndNonBrowserActions(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.NonBrowserAction = "json_403" })
	tok, err := h.codec.Issue(engine.TokenClaims{ExpiresAt: h.clk.Now().Add(time.Hour), ClearedTier: "pow"}, mustBind(strongMeta))
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "aegis_pass", Value: tok}) //nolint:gosec // G124: request-side cookie; attributes only apply to Set-Cookie
	rec := httptest.NewRecorder()
	if claims, status := h.chal.CheckPass(rec, req, strongMeta); status != engine.TokenValid || claims.ClearedTier != "pow" || len(rec.Result().Cookies()) != 0 {
		t.Fatalf("CheckPass valid = %+v %q", claims, status)
	}
	moved := strongMeta
	moved.UserAgent = "curl/8"
	rec = httptest.NewRecorder()
	if _, status := h.chal.CheckPass(rec, req, moved); status != engine.TokenBindingMismatch || len(rec.Result().Cookies()) != 1 || rec.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatalf("CheckPass mismatch = %q cookies=%v, want cleared cookie", status, rec.Result().Cookies())
	}
	if _, status := h.chal.CheckPass(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil), strongMeta); status != "" {
		t.Fatalf("CheckPass without cookie = %q, want empty", status)
	}

	rec = httptest.NewRecorder()
	if status, issued := h.chal.Challenge(rec, httptest.NewRequest(http.MethodGet, "/", nil), strongMeta, powDec); status != http.StatusForbidden || issued ||
		rec.Header().Get("Content-Type") != "application/json" || rec.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("json_403 = %d %v", status, rec.Header())
	}
}

func TestChallengerNonBrowserAllow(t *testing.T) {
	h := newHarness(t, 0, nil)
	h.chal.SetConfig(func() config.ChallengeConfig { c := config.Default().Challenge; c.NonBrowserAction = "allow"; return c }())
	rec := httptest.NewRecorder()
	if status, issued := h.chal.Challenge(rec, httptest.NewRequest(http.MethodGet, "/", nil), strongMeta, engine.Decision{Action: engine.ActionPoW, Difficulty: 8}); status != 0 || issued || len(rec.Header()) != 0 {
		t.Fatalf("allow = %d %v, want 0 and untouched headers", status, rec.Header())
	}
}

func TestChallengerWithoutKeysFailsClosed(t *testing.T) {
	h := newHarness(t, 0, nil)
	h.codec.Clear()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Accept", "text/html")
	if status, issued := h.chal.Challenge(httptest.NewRecorder(), req, strongMeta, engine.Decision{Action: engine.ActionPoW, Difficulty: 8}); status != http.StatusServiceUnavailable || issued {
		t.Fatalf("Challenge without keys = (%d, %v), want (503, false)", status, issued)
	}
}

func TestChallengerMetaRefreshPageEscapesAndRedirectsSafely(t *testing.T) {
	h := newHarness(t, 0, nil)
	rec, _ := h.issue(t, `/p?q='><script>alert(1)</script>`, strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	body := rec.Body.String()
	if strings.Contains(body, "<script") || strings.Contains(body, "alert(1)") || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("metarefresh page leaks request input or lacks refresh:\n%s", body)
	}
	m := regexp.MustCompile(`url=[^"]*token=([^"&]+)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no token in refresh URL:\n%s", body)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "script-src") || strings.Contains(csp, "worker-src") {
		t.Fatalf("metarefresh page CSP = %q, want default-src 'none' without script-src/worker-src", csp)
	}
	tok, _ := url.QueryUnescape(html.UnescapeString(m[1]))
	vRec, res := h.verify(http.MethodGet, url.Values{"token": {tok}}, strongMeta)
	if res.Status != http.StatusSeeOther || vRec.Header().Get("Location") != `/p?q='><script>alert(1)</script>` {
		t.Fatalf("metarefresh verify = %+v Location=%q", res, vRec.Header().Get("Location"))
	}
}

func TestPoWPageWebWorkerCSPHashAndSelfContained(t *testing.T) {
	h := newHarness(t, 0, nil)
	rec, _ := h.issue(t, "/app", strongMeta, engine.Decision{Action: engine.ActionPoW, Difficulty: 16})
	body := rec.Body.String()
	csp := rec.Header().Get("Content-Security-Policy")

	// Extract inline script and verify the CSP sha256 pin matches the rendered script bytes exactly.
	_, after, ok := strings.Cut(body, "<script>")
	if !ok {
		t.Fatal("pow page missing inline <script>")
	}
	script, _, ok := strings.Cut(after, "</script>")
	if !ok {
		t.Fatal("pow page missing closing </script>")
	}
	sum := sha256.Sum256([]byte(script))
	wantPin := "script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
	for _, want := range []string{"default-src 'none'", wantPin, "worker-src blob:", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("pow CSP missing %q: %q", want, csp)
		}
	}
	for _, want := range []string{"new Worker", "URL.createObjectURL", "hardwareConcurrency", "crypto.subtle.digest", `id="aegis-bar"`, `id="aegis-status"`, "prefers-color-scheme:dark"} {
		if !strings.Contains(body, want) {
			t.Fatalf("pow HTML missing %q", want)
		}
	}
	// The footer links to the project; a link loads nothing, so it is the one external URL allowed.
	selfContained := strings.Replace(body, `href="https://github.com/doppelops/aegis"`, "", 1)
	for _, forbidden := range []string{"http://", "https://", "src=\"//", "href=\"//"} {
		if strings.Contains(selfContained, forbidden) {
			t.Fatalf("pow HTML must be self-contained without external reference %q", forbidden)
		}
	}

	// Metarefresh page must have strict CSP without script-src or worker-src.
	mRec, _ := h.issue(t, "/app", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	mCSP := mRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(mCSP, "default-src 'none'") || strings.Contains(mCSP, "script-src") || strings.Contains(mCSP, "worker-src") {
		t.Fatalf("metarefresh CSP = %q, want default-src 'none' without script-src/worker-src", mCSP)
	}
}

func TestChallengerLongestNextStillVerifies(t *testing.T) {
	h := newHarness(t, 0, nil)
	next := "/?" + strings.Repeat("&<", 511) // 1024 bytes of characters JSON would otherwise escape 6x
	_, form := h.issue(t, next, strongMeta, powDec)
	if rec, res := h.verify(http.MethodPost, form, strongMeta); res.Status != http.StatusSeeOther || rec.Header().Get("Location") != next {
		t.Fatalf("longest next = %+v Location=%q, want 303 to next", res, rec.Header().Get("Location"))
	}
}

func TestSafeNextRejectsOpenRedirects(t *testing.T) {
	for raw, want := range map[string]string{
		"/ok?a=1":                       "/ok?a=1",
		"":                              "/",
		"//evil.example":                "/",
		"/\\evil.example":               "/",
		"https://evil":                  "/",
		"/a\r\nSet-Cookie:x":            "/",
		"/\t/evil.example":              "/",
		"/" + strings.Repeat("a", 1024): "/",
		`/a"b`:                          "/",
	} {
		if got := challenge.SafeNext(raw); got != want {
			t.Errorf("SafeNext(%q) = %q, want %q", raw, got, want)
		}
	}
}

func TestPoWValidBounds(t *testing.T) {
	for _, bits := range []int{-1, 0, 33, 1 << 30} {
		if challenge.PoWValid("n", "0", bits) {
			t.Errorf("PoWValid accepted difficulty %d", bits)
		}
	}
	for _, sol := range []string{"", "-1", "1e3", " 1", strings.Repeat("1", 17)} {
		if challenge.PoWValid("n", sol, 1) && sol != "" {
			t.Errorf("PoWValid accepted solution %q", sol)
		}
	}
}

func FuzzSafeNext(f *testing.F) {
	for _, s := range []string{"/", "/a?b=c", "//x", "/\\x", "/\x00", "http://x", "/%2f%2fx"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got := challenge.SafeNext(raw)
		if got != "/" && got != raw {
			t.Fatalf("SafeNext(%q) = %q rewrote input", raw, got)
		}
		u, err := url.Parse(got)
		if (err == nil && (u.Scheme != "" || u.Host != "")) || !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") || strings.ContainsAny(got, "\\\r\n\t") {
			t.Fatalf("SafeNext(%q) = %q is not a same-origin path", raw, got)
		}
	})
}

func FuzzChallengeVerify(f *testing.F) {
	h := newHarness(f, 0, nil)
	_, form := h.issue(f, "/seed", strongMeta, powDec)
	f.Add(form.Get("token"), form.Get("solution"))
	f.Add("a.b.c", "0")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, tok, solution string) {
		rec, res := h.verify(http.MethodPost, url.Values{"token": {tok}, "solution": {solution}}, strongMeta)
		switch {
		case res.Status != rec.Code || rec.Header().Get("Cache-Control") != "no-store, private":
			t.Fatalf("result %+v vs code %d / headers %v", res, rec.Code, rec.Header())
		case res.Solved && (res.Status != http.StatusSeeOther || rec.Header().Get("Location") != "/seed" || len(rec.Result().Cookies()) != 1):
			t.Fatalf("solved submission wrote %d %v", rec.Code, rec.Header())
		case !res.Solved && (res.Status < 400 || len(rec.Result().Cookies()) != 0):
			t.Fatalf("rejected submission wrote %d %v", rec.Code, rec.Header())
		}
	})
}

func mustBind(meta engine.RequestMeta) string {
	key, _ := challenge.BindingKey(meta, config.Default().Challenge.Token.BindFields)
	return key
}

func scrape(t *testing.T, m *telemetry.Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}
