package acceptance_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const v02ForwardAuthRedirectYAML = `
version: 1
server:
  mode: forward-auth
  forward_auth:
    auth_path: "/_aegis/auth"
    challenge_base_url: "https://app.example.com"
    allowed_redirect_hosts: ["app.example.com", "sub.example.com"]
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
  ja4_header: "X-JA4"
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  delivery: redirect
  non_browser_action: json_429
  token:
    signing_keys_file: KEYS
    bind_fields: ["ja4", "ua"]
feeds:
  - {name: chal, type: inline, kind: challengelist, cidrs: ["203.0.113.0/24"]}
store: {backend: bbolt, path: DB}
behavior:
  enabled: true
  replay_threshold: 3
  replay_window: 5m
  buckets:
    - {name: jti_replay, scope: ip, event: token.replayed, window: 30m, limit: 0, score_delta: 95}
    - {name: verify_flood, scope: ip, event: challenge.failed, window: 1m, limit: 2, score_delta: 50}
`

type faRedirectStack struct {
	srv    *httptest.Server
	client *http.Client
	clock  *stepClock
}

func newFARedirectStack(t *testing.T) faRedirectStack {
	t.Helper()
	yml := strings.NewReplacer(
		"KEYS", strconv.Quote(writeTestKeys(t)),
		"DB", strconv.Quote(filepath.Join(t.TempDir(), "aegis.db")),
	).Replace(v02ForwardAuthRedirectYAML)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	clk := newStepClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))
	st, err := bbolt.Open(cfg.Store.Path, clk, nil)
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	metrics := telemetry.NewMetrics()
	beh, err := behavior.New(clk, cfg.Behavior, behavior.Options{OnEvict: metrics.IncBehaviorEviction})
	if err != nil {
		t.Fatalf("behavior.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	bus := engine.NewEventBus(256, metrics.IncEventsDropped)
	t.Cleanup(bus.Start(context.Background()))
	eng := engine.New(clk, pol, store.NewDecisionProvider(st), feedStore, beh)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	mustLoadCodec(t, codec, cfg.Challenge.Token.SigningKeysFile)
	chal := challenge.NewChallenger(codec, challenge.NewNonceCache(clk, 0, metrics.IncNonceCacheFull), metrics, cfg.Challenge)
	chal.SetRedirectConfig(cfg.Server.ForwardAuth.ChallengeBaseURL, cfg.Server.ForwardAuth.AllowedRedirectHosts)

	h, err := forwardauth.New(eng, ext, metrics, nil, forwardauth.Options{
		AuthPath:             cfg.Server.ForwardAuth.AuthPath,
		ChallengeBaseURL:     cfg.Server.ForwardAuth.ChallengeBaseURL,
		AllowedRedirectHosts: cfg.Server.ForwardAuth.AllowedRedirectHosts,
		EventBus:             bus,
		Challenger:           chal,
		Recorder:             beh,
	})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return faRedirectStack{srv: srv, client: client, clock: clk}
}

const (
	faTestIP  = "203.0.113.42"
	faTestJA4 = "t13d1516h2_8daaf6152771_e5627efa2ab1"
	faTestUA  = "Mozilla/5.0"
)

func (s faRedirectStack) authReq(t *testing.T, ua, host, method, uri, accept string, cookie *http.Cookie) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, s.srv.URL+"/_aegis/auth", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", faTestIP)
	req.Header.Set("X-JA4", faTestJA4)
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-Forwarded-Host", host)
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Method", method)
	req.Header.Set("X-Forwarded-Uri", uri)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("Do authReq: %v", err)
	}
	return resp
}

func (s faRedirectStack) newClientReq(method, target string, body io.Reader) *http.Request {
	req, _ := http.NewRequest(method, target, body)
	req.Header.Set("X-Real-IP", faTestIP)
	req.Header.Set("X-JA4", faTestJA4)
	req.Header.Set("User-Agent", faTestUA)
	req.Header.Set("X-Forwarded-Proto", "https")
	return req
}

func (s faRedirectStack) solveRedirectPoW(t *testing.T, host, uri string) *http.Cookie {
	t.Helper()
	resp := s.authReq(t, faTestUA, host, http.MethodGet, uri, "text/html", nil)
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusFound || !strings.HasPrefix(loc, "https://app.example.com/.well-known/aegis/challenge?token=") {
		t.Fatalf("auth probe got status=%d Location=%q", resp.StatusCode, loc)
	}
	parsedLoc, _ := url.Parse(loc)
	chalReq := s.newClientReq(http.MethodGet, s.srv.URL+parsedLoc.RequestURI(), nil)
	chalResp, err := s.client.Do(chalReq)
	if err != nil {
		t.Fatalf("Do challenge: %v", err)
	}
	chalBody, _ := io.ReadAll(chalResp.Body)
	_ = chalResp.Body.Close()
	if chalResp.StatusCode != http.StatusOK || chalResp.Header.Get("Referrer-Policy") != "no-referrer" ||
		!strings.Contains(chalResp.Header.Get("Content-Security-Policy"), "form-action 'self' https://"+host) {
		t.Fatalf("unexpected challenge response: code=%d ref=%q csp=%q", chalResp.StatusCode, chalResp.Header.Get("Referrer-Policy"), chalResp.Header.Get("Content-Security-Policy"))
	}
	// Mismatched binding presenting the same challenge token must be rejected with 403.
	badChalReq := chalReq.Clone(t.Context())
	badChalReq.Header.Set("User-Agent", "OtherBrowser/1.0")
	badChalResp, _ := s.client.Do(badChalReq)
	_ = badChalResp.Body.Close()
	if badChalResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mismatched binding on /challenge got %d, want 403", badChalResp.StatusCode)
	}
	form := solvePoW(t, string(chalBody))
	verReq := s.newClientReq(http.MethodPost, s.srv.URL+"/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	verReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	verResp, err := s.client.Do(verReq)
	if err != nil {
		t.Fatalf("Do verify: %v", err)
	}
	_ = verResp.Body.Close()
	if verResp.StatusCode != http.StatusSeeOther || verResp.Header.Get("Location") != "https://"+host+uri {
		t.Fatalf("verify got status=%d Location=%q, want 303 to https://%s%s", verResp.StatusCode, verResp.Header.Get("Location"), host, uri)
	}
	for _, ck := range verResp.Cookies() {
		if ck.Name == "aegis_pass" && ck.Secure {
			return ck
		}
	}
	t.Fatalf("expected Secure aegis_pass cookie, got %+v", verResp.Cookies())
	return nil
}

func TestV02ForwardAuthRedirectPoWFlowAndOpenRedirectProtection(t *testing.T) {
	s := newFARedirectStack(t)
	passCookie := s.solveRedirectPoW(t, "sub.example.com", "/secret?k=1")

	// Subsequent /_aegis/auth probe carrying aegis_pass returns 200 OK.
	okResp := s.authReq(t, faTestUA, "sub.example.com", http.MethodGet, "/secret?k=1", "text/html", passCookie)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("auth probe with valid aegis_pass got %d, want 200", okResp.StatusCode)
	}

	// Open-redirect protection: unallowed host fails closed (401, no Location).
	evilResp := s.authReq(t, faTestUA, "evil.example.net", http.MethodGet, "/phish", "text/html", nil)
	_ = evilResp.Body.Close()
	if evilResp.StatusCode != http.StatusUnauthorized || evilResp.Header.Get("Location") != "" {
		t.Fatalf("unallowed host got status=%d Location=%q, want 401 with empty Location", evilResp.StatusCode, evilResp.Header.Get("Location"))
	}

	// Non-browser client gets configured json_429; browser POST gets 401 (never 302).
	apiResp := s.authReq(t, faTestUA, "app.example.com", http.MethodGet, "/api", "application/json", nil)
	_ = apiResp.Body.Close()
	if apiResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("non-browser got %d, want 429", apiResp.StatusCode)
	}
	postResp := s.authReq(t, faTestUA, "app.example.com", http.MethodPost, "/submit", "text/html", nil)
	_ = postResp.Body.Close()
	if postResp.StatusCode != http.StatusUnauthorized || postResp.Header.Get("Location") != "" {
		t.Fatalf("browser POST got status=%d Location=%q, want 401 without redirect", postResp.StatusCode, postResp.Header.Get("Location"))
	}

	// Replay detection in forward-auth: presenting passCookie from 3 distinct bindings triggers token.replayed -> 403.
	for _, fakeUA := range []string{"Scraper/1", "Scraper/2", "Scraper/3"} {
		r := s.authReq(t, fakeUA, "app.example.com", http.MethodGet, "/secret", "text/html", passCookie)
		_ = r.Body.Close()
	}
	deniedResp := s.authReq(t, faTestUA, "app.example.com", http.MethodGet, "/secret", "text/html", passCookie)
	_ = deniedResp.Body.Close()
	if deniedResp.StatusCode != http.StatusForbidden {
		t.Fatalf("after jti replay in forward-auth got %d, want 403", deniedResp.StatusCode)
	}
}

func TestV02ForwardAuthHTTPSDowngradeAndDefaultSecureCookie(t *testing.T) {
	s := newFARedirectStack(t)
	// Cleartext HTTP downgrade on /challenge and /verify must fail closed with 403 when challenge_base_url is https://.
	for _, target := range []string{"/.well-known/aegis/challenge?token=x", "/.well-known/aegis/verify"} {
		req := s.newClientReq(http.MethodGet, s.srv.URL+target, nil)
		req.Header.Set("X-Forwarded-Proto", "http")
		r, err := s.client.Do(req)
		if err != nil {
			t.Fatalf("Do downgrade %s: %v", target, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("HTTP downgrade on %s got %d, want 403", target, r.StatusCode)
		}
	}

	// Omitted X-Forwarded-Proto on an https:// challenge_base_url still mints a Secure pass cookie.
	authNoProto := s.newClientReq(http.MethodGet, s.srv.URL+"/_aegis/auth", nil)
	authNoProto.Header.Del("X-Forwarded-Proto")
	authNoProto.Header.Set("X-Forwarded-Host", "app.example.com")
	authNoProto.Header.Set("X-Forwarded-Method", http.MethodGet)
	authNoProto.Header.Set("X-Forwarded-Uri", "/ok")
	authNoProto.Header.Set("Accept", "text/html")
	r1, err := s.client.Do(authNoProto)
	if err != nil {
		t.Fatalf("Do authNoProto: %v", err)
	}
	_ = r1.Body.Close()
	u, _ := url.Parse(r1.Header.Get("Location"))
	cReq := s.newClientReq(http.MethodGet, s.srv.URL+u.RequestURI(), nil)
	cReq.Header.Del("X-Forwarded-Proto")
	cResp, _ := s.client.Do(cReq)
	cBody, _ := io.ReadAll(cResp.Body)
	_ = cResp.Body.Close()
	form := solvePoW(t, string(cBody))
	vReq := s.newClientReq(http.MethodPost, s.srv.URL+"/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	vReq.Header.Del("X-Forwarded-Proto")
	vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vResp, _ := s.client.Do(vReq)
	_ = vResp.Body.Close()
	var secOK bool
	for _, ck := range vResp.Cookies() {
		if ck.Name == "aegis_pass" && ck.Secure {
			secOK = true
		}
	}
	if vResp.StatusCode != http.StatusSeeOther || !secOK {
		t.Fatalf("omitted X-Forwarded-Proto verify got status=%d secure=%v, want 303 + Secure cookie", vResp.StatusCode, secOK)
	}
}
