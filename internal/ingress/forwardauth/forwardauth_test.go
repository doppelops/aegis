package forwardauth_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubExtractor struct {
	trusted bool
	err     error
}

func (s stubExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	if s.err != nil {
		return engine.RequestMeta{}, s.err
	}
	meta := engine.RequestMeta{
		Method:   r.Method,
		Path:     r.URL.Path,
		Host:     r.Host,
		ClientIP: netip.MustParseAddr("203.0.113.10"),
	}
	if s.trusted {
		meta.TrustedProxyChain = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	return meta, nil
}

type stubPolicy struct {
	capture *engine.RequestMeta
	outcome engine.PolicyOutcome
	err     error
}

func (*stubPolicy) Name() string { return "stub" }

func (p *stubPolicy) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	if p.capture != nil {
		*p.capture = snap.Meta
	}
	return p.outcome, p.err
}

func newTestHandler(t *testing.T, ext engine.IdentityExtractor, pol engine.PolicyEvaluator, mode engine.Mode, bus *engine.EventBus) *forwardauth.Handler {
	t.Helper()
	eng := engine.New(nil, pol)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: mode, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := forwardauth.New(eng, ext, telemetry.NewMetrics(), nil, forwardauth.Options{EventBus: bus, AuthPath: "/_aegis/auth"})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}
	return h
}

func TestHandlerEdgeCasesAndHeaderValidation(t *testing.T) {
	if _, err := forwardauth.New(nil, stubExtractor{}, nil, nil, forwardauth.Options{}); err == nil {
		t.Fatal("expected error with nil engine")
	}
	if _, err := forwardauth.New(engine.New(nil, nil), stubExtractor{}, nil, nil, forwardauth.Options{AuthPath: "no-slash"}); err == nil {
		t.Fatal("expected error for auth_path without leading slash")
	}

	var got engine.RequestMeta
	pol := &stubPolicy{capture: &got}
	h := newTestHandler(t, stubExtractor{trusted: true}, pol, engine.ModeEnforce, nil)

	// Wrong path -> 404.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/other", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("wrong path status = %d, want 404", rec.Code)
	}

	// Missing X-Forwarded-Uri, X-Forwarded-Host, or X-Forwarded-Method fails closed with 400.
	assertBadForwardedHeaders(t, h, []http.Header{
		{},
		{"X-Forwarded-Uri": {"/app"}, "X-Forwarded-Method": {"GET"}},
		{"X-Forwarded-Uri": {"/app"}, "X-Forwarded-Host": {"app.example.com"}},
		{"X-Forwarded-Host": {"app.example.com"}, "X-Forwarded-Method": {"GET"}},
	})

	// X-Original-URI (preserving trailing slash), X-Forwarded-Host ([::1] / port), X-Forwarded-Method normalized.
	req := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	req.Header.Set("X-Original-URI", "/api/v1/items/?page=2")
	req.Header.Set("X-Forwarded-Host", "[::1]:8443")
	req.Header.Set("X-Forwarded-Method", "post")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || got.Path != "/api/v1/items/" || got.Host != "::1" || got.Method != http.MethodPost {
		t.Fatalf("normalized forwarded attrs: status=%d meta=%+v", rec.Code, got)
	}

	// Duplicate, conflicting, and malformed forwarded headers must return 400.
	assertBadForwardedHeaders(t, h, []http.Header{
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a", "/b"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a"}, "X-Original-URI": {"/b"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET", "POST"}, "X-Forwarded-Uri": {"/a"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET / HTTP/1.1"}, "X-Forwarded-Uri": {"/a"}},
		{"X-Forwarded-Host": {"a.com", "b.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a"}},
		{"X-Forwarded-Host": {"evil.com/path"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a"}},
		{"X-Forwarded-Host": {"a.com,b.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"https://evil.com/a"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a/%2e%2e/b"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a%2fb"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a;jsessionid=1"}},
		{"X-Forwarded-Host": {"a.com"}, "X-Forwarded-Method": {"GET"}, "X-Forwarded-Uri": {"/a\r\nb"}},
	})
}

func assertBadForwardedHeaders(t *testing.T, h *forwardauth.Handler, cases []http.Header) {
	t.Helper()
	for i, hdr := range cases {
		req := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
		for k, vals := range hdr {
			for _, v := range vals {
				req.Header.Add(k, v)
			}
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("case[%d] (%v): status = %d, want 400", i, hdr, rec.Code)
		}
	}
}

type captureSink struct{ events []engine.Event }

func (*captureSink) Name() string { return "capture" }
func (s *captureSink) Handle(_ context.Context, ev engine.Event) error {
	s.events = append(s.events, ev)
	return nil
}

func TestHandlerShadowModeAndEventBus(t *testing.T) {
	sink := &captureSink{}
	bus := engine.NewEventBus(16, nil, sink)
	stop := bus.Start(context.Background())

	pol := &stubPolicy{outcome: engine.PolicyOutcome{Action: engine.ActionDeny, Reason: "blocked"}}
	shadow := newTestHandler(t, stubExtractor{trusted: true}, pol, engine.ModeShadow, bus)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("X-Forwarded-Uri", "/app")
	shadow.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("shadow deny status = %d, want 200", rec.Code)
	}

	enforce := newTestHandler(t, stubExtractor{trusted: true}, pol, engine.ModeEnforce, bus)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("X-Forwarded-Uri", "/app")
	enforce.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("enforce deny status = %d, want 403", rec.Code)
	}
	stop()
	if len(sink.events) != 2 || sink.events[0].Kind != engine.EventRequestAllowed || sink.events[1].Kind != engine.EventRequestDenied {
		t.Fatalf("events = %+v, want [request.allowed, request.denied]", sink.events)
	}
}

type stubRedirectChallenger struct {
	status int
	issued bool
}

func (stubRedirectChallenger) VerifyPath() string    { return "/.well-known/aegis/verify" }
func (stubRedirectChallenger) ChallengePath() string { return "/.well-known/aegis/challenge" }
func (stubRedirectChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	return engine.TokenClaims{}, ""
}
func (stubRedirectChallenger) Challenge(http.ResponseWriter, *http.Request, engine.RequestMeta, engine.Decision) (int, bool) {
	return 0, false
}
func (s stubRedirectChallenger) RedirectChallenge(w http.ResponseWriter, _ *http.Request, _ engine.RequestMeta, _ engine.Decision, _ string) (int, bool) {
	if s.status != 0 {
		w.WriteHeader(s.status)
	}
	return s.status, s.issued
}
func (stubRedirectChallenger) ServeChallengePage(http.ResponseWriter, *http.Request, engine.RequestMeta) int {
	return http.StatusOK
}
func (stubRedirectChallenger) Verify(http.ResponseWriter, *http.Request, engine.RequestMeta) engine.VerifyResult {
	return engine.VerifyResult{Status: http.StatusSeeOther, Solved: true}
}

func TestHandlerMetricsChallengeAndEvalDuration(t *testing.T) {
	eng := engine.New(nil, &stubPolicy{outcome: engine.PolicyOutcome{Action: engine.ActionPoW, Reason: "gate"}})
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	metrics := telemetry.NewMetrics()
	send := func(h *forwardauth.Handler, wantStatus int) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
		req.Header.Set("X-Forwarded-Host", "app.example.com")
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		req.Header.Set("X-Forwarded-Uri", "/app")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != wantStatus {
			t.Fatalf("status = %d, want %d", rec.Code, wantStatus)
		}
	}

	h401, err := forwardauth.New(eng, stubExtractor{trusted: true}, metrics, nil, forwardauth.Options{AuthPath: "/_aegis/auth"})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}
	send(h401, http.StatusUnauthorized)

	hIssued, err := forwardauth.New(eng, stubExtractor{trusted: true}, metrics, nil, forwardauth.Options{
		AuthPath: "/_aegis/auth", ChallengeBaseURL: "https://auth.example.com", Challenger: stubRedirectChallenger{status: http.StatusFound, issued: true},
	})
	if err != nil {
		t.Fatalf("forwardauth.New redirect: %v", err)
	}
	send(hIssued, http.StatusFound)

	hAllow, err := forwardauth.New(eng, stubExtractor{trusted: true}, metrics, nil, forwardauth.Options{
		AuthPath: "/_aegis/auth", ChallengeBaseURL: "https://auth.example.com", Challenger: stubRedirectChallenger{status: 0, issued: false},
	})
	if err != nil {
		t.Fatalf("forwardauth.New allow: %v", err)
	}
	send(hAllow, http.StatusOK)

	mRec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := mRec.Body.String()
	for _, want := range []string{
		`aegis_challenges_total{kind="pow",outcome="unauthorized"} 1`,
		`aegis_challenges_total{kind="pow",outcome="issued"} 1`,
		`aegis_challenges_total{kind="pow",outcome="non_browser_allow"} 1`,
		`aegis_eval_duration_seconds_count 3`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("forwardauth metrics missing %q:\n%s", want, body)
		}
	}
}

func FuzzCanonicalizeForwardedURI(f *testing.F) {
	for _, seed := range []string{
		"/", "/app/home?a=1#frag", "/admin/../ok", "/%2e%2e/secret",
		"/foo%2fbar", "/a\\b", "/a;b", "/a%00b", "http://evil.com/x", "",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		got, err := forwardauth.CanonicalizeForwardedURI(raw)
		if err != nil {
			return
		}
		if !strings.HasPrefix(got, "/") || strings.ContainsAny(got, "\\;\x00\r\n") || strings.Contains(got, "/../") || strings.HasSuffix(got, "/..") {
			t.Fatalf("CanonicalizeForwardedURI(%q) returned unsafe path %q", raw, got)
		}
	})
}
