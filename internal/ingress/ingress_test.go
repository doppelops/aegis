package ingress_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type seqClock struct {
	times []time.Time
	idx   int
}

func (c *seqClock) Now() time.Time {
	t := c.times[min(c.idx, len(c.times)-1)]
	c.idx++
	return t
}

type stubVerifyChallenger struct {
	res engine.VerifyResult
}

func (stubVerifyChallenger) VerifyPath() string    { return "/.well-known/aegis/verify" }
func (stubVerifyChallenger) ChallengePath() string { return "/.well-known/aegis/challenge" }
func (stubVerifyChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	return engine.TokenClaims{}, ""
}
func (stubVerifyChallenger) Challenge(http.ResponseWriter, *http.Request, engine.RequestMeta, engine.Decision) (int, bool) {
	return 0, false
}
func (stubVerifyChallenger) RedirectChallenge(http.ResponseWriter, *http.Request, engine.RequestMeta, engine.Decision, string) (int, bool) {
	return 0, false
}
func (stubVerifyChallenger) ServeChallengePage(http.ResponseWriter, *http.Request, engine.RequestMeta) int {
	return http.StatusOK
}
func (s stubVerifyChallenger) Verify(w http.ResponseWriter, _ *http.Request, _ engine.RequestMeta) engine.VerifyResult {
	w.WriteHeader(s.res.Status)
	return s.res
}

func TestEvaluateDurationAndChallengeOutcomeMetrics(t *testing.T) {
	base := time.Unix(1700000000, 0)
	// First call takes 200µs; second simulates backwards clock delta (-1ms) clamped to 0.
	// Note: engine.Evaluate calls its own clock (nil -> SystemClock) once; seqClock is used strictly by ingress.Evaluate.
	clk := &seqClock{times: []time.Time{
		base, base.Add(200 * time.Microsecond),
		base.Add(time.Second), base.Add(time.Second - time.Millisecond),
	}}
	eng := engine.New(nil, nil)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	metrics := telemetry.NewMetrics()
	_ = ingress.Evaluate(context.Background(), eng, clk, metrics, engine.RequestMeta{Path: "/"})
	_ = ingress.Evaluate(context.Background(), eng, clk, metrics, engine.RequestMeta{Path: "/"})

	ingress.ObserveChallengeIssuance(metrics, engine.ActionPoW, http.StatusForbidden, true)
	ingress.ObserveChallengeIssuance(metrics, engine.ActionPoW, http.StatusTooManyRequests, false)
	ingress.ObserveChallengeIssuance(metrics, engine.ActionPoW, 0, false)
	ingress.ObserveChallengeIssuance(metrics, engine.ActionPoW, http.StatusServiceUnavailable, false)
	ingress.ObserveChallengeIssuance(metrics, engine.ActionMetaRefresh, http.StatusUnauthorized, false)

	rec := httptest.NewRecorder()
	chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusServiceUnavailable, Reason: "nonce-cache-full", At: base}}
	ingress.HandleVerify(rec, httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", nil), engine.RequestMeta{}, engine.ModeEnforce, chal, nil, nil, metrics)

	mRec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(mRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := mRec.Body.String()
	for _, want := range []string{
		`aegis_eval_duration_seconds_bucket{le="1e-05"} 1`,
		`aegis_eval_duration_seconds_bucket{le="0.00025"} 2`,
		`aegis_eval_duration_seconds_sum 0.0002`,
		`aegis_eval_duration_seconds_count 2`,
		`aegis_challenges_total{kind="pow",outcome="issued"} 1`,
		`aegis_challenges_total{kind="pow",outcome="non_browser"} 1`,
		`aegis_challenges_total{kind="pow",outcome="non_browser_allow"} 1`,
		`aegis_challenges_total{kind="pow",outcome="error"} 1`,
		`aegis_challenges_total{kind="metarefresh",outcome="unauthorized"} 1`,
		`aegis_challenges_total{kind="verify",outcome="error"} 1`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing %q:\n%s", want, body)
		}
	}
}

func TestNewEventKeepsMethodAndPathWithoutQuery(t *testing.T) {
	tests := []struct {
		name       string
		meta       engine.RequestMeta
		wantMethod string
		wantPath   string
	}{
		{"plain", engine.RequestMeta{Method: "POST", Path: "/mcp/search"}, "POST", "/mcp/search"},
		{"query and fragment never stored", engine.RequestMeta{Method: "GET", Path: "/reset?token=secret#x"}, "GET", "/reset"},
		{"long path is cut", engine.RequestMeta{Method: "GET", Path: "/" + strings.Repeat("a", 1000)}, "GET", "/" + strings.Repeat("a", engine.MaxEventPathLen-1)},
		{"cut never splits a character", engine.RequestMeta{Method: "GET", Path: strings.Repeat("é", 200)}, "GET", strings.Repeat("é", engine.MaxEventPathLen/2)},
		{"long method is cut", engine.RequestMeta{Method: strings.Repeat("X", 100), Path: "/"}, strings.Repeat("X", engine.MaxEventMethodLen), "/"},
	}
	for _, tt := range tests {
		ev := ingress.NewEvent(engine.EventRequestAllowed, tt.meta, engine.Decision{}, "")
		if ev.Method != tt.wantMethod || ev.Path != tt.wantPath {
			t.Errorf("%s: method=%q path=%q, want %q and %q", tt.name, ev.Method, ev.Path, tt.wantMethod, tt.wantPath)
		}
	}
}

func TestNewEventKeepsCleanUserAgentAndReferer(t *testing.T) {
	long := strings.Repeat("é", 300) // two bytes each: the cut must not split a character
	for _, tc := range []struct {
		name, ua, ref, wantUA, wantRef string
	}{
		{"plain", "curl/8.5", "https://example.net/a/b", "curl/8.5", "https://example.net/a/b"},
		{"control characters are removed", "evil\r\nUA\x1b[31m", "", "evilUA[31m", ""},
		{"query, fragment and credentials are never kept", "x", "https://user:pw@example.net/p?token=abc#frag", "x", "https://example.net/p"},
		{"a referer that is not an http URL is dropped", "x", "javascript:alert(1)", "x", ""},
		{"a relative referer is dropped", "x", "/just/a/path?q=1", "x", ""},
		{"an unparsable referer is dropped", "x", "https://exa mple.net/%zz", "x", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			meta := engine.RequestMeta{UserAgent: tc.ua, Headers: http.Header{}}
			if tc.ref != "" {
				meta.Headers.Set("Referer", tc.ref)
			}
			ev := ingress.NewEvent(engine.EventRequestAllowed, meta, engine.Decision{}, "")
			if ev.UserAgent != tc.wantUA || ev.Referer != tc.wantRef {
				t.Errorf("user agent %q, referer %q; want %q, %q", ev.UserAgent, ev.Referer, tc.wantUA, tc.wantRef)
			}
		})
	}
	ev := ingress.NewEvent(engine.EventRequestAllowed, engine.RequestMeta{UserAgent: long}, engine.Decision{}, "")
	if len(ev.UserAgent) > engine.MaxEventUserAgentLen || !utf8.ValidString(ev.UserAgent) || ev.UserAgent == "" {
		t.Errorf("a long User-Agent became %d bytes (valid UTF-8: %v), want a valid cut of at most %d", len(ev.UserAgent), utf8.ValidString(ev.UserAgent), engine.MaxEventUserAgentLen)
	}
}

func TestWithResponseKeepsOnlyTheBaseContentType(t *testing.T) {
	for in, want := range map[string]string{
		"text/html; charset=utf-8":      "text/html",
		"  Application/JSON ":           "application/json",
		"":                              "",
		"text/plain\r\nSet-Cookie: x=1": "text/plainset-cookie: x=1", // control characters removed, never a header
		strings.Repeat("a", 200):        strings.Repeat("a", engine.MaxEventContentTypeLen),
	} {
		got := ingress.WithResponse(engine.Event{}, ingress.Response{Status: 200, ContentType: in}).ContentType
		if got != want {
			t.Errorf("content type %q became %q, want %q", in, got, want)
		}
	}
	ev := ingress.WithResponse(engine.Event{}, ingress.Response{Status: 404, Latency: 1500 * time.Microsecond, Bytes: -5})
	if ev.StatusCode != 404 || ev.LatencyMs != 1 || ev.ResponseBytes != 0 {
		t.Errorf("event = %+v, want 404, 1ms and no negative size", ev)
	}
}
