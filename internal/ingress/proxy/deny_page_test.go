package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubDenyChallenger struct {
	renderHTML bool
	headerVal  string
}

func (stubDenyChallenger) VerifyPath() string    { return "/.well-known/aegis/verify" }
func (stubDenyChallenger) ChallengePath() string { return "/.well-known/aegis/challenge" }
func (stubDenyChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	return engine.TokenClaims{}, ""
}
func (stubDenyChallenger) Challenge(http.ResponseWriter, *http.Request, engine.RequestMeta, engine.Decision) (int, bool) {
	return http.StatusForbidden, true
}
func (stubDenyChallenger) RedirectChallenge(http.ResponseWriter, *http.Request, engine.RequestMeta, engine.Decision, string) (int, bool) {
	return http.StatusFound, true
}
func (stubDenyChallenger) ServeChallengePage(http.ResponseWriter, *http.Request, engine.RequestMeta) int {
	return http.StatusOK
}
func (stubDenyChallenger) Verify(http.ResponseWriter, *http.Request, engine.RequestMeta) engine.VerifyResult {
	return engine.VerifyResult{Status: http.StatusOK}
}
func (s stubDenyChallenger) RenderDeny(w http.ResponseWriter, r *http.Request, _ engine.RequestMeta, status, _ int) bool {
	if s.headerVal != "" {
		w.Header().Set("X-Protected-By", s.headerVal)
	}
	if !s.renderHTML || !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return false
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write([]byte("<html>blocked</html>"))
	return true
}

type denySignalProvider struct{ retryAfter time.Duration }

func (denySignalProvider) Name() string { return "deny" }
func (p denySignalProvider) Evaluate(context.Context, *engine.EvalSnapshot) (engine.SignalResult, error) {
	return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "blocked", RetryAfter: p.retryAfter}, nil
}

func TestProxyDenyRendersBrandedHTMLForBrowsersAndPlainTextForOthers(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer origin.Close()

	eng := engine.New(nil, nil, denySignalProvider{})
	snap := engine.RuntimeSnapshot{
		Enforcement: engine.ModeEnforce,
		Scoring:     engine.DefaultScoringPolicy(),
		Routes:      []engine.Route{{Name: "web", Hosts: []string{"*"}, Upstream: origin.URL, Profile: "default"}},
	}
	if err := eng.Reload(snap); err != nil {
		t.Fatal(err)
	}
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{
		Challenger: stubDenyChallenger{renderHTML: true, headerVal: "Aegis"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatal(err)
	}

	br := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	br.Header.Set("Accept", "text/html")
	bw := httptest.NewRecorder()
	h.ServeHTTP(bw, br)
	if bw.Code != http.StatusForbidden || bw.Header().Get("X-Protected-By") != "Aegis" ||
		!strings.Contains(bw.Header().Get("Content-Type"), "text/html") || bw.Body.String() != "<html>blocked</html>" {
		t.Fatalf("browser deny = code=%d hdr=%q ct=%q body=%q", bw.Code, bw.Header().Get("X-Protected-By"), bw.Header().Get("Content-Type"), bw.Body.String())
	}

	ar := httptest.NewRequest(http.MethodGet, "https://example.com/api", nil)
	ar.Header.Set("Accept", "*/*")
	aw := httptest.NewRecorder()
	h.ServeHTTP(aw, ar)
	if aw.Code != http.StatusForbidden || aw.Header().Get("X-Protected-By") != "Aegis" ||
		!strings.Contains(aw.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("non-browser deny = code=%d hdr=%q ct=%q", aw.Code, aw.Header().Get("X-Protected-By"), aw.Header().Get("Content-Type"))
	}
}
