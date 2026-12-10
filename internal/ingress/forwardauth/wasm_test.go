package forwardauth_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubWasmRedirectChallenger struct {
	stubRedirectChallenger
}

func (stubWasmRedirectChallenger) WasmPath() string { return "/.well-known/aegis/pow.test.wasm" }
func (stubWasmRedirectChallenger) ServeWasm(w http.ResponseWriter, _ *http.Request) int {
	w.Header().Set("Content-Type", "application/wasm")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK
}

func TestForwardAuthServesWasmWithHTTPSGuard(t *testing.T) {
	eng := engine.New(nil, &stubPolicy{outcome: engine.PolicyOutcome{Action: engine.ActionAllow}})
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	chal := stubWasmRedirectChallenger{}
	h, err := forwardauth.New(eng, stubExtractor{trusted: true}, telemetry.NewMetrics(), nil, forwardauth.Options{
		AuthPath:             "/_aegis/auth",
		ChallengeBaseURL:     "https://auth.example.test",
		AllowedRedirectHosts: []string{"app.example.test"},
		Challenger:           chal,
	})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}

	httpReq := httptest.NewRequest(http.MethodGet, chal.WasmPath(), nil)
	httpReq.Header.Set("X-Forwarded-Proto", "http")
	httpRec := httptest.NewRecorder()
	h.ServeHTTP(httpRec, httpReq)
	if httpRec.Code != http.StatusForbidden {
		t.Fatalf("HTTP downgrade wasm GET = %d, want 403", httpRec.Code)
	}

	httpsReq := httptest.NewRequest(http.MethodGet, chal.WasmPath(), nil)
	httpsReq.Header.Set("X-Forwarded-Proto", "https")
	httpsRec := httptest.NewRecorder()
	h.ServeHTTP(httpsRec, httpsReq)
	if httpsRec.Code != http.StatusOK || httpsRec.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("HTTPS wasm GET = %d Content-Type=%q", httpsRec.Code, httpsRec.Header().Get("Content-Type"))
	}
}
