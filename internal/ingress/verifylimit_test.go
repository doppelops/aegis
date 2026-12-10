package ingress_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// A rate-limited submission is counted, but is not a challenge failure that could lead to a ban.
func TestVerifyRateLimitedIsNotAFailure(t *testing.T) {
	chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusTooManyRequests, Reason: "verify-rate-limit"}}
	metrics, rec := telemetry.NewMetrics(), &countingRecorder{}
	ingress.HandleVerify(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", nil),
		engine.RequestMeta{}, engine.ModeEnforce, chal, rec, engine.NewEventBus(8, nil), metrics)
	if len(rec.events) != 0 {
		t.Fatalf("events = %v, want none", rec.events)
	}
	m := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), `aegis_challenges_total{kind="verify",outcome="rate_limited"} 1`) {
		t.Fatalf("rate_limited metric missing:\n%s", m.Body.String())
	}
}
