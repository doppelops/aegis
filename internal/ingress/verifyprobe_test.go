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

type countingRecorder struct {
	events       []engine.EventKind
	verifyChecks int
}

func (r *countingRecorder) RecordStatus(engine.RequestMeta, int)                       {}
func (r *countingRecorder) RecordEvent(ev engine.Event)                                { r.events = append(r.events, ev.Kind) }
func (r *countingRecorder) RecordTokenBinding(engine.RequestMeta, string, uint64) bool { return false }
func (r *countingRecorder) AllowVerify(engine.RequestMeta) bool                        { r.verifyChecks++; return true }

// A tokenless GET or HEAD of the verify address is a probe: 405, a verify.probe event, and no challenge
// failure or verify rate-limit charge. A GET with a token (the metarefresh page) still verifies.
func TestVerifyProbes(t *testing.T) {
	const verify = "/.well-known/aegis/verify"
	chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusForbidden, Reason: "malformed"}}
	metrics, rec := telemetry.NewMetrics(), &countingRecorder{}
	bus := engine.NewEventBus(8, nil)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		ingress.HandleVerify(w, httptest.NewRequest(method, verify, nil), engine.RequestMeta{}, engine.ModeEnforce, chal, rec, bus, metrics)
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != "POST" {
			t.Fatalf("%s probe = %d Allow=%q, want 405 Allow=POST", method, w.Code, w.Header().Get("Allow"))
		}
	}
	if rec.verifyChecks != 0 {
		t.Fatalf("probes charged the verify rate limit %d times", rec.verifyChecks)
	}
	ingress.HandleVerify(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, verify+"?token=x", nil), engine.RequestMeta{}, engine.ModeEnforce, chal, rec, bus, metrics)
	want := []engine.EventKind{engine.EventVerifyProbe, engine.EventVerifyProbe, engine.EventChallengeFailed}
	if len(rec.events) != len(want) || rec.events[0] != want[0] || rec.events[1] != want[1] || rec.events[2] != want[2] {
		t.Fatalf("events = %v, want %v", rec.events, want)
	}
	m := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), `aegis_challenges_total{kind="verify",outcome="probe"} 2`) {
		t.Fatalf("probe metric missing:\n%s", m.Body.String())
	}
}

// Any website can point image tags or forms at a visitor's verify address. A browser says so in its
// headers, and those requests must not count as that visitor failing a challenge.
func TestVerifyRequestsSentByAnotherPageAreNotFailures(t *testing.T) {
	chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusForbidden, Reason: "malformed"}}
	for _, tc := range []struct {
		method, site, dest string
		want               engine.EventKind
	}{
		{http.MethodGet, "cross-site", "image", engine.EventVerifyProbe},
		{http.MethodPost, "cross-site", "document", engine.EventVerifyProbe},
		{http.MethodGet, "same-site", "document", engine.EventVerifyProbe},
		{http.MethodGet, "same-origin", "image", engine.EventVerifyProbe},
		{http.MethodGet, "same-origin", "document", engine.EventChallengeFailed},
		{http.MethodPost, "same-origin", "empty", engine.EventChallengeFailed},
		{http.MethodGet, "", "", engine.EventChallengeFailed},
	} {
		req := httptest.NewRequest(tc.method, "/.well-known/aegis/verify?token=x", nil)
		req.Header.Set("Sec-Fetch-Site", tc.site)
		req.Header.Set("Sec-Fetch-Dest", tc.dest)
		rec := &countingRecorder{}
		ingress.HandleVerify(httptest.NewRecorder(), req, engine.RequestMeta{}, engine.ModeEnforce, chal, rec, engine.NewEventBus(8, nil), telemetry.NewMetrics())
		if len(rec.events) != 1 || rec.events[0] != tc.want {
			t.Errorf("%s %s/%s: events %v, want %s", tc.method, tc.site, tc.dest, rec.events, tc.want)
		}
	}
}

// The code page's player fetches a recording (?audio=, Sec-Fetch-Dest audio) from the verify
// address: that reaches the challenge. Anything else an audio element asks for, or a recording asked
// for by another site, is still a probe.
func TestAudioFetchIsNotAProbe(t *testing.T) {
	chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusOK, Page: true}}
	for _, tc := range []struct {
		query, site, dest string
		probe             bool
	}{
		{"?audio=x", "same-origin", "audio", false},
		{"?audio=x", "", "", false},
		{"?token=x", "same-origin", "audio", true},
		{"?step=x", "same-origin", "audio", true},
		{"?audio=x", "cross-site", "audio", true},
		{"?audio=x", "same-origin", "image", true},
	} {
		req := httptest.NewRequest(http.MethodGet, "/.well-known/aegis/verify"+tc.query, nil)
		req.Header.Set("Sec-Fetch-Site", tc.site)
		req.Header.Set("Sec-Fetch-Dest", tc.dest)
		if got := ingress.IsVerifyProbe(req); got != tc.probe {
			t.Errorf("%s %s/%s: probe = %v, want %v", tc.query, tc.site, tc.dest, got, tc.probe)
		}
		rec := &countingRecorder{}
		ingress.HandleVerify(httptest.NewRecorder(), req, engine.RequestMeta{}, engine.ModeEnforce, chal, rec, engine.NewEventBus(8, nil), telemetry.NewMetrics())
		if (len(rec.events) == 1 && rec.events[0] == engine.EventVerifyProbe) != tc.probe {
			t.Errorf("%s %s/%s: events %v", tc.query, tc.site, tc.dest, rec.events)
		}
	}
}
