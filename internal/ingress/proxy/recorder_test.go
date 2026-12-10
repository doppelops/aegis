package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type recordingRecorder struct {
	mu       sync.Mutex
	statuses []int
	kinds    []engine.EventKind
}

func (r *recordingRecorder) RecordStatus(_ engine.RequestMeta, status int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.statuses = append(r.statuses, status)
}

func (r *recordingRecorder) RecordEvent(ev engine.Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kinds = append(r.kinds, ev.Kind)
}

func (r *recordingRecorder) RecordTokenBinding(engine.RequestMeta, string, uint64) bool { return false }
func (r *recordingRecorder) AllowVerify(engine.RequestMeta) bool                       { return true }

// stubChallenger challenges every /challenge/* request and fails every verify submission.
type stubChallenger struct{}

func (stubChallenger) VerifyPath() string    { return "/verify" }
func (stubChallenger) ChallengePath() string { return "/challenge" }
func (stubChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	return engine.TokenClaims{}, ""
}
func (stubChallenger) Challenge(w http.ResponseWriter, r *http.Request, _ engine.RequestMeta, _ engine.Decision) (int, bool) {
	if r.Header.Get("Accept") == "*/*" {
		w.WriteHeader(http.StatusTooManyRequests)
		return http.StatusTooManyRequests, false
	}
	w.WriteHeader(http.StatusForbidden)
	return http.StatusForbidden, true
}
func (stubChallenger) RedirectChallenge(w http.ResponseWriter, _ *http.Request, _ engine.RequestMeta, _ engine.Decision, _ string) (int, bool) {
	w.WriteHeader(http.StatusUnauthorized)
	return http.StatusUnauthorized, false
}
func (stubChallenger) ServeChallengePage(w http.ResponseWriter, _ *http.Request, _ engine.RequestMeta) int {
	w.WriteHeader(http.StatusNotFound)
	return http.StatusNotFound
}
func (stubChallenger) Verify(w http.ResponseWriter, r *http.Request, _ engine.RequestMeta) engine.VerifyResult {
	if r.Header.Get("X-Verify-Fault") == "503" {
		w.WriteHeader(http.StatusServiceUnavailable)
		return engine.VerifyResult{Status: http.StatusServiceUnavailable, Reason: "nonce-cache-full"}
	}
	w.WriteHeader(http.StatusForbidden)
	return engine.VerifyResult{Status: http.StatusForbidden, Reason: "bad-solution"}
}

type powPathProvider struct{}

func (powPathProvider) Name() string { return "pow-path" }
func (powPathProvider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Meta.Path == "/challenge/me" {
		return engine.SignalResult{ScoreDelta: 50}, nil
	}
	return engine.SignalResult{}, nil
}

// The recorder sees origin statuses and challenge outcomes inline even without an EventBus (ADR-0001).
func TestProxyRecordsOriginStatusAndChallengeOutcomesInline(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/missing" {
			http.NotFound(w, r)
		}
	}))
	defer origin.Close()
	eng := engine.New(nil, nil, powPathProvider{})
	snap := engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "all", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	rec := &recordingRecorder{}
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Challenger: stubChallenger{}, Recorder: rec})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	for _, path := range []string{"/ok", "/missing", "/challenge/me", "/verify"} {
		doRequest(h, "example.com", path)
	}
	// A submission (POST) that fails verification is a challenge failure; the tokenless GET above is a probe.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "http://example.com/verify", nil))
	// Non-browser fallback (issued=false) must NOT feed RecordEvent so API 429s never accumulate abandon water.
	apiReq := httptest.NewRequest(http.MethodGet, "http://example.com/challenge/me", nil)
	apiReq.Header.Set("Accept", "*/*")
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, apiReq)
	if apiRec.Code != http.StatusTooManyRequests {
		t.Fatalf("non-browser challenge status = %d, want 429", apiRec.Code)
	}
	// Server-side 5xx /verify faults (e.g. nonce-cache-full) must NOT penalize client challenge buckets.
	faultReq := httptest.NewRequest(http.MethodPost, "http://example.com/verify", nil)
	faultReq.Header.Set("X-Verify-Fault", "503")
	faultRec := httptest.NewRecorder()
	h.ServeHTTP(faultRec, faultReq)
	if faultRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("5xx verify fault status = %d, want 503", faultRec.Code)
	}
	if want := []int{http.StatusOK, http.StatusNotFound}; !slices.Equal(rec.statuses, want) {
		t.Fatalf("recorded statuses = %v, want %v (challenged/verify responses are not origin statuses)", rec.statuses, want)
	}
	if want := []engine.EventKind{engine.EventChallengeIssued, engine.EventVerifyProbe, engine.EventChallengeFailed}; !slices.Equal(rec.kinds, want) {
		t.Fatalf("recorded events = %v, want %v", rec.kinds, want)
	}
}

// Aborting an upstream response body mid-copy triggers httputil.ReverseProxy's panic(http.ErrAbortHandler);
// deferred RecordStatus must still observe the 404 so scanners cannot dodge match_status buckets.
func TestProxyRecordsStatusOnAbortedUpstreamBody(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "100")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("x"))
		w.(http.Flusher).Flush()
		panic(http.ErrAbortHandler)
	}))
	defer origin.Close()

	eng := engine.New(nil, nil)
	snap := engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "all", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	rec := &recordingRecorder{}
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Recorder: rec})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	// Real httptest.NewServer sets http.ServerContextKey so ReverseProxy panics with http.ErrAbortHandler on copy failure.
	srv := httptest.NewServer(h)
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/aborted-404")
	if err == nil {
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}
	rec.mu.Lock()
	got := slices.Clone(rec.statuses)
	rec.mu.Unlock()
	if want := []int{http.StatusNotFound}; !slices.Equal(got, want) {
		t.Fatalf("recorded statuses on aborted 404 = %v, want %v", got, want)
	}
}

// Synthetic 502/504 responses generated by Aegis on origin transport errors must never feed behavior buckets (THREAT_MODEL.md).
func TestProxyDoesNotRecordSynthetic502TransportError(t *testing.T) {
	deadOrigin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	deadURL := deadOrigin.URL
	deadOrigin.Close()

	eng := engine.New(nil, nil)
	snap := engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "all", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: deadURL}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	rec := &recordingRecorder{}
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Recorder: rec})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "http://example.com/down", nil))
	if rr.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rr.Code)
	}
	if len(rec.statuses) != 0 {
		t.Fatalf("synthetic 502 was recorded into behavior buckets: %v", rec.statuses)
	}
}
