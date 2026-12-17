package aegiscmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
	"github.com/doppelops/aegis/pkg/plugin"
)

// testDetector is what a program built on Aegis might register: one value that scores requests and
// learns from their outcomes. It acts only on its own User-Agent, so the other tests are unaffected.
type testDetector struct{ statuses, closed, costs, decisions atomic.Int64 }

const testDetectorUA = "plugin-test-deny"

func (*testDetector) Name() string { return "test_detector" }

func (*testDetector) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Meta.UserAgent != testDetectorUA {
		return engine.SignalResult{}, nil
	}
	return engine.SignalResult{ShortCircuit: engine.ActionDeny, Tags: []string{"test_detector"}, Reason: "test_detector"}, nil
}

func (d *testDetector) RecordStatus(engine.RequestMeta, int)                     { d.statuses.Add(1) }
func (*testDetector) RecordEvent(engine.Event)                                   {}
func (*testDetector) RecordTokenBinding(engine.RequestMeta, string, uint64) bool { return false }
func (*testDetector) AllowVerify(engine.RequestMeta) bool                        { return true }
func (d *testDetector) Close() error                                             { d.closed.Add(1); return nil }

// Observe counts the decisions on its own User-Agent.
func (d *testDetector) Observe(_ context.Context, meta engine.RequestMeta, _ engine.Decision) {
	if meta.UserAgent == testDetectorUA {
		d.decisions.Add(1)
	}
}

// ObserveResponse adds up and removes the origin's X-Plugin-Test-Cost header.
func (d *testDetector) ObserveResponse(_ context.Context, _ engine.RequestMeta, _ engine.Decision, _ int, h http.Header) {
	if h.Get("X-Plugin-Test-Cost") != "" {
		d.costs.Add(1)
		h.Del("X-Plugin-Test-Cost")
	}
}

var (
	registerTestDetector sync.Once
	theTestDetector      = &testDetector{}
	testDetectorStore    atomic.Pointer[engine.StateStore] // what the factory was handed
	testDetectorRep      atomic.Pointer[plugin.Env]        // the whole Env, for its Reputation
)

// A registered plugin is wired in by buildProxy: it scores requests, records their outcomes, and is
// closed at shutdown, without any change to Aegis's own code.
func TestRegisteredPluginIsWiredIn(t *testing.T) {
	registerDetector()
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\n", origin.URL)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	if st := testDetectorStore.Load(); st == nil || *st == nil {
		t.Fatal("the plugin was not handed Aegis's decision store")
	}
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	status := func(ua string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
		req.Header.Set("User-Agent", ua)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	before, closedBefore, decBefore := theTestDetector.statuses.Load(), theTestDetector.closed.Load(), theTestDetector.decisions.Load()
	if got := status("Mozilla/5.0"); got != http.StatusOK {
		t.Fatalf("ordinary visit = %d, want 200", got)
	}
	if got := status(testDetectorUA); got != http.StatusForbidden {
		t.Fatalf("visit the plugin denies = %d, want 403", got)
	}
	if theTestDetector.statuses.Load() == before {
		t.Fatal("the plugin, also an OutcomeRecorder, saw no outcome")
	}
	if theTestDetector.decisions.Load() != decBefore+1 {
		t.Fatal("the plugin, also a DecisionObserver, saw no decision")
	}
	rt.close()
	if theTestDetector.closed.Load() != closedBefore+1 {
		t.Fatal("the plugin was not closed at shutdown")
	}
}

type countingRecorder struct {
	replay, allow bool
	calls         *int
}

func (countingRecorder) RecordStatus(engine.RequestMeta, int) {}
func (countingRecorder) RecordEvent(engine.Event)             {}
func (r countingRecorder) RecordTokenBinding(engine.RequestMeta, string, uint64) bool {
	*r.calls++
	return r.replay
}
func (r countingRecorder) AllowVerify(engine.RequestMeta) bool { *r.calls++; return r.allow }

// Every recorder sees every call: a replay seen by any counts, and /verify needs every one to allow.
func TestPluginRecordersAllSeeEveryCall(t *testing.T) {
	calls := 0
	rec := withPluginRecorders(countingRecorder{replay: true, allow: false, calls: &calls}, []engine.OutcomeRecorder{countingRecorder{allow: true, calls: &calls}})
	if !rec.RecordTokenBinding(engine.RequestMeta{}, "t", 1) || rec.AllowVerify(engine.RequestMeta{}) || calls != 4 {
		t.Fatalf("replayed/allowed wrong or a recorder skipped (calls %d, want 4)", calls)
	}
	base := countingRecorder{calls: &calls}
	if got := withPluginRecorders(base, nil); got != engine.OutcomeRecorder(base) {
		t.Fatal("with no plugin recorders the built-in one should be used as is")
	}
}

type tagProvider struct {
	name string
	tag  string
	saw  *[]string
}

func (p tagProvider) Name() string { return p.name }
func (p tagProvider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if p.saw != nil {
		*p.saw = append(*p.saw, snap.Tags...)
	}
	if p.tag == "" {
		return engine.SignalResult{}, nil
	}
	return engine.SignalResult{Tags: []string{p.tag}}, nil
}

// Plugins score after the load provider, so they see load:backpressure.
func TestPluginsSeeTheLoadTag(t *testing.T) {
	var saw []string
	providers := signalProviders([]engine.SignalProvider{tagProvider{name: "behavior", tag: "behavior:x"}},
		tagProvider{name: "load", tag: "load:backpressure"}, []engine.SignalProvider{tagProvider{name: "plugin", saw: &saw}})
	_ = engine.New(nil, nil, providers...).Evaluate(context.Background(), engine.RequestMeta{})
	if !slices.Equal(saw, []string{"behavior:x", "load:backpressure"}) {
		t.Fatalf("the plugin saw %v, want the built-in and load tags", saw)
	}
}

// Black-box HTTP test verifying buildProxy wires behavior.Engine as a DecisionObserver:
// flooding a policy:allow beacon path does not trigger burst challenges on real pages, while
// flooding a normal path still trips the burst bucket.
func TestPolicyAllowBeaconsDoNotTripBurstBucket(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	keys := filepath.Join(t.TempDir(), "keys.json")
	if err := runKeygen([]string{"--out", keys}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	yml := fmt.Sprintf(`version: 1
server:
  proxy:
    routes:
      - name: default
        upstream: %q
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  token:
    signing_keys_file: %q
behavior:
  enabled: true
  max_entries: 1000
  buckets:
    - {name: request_burst, scope: ip, window: 1m, limit: 3, score_delta: 45}
policies:
  profiles:
    default:
      rules:
        - {id: allow-beacon, paths: ["/beacon"], action: allow}
`, origin.URL, keys)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	t.Cleanup(rt.close)
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()

	get := func(path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Accept", "text/html")
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// Flood the policy-allowed /beacon well past the 3-request burst limit.
	for range 10 {
		if code, body := get("/beacon"); code != http.StatusOK || body != "origin-ok" {
			t.Fatalf("GET /beacon = %d %q, want 200 origin-ok", code, body)
		}
	}
	// Real page requests still get the full 3-request budget before the 4th is challenged.
	for range 3 {
		if code, body := get("/"); code != http.StatusOK || body != "origin-ok" {
			t.Fatalf("GET / = %d %q, want 200 origin-ok after policy-allow beacons", code, body)
		}
	}
	if code, body := get("/"); code == http.StatusOK || !strings.Contains(body, "/.well-known/aegis/verify") {
		t.Fatalf("4th GET / = %d %q, want PoW challenge from request_burst", code, body)
	}
}

// registerDetector registers the test detector once; its factory keeps what it was handed.
func registerDetector() {
	registerTestDetector.Do(func() {
		plugin.RegisterSignalProvider("test_detector", func(env plugin.Env) (*testDetector, error) {
			testDetectorStore.Store(&env.Store)
			testDetectorRep.Store(&env)
			return theTestDetector, nil
		})
	})
}

// A registered detector that also observes responses sees the origin's reply through the real
// proxy and can keep a header from the client.
func TestRegisteredPluginObservesResponses(t *testing.T) {
	registerDetector()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Header().Set("X-Plugin-Test-Cost", "9") }))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\n", origin.URL)))
	if err != nil {
		t.Fatal(err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	before := theTestDetector.costs.Load()
	resp, err := srv.Client().Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if theTestDetector.costs.Load() != before+1 || resp.Header.Get("X-Plugin-Test-Cost") != "" {
		t.Fatalf("observed %d, client header %q", theTestDetector.costs.Load()-before, resp.Header.Get("X-Plugin-Test-Cost"))
	}
}
