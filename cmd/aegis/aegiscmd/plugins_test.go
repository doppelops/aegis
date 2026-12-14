package aegiscmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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
type testDetector struct{ statuses, closed atomic.Int64 }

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

var (
	registerTestDetector sync.Once
	theTestDetector      = &testDetector{}
	testDetectorStore    atomic.Pointer[engine.StateStore] // what the factory was handed
)

// A registered plugin is wired in by buildProxy: it scores requests, records their outcomes, and is
// closed at shutdown, without any change to Aegis's own code.
func TestRegisteredPluginIsWiredIn(t *testing.T) {
	registerTestDetector.Do(func() {
		plugin.RegisterSignalProvider("test_detector", func(env plugin.Env) (*testDetector, error) {
			testDetectorStore.Store(&env.Store)
			return theTestDetector, nil
		})
	})
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\n", origin.URL)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil)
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
	before, closedBefore := theTestDetector.statuses.Load(), theTestDetector.closed.Load()
	if got := status("Mozilla/5.0"); got != http.StatusOK {
		t.Fatalf("ordinary visit = %d, want 200", got)
	}
	if got := status(testDetectorUA); got != http.StatusForbidden {
		t.Fatalf("visit the plugin denies = %d, want 403", got)
	}
	if theTestDetector.statuses.Load() == before {
		t.Fatal("the plugin, also an OutcomeRecorder, saw no outcome")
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
