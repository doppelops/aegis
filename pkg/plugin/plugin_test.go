package plugin

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type provider struct {
	name string
	log  *[]string
}

func (p provider) Name() string { return p.name }
func (provider) Evaluate(context.Context, *engine.EvalSnapshot) (engine.SignalResult, error) {
	return engine.SignalResult{}, nil
}
func (p provider) Close() error { *p.log = append(*p.log, "close "+p.name); return nil }

// both is a detector that is also an OutcomeRecorder.
type both struct{ provider }

func (both) RecordStatus(engine.RequestMeta, int)                       {}
func (both) RecordEvent(engine.Event)                                   {}
func (both) RecordTokenBinding(engine.RequestMeta, string, uint64) bool { return false }
func (both) AllowVerify(engine.RequestMeta) bool                        { return true }

type check struct{}

func (check) Name() string { return "c" }
func (check) Check(*http.Request, engine.RequestMeta, engine.VerifySubmission) engine.VerifyCheckResult {
	return engine.VerifyCheckResult{}
}

type brander struct{}

func (brander) ResolveBranding(_, _ string, base engine.PageBranding) engine.PageBranding {
	return base
}

func reset(t *testing.T) {
	t.Helper()
	registry.Lock()
	saved := registry.entries
	registry.entries = nil
	registry.Unlock()
	t.Cleanup(func() { registry.Lock(); registry.entries = saved; registry.Unlock() })
}

func TestBuildMakesPluginsInOrderAndClosesThemBackwards(t *testing.T) {
	reset(t)
	var log []string
	RegisterSignalProvider("a", func(Env) (provider, error) { return provider{"a", &log}, nil })
	RegisterSignalProvider("b", func(Env) (both, error) { return both{provider{"b", &log}}, nil })
	RegisterVerifyCheck("c", func(Env) (check, error) { return check{}, nil })
	RegisterBrandingResolver("d", func(Env) (brander, error) { return brander{}, nil })
	s, err := Build(Env{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Providers) != 2 || s.Providers[0].Name() != "a" || s.Providers[1].Name() != "b" {
		t.Fatalf("providers = %v", s.Providers)
	}
	if len(s.Recorders) != 1 || len(s.Checks) != 1 || len(s.Branding) != 1 {
		t.Fatalf("recorders %d checks %d branding %d, want 1 each", len(s.Recorders), len(s.Checks), len(s.Branding))
	}
	if err := s.Close(); err != nil || !slices.Equal(log, []string{"close b", "close a"}) {
		t.Fatalf("close = %v %v, want b then a", err, log)
	}
}

func TestBuildFailureClosesWhatWasBuilt(t *testing.T) {
	reset(t)
	var log []string
	RegisterSignalProvider("a", func(Env) (provider, error) { return provider{"a", &log}, nil })
	RegisterOutcomeRecorder("bad", func(Env) (both, error) { return both{}, errors.New("no key") })
	if _, err := Build(Env{}); err == nil || !slices.Equal(log, []string{"close a"}) {
		t.Fatalf("err %v log %v, want an error and a closed", err, log)
	}
}

func TestRegisterTwicePanics(t *testing.T) {
	reset(t)
	RegisterVerifyCheck("c", func(Env) (check, error) { return check{}, nil })
	defer func() {
		if recover() == nil {
			t.Fatal("a second registration under the same name did not panic")
		}
	}()
	RegisterVerifyCheck("c", func(Env) (check, error) { return check{}, nil })
}

type responder struct{ id string }

func (responder) ObserveResponse(context.Context, engine.RequestMeta, engine.Decision, int, http.Header) {
}

// budget is a detector that also sees origin responses, as a spend budget would.
type budget struct{ provider }

func (budget) ObserveResponse(context.Context, engine.RequestMeta, engine.Decision, int, http.Header) {
}
func (budget) Observe(context.Context, engine.RequestMeta, engine.Decision) {}

// A response observer registers on its own, and a detector that also observes responses is wired as
// one with no second registration, once each.
func TestResponseObservers(t *testing.T) {
	reset(t)
	var log []string
	RegisterResponseObserver("r", func(Env) (responder, error) { return responder{"r"}, nil })
	RegisterSignalProvider("b", func(Env) (budget, error) { return budget{provider{"b", &log}}, nil })
	RegisterSignalProvider("a", func(Env) (provider, error) { return provider{"a", &log}, nil })
	s, err := Build(Env{})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Responses) != 2 || s.Responses[0] != (responder{"r"}) || len(s.Providers) != 2 {
		t.Fatalf("responses %v providers %d", s.Responses, len(s.Providers))
	}
	if _, ok := s.Responses[1].(budget); !ok {
		t.Fatalf("the detector was not wired as a response observer: %v", s.Responses)
	}
	if len(s.Observers) != 1 {
		t.Fatalf("the detector was not wired as a decision observer: %v", s.Observers)
	}
}
