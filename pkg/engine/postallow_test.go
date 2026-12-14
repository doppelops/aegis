package engine_test

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// postAllowStub is a stubProvider that opts in (or not) to running after an allow.
type postAllowStub struct {
	stubProvider
	after bool
}

func (p postAllowStub) RunAfterAllow() bool { return p.after }

func allowAll(*engine.EvalSnapshot) (engine.SignalResult, error) {
	return engine.SignalResult{ShortCircuit: engine.ActionAllow, Reason: "safe", RetryAfter: time.Minute}, nil
}

type policyCounter struct{ ran *int }

func (policyCounter) Name() string { return "policy" }
func (p policyCounter) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	*p.ran++
	return engine.PolicyOutcome{}, nil
}

// An allow never carries a wait, and the policy is still skipped.
func TestPostAllowKeepsTheAllow(t *testing.T) {
	var ran, policyRan int
	eng := engine.New(nil, policyCounter{&policyRan},
		stubProvider{name: "safe", fn: allowAll},
		postAllowStub{stubProvider{name: "tagger", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
			ran++
			if !snap.Allowed {
				t.Error("post-allow provider saw Allowed false")
			}
			return engine.SignalResult{Tags: []string{"seen"}, ShortCircuit: engine.ActionAllow}, nil
		}}, true},
		postAllowStub{stubProvider{name: "off", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			t.Error("provider with RunAfterAllow false ran after an allow")
			return engine.SignalResult{}, nil
		}}, false},
	)
	dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
	if dec.Action != engine.ActionAllow || dec.Reason != "safe" || dec.RetryAfter != 0 || dec.RetryAfterSeconds() != 0 || ran != 1 || policyRan != 0 || len(dec.Audit) != 2 {
		t.Fatalf("dec=%+v ran=%d policyRan=%d", dec, ran, policyRan)
	}
}

func TestPostAllowDenyOverridesTheAllow(t *testing.T) {
	eng := engine.New(nil, nil,
		stubProvider{name: "safe", fn: allowAll},
		postAllowStub{stubProvider{name: "broken", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{}, errors.New("down")
		}}, true},
		postAllowStub{stubProvider{name: "pace", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "pace", RetryAfter: 2 * time.Hour}, nil
		}}, true},
		postAllowStub{stubProvider{name: "later", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			t.Error("provider after the overriding deny ran")
			return engine.SignalResult{}, nil
		}}, true},
	)
	dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
	if dec.Action != engine.ActionDeny || dec.Reason != "pace" || dec.RetryAfter != engine.MaxRetryAfter || dec.RetryAfterSeconds() != 3600 || dec.Audit[1].Reason != engine.ReasonProviderError {
		t.Fatalf("dec=%+v", dec)
	}
}

func TestNothingRunsAfterADeny(t *testing.T) {
	eng := engine.New(nil, nil,
		stubProvider{name: "ban", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "ban"}, nil
		}},
		postAllowStub{stubProvider{name: "pace", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			t.Error("post-allow provider ran after a deny")
			return engine.SignalResult{}, nil
		}}, true},
	)
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); dec.Action != engine.ActionDeny || dec.RetryAfterSeconds() != 0 {
		t.Fatalf("dec=%+v", dec)
	}
}

func TestPostAllowRunsOnceInTheNormalFlow(t *testing.T) {
	var ran int
	eng := engine.New(nil, nil, postAllowStub{stubProvider{name: "pace", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
		ran++
		if snap.Allowed {
			t.Error("Allowed set with no allow")
		}
		return engine.SignalResult{ShortCircuit: engine.ActionDeny, RetryAfter: -time.Second}, nil
	}}, true})
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); ran != 1 || dec.RetryAfter != 0 || dec.RetryAfterSeconds() != 0 {
		t.Fatalf("ran=%d dec=%+v", ran, dec)
	}
}

func TestRetryAfterSecondsRoundsUp(t *testing.T) {
	for in, want := range map[time.Duration]int{
		time.Nanosecond: 1, time.Second: 1, 1001 * time.Millisecond: 2, engine.MaxRetryAfter: 3600, 2 * engine.MaxRetryAfter: 3600,
		time.Duration(math.MaxInt64): 3600,
	} {
		if got := (engine.Decision{Action: engine.ActionDeny, RetryAfter: in}).RetryAfterSeconds(); got != want {
			t.Errorf("RetryAfterSeconds(%v) = %d, want %d", in, got, want)
		}
	}
	if got := (engine.Decision{Action: engine.ActionPoW, RetryAfter: time.Minute}).RetryAfterSeconds(); got != 0 {
		t.Errorf("a challenge reported a wait of %d", got)
	}
}

func TestPostAllowAddsNoAllocations(t *testing.T) {
	safe := stubProvider{name: "safe", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ShortCircuit: engine.ActionAllow}, nil
	}}
	quiet := postAllowStub{stubProvider{name: "quiet", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{}, nil
	}}, true}
	ctx, meta := context.Background(), engine.RequestMeta{}
	base := engine.New(nil, nil, safe)
	with := engine.New(nil, nil, safe, quiet)
	want := testing.AllocsPerRun(100, func() { _ = base.Evaluate(ctx, meta) })
	if got := testing.AllocsPerRun(100, func() { _ = with.Evaluate(ctx, meta) }); got > want {
		t.Fatalf("allocs with a post-allow provider = %v, without = %v", got, want)
	}
}
