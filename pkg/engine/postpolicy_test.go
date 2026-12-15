package engine_test

import (
	"context"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// postPolicyStub is a stubProvider that opts in (or not) to running after the policy.
type postPolicyStub struct {
	stubProvider
	after, afterAllow bool
}

func (p postPolicyStub) RunAfterPolicy() bool { return p.after }
func (p postPolicyStub) RunAfterAllow() bool  { return p.afterAllow }

func addScore(n int) stubProvider {
	return stubProvider{name: "feed", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: n}, nil
	}}
}

// A post-policy provider sees the score the policy added, and its own score and extra bits count
// before the score is mapped to an action.
func TestPostPolicySeesThePolicyScore(t *testing.T) {
	var seen int
	eng := engine.New(nil, modePolicy{engine.PolicyOutcome{ScoreDelta: 45}},
		postPolicyStub{stubProvider: stubProvider{name: "harder", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
			seen = snap.Score
			if snap.Score < 60 {
				return engine.SignalResult{}, nil
			}
			return engine.SignalResult{Tags: []string{"harder"}, ScoreDelta: 5, ExtraBits: 2}, nil
		}}, after: true},
		addScore(15), // listed after, but runs before: only the post-policy provider waits
	)
	dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
	if seen != 60 || dec.Score != 65 || dec.ExtraBits != 2 || dec.Action != engine.ActionPoW {
		t.Fatalf("seen=%d dec=%+v", seen, dec)
	}
	// Opting out keeps the provider in its place, before the policy.
	eng = engine.New(nil, modePolicy{engine.PolicyOutcome{ScoreDelta: 45}},
		addScore(15),
		postPolicyStub{stubProvider: stubProvider{name: "early", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
			seen = snap.Score
			return engine.SignalResult{}, nil
		}}},
	)
	if eng.Evaluate(context.Background(), engine.RequestMeta{}); seen != 15 {
		t.Fatalf("opted-out provider saw %d", seen)
	}
}

// A policy that allows or denies decides the request: the post-policy providers do not run. After a
// policy challenge they do, and cannot turn it into an allow.
func TestPostPolicyRunsOnlyWhenUndecided(t *testing.T) {
	for _, tc := range []struct {
		out  engine.PolicyOutcome
		runs bool
		want engine.Action
	}{
		{engine.PolicyOutcome{Action: engine.ActionAllow, Reason: "ok"}, false, engine.ActionAllow},
		{engine.PolicyOutcome{Action: engine.ActionDeny, Reason: "no"}, false, engine.ActionDeny},
		{engine.PolicyOutcome{Action: engine.ActionPoW, Reason: "rule", Difficulty: 16}, true, engine.ActionPoW},
		{engine.PolicyOutcome{}, true, engine.ActionAllow},
	} {
		var ran bool
		eng := engine.New(nil, modePolicy{tc.out}, postPolicyStub{stubProvider: stubProvider{name: "late", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			ran = true
			return engine.SignalResult{ShortCircuit: engine.ActionAllow, Reason: "late"}, nil
		}}, after: true})
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
		if ran != tc.runs || dec.Action != tc.want || dec.Reason == "late" {
			t.Errorf("policy %q: ran=%v dec=%+v", tc.out.Action, ran, dec)
		}
	}
}

// With no policy, post-policy providers still run, and an ActionDeny decides the request with its
// wait; the providers after it do not run.
func TestPostPolicyDenyWithoutAPolicy(t *testing.T) {
	eng := engine.New(nil, nil,
		postPolicyStub{stubProvider: stubProvider{name: "pace", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "pace", RetryAfter: time.Minute}, nil
		}}, after: true},
		postPolicyStub{stubProvider: stubProvider{name: "later", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			t.Error("provider after the deny ran")
			return engine.SignalResult{}, nil
		}}, after: true},
	)
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); dec.Action != engine.ActionDeny || dec.Reason != "pace" || dec.RetryAfterSeconds() != 60 {
		t.Fatalf("dec=%+v", dec)
	}
}

// After a provider's ActionAllow or ActionDeny, a post-policy-only provider never runs. A provider
// implementing both PostPolicyProvider and PostAllowProvider runs once after ActionAllow (even when
// registered before the allow provider) and never after ActionDeny.
func TestPostPolicySkippedAfterAShortCircuit(t *testing.T) {
	postOnly := postPolicyStub{stubProvider: stubProvider{name: "post-only", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		t.Error("post-policy-only provider ran after a short-circuit")
		return engine.SignalResult{}, nil
	}}, after: true}
	for _, first := range []engine.Action{engine.ActionAllow, engine.ActionDeny} {
		eng := engine.New(nil, nil, stubProvider{name: "first", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ShortCircuit: first}, nil
		}}, postOnly)
		if dec := eng.Evaluate(t.Context(), engine.RequestMeta{}); dec.Action != first {
			t.Fatalf("%s: dec=%+v", first, dec)
		}
	}

	var calls int
	var sawAllowed bool
	both := postPolicyStub{stubProvider: stubProvider{name: "both", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
		calls++
		sawAllowed = snap.Allowed
		return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "paced", RetryAfter: 5 * time.Second}, nil
	}}, after: true, afterAllow: true}
	allowFirst := stubProvider{name: "safelist", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ShortCircuit: engine.ActionAllow, Reason: "safelist"}, nil
	}}
	// Works whether registered before or after the allow provider, and runs exactly once.
	for _, order := range [][]engine.SignalProvider{{allowFirst, both}, {both, allowFirst}} {
		calls, sawAllowed = 0, false
		eng := engine.New(nil, nil, order...)
		dec := eng.Evaluate(t.Context(), engine.RequestMeta{})
		if calls != 1 || !sawAllowed || dec.Action != engine.ActionDeny || dec.RetryAfterSeconds() != 5 {
			t.Fatalf("calls=%d sawAllowed=%v dec=%+v", calls, sawAllowed, dec)
		}
	}
	// Never runs after ActionDeny even when opting into both.
	calls = 0
	eng := engine.New(nil, nil, stubProvider{name: "ban", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "ban"}, nil
	}}, both)
	if dec := eng.Evaluate(t.Context(), engine.RequestMeta{}); calls != 0 || dec.Action != engine.ActionDeny || dec.Reason != "ban" {
		t.Fatalf("calls=%d dec=%+v", calls, dec)
	}
}

// A post-policy provider sees tags emitted by policy rules (PolicyOutcome.Tags).
func TestPostPolicySeesPolicyTags(t *testing.T) {
	var seen []string
	eng := engine.New(nil, modePolicy{engine.PolicyOutcome{Tags: []string{"custom:webmcp"}}},
		postPolicyStub{stubProvider: stubProvider{name: "pace", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
			seen = append([]string(nil), snap.Tags...)
			return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "crawler_throttle:webmcp", RetryAfter: 10 * time.Second}, nil
		}}, after: true},
	)
	dec := eng.Evaluate(t.Context(), engine.RequestMeta{})
	if len(seen) != 1 || seen[0] != "custom:webmcp" || dec.Action != engine.ActionDeny || dec.RetryAfterSeconds() != 10 {
		t.Fatalf("seen=%v dec=%+v", seen, dec)
	}
}

func TestPostPolicyAddsNoAllocations(t *testing.T) {
	quiet := func() engine.SignalProvider {
		return postPolicyStub{stubProvider: stubProvider{name: "quiet", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{}, nil
		}}, after: true}
	}
	ctx, meta := context.Background(), engine.RequestMeta{Method: "GET", Path: "/"}
	base := engine.New(nil, nil, addScore(0))
	with := engine.New(nil, nil, addScore(0), quiet())
	want := testing.AllocsPerRun(100, func() { _ = base.Evaluate(ctx, meta) })
	if got := testing.AllocsPerRun(100, func() { _ = with.Evaluate(ctx, meta) }); got > want || got > 1 {
		t.Fatalf("allocs with a post-policy provider = %v, without = %v", got, want)
	}
}
