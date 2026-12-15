package engine_test

import (
	"context"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type observerFunc func(context.Context, engine.RequestMeta, engine.Decision)

func (f observerFunc) Observe(ctx context.Context, meta engine.RequestMeta, dec engine.Decision) {
	f(ctx, meta, dec)
}

func TestDecisionObserverSeesFinalDecisionAndAllocatesNothing(t *testing.T) {
	var seenAction engine.Action
	var seenScore int
	eng := engine.New(nil, modePolicy{engine.PolicyOutcome{Action: engine.ActionDeny, Reason: "policy:block", ScoreDelta: 50}})
	eng.AddDecisionObserver(observerFunc(func(_ context.Context, _ engine.RequestMeta, dec engine.Decision) {
		seenAction, seenScore = dec.Action, dec.Score
	}))
	dec := eng.Evaluate(t.Context(), engine.RequestMeta{Method: "GET", Path: "/secret"})
	if seenAction != engine.ActionDeny || seenScore != 50 || dec.Action != engine.ActionDeny {
		t.Fatalf("observer saw action=%q score=%d dec=%+v", seenAction, seenScore, dec)
	}

	quiet := engine.New(nil, nil, addScore(0))
	quiet.AddDecisionObserver(observerFunc(func(context.Context, engine.RequestMeta, engine.Decision) {}))
	ctx, meta := t.Context(), engine.RequestMeta{Method: "GET", Path: "/"}
	if got := testing.AllocsPerRun(100, func() { _ = quiet.Evaluate(ctx, meta) }); got > 1 {
		t.Fatalf("allocs with DecisionObserver = %v, want <= 1", got)
	}
}
