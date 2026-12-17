package engine_test

import (
	"context"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type allowPolicy struct{}

func (allowPolicy) Name() string { return "policy" }
func (allowPolicy) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	return engine.PolicyOutcome{Action: engine.ActionAllow, Reason: "policy:allow-api"}, nil
}

// A provider's ShortCircuit ActionPoW keeps the pipeline running but leaves the request needing at
// least a proof-of-work pass: a safelist allow cannot lift it, a policy allow rule (webhooks, health
// checks) still does, a deny still wins, and a PoW pass clears it.
func TestEnginePoWFloor(t *testing.T) {
	sp := engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22}
	floor := stubProvider{name: "store", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{Tags: []string{"store:pow"}, ShortCircuit: engine.ActionPoW, Reason: "kakao 1h"}, nil
	}}
	then := func(res engine.SignalResult) stubProvider {
		return stubProvider{name: "later", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) { return res, nil }}
	}
	cases := []struct {
		name       string
		pol        engine.PolicyEvaluator
		later      engine.SignalResult
		meta       engine.RequestMeta
		want       engine.Action
		wantReason string
	}{
		{"floor alone", nil, engine.SignalResult{}, engine.RequestMeta{}, engine.ActionPoW, "kakao 1h"},
		{"later safelist allow", nil, engine.SignalResult{ShortCircuit: engine.ActionAllow, Reason: "safelist"}, engine.RequestMeta{}, engine.ActionPoW, "kakao 1h"},
		{"policy allow rule still allows", allowPolicy{}, engine.SignalResult{}, engine.RequestMeta{}, engine.ActionAllow, "policy:allow-api"},
		{"metarefresh-tier score", nil, engine.SignalResult{ScoreDelta: 25}, engine.RequestMeta{}, engine.ActionPoW, "kakao 1h"},
		{"pow pass clears it", nil, engine.SignalResult{}, engine.RequestMeta{PassTier: engine.ActionPoW, PassDifficulty: 14}, engine.ActionAllow, "pass-token"},
		{"metarefresh pass does not", nil, engine.SignalResult{}, engine.RequestMeta{PassTier: engine.ActionMetaRefresh}, engine.ActionPoW, "kakao 1h"},
		{"deny score wins", nil, engine.SignalResult{ScoreDelta: 95}, engine.RequestMeta{}, engine.ActionDeny, "score-deny"},
		{"later deny wins", nil, engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "feed"}, engine.RequestMeta{}, engine.ActionDeny, "feed"},
	}
	for _, tc := range cases {
		eng := engine.New(nil, tc.pol, floor, then(tc.later))
		if err := eng.Reload(engine.RuntimeSnapshot{Scoring: sp}); err != nil {
			t.Fatalf("Reload: %v", err)
		}
		dec := eng.Evaluate(context.Background(), tc.meta)
		if dec.Action != tc.want || dec.Reason != tc.wantReason {
			t.Errorf("%s: Evaluate = (%q, %q), want (%q, %q)", tc.name, dec.Action, dec.Reason, tc.want, tc.wantReason)
		}
		if dec.Action == engine.ActionPoW && dec.Difficulty < sp.PowMin {
			t.Errorf("%s: difficulty = %d, want at least %d", tc.name, dec.Difficulty, sp.PowMin)
		}
		if len(dec.Audit) == 0 || dec.Audit[0].Action != engine.ActionPoW || dec.Audit[0].Reason != "kakao 1h" {
			t.Errorf("%s: audit = %+v, want the store pow entry first", tc.name, dec.Audit)
		}
	}
}
