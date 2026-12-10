package engine_test

import (
	"context"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

type modePolicy struct{ out engine.PolicyOutcome }

func (modePolicy) Name() string { return "policy" }
func (p modePolicy) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	return p.out, nil
}

// A route's own mode outranks global and profile modes; shadow on a route also outranks rules and
// provider short-circuits, so a site being watched never blocks.
func TestRouteEnforcementPrecedence(t *testing.T) {
	deny := engine.PolicyOutcome{Action: engine.ActionDeny, Reason: "rule"}
	cases := []struct {
		name     string
		global   engine.Mode
		route    engine.Mode
		out      engine.PolicyOutcome
		banned   bool
		wantMode engine.Mode
	}{
		{"inherit global", engine.ModeEnforce, "", deny, false, engine.ModeEnforce},
		{"inherit profile shadow", engine.ModeEnforce, "", withMode(deny, engine.ModeShadow, false), false, engine.ModeShadow},
		{"route shadow beats global enforce", engine.ModeEnforce, engine.ModeShadow, deny, false, engine.ModeShadow},
		{"route shadow beats rule enforce", engine.ModeEnforce, engine.ModeShadow, withMode(deny, engine.ModeEnforce, true), false, engine.ModeShadow},
		{"route shadow beats a ban", engine.ModeEnforce, engine.ModeShadow, deny, true, engine.ModeShadow},
		{"route enforce beats global shadow", engine.ModeShadow, engine.ModeEnforce, deny, false, engine.ModeEnforce},
		{"route enforce beats profile shadow", engine.ModeEnforce, engine.ModeEnforce, withMode(deny, engine.ModeShadow, false), false, engine.ModeEnforce},
		{"rule shadow beats route enforce", engine.ModeEnforce, engine.ModeEnforce, withMode(deny, engine.ModeShadow, true), false, engine.ModeShadow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ban := stubProvider{name: "ban", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				if tc.banned {
					return engine.SignalResult{ShortCircuit: engine.ActionDeny, Reason: "ban"}, nil
				}
				return engine.SignalResult{}, nil
			}}
			eng := engine.New(nil, modePolicy{tc.out}, ban)
			snap := engine.RuntimeSnapshot{Enforcement: tc.global, Routes: []engine.Route{{Name: "site", Upstream: "http://o", Enforcement: tc.route}}}
			if err := eng.Reload(snap); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			dec := eng.Evaluate(context.Background(), engine.RequestMeta{Route: "site"})
			if dec.Action != engine.ActionDeny || dec.Mode != tc.wantMode {
				t.Fatalf("decision = %s/%s, want deny/%s", dec.Action, dec.Mode, tc.wantMode)
			}
		})
	}
}

func TestRouteEnforcementRejectsUnknownMode(t *testing.T) {
	eng := engine.New(nil, nil)
	if err := eng.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "x", Enforcement: "watch"}}}); err == nil {
		t.Fatal("Reload accepted an unknown route mode")
	}
}

func withMode(out engine.PolicyOutcome, m engine.Mode, fromRule bool) engine.PolicyOutcome {
	out.Mode, out.RuleMode = m, fromRule
	return out
}
