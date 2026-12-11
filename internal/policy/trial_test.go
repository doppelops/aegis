package policy_test

import (
	"context"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type fixedScore int

func (fixedScore) Name() string { return "fixed" }

func (s fixedScore) Evaluate(context.Context, *engine.EvalSnapshot) (engine.SignalResult, error) {
	return engine.SignalResult{ScoreDelta: int(s)}, nil
}

// A rule on trial reports what it would do and changes nothing else about the request.
func TestTrialRuleLeavesOtherProtectionsOn(t *testing.T) {
	trialAllow := config.RuleConfig{ID: "trial", Action: "allow", Mode: "shadow"}
	trialDeny := config.RuleConfig{ID: "trial", Action: "deny", Mode: "shadow"}
	laterDeny := config.RuleConfig{ID: "later", Action: "deny"}
	tests := []struct {
		name       string
		profile    string
		rules      []config.RuleConfig
		score      int
		wantAction engine.Action
		wantMode   engine.Mode
		wantReason string
	}{
		{"score deny still applies", "", []config.RuleConfig{trialAllow}, 100, engine.ActionDeny, engine.ModeEnforce, "score-deny"},
		{"score challenge still applies", "", []config.RuleConfig{trialDeny}, 50, engine.ActionPoW, engine.ModeEnforce, "score-pow"},
		{"later deny rule still applies", "", []config.RuleConfig{trialAllow, laterDeny}, 0, engine.ActionDeny, engine.ModeEnforce, "policy:later"},
		{"trial is reported when the request would pass", "", []config.RuleConfig{trialDeny}, 0, engine.ActionDeny, engine.ModeShadow, "policy:trial"},
		{"first trial rule is the one reported", "", []config.RuleConfig{trialDeny, {ID: "second", Action: "allow", Mode: "shadow"}}, 0, engine.ActionDeny, engine.ModeShadow, "policy:trial"},
		{"watch-only profile reports the trial rule when nothing else applies", "shadow", []config.RuleConfig{trialDeny}, 0, engine.ActionDeny, engine.ModeShadow, "policy:trial"},
		{"watch-only profile still shows what the score would do", "shadow", []config.RuleConfig{trialAllow}, 100, engine.ActionDeny, engine.ModeShadow, "score-deny"},
		{"enforced rule in a watch-only profile still enforces", "shadow", []config.RuleConfig{trialAllow, {ID: "later", Action: "deny", Mode: "enforce"}}, 0, engine.ActionDeny, engine.ModeEnforce, "policy:later"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ev := mustNew(t, config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{"p": {Enforcement: tc.profile, Rules: tc.rules}}})
			dec := engine.New(nil, ev, fixedScore(tc.score)).Evaluate(context.Background(), engine.RequestMeta{Profile: "p", Path: "/"})
			if dec.Action != tc.wantAction || dec.Mode != tc.wantMode || dec.Reason != tc.wantReason {
				t.Fatalf("decision = %s/%s/%q, want %s/%s/%q", dec.Action, dec.Mode, dec.Reason, tc.wantAction, tc.wantMode, tc.wantReason)
			}
		})
	}
}
