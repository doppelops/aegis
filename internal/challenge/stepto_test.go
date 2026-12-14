package challenge_test

import (
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// A check that steps up may ask for the code step (StepTo). "code" wins over a plain step-up whatever
// the order, unknown values mean the configured step, and with the code step off the visitor still
// gets the hold rather than a refusal.
func TestCheckStepToCode(t *testing.T) {
	hold := engine.VerifyCheckResult{Tags: []string{"band"}, StepUp: true}
	code := engine.VerifyCheckResult{Tags: []string{"band"}, StepUp: true, StepTo: engine.StepToCode}
	for _, c := range []struct {
		name     string
		codeStep string
		checks   []engine.VerifyCheckResult
		want     string
	}{
		{"code asked", "digits", []engine.VerifyCheckResult{code}, "a-stepup-code:band"},
		{"code asked by a later check", "digits", []engine.VerifyCheckResult{hold, code}, "a-stepup-code:band"},
		{"plain step-up keeps the hold", "digits", []engine.VerifyCheckResult{hold}, "a-stepup:band"},
		{"unknown step is the configured one", "digits", []engine.VerifyCheckResult{{Tags: []string{"band"}, StepUp: true, StepTo: "teleport"}}, "a-stepup:band"},
		{"code step off falls back to the hold", "off", []engine.VerifyCheckResult{code}, "a-stepup:band"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t, 0, func(cfg *config.ChallengeConfig) { cfg.StepUp.Code = c.codeStep })
			for i, res := range c.checks {
				h.chal.AddVerifyCheck(fakeCheck{name: string(rune('a' + i)), result: res})
			}
			_, res := answer(t, h, powDec, cleanSignals, true)
			if !res.StepUp || res.Solved || res.Reason != c.want {
				t.Fatalf("result = %+v, want a step-up with reason %q", res, c.want)
			}
		})
	}
}
