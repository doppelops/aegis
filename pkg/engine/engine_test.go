package engine_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

type stubClock struct{ now time.Time }

func (c stubClock) Now() time.Time { return c.now }

func TestEngineNewAndEvaluate(t *testing.T) {
	t.Run("nil clock defaults to SystemClock", func(t *testing.T) {
		if (engine.SystemClock{}).Now().IsZero() {
			t.Fatal("expected non-zero time from SystemClock")
		}
		eng := engine.New(nil, nil)
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{Method: "GET", Path: "/"})
		if dec.Action != engine.ActionAllow {
			t.Fatalf("action = %q, want %q", dec.Action, engine.ActionAllow)
		}
	})

	t.Run("injected clock returns allow decision", func(t *testing.T) {
		clk := stubClock{now: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}
		eng := engine.New(clk, nil)
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{
			Host:      "example.com",
			Method:    "GET",
			Path:      "/hello",
			UserAgent: "Mozilla/5.0",
		})
		if dec.Action != engine.ActionAllow || dec.Mode != engine.ModeEnforce || dec.Reason == "" || !dec.EvaluatedAt.Equal(clk.now) {
			t.Fatalf("unexpected decision: %+v (want Mode=enforce, EvaluatedAt=%v)", dec, clk.now)
		}
	})

	t.Run("reload switches enforcement mode and rejects invalid mode", func(t *testing.T) {
		eng := engine.New(stubClock{now: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)}, nil)
		if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeShadow}); err != nil {
			t.Fatalf("Reload shadow: %v", err)
		}
		if got := eng.Evaluate(context.Background(), engine.RequestMeta{}).Mode; got != engine.ModeShadow {
			t.Fatalf("mode = %q, want shadow", got)
		}
		if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: "bogus"}); err == nil {
			t.Fatal("expected error for invalid enforcement mode")
		}
		if got := eng.Evaluate(context.Background(), engine.RequestMeta{}).Mode; got != engine.ModeShadow {
			t.Fatalf("failed Reload mutated active mode to %q", got)
		}
	})
}

func TestTLSInfoContextHelpers(t *testing.T) {
	if _, ok := engine.TLSInfoFromContext(context.Background()); ok {
		t.Fatal("expected false on empty context")
	}
	if _, ok := engine.TLSInfoFromContext(engine.WithTLSInfoSlot(context.Background(), nil)); ok {
		t.Fatal("expected false on nil slot")
	}
	var slot atomic.Pointer[engine.TLSInfo]
	ctx := engine.WithTLSInfoSlot(context.Background(), &slot)
	if _, ok := engine.TLSInfoFromContext(ctx); ok {
		t.Fatal("expected false before slot is populated")
	}
	slot.Store(&engine.TLSInfo{JA4: "t13d0102h2_000000000000_000000000000", ServerName: "example.com"})
	got, ok := engine.TLSInfoFromContext(ctx)
	if !ok || got.JA4 == "" || got.ServerName != "example.com" {
		t.Fatalf("TLSInfoFromContext = (%+v, %v), want populated TLSInfo", got, ok)
	}
}

type stubProvider struct {
	name string
	fn   func(snap *engine.EvalSnapshot) (engine.SignalResult, error)
}

func (p stubProvider) Name() string { return p.name }
func (p stubProvider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	return p.fn(snap)
}

func TestEngineSignalPipelineAndThresholds(t *testing.T) {
	staticTags := []string{"feed:datacenter"}
	eng := engine.New(nil, nil,
		nil, // nil providers ignored safely
		stubProvider{name: "p1", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{Tags: staticTags, ScoreDelta: 15, Reason: "dc"}, nil
		}},
		stubProvider{name: "p2", fn: func(snap *engine.EvalSnapshot) (engine.SignalResult, error) {
			if !slices.Contains(snap.Tags, "feed:datacenter") || snap.Score != 15 {
				t.Errorf("p2 saw tags=%v score=%d", snap.Tags, snap.Score)
			}
			return engine.SignalResult{Tags: []string{"extra:hit"}, ScoreDelta: 50, Reason: "combo"}, nil
		}},
	)
	dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
	if dec.Action != engine.ActionPoW || dec.Score != 65 || len(dec.Audit) != 2 {
		t.Fatalf("decision = %+v, want ActionPoW score=65 audit=2", dec)
	}
	if len(staticTags) != 1 || staticTags[0] != "feed:datacenter" {
		t.Fatalf("staticTags mutated: %v", staticTags)
	}
}

func TestEngineShortCircuitAndErrors(t *testing.T) {
	t.Run("short-circuit allow stops remaining providers", func(t *testing.T) {
		ranSecond := false
		eng := engine.New(nil, nil,
			stubProvider{name: "safe", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				return engine.SignalResult{Tags: []string{"feed:safelist"}, ShortCircuit: engine.ActionAllow, Reason: "feed:safelist"}, nil
			}},
			stubProvider{name: "block", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				ranSecond = true
				return engine.SignalResult{ScoreDelta: 100}, nil
			}},
		)
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
		if dec.Action != engine.ActionAllow || ranSecond {
			t.Fatalf("dec=%+v ranSecond=%v, want short-circuit allow", dec, ranSecond)
		}
	})

	t.Run("invalid short-circuit actions are ignored", func(t *testing.T) {
		eng := engine.New(nil, nil,
			stubProvider{name: "bogus", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				return engine.SignalResult{ShortCircuit: engine.Action("custom-unknown"), ScoreDelta: 45, Reason: "test"}, nil
			}},
		)
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
		if dec.Action != engine.ActionPoW {
			t.Fatalf("dec = %+v, want score-mapped ActionPoW", dec)
		}
	})

	t.Run("provider error fails open with error detail in audit", func(t *testing.T) {
		eng := engine.New(nil, nil,
			stubProvider{name: "broken", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				return engine.SignalResult{}, errors.New("boom")
			}},
			stubProvider{name: "next", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
				return engine.SignalResult{ScoreDelta: 25, Reason: "mild"}, nil
			}},
		)
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
		if dec.Action != engine.ActionMetaRefresh || len(dec.Audit) != 2 || dec.Audit[0].Reason != engine.ReasonProviderError || dec.Audit[0].Err != "boom" {
			t.Fatalf("dec = %+v, want metarefresh with provider-error audit", dec)
		}
	})

	t.Run("PrepareReload rejects invalid scoring policy", func(t *testing.T) {
		eng := engine.New(nil, nil)
		if _, err := eng.PrepareReload(engine.RuntimeSnapshot{
			Scoring: engine.ScoringPolicy{MetaRefresh: 0, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22},
		}); err == nil {
			t.Fatal("expected error for metarefresh=0")
		}
		if _, err := eng.PrepareReload(engine.RuntimeSnapshot{
			Scoring: engine.ScoringPolicy{MetaRefresh: 50, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22},
		}); err == nil {
			t.Fatal("expected error for inverted thresholds")
		}
		if _, err := eng.PrepareReload(engine.RuntimeSnapshot{
			Scoring: engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 24, PowMax: 14},
		}); err == nil {
			t.Fatal("expected error for inverted pow difficulty")
		}
	})
}

func TestEngineEvaluateCleanAllocs(t *testing.T) {
	eng := engine.New(nil, nil, stubProvider{name: "noop", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{}, nil
	}})
	meta := engine.RequestMeta{Method: "GET", Path: "/"}
	if allocs := testing.AllocsPerRun(100, func() { _ = eng.Evaluate(context.Background(), meta) }); allocs > 1 {
		t.Fatalf("clean Engine.Evaluate allocs = %.1f, want <= 1", allocs)
	}
}

func BenchmarkEngineEvaluateClean(b *testing.B) {
	eng := engine.New(nil, nil, stubProvider{name: "noop", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{}, nil
	}})
	meta := engine.RequestMeta{Method: "GET", Path: "/"}
	b.ReportAllocs()
	for b.Loop() {
		_ = eng.Evaluate(context.Background(), meta)
	}
}

type stubPolicy struct {
	out engine.PolicyOutcome
	err error
	ran *bool
}

func (stubPolicy) Name() string { return "policy" }
func (p stubPolicy) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	if p.ran != nil {
		*p.ran = true
	}
	if snap.Score != 15 {
		return engine.PolicyOutcome{}, errors.New("policy did not observe provider score")
	}
	return p.out, p.err
}

func TestEnginePolicyPipeline(t *testing.T) {
	dc := stubProvider{name: "feeds", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{Tags: []string{"feed:datacenter"}, ScoreDelta: 15}, nil
	}}
	ruleAudit := []engine.AuditEntry{{Provider: "policy", RuleID: "r", Reason: "policy:r"}}
	tests := []struct {
		name       string
		out        engine.PolicyOutcome
		err        error
		enforce    engine.Mode
		wantAction engine.Action
		wantMode   engine.Mode
		wantScore  int
		wantAudit  string // Reason of the final audit entry ("" = feeds entry only)
	}{
		{"weight maps to pow tier", engine.PolicyOutcome{ScoreDelta: 30, Audit: ruleAudit}, nil, engine.ModeEnforce, engine.ActionPoW, engine.ModeEnforce, 45, "policy:r"},
		{"skip_challenge collapses pow", engine.PolicyOutcome{ScoreDelta: 30, SkipChallenge: true}, nil, engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 45, ""},
		{"skip_challenge collapses metarefresh", engine.PolicyOutcome{ScoreDelta: 10, SkipChallenge: true}, nil, engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 25, ""},
		{"skip_challenge never overrides score deny", engine.PolicyOutcome{ScoreDelta: 80, SkipChallenge: true}, nil, engine.ModeEnforce, engine.ActionDeny, engine.ModeEnforce, 95, ""},
		{"skip_challenge never overrides deny rule", engine.PolicyOutcome{Action: engine.ActionDeny, SkipChallenge: true, Reason: "policy:r"}, nil, engine.ModeEnforce, engine.ActionDeny, engine.ModeEnforce, 15, ""},
		{"terminal allow ignores score", engine.PolicyOutcome{Action: engine.ActionAllow, ScoreDelta: 200}, nil, engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 215, ""},
		{"unknown policy action is ignored", engine.PolicyOutcome{Action: engine.Action("bogus")}, nil, engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 15, ""},
		{"policy pow challenge respects difficulty clamp", engine.PolicyOutcome{Action: engine.ActionPoW, Difficulty: 20, Reason: "policy:anubis:c"}, nil, engine.ModeEnforce, engine.ActionPoW, engine.ModeEnforce, 15, ""},
		{"policy pow challenge cleared by skip_challenge", engine.PolicyOutcome{Action: engine.ActionPoW, Difficulty: 20, SkipChallenge: true}, nil, engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 15, ""},
		{"policy metarefresh challenge", engine.PolicyOutcome{Action: engine.ActionMetaRefresh, Reason: "policy:anubis:mr"}, nil, engine.ModeEnforce, engine.ActionMetaRefresh, engine.ModeEnforce, 15, ""},
		{"policy mode overrides global shadow", engine.PolicyOutcome{Action: engine.ActionDeny, Mode: engine.ModeEnforce}, nil, engine.ModeShadow, engine.ActionDeny, engine.ModeEnforce, 15, ""},
		{"empty policy mode inherits global", engine.PolicyOutcome{Action: engine.ActionDeny}, nil, engine.ModeShadow, engine.ActionDeny, engine.ModeShadow, 15, ""},
		{"evaluator error fails open", engine.PolicyOutcome{Action: engine.ActionDeny}, errors.New("boom"), engine.ModeEnforce, engine.ActionAllow, engine.ModeEnforce, 15, engine.ReasonPolicyError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng := engine.New(nil, stubPolicy{out: tc.out, err: tc.err}, dc)
			if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: tc.enforce}); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
			if dec.Action != tc.wantAction || dec.Mode != tc.wantMode || dec.Score != tc.wantScore {
				t.Fatalf("decision = %+v, want action=%s mode=%s score=%d", dec, tc.wantAction, tc.wantMode, tc.wantScore)
			}
			if last := dec.Audit[len(dec.Audit)-1]; (tc.wantAudit == "") != (len(dec.Audit) == 1) || (tc.wantAudit != "" && last.Reason != tc.wantAudit) {
				t.Fatalf("audit = %+v, want final entry reason %q", dec.Audit, tc.wantAudit)
			}
		})
	}
}

func TestEnginePolicySkippedOnShortCircuit(t *testing.T) {
	for _, sc := range []engine.Action{engine.ActionAllow, engine.ActionDeny} {
		ran := false
		feed := stubProvider{name: "feeds", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ShortCircuit: sc, Reason: "feed"}, nil
		}}
		eng := engine.New(nil, stubPolicy{out: engine.PolicyOutcome{Action: engine.ActionAllow, Mode: engine.ModeShadow}, ran: &ran}, feed)
		if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); dec.Action != sc || dec.Mode != engine.ModeEnforce || ran {
			t.Fatalf("short-circuit %s: decision = %+v, policyRan = %v", sc, dec, ran)
		}
	}
}

func TestEnginePoWDifficultyAndPassTier(t *testing.T) {
	scoreProvider := func(score int) engine.SignalProvider {
		return stubProvider{name: "score", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ScoreDelta: score}, nil
		}}
	}
	sp := engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22}
	tests := []struct {
		name     string
		score    int
		pass     engine.Action
		passBits int
		want     engine.Action
		wantDiff int
	}{
		{"pow floor maps to min", 40, "", 0, engine.ActionPoW, 14},
		{"pow midpoint interpolates", 65, "", 0, engine.ActionPoW, 18},
		{"just below deny stays under max", 89, "", 0, engine.ActionPoW, 21},
		{"metarefresh carries no difficulty", 25, "", 0, engine.ActionMetaRefresh, 0},
		{"pow pass clears pow tier", 60, engine.ActionPoW, 17, engine.ActionAllow, 0},
		{"pow pass clears a demand two bits harder", 60, engine.ActionPoW, 15, engine.ActionAllow, 0},
		{"easy pow pass does not clear a much harder demand", 60, engine.ActionPoW, 14, engine.ActionPoW, 17},
		{"pass without a difficulty counts as the easiest", 40, engine.ActionPoW, 0, engine.ActionAllow, 0},
		{"pass without a difficulty does not clear a hard demand", 89, engine.ActionPoW, 0, engine.ActionPoW, 21},
		{"pow pass clears metarefresh tier", 25, engine.ActionPoW, 14, engine.ActionAllow, 0},
		{"metarefresh pass clears metarefresh tier", 25, engine.ActionMetaRefresh, 0, engine.ActionAllow, 0},
		{"metarefresh pass does not clear pow tier", 60, engine.ActionMetaRefresh, 0, engine.ActionPoW, 17},
		{"pass never overrides score deny", 95, engine.ActionPoW, 22, engine.ActionDeny, 0},
		{"unknown pass tier is ignored", 60, engine.Action("bogus"), 22, engine.ActionPoW, 17},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eng := engine.New(nil, nil, scoreProvider(tc.score))
			if err := eng.Reload(engine.RuntimeSnapshot{Scoring: sp}); err != nil {
				t.Fatalf("Reload: %v", err)
			}
			dec := eng.Evaluate(context.Background(), engine.RequestMeta{PassTier: tc.pass, PassDifficulty: tc.passBits})
			if dec.Action != tc.want || dec.Difficulty != tc.wantDiff {
				t.Fatalf("decision = %+v, want action=%s difficulty=%d", dec, tc.want, tc.wantDiff)
			}
			if tc.pass != "" && tc.want == engine.ActionAllow && dec.Reason != "pass-token" {
				t.Fatalf("reason = %q, want pass-token", dec.Reason)
			}
		})
	}

	// Equal bounds pin difficulty regardless of score.
	eng := engine.New(nil, nil, scoreProvider(70))
	if err := eng.Reload(engine.RuntimeSnapshot{Scoring: engine.ScoringPolicy{MetaRefresh: 1, PoW: 2, Deny: 100, PowMin: 9, PowMax: 9}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); dec.Difficulty != 9 {
		t.Fatalf("pinned difficulty = %d, want 9", dec.Difficulty)
	}
}

func TestEngineBypassPassOverridesCookie(t *testing.T) {
	sp := engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 22}
	burst := stubProvider{name: "behavior", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: 50, BypassPass: true, Tags: []string{"behavior:burst"}}, nil
	}}
	engBurst := engine.New(nil, nil, burst)
	if err := engBurst.Reload(engine.RuntimeSnapshot{Scoring: sp}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if dec := engBurst.Evaluate(context.Background(), engine.RequestMeta{PassTier: engine.ActionPoW}); dec.Action != engine.ActionPoW || dec.Difficulty == 0 {
		t.Fatalf("BypassPass with valid PoW pass = %+v, want ActionPoW re-challenge", dec)
	}
}

func TestEnginePolicyChallengeEdgeCases(t *testing.T) {
	dc := stubProvider{name: "feeds", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: 15}, nil
	}}
	// PoW == Deny with a policy PoW rule and default difficulty (0) must never divide by zero and must use PowMin.
	eng := engine.New(nil, stubPolicy{out: engine.PolicyOutcome{Action: engine.ActionPoW, Reason: "policy:anubis:c"}}, dc)
	if err := eng.Reload(engine.RuntimeSnapshot{Scoring: engine.ScoringPolicy{MetaRefresh: 20, PoW: 90, Deny: 90, PowMin: 14, PowMax: 22}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{}); dec.Action != engine.ActionPoW || dec.Difficulty != 14 {
		t.Fatalf("PoW==Deny policy challenge got %+v, want pow difficulty 14", dec)
	}
	// BypassPass prevents pass-token from clearing a policy CHALLENGE rule.
	burst := stubProvider{name: "behavior", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: 15, BypassPass: true}, nil
	}}
	eng2 := engine.New(nil, stubPolicy{out: engine.PolicyOutcome{Action: engine.ActionPoW, Difficulty: 18, Reason: "policy:anubis:c"}}, burst)
	if dec := eng2.Evaluate(context.Background(), engine.RequestMeta{PassTier: engine.ActionPoW}); dec.Action != engine.ActionPoW || dec.Difficulty != 18 {
		t.Fatalf("BypassPass over policy CHALLENGE got %+v, want pow difficulty 18", dec)
	}
	// Policy ActionMetaRefresh must NEVER downgrade a PoW-tier score or allow a metarefresh pass cookie to bypass PoW.
	hiScore := stubProvider{name: "feeds", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: 45}, nil
	}}
	eng3 := engine.New(nil, stubPolicy{out: engine.PolicyOutcome{Action: engine.ActionMetaRefresh, Reason: "policy:anubis:mr"}}, hiScore)
	if dec := eng3.Evaluate(context.Background(), engine.RequestMeta{PassTier: engine.ActionMetaRefresh}); dec.Action != engine.ActionPoW || dec.Reason != "score-pow" {
		t.Fatalf("metarefresh rule downgraded PoW-tier score: %+v", dec)
	}
	// Policy ActionPoW explicit difficulty (16) must NOT suppress higher score-based escalation (score 85 -> difficulty 21).
	veryHi := stubProvider{name: "behavior", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
		return engine.SignalResult{ScoreDelta: 85}, nil
	}}
	eng4 := engine.New(nil, stubPolicy{out: engine.PolicyOutcome{Action: engine.ActionPoW, Difficulty: 16, Reason: "policy:anubis:c"}}, veryHi)
	if dec := eng4.Evaluate(context.Background(), engine.RequestMeta{}); dec.Action != engine.ActionPoW || dec.Difficulty != 21 {
		t.Fatalf("explicit difficulty suppressed score escalation: got %+v, want pow difficulty 21", dec)
	}
}

// A provider can only make the proof of work harder: ExtraBits adds to the score's difficulty within
// pow_max, below zero counts as zero, and all providers together add at most MaxExtraBits.
func TestEngineExtraBits(t *testing.T) {
	sp := engine.ScoringPolicy{MetaRefresh: 20, PoW: 40, Deny: 90, PowMin: 14, PowMax: 30}
	bits := func(n int) engine.SignalProvider {
		return stubProvider{name: "bits", fn: func(*engine.EvalSnapshot) (engine.SignalResult, error) {
			return engine.SignalResult{ScoreDelta: 20, ExtraBits: n}, nil
		}}
	}
	for _, c := range []struct {
		name      string
		providers []engine.SignalProvider
		sp        engine.ScoringPolicy
		want      int
		wantExtra int
	}{
		{"none", []engine.SignalProvider{bits(0), bits(0)}, sp, 14, 0},
		{"two plus one", []engine.SignalProvider{bits(2), bits(1)}, sp, 17, 3},
		{"negative is zero", []engine.SignalProvider{bits(-5), bits(1)}, sp, 15, 1},
		{"summed cap", []engine.SignalProvider{bits(6), bits(1 << 30)}, sp, 14 + engine.MaxExtraBits, engine.MaxExtraBits},
		{"pow_max cap", []engine.SignalProvider{bits(2)}, engine.ScoringPolicy{MetaRefresh: 10, PoW: 20, Deny: 90, PowMin: 14, PowMax: 15}, 15, 2},
	} {
		eng := engine.New(nil, nil, c.providers...)
		if err := eng.Reload(engine.RuntimeSnapshot{Scoring: c.sp}); err != nil {
			t.Fatal(err)
		}
		dec := eng.Evaluate(context.Background(), engine.RequestMeta{})
		if dec.Action != engine.ActionPoW || dec.Difficulty != c.want || dec.ExtraBits != c.wantExtra {
			t.Errorf("%s: %s difficulty %d extra %d, want pow %d extra %d", c.name, dec.Action, dec.Difficulty, dec.ExtraBits, c.want, c.wantExtra)
		}
	}
}
