package ingress_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// selfTestChallenger records the decision it was asked to challenge and reports a pass of passTier.
type selfTestChallenger struct {
	stubVerifyChallenger
	passTier engine.Action
	passAge  time.Duration // how long ago the pass was issued
	got      *engine.Decision
}

func (c selfTestChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	if c.passTier == "" {
		return engine.TokenClaims{}, ""
	}
	return engine.TokenClaims{ClearedTier: string(c.passTier), IssuedAt: time.Now().Add(-c.passAge)}, engine.TokenValid
}

func (c selfTestChallenger) Challenge(w http.ResponseWriter, _ *http.Request, _ engine.RequestMeta, dec engine.Decision) (int, bool) {
	*c.got = dec
	w.WriteHeader(http.StatusForbidden)
	return http.StatusForbidden, true
}

func TestSelfTestChallengesInEnforceModeUntilPassed(t *testing.T) {
	eng := engine.New(nil, nil)
	sp := engine.DefaultScoringPolicy()
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeShadow, Scoring: sp}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	cases := []struct {
		name, query string
		pass        engine.Action
		wantCode    int
		wantAction  engine.Action
		age         time.Duration
	}{
		{"no pass gets PoW", "", "", http.StatusForbidden, engine.ActionPoW, 0},
		{"metarefresh on request", "?kind=metarefresh", "", http.StatusForbidden, engine.ActionMetaRefresh, 0},
		{"metarefresh pass does not clear PoW", "", engine.ActionMetaRefresh, http.StatusForbidden, engine.ActionPoW, 0},
		{"PoW pass shows the passed page", "", engine.ActionPoW, http.StatusOK, "", 0},
		{"PoW pass also clears metarefresh", "?kind=metarefresh", engine.ActionPoW, http.StatusOK, "", 0},
		{"self-test pass shows the passed page", "", "self-test:pow", http.StatusOK, "", 0},
		{"self-test metarefresh pass does not clear PoW", "", "self-test:metarefresh", http.StatusForbidden, engine.ActionPoW, 0},
		{"hold on request: PoW first", "?kind=hold", "", http.StatusForbidden, engine.ActionPoW, 0},
		{"a plain pass does not clear the hold", "?kind=hold", "self-test:pow", http.StatusForbidden, engine.ActionPoW, 0},
		{"hold pass just now shows the passed page", "?kind=hold", "self-test:hold", http.StatusOK, "", 0},
		{"an older hold pass tries the hold again", "?kind=hold", "self-test:hold", http.StatusForbidden, engine.ActionPoW, 2 * time.Minute},
		{"a hold pass does not clear the code", "?kind=code", "self-test:hold", http.StatusForbidden, engine.ActionPoW, 0},
		{"code pass just now shows the passed page", "?kind=code", "self-test:code", http.StatusOK, "", 0},
		{"hold pass also clears PoW", "", "self-test:hold", http.StatusOK, "", 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got engine.Decision
			chal := selfTestChallenger{passTier: tc.pass, passAge: tc.age, got: &got}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "https://a.example"+ingress.SelfTestPath(chal)+tc.query, nil)
			ingress.ServeSelfTest(w, r, engine.RequestMeta{Host: "a.example"}, eng, chal, nil, nil, telemetry.NewMetrics())
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
			checkSelfTestOutcome(t, w.Body.String(), got, tc.wantAction, sp.PowMin)
			wantStep, _ := strings.CutPrefix(tc.query, "?kind=")
			if wantStep != "hold" && wantStep != "code" {
				wantStep = ""
			}
			if tc.wantAction != "" && got.SelfTestStep != wantStep {
				t.Fatalf("SelfTestStep = %q, want %q", got.SelfTestStep, wantStep)
			}
		})
	}
}

func checkSelfTestOutcome(t *testing.T, body string, got engine.Decision, want engine.Action, powMin int) {
	t.Helper()
	switch {
	case want == "":
		if !strings.Contains(body, "<code>a.example</code> is behind Aegis") {
			t.Fatalf("passed page = %q", body)
		}
	case got.Action != want || got.Mode != engine.ModeEnforce || got.Reason != "self-test" || !got.SelfTest:
		t.Fatalf("challenged decision = %+v, want %s in enforce mode", got, want)
	case want == engine.ActionPoW && got.Difficulty != powMin:
		t.Fatalf("difficulty = %d, want pow_difficulty.min %d", got.Difficulty, powMin)
	}
}

func TestSelfTestPassCountsNowhereElse(t *testing.T) {
	for tier, want := range map[engine.Action]engine.Action{engine.ActionPoW: engine.ActionPoW, "self-test:pow": ""} {
		var meta engine.RequestMeta
		r := httptest.NewRequest(http.MethodGet, "https://a.example/", nil)
		ingress.CheckPass(httptest.NewRecorder(), r, &meta, selfTestChallenger{passTier: tier}, nil, telemetry.NewMetrics())
		if meta.PassTier != want {
			t.Errorf("pass tier %q counted as %q on a site request, want %q", tier, meta.PassTier, want)
		}
	}
}

// Test challenges are not recorded when issued, so solving one must not offset a real unsolved challenge.
func TestSelfTestSolveIsNotRecorded(t *testing.T) {
	for selfTest, want := range map[bool]int{false: 1, true: 0} {
		rec := &countingRecorder{}
		chal := stubVerifyChallenger{res: engine.VerifyResult{Status: http.StatusSeeOther, Solved: true, SelfTest: selfTest}}
		r := httptest.NewRequest(http.MethodPost, "https://a.example"+chal.VerifyPath(), nil)
		ingress.HandleVerify(httptest.NewRecorder(), r, engine.RequestMeta{}, engine.ModeEnforce, chal, rec, nil, telemetry.NewMetrics())
		if len(rec.events) != want {
			t.Errorf("self-test %v: recorded %d events, want %d", selfTest, len(rec.events), want)
		}
	}
}
