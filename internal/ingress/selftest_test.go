package ingress_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// selfTestChallenger records the decision it was asked to challenge and reports a pass of passTier.
type selfTestChallenger struct {
	stubVerifyChallenger
	passTier engine.Action
	got      *engine.Decision
}

func (c selfTestChallenger) CheckPass(http.ResponseWriter, *http.Request, engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	if c.passTier == "" {
		return engine.TokenClaims{}, ""
	}
	return engine.TokenClaims{ClearedTier: string(c.passTier)}, engine.TokenValid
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
	}{
		{"no pass gets PoW", "", "", http.StatusForbidden, engine.ActionPoW},
		{"metarefresh on request", "?kind=metarefresh", "", http.StatusForbidden, engine.ActionMetaRefresh},
		{"metarefresh pass does not clear PoW", "", engine.ActionMetaRefresh, http.StatusForbidden, engine.ActionPoW},
		{"PoW pass shows the passed page", "", engine.ActionPoW, http.StatusOK, ""},
		{"PoW pass also clears metarefresh", "?kind=metarefresh", engine.ActionPoW, http.StatusOK, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got engine.Decision
			chal := selfTestChallenger{passTier: tc.pass, got: &got}
			w := httptest.NewRecorder()
			r := httptest.NewRequest(http.MethodGet, "https://a.example"+ingress.SelfTestPath(chal)+tc.query, nil)
			ingress.ServeSelfTest(w, r, engine.RequestMeta{Host: "a.example"}, eng, chal, nil, nil, telemetry.NewMetrics())
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", w.Code, tc.wantCode)
			}
			checkSelfTestOutcome(t, w.Body.String(), got, tc.wantAction, sp.PowMin)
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
	case got.Action != want || got.Mode != engine.ModeEnforce || got.Reason != "self-test":
		t.Fatalf("challenged decision = %+v, want %s in enforce mode", got, want)
	case want == engine.ActionPoW && got.Difficulty != powMin:
		t.Fatalf("difficulty = %d, want pow_difficulty.min %d", got.Difficulty, powMin)
	}
}
