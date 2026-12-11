package challenge_test

import (
	"net/http"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

// A pass says how hard the solved challenge was, and a self-test solve says it was one.
func TestPassRecordsWhatWasSolved(t *testing.T) {
	cases := []struct {
		name     string
		dec      engine.Decision
		wantTier string
		wantBits int
	}{
		{"proof of work", powDec, "pow", 4},
		{"self-test", engine.Decision{Action: engine.ActionPoW, Difficulty: 4, SelfTest: true}, "self-test:pow", 4},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 0, nil)
			_, form := h.issue(t, "/a", strongMeta, tc.dec)
			rec, res := h.verify(http.MethodPost, form, strongMeta)
			cookies := rec.Result().Cookies()
			if !res.Solved || len(cookies) != 1 || res.SelfTest != tc.dec.SelfTest {
				t.Fatalf("verify = %+v cookies=%v", res, cookies)
			}
			claims, status, err := h.codec.Verify(cookies[0].Value, mustBind(strongMeta))
			if err != nil || status != engine.TokenValid || claims.ClearedTier != tc.wantTier || claims.Difficulty != tc.wantBits {
				t.Fatalf("pass = %+v %q %v, want tier %q with %d bits", claims, status, err, tc.wantTier, tc.wantBits)
			}
		})
	}
}
