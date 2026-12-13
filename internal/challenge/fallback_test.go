package challenge_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func fallbackHarness(t *testing.T, policy string) harness {
	t.Helper()
	return newHarness(t, 0, func(c *config.ChallengeConfig) {
		argonConfig(c)
		c.PoW.WasmFallback = policy
	})
}

type signedClaims struct {
	Nonce        string `json:"n"`
	Difficulty   int    `json:"d"`
	Fallback     string `json:"fb"`
	FallbackDiff int    `json:"fd"`
}

func claimsOf(t *testing.T, token string) signedClaims {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts", len(parts))
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var c signedClaims
	if err := json.Unmarshal(raw, &c); err != nil || c.Nonce == "" {
		t.Fatalf("payload %s: %v", raw, err)
	}
	return c
}

// issueFallback issues a challenge whose SHA-256 difficulty would be bits.
func issueFallback(t *testing.T, h harness, bits int) (string, signedClaims) {
	t.Helper()
	_, form := h.issue(t, "/", strongMeta, engine.Decision{Action: engine.ActionPoW, Difficulty: bits})
	token := form.Get("token")
	return token, claimsOf(t, token)
}

// shaAnswer returns a counter with at least bits leading zero bits and, if below > 0, fewer than below.
func shaAnswer(nonce string, bits, below int) string {
	for i := 0; ; i++ {
		s := strconv.Itoa(i)
		if challenge.PoWValid(nonce, s, bits) && (below == 0 || !challenge.PoWValid(nonce, s, below)) {
			return s
		}
	}
}

func fallbackForm(token, solution string) url.Values {
	return url.Values{"token": {token}, "solution": {solution}, "fallback": {"1"}}
}

func wantMetric(t *testing.T, h harness, line string) {
	t.Helper()
	m := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), line) {
		t.Errorf("metrics lack %s", line)
	}
}

func TestFallbackSignedDifficulty(t *testing.T) {
	for _, tc := range []struct {
		policy      string
		asked, want int
	}{
		{"sha256", 0, 16},
		{"sha256", 14, 14},
		{"sha256", 22, 22},
		{"sha256", 30, 26},
		{"sha256_harder", 0, 18},
		{"sha256_harder", 14, 16},
		{"sha256_harder", 23, 24},
		{"sha256_harder", 25, 25}, // never easier than plain sha256
		{"reject", 14, 0},
	} {
		_, c := issueFallback(t, fallbackHarness(t, tc.policy), tc.asked)
		if c.Fallback != tc.policy || c.FallbackDiff != tc.want || c.Difficulty != argonBits {
			t.Errorf("%s at %d: claims = %+v, want fd %d", tc.policy, tc.asked, c, tc.want)
		}
	}
}

func TestFallbackSolveOnce(t *testing.T) {
	h := fallbackHarness(t, "sha256")
	token, c := issueFallback(t, h, 10)
	form := fallbackForm(token, shaAnswer(c.Nonce, 10, 0))
	// The fallback is cheap to check, so it needs no Argon2id slot.
	release := h.chal.OccupyHeavySlots()
	defer release()
	rec, res := h.verify(http.MethodPost, form, strongMeta)
	if !res.Solved || res.Status != http.StatusSeeOther || res.Reason != "pow-fallback:sha256" || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("fallback = %+v cookies %v", res, rec.Result().Cookies())
	}
	wantMetric(t, h, `aegis_challenge_wasm_fallback_total{outcome="solved",policy="sha256"} 1`)
	wantVerify(t, h, form, strongMeta, http.StatusForbidden, "replayed")
}

// An answer good enough for the Argon2id bit count, or for plain sha256 under sha256_harder, is not
// good enough for the fallback. Refusing it leaves the challenge usable.
func TestFallbackCannotBeSolvedAtALowerDifficulty(t *testing.T) {
	for _, tc := range []struct {
		policy            string
		asked, easy, need int
	}{
		{"sha256", 10, argonBits, 10},
		{"sha256_harder", 10, 10, 12},
	} {
		h := fallbackHarness(t, tc.policy)
		token, c := issueFallback(t, h, tc.asked)
		wantVerify(t, h, fallbackForm(token, shaAnswer(c.Nonce, tc.easy, tc.need)), strongMeta, http.StatusForbidden, "invalid-solution")
		wantMetric(t, h, `aegis_challenge_wasm_fallback_total{outcome="rejected",policy="`+tc.policy+`"} 1`)
		if _, res := h.verify(http.MethodPost, fallbackForm(token, shaAnswer(c.Nonce, tc.need, 0)), strongMeta); !res.Solved {
			t.Fatalf("%s: full-difficulty answer = %+v", tc.policy, res)
		}
	}
}

func TestFallbackRejectPolicyKeepsChallengeUsable(t *testing.T) {
	h := fallbackHarness(t, "reject")
	good, _ := issueArgon(t, h)
	c := claimsOf(t, good.Get("token"))
	wantVerify(t, h, fallbackForm(good.Get("token"), shaAnswer(c.Nonce, 16, 0)), strongMeta, http.StatusForbidden, "wasm-required")
	wantMetric(t, h, `aegis_challenge_wasm_fallback_total{outcome="rejected",policy="reject"} 1`)
	wantVerify(t, h, good, strongMeta, http.StatusSeeOther, "")
}

func TestFallbackOnlyForArgon2id(t *testing.T) {
	h := newHarness(t, 0, nil)
	_, form := h.issue(t, "/", strongMeta, powDec)
	flagged := url.Values{"token": form["token"], "solution": form["solution"], "fallback": {"1"}}
	wantVerify(t, h, flagged, strongMeta, http.StatusForbidden, "wasm-fallback-unsupported")
	wantVerify(t, h, form, strongMeta, http.StatusSeeOther, "")
}

func TestFallbackStillRunsAutomationCheck(t *testing.T) {
	for mode, want := range map[string]string{"enforce": "automation:webdriver", "observe": "automation-observed:webdriver"} {
		h := newHarness(t, 0, func(c *config.ChallengeConfig) {
			argonConfig(c)
			c.PoW.WasmFallback = "sha256"
			c.Automation.Mode = mode
		})
		token, c := issueFallback(t, h, 10)
		form := fallbackForm(token, shaAnswer(c.Nonce, 10, 0))
		form.Set("signals", `{"wd":true}`)
		_, res := h.verify(http.MethodPost, form, strongMeta)
		if res.Reason != want || res.Solved != (mode == "observe") {
			t.Errorf("%s = %+v, want %q", mode, res, want)
		}
	}
}

// Custom templates can read the signed parameters.
func TestPageDataForCustomTemplates(t *testing.T) {
	raw, err := os.ReadFile("assets/pow.html")
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	probe := `<p id="probe">[{{.Alg}}|{{.Argon2MemKiB}}|{{.Argon2Time}}|{{.Argon2Parallelism}}|{{.WasmFallback}}|{{.FallbackDifficulty}}]</p>`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pow.html"), []byte(strings.Replace(string(raw), `<p class="site">`, probe+`<p class="site">`, 1)), 0o600); err != nil { //nolint:gosec // G703: writes into the test's own temp dir
		t.Fatalf("write template: %v", err)
	}
	for want, mutate := range map[string]func(*config.ChallengeConfig){
		"[pow-argon2id|1024|1|1|reject|0]": argonConfig,
		"[pow-argon2id|1024|1|1|sha256|10]": func(c *config.ChallengeConfig) {
			argonConfig(c)
			c.PoW.WasmFallback = "sha256"
		},
		"[pow-sha256|0|0|0||0]": nil,
	} {
		h := newHarness(t, 0, mutate)
		commit, err := h.chal.PrepareTemplates(dir)
		if err != nil {
			t.Fatalf("PrepareTemplates: %v", err)
		}
		commit()
		rec, _ := h.issue(t, "/", strongMeta, engine.Decision{Action: engine.ActionPoW, Difficulty: 10})
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page lacks %s", want)
		}
	}
}
