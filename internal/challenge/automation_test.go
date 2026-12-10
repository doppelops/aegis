package challenge_test

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const cleanSignals = `{"wd":false,"hl":false,"ag":[],"zw":false,"nl":false}`

func automationHarness(t *testing.T, mode string) harness {
	t.Helper()
	return newHarness(t, 0, func(c *config.ChallengeConfig) { c.Automation.Mode = mode })
}

// answer solves a fresh challenge and submits it with signals ("" omits the field), by script or by form.
func answer(t *testing.T, h harness, dec engine.Decision, signals string, scripted bool) (*httptest.ResponseRecorder, engine.VerifyResult) {
	t.Helper()
	_, form := h.issue(t, "/", strongMeta, dec)
	if form == nil {
		t.Fatal("no form on the challenge page")
	}
	if signals != "" {
		form.Set("signals", signals)
	}
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if scripted {
		req.Header.Set("Accept", "application/json")
	}
	rec := httptest.NewRecorder()
	return rec, h.chal.Verify(rec, req, strongMeta)
}

func TestAutomationEnforce(t *testing.T) {
	h := automationHarness(t, "enforce")
	for _, tc := range []struct {
		name     string
		signals  string
		scripted bool
		reason   string // "" means the answer is accepted
	}{
		{"ordinary browser", cleanSignals, true, ""},
		{"unknown fields", `{"wd":false,"extra":{"a":1}}`, true, ""},
		{"webdriver", `{"wd":true}`, true, "automation:webdriver"},
		{"webdriver by form post", `{"wd":true}`, false, "automation:webdriver"},
		{"headless", `{"hl":true}`, true, "automation:headless_ua"},
		{"selenium variable", `{"ag":["cdc_adoQpoasnfa76pfcZLmcfl_Array"]}`, true, "automation:automation_global"},
		{"playwright variable", `{"ag":["__playwright__binding__"]}`, true, "automation:automation_global"},
		{"one weak signal", `{"zw":true}`, true, ""},
		{"two weak signals", `{"zw":true,"nl":true}`, true, "automation:zero_window,no_languages"},
		{"missing from script", "", true, ""},
		{"missing from form post", "", false, ""},
		{"not JSON", "<script>", true, ""},
		{"oversized", `{"wd":false,"pad":"` + strings.Repeat("x", 600) + `"}`, true, ""},
		{"wrong types", `{"wd":"yes"}`, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec, res := answer(t, h, powDec, tc.signals, tc.scripted)
			if tc.reason == "" {
				if !res.Solved || res.Reason != "pow" || len(rec.Result().Cookies()) != 1 {
					t.Fatalf("accepted answer = %+v", res)
				}
				return
			}
			if res.Solved || res.Status != http.StatusForbidden || res.Reason != tc.reason || len(rec.Result().Cookies()) != 0 {
				t.Fatalf("result = %+v cookies %v, want 403 %q and no cookie", res, rec.Result().Cookies(), tc.reason)
			}
		})
	}
}

// With a low threshold the weak "missing" and "unreadable" signals are enough, but a plain form post
// without the field (a custom or fallback page) is still not penalized.
func TestAutomationMissingAndMalformed(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.Automation.Mode, c.Automation.Threshold = "enforce", 40 })
	for signals, want := range map[string]string{
		"":  "automation:missing_signals",
		"{": "automation:malformed_signals",
		`{"pad":"` + strings.Repeat("x", 600) + `"}`: "automation:malformed_signals",
	} {
		if _, res := answer(t, h, powDec, signals, true); res.Reason != want {
			t.Errorf("%.20q: reason = %q, want %q", signals, res.Reason, want)
		}
	}
	if _, res := answer(t, h, powDec, "", false); !res.Solved {
		t.Fatalf("form post without signals = %+v, want accepted", res)
	}
}

func TestAutomationObserve(t *testing.T) {
	h := automationHarness(t, "observe")
	rec, res := answer(t, h, powDec, `{"wd":true,"hl":true}`, true)
	if !res.Solved || res.Status != http.StatusOK || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("observe = %+v, want a pass", res)
	}
	if res.Reason != "automation-observed:webdriver,headless_ua" {
		t.Fatalf("reason = %q", res.Reason)
	}
	m := httptest.NewRecorder()
	h.metrics.Handler().ServeHTTP(m, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(m.Body.String(), `aegis_automation_detected_total{mode="observe"} 1`) {
		t.Fatal("observe detection not counted")
	}
}

func TestAutomationOffIgnoresSignals(t *testing.T) {
	h := newHarness(t, 0, nil) // the default
	if _, res := answer(t, h, powDec, `{"wd":true,"hl":true}`, true); !res.Solved || res.Reason != "pow" {
		t.Fatalf("off = %+v, want a plain pass", res)
	}
}

func TestAutomationSkipsMetaRefresh(t *testing.T) {
	h := automationHarness(t, "enforce")
	rec, _ := h.issue(t, "/", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	m := regexp.MustCompile(`url=[^"]*token=([^"&]+)`).FindStringSubmatch(rec.Body.String())
	if m == nil {
		t.Fatal("no metarefresh token on the page")
	}
	token, err := url.QueryUnescape(html.UnescapeString(m[1]))
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	if _, res := h.verify(http.MethodGet, url.Values{"token": {token}, "signals": {`{"wd":true}`}}, strongMeta); !res.Solved {
		t.Fatalf("metarefresh = %+v, want accepted", res)
	}
}

// A wrong answer is refused for being wrong: the detector tells nothing to a client that did no work.
func TestAutomationRunsOnlyAfterProofOfWork(t *testing.T) {
	h := automationHarness(t, "enforce")
	_, form := h.issue(t, "/", strongMeta, powDec)
	form.Set("solution", "not-a-number")
	form.Set("signals", `{"wd":true}`)
	if _, res := h.verify(http.MethodPost, form, strongMeta); res.Reason != "invalid-solution" {
		t.Fatalf("reason = %q, want invalid-solution", res.Reason)
	}
}

// The built-in page sends the field both with fetch() and in its fallback form.
func TestDefaultPageSendsSignals(t *testing.T) {
	h := newHarness(t, 0, nil)
	rec, _ := h.issue(t, "/", strongMeta, powDec)
	for _, want := range []string{`name="signals"`, `body.set("signals"`, `form.elements.signals.value = automationSignals()`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("page does not contain %s", want)
		}
	}
}
