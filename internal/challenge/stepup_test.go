package challenge_test

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func stepUpHarness(t *testing.T) harness {
	t.Helper()
	return newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode = "step_up"
		c.Interaction.Mode = "step_up"
	})
}

// stepPage follows a step-up answer to the hold page and returns a solved form for it.
func stepPage(t *testing.T, h harness, next string) url.Values {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, next, nil)
	rec := httptest.NewRecorder()
	if res := h.chal.Verify(rec, req, strongMeta); !res.Page || rec.Code != http.StatusOK {
		t.Fatalf("step page = %d %+v, want 200", rec.Code, res)
	}
	body := rec.Body.String()
	if !strings.Contains(body, `id="aegis-hold"`) || !strings.Contains(body, `data-hold-ms="2000"`) {
		t.Fatal("step page has no hold button")
	}
	tok, m := tokenRe.FindStringSubmatch(body), nonceRe.FindStringSubmatch(body)
	form := url.Values{"token": {html.UnescapeString(tok[1])}}
	bits, _ := strconv.Atoi(m[2])
	for i := 0; ; i++ {
		sum := sha256.Sum256([]byte(m[1] + ":" + strconv.Itoa(i)))
		if binary.BigEndian.Uint32(sum[:4])>>(32-bits) == 0 {
			form.Set("solution", strconv.Itoa(i))
			break
		}
	}
	form.Set("interaction", `{"n":"`+m[1][:8]+`","u":0,"f":["held"]}`)
	return form
}

func post(h harness, form url.Values) engine.VerifyResult {
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	return h.chal.Verify(httptest.NewRecorder(), req, strongMeta)
}

// stepUp answers a first challenge with webdriver signals and returns where the visitor is sent.
func stepUp(t *testing.T, h harness) string {
	t.Helper()
	rec, res := answer(t, h, powDec, `{"wd":true}`, true)
	var out struct{ Next string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !res.StepUp || res.Solved || len(rec.Result().Cookies()) != 0 || res.Reason != "automation-stepup:webdriver" || !strings.Contains(out.Next, "verify?step=") {
		t.Fatalf("result = %+v next %q, want a step-up with no pass", res, out.Next)
	}
	return out.Next
}

func TestStepUpSendsSuspiciousVisitorsToTheHold(t *testing.T) {
	h := stepUpHarness(t)
	if _, res := answer(t, h, powDec, cleanSignals, true); !res.Solved {
		t.Fatalf("an ordinary visitor was not passed: %+v", res)
	}
	form := stepPage(t, h, stepUp(t, h))
	form.Set("signals", `{"wd":true}`)
	h.clk.now = h.clk.now.Add(2 * time.Second)
	// The hold step still sees webdriver (it never changes), but now only notes it.
	if res := post(h, form); !res.Solved || res.Reason != "stepup:hold; automation-observed:webdriver" {
		t.Fatalf("held answer = %+v, want a pass", res)
	}
	if res := post(h, form); res.Solved {
		t.Fatal("a hold answer was accepted twice")
	}
}

func TestHoldStepRefusesWhatIsNotAHold(t *testing.T) { // with no code step after it
	for _, tc := range []struct {
		name   string
		wait   time.Duration
		report func(n string) string
	}{
		{"answered too soon", time.Second, func(n string) string { return `{"n":"` + n + `","u":0,"f":["held"]}` }},
		{"never held", 2 * time.Second, func(n string) string { return `{"n":"` + n + `","u":0,"f":[]}` }},
		{"scripted press", 2 * time.Second, func(n string) string { return `{"n":"` + n + `","u":1,"f":["held"]}` }},
		{"report from another challenge", 2 * time.Second, func(string) string { return `{"n":"aaaaaaaa","u":0,"f":["held"]}` }},
		{"no report", 2 * time.Second, func(string) string { return "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newHarness(t, 0, func(c *config.ChallengeConfig) {
				c.Automation.Mode, c.Interaction.Mode, c.StepUp.Code = "step_up", "step_up", "off"
			})
			form := stepPage(t, h, stepUp(t, h))
			var rep struct{ N string }
			_ = json.Unmarshal([]byte(form.Get("interaction")), &rep)
			form.Set("interaction", tc.report(rep.N))
			h.clk.now = h.clk.now.Add(tc.wait)
			if res := post(h, form); res.Solved || res.Status != http.StatusForbidden || res.Reason != "hold:not_held" {
				t.Fatalf("result = %+v, want 403 hold:not_held", res)
			}
		})
	}
}

func TestHoldStepStillRefusesOnAnEnforcingCheck(t *testing.T) {
	h := stepUpHarness(t)
	h.chal.AddVerifyCheck(fakeCheck{name: "probe"})
	next := stepUp(t, h)
	h.chal.AddVerifyCheck(fakeCheck{name: "late", result: engine.VerifyCheckResult{Tags: []string{"x"}, Reject: true}})
	form := stepPage(t, h, next)
	h.clk.now = h.clk.now.Add(2 * time.Second)
	if res := post(h, form); res.Solved || res.Reason != "late:x" {
		t.Fatalf("result = %+v, want 403 late:x", res)
	}
}

func TestStepPageNeedsAStepToken(t *testing.T) {
	h := stepUpHarness(t)
	_, form := h.issue(t, "/", strongMeta, powDec) // a first-challenge token is not a step token
	req := httptest.NewRequest(http.MethodGet, "/.well-known/aegis/verify?step="+url.QueryEscape(form.Get("token")), nil)
	if res := h.chal.Verify(httptest.NewRecorder(), req, strongMeta); res.Status != http.StatusForbidden || res.Page {
		t.Fatalf("result = %+v, want 403", res)
	}
}

// The self-test address can send anyone to the hold step, so an operator can try it.
func TestSelfTestHoldStep(t *testing.T) {
	h := newHarness(t, 0, nil) // every check off
	dec := engine.Decision{Action: engine.ActionPoW, Difficulty: 4, SelfTest: true, SelfTestStep: "hold"}
	_, form := h.issue(t, "/.well-known/aegis/test?kind=hold", strongMeta, dec)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	res := h.chal.Verify(rec, req, strongMeta)
	var out struct{ Next string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !res.StepUp || !res.SelfTest || res.Reason != "self-test-stepup" {
		t.Fatalf("result = %+v, want a self-test step-up", res)
	}
	hold := stepPage(t, h, out.Next)
	h.clk.now = h.clk.now.Add(2 * time.Second)
	if res := post(h, hold); !res.Solved || !res.SelfTest {
		t.Fatalf("held answer = %+v, want a self-test pass", res)
	}
}
