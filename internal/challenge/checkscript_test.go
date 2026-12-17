package challenge_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// scriptCheck is a VerifyCheck with a page script, as an add-on would register one.
type scriptCheck struct {
	fakeCheck
	epoch  uint64
	js     string
	answer string // the form field its script would write
	saw    *[]string
}

func (s scriptCheck) PageData(engine.RequestMeta, engine.Decision) string { return s.data }
func (s scriptCheck) PageScript() (uint64, string)                        { return s.epoch, s.js }

func (s scriptCheck) Check(r *http.Request, meta engine.RequestMeta, sub engine.VerifySubmission) engine.VerifyCheckResult {
	if s.saw != nil {
		*s.saw = append(*s.saw, r.Form.Get(s.answer))
	}
	return s.fakeCheck.Check(r, meta, sub)
}

func newScriptCheck(js string, got *[]engine.VerifySubmission, saw *[]string) scriptCheck {
	return scriptCheck{fakeCheck: fakeCheck{name: "probe", data: "d-7", got: got}, epoch: 1, js: js, answer: "p_ans", saw: saw}
}

func pin(js string) string {
	sum := sha256.Sum256([]byte(js))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

var perChallenge = regexp.MustCompile(`(value|data-nonce)="[^"]+"`)

// page serves a challenge and returns its body (with the per-challenge token and nonce blanked) and CSP.
func page(t *testing.T, h harness) (body, csp string) {
	t.Helper()
	rec, _ := h.issue(t, "/", strongMeta, powDec)
	return perChallenge.ReplaceAllString(rec.Body.String(), `$1=""`), rec.Header().Get("Content-Security-Policy")
}

func TestCheckScriptRunsPinnedBeforeTheSolverAndGetsItsAnswer(t *testing.T) {
	h := automationHarness(t, "off")
	var got []engine.VerifySubmission
	var saw []string
	js := `document.getElementById("aegis-pow").insertAdjacentHTML("beforeend", "");`
	h.chal.AddVerifyCheck(newScriptCheck(js, &got, &saw))
	body, csp := page(t, h)
	elem := "<script>" + js + "</script>"
	if !strings.Contains(body, `<div id="aegis-checks" hidden data-checks="{&#34;probe&#34;:&#34;d-7&#34;}"></div>`) {
		t.Fatal("page does not carry the check's data")
	}
	if i, j := strings.Index(body, elem), strings.Index(body, `"use strict"`); i < 0 || i > j {
		t.Fatalf("check script at %d, page script at %d: want it served, before the solver starts", i, j)
	}
	if !strings.Contains(csp, "; script-src "+pin(js)+" 'sha256-") {
		t.Fatalf("CSP %q does not pin the check script", csp)
	}

	_, form := h.issue(t, "/", strongMeta, powDec)
	form.Set("p_ans", "probe-answer")
	if res := post(h, form); !res.Solved {
		t.Fatalf("result = %+v, want a pass", res)
	}
	if len(got) != 1 || got[0].Data != "d-7" || len(saw) != 1 || saw[0] != "probe-answer" {
		t.Fatalf("check got %+v and answer %q, want its data and the answer", got, saw)
	}
}

func TestPageWithoutScriptsIsUnchanged(t *testing.T) {
	plain := automationHarness(t, "off")
	wantBody, wantCSP := page(t, plain)
	if strings.Contains(wantBody, "aegis-checks") {
		t.Fatal("a page with no check scripts carries check data")
	}
	h := automationHarness(t, "off")
	var got []engine.VerifySubmission
	h.chal.AddVerifyCheck(newScriptCheck("", &got, nil)) // the add-on is off
	h.chal.AddVerifyCheck(fakeDataCheck{fakeCheck{name: "plain"}})
	if body, csp := page(t, h); body != wantBody || csp != wantCSP {
		t.Fatalf("page changed with a check whose script is off:\nCSP %q\nwant %q", csp, wantCSP)
	}
	if _, res := answer(t, h, powDec, cleanSignals, true); !res.Solved || got[0].Data != "" {
		t.Fatalf("result %+v, Data %q: a check whose script was not served gets no data", res, got[0].Data)
	}
}

func TestUnsafeCheckScriptsAreNotServed(t *testing.T) {
	for name, js := range map[string]string{
		"ends the element":  `a="</script>"`,
		"upper case end":    `a="</SCRIPT "`,
		"opens an element":  `a="<script"`,
		"opens a comment":   `a="<!--"`,
		"NUL byte":          "a=\"\x00\"",
		"invalid UTF-8":     "a=\"\xff\"",
		"longer than 8 KiB": "a=\"" + strings.Repeat("x", engine.MaxVerifyCheckScriptBytes) + "\"",
	} {
		t.Run(name, func(t *testing.T) {
			_, wantCSP := page(t, automationHarness(t, "off"))
			h := automationHarness(t, "off")
			var got []engine.VerifySubmission
			h.chal.AddVerifyCheck(newScriptCheck(js, &got, nil))
			if body, csp := page(t, h); csp != wantCSP || strings.Contains(body, "aegis-checks") {
				t.Fatalf("unsafe script served: CSP %q", csp)
			}
			if _, res := answer(t, h, powDec, cleanSignals, true); !res.Solved || got[0].Data != "" {
				t.Fatalf("result %+v, Data %q, want a pass and no data", res, got[0].Data)
			}
		})
	}
}

func TestCheckScriptsAreCappedTogether(t *testing.T) {
	h := automationHarness(t, "off")
	big := func(c byte) string { return strings.Repeat(string(c), engine.MaxVerifyCheckScriptBytes) }
	for i, c := range []byte("abc") {
		chk := newScriptCheck(big(c), nil, nil)
		chk.name = "probe" + string(rune('0'+i))
		h.chal.AddVerifyCheck(chk)
	}
	_, csp := page(t, h)
	if !strings.Contains(csp, pin(big('a'))) || !strings.Contains(csp, pin(big('b'))) || strings.Contains(csp, pin(big('c'))) {
		t.Fatalf("CSP %q: want the first two scripts (16 KiB) and not the third", csp)
	}
}

func TestCheckScriptPinFollowsTheEpoch(t *testing.T) {
	h := automationHarness(t, "off")
	chk := newScriptCheck("a=1", nil, nil)
	cur := &chk
	h.chal.AddVerifyCheck(epochCheck{cur})
	if _, csp := page(t, h); !strings.Contains(csp, pin("a=1")) {
		t.Fatalf("CSP %q does not pin a=1", csp)
	}
	cur.epoch, cur.js = 2, "b=22"
	if body, csp := page(t, h); !strings.Contains(csp, pin("b=22")) || strings.Contains(csp, pin("a=1")) || !strings.Contains(body, "<script>b=22</script>") {
		t.Fatalf("CSP %q: want the new epoch's script pinned instead of the old one", csp)
	}
	cur.js = "" // turned off: no script, no pin, no data
	if body, csp := page(t, h); strings.Contains(csp, pin("b=22")) || strings.Contains(body, "aegis-checks") {
		t.Fatalf("CSP %q: a script that was turned off is still served", csp)
	}
}

// epochCheck reads its script through a pointer, so a test can rotate it.
type epochCheck struct{ *scriptCheck }

func TestCustomTemplateDecidesWhetherCheckScriptsRun(t *testing.T) {
	const form = `<form id="aegis-pow" action="{{.VerifyURL}}" data-nonce="{{.Nonce}}" data-difficulty="{{.Difficulty}}"><input name="token" value="{{.Token}}"></form>`
	for _, tc := range []struct {
		name, tmpl string
		served     bool
	}{
		{"no slot (written before check scripts)", form + `<script>f()</script>`, false},
		{"slot but the page never sends answers", form + `{{.CheckScripts}}<script>f()</script>`, false},
		{"slot inside an attribute", `<p title="{{.CheckScripts}}"></p>` + form + `<script>f("[data-aegis-check]")</script>`, false},
		{"slot only on some pages", `{{if .HoldMS}}{{.CheckScripts}}{{end}}` + form + `<script>f("[data-aegis-check]")</script>`, false},
		{"slot and answers sent", form + `{{.CheckScripts}}<script>f("[data-aegis-check]")</script>`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "pow.html"), []byte(tc.tmpl), 0o600); err != nil {
				t.Fatal(err)
			}
			h := automationHarness(t, "off")
			commit, err := h.chal.PrepareTemplates(dir)
			if err != nil {
				t.Fatalf("PrepareTemplates: %v", err)
			}
			commit()
			var got []engine.VerifySubmission
			h.chal.AddVerifyCheck(newScriptCheck("a=1", &got, nil))
			body, csp := page(t, h)
			if served := strings.Contains(body, "<script>a=1</script>") && strings.Contains(csp, pin("a=1")); served != tc.served {
				t.Fatalf("script served = %v, want %v (CSP %q)", served, tc.served, csp)
			}
			if _, res := answer(t, h, powDec, cleanSignals, true); !res.Solved || (got[0].Data != "") != tc.served {
				t.Fatalf("result %+v, Data %q: data must be sealed only when the script is served", res, got[0].Data)
			}
		})
	}
}

func TestCheckScriptStepUpEndsAtTheHold(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) { c.Automation.Mode = "off" })
	var got []engine.VerifySubmission
	chk := newScriptCheck("a=1", &got, nil)
	chk.result = engine.VerifyCheckResult{Tags: []string{"odd"}, StepUp: true}
	h.chal.AddVerifyCheck(chk)
	rec, res := answer(t, h, powDec, cleanSignals, true)
	var out struct{ Next string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !res.StepUp || res.Reason != "probe-stepup:odd" || !slices.Equal(res.Tags, []string{"probe:odd"}) {
		t.Fatalf("result = %+v, want a step-up", res)
	}
	stepRec := httptest.NewRecorder()
	h.chal.Verify(stepRec, httptest.NewRequest(http.MethodGet, out.Next, nil), strongMeta)
	if strings.Contains(stepRec.Body.String(), "aegis-checks") || strings.Contains(stepRec.Header().Get("Content-Security-Policy"), pin("a=1")) {
		t.Fatal("the hold page serves check scripts, but a step carries no check data")
	}
	form := stepPage(t, h, out.Next)
	h.clk.now = h.clk.now.Add(2 * time.Second)
	// The check still steps up on the hold (it sees no data there), but the hold decides: a pass.
	if res := post(h, form); !res.Solved || res.Reason != "stepup:hold; probe-observed:odd" || !slices.Equal(res.Tags, []string{"probe:odd"}) {
		t.Fatalf("held answer = %+v, want a pass", res)
	}
	if len(got) != 2 || got[0].Data != "d-7" || got[1].Data != "" {
		t.Fatalf("submissions = %+v, want data on the first answer only", got)
	}
}
