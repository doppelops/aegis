package challenge_test

import (
	"bytes"
	"encoding/json"
	"html"
	"image"
	"image/gif"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// fixedStep is a code step with a known answer and decoy, as a plugin could register one.
type fixedStep struct{}

func (fixedStep) Name() string              { return "fixed-test" }
func (fixedStep) Normalize(s string) string { return strings.TrimSpace(s) }
func (fixedStep) New(engine.RequestMeta) (engine.StepInstance, error) {
	return engine.StepInstance{Answer: "4242", Decoys: []string{"9999"}, Page: engine.StepPage{Prompt: "Type 4242.", MaxLen: 8}}, nil
}

func init() { engine.RegisterChallengeStep(fixedStep{}) }

func codeHarness(t *testing.T, code string) harness {
	t.Helper()
	return newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code = "step_up", code
	})
}

// failHold gets a visitor to the code step: flagged on the first page, then a hold never held.
func failHold(t *testing.T, h harness) string {
	t.Helper()
	form := stepPage(t, h, stepUp(t, h))
	form.Set("interaction", "")
	h.clk.now = h.clk.now.Add(2 * time.Second)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	res := h.chal.Verify(rec, req, strongMeta)
	if !res.StepUp || res.Reason != "hold:not_held" || rec.Code != http.StatusSeeOther {
		t.Fatalf("failed hold = %d %+v, want a 303 to the code step", rec.Code, res)
	}
	return rec.Header().Get("Location")
}

var codeTokenRe = regexp.MustCompile(`name="token" value="([^"]+)"`)

// codePage opens the code step and returns its page and a form for it.
func codePage(t *testing.T, h harness, next string) (string, url.Values) {
	t.Helper()
	rec := httptest.NewRecorder()
	if res := h.chal.Verify(rec, httptest.NewRequest(http.MethodGet, next, nil), strongMeta); !res.Page {
		t.Fatalf("code page = %d %+v", rec.Code, res)
	}
	body := rec.Body.String()
	m := codeTokenRe.FindStringSubmatch(body)
	if m == nil || !strings.Contains(body, `name="answer"`) || strings.Contains(body, "<script") {
		t.Fatal("code page has no form, or runs a script")
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "media-src data:") || strings.Contains(csp, "script-src") {
		t.Fatalf("CSP = %q", csp)
	}
	return body, url.Values{"token": {html.UnescapeString(m[1])}}
}

func answerCode(h harness, form url.Values, ans string) (*httptest.ResponseRecorder, engine.VerifyResult) {
	form.Set("answer", ans)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	return rec, h.chal.Verify(rec, req, strongMeta)
}

func TestFailedHoldGoesToTheCode(t *testing.T) {
	h := codeHarness(t, "fixed-test")
	_, form := codePage(t, h, failHold(t, h))
	if strings.Contains(form.Get("token"), "4242") {
		t.Fatal("the answer is readable in the token")
	}
	rec, res := answerCode(h, form, " 4242 ")
	if !res.Solved || res.Reason != "stepup:code" || len(rec.Result().Cookies()) == 0 {
		t.Fatalf("right code = %+v, want a pass", res)
	}
	if _, res := answerCode(h, form, "4242"); res.Solved {
		t.Fatal("a code was accepted twice")
	}
}

func TestWrongCodesGetNewOnesThenA403(t *testing.T) {
	h := codeHarness(t, "fixed-test") // code_attempts 3
	next := failHold(t, h)
	for attempt := range 3 {
		body, form := codePage(t, h, next)
		if retry := strings.Contains(body, "That wasn"); retry != (attempt > 0) {
			t.Fatalf("attempt %d: retry note shown = %v", attempt, retry)
		}
		rec, res := answerCode(h, form, "1111")
		if attempt == 2 {
			if res.Status != http.StatusForbidden || res.Reason != "code:wrong" {
				t.Fatalf("last wrong code = %+v, want 403 code:wrong", res)
			}
			return
		}
		if !res.StepUp || res.Reason != "code:wrong" {
			t.Fatalf("wrong code %d = %+v, want a new code", attempt, res)
		}
		next = rec.Header().Get("Location")
	}
}

func TestDecoyAnswerIsProofOfAutomation(t *testing.T) {
	h := codeHarness(t, "fixed-test")
	_, form := codePage(t, h, failHold(t, h))
	if _, res := answerCode(h, form, "9999"); res.Status != http.StatusForbidden || res.Reason != "fixed-test:proven" {
		t.Fatalf("decoy = %+v, want 403 fixed-test:proven", res)
	}
}

func TestCodeStepOffRefusesAFailedHold(t *testing.T) {
	h := codeHarness(t, "off")
	form := stepPage(t, h, stepUp(t, h))
	form.Set("interaction", "")
	h.clk.now = h.clk.now.Add(2 * time.Second)
	if res := post(h, form); res.Status != http.StatusForbidden || res.Reason != "hold:not_held" {
		t.Fatalf("result = %+v, want 403", res)
	}
}

func TestSelfTestCodeStep(t *testing.T) {
	h := codeHarness(t, "digits")
	dec := engine.Decision{Action: engine.ActionPoW, Difficulty: 4, SelfTest: true, SelfTestStep: "code"}
	_, form := h.issue(t, "/.well-known/aegis/test?kind=code", strongMeta, dec)
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rec := httptest.NewRecorder()
	if res := h.chal.Verify(rec, req, strongMeta); !res.StepUp || !res.SelfTest {
		t.Fatalf("result = %+v, want a self-test step-up", res)
	}
	var out struct{ Next string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	body, _ := codePage(t, h, out.Next)
	for _, want := range []string{`src="data:image/png;base64,`, `src="data:audio/wav;base64,`, `inputmode="numeric"`, "A picture of a six-digit code"} {
		if !strings.Contains(body, want) {
			t.Errorf("digits page lacks %s", want)
		}
	}
}

// gateStep counts the codes it makes and, while gate is set, waits on it: a slow plugin step.
type gateStep struct {
	made          atomic.Int32
	entered, gate chan struct{}
}

var slowStep = &gateStep{}

func init() { engine.RegisterChallengeStep(slowStep) }

func (*gateStep) Name() string              { return "gate-test" }
func (*gateStep) Normalize(s string) string { return s }
func (g *gateStep) New(engine.RequestMeta) (engine.StepInstance, error) {
	g.made.Add(1)
	if g.gate != nil {
		g.entered <- struct{}{}
		<-g.gate
	}
	return engine.StepInstance{Answer: "1", Page: engine.StepPage{Prompt: "Type 1.", MaxLen: 2}}, nil
}

func viewStep(h harness, next string) engine.VerifyResult {
	return h.chal.Verify(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, next, nil), strongMeta)
}

// An answered ticket is refused before any code is made, so reopening it costs nothing.
func TestAnsweredCodeTicketMakesNoCode(t *testing.T) {
	h := codeHarness(t, "gate-test")
	next := failHold(t, h)
	_, form := codePage(t, h, next)
	if _, res := answerCode(h, form, "2"); !res.StepUp {
		t.Fatalf("wrong code = %+v", res)
	}
	before := slowStep.made.Load()
	if res := viewStep(h, next); res.Status != http.StatusForbidden || res.Reason != "code-used" || slowStep.made.Load() != before {
		t.Fatalf("reopened ticket = %+v, codes made %d -> %d; want 403 code-used and no new code", res, before, slowStep.made.Load())
	}
}

// Code pages count against challenge.pow.verify_rate_limit; over it, no code is made.
func TestCodePagesAreRateLimited(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code, c.PoW.VerifyRateLimit = "step_up", "gate-test", 6
	})
	next := failHold(t, h)
	for range 10 {
		before := slowStep.made.Load()
		res := viewStep(h, next)
		if res.Status == http.StatusTooManyRequests {
			if res.Reason != "verify-rate-limit" || slowStep.made.Load() != before {
				t.Fatalf("over the limit = %+v, codes made %d -> %d", res, before, slowStep.made.Load())
			}
			return
		}
		if !res.Page {
			t.Fatalf("code page = %+v", res)
		}
	}
	t.Fatal("ten code pages a minute were all served; want 429 past verify_rate_limit 6")
}

// Codes are made in the heavy slots (challenge.pow.argon2_max_concurrent); when all are taken, 503.
func TestCodePagesShareTheHeavySlots(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code, c.PoW.Argon2MaxConcurrent = "step_up", "gate-test", 1
	})
	next := failHold(t, h)
	slowStep.entered, slowStep.gate = make(chan struct{}), make(chan struct{})
	defer func() { slowStep.entered, slowStep.gate = nil, nil }()
	done := make(chan engine.VerifyResult)
	go func() { done <- viewStep(h, next) }()
	<-slowStep.entered // the only slot is taken
	if res := viewStep(h, next); res.Status != http.StatusServiceUnavailable || res.Reason != "verify-busy" {
		t.Errorf("second view while busy = %+v, want 503 verify-busy", res)
	}
	close(slowStep.gate)
	if res := <-done; !res.Page {
		t.Fatalf("first view = %+v, want the page", res)
	}
}

// The code self-test shows the built-in code even when the ladder's code step is off.
func TestSelfTestCodeWithCodeStepOff(t *testing.T) {
	h := codeHarness(t, "off")
	dec := engine.Decision{Action: engine.ActionPoW, Difficulty: 4, SelfTest: true, SelfTestStep: "code"}
	_, form := h.issue(t, "/.well-known/aegis/test?kind=code", strongMeta, dec)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if res := h.chal.Verify(rec, req, strongMeta); !res.StepUp {
		t.Fatalf("result = %+v, want the code step", res)
	}
	if body, _ := codePage(t, h, rec.Header().Get("Location")); !strings.Contains(body, "six-digit code") {
		t.Fatal("the code self-test does not show the built-in code")
	}
}

// A refused self-test answer is the operator's own test: marked so it is never counted against the
// address. A forged self-test token is not.
func TestRefusedSelfTestAnswerIsMarked(t *testing.T) {
	h := codeHarness(t, "digits")
	dec := engine.Decision{Action: engine.ActionPoW, Difficulty: 4, SelfTest: true}
	_, form := h.issue(t, "/.well-known/aegis/test", strongMeta, dec)
	form.Set("solution", "bad") // never valid regardless of random nonce (Difficulty: 4 has a 1/16 chance for "0")
	if res := post(h, form); res.Status != http.StatusForbidden || !res.SelfTest {
		t.Fatalf("wrong self-test answer = %+v, want 403 marked self-test", res)
	}
	form.Set("token", form.Get("token")+"x")
	if res := post(h, form); res.Status == 0 || res.SelfTest {
		t.Fatalf("forged self-test token = %+v, want a refusal not marked self-test", res)
	}
}

// panicStep fails the way a broken plugin could.
type panicStep struct{}

func (panicStep) Name() string                                        { return "panic-test" }
func (panicStep) Normalize(s string) string                           { return s }
func (panicStep) New(engine.RequestMeta) (engine.StepInstance, error) { panic("broken plugin") }

func init() { engine.RegisterChallengeStep(panicStep{}) }

// A panicking step gives its heavy slot back, so later codes are not refused as busy.
func TestPanickingStepFreesItsSlot(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code, c.PoW.Argon2MaxConcurrent = "step_up", "panic-test", 1
	})
	next := failHold(t, h)
	for range 2 {
		func() {
			defer func() { _ = recover() }() // net/http recovers a handler panic the same way
			viewStep(h, next)
		}()
	}
	cfg := config.Default().Challenge // same slot count: SetConfig keeps the same slots
	cfg.Automation.Mode, cfg.StepUp.Code, cfg.PoW.Argon2MaxConcurrent = "step_up", "gate-test", 1
	h.chal.SetConfig(cfg)
	if res := viewStep(h, failHold(t, h)); !res.Page {
		t.Fatalf("after two panics = %+v, want the page (slot freed)", res)
	}
}

// step_up.first: code skips the hold: a flagged visitor goes straight to the code, and the event
// says a code was asked for.
func TestFirstStepCode(t *testing.T) {
	h := newHarness(t, 0, func(c *config.ChallengeConfig) {
		c.Automation.Mode, c.StepUp.Code, c.StepUp.First = "step_up", "fixed-test", "code"
	})
	rec, res := answer(t, h, powDec, `{"wd":true}`, true)
	var out struct{ Next string }
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if !res.StepUp || res.Reason != "automation-stepup-code:webdriver" {
		t.Fatalf("result = %+v, want a step-up to the code", res)
	}
	body, form := codePage(t, h, out.Next)
	if !strings.Contains(body, "Type 4242.") || strings.Contains(body, "That wasn") {
		t.Fatal("not the first code page")
	}
	if _, res := answerCode(h, form, "4242"); !res.Solved || res.Reason != "stepup:code" {
		t.Fatalf("right code = %+v, want a pass", res)
	}
}

// pictureStep is a code step whose picture is given, to check what the code page accepts.
type pictureStep struct {
	name string
	pic  []byte
}

func (s pictureStep) Name() string            { return s.name }
func (pictureStep) Normalize(s string) string { return s }
func (s pictureStep) New(engine.RequestMeta) (engine.StepInstance, error) {
	return engine.StepInstance{Answer: "1", Page: engine.StepPage{Prompt: "Type 1.", Image: s.pic, MaxLen: 2}}, nil
}

func encoded(t *testing.T, w, h int, enc func(*bytes.Buffer, image.Image) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := enc(&buf, image.NewRGBA(image.Rect(0, 0, w, h))); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A code step's picture may be PNG or GIF; the page states its type and size. Anything else, or a
// picture over 640x320 or 512 KiB, is refused rather than served.
func TestCodePictureTypeAndSize(t *testing.T) {
	pngEnc := func(b *bytes.Buffer, m image.Image) error { return png.Encode(b, m) }
	gifEnc := func(b *bytes.Buffer, m image.Image) error { return gif.Encode(b, m, nil) }
	jpegEnc := func(b *bytes.Buffer, m image.Image) error { return jpeg.Encode(b, m, nil) }
	for _, tc := range []struct {
		name, want string
		pic        []byte
	}{
		{"pic-gif", `src="data:image/gif;base64,`, encoded(t, 100, 40, gifEnc)},
		{"pic-png", `src="data:image/png;base64,`, encoded(t, 640, 320, pngEnc)},
		{"pic-wide", "", encoded(t, 641, 40, pngEnc)},
		{"pic-jpeg", "", encoded(t, 100, 40, jpegEnc)},
		{"pic-huge", "", append(encoded(t, 10, 10, pngEnc), make([]byte, 512<<10)...)},
	} {
		engine.RegisterChallengeStep(pictureStep{tc.name, tc.pic})
		h := codeHarness(t, tc.name)
		rec := httptest.NewRecorder()
		res := h.chal.Verify(rec, httptest.NewRequest(http.MethodGet, failHold(t, h), nil), strongMeta)
		body := rec.Body.String()
		switch {
		case tc.want == "" && (res.Status != http.StatusServiceUnavailable || res.Reason != "code-step-error"):
			t.Errorf("%s: %+v, want 503 code-step-error", tc.name, res)
		case tc.want != "" && (!res.Page || !strings.Contains(body, tc.want)):
			t.Errorf("%s: %+v, page lacks %s", tc.name, res, tc.want)
		}
	}
	h := codeHarness(t, "pic-gif")
	if body, _ := codePage(t, h, failHold(t, h)); !strings.Contains(body, `width="100" height="40"`) {
		t.Error("the page does not give the picture's own size")
	}
}
