package challenge

import (
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// The challenge ladder: proof of work for everyone challenged; for a visitor a check sends on (mode
// step_up), a press-and-hold step; after a failed or faked hold, a code step (codestep.go); then 403.
const (
	stepHold    = "hold"
	stepParam   = "step" // GET <path_prefix>/verify?step=<token> serves the step's page
	heldFlag    = "held" // the page reports a trusted press held for the whole time
	holdLeeway  = 150 * time.Millisecond
	failNotHeld = "hold:not_held"
	builtinCode = "digits" // the built-in code step (pkg/codestep)
)

// nextStep is the ladder step after from: after the first answer, challenge.step_up.first (hold
// unless set to code) or the step a self-test asked for; the code after the hold; and a new code
// after a wrong one.
func nextStep(from challengePayload, first string) string {
	switch {
	case from.Step == "" && from.TestStep != "":
		return from.TestStep
	case from.Step == "" && first == stepCode:
		return stepCode
	case from.Step == "":
		return stepHold
	}
	return stepCode
}

// issueStep answers an accepted answer that the ladder sends on: no pass yet, but a signed ticket to
// the next step, served by GET /verify?step=. The answer's nonce is already spent.
// v.toCode (a check asked for StepToCode) starts the ladder at the code step when there is one.
func (c *Challenger) issueStep(w http.ResponseWriter, r *http.Request, cfg *config.ChallengeConfig, from challengePayload, bind string,
	v checkVerdict, now time.Time,
) engine.VerifyResult {
	reason, first := v.stepUp, cfg.StepUp.First
	if _, ok := engine.ChallengeStepByName(cfg.StepUp.Code); v.toCode && ok {
		first = stepCode
	}
	p := challengePayload{
		Nonce: rand.Text(), EXP: now.Add(cfg.ChallengeTTL.Duration()).Unix(), Kind: engine.ActionPoW,
		Next: from.Next, Test: from.Test, Step: nextStep(from, first), ClearedBits: from.clearedBits(wantsFallback(r)),
	}
	switch {
	case p.Step == stepHold:
		p.Difficulty, p.HoldMS, p.IssuedAt = cfg.StepUp.HoldBits, cfg.StepUp.HoldMS, now.UnixMilli()
	case from.Step == stepCode:
		p.CodeKind, p.Attempt = from.CodeKind, from.Attempt+1
	default: // the first code: after a failed hold, or straight away (step_up.first: code)
		if from.Step == "" && p.Step == stepCode && from.TestStep == "" {
			reason = strings.Replace(reason, "-stepup", "-stepup-code", 1) // events tell a code asked from a hold asked
		}
		p.CodeKind = cfg.StepUp.Code
		if _, ok := engine.ChallengeStepByName(p.CodeKind); !ok && from.TestStep == stepCode {
			p.CodeKind = builtinCode // the code self-test still shows a code when the ladder has none
		}
	}
	tok, err := c.codec.seal(challengeDomain, func(key []byte) any {
		p.BH = bindHash(key, bind)
		return p
	})
	if err != nil {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return engine.VerifyResult{Status: http.StatusServiceUnavailable, Reason: "issue-error", At: now, SelfTest: from.selfTest()}
	}
	next := c.VerifyPath() + "?" + stepParam + "=" + url.QueryEscape(tok)
	status := http.StatusSeeOther
	if wantsJSONVerify(r) {
		status = http.StatusOK
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(struct {
			Next string `json:"next"`
		}{next})
	} else {
		w.Header().Set("Location", next)
		w.WriteHeader(status)
	}
	return engine.VerifyResult{Status: status, StepUp: true, Reason: reason, Tags: v.tags, At: now, SelfTest: from.Test}
}

// serveStep renders a step's page: the proof-of-work page in hold mode with the step's own token, or
// a new code.
func (c *Challenger) serveStep(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) engine.VerifyResult {
	now, cfg := c.codec.clock.Now(), c.cfg.Load()
	tok := r.URL.Query().Get(stepParam)
	bind, _ := BindingKey(meta, cfg.Token.BindFields)
	p, reason := c.openPayload(tok, bind, now)
	if reason == "" && !c.limiter.allow(meta.ClientIP, cfg.PoW.VerifyRateLimit, now) {
		writeStatusErr(w, http.StatusTooManyRequests)
		return engine.VerifyResult{Status: http.StatusTooManyRequests, Reason: "verify-rate-limit", At: now, SelfTest: p.selfTest()}
	}
	if reason == "" && p.Step == stepCode && p.AnswerHash == "" {
		return c.serveCode(w, r, meta, p, bind, now)
	}
	// Always the built-in page: a custom proof-of-work template has no hold button.
	pg, ok := defaultPages[engine.ActionPoW]
	if reason != "" || !ok || p.Step != stepHold {
		writeStatusErr(w, http.StatusForbidden)
		return engine.VerifyResult{Status: http.StatusForbidden, Reason: cmpReason(reason, "step"), At: now, SelfTest: p.selfTest()}
	}
	host := siteName(p.Next, r.Host)
	pb := c.resolveBranding(meta.Route, host)
	writeBrandHeader(w, pb)
	w.Header().Set("Content-Security-Policy", cspForNext(pg.csp, p.Next))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = pg.tmpl.Execute(w, c.pageData(pb, host, c.VerifyPath(), tok, p, noCheckScripts)) // a step carries no check data
	return engine.VerifyResult{Status: http.StatusOK, Page: true, At: now}
}

// judge applies the checks and the ladder to an answer whose proof of work was accepted. A non-zero
// status refuses it; a non-empty v.stepUp sends it on to the press-and-hold step. On the step itself the
// hold decides: what the checks still see is only noted (some signals, like navigator.webdriver, never
// change), and only a refusing check refuses. v.tags holds the checks' tags whatever the outcome.
func (c *Challenger) judge(r *http.Request, meta engine.RequestMeta, p challengePayload, now time.Time) (status int, reason string, v checkVerdict) {
	switch {
	case p.Step == stepCode: // the code page runs no script, so the checks have nothing to look at
		status, reason, v.stepUp = c.judgeCode(r, p)
		return status, reason, v
	case p.Step == stepHold && !holdOK(r, p, now):
		status, reason, v.stepUp = c.afterFailedHold()
		return status, reason, v
	}
	v = c.runChecks(r, meta, p)
	if p.TestStep != "" && p.Step == "" && v.reject == "" {
		v.stepUp = cmpReason(v.stepUp, "self-test-stepup")
	}
	switch {
	case v.reject != "":
		return http.StatusForbidden, v.reject, checkVerdict{tags: v.tags}
	case p.Step != "" && v.stepUp != "":
		v.observed = strings.Trim(v.observed+"; "+strings.Replace(v.stepUp, "-stepup", "-observed", 1), "; ")
		v.stepUp, v.toCode = "", false
	}
	return 0, "", v
}

// testStep keeps a self-test's requested step.
func testStep(dec engine.Decision) string {
	if dec.SelfTest && (dec.SelfTestStep == stepHold || dec.SelfTestStep == stepCode) {
		return dec.SelfTestStep
	}
	return ""
}

func cmpReason(reason, fallback string) string {
	if reason != "" {
		return reason
	}
	return fallback
}

// holdOK checks a press-and-hold answer: at least hold_ms passed since the step was issued (by the
// server's clock), and the page reports a press held the whole time with no scripted events.
func holdOK(r *http.Request, p challengePayload, now time.Time) bool {
	if now.Sub(time.UnixMilli(p.IssuedAt)) < time.Duration(p.HoldMS)*time.Millisecond-holdLeeway {
		return false
	}
	var rep interactionReport
	raw := r.Form.Get("interaction")
	if len(raw) > maxInteractionBytes || json.Unmarshal([]byte(raw), &rep) != nil {
		return false
	}
	return rep.Untrusted == 0 && slices.Contains(rep.Flags, heldFlag) && rep.Nonce == p.Nonce[:min(len(p.Nonce), interactionNonceLen)]
}
