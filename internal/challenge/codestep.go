package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/base64"
	"html/template"
	"net/http"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// The code step of the challenge ladder, after a failed or faked hold: a registered
// engine.ChallengeStep ("digits" built in) makes the code, Aegis keeps only keyed hashes of the
// answers, serves its own page and checks the answer.
const (
	stepCode     = "code"
	failWrong    = "code:wrong"
	codePageCSP  = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; media-src data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
	maxRawAnswer = 4 * engine.MaxStepAnswerLen
)

var codePage = template.Must(template.New("code.html").Option("missingkey=error").ParseFS(assets, "assets/code.html"))

// answerHash binds an answer to one code (its nonce) under the signing key, so the signed but
// readable challenge never shows the answer.
func answerHash(key []byte, nonce, answer string) string {
	return b64Encode(computeHS256(key, "ah:"+nonce+":"+answer))
}

// serveCode renders a new code for the visitor holding a code-step ticket: every view is a new code,
// sealed with a fresh nonce into the token the page posts.
// Making a code (a picture and a recording) is the costly part, so it comes last: after the ticket
// is known unanswered, and only in a free heavy slot, shared with Argon2id checks.
func (c *Challenger) serveCode(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, ticket challengePayload, bind string, now time.Time) engine.VerifyResult {
	fail := func(status int, reason string) engine.VerifyResult {
		writeStatusErr(w, status)
		return engine.VerifyResult{Status: status, Reason: reason, At: now, SelfTest: ticket.selfTest()}
	}
	if c.nonces.Spent(ticket.Nonce) { // already answered: the next try has its own ticket
		return fail(http.StatusForbidden, "code-used")
	}
	step, ok := engine.ChallengeStepByName(ticket.CodeKind)
	if !ok {
		return fail(http.StatusServiceUnavailable, "code-step-error")
	}
	slots := *c.heavy.Load()
	select {
	case slots <- struct{}{}:
	default: // a 5xx, so a busy server never counts against the visitor
		return fail(http.StatusServiceUnavailable, "verify-busy")
	}
	inst, err := func() (engine.StepInstance, error) {
		defer func() { <-slots }() // freed even if a plugin's step panics
		return step.New(meta)
	}()
	if err != nil || len(inst.Answer) > engine.MaxStepAnswerLen {
		return fail(http.StatusServiceUnavailable, "code-step-error")
	}
	p := ticket // same expiry as the ticket: viewing codes never extends it
	p.Nonce, p.TicketNonce = rand.Text(), ticket.Nonce
	tok, err := c.codec.seal(challengeDomain, func(key []byte) any {
		p.BH, p.AnswerHash = bindHash(key, bind), answerHash(key, p.Nonce, inst.Answer)
		for _, d := range inst.Decoys {
			p.DecoyHashes = append(p.DecoyHashes, answerHash(key, p.Nonce, d))
		}
		return p
	})
	if err != nil {
		return fail(http.StatusServiceUnavailable, "issue-error")
	}
	w.Header().Set("Content-Security-Policy", cspForNext(codePageCSP, p.Next))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	data := c.pageData(meta.Route, siteName(p.Next, r.Host), c.VerifyPath(), tok, p)
	pg := inst.Page
	data["Prompt"], data["ImageAlt"], data["Numeric"] = pg.Prompt, pg.ImageAlt, pg.Numeric
	data["MaxLen"] = min(max(pg.MaxLen, 1), engine.MaxStepAnswerLen)
	data["Image"], data["Audio"] = dataURL("image/png", pg.Image), dataURL("audio/wav", pg.Audio)
	data["Retry"] = p.Attempt > 0
	_ = codePage.Execute(w, data)
	return engine.VerifyResult{Status: http.StatusOK, Page: true, At: now}
}

func dataURL(mime string, b []byte) template.URL {
	if len(b) == 0 {
		return ""
	}
	return template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(b)) //nolint:gosec // G203: Aegis's own encoded bytes
}

// judgeCode checks a code answer: right passes, a decoy is proof of automation (403 "<step>:proven"),
// and a wrong one gets a new code until challenge.step_up.code_attempts runs out.
func (c *Challenger) judgeCode(r *http.Request, p challengePayload) (status int, reason, observed, stepUp string) {
	step, ok := engine.ChallengeStepByName(p.CodeKind)
	raw := r.Form.Get("answer")
	if !ok || p.AnswerHash == "" {
		return http.StatusForbidden, string(engine.TokenMalformed), "", ""
	}
	// One answer per ticket, whatever the result, so reopening a ticket cannot add tries.
	if status, reason := spendIn(c.nonces, challengePayload{Nonce: p.TicketNonce, EXP: p.EXP}); status != 0 {
		return status, reason, "", ""
	}
	if len(raw) <= maxRawAnswer {
		ans := step.Normalize(raw)
		if hmac.Equal([]byte(answerHash(p.key, p.Nonce, ans)), []byte(p.AnswerHash)) {
			return 0, "", "", ""
		}
		for _, d := range p.DecoyHashes {
			if hmac.Equal([]byte(answerHash(p.key, p.Nonce, ans)), []byte(d)) {
				return http.StatusForbidden, p.CodeKind + ":proven", "", ""
			}
		}
	}
	if p.Attempt+1 < c.cfg.Load().StepUp.Attempts {
		return 0, "", "", failWrong
	}
	return http.StatusForbidden, failWrong, "", ""
}

// afterFailedHold sends a failed or faked hold on to the code step, or refuses it when there is none.
func (c *Challenger) afterFailedHold() (status int, reason, observed, stepUp string) {
	if _, ok := engine.ChallengeStepByName(c.cfg.Load().StepUp.Code); ok {
		return 0, "", "", failNotHeld
	}
	return http.StatusForbidden, failNotHeld, "", ""
}
