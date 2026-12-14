package challenge

import (
	"bytes"
	"crypto/hmac"
	"net/http"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

// audioParam: GET <path_prefix>/verify?audio=<code page token> serves the recording of a seeded code
// step (engine.SeededStep), made again from the page's seed, so pages carry no recording.
const audioParam = "audio"

// serveGet serves a step's page (GET ?step=) or a code step's recording (GET or HEAD ?audio=); ok is
// false for any other request, which answers a challenge.
func (c *Challenger) serveGet(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) (res engine.VerifyResult, ok bool) {
	q := r.URL.Query()
	switch {
	case r.Method == http.MethodGet && q.Get(stepParam) != "":
		return c.serveStep(w, r, meta), true
	case (r.Method == http.MethodGet || r.Method == http.MethodHead) && q.Get(audioParam) != "":
		return c.serveAudio(w, r, meta), true
	}
	return res, false
}

// codeSeed is a code page's secret seed: a keyed hash of its nonce under the key that signs the page.
func codeSeed(key []byte, nonce string) [32]byte {
	return [32]byte(computeHS256(key, "cs:"+nonce))
}

// newInstance makes a code: from seed for a seeded step (no recording; seeded reports it), otherwise
// a fresh one.
func newInstance(step engine.ChallengeStep, meta engine.RequestMeta, seed [32]byte) (inst engine.StepInstance, seeded bool, err error) {
	if s, ok := step.(engine.SeededStep); ok {
		inst, err = s.NewVisual(meta, seed)
		inst.Page.Audio = nil
		return inst, true, err
	}
	inst, err = step.New(meta)
	return inst, false, err
}

// serveAudio serves a seeded code step's recording for the code page token in the query: only for a
// code page of this client, while its ticket is unanswered, within the verify rate limit and a free
// heavy slot. The recording must belong to the page's answer.
func (c *Challenger) serveAudio(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) engine.VerifyResult {
	now, cfg := c.codec.clock.Now(), c.cfg.Load()
	bind, _ := BindingKey(meta, cfg.Token.BindFields)
	p, reason := c.openPayload(r.URL.Query().Get(audioParam), bind, now)
	fail := func(status int, reason string) engine.VerifyResult {
		writeStatusErr(w, status)
		return engine.VerifyResult{Status: status, Reason: reason, At: now, SelfTest: p.selfTest()}
	}
	step, ok := engine.ChallengeStepByName(p.CodeKind)
	seeded, isSeeded := step.(engine.SeededStep)
	switch {
	case reason != "":
		return fail(http.StatusForbidden, reason)
	case p.Step != stepCode || p.AnswerHash == "" || !ok || !isSeeded:
		return fail(http.StatusForbidden, "audio")
	case !c.limiter.allow(meta.ClientIP, cfg.PoW.VerifyRateLimit, now):
		return fail(http.StatusTooManyRequests, "verify-rate-limit")
	case c.nonces.Spent(p.TicketNonce):
		return fail(http.StatusForbidden, "code-used")
	}
	slots := *c.heavy.Load()
	select {
	case slots <- struct{}{}:
	default:
		return fail(http.StatusServiceUnavailable, "verify-busy")
	}
	answer, wav, err := func() (string, []byte, error) {
		defer func() { <-slots }() // freed even if a plugin's step panics
		return seeded.NewAudio(meta, codeSeed(p.key, p.Nonce))
	}()
	same := hmac.Equal([]byte(answerHash(p.key, p.Nonce, step.Normalize(answer))), []byte(p.AnswerHash))
	if err != nil || !same || !isWAV(wav) {
		return fail(http.StatusServiceUnavailable, "code-step-error")
	}
	w.Header().Set("Content-Type", "audio/wav")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(wav)) // answers Range requests, as some players need
	return engine.VerifyResult{Status: http.StatusOK, Page: true, At: now}
}

// isWAV reports a RIFF/WAVE file of at most engine.MaxStepAudioBytes.
func isWAV(b []byte) bool {
	return len(b) > 44 && len(b) <= engine.MaxStepAudioBytes && string(b[:4]) == "RIFF" && string(b[8:12]) == "WAVE"
}
