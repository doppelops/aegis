package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxVerifyBody     = 8 << 10 // the token, the page's own fields, and up to engine.MaxVerifyCheckInputs answers
	verifyReadTimeout = 10 * time.Second
	maxSolutionBytes  = 16
	// Bounds the signed next path so challenge tokens stay under maxTokenBytes (next is never JSON-escaped).
	maxNextBytes = 1024
	noStore      = "no-store, private"

	// defaultHeavySlots caps concurrent heavy checks when challenge.pow.argon2_max_concurrent is 0.
	// More than a few at once mostly adds latency: they compete for memory bandwidth.
	defaultHeavySlots     = 4
	reasonInvalidSolution = "invalid-solution"
)

//go:embed assets/*.html
var assets embed.FS

type page struct {
	tmpl *template.Template
	csp  string
	// checkSlot: the page has a {{.CheckScripts}} slot and sends check answers back (checkscript.go).
	checkSlot bool
}

// challengePayload is the signed, stateless challenge: nothing is stored server-side until a solution verifies.
type challengePayload struct {
	Nonce      string        `json:"n"`
	EXP        int64         `json:"exp"`
	Kind       engine.Action `json:"k"`
	Difficulty int           `json:"d,omitempty"`
	BH         string        `json:"bh"`
	Next       string        `json:"nx"`
	// Set only for pow-argon2id, so pow-sha256 and metarefresh tokens are unchanged.
	Alg         string `json:"a,omitempty"`
	MemKiB      int    `json:"m,omitempty"`
	Time        int    `json:"t,omitempty"`
	Parallelism int    `json:"p,omitempty"`
	Fallback    string `json:"fb,omitempty"` // what a browser without WebAssembly may do instead
	// FallbackDiff is the SHA-256 bits a fallback answer needs; Difficulty counts Argon2id bits.
	FallbackDiff int  `json:"fd,omitempty"`
	Test         bool `json:"st,omitempty"` // issued by the self-test address
	// CheckData holds each VerifyCheck's PageData value by check name; absent when no check sent one.
	CheckData map[string]string `json:"x,omitempty"`
	// Set only on a step of the challenge ladder (see stepup.go), so first challenges are unchanged.
	Step     string `json:"sp,omitempty"`
	HoldMS   int    `json:"hm,omitempty"`
	IssuedAt int64  `json:"ia,omitempty"` // Unix milliseconds
	// TestStep (self-test only) is the ladder step the answer goes on to whatever the checks see.
	TestStep string `json:"ts,omitempty"`
	// On the code step: which registered step made the code, how many codes came before, and keyed
	// hashes of the right answer and any decoys (codestep.go). AnswerHash is empty on the ticket.
	CodeKind    string   `json:"ck,omitempty"`
	TicketNonce string   `json:"tn,omitempty"` // the ticket this code came from: one answer per ticket
	Attempt     int      `json:"at,omitempty"`
	AnswerHash  string   `json:"ah,omitempty"`
	DecoyHashes []string `json:"dh,omitempty"`
	key         []byte   // the key that verified this payload (openPayload), for AnswerHash
	// ClearedBits is what the first answer cleared, so a pass through a step clears no less.
	ClearedBits int `json:"cb,omitempty"`
}

// algOK reports whether the payload names an algorithm this server can verify, with sane parameters.
func (p challengePayload) algOK() bool {
	if p.Kind != engine.ActionPoW {
		return p.Alg == ""
	}
	v, ok := verifierFor(p.Alg)
	return ok && v.ParamsOK(p) && (p.Alg != algArgon2id || p.fallbackOK())
}

// fallbackOK reports whether an Argon2id payload's fallback policy and difficulty agree.
func (p challengePayload) fallbackOK() bool {
	switch p.Fallback {
	case fallbackSHA256, fallbackSHA256Harder:
		return p.FallbackDiff >= 1 && p.FallbackDiff <= 32
	case fallbackReject:
		return p.FallbackDiff == 0
	}
	return false
}

// maxPassBits is more than any difficulty that can be asked for.
const maxPassBits = 64

// clearedTier is the tier a pass for this challenge records.
// selfTest reports an answer to a self-test challenge whose token fully checked out (key is set only
// then), so a refusal is the operator's own test and never counts against the address.
func (p challengePayload) selfTest() bool { return p.Test && p.key != nil }

func (p challengePayload) clearedTier() string {
	switch {
	case p.Test && p.Step != "":
		return engine.SelfTestTierPrefix + p.Step // the self-test page tells a hold pass from a plain one
	case p.Test:
		return engine.SelfTestTierPrefix + string(p.Kind)
	}
	return string(p.Kind)
}

// clearedBits is the proof of work a solution showed, on the scale of scoring.pow_difficulty. An
// Argon2id answer costs the same whatever was asked, so it meets any demand. So does a fallback
// answer at the most a fallback is ever asked for, or the visitor would be challenged for ever.
func (p challengePayload) clearedBits(fallback bool) int {
	switch {
	case p.Kind != engine.ActionPoW:
		return 0
	case p.Step != "":
		return max(p.Difficulty, p.ClearedBits)
	case p.Alg != algArgon2id:
		return p.Difficulty
	case fallback && p.FallbackDiff < maxFallbackBits:
		return p.FallbackDiff
	}
	return maxPassBits
}

// Challenger implements engine.Challenger with inline/redirect metarefresh and SHA-256 PoW pages.
type Challenger struct {
	codec  *HS256Codec
	nonces *NonceCache // solved challenges
	// unproven holds nonces spent without proof of work: metarefresh answers, and heavy answers
	// before they are checked.
	unproven       *NonceCache
	metrics        *telemetry.Metrics
	cfg            atomic.Pointer[config.ChallengeConfig]
	redirect       atomic.Pointer[redirectConfig]
	pages          atomic.Pointer[pageSet]
	brand          atomic.Pointer[branding]
	brandResolvers atomic.Pointer[[]engine.BrandingResolver]
	// heavy holds one slot per heavy proof-of-work check allowed to run at once.
	heavy   atomic.Pointer[chan struct{}]
	limiter verifyLimiter
	// checks run on every accepted answer, in order; the built-in automation check is first.
	checks atomic.Pointer[[]engine.VerifyCheck]
	// scripts caches the checks' page scripts for the current epochs (checkscript.go).
	scripts    atomic.Pointer[checkScripts]
	warnedSlot atomic.Bool
}

// NewChallenger wires a Challenger around codec's keys (and clock) and the /verify spent-nonce cache.
func NewChallenger(codec *HS256Codec, nonces *NonceCache, metrics *telemetry.Metrics, cfg config.ChallengeConfig) *Challenger {
	c := &Challenger{codec: codec, nonces: nonces, unproven: newForgettingNonceCache(codec.clock), metrics: metrics}
	c.brand.Store(defaultBranding())
	c.SetConfig(cfg)
	c.redirect.Store(&redirectConfig{})
	c.pages.Store(&defaultPages)
	builtin := []engine.VerifyCheck{
		automationCheck{cfg: func() config.AutomationCheckConfig { return c.cfg.Load().Automation }, metrics: metrics},
		interactionCheck{cfg: func() config.InteractionCheckConfig { return c.cfg.Load().Interaction }, metrics: metrics},
	}
	c.checks.Store(&builtin)
	return c
}

// SetConfig atomically swaps the (already validated) challenge settings.
func (c *Challenger) SetConfig(cfg config.ChallengeConfig) {
	slots := cfg.PoW.Argon2MaxConcurrent
	if slots <= 0 {
		slots = min(runtime.GOMAXPROCS(0), defaultHeavySlots)
	}
	if cur := c.heavy.Load(); cur == nil || cap(*cur) != slots {
		ch := make(chan struct{}, slots) // checks already running release into the old channel
		c.heavy.Store(&ch)
	}
	c.cfg.Store(&cfg)
}

// VerifyPath returns <path_prefix>/verify.
func (c *Challenger) VerifyPath() string { return c.cfg.Load().PathPrefix + "/verify" }

// CheckPass verifies the pass cookie against the request's current binding.
func (c *Challenger) CheckPass(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) (engine.TokenClaims, engine.VerifyStatus) {
	cfg := c.cfg.Load()
	ck, err := r.Cookie(cfg.Token.CookieName)
	if err != nil {
		return engine.TokenClaims{}, ""
	}
	bind, _ := BindingKey(meta, cfg.Token.BindFields)
	claims, status, _ := c.codec.Verify(ck.Value, bind)
	if status == engine.TokenBindingMismatch {
		setPassCookie(w, cfg.Token.CookieName, "", -1, meta.IsTLS)
	}
	return claims, status
}

// Challenge serves an inline page to browsers and the configured non_browser_action to everything else.
// issued is true only when a solvable HTML challenge token was minted (not on non-browser 429/403 or 503).
func (c *Challenger) Challenge(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision) (int, bool) {
	cfg := c.cfg.Load()
	pg, ok := (*c.pages.Load())[dec.Action]
	host := siteName("", r.Host)
	pb := c.resolveBranding(meta.Route, host)
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		if cfg.NonBrowserAction != "allow" {
			writeBrandHeader(w, pb)
		}
		return writeNonBrowser(w, cfg.NonBrowserAction), false
	}
	w.Header().Set("Cache-Control", noStore)
	cs := c.pageScripts(pg, dec.Action)
	tok, p, err := c.sealChallenge(cfg, meta, dec, safeNext(r.URL.RequestURI()), cs.names)
	if err != nil || !ok {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return http.StatusServiceUnavailable, false
	}
	writeBrandHeader(w, pb)
	w.Header().Set("Content-Security-Policy", cs.csp(pg.csp))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_ = pg.tmpl.Execute(w, c.pageData(pb, host, c.VerifyPath(), tok, p, cs))
	return http.StatusForbidden, true
}

// sealChallenge mints a signed challenge and returns it with the claims it carries. scripted names the
// checks whose page scripts the page will serve.
func (c *Challenger) sealChallenge(cfg *config.ChallengeConfig, meta engine.RequestMeta, dec engine.Decision, next string, scripted []string) (string, challengePayload, error) {
	bind, _ := BindingKey(meta, cfg.Token.BindFields)
	p := challengePayload{
		Nonce: rand.Text(), EXP: c.codec.clock.Now().Add(cfg.ChallengeTTL.Duration()).Unix(), Kind: dec.Action,
		Difficulty: difficultyFor(cfg, dec), Next: next, Test: dec.SelfTest, CheckData: c.checkData(meta, dec, scripted), TestStep: testStep(dec),
	}
	if usesArgon2id(cfg, dec) {
		p.Alg, p.Fallback = algArgon2id, cfg.PoW.WasmFallback
		p.MemKiB, p.Time, p.Parallelism = cfg.PoW.Argon2MemoryKiB, cfg.PoW.Argon2Time, cfg.PoW.Argon2Parallelism
		p.FallbackDiff = fallbackDifficulty(cfg.PoW.WasmFallback, dec.Difficulty)
	}
	tok, err := c.codec.seal(challengeDomain, func(key []byte) any {
		p.BH = bindHash(key, bind)
		return p
	})
	return tok, p, err
}

func usesArgon2id(cfg *config.ChallengeConfig, dec engine.Decision) bool {
	return dec.Action == engine.ActionPoW && cfg.DefaultKind == algArgon2id
}

// difficultyFor is the number of leading zero bits to ask for. dec.Difficulty is on the SHA-256 scale
// (scoring.pow_difficulty, around 14-22 bits). Each Argon2id guess costs milliseconds, so pow-argon2id
// uses challenge.pow.argon2_bits and ignores dec.Difficulty.
func difficultyFor(cfg *config.ChallengeConfig, dec engine.Decision) int {
	if usesArgon2id(cfg, dec) {
		return min(cfg.PoW.Argon2Bits+dec.ExtraBits, config.MaxArgon2Bits)
	}
	return dec.Difficulty
}

// Verify checks a submission's signature, expiry, binding, rate limit and PoW, spends its nonce, and mints a pass.
func (c *Challenger) Verify(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) engine.VerifyResult {
	w.Header().Set("Cache-Control", noStore)
	if res, ok := c.serveGet(w, r, meta); ok {
		return res
	}
	now, cfg := c.codec.clock.Now(), c.cfg.Load()
	bind, strong := BindingKey(meta, cfg.Token.BindFields)
	p, status, reason := c.redeem(w, r, meta.ClientIP, bind, now)
	var v checkVerdict
	if status == 0 {
		if status, reason, v = c.judge(r, meta, p, now); v.stepUp != "" {
			return c.issueStep(w, r, cfg, p, bind, v, now)
		}
	}
	claims := engine.TokenClaims{TokenID: rand.Text(), IssuedAt: now, ExpiresAt: now.Add(cfg.Token.TTL.Duration()), ClearedTier: p.clearedTier(), Difficulty: p.clearedBits(wantsFallback(r))}
	var tok string
	if status == 0 {
		var err error
		if tok, err = c.codec.Issue(claims, bind); err != nil {
			status, reason = http.StatusServiceUnavailable, "issue-error"
		}
	}
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return engine.VerifyResult{Status: status, Reason: reason, Tags: v.tags, At: now, SelfTest: p.selfTest()}
	}
	if !strong {
		c.metrics.IncTokenWeakBinding()
	}
	fallback := wantsFallback(r)
	if fallback {
		c.metrics.ObserveWasmFallback(p.Fallback, "solved")
	}
	setPassCookie(w, cfg.Token.CookieName, tok, int(cfg.Token.TTL.Duration().Seconds()), meta.IsTLS || strings.HasPrefix(p.Next, "https://"))
	status = http.StatusSeeOther
	if wantsJSONVerify(r) {
		// The default page verifies with fetch() and then navigates itself: Chrome applies the page's
		// form-action CSP to every redirect after a form POST, so a 303 to a page that the origin
		// redirects to another host would be cancelled. A plain navigation is not subject to form-action.
		status = http.StatusOK
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(struct {
			Next string `json:"next"`
		}{p.Next})
	} else {
		w.Header().Set("Location", p.Next)
		w.WriteHeader(status)
	}
	return engine.VerifyResult{Status: status, Solved: true, Reason: solvedReason(p, fallback, v.observed), Tags: v.tags, TokenID: claims.TokenID, At: now, SelfTest: p.Test}
}

// solvedReason is what event history shows for a pass. A check's sighting outranks a fallback note.
func solvedReason(p challengePayload, fallback bool, observed string) string {
	switch {
	case p.Step != "" && observed != "":
		return "stepup:" + p.Step + "; " + observed
	case p.Step != "":
		return "stepup:" + p.Step // a pass through a ladder step: stepup:hold or stepup:code
	case observed != "":
		return observed // let through, but visible
	case fallback:
		return "pow-fallback:" + p.Fallback
	}
	return string(p.Kind)
}

// wantsFallback reports an answer sent by the SHA-256 fallback instead of the challenge's own algorithm.
func wantsFallback(r *http.Request) bool { return r.Form.Get("fallback") == "1" }

// wantsJSONVerify reports a script-driven (fetch) PoW submission, which gets the next URL as JSON instead of a 303.
func wantsJSONVerify(r *http.Request) bool {
	return r.Method == http.MethodPost && strings.Contains(r.Header.Get("Accept"), "application/json")
}

// setPassCookie writes (or with maxAge < 0 clears) the pass cookie. Secure follows the client-facing TLS
// state Aegis can observe, so plaintext dev deployments do not loop on a cookie browsers refuse to store.
func setPassCookie(w http.ResponseWriter, name, value string, maxAge int, secure bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is deliberately tied to observed TLS (see above)
		Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

// redeem authenticates the submission and spends its nonce; a non-zero status rejects it with reason.
// Order matters: nothing is rate counted, hashed or stored until the token's signature and binding check out.
func (c *Challenger) redeem(w http.ResponseWriter, r *http.Request, ip netip.Addr, bind string, now time.Time) (challengePayload, int, string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return challengePayload{}, http.StatusMethodNotAllowed, "method"
	}
	deadline := time.Now().Add(verifyReadTimeout)
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	// The public listener's body limit sets its own deadlines; tell it about this tighter one.
	if body, ok := r.Body.(interface{ LimitRead(time.Time) }); ok {
		body.LimitRead(deadline)
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBody)
	if err := r.ParseForm(); err != nil {
		return challengePayload{}, http.StatusBadRequest, string(engine.TokenMalformed)
	}
	p, reason := c.openPayload(r.Form.Get("token"), bind, now)
	if reason != "" {
		return p, http.StatusForbidden, reason
	}
	if !c.limiter.allow(ip, c.cfg.Load().PoW.VerifyRateLimit, now) {
		return p, http.StatusTooManyRequests, "verify-rate-limit"
	}
	if wantsFallback(r) {
		status, reason := c.checkFallback(p, r.Form.Get("solution"))
		return p, status, reason
	}
	status, reason := c.checkAndSpend(p, r.Form.Get("solution"))
	return p, status, reason
}

// checkFallback verifies the SHA-256 answer that the signed policy lets a browser send instead of
// Argon2id. It is cheap, so it verifies before spending and takes no heavy slot. A refusal spends
// nothing: the same challenge can still be answered with Argon2id.
func (c *Challenger) checkFallback(p challengePayload, solution string) (int, string) {
	if p.Kind != engine.ActionPoW || p.Alg != algArgon2id {
		return http.StatusForbidden, "wasm-fallback-unsupported"
	}
	if p.Fallback == fallbackReject {
		c.metrics.ObserveWasmFallback(p.Fallback, "rejected")
		return http.StatusForbidden, "wasm-required"
	}
	if !powValid(p.Nonce, solution, p.FallbackDiff) {
		c.metrics.ObserveWasmFallback(p.Fallback, "rejected")
		return http.StatusForbidden, reasonInvalidSolution
	}
	return c.spend(p)
}

// checkAndSpend verifies the solution and spends the nonce. Cheap checks verify first, which keeps
// wrong answers out of the bounded nonce cache. Heavy checks mark the nonce as tried first, so one
// signed challenge can never make the server run more than one of them. A free slot is taken before
// that, so a visitor turned away by a busy server can send the same answer again.
func (c *Challenger) checkAndSpend(p challengePayload, solution string) (int, string) {
	switch {
	case p.Kind != engine.ActionPoW:
		return spendIn(c.unproven, p)
	case p.Step == stepCode: // no proof of work: the code is the answer (judgeCode)
		return c.spend(p)
	}
	v, ok := verifierFor(p.Alg)
	if !ok {
		return http.StatusForbidden, string(engine.TokenMalformed)
	}
	if !v.Heavy() {
		if !v.Valid(p, solution) {
			return http.StatusForbidden, reasonInvalidSolution
		}
		return c.spend(p)
	}
	if !wellFormedSolution(solution) {
		return http.StatusForbidden, reasonInvalidSolution
	}
	slots := *c.heavy.Load()
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		// A 5xx, so a busy server never counts against the visitor.
		return http.StatusServiceUnavailable, "verify-busy"
	}
	if status, reason := spendIn(c.unproven, p); status != 0 {
		return status, reason
	}
	if !v.Valid(p, solution) {
		return http.StatusForbidden, reasonInvalidSolution
	}
	return c.spend(p)
}

// spend records a solved challenge.
func (c *Challenger) spend(p challengePayload) (int, string) { return spendIn(c.nonces, p) }

func spendIn(cache *NonceCache, p challengePayload) (int, string) {
	switch err := cache.Spend(p.Nonce, time.Unix(p.EXP, 0)); {
	case errors.Is(err, ErrNonceCacheFull):
		return http.StatusServiceUnavailable, "nonce-cache-full"
	case errors.Is(err, ErrNonceReplayed):
		return http.StatusForbidden, "replayed"
	case err != nil:
		return http.StatusForbidden, string(engine.TokenExpired)
	}
	return 0, ""
}

func (c *Challenger) openPayload(token, bind string, now time.Time) (challengePayload, string) {
	payB64, key, status, _ := c.codec.open(challengeDomain, token)
	if status != engine.TokenValid {
		return challengePayload{}, string(status)
	}
	var p challengePayload
	raw, err := base64.RawURLEncoding.Strict().DecodeString(payB64)
	switch {
	case err != nil || json.Unmarshal(raw, &p) != nil || p.Nonce == "" || !c.isAllowedNext(p.Next) ||
		(p.Kind != engine.ActionPoW && p.Kind != engine.ActionMetaRefresh) || !p.algOK():
		return p, string(engine.TokenMalformed)
	case now.Unix() >= p.EXP:
		return p, string(engine.TokenExpired)
	case subtle.ConstantTimeCompare([]byte(p.BH), []byte(bindHash(key, bind))) != 1:
		return p, string(engine.TokenBindingMismatch)
	}
	p.key = key
	return p, ""
}

// powValid reports whether SHA-256(nonce ":" solution) has at least bits leading zero bits.
func powValid(nonce, solution string, bits int) bool {
	if bits < 1 || bits > 32 || !wellFormedSolution(solution) {
		return false
	}
	sum := sha256.Sum256([]byte(nonce + ":" + solution))
	return hasLeadingZeroBits(sum[:], bits)
}

func writeNonBrowser(w http.ResponseWriter, action string) int {
	if action == "allow" {
		return 0
	}
	status := http.StatusTooManyRequests
	if action == "json_403" {
		status = http.StatusForbidden
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", noStore)
	w.WriteHeader(status)
	_, _ = io.WriteString(w, `{"error":"challenge_required"}`+"\n")
	return status
}

// siteName is the host shown on the challenge page: the post-challenge target's host when it is absolute
// (forward-auth), else the request's Host. Anything that is not a plain hostname is replaced with "this site".
func siteName(next, host string) string {
	if u, err := url.Parse(next); err == nil && u.Host != "" {
		host = u.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || len(host) > 253 || strings.ContainsFunc(host, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.'
	}) {
		return "this site"
	}
	return host
}

// safeNext keeps only same-origin relative paths: browsers treat "//", "/\", and paths with stripped
// control characters as scheme-relative URLs, so anything unusual (or JSON-escaped) falls back to "/".
func safeNext(raw string) string {
	if len(raw) == 0 || len(raw) > maxNextBytes || raw[0] != '/' || strings.HasPrefix(raw, "//") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '\\' || r == '"' }) {
		return "/"
	}
	return raw
}
