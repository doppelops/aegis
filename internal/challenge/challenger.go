package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxVerifyBody    = 4 << 10
	maxSolutionBytes = 16
	// Bounds the signed next path so challenge tokens stay under maxTokenBytes (next is never JSON-escaped).
	maxNextBytes = 1024
	noStore      = "no-store, private"
)

//go:embed assets/*.html
var assets embed.FS

type page struct {
	tmpl *template.Template
	csp  string
}

// challengePayload is the signed, stateless challenge: nothing is stored server-side until a solution verifies.
type challengePayload struct {
	Nonce      string        `json:"n"`
	EXP        int64         `json:"exp"`
	Kind       engine.Action `json:"k"`
	Difficulty int           `json:"d,omitempty"`
	BH         string        `json:"bh"`
	Next       string        `json:"nx"`
}

// Challenger implements engine.Challenger with inline/redirect metarefresh and SHA-256 PoW pages.
type Challenger struct {
	codec    *HS256Codec
	nonces   *NonceCache
	metrics  *telemetry.Metrics
	cfg      atomic.Pointer[config.ChallengeConfig]
	redirect atomic.Pointer[redirectConfig]
	pages    atomic.Pointer[pageSet]
}

// NewChallenger wires a Challenger around codec's keys (and clock) and the /verify spent-nonce cache.
func NewChallenger(codec *HS256Codec, nonces *NonceCache, metrics *telemetry.Metrics, cfg config.ChallengeConfig) *Challenger {
	c := &Challenger{codec: codec, nonces: nonces, metrics: metrics}
	c.SetConfig(cfg)
	c.redirect.Store(&redirectConfig{})
	c.pages.Store(&defaultPages)
	return c
}

// SetConfig atomically swaps the (already validated) challenge settings.
func (c *Challenger) SetConfig(cfg config.ChallengeConfig) { c.cfg.Store(&cfg) }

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
	if !strings.Contains(r.Header.Get("Accept"), "text/html") {
		return writeNonBrowser(w, cfg.NonBrowserAction), false
	}
	w.Header().Set("Cache-Control", noStore)
	tok, nonce, err := c.sealChallenge(cfg, meta, dec, safeNext(r.URL.RequestURI()))
	if err != nil || !ok {
		http.Error(w, http.StatusText(http.StatusServiceUnavailable), http.StatusServiceUnavailable)
		return http.StatusServiceUnavailable, false
	}
	w.Header().Set("Content-Security-Policy", pg.csp)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_ = pg.tmpl.Execute(w, map[string]any{"VerifyURL": c.VerifyPath(), "Token": tok, "Nonce": nonce, "Difficulty": dec.Difficulty})
	return http.StatusForbidden, true
}

func (c *Challenger) sealChallenge(cfg *config.ChallengeConfig, meta engine.RequestMeta, dec engine.Decision, next string) (string, string, error) {
	bind, _ := BindingKey(meta, cfg.Token.BindFields)
	nonce := rand.Text()
	tok, err := c.codec.seal(challengeDomain, func(key []byte) any {
		return challengePayload{
			Nonce: nonce, EXP: c.codec.clock.Now().Add(cfg.ChallengeTTL.Duration()).Unix(), Kind: dec.Action,
			Difficulty: dec.Difficulty, BH: bindHash(key, bind), Next: next,
		}
	})
	return tok, nonce, err
}

// Verify checks a submission's signature, expiry, binding, and PoW before spending its nonce and minting a pass.
func (c *Challenger) Verify(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta) engine.VerifyResult {
	w.Header().Set("Cache-Control", noStore)
	now, cfg := c.codec.clock.Now(), c.cfg.Load()
	bind, strong := BindingKey(meta, cfg.Token.BindFields)
	p, status, reason := c.redeem(w, r, bind, now)
	claims := engine.TokenClaims{TokenID: rand.Text(), IssuedAt: now, ExpiresAt: now.Add(cfg.Token.TTL.Duration()), ClearedTier: string(p.Kind)}
	var tok string
	if status == 0 {
		var err error
		if tok, err = c.codec.Issue(claims, bind); err != nil {
			status, reason = http.StatusServiceUnavailable, "issue-error"
		}
	}
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return engine.VerifyResult{Status: status, Reason: reason, At: now}
	}
	if !strong {
		c.metrics.IncTokenWeakBinding()
	}
	setPassCookie(w, cfg.Token.CookieName, tok, int(cfg.Token.TTL.Duration().Seconds()), meta.IsTLS || strings.HasPrefix(p.Next, "https://"))
	w.Header().Set("Location", p.Next)
	w.WriteHeader(http.StatusSeeOther)
	return engine.VerifyResult{Status: http.StatusSeeOther, Solved: true, Reason: string(p.Kind), TokenID: claims.TokenID, At: now}
}

// setPassCookie writes (or with maxAge < 0 clears) the pass cookie. Secure follows the client-facing TLS
// state Aegis can observe, so plaintext dev deployments do not loop on a cookie browsers refuse to store.
func setPassCookie(w http.ResponseWriter, name, value string, maxAge int, secure bool) {
	http.SetCookie(w, &http.Cookie{ //nolint:gosec // G124: Secure is deliberately tied to observed TLS (see above)
		Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
}

// redeem authenticates the submission and spends its nonce; a non-zero status rejects it with reason.
func (c *Challenger) redeem(w http.ResponseWriter, r *http.Request, bind string, now time.Time) (challengePayload, int, string) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return challengePayload{}, http.StatusMethodNotAllowed, "method"
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxVerifyBody)
	if err := r.ParseForm(); err != nil {
		return challengePayload{}, http.StatusBadRequest, string(engine.TokenMalformed)
	}
	p, reason := c.checkSubmission(r.Form.Get("token"), r.Form.Get("solution"), bind, now)
	if reason != "" {
		return p, http.StatusForbidden, reason
	}
	// Spending only after full verification keeps unauthenticated floods out of the bounded cache.
	switch err := c.nonces.Spend(p.Nonce, time.Unix(p.EXP, 0)); {
	case errors.Is(err, ErrNonceCacheFull):
		return p, http.StatusServiceUnavailable, "nonce-cache-full"
	case errors.Is(err, ErrNonceReplayed):
		return p, http.StatusForbidden, "replayed"
	case err != nil:
		return p, http.StatusForbidden, string(engine.TokenExpired)
	}
	return p, 0, ""
}

// checkSubmission returns the authenticated payload, or a non-empty failure reason.
func (c *Challenger) checkSubmission(token, solution, bind string, now time.Time) (challengePayload, string) {
	p, reason := c.openPayload(token, bind, now)
	if reason == "" && p.Kind == engine.ActionPoW && !powValid(p.Nonce, solution, p.Difficulty) {
		return p, "invalid-solution"
	}
	return p, reason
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
		(p.Kind != engine.ActionPoW && p.Kind != engine.ActionMetaRefresh):
		return p, string(engine.TokenMalformed)
	case now.Unix() >= p.EXP:
		return p, string(engine.TokenExpired)
	case subtle.ConstantTimeCompare([]byte(p.BH), []byte(bindHash(key, bind))) != 1:
		return p, string(engine.TokenBindingMismatch)
	}
	return p, ""
}

// powValid reports whether SHA-256(nonce ":" solution) has at least bits leading zero bits.
func powValid(nonce, solution string, bits int) bool {
	if bits < 1 || bits > 32 || solution == "" || len(solution) > maxSolutionBytes || strings.TrimLeft(solution, "0123456789") != "" {
		return false
	}
	sum := sha256.Sum256([]byte(nonce + ":" + solution))
	return binary.BigEndian.Uint64(sum[:8])>>(64-bits) == 0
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

// safeNext keeps only same-origin relative paths: browsers treat "//", "/\", and paths with stripped
// control characters as scheme-relative URLs, so anything unusual (or JSON-escaped) falls back to "/".
func safeNext(raw string) string {
	if len(raw) == 0 || len(raw) > maxNextBytes || raw[0] != '/' || strings.HasPrefix(raw, "//") ||
		strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '\\' || r == '"' }) {
		return "/"
	}
	return raw
}
