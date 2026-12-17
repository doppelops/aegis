package engine

import (
	"net/http"
	"time"
)

// VerifyStatus classifies the result of TokenCodec.Verify so callers handle binding shifts cleanly.
type VerifyStatus string

// Token verification outcomes per ADR-0006.
const (
	TokenValid           VerifyStatus = "valid"
	TokenExpired         VerifyStatus = "expired"
	TokenInvalidMAC      VerifyStatus = "invalid_mac"
	TokenBindingMismatch VerifyStatus = "binding_mismatch"
	TokenMalformed       VerifyStatus = "malformed"
)

// TokenClaims holds the authenticated metadata carried inside an aegis_pass token.
type TokenClaims struct {
	TokenID            string
	IssuedAt           time.Time
	ExpiresAt          time.Time
	ClearedTier        string
	Difficulty         int    // proof-of-work bits solved, for a pow tier
	BindingFingerprint uint64 // keyed hash prefix of the observed request's binding (for jti replay tracking)
}

// TokenCodec issues and verifies stateless HS256 pass tokens bound to client dimensions (ADR-0006).
type TokenCodec interface {
	Issue(claims TokenClaims, bindingKey string) (string, error)
	Verify(token string, expectedBindingKey string) (TokenClaims, VerifyStatus, error)
}

// SelfTestTierPrefix starts the ClearedTier of a pass earned at the self-test address, such as
// "self-test:pow". Only that address accepts it.
const SelfTestTierPrefix = "self-test:"

// VerifyResult reports a challenge-solution submission outcome to the ingress adapter.
type VerifyResult struct {
	Status int
	Solved bool
	Reason string
	// Tags is what the challenge checks reported for this answer, "<check>:<tag>" (for example
	// "automation:webdriver"), whatever the outcome; the ingress records them as the event's tags.
	Tags    []string
	TokenID string // minted pass-token jti when Solved
	At      time.Time
	// SelfTest reports an answer to the self-test challenge, which says nothing about the visitor:
	// neither a solve nor a refusal is recorded against it.
	SelfTest bool
	// StepUp reports an accepted answer that a check sent on to the next step of the challenge ladder
	// (no pass yet); the ingress records it as a challenge issued, with Reason.
	StepUp bool
	// Page reports that a step's page was served (nothing answered yet, nothing to record).
	Page bool
}

// Challenger delivers inline or redirect challenges, verifies solutions, and checks pass cookies for an
// ingress adapter. Every response it writes carries Cache-Control: no-store, private.
type Challenger interface {
	// VerifyPath is the exact canonical path intercepted before routing for solution submissions.
	VerifyPath() string
	// ChallengePath is the exact canonical path serving redirected challenge pages (<path_prefix>/challenge).
	ChallengePath() string
	// CheckPass verifies the pass cookie (status "" if absent), clearing it on w on TokenBindingMismatch.
	CheckPass(w http.ResponseWriter, r *http.Request, meta RequestMeta) (TokenClaims, VerifyStatus)
	// Challenge writes an inline challenge or non-browser fallback (status 0 to proceed upstream); issued is true only for a solvable challenge.
	Challenge(w http.ResponseWriter, r *http.Request, meta RequestMeta, dec Decision) (status int, issued bool)
	// RedirectChallenge writes a 302 redirect to the signed challenge page, non-browser fallback, or 401 when redirect is disallowed (status 0 to allow).
	RedirectChallenge(w http.ResponseWriter, r *http.Request, meta RequestMeta, dec Decision, nextURL string) (status int, issued bool)
	// ServeChallengePage validates a signed redirect challenge token and renders its HTML page (or writes 4xx).
	ServeChallengePage(w http.ResponseWriter, r *http.Request, meta RequestMeta) int
	// Verify handles a solution submission and writes the complete response.
	Verify(w http.ResponseWriter, r *http.Request, meta RequestMeta) VerifyResult
}
