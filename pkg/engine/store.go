package engine

import (
	"context"
	"errors"
	"time"
)

// Sentinel errors returned by StateStore implementations.
var (
	ErrStoreFull       = errors.New("store: decision capacity exceeded")
	ErrInvalidDecision = errors.New("store: invalid decision")
)

// Scope identifies the client dimension targeted by a StoredDecision.
type Scope string

// Supported StoredDecision scopes.
const (
	ScopeIP     Scope = "ip"
	ScopePrefix Scope = "prefix"
	ScopeASN    Scope = "asn"
	ScopeJA4    Scope = "ja4"
	// ScopeHeaderFP matches the HTTP header-shape fingerprint (RequestMeta.HeaderFP) exactly.
	ScopeHeaderFP Scope = "header_fp"
	// ScopeUA matches when the User-Agent contains the key, ignoring ASCII case.
	ScopeUA Scope = "ua"
	// ScopeCountry matches the client's ISO 3166-1 alpha-2 country code.
	ScopeCountry Scope = "country"
)

// Scopes lists every StoredDecision scope.
func Scopes() []Scope {
	return []Scope{ScopeIP, ScopePrefix, ScopeASN, ScopeJA4, ScopeHeaderFP, ScopeUA, ScopeCountry}
}

// AllowableScope reports whether a decision on scope may be ActionAllow. A User-Agent, a country
// or a JA4 is shared by many clients or freely chosen by one, so an allow on them would let anyone
// through: decisions on those scopes may only challenge or deny.
func AllowableScope(s Scope) bool {
	return s == ScopeIP || s == ScopePrefix || s == ScopeASN || s == ScopeHeaderFP
}

// StoredDecision represents an operator or runtime scoped enforcement decision. Action is ActionDeny,
// ActionPoW (the client must hold a proof-of-work pass) or ActionAllow (skip scoring). Automated
// decisions are always ActionDeny on ScopeIP or ScopePrefix.
type StoredDecision struct {
	Scope     Scope     `json:"scope"`
	Key       string    `json:"key"`
	Action    Action    `json:"action"`
	Reason    string    `json:"reason,omitempty"`
	Automated bool      `json:"automated,omitempty"` // true for runtime auto-bans (evaluated after global safelist)
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
}

// StateStore persists scoped decisions across restarts (memory or bbolt in v0.1).
type StateStore interface {
	GetDecision(ctx context.Context, scope Scope, key string) (StoredDecision, bool, error)
	PutDecision(ctx context.Context, d StoredDecision) error
	DeleteDecision(ctx context.Context, scope Scope, key string) error
	ListDecisions(ctx context.Context) ([]StoredDecision, error)
	Close() error
}
