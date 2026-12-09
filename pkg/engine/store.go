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
)

// StoredDecision represents an operator or runtime scoped enforcement decision.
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
