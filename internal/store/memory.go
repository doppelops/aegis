// Package store provides bounded in-memory decision storage and the StateStore SignalProvider.
package store

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultMaxDecisions = 100_000
	maxJA4Len           = 64
	maxReasonLen        = 256
	// MaxUADecisions caps User-Agent decisions: each one is a substring search on every request.
	MaxUADecisions = 256
	minUAKeyLen    = 3
	maxUAKeyLen    = 64
	// uaScanLen is how much of a User-Agent the ua scope reads, which bounds the work an oversized
	// header can cause. A client that pads its User-Agent past it only evades a decision it could
	// equally evade by changing the User-Agent.
	uaScanLen = 1024
)

// uaKey is a ScopeUA decision key both as a string (for the map) and as bytes (for the search), so
// matching converts neither.
type uaKey struct {
	key   string
	bytes []byte
}

// DecisionKey identifies a stored decision by normalized scope and key.
type DecisionKey struct {
	Scope engine.Scope
	Key   string
}

// MemoryStore is a bounded, concurrency-safe in-memory engine.StateStore.
type MemoryStore struct {
	mu         sync.RWMutex
	clock      engine.Clock
	maxEntries int
	autoCount  int
	nextPrune  time.Time // earliest ExpiresAt remaining after last prune (O(1) skip when now < nextPrune)
	pruneCount int       // test-observable count of full map prune scans
	decisions  map[DecisionKey]engine.StoredDecision
	uaKeys     []uaKey // keys of the ScopeUA decisions, for MatchUserAgent
}

// PutOutcome reports whether PutChecked stored, deleted, or skipped a decision.
type PutOutcome uint8

const (
	// PutNoop indicates no state change occurred (e.g. automated put skipped an active manual ban).
	PutNoop PutOutcome = iota
	// PutStored indicates the decision was written to memory.
	PutStored
	// PutDeleted indicates an already-expired decision removed an existing entry.
	PutDeleted
)

var noExpirySentinel = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC)

// NewMemory creates a bounded MemoryStore using clock (defaulting to SystemClock).
func NewMemory(clock engine.Clock, maxEntries int) *MemoryStore {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	if maxEntries <= 0 {
		maxEntries = defaultMaxDecisions
	}
	return &MemoryStore{clock: clock, maxEntries: maxEntries, decisions: make(map[DecisionKey]engine.StoredDecision)}
}

// NormalizeDecision validates d and canonicalizes its Key for exact lookup matching.
func NormalizeDecision(d engine.StoredDecision) (engine.StoredDecision, error) {
	if err := checkAction(d); err != nil {
		return engine.StoredDecision{}, err
	}
	if len(d.Reason) > maxReasonLen || (!d.CreatedAt.IsZero() && (d.CreatedAt.Year() < 0 || d.CreatedAt.Year() > 9999)) || (!d.ExpiresAt.IsZero() && (d.ExpiresAt.Year() < 0 || d.ExpiresAt.Year() > 9999)) {
		return engine.StoredDecision{}, fmt.Errorf("%w: reason length or timestamp out of range", engine.ErrInvalidDecision)
	}
	key, ok := NormalizeScopeKey(d.Scope, strings.TrimSpace(d.Key))
	if !ok {
		return engine.StoredDecision{}, fmt.Errorf("%w: invalid %s key %q", engine.ErrInvalidDecision, d.Scope, d.Key)
	}
	d.Key = key
	return d, nil
}

func checkAction(d engine.StoredDecision) error {
	switch {
	case d.Action != engine.ActionDeny && d.Action != engine.ActionPoW && d.Action != engine.ActionAllow:
		return fmt.Errorf("%w: unsupported action %q (deny, pow or allow)", engine.ErrInvalidDecision, d.Action)
	case d.Automated && d.Action != engine.ActionDeny:
		return fmt.Errorf("%w: automated decisions can only deny", engine.ErrInvalidDecision)
	case d.Action == engine.ActionAllow && !engine.AllowableScope(d.Scope):
		return fmt.Errorf("%w: a %s decision cannot allow: anyone can match it (use pow or deny)", engine.ErrInvalidDecision, d.Scope)
	}
	return nil
}

// NormalizeScopeKey validates and canonicalizes a decision key for scope.
func NormalizeScopeKey(scope engine.Scope, raw string) (string, bool) {
	switch scope {
	case engine.ScopeIP:
		ip, err := netip.ParseAddr(raw)
		return ip.Unmap().String(), err == nil && ip.Zone() == ""
	case engine.ScopePrefix:
		p, err := netip.ParsePrefix(raw)
		if err != nil {
			return "", false
		}
		norm, err := config.NormalizeFeedPrefix(p)
		return norm.String(), err == nil
	case engine.ScopeASN:
		s := raw
		if len(s) >= 2 && strings.EqualFold(s[:2], "AS") {
			s = s[2:]
		}
		n, err := strconv.ParseUint(s, 10, 32)
		return strconv.FormatUint(n, 10), err == nil && n != 0
	case engine.ScopeJA4, engine.ScopeHeaderFP, engine.ScopeUA, engine.ScopeCountry:
		return normalizeTextKey(scope, raw)
	default:
		return "", false
	}
}

// normalizeTextKey validates and canonicalizes the keys that are text rather than a number or an
// address: JA4, header fingerprint, User-Agent and country.
func normalizeTextKey(scope engine.Scope, raw string) (string, bool) {
	switch scope {
	case engine.ScopeJA4, engine.ScopeHeaderFP:
		lo := strings.ToLower(raw)
		return lo, lo != "" && len(lo) <= maxJA4Len && strings.IndexFunc(lo, isInvalidJA4Rune) == -1
	case engine.ScopeUA:
		lo := strings.ToLower(raw)
		return lo, len(lo) >= minUAKeyLen && len(lo) <= maxUAKeyLen && strings.IndexFunc(lo, isInvalidUARune) == -1
	case engine.ScopeCountry:
		up := strings.ToUpper(raw)
		return up, len(up) == 2 && strings.IndexFunc(up, isInvalidCountryRune) == -1
	case engine.ScopeIP, engine.ScopePrefix, engine.ScopeASN:
		return "", false // not text keys (NormalizeScopeKey)
	default:
		return "", false
	}
}

func isInvalidJA4Rune(r rune) bool {
	return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_'
}

func isInvalidUARune(r rune) bool { return r < ' ' || r > '~' }

func isInvalidCountryRune(r rune) bool { return r < 'A' || r > 'Z' }

// IsExpired reports whether d has a non-zero ExpiresAt at or before now.
func IsExpired(d engine.StoredDecision, now time.Time) bool {
	return !d.ExpiresAt.IsZero() && !now.Before(d.ExpiresAt)
}

// GetDecision returns an active (non-expired) decision for (scope, key).
func (m *MemoryStore) GetDecision(_ context.Context, scope engine.Scope, key string) (engine.StoredDecision, bool, error) {
	norm, ok := NormalizeScopeKey(scope, strings.TrimSpace(key))
	if !ok {
		return engine.StoredDecision{}, false, nil
	}
	m.mu.RLock()
	d, ok := m.decisions[DecisionKey{Scope: scope, Key: norm}]
	m.mu.RUnlock()
	if !ok || IsExpired(d, m.clock.Now()) {
		return engine.StoredDecision{}, false, nil
	}
	return d, true, nil
}

// PutDecision validates, normalizes, and stores d, evicting expired entries if at capacity.
func (m *MemoryStore) PutDecision(_ context.Context, d engine.StoredDecision) error {
	_, _, err := m.PutChecked(d, m.clock.Now())
	return err
}

// PutChecked atomically enforces manual-over-automated precedence, never shortens an active automated ban,
// enforces the 10% automated headroom cap within maxEntries at time now, and returns any expired keys pruned
// so bbolt can delete them in the same transaction.
func (m *MemoryStore) PutChecked(d engine.StoredDecision, now time.Time) (PutOutcome, []DecisionKey, error) {
	norm, err := NormalizeDecision(d)
	if err != nil {
		return PutNoop, nil, err
	}
	if norm.CreatedAt.IsZero() {
		norm.CreatedAt = now
	}
	k := DecisionKey{Scope: norm.Scope, Key: norm.Key}
	m.mu.Lock()
	defer m.mu.Unlock()
	prev, exists := m.decisions[k]
	if norm.Automated && exists && !IsExpired(prev, now) {
		if !prev.Automated || prev.ExpiresAt.IsZero() || (!norm.ExpiresAt.IsZero() && !norm.ExpiresAt.After(prev.ExpiresAt)) {
			return PutNoop, nil, nil // never weaken an active manual ban or a longer automated ban
		}
	}
	if IsExpired(norm, now) {
		if exists {
			m.deleteLocked(k)
			return PutDeleted, nil, nil
		}
		return PutNoop, nil, nil
	}
	pruned, err := m.ensureCapacityLocked(k, norm.Automated, exists, prev.Automated, now)
	if err != nil {
		return PutNoop, pruned, err
	}
	m.writeLocked(k, norm, exists, prev.Automated)
	return PutStored, pruned, nil
}

// ensureUACapacityLocked makes room for a new ScopeUA decision k within MaxUADecisions.
func (m *MemoryStore) ensureUACapacityLocked(k DecisionKey, exists bool, now time.Time) ([]DecisionKey, error) {
	if k.Scope != engine.ScopeUA || exists || len(m.uaKeys) < MaxUADecisions {
		return nil, nil
	}
	pruned := m.pruneExpiredLocked(now)
	if len(m.uaKeys) >= MaxUADecisions {
		return pruned, fmt.Errorf("%w: at most %d user-agent decisions", engine.ErrStoreFull, MaxUADecisions)
	}
	return pruned, nil
}

func (m *MemoryStore) writeLocked(k DecisionKey, norm engine.StoredDecision, exists, prevAutomated bool) {
	if k.Scope == engine.ScopeUA && !exists {
		m.uaKeys = append(m.uaKeys, uaKey{k.Key, []byte(k.Key)})
	}
	if exists && prevAutomated {
		m.autoCount--
	}
	if norm.Automated {
		m.autoCount++
	}
	if !norm.ExpiresAt.IsZero() && !m.nextPrune.IsZero() && norm.ExpiresAt.Before(m.nextPrune) {
		m.nextPrune = norm.ExpiresAt
	}
	m.decisions[k] = norm
}

func (m *MemoryStore) ensureCapacityLocked(k DecisionKey, automated, exists, prevAutomated bool, now time.Time) ([]DecisionKey, error) {
	pruned, err := m.ensureUACapacityLocked(k, exists, now)
	if err != nil {
		return pruned, err
	}
	if automated {
		autoCap := max(m.maxEntries/10, 1)
		if (!exists || !prevAutomated) && m.autoCount >= autoCap {
			pruned = append(pruned, m.pruneExpiredLocked(now)...)
			if m.autoCount >= autoCap {
				return pruned, engine.ErrStoreFull
			}
		}
	}
	if !exists && len(m.decisions) >= m.maxEntries {
		pruned = append(pruned, m.pruneExpiredLocked(now)...)
		if len(m.decisions) >= m.maxEntries {
			return pruned, engine.ErrStoreFull
		}
	}
	return pruned, nil
}

func (m *MemoryStore) pruneExpiredLocked(now time.Time) []DecisionKey {
	if !m.nextPrune.IsZero() && now.Before(m.nextPrune) {
		return nil
	}
	m.pruneCount++
	soonest := noExpirySentinel
	var pruned []DecisionKey
	for ek, ed := range m.decisions {
		if IsExpired(ed, now) {
			m.deleteLocked(ek)
			pruned = append(pruned, ek)
			continue
		}
		if !ed.ExpiresAt.IsZero() && ed.ExpiresAt.Before(soonest) {
			soonest = ed.ExpiresAt
		}
	}
	if minNext := now.Add(time.Second); soonest.Before(minNext) {
		soonest = minNext // cap full-map scans at <=1/sec under staggered-expiry floods
	}
	m.nextPrune = soonest
	return pruned
}

func (m *MemoryStore) deleteLocked(k DecisionKey) {
	if prev, ok := m.decisions[k]; ok {
		if prev.Automated {
			m.autoCount--
		}
		if k.Scope == engine.ScopeUA {
			m.uaKeys = slices.DeleteFunc(m.uaKeys, func(u uaKey) bool { return u.key == k.Key })
		}
		delete(m.decisions, k)
	}
}

// MatchUserAgent returns the strongest active ScopeUA decision (deny over pow) whose key the
// User-Agent ua contains, ignoring ASCII case. It reads at most the first uaScanLen bytes of ua and
// does not allocate.
func (m *MemoryStore) MatchUserAgent(ua string) (engine.StoredDecision, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if len(m.uaKeys) == 0 || ua == "" {
		return engine.StoredDecision{}, false
	}
	var buf [uaScanLen]byte
	n := copy(buf[:], ua)
	lower := buf[:n]
	for i, c := range lower {
		if 'A' <= c && c <= 'Z' {
			lower[i] = c + ('a' - 'A')
		}
	}
	now := m.clock.Now()
	var best engine.StoredDecision
	for _, u := range m.uaKeys {
		if !bytes.Contains(lower, u.bytes) {
			continue
		}
		d := m.decisions[DecisionKey{Scope: engine.ScopeUA, Key: u.key}]
		if !IsExpired(d, now) && ActionRank(d.Action) > ActionRank(best.Action) {
			best = d
		}
	}
	return best, best.Action != ""
}

// ActionRank orders decision actions by strength: deny over pow over allow over none.
func ActionRank(a engine.Action) int {
	switch a {
	case engine.ActionDeny:
		return 3
	case engine.ActionPoW:
		return 2
	case engine.ActionAllow:
		return 1
	case engine.ActionMetaRefresh:
		return 0 // not a decision action
	default:
		return 0
	}
}

// DeleteDecision removes (scope, key) from memory.
func (m *MemoryStore) DeleteDecision(_ context.Context, scope engine.Scope, key string) error {
	norm, ok := NormalizeScopeKey(scope, strings.TrimSpace(key))
	if !ok {
		return fmt.Errorf("%w: invalid %s key %q", engine.ErrInvalidDecision, scope, key)
	}
	m.mu.Lock()
	m.deleteLocked(DecisionKey{Scope: scope, Key: norm})
	m.mu.Unlock()
	return nil
}

// ListDecisions returns a deterministically sorted slice of all active (non-expired) decisions.
func (m *MemoryStore) ListDecisions(_ context.Context) ([]engine.StoredDecision, error) {
	now := m.clock.Now()
	m.mu.RLock()
	out := make([]engine.StoredDecision, 0, len(m.decisions))
	for _, d := range m.decisions {
		if !IsExpired(d, now) {
			out = append(out, d)
		}
	}
	m.mu.RUnlock()
	slices.SortFunc(out, func(a, b engine.StoredDecision) int {
		if c := strings.Compare(string(a.Scope), string(b.Scope)); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out, nil
}

// Close is a no-op for MemoryStore.
func (*MemoryStore) Close() error { return nil }
