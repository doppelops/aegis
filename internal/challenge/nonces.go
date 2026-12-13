package challenge

import (
	"container/heap"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/doppelops/aegis/pkg/engine"
)

var (
	// ErrNonceReplayed means the nonce was already spent within its validity window.
	ErrNonceReplayed = errors.New("challenge: nonce replayed")
	// ErrNonceCacheFull means no expired slot could be reclaimed; callers must fail closed (never mint a pass).
	ErrNonceCacheFull = errors.New("challenge: nonce cache full")
	// ErrNonceInvalid means the nonce is empty, oversized, or already past its expiry.
	ErrNonceInvalid = errors.New("challenge: nonce invalid or expired")
)

const (
	// DefaultNonceCacheEntries bounds the cache when NewNonceCache receives maxEntries <= 0.
	DefaultNonceCacheEntries = 65536
	// maxNonceBytes caps per-entry memory; server-minted nonces are far shorter.
	maxNonceBytes = 64
)

// NonceCache records challenge nonces as spent at /verify time so a solved challenge mints at most one
// pass. Issuance stays stateless (the nonce rides inside the HMAC-signed challenge token), so cheap GET
// floods cannot fill the cache. The main cache holds only solved challenges and fails closed when full;
// submissions that cost the sender nothing go to a second cache that forgets the oldest instead.
type NonceCache struct {
	clock        engine.Clock
	onFull       func()
	max          int
	forgetOldest bool // make room instead of failing when full
	mu           sync.Mutex
	// spent and byExpiry always hold the same entries: a spent nonce is removed only once expired, and
	// expiry order (not spend order) drives eviction because each token carries its own issued_at.
	spent    map[string]time.Time
	byExpiry expiryHeap
}

// NewNonceCache constructs a NonceCache; onFull (optional) is invoked on each fail-closed Spend.
func NewNonceCache(clock engine.Clock, maxEntries int, onFull func()) *NonceCache {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	if maxEntries <= 0 {
		maxEntries = DefaultNonceCacheEntries
	}
	if onFull == nil {
		onFull = func() {}
	}
	return &NonceCache{clock: clock, onFull: onFull, max: maxEntries, spent: make(map[string]time.Time)}
}

// newForgettingNonceCache is for nonces whose reuse costs little: it never refuses a new one.
func newForgettingNonceCache(clock engine.Clock) *NonceCache {
	c := NewNonceCache(clock, DefaultNonceCacheEntries, nil)
	c.forgetOldest = true
	return c
}

// Spent reports whether nonce is already spent (and not yet expired), without spending it.
func (c *NonceCache) Spent(nonce string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	exp, ok := c.spent[nonce]
	return ok && c.clock.Now().Before(exp)
}

// Spend atomically marks nonce as used until expiresAt, which must come from the authenticated
// challenge token. It evicts expired entries before failing closed with ErrNonceCacheFull.
func (c *NonceCache) Spend(nonce string, expiresAt time.Time) error {
	if nonce == "" || len(nonce) > maxNonceBytes {
		return ErrNonceInvalid
	}
	c.mu.Lock()
	now := c.clock.Now()
	if !now.Before(expiresAt) {
		c.mu.Unlock()
		return ErrNonceInvalid
	}
	c.evictLocked(now)
	if _, ok := c.spent[nonce]; ok {
		c.mu.Unlock()
		return ErrNonceReplayed
	}
	if len(c.spent) >= c.max {
		if !c.forgetOldest {
			c.mu.Unlock()
			c.onFull()
			return ErrNonceCacheFull
		}
		delete(c.spent, heap.Pop(&c.byExpiry).(spentNonce).nonce)
	}
	nonce = strings.Clone(nonce) // don't pin the request buffer the nonce was sliced from
	c.spent[nonce] = expiresAt
	heap.Push(&c.byExpiry, spentNonce{nonce: nonce, expiresAt: expiresAt})
	c.mu.Unlock()
	return nil
}

func (c *NonceCache) evictLocked(now time.Time) {
	for len(c.byExpiry) > 0 && !now.Before(c.byExpiry[0].expiresAt) {
		delete(c.spent, heap.Pop(&c.byExpiry).(spentNonce).nonce)
	}
}

type spentNonce struct {
	nonce     string
	expiresAt time.Time
}

type expiryHeap []spentNonce

func (h expiryHeap) Len() int           { return len(h) }
func (h expiryHeap) Less(i, j int) bool { return h[i].expiresAt.Before(h[j].expiresAt) }
func (h expiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *expiryHeap) Push(x any)        { *h = append(*h, x.(spentNonce)) }
func (h *expiryHeap) Pop() any {
	old := *h
	n := len(old) - 1
	x := old[n]
	old[n] = spentNonce{}
	*h = old[:n]
	return x
}
