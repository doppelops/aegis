// Package bbolt provides a pure-Go persistent engine.StateStore backed by go.etcd.io/bbolt.
package bbolt

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/pkg/engine"
)

var (
	_ engine.StateStore = (*Store)(nil)

	decisionsBucket = []byte("decisions_v1")
	errDBClosed     = errors.New("bbolt: database closed")
)

// Store mirrors active decisions in memory for fast reads while serializing writes to memory and bbolt.
// Startup corruption or lock timeout fails closed; runtime disk write errors fail open (THREAT_MODEL.md).
type Store struct {
	mu      sync.Mutex
	clock   engine.Clock
	db      *bolt.DB
	mem     *store.MemoryStore
	onError func(error)
}

// Open opens or initializes a bbolt database at path and loads active decisions into memory.
func Open(path string, clock engine.Clock, onError func(error)) (*Store, error) {
	return openWithLimit(path, clock, 0, onError)
}

func openWithLimit(path string, clock engine.Clock, maxEntries int, onError func(error)) (*Store, error) {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("bbolt: open %q: %w", path, err)
	}
	mem := store.NewMemory(clock, maxEntries)
	if err := initAndLoad(db, mem, clock.Now()); err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{clock: clock, db: db, mem: mem, onError: onError}, nil
}

func initAndLoad(db *bolt.DB, mem *store.MemoryStore, now time.Time) error {
	return db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(decisionsBucket)
		if err != nil {
			return fmt.Errorf("bbolt: init bucket: %w", err)
		}
		var expired [][]byte
		if err := b.ForEach(func(k, v []byte) error {
			var d engine.StoredDecision
			if err := json.Unmarshal(v, &d); err != nil {
				return fmt.Errorf("bbolt: corrupt decision record: %w", err)
			}
			if store.IsExpired(d, now) {
				expired = append(expired, append([]byte(nil), k...))
				return nil
			}
			return mem.PutDecision(context.Background(), d)
		}); err != nil {
			return err
		}
		for _, k := range expired {
			if err := b.Delete(k); err != nil {
				return fmt.Errorf("bbolt: prune expired record: %w", err)
			}
		}
		return nil
	})
}

// GetDecision serves active decisions from the in-memory mirror with zero disk I/O.
func (s *Store) GetDecision(ctx context.Context, scope engine.Scope, key string) (engine.StoredDecision, bool, error) {
	return s.mem.GetDecision(ctx, scope, key)
}

// PutDecision serializes memory and bbolt writes under s.mu so disk and memory stay ordered identically.
func (s *Store) PutDecision(_ context.Context, d engine.StoredDecision) error {
	norm, err := store.NormalizeDecision(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.clock.Now()
	if norm.CreatedAt.IsZero() {
		norm.CreatedAt = now
	}
	outcome, pruned, err := s.mem.PutChecked(norm, now)
	if err != nil {
		if len(pruned) > 0 {
			s.persistPutLocked(nil, nil, store.PutNoop, pruned)
		}
		return err
	}
	if len(pruned) > 0 || outcome != store.PutNoop {
		var raw []byte
		if outcome == store.PutStored {
			if raw, err = json.Marshal(norm); err != nil {
				return fmt.Errorf("bbolt: encode decision: %w", err)
			}
		}
		s.persistPutLocked(recordKey(norm.Scope, norm.Key), raw, outcome, pruned)
	}
	return nil
}

func (s *Store) persistPutLocked(key, raw []byte, outcome store.PutOutcome, pruned []store.DecisionKey) {
	s.persistLocked(func(b *bolt.Bucket) error {
		for _, pk := range pruned {
			if err := b.Delete(recordKey(pk.Scope, pk.Key)); err != nil {
				return err
			}
		}
		switch outcome {
		case store.PutDeleted:
			return b.Delete(key)
		case store.PutStored:
			return b.Put(key, raw)
		case store.PutNoop:
			return nil
		}
		return nil
	})
}

// DeleteDecision removes (scope, key) from memory and bbolt under s.mu.
func (s *Store) DeleteDecision(ctx context.Context, scope engine.Scope, key string) error {
	norm, ok := store.NormalizeScopeKey(scope, strings.TrimSpace(key))
	if !ok {
		return fmt.Errorf("%w: invalid %s key %q", engine.ErrInvalidDecision, scope, key)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.mem.DeleteDecision(ctx, scope, norm); err != nil {
		return err
	}
	s.persistLocked(func(b *bolt.Bucket) error { return b.Delete(recordKey(scope, norm)) })
	return nil
}

// MatchUserAgent serves ScopeUA decisions from the in-memory mirror (store.MemoryStore.MatchUserAgent).
func (s *Store) MatchUserAgent(ua string) (engine.StoredDecision, bool) {
	return s.mem.MatchUserAgent(ua)
}

// ListDecisions returns all active decisions from the in-memory mirror.
func (s *Store) ListDecisions(ctx context.Context) ([]engine.StoredDecision, error) {
	return s.mem.ListDecisions(ctx)
}

func recordKey(scope engine.Scope, key string) []byte {
	return append(append(append(make([]byte, 0, len(scope)+1+len(key)), scope...), 0), key...)
}

// Close closes the underlying bbolt database.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	err := s.db.Close()
	s.db = nil
	return err
}

func (s *Store) persistLocked(fn func(b *bolt.Bucket) error) {
	var err error
	if s.db == nil {
		err = errDBClosed
	} else {
		err = s.db.Update(func(tx *bolt.Tx) error { return fn(tx.Bucket(decisionsBucket)) })
	}
	if err != nil && s.onError != nil {
		s.onError(err)
	}
}
