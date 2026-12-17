package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultKeyPrefix     = "aegis"
	defaultDialTimeout   = 3 * time.Second
	defaultIOTimeout     = 3 * time.Second
	defaultSyncInterval  = 30 * time.Second
	defaultReconnectBase = time.Second
	defaultReconnectMax  = 30 * time.Second
	maxScanIterations    = 2000
	defaultMaxDirty      = 100_000
	hdelBatchSize        = 256
)

var _ engine.StateStore = (*Store)(nil)

type dirtyOp uint8

const (
	dirtyPut dirtyOp = iota + 1
	dirtyDel
)

// Store mirrors active decisions in a bounded local MemoryStore for zero-latency reads
// while serializing mutations to Redis/Valkey with periodic HSCAN reconciliation and local fallback.
type Store struct {
	opts     Options
	hashKey  string
	clock    engine.Clock
	mem      *store.MemoryStore
	maxDirty int

	cmdMu   sync.Mutex
	cmdConn *client
	dirty   map[store.DecisionKey]dirtyOp

	fallback atomic.Bool
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup
	closeOne sync.Once
}

// Open connects to Redis/Valkey, loads all active decisions into the local mirror,
// and starts the background HSCAN reconciliation + reconnect loop. Startup fails closed.
func Open(ctx context.Context, opts Options) (*Store, error) {
	opts = normalizeOptions(opts)
	if opts.Addr == "" {
		return nil, errors.New("redis: addr is required")
	}
	cmdConn, err := dialClient(ctx, opts)
	if err != nil {
		return nil, err
	}
	maxDirty := opts.MaxEntries
	if maxDirty <= 0 {
		maxDirty = defaultMaxDirty
	}
	runCtx, cancel := context.WithCancel(context.Background())
	s := &Store{
		opts:     opts,
		hashKey:  opts.KeyPrefix + ":decisions:v1",
		clock:    opts.Clock,
		mem:      store.NewMemory(opts.Clock, opts.MaxEntries),
		maxDirty: maxDirty,
		cmdConn:  cmdConn,
		dirty:    make(map[store.DecisionKey]dirtyOp),
		ctx:      runCtx,
		cancel:   cancel,
	}
	if err := s.reconcileLocked(ctx, cmdConn, false); err != nil {
		_ = cmdConn.close()
		cancel()
		return nil, fmt.Errorf("redis: initial load: %w", err)
	}
	s.wg.Add(1)
	go s.syncLoop()
	return s, nil
}

func normalizeOptions(opts Options) Options {
	if opts.KeyPrefix == "" {
		opts.KeyPrefix = defaultKeyPrefix
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = defaultDialTimeout
	}
	if opts.IOTimeout <= 0 {
		opts.IOTimeout = defaultIOTimeout
	}
	if opts.SyncInterval <= 0 {
		opts.SyncInterval = defaultSyncInterval
	}
	if opts.ReconnectBase <= 0 {
		opts.ReconnectBase = defaultReconnectBase
	}
	if opts.ReconnectMax <= 0 {
		opts.ReconnectMax = defaultReconnectMax
	}
	if opts.ReconnectMax < opts.ReconnectBase {
		opts.ReconnectMax = opts.ReconnectBase
	}
	if opts.Clock == nil {
		opts.Clock = engine.SystemClock{}
	}
	return opts
}

// FallbackActive reports whether the store is currently serving from its local mirror fallback.
func (s *Store) FallbackActive() bool { return s.fallback.Load() }

// GetDecision serves active decisions from the local in-memory mirror with zero network I/O.
func (s *Store) GetDecision(ctx context.Context, scope engine.Scope, key string) (engine.StoredDecision, bool, error) {
	return s.mem.GetDecision(ctx, scope, key)
}

// MatchUserAgent serves ScopeUA decisions from the in-memory mirror (store.MemoryStore.MatchUserAgent).
func (s *Store) MatchUserAgent(ua string) (engine.StoredDecision, bool) {
	return s.mem.MatchUserAgent(ua)
}

// ListDecisions returns all active decisions from the local in-memory mirror.
func (s *Store) ListDecisions(ctx context.Context) ([]engine.StoredDecision, error) {
	return s.mem.ListDecisions(ctx)
}

// PutDecision serializes local mirror and Redis writes under cmdMu (fail-open to fallback on broker errors).
func (s *Store) PutDecision(ctx context.Context, d engine.StoredDecision) error {
	norm, err := store.NormalizeDecision(d)
	if err != nil {
		return err
	}
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	if s.ctx.Err() != nil {
		return errors.New("redis: store closed")
	}
	now := s.clock.Now()
	if norm.CreatedAt.IsZero() {
		norm.CreatedAt = now
	}
	outcome, pruned, err := s.mem.PutChecked(norm, now)
	if err != nil {
		s.deleteRemoteKeysLocked(ctx, pruned)
		return err
	}
	s.deleteRemoteKeysLocked(ctx, pruned)
	switch outcome {
	case store.PutStored:
		s.replicatePutLocked(ctx, norm)
	case store.PutDeleted:
		s.replicateDeleteLocked(ctx, norm.Scope, norm.Key)
	case store.PutNoop:
	}
	return nil
}

// DeleteDecision removes (scope, key) from memory and Redis under cmdMu.
func (s *Store) DeleteDecision(ctx context.Context, scope engine.Scope, key string) error {
	norm, ok := store.NormalizeScopeKey(scope, strings.TrimSpace(key))
	if !ok {
		return fmt.Errorf("%w: invalid %s key %q", engine.ErrInvalidDecision, scope, key)
	}
	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	if s.ctx.Err() != nil {
		return errors.New("redis: store closed")
	}
	if err := s.mem.DeleteDecision(ctx, scope, norm); err != nil {
		return err
	}
	s.replicateDeleteLocked(ctx, scope, norm)
	return nil
}

// Close cancels background sync loops, unblocks active broker I/O, and closes the connection.
func (s *Store) Close() error {
	s.closeOne.Do(func() {
		s.cancel()
		s.wg.Wait()
		s.cmdMu.Lock()
		_ = s.cmdConn.close()
		s.cmdConn = nil
		s.cmdMu.Unlock()
	})
	return nil
}

func fieldName(scope engine.Scope, key string) string { return string(scope) + "\x00" + key }

func parseFieldName(field string) (engine.Scope, string, bool) {
	sc, key, ok := strings.Cut(field, "\x00")
	if !ok || sc == "" || key == "" {
		return "", "", false
	}
	return engine.Scope(sc), key, true
}

func (s *Store) setFallback(active bool) {
	if s.fallback.Swap(active) != active && s.opts.OnFallbackChanged != nil {
		s.opts.OnFallbackChanged(active)
	}
}

func (s *Store) reportErr(err error) {
	if err != nil && s.opts.OnError != nil {
		s.opts.OnError(err)
	}
}

func (s *Store) markDirtyLocked(k store.DecisionKey, op dirtyOp) {
	if _, exists := s.dirty[k]; !exists && len(s.dirty) >= s.maxDirty {
		s.reportErr(errors.New("redis: dirty fallback queue full; dropping replication entry"))
		return
	}
	s.dirty[k] = op
}

func (s *Store) dropCmdConnLocked(err error) {
	_ = s.cmdConn.close()
	s.cmdConn = nil
	s.reportErr(err)
	s.setFallback(true)
}

func (s *Store) replicatePutLocked(ctx context.Context, d engine.StoredDecision) {
	k := store.DecisionKey{Scope: d.Scope, Key: d.Key}
	if s.cmdConn == nil {
		s.markDirtyLocked(k, dirtyPut)
		return
	}
	raw, err := json.Marshal(d)
	if err != nil {
		s.reportErr(err)
		return
	}
	if _, err := s.cmdConn.cmd(ctx, "HSET", s.hashKey, fieldName(d.Scope, d.Key), string(raw)); err != nil {
		s.markDirtyLocked(k, dirtyPut)
		s.dropCmdConnLocked(err)
		return
	}
	delete(s.dirty, k)
}

func (s *Store) replicateDeleteLocked(ctx context.Context, scope engine.Scope, key string) {
	k := store.DecisionKey{Scope: scope, Key: key}
	if s.cmdConn == nil {
		s.markDirtyLocked(k, dirtyDel)
		return
	}
	if _, err := s.cmdConn.cmd(ctx, "HDEL", s.hashKey, fieldName(scope, key)); err != nil {
		s.markDirtyLocked(k, dirtyDel)
		s.dropCmdConnLocked(err)
		return
	}
	delete(s.dirty, k)
}

func (s *Store) deleteRemoteKeysLocked(ctx context.Context, keys []store.DecisionKey) {
	if len(keys) == 0 || s.cmdConn == nil {
		return
	}
	for i := 0; i < len(keys); i += hdelBatchSize {
		batch := keys[i:min(i+hdelBatchSize, len(keys))]
		args := make([]string, 0, len(batch)+2)
		args = append(args, "HDEL", s.hashKey)
		for _, k := range batch {
			args = append(args, fieldName(k.Scope, k.Key))
		}
		if _, err := s.cmdConn.cmd(ctx, args...); err != nil {
			s.dropCmdConnLocked(err)
			return
		}
	}
}

func (s *Store) syncLoop() {
	defer s.wg.Done()
	backoff := s.opts.ReconnectBase
	for {
		wait := s.opts.SyncInterval
		if s.fallback.Load() {
			wait = backoff
		}
		if !s.sleepCtx(wait) {
			return
		}
		if err := s.syncOnce(); err != nil {
			if s.ctx.Err() != nil {
				return
			}
			s.reportErr(err)
			s.setFallback(true)
			backoff = min(backoff*2, s.opts.ReconnectMax)
			continue
		}
		backoff = s.opts.ReconnectBase
		s.setFallback(false)
	}
}

func (s *Store) syncOnce() error {
	// Dial outside cmdMu so local mirror writes never stall during broker outages.
	var dialed *client
	s.cmdMu.Lock()
	needDial := s.cmdConn == nil
	s.cmdMu.Unlock()
	if needDial {
		c, err := dialClient(s.ctx, s.opts)
		if err != nil {
			return err
		}
		dialed = c
	}

	s.cmdMu.Lock()
	defer s.cmdMu.Unlock()
	if s.ctx.Err() != nil {
		_ = dialed.close()
		return s.ctx.Err()
	}
	if dialed != nil {
		_ = s.cmdConn.close()
		s.cmdConn = dialed
	}
	if s.cmdConn == nil {
		return errors.New("redis: disconnected")
	}
	if err := s.flushDirtyLocked(s.ctx, s.cmdConn); err != nil {
		_ = s.cmdConn.close()
		s.cmdConn = nil
		return err
	}
	if err := s.reconcileLocked(s.ctx, s.cmdConn, true); err != nil {
		_ = s.cmdConn.close()
		s.cmdConn = nil
		return err
	}
	return nil
}

func (s *Store) flushDirtyLocked(ctx context.Context, c *client) error {
	for k, op := range s.dirty {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := s.flushOneDirtyLocked(ctx, c, k, op); err != nil {
			return err
		}
		delete(s.dirty, k)
	}
	return nil
}

func (s *Store) flushOneDirtyLocked(ctx context.Context, c *client, k store.DecisionKey, op dirtyOp) error {
	if op == dirtyPut {
		d, ok, err := s.mem.GetDecision(ctx, k.Scope, k.Key)
		if err != nil {
			return err
		}
		if ok {
			raw, err := json.Marshal(d)
			if err != nil {
				return err
			}
			_, err = c.cmd(ctx, "HSET", s.hashKey, fieldName(d.Scope, d.Key), string(raw))
			return err
		}
	}
	_, err := c.cmd(ctx, "HDEL", s.hashKey, fieldName(k.Scope, k.Key))
	return err
}

func (s *Store) reconcileLocked(ctx context.Context, c *client, pruneMissing bool) error {
	now := s.clock.Now()
	maxEntries := max(s.maxDirty*2, 200_000)
	seen := make(map[store.DecisionKey]struct{})
	var expired []string
	cursor, completed := "0", false
	for range maxScanIterations {
		if err := ctx.Err(); err != nil {
			return err
		}
		nextCur, pairs, err := scanPage(ctx, c, s.hashKey, cursor)
		if err != nil {
			return err
		}
		if capped := s.processScanPairsLocked(ctx, c, pairs, now, maxEntries, seen, &expired); capped {
			s.flushExpiredLocked(ctx, c, &expired)
			s.reportErr(errors.New("redis: HSCAN entry cap reached; skipping local prune"))
			return nil
		}
		cursor = nextCur
		if cursor == "0" {
			completed = true
			break
		}
	}
	s.flushExpiredLocked(ctx, c, &expired)
	if !completed {
		s.reportErr(errors.New("redis: HSCAN iteration cap reached; skipping local prune"))
		return nil
	}
	if pruneMissing {
		s.pruneAbsentLocalLocked(seen)
	}
	return nil
}

func (s *Store) processScanPairsLocked(ctx context.Context, c *client, pairs []respValue, now time.Time, maxEntries int, seen map[store.DecisionKey]struct{}, expired *[]string) bool {
	for i := 0; i < len(pairs); i += 2 {
		s.applyRemoteEntryLocked(pairs[i].str, pairs[i+1].str, now, seen, expired)
		if len(*expired) >= hdelBatchSize {
			s.flushExpiredLocked(ctx, c, expired)
		}
		if len(seen) > maxEntries {
			return true
		}
	}
	return false
}

func scanPage(ctx context.Context, c *client, hashKey, cursor string) (string, []respValue, error) {
	res, err := c.cmd(ctx, "HSCAN", hashKey, cursor, "COUNT", "256")
	if err != nil {
		return "", nil, err
	}
	if res.kind != '*' || len(res.array) != 2 || res.array[0].kind != '$' || res.array[0].null || res.array[0].str == "" || res.array[1].kind != '*' || len(res.array[1].array)%2 != 0 {
		return "", nil, errors.New("redis: malformed HSCAN reply")
	}
	return res.array[0].str, res.array[1].array, nil
}

func (s *Store) flushExpiredLocked(ctx context.Context, c *client, expired *[]string) {
	if len(*expired) == 0 {
		return
	}
	args := make([]string, 0, len(*expired)+2)
	args = append(args, "HDEL", s.hashKey)
	args = append(args, *expired...)
	_, _ = c.cmd(ctx, args...)
	*expired = (*expired)[:0]
}

func (s *Store) applyRemoteEntryLocked(field, val string, now time.Time, seen map[store.DecisionKey]struct{}, expired *[]string) {
	var d engine.StoredDecision
	if err := json.Unmarshal([]byte(val), &d); err != nil {
		s.reportErr(fmt.Errorf("redis: corrupt decision record: %w", err))
		return
	}
	if store.IsExpired(d, now) {
		*expired = append(*expired, field)
		if sc, key, ok := parseFieldName(field); ok {
			_ = s.mem.DeleteDecision(context.Background(), sc, key)
		}
		return
	}
	norm, err := store.NormalizeDecision(d)
	if err != nil || field != fieldName(norm.Scope, norm.Key) {
		s.reportErr(errors.New("redis: invalid or mismatched remote decision record"))
		return
	}
	k := store.DecisionKey{Scope: norm.Scope, Key: norm.Key}
	if _, pending := s.dirty[k]; pending {
		return
	}
	if _, _, err := s.mem.PutChecked(norm, now); err != nil {
		s.reportErr(err)
		return
	}
	seen[k] = struct{}{}
}

func (s *Store) pruneAbsentLocalLocked(seen map[store.DecisionKey]struct{}) {
	local, err := s.mem.ListDecisions(context.Background())
	if err != nil {
		return
	}
	for _, d := range local {
		k := store.DecisionKey{Scope: d.Scope, Key: d.Key}
		if _, ok := seen[k]; ok {
			continue
		}
		if _, pending := s.dirty[k]; pending {
			continue
		}
		_ = s.mem.DeleteDecision(context.Background(), d.Scope, d.Key)
	}
}

func (s *Store) sleepCtx(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-s.ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
