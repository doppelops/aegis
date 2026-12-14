// Package bolthistory is the "file" event history backend (ADR-0011): an embedded bbolt database
// holding chosen events plus per-minute counts of every event, bounded by age and count. Ingested
// events (router and firewall logs) have their own bucket, so they can have their own limits.
package bolthistory

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	defaultLimit  = 1000
	maxLimit      = 50_001 // the events summary reads up to 50,000 (the HTTP list stays at 10,000)
	pruneEvery    = time.Minute
	pruneMaxBatch = 50_000 // keys deleted per transaction, so one prune never holds a huge write
	moveBatch     = 10_000 // events moved per transaction when upgrading
)

var (
	eventsBucket   = []byte("events_v1")   // key: unix nanos (8 bytes BE) + sequence (4 bytes BE); value: event JSON
	ingestedBucket = []byte("ingested_v1") // the same, for ingested events
	countsBucket   = []byte("counts_v1")   // key: unix minute (8 bytes BE) + kind + 0x00 + lower-case host; value: uint64 BE

	_ engine.ManagedHistory    = (*History)(nil)
	_ engine.IngestedIPCounter = (*History)(nil)
	_ events.Writer            = (*History)(nil)
)

// Options configures a History. Keep and MaxEvents must be positive.
type Options struct {
	Path                 string
	Keep                 time.Duration
	MaxEvents            int
	Kinds                []engine.EventKind // kinds always stored
	AllowedSamplePercent int                // share of request.allowed stored when not listed in Kinds
	Ingested             engine.IngestedPolicy
	Clock                engine.Clock
}

// History is safe for concurrent use.
type History struct {
	opts Options
	keep map[engine.EventKind]bool

	swap sync.RWMutex // held to read db; compaction takes it to replace db
	db   *bolt.DB

	mu        sync.Mutex // serializes writes and deletes, and guards the fields below
	policy    engine.IngestedPolicy
	sampleAcc int
	seq       uint32
	web       int // events stored in eventsBucket
	ingested  int // events stored in ingestedBucket
	lastPrune time.Time
	hosts     events.HostLimiter
}

// Open opens or creates the history database at o.Path.
func Open(o Options) (*History, error) {
	if o.Keep <= 0 || o.MaxEvents <= 0 {
		return nil, errors.New("bolthistory: keep and max_events must be positive")
	}
	if o.Clock == nil {
		o.Clock = engine.SystemClock{}
	}
	db, err := bolt.Open(o.Path, 0o600, &bolt.Options{Timeout: time.Second})
	if err != nil {
		return nil, fmt.Errorf("bolthistory: open %q: %w", o.Path, err)
	}
	h := &History{db: db, opts: o, policy: o.Ingested, keep: make(map[engine.EventKind]bool)}
	for _, k := range o.Kinds {
		h.keep[k] = true
	}
	if err := h.init(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("bolthistory: init %q: %w", o.Path, err)
	}
	return h, nil
}

// init creates the buckets and counts what is stored. The first time, it moves ingested events that
// an older version stored with the rest into their own bucket.
func (h *History) init() error {
	var firstTime bool
	err := h.db.Update(func(tx *bolt.Tx) error {
		firstTime = tx.Bucket(ingestedBucket) == nil
		for _, name := range [][]byte{countsBucket, eventsBucket, ingestedBucket} {
			if _, err := tx.CreateBucketIfNotExists(name); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if firstTime {
		if err := h.moveIngested(); err != nil {
			return err
		}
	}
	return h.db.View(func(tx *bolt.Tx) error {
		h.web, h.ingested = tx.Bucket(eventsBucket).Stats().KeyN, tx.Bucket(ingestedBucket).Stats().KeyN
		return nil
	})
}

// moveIngested moves ingested events out of eventsBucket, a batch per transaction.
func (h *History) moveIngested() error {
	var next []byte
	for {
		err := h.db.Update(func(tx *bolt.Tx) (err error) {
			next, err = moveFrom(tx.Bucket(eventsBucket), tx.Bucket(ingestedBucket), next)
			return err
		})
		if err != nil || next == nil {
			return err
		}
	}
}

// moveFrom moves up to moveBatch ingested events, starting at key start. next is where to go on, or
// nil when the end was reached.
func moveFrom(from, to *bolt.Bucket, start []byte) (next []byte, err error) {
	var keys [][]byte
	c := from.Cursor()
	k, v := c.Seek(start)
	for ; k != nil && len(keys) < moveBatch; k, v = c.Next() {
		if ev, ok := decodeEvent(v); ok && engine.IsIngestedEventKind(ev.Kind) {
			keys = append(keys, slices.Clone(k))
		}
	}
	next = slices.Clone(k)
	for _, key := range keys {
		if err := to.Put(key, slices.Clone(from.Get(key))); err != nil {
			return nil, err
		}
	}
	return next, deleteKeys(from, keys)
}

// Close closes the database.
func (h *History) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.swap.Lock()
	defer h.swap.Unlock()
	return h.db.Close()
}

// SetSiteHosts names the operator's own hosts, which counts never fold together.
func (h *History) SetSiteHosts(hosts []string) { h.hosts.SetSiteHosts(hosts) }

// SetIngestedPolicy changes how ingested events are stored; the next write applies new limits.
func (h *History) SetIngestedPolicy(p engine.IngestedPolicy) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.policy, h.lastPrune = p, time.Time{}
}

// WriteBatch stores the chosen events, adds every event to the per-minute counts, then prunes.
func (h *History) WriteBatch(_ context.Context, batch []engine.Event) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	var web, ingested int
	err := h.db.Update(func(tx *bolt.Tx) (err error) {
		web, ingested, err = h.put(tx, batch)
		return err
	})
	if err != nil {
		return fmt.Errorf("bolthistory: write: %w", err)
	}
	h.web += web
	h.ingested += ingested
	now := h.opts.Clock.Now()
	if now.Sub(h.lastPrune) >= pruneEvery || h.overCap() {
		h.lastPrune = now
		if err := h.prune(now); err != nil {
			return fmt.Errorf("bolthistory: prune: %w", err)
		}
	}
	return nil
}

// put writes a batch and its counts, and says how many events of each class it stored.
func (h *History) put(tx *bolt.Tx, batch []engine.Event) (web, ingested int, err error) {
	counts := make(map[string]uint64)
	for _, ev := range batch {
		counted := ev
		counted.Host = h.hosts.Host(ev.Timestamp, ev.Kind, strings.ToLower(ev.Host))
		counts[string(countKey(counted))]++
		bucket := h.bucketFor(ev)
		if bucket == nil {
			continue
		}
		data, err := json.Marshal(ev)
		if err != nil {
			return 0, 0, fmt.Errorf("encode event: %w", err)
		}
		h.seq++
		if err := tx.Bucket(bucket).Put(eventKey(ev.Timestamp, h.seq), data); err != nil {
			return 0, 0, err
		}
		if engine.IsIngestedEventKind(ev.Kind) {
			ingested++
		} else {
			web++
		}
	}
	return web, ingested, addCounts(tx.Bucket(countsBucket), counts)
}

// bucketFor is where an event is stored, or nil if it is not stored one by one.
func (h *History) bucketFor(ev engine.Event) []byte {
	if engine.IsIngestedEventKind(ev.Kind) {
		if h.policy.Saves(h.keep[ev.Kind]) {
			return ingestedBucket
		}
		return nil
	}
	if h.chosen(ev) {
		return eventsBucket
	}
	return nil
}

func (h *History) overCap() bool {
	if h.policy.MaxEvents > 0 {
		return h.web > h.opts.MaxEvents || h.ingested > h.policy.MaxEvents
	}
	return h.web+h.ingested > h.opts.MaxEvents
}

// chosen applies events.history.record: listed kinds and notable allowed visits (agent protocols,
// scored, shadow/trial, or tagged signals) always; routine allowed visits by percentage.
func (h *History) chosen(ev engine.Event) bool {
	if h.keep[ev.Kind] {
		return true
	}
	if ev.Kind != engine.EventRequestAllowed {
		return false
	}
	if engine.AlwaysRecordAllowed(ev) {
		return true
	}
	if h.opts.AllowedSamplePercent <= 0 {
		return false
	}
	h.sampleAcc += h.opts.AllowedSamplePercent
	if h.sampleAcc >= 100 {
		h.sampleAcc -= 100
		return true
	}
	return false
}

func addCounts(b *bolt.Bucket, counts map[string]uint64) error {
	for k, n := range counts {
		if v := b.Get([]byte(k)); len(v) == 8 {
			n += binary.BigEndian.Uint64(v)
		}
		if err := b.Put([]byte(k), binary.BigEndian.AppendUint64(nil, n)); err != nil {
			return err
		}
	}
	return nil
}

// prune removes events older than their keep, counts older than Keep, then the oldest events beyond
// the limits.
func (h *History) prune(now time.Time) error {
	webCut := now.Add(-h.opts.Keep)
	n, err := h.trim(eventsBucket, before(eventKey(webCut, 0)))
	h.web -= n
	if err != nil {
		return err
	}
	n, err = h.trim(ingestedBucket, before(eventKey(now.Add(-cmp.Or(h.policy.Keep, h.opts.Keep)), 0)))
	h.ingested -= n
	if err != nil {
		return err
	}
	if _, err := h.trim(countsBucket, before(minuteKey(webCut))); err != nil {
		return err
	}
	if h.policy.MaxEvents <= 0 {
		return h.trimShared()
	}
	excess := h.web - h.opts.MaxEvents
	n, err = h.trim(eventsBucket, func(_ []byte, done int) bool { return done < excess })
	h.web -= n
	if err != nil {
		return err
	}
	excess = h.ingested - h.policy.MaxEvents
	n, err = h.trim(ingestedBucket, func(_ []byte, done int) bool { return done < excess })
	h.ingested -= n
	return err
}

// before matches keys that sort before cut.
func before(cut []byte) func([]byte, int) bool {
	return func(k []byte, _ int) bool { return bytes.Compare(k, cut) < 0 }
}

// trim deletes a bucket's leading keys while del(key, number already deleted) holds, a batch per
// transaction, and returns how many it deleted.
func (h *History) trim(bucket []byte, del func(k []byte, done int) bool) (int, error) {
	total := 0
	for {
		var keys [][]byte
		err := h.db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket(bucket)
			keys = collect(b, func(k []byte, n int) bool { return del(k, total+n) })
			return deleteKeys(b, keys)
		})
		if err != nil {
			return total, err
		}
		total += len(keys)
		if len(keys) < pruneMaxBatch {
			return total, nil
		}
	}
}

// trimShared deletes the oldest events of either kind while together they exceed MaxEvents.
func (h *History) trimShared() error {
	for h.web+h.ingested > h.opts.MaxEvents {
		var web, ingested [][]byte
		err := h.db.Update(func(tx *bolt.Tx) error {
			a, b := tx.Bucket(eventsBucket), tx.Bucket(ingestedBucket)
			web, ingested = oldest(a, b, min(h.web+h.ingested-h.opts.MaxEvents, pruneMaxBatch))
			if err := deleteKeys(a, web); err != nil {
				return err
			}
			return deleteKeys(b, ingested)
		})
		if err != nil || len(web)+len(ingested) == 0 {
			return err
		}
		h.web -= len(web)
		h.ingested -= len(ingested)
	}
	return nil
}

// oldest returns the n oldest keys across two buckets, split by bucket.
func oldest(a, b *bolt.Bucket, n int) (fromA, fromB [][]byte) {
	ca, cb := a.Cursor(), b.Cursor()
	x, _ := ca.First()
	y, _ := cb.First()
	for len(fromA)+len(fromB) < n && (x != nil || y != nil) {
		if y == nil || (x != nil && bytes.Compare(x, y) <= 0) {
			fromA = append(fromA, slices.Clone(x))
			x, _ = ca.Next()
		} else {
			fromB = append(fromB, slices.Clone(y))
			y, _ = cb.Next()
		}
	}
	return fromA, fromB
}

// collect returns up to pruneMaxBatch leading keys for which del(key, index) holds.
func collect(b *bolt.Bucket, del func(k []byte, n int) bool) [][]byte {
	var keys [][]byte
	c := b.Cursor()
	for k, _ := c.First(); k != nil && len(keys) < pruneMaxBatch && del(k, len(keys)); k, _ = c.Next() {
		keys = append(keys, slices.Clone(k))
	}
	return keys
}

func deleteKeys(b *bolt.Bucket, keys [][]byte) error {
	for _, k := range keys {
		if err := b.Delete(k); err != nil {
			return err
		}
	}
	return nil
}

// view runs a read transaction on the current database.
func (h *History) view(f func(tx *bolt.Tx) error) error {
	h.swap.RLock()
	defer h.swap.RUnlock()
	return h.db.View(f)
}

// QueryEvents returns the newest events matching q, oldest first.
func (h *History) QueryEvents(ctx context.Context, q engine.EventQuery) ([]engine.Event, error) {
	kinds, none := q.KindFilter()
	if none {
		return nil, nil
	}
	return h.scanEvents(ctx, q, kinds)
}

// scanEvents reads the newest events of the given kinds that match q.
func (h *History) scanEvents(ctx context.Context, q engine.EventQuery, kinds []engine.EventKind) ([]engine.Event, error) {
	limit := clampLimit(q.Limit)
	var out []engine.Event
	err := h.view(func(tx *bolt.Tx) error {
		web := newStream(tx.Bucket(eventsBucket), wants(kinds, false), q.Until)
		ingested := newStream(tx.Bucket(ingestedBucket), wants(kinds, true), q.Until)
		since := eventKey(q.Since, 0)
		for k, v := newest(web, ingested); k != nil && len(out) < limit; k, v = newest(web, ingested) {
			if !q.Since.IsZero() && bytes.Compare(k, since) < 0 {
				break
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			if ev, ok := decodeEvent(v); ok && q.Matches(ev) {
				out = append(out, ev)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bolthistory: query: %w", err)
	}
	slices.Reverse(out)
	return out, nil
}

// wants reports whether a query for kinds can match ingested events (or, with false, the others).
func wants(kinds []engine.EventKind, ingested bool) bool {
	return len(kinds) == 0 || slices.ContainsFunc(kinds, func(k engine.EventKind) bool { return engine.IsIngestedEventKind(k) == ingested })
}

// stream reads a bucket newest first; k is its next record, nil when used up.
type stream struct {
	c    *bolt.Cursor
	k, v []byte
}

func newStream(b *bolt.Bucket, wanted bool, until time.Time) *stream {
	s := &stream{c: b.Cursor()}
	if wanted {
		s.k, s.v = lastBefore(s.c, until)
	}
	return s
}

// newest takes the newer of two streams' next records; k is nil when both are used up.
func newest(a, b *stream) (k, v []byte) {
	s := a
	if a.k == nil || (b.k != nil && bytes.Compare(b.k, a.k) > 0) {
		s = b
	}
	k, v = s.k, s.v
	if k != nil {
		s.k, s.v = s.c.Prev()
	}
	return k, v
}

func clampLimit(n int) int {
	if n <= 0 {
		return defaultLimit
	}
	return min(n, maxLimit)
}

// lastBefore positions c on the newest key before until (the newest key when until is zero).
func lastBefore(c *bolt.Cursor, until time.Time) (k, v []byte) {
	if until.IsZero() {
		return c.Last()
	}
	if k, _ := c.Seek(eventKey(until, 0)); k == nil {
		return c.Last()
	}
	return c.Prev()
}

// CountIngestedIPs counts distinct client IPs in the ingested bucket for [since, until) by scanning
// client_ip directly out of each JSON record without allocating an Event slice.
func (h *History) CountIngestedIPs(ctx context.Context, since, until time.Time, limit int) (int, bool, error) {
	maxScan := clampLimit(limit)
	ips := make(map[netip.Addr]struct{})
	var truncated bool
	var sinceKey []byte
	if !since.IsZero() {
		sinceKey = eventKey(since, 0)
	}
	err := h.view(func(tx *bolt.Tx) error {
		c := tx.Bucket(ingestedBucket).Cursor()
		for k, v, seen := firstIngested(c, until); k != nil && bytes.Compare(k, sinceKey) >= 0; k, v, seen = prevIngested(c, seen) {
			if err := ctx.Err(); err != nil {
				return err
			}
			if seen >= maxScan {
				truncated = true
				break
			}
			if ip, ok := extractClientIP(v); ok {
				ips[ip] = struct{}{}
			}
		}
		return nil
	})
	if err != nil {
		return 0, false, fmt.Errorf("bolthistory: count ingested IPs: %w", err)
	}
	return len(ips), truncated, nil
}

func firstIngested(c *bolt.Cursor, until time.Time) (k, v []byte, seen int) {
	k, v = lastBefore(c, until)
	return k, v, 0
}

func prevIngested(c *bolt.Cursor, seen int) (k, v []byte, nextSeen int) {
	k, v = c.Prev()
	return k, v, seen + 1
}

var (
	clientIPKey   = []byte(`"client_ip"`)
	clientIPField = []byte(`"client_ip":"`)
)

// extractClientIP parses client_ip directly from a stored Event JSON blob without unmarshaling the
// entire struct, falling back to full JSON decoding only when the field is formatted unusually.
func extractClientIP(v []byte) (netip.Addr, bool) {
	if _, rest, ok := bytes.Cut(v, clientIPField); ok {
		if end := bytes.IndexByte(rest, '"'); end > 0 && bytes.IndexByte(rest[:end], '\\') < 0 {
			var ip netip.Addr
			if ip.UnmarshalText(rest[:end]) == nil {
				return ip, true
			}
		}
	} else if !bytes.Contains(v, clientIPKey) {
		return netip.Addr{}, false
	}
	ev, ok := decodeEvent(v)
	return ev.ClientIP, ok && ev.ClientIP.IsValid()
}

// decodeEvent skips a record from a newer or damaged version rather than failing the query.
func decodeEvent(v []byte) (engine.Event, bool) {
	var ev engine.Event
	return ev, json.Unmarshal(v, &ev) == nil
}

// QueryCounts returns per-minute counts in [since, until), oldest first.
func (h *History) QueryCounts(ctx context.Context, since, until time.Time) ([]engine.EventCount, error) {
	out := h.hosts.Rows()
	start := minuteKey(since.UTC().Truncate(time.Minute))
	end := minuteKey(minuteCeil(until)) // a partial last minute (the live one) is included
	err := h.view(func(tx *bolt.Tx) error {
		c := tx.Bucket(countsBucket).Cursor()
		// Newest first, so recent rows keep their host if the range holds too many.
		for k, v := cursorBefore(c, end); k != nil && bytes.Compare(k, start) >= 0; k, v = c.Prev() {
			if err := ctx.Err(); err != nil {
				return err
			}
			if ec, ok := parseCount(k, v); ok {
				out.Add(ec)
			}
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("bolthistory: counts: %w", err)
	}
	return out.Sorted(), nil
}

// cursorBefore moves c to the last key that sorts before end.
func cursorBefore(c *bolt.Cursor, end []byte) (k, v []byte) {
	if k, _ := c.Seek(end); k == nil {
		return c.Last()
	}
	return c.Prev()
}

func eventKey(t time.Time, seq uint32) []byte {
	k := binary.BigEndian.AppendUint64(make([]byte, 0, 12), uint64(max(t.UnixNano(), 0)))
	return binary.BigEndian.AppendUint32(k, seq)
}

// minuteCeil rounds t up to the next whole minute unless it already is one.
func minuteCeil(t time.Time) time.Time {
	if m := t.UTC().Truncate(time.Minute); !m.Equal(t) {
		return m.Add(time.Minute)
	}
	return t
}

func minuteKey(t time.Time) []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(max(t.UTC().Truncate(time.Minute).Unix(), 0)))
}

func countKey(ev engine.Event) []byte {
	k := append(minuteKey(ev.Timestamp), ev.Kind...)
	k = append(k, 0)
	return append(k, strings.ToLower(ev.Host)...)
}

func parseCount(k, v []byte) (engine.EventCount, bool) {
	if len(k) < 9 || len(v) != 8 {
		return engine.EventCount{}, false
	}
	kind, host, ok := bytes.Cut(k[8:], []byte{0})
	if !ok {
		return engine.EventCount{}, false
	}
	return engine.EventCount{
		Minute: time.Unix(int64(binary.BigEndian.Uint64(k[:8])), 0).UTC(), //nolint:gosec // G115: written from a non-negative int64
		Kind:   engine.EventKind(kind),
		Host:   string(host),
		Count:  int64(binary.BigEndian.Uint64(v)), //nolint:gosec // G115: a per-minute count cannot reach 2^63
	}, true
}
