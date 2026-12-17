// Package behavior scores clients with inline, sharded, memory-bounded leaky buckets (ADR-0001, ADR-0002).
package behavior

import (
	"context"
	"errors"
	"hash/maphash"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const shardCount, evictProbe, abandoned, banQueueCapacity = 64, 4, "challenge.abandoned", 256

// ErrBanQueueFull is passed to Options.OnBanErr when the async auto-ban channel is saturated.
var ErrBanQueueFull = errors.New("behavior: async auto-ban queue full")

type bucket struct {
	name, scope, event         string
	statuses                   []int
	mcpMethods, mcpTools       []string // empty matches every request
	interval, capacity, tripAt int64
	delta                      int
	bypassPass                 bool
	banTTL                     time.Duration
	tags                       []string
}

func (b *bucket) countsRequests() bool { return b.event == "" && len(b.statuses) == 0 }

// matchesCall reports whether a request passes the bucket's optional MCP method and tool filters.
func (b *bucket) matchesCall(m *engine.RequestMeta) bool {
	return (len(b.mcpMethods) == 0 || slices.Contains(b.mcpMethods, m.MCPMethod)) &&
		(len(b.mcpTools) == 0 || slices.Contains(b.mcpTools, m.MCPTool))
}

// key names the counter for a client. session is the hashed Mcp-Session-Id and matters only to the
// mcp_session scope, which counts a client that sent none by its address.
func (b *bucket) key(ip netip.Addr, pfx netip.Prefix, asn uint32, ja4, session string) (key, bool) {
	k := key{bucket: b.name, window: b.capacity}
	switch b.scope {
	case "ip":
		return ipScopeKey(k, ip, pfx)
	case "mcp_session":
		if session == "" {
			return ipScopeKey(k, ip, pfx)
		}
		k.session = session
		return k, true
	case "ip+ja4":
		k.ja4 = ja4 // "" groups JA4-less clients per IP so missing JA4 never disables counting or /verify gating
		return ipScopeKey(k, ip, pfx)
	case "prefix":
		k.pfx = pfx
		return k, pfx.IsValid()
	case "asn":
		k.asn = asn
		return k, asn != 0
	case "ja4":
		k.ja4 = ja4
		return k, ja4 != ""
	}
	return key{}, false
}

func ipScopeKey(k key, ip netip.Addr, pfx netip.Prefix) (key, bool) {
	ip = ip.Unmap()
	if ip.Is6() {
		k.pfx = pfx // IPv6 grouped by configured prefix (max /64) to block rotation bypass.
		return k, pfx.IsValid()
	}
	k.pfx = netip.PrefixFrom(ip, ip.BitLen())
	return k, ip.IsValid()
}

// eventStep maps a lifecycle event to a water delta (ADR-0002: abandon drains on solve).
func (b *bucket) eventStep(kind engine.EventKind) int64 {
	if b.event == abandoned && kind == engine.EventChallengeSolved {
		return -b.interval
	}
	if (b.event == string(engine.EventChallengeFailed) && kind == engine.EventChallengeFailed) ||
		(b.event == string(engine.EventTokenReplayed) && kind == engine.EventTokenReplayed) ||
		(b.event == string(engine.EventVerifyProbe) && kind == engine.EventVerifyProbe) ||
		(b.event == abandoned && kind == engine.EventChallengeIssued) {
		return b.interval
	}
	return 0
}

type key struct {
	bucket, ja4, session string
	window               int64 // part of key so changing a bucket's window releases stale tat immediately on reload
	pfx                  netip.Prefix
	asn                  uint32
}

type slot struct {
	k              key
	tat            int64 // ns since engine epoch when bucket drains empty
	banQueuedUntil int64 // ns since epoch for write deduplication only (StateStore enforces ban_ttl)
}

type shard struct {
	mu    sync.Mutex
	idx   map[key]int
	slots []slot
	hand  int
}

type table struct {
	seed     maphash.Seed
	perShard int
	onEvict  func()
	shards   [shardCount]shard
}

func (t *table) shard(k key) *shard {
	a := k.pfx.Addr().As16() // shard spread only; the map key (incl. prefix bits and bucket) disambiguates
	h := maphash.Bytes(t.seed, a[:]) ^ maphash.String(t.seed, k.ja4+k.session) ^ maphash.Comparable(t.seed, k.asn)
	return &t.shards[h&(shardCount-1)]
}

func (t *table) add(k key, now, step, capacity int64) int64 {
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.idx[k]
	if !ok {
		if step <= 0 {
			return 0
		}
		var evicted bool
		if i, evicted = s.insert(k, now, t.perShard); evicted {
			t.onEvict()
		}
	} else if step == 0 {
		return min(max(s.slots[i].tat-now, 0), 2*capacity)
	}
	s.slots[i].tat = min(max(max(s.slots[i].tat, now)+step, now), now+2*capacity)
	return s.slots[i].tat - now
}

// refund undoes one request-rate step (e.g. when an explicit policy allow rule matched). Buckets
// whose add was capped at the 2*capacity ceiling (within one step of the ceiling, accounting for
// wall-clock time passing between Evaluate and Observe) are left alone so an attacker cannot drain
// a saturated bucket by hitting an allowlisted path.
func (t *table) refund(k key, now, step, capacity int64) {
	if step <= 0 {
		return
	}
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.idx[k]
	if !ok || s.slots[i].tat-now > 2*capacity-step {
		return
	}
	s.slots[i].tat = max(s.slots[i].tat-step, now)
}

func (t *table) claimBanWrite(k key, now, cooldown int64) bool {
	s := t.shard(k)
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.idx[k]
	if !ok || now < s.slots[i].banQueuedUntil {
		return false
	}
	s.slots[i].banQueuedUntil = now + cooldown
	return true
}

func (t *table) clearPrefix(pfx netip.Prefix, now int64) {
	for i := range t.shards {
		s := &t.shards[i]
		s.mu.Lock()
		for j := range s.slots {
			if s.slots[j].k.pfx == pfx {
				s.slots[j].tat = now
				s.slots[j].banQueuedUntil = 0
			}
		}
		s.mu.Unlock()
	}
}

func (s *shard) insert(k key, now int64, limit int) (int, bool) {
	if s.idx == nil {
		s.idx = make(map[key]int)
	}
	victim, evicted := len(s.slots), len(s.slots) >= limit
	if !evicted {
		s.slots = append(s.slots, slot{})
	} else {
		victim = s.hand
		for j := 1; j < evictProbe; j++ {
			if c := (s.hand + j) % len(s.slots); s.slots[c].tat < s.slots[victim].tat {
				victim = c
			}
		}
		s.hand = (s.hand + evictProbe) % len(s.slots)
		delete(s.idx, s.slots[victim].k)
	}
	s.slots[victim] = slot{k: k, tat: now}
	s.idx[k] = victim
	return victim, evicted
}

type state struct {
	enabled                  bool
	buckets                  []bucket
	tbl                      *table
	replays                  *replayTable
	maxEntries, replayThresh int
	replayWindow             int64
}

// Engine is the behavior SignalProvider and inline OutcomeRecorder.
type Engine struct {
	clock             engine.Clock
	epoch             time.Time // monotonic anchor: Sub(epoch) ignores NTP wall-clock jumps
	onEvict           func()
	onTrip            func(string)
	onAutoBan         func(string)
	onBanErr          func(error)
	store             engine.StateStore
	banCh             chan engine.StoredDecision
	banDone           chan struct{}
	banStopped        atomic.Bool
	banStart, banStop sync.Once
	banWG             sync.WaitGroup
	st                atomic.Pointer[state]
}

// Options configures optional behavioral Engine callbacks and async auto-ban persistence.
type Options struct {
	OnEvict   func()
	OnTrip    func(bucket string) // optional: invoked on non-dry-run bucket trips
	OnAutoBan func(bucket string) // optional: invoked when a persistent auto-ban is enqueued
	Store     engine.StateStore   // optional: persists ban_ttl automated decisions asynchronously
	OnBanErr  func(error)         // optional: invoked when async auto-ban persistence drops or fails
}

// New builds an Engine from a validated config (disabled configs score nothing but stay reloadable).
func New(clock engine.Clock, cfg config.BehaviorConfig, opts Options) (*Engine, error) {
	if opts.OnEvict == nil {
		opts.OnEvict = func() {}
	}
	if opts.OnTrip == nil {
		opts.OnTrip = func(string) {}
	}
	if opts.OnAutoBan == nil {
		opts.OnAutoBan = func(string) {}
	}
	if opts.OnBanErr == nil {
		opts.OnBanErr = func(error) {}
	}
	e := &Engine{
		clock: clock, epoch: clock.Now(), onEvict: opts.OnEvict, onTrip: opts.OnTrip, onAutoBan: opts.OnAutoBan, onBanErr: opts.OnBanErr, store: opts.Store,
		banCh: make(chan engine.StoredDecision, banQueueCapacity), banDone: make(chan struct{}),
	}
	commit, err := e.PrepareReload(cfg)
	if err != nil {
		return nil, err
	}
	commit()
	return e, nil
}

// Start launches the single async auto-ban writer goroutine off the hot path and returns Stop.
// Calling Stop drains queued bans before StateStore closes.
func (e *Engine) Start(ctx context.Context) func() {
	if e == nil || e.store == nil {
		return func() {}
	}
	e.banStart.Do(func() { e.banWG.Go(func() { e.runBanWriter(ctx) }) })
	return func() {
		e.banStop.Do(func() { e.banStopped.Store(true); close(e.banDone) })
		e.banWG.Wait()
	}
}

func (e *Engine) runBanWriter(ctx context.Context) {
	defer e.banStopped.Store(true)
	write := func(d engine.StoredDecision) {
		if err := e.store.PutDecision(ctx, d); err != nil {
			e.onBanErr(err)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.banDone:
			for len(e.banCh) > 0 {
				write(<-e.banCh)
			}
			return
		case d := <-e.banCh:
			write(d)
		}
	}
}

// ClearKey drains in-memory bucket counters matching a deleted StateStore IP or prefix decision
// so operator DELETE /api/v1/decisions lifts automated bans immediately.
func (e *Engine) ClearKey(scope engine.Scope, rawKey string) {
	if e == nil {
		return
	}
	var pfx netip.Prefix
	switch scope {
	case engine.ScopeIP:
		ip, err := netip.ParseAddr(strings.TrimSpace(rawKey))
		if err != nil || ip.Zone() != "" {
			return
		}
		ip = ip.Unmap()
		pfx = netip.PrefixFrom(ip, ip.BitLen())
	case engine.ScopePrefix:
		p, err := netip.ParsePrefix(strings.TrimSpace(rawKey))
		if err != nil {
			return
		}
		norm, err := config.NormalizeFeedPrefix(p)
		if err != nil {
			return
		}
		pfx = norm
	case engine.ScopeASN, engine.ScopeJA4, engine.ScopeHeaderFP, engine.ScopeUA, engine.ScopeCountry:
		return
	default:
		return
	}
	st := e.st.Load()
	if st != nil && st.tbl != nil {
		st.tbl.clearPrefix(pfx, e.clock.Now().Sub(e.epoch).Nanoseconds())
	}
}

// PrepareReload validates cfg and returns an infallible commit (counters survive unless max_entries changes).
func (e *Engine) PrepareReload(cfg config.BehaviorConfig) (func(), error) {
	if err := cfg.Validate(); err != nil {
		return nil, errors.Join(errors.New("behavior: invalid config"), err)
	}
	next := &state{
		enabled: cfg.Enabled, maxEntries: cfg.MaxEntries,
		replayThresh: cfg.ReplayThreshold, replayWindow: cfg.ReplayWindow.Duration().Nanoseconds(),
	}
	if cur := e.st.Load(); cur != nil && cur.maxEntries == cfg.MaxEntries {
		next.tbl, next.replays = cur.tbl, cur.replays
	} else {
		next.tbl = &table{seed: maphash.MakeSeed(), perShard: max(cfg.MaxEntries/shardCount, 1), onEvict: e.onEvict}
		next.replays = newReplayTable(cfg.MaxEntries, e.onEvict)
	}
	if cfg.Enabled {
		for _, c := range cfg.Buckets {
			next.buckets = append(next.buckets, compileBucket(c))
		}
	}
	return func() { e.st.Store(next) }, nil
}

func compileBucket(c config.BucketConfig) bucket {
	win := c.Window.Duration().Nanoseconds()
	iv, capNS, tripAt := win, win, int64(0)
	if c.Limit > 0 {
		iv = max(win/int64(c.Limit), 1)
		capNS, tripAt = iv*int64(c.Limit), iv*int64(c.Limit)
	}
	return bucket{
		name: c.Name, scope: c.Scope, event: c.Event, statuses: slices.Clone(c.MatchStatus),
		mcpMethods: slices.Clone(c.MatchMCPMethods), mcpTools: slices.Clone(c.MatchMCPTools),
		interval: iv, capacity: capNS, tripAt: tripAt, delta: c.ScoreDelta,
		bypassPass: c.BypassPass, banTTL: c.BanTTL.Duration(), tags: []string{"behavior:" + c.Name},
	}
}

// Name identifies the provider in audit trails.
func (e *Engine) Name() string { return "behavior" }

func (b *bucket) level(tbl *table, k key, now int64, dry bool) int64 {
	if !b.countsRequests() {
		return tbl.add(k, now, 0, b.capacity)
	}
	if dry {
		return tbl.add(k, now, 0, b.capacity) + b.interval
	}
	return tbl.add(k, now, b.interval, b.capacity)
}

// Evaluate counts the request against request-rate buckets and scores every tripped bucket for its keys.
func (e *Engine) Evaluate(ctx context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	var res engine.SignalResult
	st := e.st.Load()
	if len(st.buckets) == 0 {
		return res, nil
	}
	now, dry, m := e.clock.Now().Sub(e.epoch).Nanoseconds(), engine.IsDryRun(ctx), &snap.Meta
	for i := range st.buckets {
		b := &st.buckets[i]
		k, ok := b.key(m.ClientIP, m.Prefix, m.ASN, m.JA4, m.MCPSessionHash)
		if !ok || !b.matchesCall(m) || b.level(st.tbl, k, now, dry) <= b.tripAt {
			continue
		}
		e.applyTripped(st.tbl, &res, b, k, now, snap, dry)
	}
	return res, nil
}

// Observe implements engine.DecisionObserver. When an explicit policy allow rule lets a request
// through (for example an analytics ingest path or webhook), score-only request-rate buckets refund
// the step Evaluate added so allowed beacons never trip general burst challenges on the visitor's
// real pages. Buckets configured with ban_ttl are intentionally never refunded so an address
// flooding an allowlisted path still triggers its configured auto-ban.
func (e *Engine) Observe(ctx context.Context, meta engine.RequestMeta, dec engine.Decision) {
	if engine.IsDryRun(ctx) || dec.Action != engine.ActionAllow || !strings.HasPrefix(dec.Reason, "policy:") {
		return
	}
	st := e.st.Load()
	if len(st.buckets) == 0 {
		return
	}
	now := e.clock.Now().Sub(e.epoch).Nanoseconds()
	for i := range st.buckets {
		b := &st.buckets[i]
		if !b.countsRequests() || b.banTTL > 0 || !b.matchesCall(&meta) {
			continue
		}
		if k, ok := b.key(meta.ClientIP, meta.Prefix, meta.ASN, meta.JA4, meta.MCPSessionHash); ok {
			st.tbl.refund(k, now, b.interval, b.capacity)
		}
	}
}

func (e *Engine) applyTripped(tbl *table, res *engine.SignalResult, b *bucket, k key, now int64, snap *engine.EvalSnapshot, dry bool) {
	if !dry {
		e.onTrip(b.name)
	}
	res.ScoreDelta += b.delta
	res.BypassPass = res.BypassPass || b.bypassPass
	if res.Tags == nil {
		res.Tags = b.tags
	} else {
		res.Tags = append(res.Tags, b.tags...)
	}
	if b.banTTL > 0 {
		res.ShortCircuit = engine.ActionDeny
		if res.Reason == "" {
			res.Reason = b.tags[0]
		}
		if !dry && snap.Enforcement != engine.ModeShadow {
			e.enqueueBan(tbl, b, k, now, &snap.Meta)
		}
	}
}

// enqueueBan schedules an automated ban off the hot path: IPv4 writes ScopeIP and IPv6 writes ScopePrefix
// so /56 rotation creates at most one StateStore entry and DELETE /api/v1/decisions lifts either cleanly.
func (e *Engine) enqueueBan(tbl *table, b *bucket, k key, now int64, m *engine.RequestMeta) {
	if e.store == nil || e.banStopped.Load() {
		return
	}
	scope, targetKey, ok := banTarget(m)
	if !ok || !tbl.claimBanWrite(k, now, min(b.banTTL.Nanoseconds(), b.capacity)) {
		return
	}
	wall := e.clock.Now()
	d := engine.StoredDecision{
		Scope: scope, Key: targetKey, Action: engine.ActionDeny, Reason: b.tags[0],
		Automated: true, CreatedAt: wall, ExpiresAt: wall.Add(b.banTTL),
	}
	select {
	case e.banCh <- d:
		e.onAutoBan(b.name)
	default:
		e.onBanErr(ErrBanQueueFull)
	}
}

func banTarget(m *engine.RequestMeta) (engine.Scope, string, bool) {
	addr := m.ClientIP.Unmap()
	if !addr.IsValid() {
		return "", "", false
	}
	if addr.Is4() {
		return engine.ScopeIP, addr.String(), true
	}
	if !m.Prefix.IsValid() {
		return "", "", false
	}
	return engine.ScopePrefix, m.Prefix.Masked().String(), true
}

// RecordTokenBinding tracks distinct bindings per pass-token jti and feeds token.replayed buckets inline.
func (e *Engine) RecordTokenBinding(meta engine.RequestMeta, tokenID string, bindingFP uint64) bool {
	st := e.st.Load()
	if !st.enabled || tokenID == "" || !st.replays.observe(tokenID, bindingFP, e.clock.Now().Sub(e.epoch).Nanoseconds(), st.replayWindow, st.replayThresh) {
		return false
	}
	e.RecordEvent(engine.Event{Kind: engine.EventTokenReplayed, ClientIP: meta.ClientIP, Prefix: meta.Prefix, ASN: meta.ASN, JA4: meta.JA4, TokenID: tokenID})
	return true
}

// AllowVerify reports whether /verify should proceed; returns false once a fine-grained (ip or ip+ja4)
// challenge.failed bucket trips. Broader scopes (prefix/asn/ja4) still score without locking out other clients.
func (e *Engine) AllowVerify(meta engine.RequestMeta) bool {
	st := e.st.Load()
	if !st.enabled {
		return true
	}
	now := e.clock.Now().Sub(e.epoch).Nanoseconds()
	for i := range st.buckets {
		b := &st.buckets[i]
		if b.event == string(engine.EventChallengeFailed) && (b.scope == "ip" || b.scope == "ip+ja4") {
			if k, ok := b.key(meta.ClientIP, meta.Prefix, meta.ASN, meta.JA4, ""); ok && st.tbl.add(k, now, 0, b.capacity) > b.tripAt {
				return false
			}
		}
	}
	return true
}

// RecordStatus counts an origin response status against match_status buckets.
func (e *Engine) RecordStatus(meta engine.RequestMeta, status int) {
	e.record(meta.ClientIP, meta.Prefix, meta.ASN, meta.JA4, func(b *bucket) int64 {
		if slices.Contains(b.statuses, status) {
			return b.interval
		}
		return 0
	})
}

// RecordEvent counts challenge and token lifecycle events against event buckets.
func (e *Engine) RecordEvent(ev engine.Event) {
	e.record(ev.ClientIP, ev.Prefix, ev.ASN, ev.JA4, func(b *bucket) int64 { return b.eventStep(ev.Kind) })
}

func (e *Engine) record(ip netip.Addr, pfx netip.Prefix, asn uint32, ja4 string, step func(*bucket) int64) {
	st := e.st.Load()
	if len(st.buckets) == 0 {
		return
	}
	now := e.clock.Now().Sub(e.epoch).Nanoseconds()
	for i := range st.buckets {
		if d := step(&st.buckets[i]); d != 0 {
			if k, ok := st.buckets[i].key(ip, pfx, asn, ja4, ""); ok {
				st.tbl.add(k, now, d, st.buckets[i].capacity)
			}
		}
	}
}
