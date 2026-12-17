package behavior

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct{ ns atomic.Int64 }

func newClock() *stepClock {
	c := &stepClock{}
	c.ns.Store(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).UnixNano())
	return c
}

func (c *stepClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *stepClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func bk(name, scope string, window time.Duration, limit, delta int) config.BucketConfig {
	return config.BucketConfig{Name: name, Scope: scope, Window: config.Duration(window), Limit: limit, ScoreDelta: delta}
}

func behCfg(enabled bool, maxEntries int, buckets ...config.BucketConfig) config.BehaviorConfig {
	cfg := config.Default().Behavior
	cfg.Enabled, cfg.MaxEntries, cfg.Buckets = enabled, maxEntries, buckets
	return cfg
}

func newEngine(t testing.TB, clk engine.Clock, maxEntries int, buckets ...config.BucketConfig) *Engine {
	t.Helper()
	e, err := New(clk, behCfg(true, maxEntries, buckets...), Options{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func meta(ip string) engine.RequestMeta {
	a := netip.MustParseAddr(ip)
	return engine.RequestMeta{ClientIP: a, Prefix: netip.PrefixFrom(a, 24).Masked()}
}

func eval(t testing.TB, e *Engine, m engine.RequestMeta, dryRun ...bool) engine.SignalResult {
	t.Helper()
	ctx := context.Background()
	if len(dryRun) > 0 && dryRun[0] {
		ctx = engine.WithDryRun(ctx)
	}
	res, err := e.Evaluate(ctx, &engine.EvalSnapshot{Meta: m})
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	return res
}

func assertScore(t *testing.T, res engine.SignalResult, delta int, tags ...string) {
	t.Helper()
	if res.ScoreDelta != delta || !slices.Equal(res.Tags, tags) || res.ShortCircuit != "" {
		t.Fatalf("result = %+v, want delta %d tags %v and no short-circuit", res, delta, tags)
	}
}

func (e *Engine) entries() int {
	n := 0
	tbl := e.st.Load().tbl
	for i := range tbl.shards {
		n += len(tbl.shards[i].slots)
		if len(tbl.shards[i].idx) != len(tbl.shards[i].slots) {
			panic("index/slot mismatch")
		}
	}
	return n
}

func TestBurstEscalatesAndRecoversAfterWindow(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1000, bk("request_burst", "ip", time.Minute, 3, 45))
	a, b := meta("192.0.2.1"), meta("192.0.2.2")
	for range 3 {
		assertScore(t, eval(t, e, a), 0)
	}
	assertScore(t, eval(t, e, a), 45, "behavior:request_burst")
	assertScore(t, eval(t, e, b), 0)
	// A sustained flood is capped at two capacities of water, so it stays tripped one window after the
	// flood stops (each probe adds water too) and recovers after a further window plus one leak interval.
	for range 1000 {
		eval(t, e, a)
	}
	clk.Advance(time.Minute)
	assertScore(t, eval(t, e, a), 45, "behavior:request_burst")
	clk.Advance(time.Minute + 20*time.Second)
	assertScore(t, eval(t, e, a), 0)
}

func TestPrefixNotFoundStormScoresNeighbors(t *testing.T) {
	e := newEngine(t, newClock(), 1000, config.BucketConfig{
		Name: "not_found_storm", Scope: "prefix", MatchStatus: []int{404, 410}, Window: config.Duration(2 * time.Minute), Limit: 2, ScoreDelta: 50,
	})
	e.RecordStatus(meta("198.51.100.1"), 404)
	e.RecordStatus(meta("198.51.100.2"), 410)
	e.RecordStatus(meta("198.51.100.3"), 200)
	assertScore(t, eval(t, e, meta("198.51.100.9")), 0)
	e.RecordStatus(meta("198.51.100.4"), 404)
	assertScore(t, eval(t, e, meta("198.51.100.9")), 50, "behavior:not_found_storm")
	assertScore(t, eval(t, e, meta("198.51.101.9")), 0)
}

func TestChallengeAbandonedEscalatesScoreAndSolvesDrain(t *testing.T) {
	e := newEngine(t, newClock(), 1000,
		config.BucketConfig{Name: "pow_abandon_flood", Scope: "ip", Event: "challenge.abandoned", Window: config.Duration(5 * time.Minute), Limit: 2, ScoreDelta: 30},
		config.BucketConfig{Name: "pow_failed", Scope: "ip", Event: "challenge.failed", Window: config.Duration(5 * time.Minute), Limit: 1, ScoreDelta: 20},
	)
	m := meta("203.0.113.7")
	ev := func(kind engine.EventKind) {
		e.RecordEvent(engine.Event{Kind: kind, ClientIP: m.ClientIP, Prefix: m.Prefix})
	}
	ev(engine.EventChallengeIssued)
	ev(engine.EventChallengeIssued)
	ev(engine.EventChallengeSolved) // a solve cancels its issue: only unsolved challenges accumulate
	ev(engine.EventChallengeIssued)
	assertScore(t, eval(t, e, m), 0)
	ev(engine.EventChallengeIssued)
	// ADR-0002: abandonment escalates score only; it never short-circuits to deny.
	assertScore(t, eval(t, e, m), 30, "behavior:pow_abandon_flood")
	ev(engine.EventChallengeFailed)
	ev(engine.EventChallengeFailed)
	assertScore(t, eval(t, e, m), 50, "behavior:pow_abandon_flood", "behavior:pow_failed")
	ev(engine.EventRequestAllowed)
	assertScore(t, eval(t, e, meta("203.0.113.8")), 0)
}

// verify.probe is counted only by a bucket that asks for it, and never by challenge.failed buckets.
func TestVerifyProbeBucket(t *testing.T) {
	e := newEngine(t, newClock(), 1000,
		config.BucketConfig{Name: "link_scanner", Scope: "ip", Event: "verify.probe", Window: config.Duration(time.Hour), Limit: 1, ScoreDelta: 10},
		config.BucketConfig{Name: "pow_failed", Scope: "ip", Event: "challenge.failed", Window: config.Duration(time.Hour), Limit: 1, ScoreDelta: 20},
	)
	m := meta("203.0.113.9")
	for range 3 {
		e.RecordEvent(engine.Event{Kind: engine.EventVerifyProbe, ClientIP: m.ClientIP, Prefix: m.Prefix})
	}
	assertScore(t, eval(t, e, m), 10, "behavior:link_scanner")
}

func TestMaxEntriesBoundsMemoryUnderFloodAndKeepsTrippedKeys(t *testing.T) {
	const maxEntries = 128
	var evictions atomic.Int64
	e, err := New(newClock(), behCfg(true, maxEntries,
		bk("request_burst", "ip", time.Minute, 2, 45),
		config.BucketConfig{Name: "nf", Scope: "ip", MatchStatus: []int{404}, Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 1},
	), Options{OnEvict: func() { evictions.Add(1) }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	attacker := meta("192.0.2.1")
	for range 5 {
		eval(t, e, attacker)
	}
	for i := range 100_000 {
		a := netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)})
		eval(t, e, engine.RequestMeta{ClientIP: a})
		e.RecordStatus(engine.RequestMeta{ClientIP: a}, 404)
	}
	if n := e.entries(); n > maxEntries || evictions.Load() < 199_000 {
		t.Fatalf("entries = %d (want <= %d), evictions = %d (want ~2 per flooded IP)", n, maxEntries, evictions.Load())
	}
	assertScore(t, eval(t, e, attacker), 45, "behavior:request_burst")
}

func TestEmptyScopeKeysAreSkipped(t *testing.T) {
	e := newEngine(t, newClock(), 1000,
		bk("by_asn", "asn", time.Minute, 1, 10), bk("by_ja4", "ja4", time.Minute, 1, 10),
		bk("by_ip", "ip", time.Minute, 1, 10), bk("by_prefix", "prefix", time.Minute, 1, 10))
	for range 5 {
		assertScore(t, eval(t, e, engine.RequestMeta{}), 0)
		e.RecordStatus(engine.RequestMeta{}, 404)
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed})
	}
	if n := e.entries(); n != 0 {
		t.Fatalf("entries = %d, want 0 for requests lacking every scope dimension", n)
	}
	m := engine.RequestMeta{ASN: 64500, JA4: "t13d1516h2_8daaf6152771_b0da82dd1658"}
	eval(t, e, m)
	assertScore(t, eval(t, e, m), 20, "behavior:by_asn", "behavior:by_ja4")
}

func TestDryRunDoesNotRecord(t *testing.T) {
	e := newEngine(t, newClock(), 1000, bk("request_burst", "ip", time.Minute, 1, 45))
	m := meta("192.0.2.1")
	assertScore(t, eval(t, e, m, true), 0)
	assertScore(t, eval(t, e, m, true), 0)
	eval(t, e, m)
	// Explain reports what the next real request would score.
	assertScore(t, eval(t, e, m, true), 45, "behavior:request_burst")
}

func TestReloadKeepsCountersAndValidates(t *testing.T) {
	e := newEngine(t, newClock(), 1000, bk("request_burst", "ip", time.Minute, 1, 45))
	m := meta("192.0.2.1")
	eval(t, e, m)
	reload := func(cfg config.BehaviorConfig) {
		t.Helper()
		commit, err := e.PrepareReload(cfg)
		if err != nil {
			t.Fatalf("PrepareReload: %v", err)
		}
		commit()
	}
	reload(behCfg(true, 1000, bk("request_burst", "ip", time.Minute, 1, 60)))
	assertScore(t, eval(t, e, m), 60, "behavior:request_burst")
	reload(behCfg(false, 1000, bk("request_burst", "ip", time.Minute, 1, 60)))
	assertScore(t, eval(t, e, m), 0)
	reload(behCfg(true, 2000, bk("request_burst", "ip", time.Minute, 1, 60)))
	assertScore(t, eval(t, e, m), 0) // max_entries change rebuilds the table
	bad := []config.BehaviorConfig{
		behCfg(true, 0),
		behCfg(true, 10, bk("x", "ip", time.Minute, 0, 1)),
		behCfg(true, 10, bk("x", "cookie", time.Minute, 1, 1)),
		behCfg(true, 10, bk("x", "ip", 25*time.Hour, 1, 1)),
	}
	for i, cfg := range bad {
		if _, err := e.PrepareReload(cfg); err == nil {
			t.Fatalf("bad config %d accepted", i)
		}
	}
	assertScore(t, eval(t, e, m), 60, "behavior:request_burst")
}

func TestConcurrentRecordEvaluateReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const workers, perWorker = 16, 50
		cfg := behCfg(true, 10_000,
			bk("request_burst", "ip", time.Hour, workers*perWorker, 45),
			config.BucketConfig{Name: "nf", Scope: "prefix", MatchStatus: []int{404}, Window: config.Duration(time.Hour), Limit: 1, ScoreDelta: 5})
		e := newEngine(t, engine.SystemClock{}, cfg.MaxEntries, cfg.Buckets...)
		var wg sync.WaitGroup
		for w := range workers {
			wg.Go(func() { hammer(t, e, cfg, w, perWorker) })
		}
		wg.Wait()
		// Exactly workers*perWorker requests landed (limit), so one more trips the burst bucket.
		assertScore(t, eval(t, e, meta("192.0.2.1")), 45, "behavior:request_burst")
		assertScore(t, eval(t, e, meta("198.51.100.200")), 5, "behavior:nf")
	})
}

func hammer(t *testing.T, e *Engine, cfg config.BehaviorConfig, worker, n int) {
	for i := range n {
		m := meta("192.0.2.1")
		_, _ = e.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: m})
		e.RecordStatus(meta("198.51.100."+strconv.Itoa(worker)), 404)
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: m.ClientIP})
		if i%10 == 0 {
			commit, err := e.PrepareReload(cfg)
			if err != nil {
				t.Errorf("PrepareReload: %v", err)
				return
			}
			commit()
		}
	}
}

func TestIPv6ScopeAggregatesToPrefix(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1024, bk("request_burst", "ip", time.Minute, 3, 45))

	// Distinct IPv6 addresses within one /64 must share a single ip-scoped bucket (THREAT_MODEL §1).
	pfx := netip.MustParsePrefix("2001:db8:abcd:1::/64")
	for i := 1; i <= 3; i++ {
		m := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:abcd:1::" + strconv.Itoa(i)), Prefix: pfx}
		assertScore(t, eval(t, e, m), 0)
	}
	m4 := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:abcd:1::999"), Prefix: pfx}
	assertScore(t, eval(t, e, m4), 45, "behavior:request_burst")

	// A different /64 remains unaffected.
	other := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:abcd:2::1"), Prefix: netip.MustParsePrefix("2001:db8:abcd:2::/64")}
	assertScore(t, eval(t, e, other), 0)
}

func TestMonotonicEpochPreserved(t *testing.T) {
	// Outside synctest, SystemClock.Now() carries a real monotonic reading ("m=..."); Engine.epoch
	// must preserve it so time.Time.Sub(epoch) ignores NTP wall-clock jumps.
	e := newEngine(t, engine.SystemClock{}, 1024, bk("request_burst", "ip", time.Minute, 3, 45))
	if !strings.Contains(e.epoch.String(), "m=") {
		t.Fatalf("engine epoch %q lost monotonic clock reading", e.epoch.String())
	}
	// Verify burst tripping deterministically inside synctest (zero real wall-clock dependence).
	synctest.Test(t, func(t *testing.T) {
		se := newEngine(t, engine.SystemClock{}, 1024, bk("request_burst", "ip", time.Minute, 3, 45))
		m := meta("192.0.2.55")
		for range 3 {
			assertScore(t, eval(t, se, m), 0)
		}
		assertScore(t, eval(t, se, m), 45, "behavior:request_burst")
	})
}

func TestReloadShrinkWindowReleasesTrippedMatchStatus(t *testing.T) {
	clk := newClock()
	longBk := config.BucketConfig{Name: "not_found", Scope: "prefix", MatchStatus: []int{404}, Window: config.Duration(24 * time.Hour), Limit: 2, ScoreDelta: 50}
	e := newEngine(t, clk, 1024, longBk)
	m := meta("198.51.100.7")
	for range 3 {
		e.RecordStatus(m, 404)
	}
	assertScore(t, eval(t, e, m), 50, "behavior:not_found")

	// Shrinking window on reload (24h -> 1m) must release previously tripped keys immediately rather than lingering for 48h.
	shortBk := longBk
	shortBk.Window = config.Duration(time.Minute)
	commit, err := e.PrepareReload(behCfg(true, 1024, shortBk))
	if err != nil {
		t.Fatalf("PrepareReload shrink window: %v", err)
	}
	commit()
	clk.Advance(time.Minute)
	assertScore(t, eval(t, e, m), 0)
}

func TestReplayTrackerWindowAndEviction(t *testing.T) {
	clk := newClock()
	var evictions atomic.Int64
	cfg := behCfg(true, 256, config.BucketConfig{
		Name: "jti_rep", Scope: "ip", Event: "token.replayed",
		Window: config.Duration(5 * time.Minute), Limit: 0, ScoreDelta: 95,
	})
	e, err := New(clk, cfg, Options{OnEvict: func() { evictions.Add(1) }})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	m := meta("192.0.2.9")
	// 2 distinct bindings < threshold (3) -> not replayed; after replay_window expires, counter resets.
	if e.RecordTokenBinding(m, "jti-1", 101) || e.RecordTokenBinding(m, "jti-1", 102) {
		t.Fatal("replayed below threshold")
	}
	clk.Advance(6 * time.Minute)
	if e.RecordTokenBinding(m, "jti-1", 103) || e.RecordTokenBinding(m, "jti-1", 104) {
		t.Fatal("replayed after window expiry reset")
	}
	if !e.RecordTokenBinding(m, "jti-1", 105) {
		t.Fatal("expected replay on 3rd distinct binding inside window")
	}
	assertScore(t, eval(t, e, m), 95, "behavior:jti_rep")
	// Recovers after bucket window elapses.
	clk.Advance(5 * time.Minute)
	assertScore(t, eval(t, e, m), 0)
	// Bounded jti flood triggers evictions without panic or unbounded growth.
	for i := range 2000 {
		e.RecordTokenBinding(m, "flood-"+strconv.Itoa(i), uint64(i))
	}
	if evictions.Load() == 0 {
		t.Fatal("expected replay table evictions under jti flood")
	}
}

func TestAllowVerifyGatesOnlyFineGrainedScopes(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1024,
		config.BucketConfig{Name: "fail_ja4", Scope: "ja4", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 30},
		config.BucketConfig{Name: "fail_asn", Scope: "asn", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 30},
		config.BucketConfig{Name: "fail_pfx", Scope: "prefix", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 30},
		config.BucketConfig{Name: "fail_ip_ja4", Scope: "ip+ja4", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 30},
	)
	attacker := meta("198.51.100.10")
	attacker.ASN, attacker.JA4 = 64500, "t13d_shared"
	bystander := meta("198.51.100.11") // same /24 prefix, same ASN, same JA4
	bystander.ASN, bystander.JA4 = 64500, "t13d_shared"
	sameIPOtherJA4 := meta("198.51.100.10")
	sameIPOtherJA4.ASN, sameIPOtherJA4.JA4 = 64500, "t13d_other"

	for range 2 {
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: attacker.ClientIP, Prefix: attacker.Prefix, ASN: attacker.ASN, JA4: attacker.JA4})
	}
	if e.AllowVerify(attacker) {
		t.Fatal("attacker tripping ip+ja4 challenge.failed must be blocked by AllowVerify")
	}
	if !e.AllowVerify(bystander) {
		t.Fatal("bystander sharing ja4/asn/prefix must NOT be blocked by AllowVerify")
	}
	if !e.AllowVerify(sameIPOtherJA4) {
		t.Fatal("different JA4 on same IP must NOT be blocked by ip+ja4 challenge.failed")
	}
}

func TestIPJA4ScopeIPv6AndEmptyJA4(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1024, config.BucketConfig{
		Name: "cgnat", Scope: "ip+ja4", Event: "challenge.abandoned",
		Window: config.Duration(5 * time.Minute), Limit: 1, ScoreDelta: 30,
	})
	pfx := netip.MustParsePrefix("2001:db8:cafe:1::/64")
	bot1 := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:cafe:1::1"), Prefix: pfx, JA4: "t13d_bot"}
	bot2 := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:cafe:1::2"), Prefix: pfx, JA4: "t13d_bot"}
	human := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:cafe:1::3"), Prefix: pfx, JA4: "t13d_human"}
	noJA4 := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:cafe:1::4"), Prefix: pfx}
	e.RecordEvent(engine.Event{Kind: engine.EventChallengeIssued, ClientIP: bot1.ClientIP, Prefix: bot1.Prefix, JA4: bot1.JA4})
	e.RecordEvent(engine.Event{Kind: engine.EventChallengeIssued, ClientIP: bot2.ClientIP, Prefix: bot2.Prefix, JA4: bot2.JA4})
	assertScore(t, eval(t, e, bot2), 30, "behavior:cgnat")
	assertScore(t, eval(t, e, human), 0)
	assertScore(t, eval(t, e, noJA4), 0)
	// Missing JA4 falls back to a separate per-IP/prefix bucket rather than silently skipping (fail closed).
	e.RecordEvent(engine.Event{Kind: engine.EventChallengeIssued, ClientIP: noJA4.ClientIP, Prefix: noJA4.Prefix})
	e.RecordEvent(engine.Event{Kind: engine.EventChallengeIssued, ClientIP: noJA4.ClientIP, Prefix: noJA4.Prefix})
	assertScore(t, eval(t, e, noJA4), 30, "behavior:cgnat")
	assertScore(t, eval(t, e, human), 0)
}

func TestClearKeyDrainsIPv4AndIPv6PrefixBuckets(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1024,
		config.BucketConfig{Name: "fl", Scope: "ip", Event: "challenge.failed", Window: config.Duration(5 * time.Minute), Limit: 1, ScoreDelta: 95, BanTTL: config.Duration(time.Hour)},
	)
	v4 := meta("198.51.100.12")
	pfx := netip.MustParsePrefix("2001:db8:feed::/56")
	v6 := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:feed::7"), Prefix: pfx}
	for range 2 {
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: v4.ClientIP, Prefix: v4.Prefix})
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: v6.ClientIP, Prefix: v6.Prefix})
	}
	if e.AllowVerify(v4) || e.AllowVerify(v6) {
		t.Fatal("expected both v4 and v6 to be tripped before ClearKey")
	}
	e.ClearKey(engine.ScopeIP, "198.51.100.12")
	e.ClearKey(engine.ScopePrefix, "2001:db8:feed::/56")
	if !e.AllowVerify(v4) || !e.AllowVerify(v6) {
		t.Fatal("expected ClearKey to drain both v4 and v6 buckets immediately")
	}
}

type errBanStore struct {
	err   error
	count atomic.Int64
}

func (*errBanStore) GetDecision(context.Context, engine.Scope, string) (engine.StoredDecision, bool, error) {
	return engine.StoredDecision{}, false, nil
}
func (s *errBanStore) PutDecision(context.Context, engine.StoredDecision) error {
	s.count.Add(1)
	return s.err
}
func (*errBanStore) DeleteDecision(context.Context, engine.Scope, string) error     { return nil }
func (*errBanStore) ListDecisions(context.Context) ([]engine.StoredDecision, error) { return nil, nil }
func (*errBanStore) Close() error                                                   { return nil }

func TestBanTTLShadowDryRunAndErrorCallback(t *testing.T) {
	clk := newClock()
	st := &errBanStore{err: engine.ErrStoreFull}
	var errCount, tripCount, autoBanCount atomic.Int64
	cfg := behCfg(true, 256, config.BucketConfig{
		Name: "fl", Scope: "ip", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 95, BanTTL: config.Duration(10 * time.Minute),
	})
	e, err := New(clk, cfg, Options{
		Store:     st,
		OnTrip:    func(string) { tripCount.Add(1) },
		OnAutoBan: func(string) { autoBanCount.Add(1) },
		OnBanErr:  func(error) { errCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	stop := e.Start(context.Background())
	m := meta("198.51.100.50")
	for range 2 {
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: m.ClientIP, Prefix: m.Prefix})
	}
	// Shadow records trip but suppresses auto-ban; dry-run suppresses both trip and auto-ban.
	if res, _ := e.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: m, Enforcement: engine.ModeShadow}); res.ShortCircuit != engine.ActionDeny {
		t.Fatalf("shadow ShortCircuit = %q, want deny", res.ShortCircuit)
	}
	if tripCount.Load() != 1 || autoBanCount.Load() != 0 {
		t.Fatalf("after shadow: trip=%d autoBan=%d, want (1, 0)", tripCount.Load(), autoBanCount.Load())
	}
	if res, _ := e.Evaluate(engine.WithDryRun(context.Background()), &engine.EvalSnapshot{Meta: m, Enforcement: engine.ModeEnforce}); res.ShortCircuit != engine.ActionDeny {
		t.Fatalf("dry-run ShortCircuit = %q, want deny", res.ShortCircuit)
	}
	if tripCount.Load() != 1 || autoBanCount.Load() != 0 {
		t.Fatalf("after dry-run: trip=%d autoBan=%d, want (1, 0)", tripCount.Load(), autoBanCount.Load())
	}
	// Enforce mode records trip and enqueues once; store ErrStoreFull invokes OnBanErr while bucket still denies.
	if res, _ := e.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: m, Enforcement: engine.ModeEnforce}); res.ShortCircuit != engine.ActionDeny {
		t.Fatalf("enforce ShortCircuit = %q, want deny", res.ShortCircuit)
	}
	stop()
	if tripCount.Load() != 2 || autoBanCount.Load() != 1 || st.count.Load() != 1 || errCount.Load() != 1 {
		t.Fatalf("trip=%d autoBan=%d putCount=%d errCount=%d, want (2, 1, 1, 1)", tripCount.Load(), autoBanCount.Load(), st.count.Load(), errCount.Load())
	}
}

func TestAutoBanCallbackSuppressedOnQueueFull(t *testing.T) {
	clk := newClock()
	var autoBanCount, errCount atomic.Int64
	cfg := behCfg(true, 1024, config.BucketConfig{
		Name: "fl", Scope: "ip", Event: "challenge.failed", Window: config.Duration(time.Minute), Limit: 1, ScoreDelta: 95, BanTTL: config.Duration(10 * time.Minute),
	})
	e, err := New(clk, cfg, Options{
		Store:     &errBanStore{},
		OnAutoBan: func(string) { autoBanCount.Add(1) },
		OnBanErr: func(err error) {
			if errors.Is(err, ErrBanQueueFull) {
				errCount.Add(1)
			}
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// Do not call Start so banCh fills to capacity (256); the 257th ban must invoke OnBanErr without OnAutoBan.
	for i := range banQueueCapacity + 1 {
		m := meta(netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)}).String())
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: m.ClientIP, Prefix: m.Prefix})
		e.RecordEvent(engine.Event{Kind: engine.EventChallengeFailed, ClientIP: m.ClientIP, Prefix: m.Prefix})
		_, _ = e.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: m, Enforcement: engine.ModeEnforce})
	}
	if autoBanCount.Load() != banQueueCapacity || errCount.Load() != 1 {
		t.Fatalf("autoBan=%d queueFullErr=%d, want (%d, 1)", autoBanCount.Load(), errCount.Load(), banQueueCapacity)
	}
}

func BenchmarkBehaviorEvaluate(b *testing.B) {
	e := newEngine(b, engine.SystemClock{}, 250_000,
		bk("request_burst", "ip", time.Minute, 1_000_000, 45),
		config.BucketConfig{Name: "nf", Scope: "prefix", MatchStatus: []int{404}, Window: config.Duration(time.Minute), Limit: 40, ScoreDelta: 50},
		bk("by_ja4", "ja4", time.Minute, 1_000_000, 10))
	metas := make([]engine.RequestMeta, 1024)
	for i := range metas {
		metas[i] = meta(netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)}).String())
		metas[i].JA4 = "t13d1516h2_8daaf6152771_b0da82dd1658"
	}
	ctx := context.Background()
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			snap := engine.EvalSnapshot{Meta: metas[i&1023]}
			if _, err := e.Evaluate(ctx, &snap); err != nil {
				b.Fatal(err)
			}
			i++
		}
	})
}

func TestAgentBucketsCountOnlyMatchingCalls(t *testing.T) {
	clk := newClock()
	perTool := bk("deals_tool", "ip", time.Minute, 2, 40)
	perTool.MatchMCPMethods, perTool.MatchMCPTools = config.StringList{"tools/call"}, config.StringList{"search_deals"}
	e := newEngine(t, clk, 1000, perTool)
	call := func(method, tool string) engine.SignalResult {
		m := meta("192.0.2.1")
		m.MCPMethod, m.MCPTool = method, tool
		return eval(t, e, m)
	}
	for range 10 { // other methods, other tools and plain web requests never count
		call("tools/list", "")
		call("tools/call", "other_tool")
		call("", "")
	}
	assertScore(t, call("tools/call", "search_deals"), 0)
	assertScore(t, call("tools/call", "search_deals"), 0)
	assertScore(t, call("tools/call", "search_deals"), 40, "behavior:deals_tool")
}

func TestMCPSessionScopeCountsPerSessionAndFallsBackToTheAddress(t *testing.T) {
	clk := newClock()
	e := newEngine(t, clk, 1000, bk("per_session", "mcp_session", time.Minute, 2, 30))
	hit := func(ip, session string) engine.SignalResult {
		m := meta(ip)
		m.MCPSessionHash = session
		return eval(t, e, m)
	}
	hit("192.0.2.1", "aaaa")
	hit("192.0.2.1", "aaaa")
	assertScore(t, hit("192.0.2.1", "aaaa"), 30, "behavior:per_session")
	assertScore(t, hit("192.0.2.1", "bbbb"), 0)                          // another session from the same address starts fresh
	assertScore(t, hit("192.0.2.9", "aaaa"), 30, "behavior:per_session") // the session, not the address, is the key
	hit("192.0.2.5", "")
	hit("192.0.2.5", "")
	assertScore(t, hit("192.0.2.5", ""), 30, "behavior:per_session") // no session id: counted by address
	assertScore(t, hit("192.0.2.6", ""), 0)
}

func TestObserveRefundsExplicitPolicyAllowRequests(t *testing.T) {
	clk := newClock()
	scoreOnly := bk("prefix_burst", "prefix", 2*time.Minute, 3, 45)
	e := newEngine(t, clk, 1000, scoreOnly)
	m := meta("2001:db8:1::1")

	// 10 policy-allowed requests (e.g. analytics beacons) must not fill a score-only burst bucket.
	for range 10 {
		eval(t, e, m)
		e.Observe(t.Context(), m, engine.Decision{Action: engine.ActionAllow, Reason: "policy:allow-analytics"})
	}
	// Dry-run Observe must not refund.
	eval(t, e, m)
	e.Observe(engine.WithDryRun(t.Context()), m, engine.Decision{Action: engine.ActionAllow, Reason: "policy:allow-analytics"})
	// 2 more real requests reach the 3-request budget; the 4th trips.
	assertScore(t, eval(t, e, m), 0)
	e.Observe(t.Context(), m, engine.Decision{Action: engine.ActionAllow, Reason: "default-allow"})
	assertScore(t, eval(t, e, m), 0)
	e.Observe(t.Context(), m, engine.Decision{Action: engine.ActionAllow, Reason: "default-allow"})
	assertScore(t, eval(t, e, m), 45, "behavior:prefix_burst")

	// Saturating the bucket to 2*capacity cannot be drained by hitting a policy-allow route,
	// even when real clock time advances between Evaluate and Observe.
	for range 10 {
		eval(t, e, m)
	}
	st := e.st.Load()
	b := &st.buckets[0]
	k, _ := b.key(m.ClientIP, m.Prefix, m.ASN, m.JA4, m.MCPSessionHash)
	before := st.tbl.add(k, clk.Now().Sub(e.epoch).Nanoseconds(), 0, b.capacity)
	for range 10 {
		eval(t, e, m)
		clk.Advance(time.Nanosecond)
		e.Observe(t.Context(), m, engine.Decision{Action: engine.ActionAllow, Reason: "policy:allow-analytics"})
	}
	after := st.tbl.add(k, clk.Now().Sub(e.epoch).Nanoseconds(), 0, b.capacity)
	if time.Duration(before-after) > 100*time.Nanosecond {
		t.Fatalf("saturated bucket drained from %v to %v despite advancing clock", time.Duration(before), time.Duration(after))
	}
	assertScore(t, eval(t, e, m), 45, "behavior:prefix_burst")

	// Defense-in-depth: if a request-rate bucket ever carries ban_ttl, Observe refuses to refund it.
	eBan := newEngine(t, clk, 1000, bk("flood_ban", "prefix", 2*time.Minute, 2, 45))
	eBan.st.Load().buckets[0].banTTL = 10 * time.Minute
	mBan := meta("2001:db8:2::1")
	for range 2 {
		assertScore(t, eval(t, eBan, mBan), 0)
		eBan.Observe(t.Context(), mBan, engine.Decision{Action: engine.ActionAllow, Reason: "policy:allow-api"})
	}
	if res := eval(t, eBan, mBan); res.ShortCircuit != engine.ActionDeny {
		t.Fatalf("expected ban_ttl bucket not to refund, got %+v", res)
	}

	allocs := testing.AllocsPerRun(100, func() {
		e.Observe(t.Context(), m, engine.Decision{Action: engine.ActionAllow, Reason: "policy:allow-analytics"})
	})
	if allocs > 0 {
		t.Fatalf("Observe allocated %v times/op, want 0", allocs)
	}
}
