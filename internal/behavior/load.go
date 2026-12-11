package behavior

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	loadRingSize         = config.LoadBackpressureRingSize
	loadDecayCheckPeriod = int64(time.Second)
)

var loadBackpressureTags = []string{"load:backpressure"}

var _ engine.SignalProvider = (*LoadTracker)(nil)

type loadSample struct {
	ts    int64
	durNs int64
}

type loadConfig struct {
	enabled    bool
	triggerNs  int64
	maxOffset  int
	windowNs   int64
	minSamples int
}

// LoadTracker observes origin response-header (TTFB) latencies in a fixed-size circular ring and
// exposes an adaptive score offset when origin p95 latency exceeds the configured trigger.
type LoadTracker struct {
	clock        engine.Clock
	epoch        time.Time // monotonic anchor so NTP wall-clock jumps never stall window expiry
	onUpdate     func(offset int, p95 time.Duration)
	cfg          atomic.Pointer[loadConfig]
	offset       atomic.Int64
	lastSampleNs atomic.Int64
	lastCalcNs   atomic.Int64

	mu      sync.Mutex
	slow    map[netip.Prefix]int64 // when each client last contributed a slow sample
	ring    [loadRingSize]loadSample
	scratch [loadRingSize]int64
	head    int
	count   int
}

// NewLoadTracker constructs a bounded-memory origin latency backpressure SignalProvider.
// onUpdate (optional) is invoked under an internal lock whenever offset/p95 changes and must be fast and non-reentrant.
func NewLoadTracker(clock engine.Clock, cfg config.LoadBackpressureConfig, onUpdate func(offset int, p95 time.Duration)) (*LoadTracker, error) {
	if clock == nil {
		clock = engine.SystemClock{}
	}
	lc, err := compileLoadConfig(cfg)
	if err != nil {
		return nil, err
	}
	l := &LoadTracker{clock: clock, epoch: clock.Now(), onUpdate: onUpdate}
	l.cfg.Store(&lc)
	l.notifyLocked(0, 0)
	return l, nil
}

// Name implements engine.SignalProvider.
func (l *LoadTracker) Name() string { return "load" }

func (l *LoadTracker) nowNs() int64 {
	return l.clock.Now().Sub(l.epoch).Nanoseconds()
}

// PrepareReload validates cfg without mutating active state and returns an infallible commit func.
func (l *LoadTracker) PrepareReload(cfg config.LoadBackpressureConfig) (func(), error) {
	lc, err := compileLoadConfig(cfg)
	if err != nil {
		return nil, err
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.cfg.Store(&lc)
		l.recomputeLocked(l.nowNs(), lc)
	}, nil
}

// RecordLatency records an origin TTFB observation that belongs to no particular client.
func (l *LoadTracker) RecordLatency(d time.Duration) { l.RecordClientLatency(netip.Prefix{}, d) }

// RecordClientLatency records one origin TTFB observation and refreshes the backpressure offset. Each
// client contributes at most one slow sample per window, so one visitor repeating a slow request
// cannot make the origin look overloaded.
func (l *LoadTracker) RecordClientLatency(client netip.Prefix, d time.Duration) {
	if l == nil || !l.cfg.Load().enabled {
		return
	}
	if d < 0 {
		d = 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	lc := *l.cfg.Load()
	if !lc.enabled {
		return
	}
	now := l.nowNs()
	if d.Nanoseconds() > lc.triggerNs && !l.firstSlowLocked(client, now, lc.windowNs) {
		return
	}
	l.ring[l.head] = loadSample{ts: now, durNs: d.Nanoseconds()}
	l.head = (l.head + 1) % loadRingSize
	if l.count < loadRingSize {
		l.count++
	}
	l.lastSampleNs.Store(now)
	l.recomputeLocked(now, lc)
}

// firstSlowLocked reports whether client has not yet contributed a slow sample in this window.
func (l *LoadTracker) firstSlowLocked(client netip.Prefix, now, window int64) bool {
	if !client.IsValid() {
		return true
	}
	if at, ok := l.slow[client]; ok && now-at < window {
		return false
	}
	if l.slow == nil {
		l.slow = make(map[netip.Prefix]int64)
	}
	if len(l.slow) >= loadRingSize {
		for c, at := range l.slow {
			if now-at >= window {
				delete(l.slow, c)
			}
		}
		if len(l.slow) >= loadRingSize {
			clear(l.slow) // more slow clients than the ring holds: this is real load
		}
	}
	l.slow[client] = now
	return true
}

// Evaluate implements engine.SignalProvider on the request hot path (lock-free and 0 allocs in steady state).
func (l *LoadTracker) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	lc := *l.cfg.Load()
	if !lc.enabled || (snap != nil && snap.Meta.PassTier != "") {
		return engine.SignalResult{}, nil
	}
	off := l.offset.Load()
	if off > 0 {
		now := l.nowNs()
		if now-l.lastSampleNs.Load() > lc.windowNs || now-l.lastCalcNs.Load() >= loadDecayCheckPeriod {
			off = l.refreshDecay()
		}
	}
	if off <= 0 {
		return engine.SignalResult{}, nil
	}
	return engine.SignalResult{ScoreDelta: int(off), Tags: loadBackpressureTags, Reason: "load:backpressure"}, nil
}

func (l *LoadTracker) refreshDecay() int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	lc := *l.cfg.Load()
	now := l.nowNs()
	if !lc.enabled {
		l.offset.Store(0)
		l.notifyLocked(0, 0)
		return 0
	}
	if cur := l.offset.Load(); cur <= 0 || (now-l.lastSampleNs.Load() <= lc.windowNs && now-l.lastCalcNs.Load() < loadDecayCheckPeriod) {
		return cur
	}
	return int64(l.recomputeLocked(now, lc))
}

func (l *LoadTracker) recomputeLocked(now int64, lc loadConfig) int {
	l.lastCalcNs.Store(now)
	if !lc.enabled || l.count == 0 {
		l.offset.Store(0)
		l.notifyLocked(0, 0)
		return 0
	}
	cutoff := now - lc.windowNs
	buf := l.scratch[:0]
	for i := range l.count {
		if s := l.ring[i]; s.ts >= cutoff {
			buf = append(buf, s.durNs)
		}
	}
	if len(buf) < lc.minSamples {
		l.offset.Store(0)
		l.notifyLocked(0, 0)
		return 0
	}
	slices.Sort(buf)
	idx := min((95*len(buf)+99)/100-1, len(buf)-1)
	p95Ns := buf[idx]
	off := computeLoadOffset(p95Ns, lc.triggerNs, lc.maxOffset)
	l.offset.Store(int64(off))
	l.notifyLocked(off, time.Duration(p95Ns))
	return off
}

func computeLoadOffset(p95Ns, triggerNs int64, maxOffset int) int {
	if p95Ns <= triggerNs || triggerNs <= 0 || maxOffset <= 0 {
		return 0
	}
	excess := p95Ns - triggerNs
	if excess >= triggerNs {
		return maxOffset
	}
	// Linear ramp from 0 at 1x trigger to maxOffset at 2x trigger without int64 overflow.
	return min(max(int((excess*int64(maxOffset)+triggerNs/2)/triggerNs), 0), maxOffset)
}

func (l *LoadTracker) notifyLocked(offset int, p95 time.Duration) {
	if l.onUpdate != nil {
		l.onUpdate(offset, p95)
	}
}

func compileLoadConfig(cfg config.LoadBackpressureConfig) (loadConfig, error) {
	if err := cfg.Validate(); err != nil {
		return loadConfig{}, err
	}
	if !cfg.Enabled {
		return loadConfig{}, nil
	}
	return loadConfig{
		enabled:    true,
		triggerNs:  int64(cfg.P95LatencyMSTrigger) * int64(time.Millisecond),
		maxOffset:  cfg.MaxScoreOffset,
		windowNs:   cfg.Window.Duration().Nanoseconds(),
		minSamples: cfg.MinSamples,
	}, nil
}
