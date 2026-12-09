package behavior

import (
	"context"
	"math"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestLoadTrackerRingWrapAndOverflow(t *testing.T) {
	clk := newClock()
	var lastOff int
	var lastP95 time.Duration
	cfg := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 500,
		MaxScoreOffset:      25,
		Window:              config.Duration(30 * time.Second),
		MinSamples:          10,
	}
	lt, err := NewLoadTracker(clk, cfg, func(off int, p95 time.Duration) {
		lastOff, lastP95 = off, p95
	})
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}

	// Negative durations clamp to 0; huge durations must not overflow int64 ramp math.
	lt.RecordLatency(-50 * time.Millisecond)
	for range 9 {
		lt.RecordLatency(time.Duration(math.MaxInt64))
	}
	res, err := lt.Evaluate(context.Background(), &engine.EvalSnapshot{})
	if err != nil || res.ScoreDelta != 25 || len(res.Tags) != 1 || res.Tags[0] != "load:backpressure" {
		t.Fatalf("max latency eval got (%+v, %v), want ScoreDelta=25 tag=load:backpressure", res, err)
	}
	if lastOff != 25 || lastP95 != time.Duration(math.MaxInt64) {
		t.Fatalf("callback got (%d, %v), want (25, MaxInt64)", lastOff, lastP95)
	}

	// Overwrite the entire 512-slot ring with fast 100ms samples -> offset drops back to 0.
	for range loadRingSize + 10 {
		lt.RecordLatency(100 * time.Millisecond)
	}
	res, err = lt.Evaluate(context.Background(), &engine.EvalSnapshot{})
	if err != nil || res.ScoreDelta != 0 || len(res.Tags) != 0 {
		t.Fatalf("fast ring wrap got (%+v, %v), want 0", res, err)
	}
	if lastOff != 0 || lastP95 != 100*time.Millisecond {
		t.Fatalf("after fast wrap callback got (%d, %v), want (0, 100ms)", lastOff, lastP95)
	}
}

func TestLoadTrackerPartialWindowDecay(t *testing.T) {
	clk := newClock()
	var lastOff int
	var lastP95 time.Duration
	cfg := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 500,
		MaxScoreOffset:      25,
		Window:              config.Duration(30 * time.Second),
		MinSamples:          10,
	}
	lt, err := NewLoadTracker(clk, cfg, func(off int, p95 time.Duration) {
		lastOff, lastP95 = off, p95
	})
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}
	// 9 slow samples at t0 and 1 at t0+10s -> active at t0+10s, decays to 0 at t0+31s when count drops below min_samples.
	for range 9 {
		lt.RecordLatency(900 * time.Millisecond)
	}
	clk.Advance(10 * time.Second)
	lt.RecordLatency(900 * time.Millisecond)
	if res, _ := lt.Evaluate(context.Background(), &engine.EvalSnapshot{}); res.ScoreDelta == 0 {
		t.Fatal("expected non-zero offset when 10 slow samples are in window")
	}
	clk.Advance(21 * time.Second)
	if res, _ := lt.Evaluate(context.Background(), &engine.EvalSnapshot{}); res.ScoreDelta != 0 {
		t.Fatalf("expected decay to 0 when active samples drop below min_samples, got %d", res.ScoreDelta)
	}
	if lastOff != 0 || lastP95 != 0 {
		t.Fatalf("expected gauges cleared on decay, got (%d, %v)", lastOff, lastP95)
	}
}

func TestLoadTrackerConcurrentReloadAndRecord(t *testing.T) {
	cfg := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 200,
		MaxScoreOffset:      20,
		Window:              config.Duration(10 * time.Second),
		MinSamples:          5,
	}
	var gotOff int
	var gotP95 time.Duration
	lt, err := NewLoadTracker(engine.SystemClock{}, cfg, func(off int, p95 time.Duration) {
		gotOff, gotP95 = off, p95
	})
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for i := range 200 {
			lt.RecordLatency(time.Duration(100+i*5) * time.Millisecond)
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			_, _ = lt.Evaluate(context.Background(), &engine.EvalSnapshot{})
		}
	}()
	go func() {
		defer wg.Done()
		for i := range 40 {
			next := cfg
			next.Enabled = i%2 == 0
			commit, cerr := lt.PrepareReload(next)
			if cerr != nil {
				t.Errorf("PrepareReload: %v", cerr)
				return
			}
			commit()
		}
	}()
	wg.Wait()
	// After disabling, final gauges must converge deterministically to (0, 0).
	commit, err := lt.PrepareReload(config.LoadBackpressureConfig{Enabled: false})
	if err != nil {
		t.Fatalf("PrepareReload disable: %v", err)
	}
	commit()
	if gotOff != 0 || gotP95 != 0 {
		t.Fatalf("final gauges after disable = (%d, %v), want (0, 0)", gotOff, gotP95)
	}
}

func TestLoadTrackerSkipsPassCookieHolders(t *testing.T) {
	clk := newClock()
	cfg := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 200,
		MaxScoreOffset:      50,
		Window:              config.Duration(30 * time.Second),
		MinSamples:          5,
	}
	lt, err := NewLoadTracker(clk, cfg, nil)
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}
	for range 5 {
		lt.RecordLatency(1 * time.Second)
	}
	res, _ := lt.Evaluate(context.Background(), &engine.EvalSnapshot{Meta: engine.RequestMeta{PassTier: engine.ActionPoW}})
	if res.ScoreDelta != 0 || len(res.Tags) != 0 {
		t.Fatalf("valid pass-cookie holder must not receive load offset, got %+v", res)
	}
}

func TestLoadTrackerValidation(t *testing.T) {
	base := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 500,
		MaxScoreOffset:      25,
		Window:              config.Duration(30 * time.Second),
		MinSamples:          20,
	}
	bad := []func(*config.LoadBackpressureConfig){
		func(c *config.LoadBackpressureConfig) { c.P95LatencyMSTrigger = 0 },
		func(c *config.LoadBackpressureConfig) { c.MaxScoreOffset = 0 },
		func(c *config.LoadBackpressureConfig) { c.MaxScoreOffset = 101 },
		func(c *config.LoadBackpressureConfig) { c.Window = config.Duration(500 * time.Millisecond) },
		func(c *config.LoadBackpressureConfig) { c.MinSamples = 0 },
		func(c *config.LoadBackpressureConfig) { c.MinSamples = loadRingSize + 1 },
	}
	for i, mutate := range bad {
		c := base
		mutate(&c)
		if _, err := NewLoadTracker(nil, c, nil); err == nil {
			t.Errorf("case %d: expected validation error, got nil", i)
		}
	}
}

func BenchmarkLoadTrackerEvaluate(b *testing.B) {
	clk := newClock()
	cfg := config.LoadBackpressureConfig{
		Enabled:             true,
		P95LatencyMSTrigger: 500,
		MaxScoreOffset:      25,
		Window:              config.Duration(30 * time.Second),
		MinSamples:          10,
	}
	lt, err := NewLoadTracker(clk, cfg, nil)
	if err != nil {
		b.Fatalf("NewLoadTracker: %v", err)
	}
	for range 20 {
		lt.RecordLatency(800 * time.Millisecond)
	}
	snap := &engine.EvalSnapshot{}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _ = lt.Evaluate(context.Background(), snap)
	}
}
