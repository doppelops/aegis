package behavior

import (
	"context"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// One visitor requesting a slow page over and over must not make the whole origin look overloaded.
func TestOneClientCannotRaiseBackpressure(t *testing.T) {
	clk := newClock()
	lt, err := NewLoadTracker(clk, config.LoadBackpressureConfig{
		Enabled: true, P95LatencyMSTrigger: 500, MaxScoreOffset: 25, Window: config.Duration(30 * time.Second), MinSamples: 20,
	}, nil)
	if err != nil {
		t.Fatalf("NewLoadTracker: %v", err)
	}
	offset := func() int {
		res, err := lt.Evaluate(context.Background(), &engine.EvalSnapshot{})
		if err != nil {
			t.Fatalf("Evaluate: %v", err)
		}
		return res.ScoreDelta
	}
	client := func(n int) netip.Prefix { return netip.MustParsePrefix(fmt.Sprintf("198.51.%d.0/24", n)) }
	for n := range 30 {
		lt.RecordClientLatency(client(n), 50*time.Millisecond)
	}
	for range 200 {
		lt.RecordClientLatency(client(200), 2*time.Second)
	}
	if got := offset(); got != 0 {
		t.Fatalf("offset after one client's slow requests = %d, want 0", got)
	}
	for n := range 10 {
		lt.RecordClientLatency(client(100+n), 2*time.Second)
	}
	if got := offset(); got != 25 {
		t.Fatalf("offset when many clients are slow = %d, want 25", got)
	}
}
