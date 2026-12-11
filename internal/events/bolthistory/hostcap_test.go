package bolthistory_test

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestMadeUpHostsDoNotGrowCountsWithoutLimit(t *testing.T) {
	h := open(t, filepath.Join(t.TempDir(), "events.db"), &clock{t0}, 1000)
	defer func() { _ = h.Close() }()
	const sent = 1000
	var batch []engine.Event
	for i := range sent {
		batch = append(batch, engine.Event{Kind: engine.EventRequestAllowed, Timestamp: t0, Host: fmt.Sprintf("junk%d.example", i)})
	}
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	counts, err := h.QueryCounts(context.Background(), t0, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, c := range counts {
		total += c.Count
	}
	if len(counts) != events.MaxHostsPerMinute+1 || total != sent {
		t.Fatalf("%d count rows totalling %d, want %d rows totalling %d", len(counts), total, events.MaxHostsPerMinute+1, sent)
	}
}
