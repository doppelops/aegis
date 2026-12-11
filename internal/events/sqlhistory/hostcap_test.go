package sqlhistory_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events"
	"github.com/doppelops/aegis/internal/events/sqlhistory"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestMadeUpHostsDoNotGrowCountsWithoutLimit(t *testing.T) {
	for name, o := range backends(t) {
		if o.Dialect.Name == sqlhistory.ClickHouse.Name {
			continue // counts come from the stored events; only the query is bounded
		}
		t.Run(name, func(t *testing.T) { floodWithMadeUpHosts(t, o) })
	}
}

func floodWithMadeUpHosts(t *testing.T, o sqlhistory.Options) {
	t.Helper()
	at := time.Date(2026, 12, 9, 15, 0, 0, 0, time.UTC)
	o.MaxEvents = 5000
	h := open(t, o, &clock{at})
	const sent = 1000
	var batch []engine.Event
	for i := range sent {
		batch = append(batch, engine.Event{Kind: engine.EventRequestAllowed, Timestamp: at, Host: fmt.Sprintf("junk%d.example", i)})
	}
	if err := h.WriteBatch(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	counts, err := h.QueryCounts(context.Background(), at, at.Add(time.Minute))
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
