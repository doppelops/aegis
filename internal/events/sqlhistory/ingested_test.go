package sqlhistory_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/events/sqlhistory"
	"github.com/doppelops/aegis/pkg/engine"
)

func routerMix(at time.Time, web, drops int) []engine.Event {
	var out []engine.Event
	for i := range web {
		out = append(out, engine.Event{Kind: engine.EventRequestDenied, Timestamp: at.Add(time.Duration(i) * time.Second), Host: "shop.example"})
	}
	for i := range drops {
		out = append(out, engine.Event{Kind: engine.EventFirewallDrop, Timestamp: at.Add(time.Duration(i) * time.Second), Host: "router"})
	}
	return out
}

func wantRows(t *testing.T, h *sqlhistory.History, web, drops int) {
	t.Helper()
	st, err := h.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.WebEvents != web || st.IngestedEvents != drops {
		t.Fatalf("stored web=%d ingested=%d, want %d and %d", st.WebEvents, st.IngestedEvents, web, drops)
	}
	if (web > 0) != (st.OldestWeb != nil) || (drops > 0) != (st.OldestIngested != nil) {
		t.Fatalf("oldest times do not match what is stored: %+v", st)
	}
}

func TestPruneAndStats(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			if o.MaxEvents > 0 {
				o.MaxEvents = 1000
			}
			h := open(t, o, &clock{now: t0})
			if err := h.WriteBatch(context.Background(), routerMix(t0, 10, 20)); err != nil {
				t.Fatal(err)
			}
			wantRows(t, h, 10, 20)
			if name == "clickhouse" {
				_, err := h.Prune(context.Background(), engine.PruneRequest{IngestedOnly: true})
				if !errors.Is(err, engine.ErrPruneUnsupported) {
					t.Fatalf("clickhouse prune = %v, want unsupported", err)
				}
				return
			}
			checkPrune(t, h, name == "sqlite")
		})
	}
}

// checkPrune deletes from 10 web and 20 router events in three steps.
func checkPrune(t *testing.T, h *sqlhistory.History, compacts bool) {
	t.Helper()
	for _, step := range []struct {
		req                        engine.PruneRequest
		events, counts, web, drops int
	}{
		{engine.PruneRequest{IngestedOnly: true, Before: t0.Add(5 * time.Second), Compact: true}, 5, 0, 10, 15},
		{engine.PruneRequest{IngestedOnly: true, IncludeCounts: true}, 15, 1, 10, 0},
		{engine.PruneRequest{IncludeCounts: true}, 10, 1, 0, 0},
	} {
		res, err := h.Prune(context.Background(), step.req)
		if err != nil || res.DeletedEvents != step.events || res.DeletedCounts != step.counts ||
			res.CompactError != "" || res.Compacted != (compacts && step.req.Compact) {
			t.Fatalf("prune %+v = %+v, %v", step.req, res, err)
		}
		wantRows(t, h, step.web, step.drops)
	}
}

func TestIngestedKeepAndSaving(t *testing.T) {
	for name, o := range backends(t) {
		if name == "clickhouse" {
			continue // refused in config; its table TTL covers every event
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if o.MaxEvents > 0 {
				o.MaxEvents = 1000
			}
			o.Ingested = engine.IngestedPolicy{Keep: 10 * time.Minute}
			clk := &clock{now: t0}
			h := open(t, o, clk)
			if err := h.WriteBatch(ctx, routerMix(t0, 3, 4)); err != nil {
				t.Fatal(err)
			}
			clk.now = t0.Add(30 * time.Minute)
			if err := h.WriteBatch(ctx, routerMix(clk.now, 1, 0)); err != nil {
				t.Fatal(err)
			}
			wantRows(t, h, 4, 0)
			off := false
			h.SetIngestedPolicy(engine.IngestedPolicy{Save: &off})
			if err := h.WriteBatch(ctx, routerMix(clk.now, 1, 5)); err != nil {
				t.Fatal(err)
			}
			wantRows(t, h, 5, 0)
		})
	}
}

func TestSQLiteOwnAndSharedLimits(t *testing.T) {
	ctx := context.Background()
	o := backends(t)["sqlite"]
	o.MaxEvents, o.Ingested = 10, engine.IngestedPolicy{MaxEvents: 3}
	h := open(t, o, &clock{now: t0})
	if err := h.WriteBatch(ctx, routerMix(t0, 8, 200)); err != nil {
		t.Fatal(err)
	}
	wantRows(t, h, 8, 3)
	h.SetIngestedPolicy(engine.IngestedPolicy{}) // back to one shared limit
	if err := h.WriteBatch(ctx, routerMix(t0.Add(time.Minute), 0, 5)); err != nil {
		t.Fatal(err)
	}
	st, err := h.Stats(ctx)
	if err != nil || st.WebEvents+st.IngestedEvents != 10 {
		t.Fatalf("shared limit: %+v, %v; want 10 in all", st, err)
	}
}

func TestCountIngestedIPs(t *testing.T) {
	for name, o := range backends(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			if o.MaxEvents > 0 {
				o.MaxEvents = 1000
			}
			h := open(t, o, &clock{now: t0})
			events := []engine.Event{
				{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Second), Host: "shop.example", ClientIP: netip.MustParseAddr("198.51.100.99")},
				{Kind: engine.EventFirewallDrop, Timestamp: t0, Host: "router", ClientIP: netip.MustParseAddr("198.51.100.1")},
				{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.2")},
				{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(2 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.2")},
				{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(3 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("2001:db8::1")},
				{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(4 * time.Second), Host: "router"}, // empty IP ignored
				{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(10 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.3")},
			}
			if err := h.WriteBatch(ctx, events); err != nil {
				t.Fatal(err)
			}
			n, cut, err := h.CountIngestedIPs(ctx, t0.Add(time.Second), t0.Add(5*time.Second), 100)
			if err != nil || n != 2 || cut {
				t.Fatalf("window [1s, 5s) = (%d, %v, %v), want (2, false, nil)", n, cut, err)
			}
			n, cut, err = h.CountIngestedIPs(ctx, time.Time{}, time.Time{}, 100)
			if err != nil || n != 4 || cut {
				t.Fatalf("all = (%d, %v, %v), want (4, false, nil)", n, cut, err)
			}
		})
	}
}
