package bolthistory_test

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/doppelops/aegis/internal/events/bolthistory"
	"github.com/doppelops/aegis/pkg/engine"
)

func openIngested(t *testing.T, path string, c *clock, maxEvents int, p engine.IngestedPolicy) *bolthistory.History {
	t.Helper()
	h, err := bolthistory.Open(bolthistory.Options{
		Path: path, Keep: time.Hour, MaxEvents: maxEvents, Clock: c, Ingested: p,
		Kinds: []engine.EventKind{engine.EventRequestDenied, engine.EventFirewallDrop},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	return h
}

// mixed returns n web denials and m router drops, one second apart, interleaved from at.
func mixed(at time.Time, web, drops int) []engine.Event {
	var out []engine.Event
	for i := range max(web, drops) {
		ts := at.Add(time.Duration(i) * time.Second)
		if i < web {
			out = append(out, engine.Event{Kind: engine.EventRequestDenied, Timestamp: ts, Host: "shop.example", Score: i})
		}
		if i < drops {
			out = append(out, engine.Event{Kind: engine.EventFirewallDrop, Timestamp: ts.Add(time.Millisecond), Host: "router", Score: i})
		}
	}
	return out
}

func write(t *testing.T, h *bolthistory.History, evs []engine.Event) {
	t.Helper()
	if err := h.WriteBatch(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
}

func wantStored(t *testing.T, h *bolthistory.History, web, drops int) {
	t.Helper()
	st, err := h.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.WebEvents != web || st.IngestedEvents != drops {
		t.Fatalf("stored web=%d ingested=%d, want %d and %d", st.WebEvents, st.IngestedEvents, web, drops)
	}
	all, err := h.QueryEvents(context.Background(), engine.EventQuery{Limit: 10000})
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != web+drops {
		t.Fatalf("query returned %d events, want %d", len(all), web+drops)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Timestamp.Before(all[i-1].Timestamp) {
			t.Fatalf("events out of order at %d", i)
		}
	}
}

func TestSharedLimitDropsTheOldestOfEitherKind(t *testing.T) {
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), &clock{t0}, 10, engine.IngestedPolicy{})
	write(t, h, mixed(t0, 20, 20))
	wantStored(t, h, 5, 5)
}

func TestOwnLimitKeepsRouterLogsFromPushingOutWebEvents(t *testing.T) {
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), &clock{t0}, 10, engine.IngestedPolicy{MaxEvents: 3})
	write(t, h, mixed(t0, 8, 200))
	wantStored(t, h, 8, 3)
	got, err := h.QueryEvents(context.Background(), engine.EventQuery{Kinds: []engine.EventKind{engine.EventFirewallDrop}})
	if err != nil || len(got) != 3 || got[2].Score != 199 {
		t.Fatalf("router logs kept = %+v (%v), want the 3 newest", got, err)
	}
}

func TestOwnKeepAndLiveChange(t *testing.T) {
	c := &clock{t0}
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), c, 1000, engine.IngestedPolicy{})
	write(t, h, mixed(t0, 3, 3))
	h.SetIngestedPolicy(engine.IngestedPolicy{Keep: 10 * time.Minute})
	c.now = t0.Add(30 * time.Minute)
	write(t, h, mixed(c.now, 1, 0))
	wantStored(t, h, 4, 0)
}

func TestSavingOnAndOff(t *testing.T) {
	off, on := false, true
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), &clock{t0}, 1000, engine.IngestedPolicy{Save: &off})
	write(t, h, mixed(t0, 2, 5))
	wantStored(t, h, 2, 0)
	counts, err := h.QueryCounts(context.Background(), t0, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var drops int64
	for _, n := range counts {
		if n.Kind == engine.EventFirewallDrop {
			drops += n.Count
		}
	}
	if drops != 5 {
		t.Fatalf("charts count %d router drops with saving off, want 5", drops)
	}
	h.SetIngestedPolicy(engine.IngestedPolicy{Save: &on})
	write(t, h, mixed(t0.Add(time.Minute), 0, 4))
	wantStored(t, h, 2, 4)
}

// writeOldLayout writes evs the way older versions did: everything in events_v1.
func writeOldLayout(t *testing.T, path string, evs []engine.Event) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket([]byte("events_v1"))
		if err != nil {
			return err
		}
		for i, ev := range evs {
			data, err := json.Marshal(ev)
			if err != nil {
				return err
			}
			key := binary.BigEndian.AppendUint64(nil, uint64(ev.Timestamp.UnixNano()))
			if err := b.Put(binary.BigEndian.AppendUint32(key, uint32(i)), data); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeMovesStoredRouterLogs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.db")
	writeOldLayout(t, path, mixed(t0, 15000, 15000)) // more than one move batch
	h := openIngested(t, path, &clock{t0}, 100000, engine.IngestedPolicy{})
	st, err := h.Stats(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.WebEvents != 15000 || st.IngestedEvents != 15000 {
		t.Fatalf("after upgrade web=%d ingested=%d, want 15000 each", st.WebEvents, st.IngestedEvents)
	}
}

func TestPruneRouterLogsOnlyAndShrinkTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.db")
	c := &clock{t0}
	h := openIngested(t, path, c, 100000, engine.IngestedPolicy{})
	drops := mixed(t0, 0, 3000)
	for i := range drops {
		drops[i].Reason = strings.Repeat("x", 300)
	}
	write(t, h, append(mixed(t0, 5, 0), drops...))

	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the console keeps reading while the file is swapped
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := h.QueryEvents(context.Background(), engine.EventQuery{Limit: 10}); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	res, err := h.Prune(context.Background(), engine.PruneRequest{IngestedOnly: true, Compact: true})
	close(stop)
	wg.Wait()
	if err != nil {
		t.Fatal(err)
	}
	if res.DeletedEvents != 3000 || res.DeletedCounts != 0 || !res.Compacted || res.BytesAfter >= res.BytesBefore/2 {
		t.Fatalf("prune = %+v", res)
	}
	wantStored(t, h, 5, 0)
	write(t, h, mixed(t0.Add(time.Hour/2), 1, 1)) // still writable after the swap
	wantStored(t, h, 6, 1)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	wantStored(t, openIngested(t, path, c, 100000, engine.IngestedPolicy{}), 6, 1)
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("file mode after compaction: %v %v", info, err)
	}
}

func TestPruneOlderThanAndCounts(t *testing.T) {
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), &clock{t0}, 1000, engine.IngestedPolicy{})
	write(t, h, append(mixed(t0, 2, 2), mixed(t0.Add(10*time.Minute), 3, 3)...))
	res, err := h.Prune(context.Background(), engine.PruneRequest{Before: t0.Add(5 * time.Minute), IncludeCounts: true})
	if err != nil || res.DeletedEvents != 4 || res.DeletedCounts != 2 {
		t.Fatalf("prune = %+v, %v; want 4 events and 2 counts", res, err)
	}
	wantStored(t, h, 3, 3)
	res, err = h.Prune(context.Background(), engine.PruneRequest{IngestedOnly: true, IncludeCounts: true})
	if err != nil || res.DeletedEvents != 3 || res.DeletedCounts != 1 {
		t.Fatalf("prune = %+v, %v; want 3 router events and 1 count", res, err)
	}
	wantStored(t, h, 3, 0)
}

func TestFailedCompactionKeepsTheDeletesAndTheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.db")
	h := openIngested(t, path, &clock{t0}, 1000, engine.IngestedPolicy{})
	write(t, h, mixed(t0, 2, 2))
	// Something in the way of the temporary copy, standing in for a full disk.
	if err := os.MkdirAll(filepath.Join(path+".compact", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	res, err := h.Prune(context.Background(), engine.PruneRequest{IngestedOnly: true, Compact: true})
	if err != nil || res.Compacted || res.CompactError == "" || res.DeletedEvents != 2 {
		t.Fatalf("prune = %+v, %v", res, err)
	}
	write(t, h, mixed(t0.Add(time.Minute), 1, 0))
	wantStored(t, h, 3, 0)
}

func TestCountIngestedIPs(t *testing.T) {
	ctx := context.Background()
	h := openIngested(t, filepath.Join(t.TempDir(), "e.db"), &clock{t0}, 1000, engine.IngestedPolicy{})
	events := []engine.Event{
		{Kind: engine.EventRequestDenied, Timestamp: t0.Add(time.Second), Host: "shop.example", ClientIP: netip.MustParseAddr("198.51.100.99")},
		{Kind: engine.EventFirewallDrop, Timestamp: t0, Host: "router", ClientIP: netip.MustParseAddr("198.51.100.1")},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.2")},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(2 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.2")},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(3 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("2001:db8::1")},
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(4 * time.Second), Host: "router"}, // empty IP ignored
		{Kind: engine.EventFirewallDrop, Timestamp: t0.Add(10 * time.Second), Host: "router", ClientIP: netip.MustParseAddr("198.51.100.3")},
	}
	write(t, h, events)

	n, cut, err := h.CountIngestedIPs(ctx, t0.Add(time.Second), t0.Add(5*time.Second), 100)
	if err != nil || n != 2 || cut {
		t.Fatalf("window [1s, 5s) = (%d, %v, %v), want (2, false, nil)", n, cut, err)
	}
	n, cut, err = h.CountIngestedIPs(ctx, time.Time{}, time.Time{}, 100)
	if err != nil || n != 4 || cut {
		t.Fatalf("all = (%d, %v, %v), want (4, false, nil)", n, cut, err)
	}
	n, cut, err = h.CountIngestedIPs(ctx, time.Time{}, time.Time{}, 2)
	if err != nil || n != 1 || !cut {
		t.Fatalf("limit=2 (newest 2 are 10s=.3 and 4s=empty) = (%d, %v, %v), want (1, true, nil)", n, cut, err)
	}
}
