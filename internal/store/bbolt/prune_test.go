package bbolt

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/doppelops/aegis/pkg/engine"
)

type fixedClock struct{ now time.Time }

func (c *fixedClock) Now() time.Time { return c.now }

func TestBBoltPrunesExpiredRecordsOnDiskWhenAtCap(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "prune.db")
	clk := &fixedClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st, err := openWithLimit(dbPath, clk, 20, nil) // autoCap = 2
	if err != nil {
		t.Fatalf("openWithLimit: %v", err)
	}
	ctx := context.Background()
	for _, ip := range []string{"198.51.100.1", "198.51.100.2"} {
		if err := st.PutDecision(ctx, engine.StoredDecision{
			Scope: engine.ScopeIP, Key: ip, Action: engine.ActionDeny, Automated: true, ExpiresAt: clk.now.Add(5 * time.Minute),
		}); err != nil {
			t.Fatalf("seed %s: %v", ip, err)
		}
	}
	// Advance past expiry and write a new automated ban: pruned expired keys must be deleted from bbolt on disk too.
	clk.now = clk.now.Add(10 * time.Minute)
	if err := st.PutDecision(ctx, engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "198.51.100.3", Action: engine.ActionDeny, Automated: true, ExpiresAt: clk.now.Add(5 * time.Minute),
	}); err != nil {
		t.Fatalf("put after expiry: %v", err)
	}
	var keyN int
	if err := st.db.View(func(tx *bolt.Tx) error {
		keyN = tx.Bucket(decisionsBucket).Stats().KeyN
		return nil
	}); err != nil {
		t.Fatalf("bbolt View: %v", err)
	}
	_ = st.Close()
	if keyN != 1 {
		t.Fatalf("bbolt bucket KeyN after pruning = %d, want 1 (expired keys deleted on disk)", keyN)
	}
}
