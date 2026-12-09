package bbolt_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

func TestBBoltCorruptStartupFailsClosed(t *testing.T) {
	corruptPath := filepath.Join(t.TempDir(), "corrupt.db")
	if err := os.WriteFile(corruptPath, []byte("not-a-bbolt-file"), 0o600); err != nil {
		t.Fatalf("write corrupt db: %v", err)
	}
	if _, err := bbolt.Open(corruptPath, nil, nil); err == nil {
		t.Fatal("expected corrupt bbolt file to fail closed on startup")
	}
}

func TestBBoltPersistenceAndRuntimeFailOpen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	clk := &stepClock{now: t0}
	st, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	ctx := context.Background()
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.9", Action: engine.ActionDeny, Reason: "persist", ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatalf("Put active: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.12", Action: engine.ActionDeny, ExpiresAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); err == nil {
		t.Fatal("expected out-of-range year ExpiresAt to be rejected before corrupting bbolt")
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.10", Action: engine.ActionDeny, ExpiresAt: t0.Add(time.Minute)}); err != nil {
		t.Fatalf("Put short-lived: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen after short-lived decision expires: active persists with original CreatedAt, expired pruned.
	clk.now = t0.Add(5 * time.Minute)
	var errCount atomic.Int32
	st2, err := bbolt.Open(dbPath, clk, func(error) { errCount.Add(1) })
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	got, ok, err := st2.GetDecision(ctx, engine.ScopeIP, "203.0.113.9")
	if err != nil || !ok || !got.CreatedAt.Equal(t0) {
		t.Fatalf("active decision after reopen = (%+v, %v, %v), want CreatedAt=%v", got, ok, err, t0)
	}
	if _, ok, _ := st2.GetDecision(ctx, engine.ScopeIP, "203.0.113.10"); ok {
		t.Fatal("expired decision should be pruned on reopen")
	}

	// Runtime write error after underlying DB close fails open (records error, keeps serving from memory).
	if err := st2.Close(); err != nil {
		t.Fatalf("Close 2: %v", err)
	}
	if err := st2.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.7", Action: engine.ActionDeny}); err != nil {
		t.Fatalf("runtime disk error should fail open, got: %v", err)
	}
	if errCount.Load() != 1 {
		t.Fatalf("onError count = %d, want 1", errCount.Load())
	}
	if _, ok, _ := st2.GetDecision(ctx, engine.ScopeIP, "198.51.100.7"); !ok {
		t.Fatal("in-memory state should still serve decision after runtime disk write failure")
	}
}

func TestBBoltConcurrentWritesMatchDiskAfterReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "race.db")
	t0 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	clk := &stepClock{now: t0}
	st, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := range 10 {
				exp := t0.Add(time.Hour)
				if i%3 == 0 {
					exp = t0.Add(-time.Minute) // expire/remove concurrently
				}
				_ = st.PutDecision(ctx, engine.StoredDecision{
					Scope: engine.ScopeIP, Key: "203.0.113.42", Action: engine.ActionDeny,
					Reason: fmt.Sprintf("g%d-%d", id, i), ExpiresAt: exp,
				})
			}
		}(g)
	}
	wg.Wait()
	memDec, memOK, _ := st.GetDecision(ctx, engine.ScopeIP, "203.0.113.42")
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	st2, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	diskDec, diskOK, _ := st2.GetDecision(ctx, engine.ScopeIP, "203.0.113.42")
	if diskOK != memOK || diskDec.Reason != memDec.Reason {
		t.Fatalf("memory/disk divergence after concurrent writes: mem=(%v, %q) disk=(%v, %q)", memOK, memDec.Reason, diskOK, diskDec.Reason)
	}
}

func TestBBoltDeletePersistsAcrossRestartAndNormalizesKeys(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "del.db")
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	st, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	for _, d := range []engine.StoredDecision{
		{Scope: engine.ScopeIP, Key: "203.0.113.9", Action: engine.ActionDeny, Reason: "ip-ban"},
		{Scope: engine.ScopeASN, Key: "64500", Action: engine.ActionDeny, Reason: "asn-ban"},
	} {
		if err := st.PutDecision(ctx, d); err != nil {
			t.Fatalf("PutDecision(%+v): %v", d, err)
		}
	}
	// Delete using unnormalized IPv4-in-IPv6 and AS-prefixed keys.
	if err := st.DeleteDecision(ctx, engine.ScopeIP, "::ffff:203.0.113.9"); err != nil {
		t.Fatalf("DeleteDecision IP: %v", err)
	}
	if err := st.DeleteDecision(ctx, engine.ScopeASN, "AS64500"); err != nil {
		t.Fatalf("DeleteDecision ASN: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	reopened, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if _, ok, _ := reopened.GetDecision(ctx, engine.ScopeIP, "203.0.113.9"); ok {
		t.Fatal("deleted IP decision resurrected after restart")
	}
	if list, err := reopened.ListDecisions(ctx); err != nil || len(list) != 0 {
		t.Fatalf("ListDecisions after delete+restart = (%+v, %v), want empty", list, err)
	}
}

func TestBBoltPreservesManualOverAutomatedAndPrefixAcrossReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "auto.db")
	t0 := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	clk := &stepClock{now: t0}
	st, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	ctx := context.Background()
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.7", Action: engine.ActionDeny, Reason: "manual-perm"}); err != nil {
		t.Fatalf("Put manual: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.7", Action: engine.ActionDeny, Reason: "auto", Automated: true, ExpiresAt: t0.Add(time.Minute)}); err != nil {
		t.Fatalf("Put auto over manual: %v", err)
	}
	// Even an already-expired automated write (e.g. delayed async write / clock jump) must never delete a manual ban.
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.7", Action: engine.ActionDeny, Reason: "auto-expired", Automated: true, ExpiresAt: t0.Add(-time.Minute)}); err != nil {
		t.Fatalf("Put expired auto over manual: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopePrefix, Key: "2001:db8:abcd::/56", Action: engine.ActionDeny, Reason: "auto-v6", Automated: true, ExpiresAt: t0.Add(time.Hour)}); err != nil {
		t.Fatalf("Put auto prefix: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st2, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("Reopen: %v", err)
	}
	defer func() { _ = st2.Close() }()
	if d, ok, _ := st2.GetDecision(ctx, engine.ScopeIP, "198.51.100.7"); !ok || d.Automated || !d.ExpiresAt.IsZero() || d.Reason != "manual-perm" {
		t.Fatalf("manual decision after reopen = (%+v, %v), want unchanged manual-perm", d, ok)
	}
	if d, ok, _ := st2.GetDecision(ctx, engine.ScopePrefix, "2001:db8:abcd::/56"); !ok || !d.Automated {
		t.Fatalf("automated prefix after reopen = (%+v, %v), want automated", d, ok)
	}
}
