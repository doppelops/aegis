package challenge_test

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
)

type testClock struct{ ns atomic.Int64 }

func (c *testClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *testClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

func TestNonceCacheRejectsInvalidNonces(t *testing.T) {
	clk := &testClock{}
	c := challenge.NewNonceCache(clk, 4, nil)
	exp := clk.Now().Add(time.Minute)
	for name, tc := range map[string]struct {
		nonce string
		exp   time.Time
	}{
		"empty":     {"", exp},
		"oversized": {strings.Repeat("n", 65), exp},
		"expired":   {"n1", clk.Now()}, // expiry is exclusive: now == expiresAt is expired
		"past":      {"n2", clk.Now().Add(-time.Second)},
	} {
		if err := c.Spend(tc.nonce, tc.exp); !errors.Is(err, challenge.ErrNonceInvalid) {
			t.Errorf("%s: Spend = %v, want ErrNonceInvalid", name, err)
		}
	}
	if err := c.Spend(strings.Repeat("n", 64), exp); err != nil {
		t.Fatalf("Spend of max-length nonce: %v", err)
	}
}

func TestNonceCacheRejectsReplayUntilExpiry(t *testing.T) {
	clk := &testClock{}
	c := challenge.NewNonceCache(clk, 4, nil)
	exp := clk.Now().Add(time.Minute)
	if err := c.Spend("a", exp); err != nil {
		t.Fatalf("first Spend: %v", err)
	}
	clk.Advance(time.Minute - time.Nanosecond)
	if err := c.Spend("a", exp); !errors.Is(err, challenge.ErrNonceReplayed) {
		t.Fatalf("replay Spend = %v, want ErrNonceReplayed", err)
	}
	clk.Advance(time.Nanosecond)
	// The token carrying "a" has expired, so a replay is rejected even after its entry is reclaimed.
	if err := c.Spend("a", exp); !errors.Is(err, challenge.ErrNonceInvalid) {
		t.Fatalf("Spend after expiry = %v, want ErrNonceInvalid", err)
	}
}

func TestNonceCacheEvictsExpiredBeforeFailingClosed(t *testing.T) {
	clk := &testClock{}
	var full atomic.Int32
	c := challenge.NewNonceCache(clk, 2, func() { full.Add(1) })
	now := clk.Now()
	// Spent out of expiry order: eviction must follow expiry, not spend order.
	if err := c.Spend("long", now.Add(time.Hour)); err != nil {
		t.Fatalf("Spend long: %v", err)
	}
	if err := c.Spend("short", now.Add(time.Second)); err != nil {
		t.Fatalf("Spend short: %v", err)
	}
	if err := c.Spend("c", now.Add(time.Hour)); !errors.Is(err, challenge.ErrNonceCacheFull) || full.Load() != 1 {
		t.Fatalf("Spend on full cache = %v (onFull=%d), want ErrNonceCacheFull and 1", err, full.Load())
	}
	clk.Advance(time.Second)
	if err := c.Spend("c", now.Add(time.Hour)); err != nil {
		t.Fatalf("Spend after expired entry behind a live one: %v", err)
	}
	if err := c.Spend("long", now.Add(time.Hour)); !errors.Is(err, challenge.ErrNonceReplayed) || full.Load() != 1 {
		t.Fatalf("live entry lost on fail-closed path: Spend = %v (onFull=%d)", err, full.Load())
	}
}

func TestNonceCacheConcurrentSpendIsSingleUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := &testClock{}
		c := challenge.NewNonceCache(clk, 128, nil)
		exp := clk.Now().Add(time.Minute)
		var wins, replays atomic.Int32
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				for i := range 64 {
					switch err := c.Spend(fmt.Sprintf("n%d", i), exp); {
					case err == nil:
						wins.Add(1)
					case errors.Is(err, challenge.ErrNonceReplayed):
						replays.Add(1)
					default:
						t.Errorf("Spend: %v", err)
					}
				}
			})
		}
		wg.Wait()
		if wins.Load() != 64 || replays.Load() != 7*64 {
			t.Fatalf("wins = %d, replays = %d; want 64 and %d", wins.Load(), replays.Load(), 7*64)
		}
	})
}
