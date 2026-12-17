package store_test

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

func TestNormalizeDecisionAndRejects(t *testing.T) {
	okCases := []struct {
		scope engine.Scope
		in    string
		want  string
	}{
		{engine.ScopeIP, "::ffff:203.0.113.55", "203.0.113.55"},
		{engine.ScopeIP, "2001:DB8::1", "2001:db8::1"},
		{engine.ScopePrefix, "198.51.100.7/24", "198.51.100.0/24"},
		{engine.ScopePrefix, "2001:DB8:ABCD::1/56", "2001:db8:abcd::/56"},
		{engine.ScopeASN, "As064500", "64500"},
		{engine.ScopeJA4, "T13D1516h2_8daaf6152771_b0da82dd1658", "t13d1516h2_8daaf6152771_b0da82dd1658"},
		{engine.ScopeHeaderFP, "GE11NN14ZHCN_56092e7aaa7f", "ge11nn14zhcn_56092e7aaa7f"},
		{engine.ScopeUA, " Applebot ", "applebot"},
		{engine.ScopeUA, "Mozilla/5.0 (compatible; KakaoBot)", "mozilla/5.0 (compatible; kakaobot)"},
		{engine.ScopeCountry, "cn", "CN"},
	}
	for _, tc := range okCases {
		got, err := store.NormalizeDecision(engine.StoredDecision{Scope: tc.scope, Key: tc.in, Action: engine.ActionDeny})
		if err != nil || got.Key != tc.want {
			t.Errorf("Normalize(%s, %q) = (%q, %v), want %q", tc.scope, tc.in, got.Key, err, tc.want)
		}
	}

	bad := []engine.StoredDecision{
		{Scope: "bogus", Key: "1.2.3.4", Action: engine.ActionDeny},
		{Scope: engine.ScopePrefix, Key: "10.0.0.0/7", Action: engine.ActionDeny},
		{Scope: engine.ScopePrefix, Key: "2001:db8::/15", Action: engine.ActionDeny},
		{Scope: engine.ScopePrefix, Key: "::ffff:198.51.100.0/80", Action: engine.ActionDeny},
		{Scope: engine.ScopeIP, Key: "not-an-ip", Action: engine.ActionDeny},
		{Scope: engine.ScopeIP, Key: "fe80::1%eth0", Action: engine.ActionDeny},
		{Scope: engine.ScopeASN, Key: "0", Action: engine.ActionDeny},
		{Scope: engine.ScopeASN, Key: "ASas123", Action: engine.ActionDeny},
		{Scope: engine.ScopeASN, Key: "ASnope", Action: engine.ActionDeny},
		{Scope: engine.ScopeJA4, Key: "bad ja4!", Action: engine.ActionDeny},
		{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: "challenge"},
		{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: engine.ActionPoW, Automated: true},
		{Scope: engine.ScopeUA, Key: "Applebot", Action: engine.ActionAllow},
		{Scope: engine.ScopeCountry, Key: "US", Action: engine.ActionAllow},
		{Scope: engine.ScopeJA4, Key: "t13d_abc_123", Action: engine.ActionAllow},
		{Scope: engine.ScopeUA, Key: "ab", Action: engine.ActionDeny},
		{Scope: engine.ScopeUA, Key: strings.Repeat("a", 65), Action: engine.ActionDeny},
		{Scope: engine.ScopeUA, Key: "bot\x00", Action: engine.ActionDeny},
		{Scope: engine.ScopeUA, Key: "bötx", Action: engine.ActionDeny},
		{Scope: engine.ScopeCountry, Key: "USA", Action: engine.ActionDeny},
		{Scope: engine.ScopeCountry, Key: "U1", Action: engine.ActionDeny},
		{Scope: engine.ScopeHeaderFP, Key: "ge11 nn", Action: engine.ActionDeny},
		{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: engine.ActionDeny, ExpiresAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	for _, d := range bad {
		if _, err := store.NormalizeDecision(d); err == nil {
			t.Errorf("expected NormalizeDecision(%+v) to fail", d)
		}
	}
}

func TestMemoryStoreCRUDExpiryAndCapacity(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 2)
	defer func() { _ = st.Close() }()
	ctx := context.Background()

	d1 := engine.StoredDecision{Scope: engine.ScopeIP, Key: "::ffff:203.0.113.1", Action: engine.ActionDeny, ExpiresAt: clk.Now().Add(time.Minute)}
	d2 := engine.StoredDecision{Scope: engine.ScopeASN, Key: "AS13335", Action: engine.ActionDeny, ExpiresAt: clk.Now().Add(time.Hour)}
	if err := st.PutDecision(ctx, d1); err != nil {
		t.Fatalf("Put d1: %v", err)
	}
	if err := st.PutDecision(ctx, d2); err != nil {
		t.Fatalf("Put d2: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeJA4, Key: "t13d", Action: engine.ActionDeny}); !errors.Is(err, engine.ErrStoreFull) {
		t.Fatalf("Put over cap err = %v, want ErrStoreFull", err)
	}

	// Advancing clock expires d1 so eviction frees room for d3.
	clk.now = clk.now.Add(2 * time.Minute)
	if _, ok, _ := st.GetDecision(ctx, engine.ScopeIP, "203.0.113.1"); ok {
		t.Fatal("expired d1 should not be returned")
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeJA4, Key: "t13d", Action: engine.ActionDeny}); err != nil {
		t.Fatalf("Put d3 after expiry eviction: %v", err)
	}
	if _, ok, _ := st.GetDecision(ctx, engine.ScopeASN, "13335"); !ok {
		t.Fatal("normalized ASN 13335 should be present")
	}
}

func TestMemoryStoreDeleteAndListDecisions(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 10)
	ctx := context.Background()
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.2", Action: engine.ActionDeny})
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: engine.ActionDeny, ExpiresAt: clk.Now().Add(time.Minute)})
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeASN, Key: "AS13335", Action: engine.ActionDeny})

	clk.now = clk.now.Add(2 * time.Minute)
	list, err := st.ListDecisions(ctx)
	if err != nil || len(list) != 2 || list[0].Scope != engine.ScopeASN || list[1].Key != "203.0.113.2" {
		t.Fatalf("ListDecisions = (%+v, %v), want sorted active [asn:13335, ip:203.0.113.2]", list, err)
	}
	if err := st.DeleteDecision(ctx, engine.ScopeIP, "not-an-ip"); !errors.Is(err, engine.ErrInvalidDecision) {
		t.Fatalf("DeleteDecision invalid key = %v, want ErrInvalidDecision", err)
	}
	if err := st.DeleteDecision(ctx, engine.ScopeIP, "::ffff:203.0.113.2"); err != nil {
		t.Fatalf("DeleteDecision IP: %v", err)
	}
	if list, _ := st.ListDecisions(ctx); len(list) != 1 || list[0].Scope != engine.ScopeASN {
		t.Fatalf("ListDecisions after delete = %+v", list)
	}
}

func TestPrefixScopeAutomatedCapAndManualPreservation(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 20) // autoCap = max(20/10, 1) = 2
	ctx := context.Background()

	// Prefix normalization masks host bits and rejects overly broad prefixes (< /8 IPv4, < /16 IPv6).
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopePrefix, Key: "2001:db8:abcd::99/56", Action: engine.ActionDeny, Automated: true}); err != nil {
		t.Fatalf("PutDecision IPv6 prefix: %v", err)
	}
	if d, ok, _ := st.GetDecision(ctx, engine.ScopePrefix, "2001:db8:abcd::/56"); !ok || d.Key != "2001:db8:abcd::/56" || !d.Automated {
		t.Fatalf("GetDecision normalized IPv6 prefix = (%+v, %v)", d, ok)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopePrefix, Key: "0.0.0.0/0", Action: engine.ActionDeny}); !errors.Is(err, engine.ErrInvalidDecision) {
		t.Fatalf("broad prefix err = %v, want ErrInvalidDecision", err)
	}

	// Automated cap (2) blocks 3rd automated ban while leaving 18 slots for manual decisions; DELETE frees auto slot immediately.
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.1", Action: engine.ActionDeny, Automated: true}); err != nil {
		t.Fatalf("2nd auto ban: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.2", Action: engine.ActionDeny, Automated: true}); !errors.Is(err, engine.ErrStoreFull) {
		t.Fatalf("3rd auto ban err = %v, want ErrStoreFull", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.2", Action: engine.ActionDeny}); err != nil {
		t.Fatalf("manual ban with auto cap full failed: %v", err)
	}
	// Automated put (active or already expired) must never overwrite or delete an existing manual decision.
	assertNoManualOverwrite := func(exp time.Time) {
		t.Helper()
		if out, _, err := st.PutChecked(engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.2", Action: engine.ActionDeny, Automated: true, ExpiresAt: exp}, clk.now); err != nil || out != store.PutNoop {
			t.Fatalf("PutChecked auto over manual (exp=%v) = (%v, %v), want (PutNoop, nil)", exp, out, err)
		}
	}
	assertNoManualOverwrite(clk.now.Add(time.Minute))
	assertNoManualOverwrite(clk.now.Add(-time.Minute))
	if d, ok, _ := st.GetDecision(ctx, engine.ScopeIP, "198.51.100.2"); !ok || d.Automated {
		t.Fatalf("manual ban was deleted/altered by expired auto put: (%+v, %v)", d, ok)
	}
	if err := st.DeleteDecision(ctx, engine.ScopeIP, "198.51.100.1"); err != nil {
		t.Fatalf("DeleteDecision auto: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.3", Action: engine.ActionDeny, Automated: true}); err != nil {
		t.Fatalf("auto ban after DELETE freeing slot failed: %v", err)
	}
}

func TestAutomatedPutRespectsTotalMaxEntries(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 20) // autoCap = 2, total maxEntries = 20
	ctx := context.Background()
	for i := range 19 {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String()
		if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: ip, Action: engine.ActionDeny}); err != nil {
			t.Fatalf("manual put %d: %v", i, err)
		}
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: engine.ActionDeny, Automated: true}); err != nil {
		t.Fatalf("1st auto ban into final slot failed: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.2", Action: engine.ActionDeny, Automated: true}); !errors.Is(err, engine.ErrStoreFull) {
		t.Fatalf("2nd auto ban exceeding total maxEntries = %v, want ErrStoreFull", err)
	}
}

func TestPruneIsAmortizedAtAutomatedCap(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 20) // autoCap = 2
	ctx := context.Background()
	for i := range 2 {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}).String()
		if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: ip, Action: engine.ActionDeny, Automated: true, ExpiresAt: clk.now.Add(10 * time.Minute)}); err != nil {
			t.Fatalf("seed auto %d: %v", i, err)
		}
	}
	// 100 rejected automated puts while all bans are active must scan the map only once (O(1) thereafter).
	for i := range 100 {
		ip := netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}).String()
		if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: ip, Action: engine.ActionDeny, Automated: true, ExpiresAt: clk.now.Add(10 * time.Minute)}); !errors.Is(err, engine.ErrStoreFull) {
			t.Fatalf("rejected put %d = %v, want ErrStoreFull", i, err)
		}
	}
	if got := st.PruneCount(); got != 1 {
		t.Fatalf("PruneCount after 100 full-cap puts = %d, want 1", got)
	}
	// Advancing past earliest ExpiresAt triggers one prune and frees capacity for a new automated ban.
	clk.now = clk.now.Add(11 * time.Minute)
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.200", Action: engine.ActionDeny, Automated: true, ExpiresAt: clk.now.Add(10 * time.Minute)}); err != nil {
		t.Fatalf("put after expiry failed: %v", err)
	}
	if got := st.PruneCount(); got != 2 {
		t.Fatalf("PruneCount after expiry = %d, want 2", got)
	}
}

func TestAutomatedPutNeverShortensLongerAutomatedBan(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 20)
	longExp, shortExp := clk.now.Add(24*time.Hour), clk.now.Add(10*time.Minute)
	if out, _, err := st.PutChecked(engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.9", Action: engine.ActionDeny, Automated: true, ExpiresAt: longExp}, clk.now); err != nil || out != store.PutStored {
		t.Fatalf("initial 24h auto ban = (%v, %v)", out, err)
	}
	if out, _, err := st.PutChecked(engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.9", Action: engine.ActionDeny, Automated: true, ExpiresAt: shortExp}, clk.now); err != nil || out != store.PutNoop {
		t.Fatalf("shorter 10m auto ban over 24h = (%v, %v), want (PutNoop, nil)", out, err)
	}
	if d, ok, _ := st.GetDecision(context.Background(), engine.ScopeIP, "198.51.100.9"); !ok || !d.ExpiresAt.Equal(longExp) {
		t.Fatalf("stored auto ban expiry = %v, want %v", d.ExpiresAt, longExp)
	}
}

func TestAutomatedDecisionProviderTagAndIsolation(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 20)
	ctx := context.Background()
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopePrefix, Key: "2001:db8:abcd::/56", Action: engine.ActionDeny, Automated: true}); err != nil {
		t.Fatalf("PutDecision: %v", err)
	}
	autoProv, manProv := store.NewAutomatedDecisionProvider(st), store.NewDecisionProvider(st)
	v6Meta := engine.RequestMeta{ClientIP: netip.MustParseAddr("2001:db8:abcd::5"), Prefix: netip.MustParsePrefix("2001:db8:abcd::/56")}
	if res, _ := manProv.Evaluate(ctx, &engine.EvalSnapshot{Meta: v6Meta}); res.ShortCircuit != "" {
		t.Fatalf("manual provider matched automated prefix ban: %+v", res)
	}
	if res, _ := autoProv.Evaluate(ctx, &engine.EvalSnapshot{Meta: v6Meta}); res.ShortCircuit != engine.ActionDeny || len(res.Tags) != 1 || res.Tags[0] != "store:auto-deny" {
		t.Fatalf("automated provider on IPv6 prefix = %+v, want deny store:auto-deny", res)
	}
}

func TestDecisionProviderScopes(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 0)
	prov := store.NewDecisionProvider(st)
	if prov.Name() != "store" {
		t.Fatalf("Name = %q, want store", prov.Name())
	}
	ctx := context.Background()
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.7", Action: engine.ActionDeny})
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeASN, Key: "AS64500", Action: engine.ActionDeny, Reason: "asn-ban"})
	_ = st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeJA4, Key: "T13D_bad", Action: engine.ActionDeny, Reason: "ja4-ban"})

	for _, tc := range []struct {
		name   string
		meta   engine.RequestMeta
		wantSC engine.Action
		wantR  string
	}{
		{"ip", engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.7")}, engine.ActionDeny, "manual-deny"},
		{"asn", engine.RequestMeta{ASN: 64500}, engine.ActionDeny, "asn-ban"},
		{"ja4", engine.RequestMeta{JA4: "t13d_bad"}, engine.ActionDeny, "ja4-ban"},
		{"clean", engine.RequestMeta{ClientIP: netip.MustParseAddr("192.0.2.1")}, "", ""},
	} {
		res, err := prov.Evaluate(ctx, &engine.EvalSnapshot{Meta: tc.meta})
		if err != nil || res.ShortCircuit != tc.wantSC || res.Reason != tc.wantR {
			t.Errorf("%s: Evaluate = (%+v, %v), want (%q, %q)", tc.name, res, err, tc.wantSC, tc.wantR)
		}
	}
}

func FuzzNormalizeDecision(f *testing.F) {
	f.Add("ip", "::ffff:203.0.113.1")
	f.Add("prefix", "198.51.100.7/24")
	f.Add("asn", "AS13335")
	f.Add("ja4", "t13d_abc_123")
	f.Add("header_fp", "ge11nn14zhcn_56092e7aaa7f")
	f.Add("ua", "Applebot")
	f.Add("country", "us")
	f.Fuzz(func(t *testing.T, scope, key string) {
		norm, err := store.NormalizeDecision(engine.StoredDecision{Scope: engine.Scope(scope), Key: key, Action: engine.ActionDeny})
		if err != nil {
			return
		}
		again, err := store.NormalizeDecision(norm)
		if err != nil || again.Key != norm.Key {
			t.Fatalf("NormalizeDecision not idempotent: %q -> %q (%v)", norm.Key, again.Key, err)
		}
	})
}
