package store_test

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestMatchUserAgentIgnoresCaseKeepsStrongestAndExpires(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 100)
	ctx := context.Background()
	put := func(key string, a engine.Action, ttl time.Duration) {
		t.Helper()
		if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeUA, Key: key, Action: a, ExpiresAt: clk.Now().Add(ttl)}); err != nil {
			t.Fatalf("Put %q: %v", key, err)
		}
	}
	put("Applebot", engine.ActionPoW, time.Hour)
	put("bot/", engine.ActionDeny, 24*time.Hour)

	cases := []struct {
		ua   string
		want engine.Action
	}{
		{"Mozilla/5.0 (compatible; APPLEBOT)", engine.ActionPoW},
		{"Mozilla/5.0 Applebot/0.1", engine.ActionDeny}, // both match: deny is stronger
		{"Mozilla/5.0 Chrome/150", ""},
		{"", ""},
		{strings.Repeat("x", 2000) + "Applebot", ""}, // past the scanned length
	}
	for _, tc := range cases {
		d, ok := st.MatchUserAgent(tc.ua)
		if ok != (tc.want != "") || d.Action != tc.want {
			t.Errorf("MatchUserAgent(%.40q) = (%q, %v), want %q", tc.ua, d.Action, ok, tc.want)
		}
	}

	clk.now = clk.now.Add(time.Hour)
	if d, ok := st.MatchUserAgent("Mozilla/5.0 (compatible; Applebot)"); ok {
		t.Fatalf("expired Applebot decision still matches: %+v", d)
	}
	if err := st.DeleteDecision(ctx, engine.ScopeUA, "BOT/"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if d, ok := st.MatchUserAgent("x bot/1"); ok {
		t.Fatalf("deleted decision still matches: %+v", d)
	}
	if allocs := testing.AllocsPerRun(100, func() { st.MatchUserAgent("Mozilla/5.0 Applebot/0.1") }); allocs != 0 {
		t.Fatalf("MatchUserAgent allocs = %v, want 0", allocs)
	}
}

func TestUserAgentDecisionsAreCapped(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 10_000)
	ctx := context.Background()
	for i := range store.MaxUADecisions {
		d := engine.StoredDecision{Scope: engine.ScopeUA, Key: "bot-" + strconv.Itoa(i), Action: engine.ActionDeny, ExpiresAt: clk.Now().Add(time.Duration(i+1) * time.Minute)}
		if err := st.PutDecision(ctx, d); err != nil {
			t.Fatalf("Put %d: %v", i, err)
		}
	}
	extra := engine.StoredDecision{Scope: engine.ScopeUA, Key: "one-more", Action: engine.ActionDeny}
	if err := st.PutDecision(ctx, extra); !errors.Is(err, engine.ErrStoreFull) {
		t.Fatalf("Put past the cap = %v, want ErrStoreFull", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeUA, Key: "bot-0", Action: engine.ActionPoW}); err != nil {
		t.Fatalf("replacing an existing ua decision at the cap: %v", err)
	}
	if err := st.PutDecision(ctx, engine.StoredDecision{Scope: engine.ScopeIP, Key: "192.0.2.1", Action: engine.ActionDeny}); err != nil {
		t.Fatalf("other scopes are not capped by the ua limit: %v", err)
	}
	clk.now = clk.now.Add(2*time.Minute + time.Second) // bot-1 and bot-0's old expiry passed; bot-0 is now permanent
	if err := st.PutDecision(ctx, extra); err != nil {
		t.Fatalf("Put after an expiry freed a slot: %v", err)
	}
}

func TestManualDecisionProviderAppliesStrongestMatch(t *testing.T) {
	clk := &stepClock{now: time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)}
	st := store.NewMemory(clk, 100)
	ctx := context.Background()
	for _, d := range []engine.StoredDecision{
		{Scope: engine.ScopeHeaderFP, Key: "ge11nn12enus_6fdfd694395a", Action: engine.ActionAllow, Reason: "our monitor"},
		{Scope: engine.ScopeCountry, Key: "KP", Action: engine.ActionDeny},
		{Scope: engine.ScopeUA, Key: "KakaoBot", Action: engine.ActionPoW, Reason: "kakao 1h"},
		{Scope: engine.ScopeASN, Key: "396319", Action: engine.ActionPoW},
		{Scope: engine.ScopeIP, Key: "198.51.100.9", Action: engine.ActionDeny, Automated: true, Reason: "auto"},
	} {
		if err := st.PutDecision(ctx, d); err != nil {
			t.Fatalf("Put %+v: %v", d, err)
		}
	}
	manual, auto := store.NewDecisionProvider(st), store.NewAutomatedDecisionProvider(st)
	ip := netip.MustParseAddr("198.51.100.9")
	cases := []struct {
		name   string
		p      *store.DecisionProvider
		meta   engine.RequestMeta
		sc     engine.Action
		reason string
	}{
		{"header fp allow", manual, engine.RequestMeta{HeaderFP: "ge11nn12enus_6fdfd694395a"}, engine.ActionAllow, "our monitor"},
		{"country deny", manual, engine.RequestMeta{Country: "KP", HeaderFP: "ge11nn12enus_6fdfd694395a"}, engine.ActionDeny, "manual-deny"},
		{"ua pow beats header fp allow", manual, engine.RequestMeta{UserAgent: "Mozilla/5.0 (compatible; kakaobot)", HeaderFP: "ge11nn12enus_6fdfd694395a"}, engine.ActionPoW, "kakao 1h"},
		{"asn pow", manual, engine.RequestMeta{ASN: 396319}, engine.ActionPoW, "manual-pow"},
		{"no match", manual, engine.RequestMeta{UserAgent: "Mozilla/5.0", Country: "US"}, "", ""},
		{"manual ignores automated ban", manual, engine.RequestMeta{ClientIP: ip}, "", ""},
		{"automated ban", auto, engine.RequestMeta{ClientIP: ip, UserAgent: "kakaobot"}, engine.ActionDeny, "auto"},
		{"automated ignores manual pow", auto, engine.RequestMeta{UserAgent: "kakaobot", ASN: 396319}, "", ""},
	}
	for _, tc := range cases {
		res, err := tc.p.Evaluate(ctx, &engine.EvalSnapshot{Meta: tc.meta})
		if err != nil || res.ShortCircuit != tc.sc || res.Reason != tc.reason {
			t.Errorf("%s: Evaluate = (%q, %q, %v), want (%q, %q)", tc.name, res.ShortCircuit, res.Reason, err, tc.sc, tc.reason)
		}
	}
}
