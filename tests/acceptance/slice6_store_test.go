package acceptance_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestSlice6a_BBoltPersistenceAndManualDenyOverridesSafelist(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	clk := fixedClock{now: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}

	// Seed a manual operator deny decision and close the bbolt database.
	st1, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("bbolt.Open 1: %v", err)
	}
	err = st1.PutDecision(context.Background(), engine.StoredDecision{
		Scope:     engine.ScopeIP,
		Key:       "203.0.113.55",
		Action:    engine.ActionDeny,
		Reason:    "manual-kill-switch",
		CreatedAt: clk.Now(),
		ExpiresAt: clk.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("PutDecision: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen the same bbolt file (simulating Aegis restart) and wire manual deny ahead of safelist feed.
	st2, err := bbolt.Open(dbPath, clk, nil)
	if err != nil {
		t.Fatalf("bbolt.Open 2: %v", err)
	}
	defer func() { _ = st2.Close() }()

	feedStore, err := feeds.New([]config.FeedConfig{
		{Name: "safe", Type: "inline", Kind: "safelist", CIDRs: config.StringList{"203.0.113.0/24"}},
	})
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	eng := engine.New(clk, nil, store.NewDecisionProvider(st2), feedStore)
	snap := engine.RuntimeSnapshot{
		Enforcement: engine.ModeEnforce,
		Routes:      []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
		Scoring:     engine.DefaultScoringPolicy(),
	}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	idExt := mustIdentity(t, config.IdentityConfig{
		TrustedProxies: config.StringList{"127.0.0.1/32"},
		IPv4PrefixBits: 24,
		IPv6PrefixBits: 56,
	})
	defer func() { _ = idExt.Close() }()
	h, err := proxy.New(eng, idExt, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Manually banned IP in a safelisted /24 MUST still get 403 (manual deny overrides safelist).
	if got := getStatusWithXFF(t, srv, "203.0.113.55", "/ok"); got != http.StatusForbidden {
		t.Fatalf("manually banned IP in safelist got status %d, want 403", got)
	}
	// Neighboring IP in the same safelisted /24 passes cleanly with 200.
	if got := getStatusWithXFF(t, srv, "203.0.113.56", "/ok"); got != http.StatusOK {
		t.Fatalf("safelisted neighbor IP got status %d, want 200", got)
	}

	// Verify persisted IP ban and non-IP ASN ban through Engine.Evaluate.
	if err := st2.PutDecision(context.Background(), engine.StoredDecision{Scope: engine.ScopeASN, Key: "AS64500", Action: engine.ActionDeny, Reason: "asn-block"}); err != nil {
		t.Fatalf("PutDecision ASN: %v", err)
	}
	assertEvalDeny(t, eng, engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.55")}, "manual-kill-switch")
	assertEvalDeny(t, eng, engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.56"), ASN: 64500}, "asn-block")
	assertManualDenyOverridesPassCookie(t, clk, eng, idExt, snap, "203.0.113.55")
}

func assertManualDenyOverridesPassCookie(t *testing.T, clk engine.Clock, eng *engine.Engine, idExt engine.IdentityExtractor, snap engine.RuntimeSnapshot, bannedIP string) {
	t.Helper()
	ks, err := challenge.ParseKeySet([]byte(`{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`))
	if err != nil {
		t.Fatalf("ParseKeySet: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	commit, err := codec.PrepareReload(ks)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	commit()
	chCfg := config.Default().Challenge
	chCfg.Token.BindFields = config.StringList{"ua"}
	chal := challenge.NewChallenger(codec, challenge.NewNonceCache(clk, 64, nil), telemetry.NewMetrics(), chCfg)
	hPass, err := proxy.New(eng, idExt, telemetry.NewMetrics(), nil, proxy.Options{Challenger: chal})
	if err != nil {
		t.Fatalf("proxy.New with challenger: %v", err)
	}
	if err := hPass.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload with challenger: %v", err)
	}
	passSrv := httptest.NewServer(hPass)
	defer passSrv.Close()
	bind, _ := challenge.BindingKey(engine.RequestMeta{UserAgent: "Browser/1.0"}, chCfg.Token.BindFields)
	tok, err := codec.Issue(engine.TokenClaims{
		IssuedAt: clk.Now(), ExpiresAt: clk.Now().Add(time.Hour), ClearedTier: string(engine.ActionPoW),
	}, bind)
	if err != nil {
		t.Fatalf("codec.Issue: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, passSrv.URL+"/ok", nil)
	req.Header.Set("X-Forwarded-For", bannedIP)
	req.Header.Set("User-Agent", "Browser/1.0")
	req.Header.Set("Cookie", chCfg.Token.CookieName+"="+tok)
	resp, err := passSrv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET with pass cookie: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("manually banned IP with valid PoW pass cookie got %d, want 403", resp.StatusCode)
	}
}

func assertEvalDeny(t *testing.T, eng *engine.Engine, meta engine.RequestMeta, wantReason string) {
	t.Helper()
	if dec := eng.Evaluate(context.Background(), meta); dec.Action != engine.ActionDeny || dec.Reason != wantReason {
		t.Fatalf("Evaluate(%+v) = (%q, %q), want (deny, %q)", meta, dec.Action, dec.Reason, wantReason)
	}
}

func getStatusWithXFF(t *testing.T, srv *httptest.Server, ip, path string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s (%s): %v", path, ip, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}
