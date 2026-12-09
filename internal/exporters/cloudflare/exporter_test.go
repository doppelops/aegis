package cloudflare_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/exporters/cloudflare"
	"github.com/doppelops/aegis/pkg/engine"
)

type stepClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *stepClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *stepClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type fakeStore struct {
	mu      sync.Mutex
	items   []engine.StoredDecision
	listErr error
}

func (s *fakeStore) Set(items ...engine.StoredDecision) {
	s.mu.Lock()
	s.items = slices.Clone(items)
	s.mu.Unlock()
}

func (s *fakeStore) SetErr(err error) {
	s.mu.Lock()
	s.listErr = err
	s.mu.Unlock()
}

func (*fakeStore) GetDecision(context.Context, engine.Scope, string) (engine.StoredDecision, bool, error) {
	return engine.StoredDecision{}, false, nil
}
func (*fakeStore) PutDecision(context.Context, engine.StoredDecision) error   { return nil }
func (*fakeStore) DeleteDecision(context.Context, engine.Scope, string) error { return nil }
func (*fakeStore) Close() error                                               { return nil }
func (s *fakeStore) ListDecisions(context.Context) ([]engine.StoredDecision, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listErr != nil {
		return nil, s.listErr
	}
	return slices.Clone(s.items), nil
}

type cfListItem struct {
	IP      string `json:"ip"`
	Comment string `json:"comment"`
}

func startMockCFListServer(t *testing.T, wantToken string) (*httptest.Server, *sync.Mutex, *[][]string) {
	t.Helper()
	var mu sync.Mutex
	var syncs [][]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/client/v4/accounts/acct1/rules/lists/list1/items" ||
			r.Header.Get("Authorization") != "Bearer "+wantToken || r.Header.Get("User-Agent") != "aegis/0.3" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body []cfListItem
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ips := make([]string, len(body))
		for i, it := range body {
			ips[i] = it.IP
		}
		mu.Lock()
		syncs = append(syncs, ips)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"success":true,"result":{"operation_id":"op1"}}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &mu, &syncs
}

func TestCloudflareExporterFilterManualPriorityTTLAndCleanup(t *testing.T) {
	clk := &stepClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := &fakeStore{}
	envName := "AEGIS_TEST_CF_TOK1"
	t.Setenv(envName, "cf-secret-token")
	cfAPI, mu, syncsPtr := startMockCFListServer(t, "cf-secret-token")

	var liveActions, errCount atomic.Int32
	exp, err := cloudflare.New(config.CloudflareConfig{
		Enabled:           true,
		DryRun:            false,
		WriterEnabled:     true,
		APIBaseURL:        cfAPI.URL + "/client/v4",
		AllowInsecureHTTP: true,
		APITokenEnv:       envName,
		AccountID:         "acct1",
		ListID:            "list1",
		MaxItems:          3,
		ItemTTL:           config.Duration(10 * time.Minute),
	}, cloudflare.Options{
		Clock: clk, Store: st,
		OnAction: func(action, mode string) {
			if action == cloudflare.ActionIPListSync && mode == "live" {
				liveActions.Add(1)
			}
		},
		OnError: func(error) { errCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}

	// Narrow filter: ignores shadow, binding_mismatch, challenge.failed, zoned IPv6, and automated Store bans.
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeShadow, ClientIP: netip.MustParseAddr("198.51.100.1")})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenBindingMismatch, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("198.51.100.2")})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventChallengeFailed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("198.51.100.3")})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("fe80::1%eth0")})
	st.Set(
		engine.StoredDecision{Scope: engine.ScopeIP, Key: "198.51.100.99", Action: engine.ActionDeny, Automated: true},
		engine.StoredDecision{Scope: engine.ScopePrefix, Key: "0.0.0.0/0", Action: engine.ActionDeny}, // broad prefix rejected
	)
	exp.Reconcile(context.Background())
	if liveActions.Load() != 0 {
		t.Fatalf("empty/filtered reconcile triggered %d live writes, want 0", liveActions.Load())
	}

	// Manual IP + manual IPv6 prefix + 2 token.replayed events exceed max_items=3 -> manual wins + 1st sorted auto kept.
	st.Set(
		engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.10", Action: engine.ActionDeny},
		engine.StoredDecision{Scope: engine.ScopePrefix, Key: "2001:db8:abcd:1200::/56", Action: engine.ActionDeny},
	)
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("192.0.2.5")})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("198.51.100.50")})
	exp.Reconcile(context.Background())

	// Second reconcile with no changes is a no-op.
	exp.Reconcile(context.Background())

	// Expire automated entries & clear manual bans -> reconciles to empty list [].
	st.Set()
	clk.Advance(11 * time.Minute)
	exp.Reconcile(context.Background())

	mu.Lock()
	defer mu.Unlock()
	syncs := *syncsPtr
	if len(syncs) != 2 || errCount.Load() != 0 || liveActions.Load() != 2 {
		t.Fatalf("syncs=%v live=%d errs=%d, want 2 syncs / 0 errs", syncs, liveActions.Load(), errCount.Load())
	}
	wantFirst := []string{"192.0.2.5", "2001:db8:abcd:1200::/56", "203.0.113.10"}
	if !slices.Equal(syncs[0], wantFirst) {
		t.Fatalf("syncs[0] = %v, want %v", syncs[0], wantFirst)
	}
	if len(syncs[1]) != 0 {
		t.Fatalf("syncs[1] = %v, want empty cleanup list", syncs[1])
	}
}

func TestCloudflareExporterDryRunStandbyBackoffRedirectAndStop(t *testing.T) {
	clk := &stepClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		httpCalls.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()

	// 1. dry_run: true makes zero HTTP calls and meters mode="dry_run".
	var dryCount atomic.Int32
	expDry, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: true, WriterEnabled: true, APIBaseURL: srv.URL, AllowInsecureHTTP: true, AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{
		Clock:    clk,
		OnAction: func(_, mode string) { if mode == "dry_run" { dryCount.Add(1) } },
	})
	if err != nil {
		t.Fatalf("cloudflare.New dry_run: %v", err)
	}
	_ = expDry.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.20")})
	expDry.Reconcile(context.Background())
	if dryCount.Load() != 1 || httpCalls.Load() != 0 {
		t.Fatalf("dry_run=%d httpCalls=%d, want (1, 0)", dryCount.Load(), httpCalls.Load())
	}

	// 2. writer_enabled: false suppresses all writes in HA standby mode.
	expStandby, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: false, APIBaseURL: srv.URL, AllowInsecureHTTP: true, AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{Clock: clk})
	if err != nil {
		t.Fatalf("cloudflare.New standby: %v", err)
	}
	_ = expStandby.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.21")})
	expStandby.Reconcile(context.Background())
	if httpCalls.Load() != 0 {
		t.Fatalf("standby made %d HTTP calls, want 0", httpCalls.Load())
	}

	// 3. Backoff suppresses immediate retries on 429 until backoff elapses.
	envName := "AEGIS_TEST_CF_TOK2"
	t.Setenv(envName, "cf-backoff-tok")
	var errs atomic.Int32
	expLive, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true, APIBaseURL: srv.URL, AllowInsecureHTTP: true, APITokenEnv: envName, AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{Clock: clk, OnError: func(error) { errs.Add(1) }})
	if err != nil {
		t.Fatalf("cloudflare.New live: %v", err)
	}
	_ = expLive.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.22")})
	expLive.Reconcile(context.Background())
	expLive.Reconcile(context.Background()) // skipped by 5s backoff
	if httpCalls.Load() != 1 || errs.Load() != 1 {
		t.Fatalf("backoff failed: httpCalls=%d errs=%d, want (1, 1)", httpCalls.Load(), errs.Load())
	}
	clk.Advance(6 * time.Second)
	expLive.Reconcile(context.Background())
	if httpCalls.Load() != 2 {
		t.Fatalf("post-backoff httpCalls=%d, want 2", httpCalls.Load())
	}
}

func TestCloudflareExporterRedirectRefusalAndStopCancelsInFlight(t *testing.T) {
	envName := "AEGIS_TEST_CF_TOK3"
	t.Setenv(envName, "cf-top-secret")

	// 1. Redirect refusal prevents Bearer token leak.
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		leaked.Store(true)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/items", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()

	var gotErr error
	expR, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true, APIBaseURL: redir.URL, AllowInsecureHTTP: true, APITokenEnv: envName, AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{OnError: func(e error) { gotErr = e }})
	if err != nil {
		t.Fatalf("cloudflare.New redir: %v", err)
	}
	_ = expR.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.30")})
	expR.Reconcile(context.Background())
	if gotErr == nil || leaked.Load() || strings.Contains(gotErr.Error(), "cf-top-secret") || strings.Contains(gotErr.Error(), "/accounts/") {
		t.Fatalf("redirect check failed: err=%v leaked=%v", gotErr, leaked.Load())
	}

	// 2. Stop() cancels an in-flight hanging HTTP PUT promptly.
	started, release := make(chan struct{}, 1), make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer hanging.Close()
	defer close(release) // LIFO: unblock server before hanging.Close()

	expH, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true, APIBaseURL: hanging.URL, AllowInsecureHTTP: true, APITokenEnv: envName, AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{})
	if err != nil {
		t.Fatalf("cloudflare.New hanging: %v", err)
	}
	stop := expH.Start(context.Background())
	_ = expH.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.31")})
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("hanging PUT never started")
	}
	done := make(chan struct{})
	go func() {
		stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop() hung on in-flight Cloudflare PUT")
	}
}

func TestCloudflareExporterClearKeyReloadTokenRotationAndStoreError(t *testing.T) {
	clk := &stepClock{t: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	st := &fakeStore{}
	envName := "AEGIS_TEST_CF_ROT"
	t.Setenv(envName, "tok-v1")

	var activeTok atomic.Value
	activeTok.Store("tok-v1")
	var mu sync.Mutex
	var syncs [][]string
	cfAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want, _ := activeTok.Load().(string)
		if r.Header.Get("Authorization") != "Bearer "+want {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var items []cfListItem
		if err := json.NewDecoder(r.Body).Decode(&items); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ips := make([]string, len(items))
		for i, it := range items {
			ips[i] = it.IP
		}
		mu.Lock()
		syncs = append(syncs, ips)
		mu.Unlock()
		_, _ = io.WriteString(w, `{"success":true}`)
	}))
	defer cfAPI.Close()

	// Standby/dry_run nodes must NOT fail-closed when api_token_file points to a nonexistent path.
	if _, err := cloudflare.New(config.CloudflareConfig{
		Enabled: true, DryRun: true, WriterEnabled: false, APIBaseURL: cfAPI.URL, AllowInsecureHTTP: true,
		APITokenFile: "/nonexistent/standby.tok", AccountID: "a1", ListID: "l1",
	}, cloudflare.Options{Clock: clk}); err != nil {
		t.Fatalf("dry_run/standby should not load token: %v", err)
	}

	var errs atomic.Int32
	cfg := config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true, APIBaseURL: cfAPI.URL, AllowInsecureHTTP: true,
		APITokenEnv: envName, AccountID: "a1", ListID: "l1",
	}
	exp, err := cloudflare.New(cfg, cloudflare.Options{Clock: clk, Store: st, OnError: func(error) { errs.Add(1) }})
	if err != nil {
		t.Fatalf("cloudflare.New: %v", err)
	}

	// Automated token.replayed entry + IPv6 /128 manual ban clamped to /64.
	st.Set(engine.StoredDecision{Scope: engine.ScopePrefix, Key: "2001:db8:1:2::5/128", Action: engine.ActionDeny})
	_ = exp.Handle(context.Background(), engine.Event{Kind: engine.EventTokenReplayed, Mode: engine.ModeEnforce, ClientIP: netip.MustParseAddr("203.0.113.70")})
	exp.Reconcile(context.Background())

	// Store ListDecisions error must abort without wiping Cloudflare list!
	st.SetErr(errors.New("transient store outage"))
	exp.Reconcile(context.Background())
	if errs.Load() != 1 {
		t.Fatalf("expected 1 store error, got %d", errs.Load())
	}
	st.SetErr(nil)
	st.Set()

	// ClearKey unbans automated entry immediately; simulate expired token (401) then rotate token via PrepareReload -> cleanup PUT [] succeeds!
	exp.ClearKey(engine.ScopeIP, "203.0.113.70")
	activeTok.Store("tok-v2")
	exp.Reconcile(context.Background()) // fails with 401
	t.Setenv(envName, "tok-v2")
	commit, err := exp.PrepareReload(cfg)
	if err != nil {
		t.Fatalf("PrepareReload rotated token: %v", err)
	}
	commit()
	exp.Reconcile(context.Background())

	mu.Lock()
	defer mu.Unlock()
	if len(syncs) != 2 || !slices.Equal(syncs[0], []string{"2001:db8:1:2::/64", "203.0.113.70"}) || len(syncs[1]) != 0 {
		t.Fatalf("syncs = %v, want [[2001:db8:1:2::/64 203.0.113.70] []]", syncs)
	}
}

func FuzzParseAPIResponse(f *testing.F) {
	f.Add(`{"success":true,"errors":[],"result":{"operation_id":"1"}}`)
	f.Add(`{"success":false,"errors":[{"code":10000,"message":"auth"}]}`)
	f.Add(`{"success":true}{"trailing":1}`)
	f.Add(`not-json`)
	f.Fuzz(func(_ *testing.T, raw string) {
		_ = cloudflare.ParseAPIResponse(strings.NewReader(raw))
	})
}
