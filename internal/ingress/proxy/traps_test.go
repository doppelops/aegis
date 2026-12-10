package proxy_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const scannerIP = "203.0.113.9"

type testIPExtractor struct{}

func (testIPExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	ip, _ := netip.ParseAddr(r.Header.Get("X-Test-IP"))
	return engine.RequestMeta{Host: r.Host, Method: r.Method, Path: r.URL.Path, ClientIP: ip}, nil
}

type putStore struct {
	engine.StateStore
	puts []engine.StoredDecision
	err  error
}

func (s *putStore) PutDecision(_ context.Context, d engine.StoredDecision) error {
	s.puts = append(s.puts, d)
	return s.err
}

type eventSink struct{ events []engine.Event }

func (*eventSink) Name() string { return "capture" }
func (s *eventSink) Handle(_ context.Context, ev engine.Event) error {
	s.events = append(s.events, ev)
	return nil
}

// safelist allows one address outright, as a safelist feed does.
type safelist struct{ ip netip.Addr }

func (safelist) Name() string { return "feeds" }
func (s safelist) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Meta.ClientIP == s.ip {
		return engine.SignalResult{ShortCircuit: engine.ActionAllow, Reason: "safelist"}, nil
	}
	return engine.SignalResult{}, nil
}

type allowAllPolicy struct{}

func (allowAllPolicy) Name() string { return "policy" }
func (allowAllPolicy) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	return engine.PolicyOutcome{Action: engine.ActionAllow, Audit: []engine.AuditEntry{{Provider: "policy", Action: engine.ActionAllow}}}, nil
}

type trapEnv struct {
	h     *proxy.Handler
	store *putStore
	sink  *eventSink
	stop  func()
	hits  atomic.Int32
}

func trapConfig(mutate func(*config.TrapsConfig)) config.TrapsConfig {
	c := config.Default().Traps
	c.Enabled, c.Presets = true, config.StringList{"wordpress", "dotfiles"}
	if mutate != nil {
		mutate(&c)
	}
	return c
}

func newTrapEnv(t *testing.T, global, route engine.Mode, eng *engine.Engine, cfg config.TrapsConfig) *trapEnv {
	t.Helper()
	env := &trapEnv{store: &putStore{}, sink: &eventSink{}}
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { env.hits.Add(1) }))
	t.Cleanup(origin.Close)
	bus := engine.NewEventBus(64, nil, env.sink)
	env.stop = bus.Start(context.Background())
	t.Cleanup(env.stop)
	snap := engine.RuntimeSnapshot{Enforcement: global, Routes: []engine.Route{{Name: "site", Upstream: origin.URL, Enforcement: route}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("engine Reload: %v", err)
	}
	h, err := proxy.New(eng, testIPExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{EventBus: bus})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	h.SetBanStore(env.store)
	h.SetTraps(cfg, []string{"198.51.100.7/32"})
	env.h = h
	return env
}

func (env *trapEnv) get(path, ip string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://site.example"+path, nil)
	req.Header.Set("X-Test-IP", ip)
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	return rec
}

// denied stops the event bus and returns the request.denied events.
func (env *trapEnv) denied() []engine.Event {
	env.stop()
	var out []engine.Event
	for _, ev := range env.sink.events {
		if ev.Kind == engine.EventRequestDenied {
			out = append(out, ev)
		}
	}
	return out
}

// wantTrapEvent requires exactly one request.denied event, from a trap.
func (env *trapEnv) wantTrapEvent(t *testing.T, mode engine.Mode, reason string) {
	t.Helper()
	ev := env.denied()
	if len(ev) != 1 || ev[0].Mode != mode || ev[0].Score != 100 || ev[0].Action != engine.ActionDeny || ev[0].Reason != reason {
		t.Fatalf("events = %+v, want one %s %s", ev, mode, reason)
	}
}

func TestTrapMatching(t *testing.T) {
	cfg := trapConfig(func(c *config.TrapsConfig) { c.Paths = config.StringList{"/secret", "/old/*"} })
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), cfg)
	for _, p := range []string{"/wp-login.php", "/xmlrpc.php", "/wp-admin", "/wp-admin/", "/wp-admin/a/b.php", "/.env", "/.git/config", "/secret", "/old/x"} {
		if rec := env.get(p, scannerIP); rec.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want trapped (404)", p, rec.Code)
		}
	}
	for _, p := range []string{"/", "/wp-administrator", "/wp-login.php.bak", "/blog/wp-login.php", "/.environment", "/secret/x", "/older"} {
		if rec := env.get(p, scannerIP); rec.Code != http.StatusOK {
			t.Errorf("%s = %d, want forwarded (200)", p, rec.Code)
		}
	}
}

func TestTrapBansPublicAddress(t *testing.T) {
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), trapConfig(nil))
	before := time.Now()
	rec := env.get("/.git/HEAD", scannerIP)
	if rec.Code != http.StatusNotFound || rec.Header().Get("Cache-Control") != "no-store, private" || env.hits.Load() != 0 {
		t.Fatalf("trap hit = %d %q, origin hits %d", rec.Code, rec.Header().Get("Cache-Control"), env.hits.Load())
	}
	if len(env.store.puts) != 1 {
		t.Fatalf("stored decisions = %+v, want one", env.store.puts)
	}
	d := env.store.puts[0]
	if d.Scope != engine.ScopeIP || d.Key != scannerIP || d.Action != engine.ActionDeny || !d.Automated || d.Reason != "trap:/.git/*" {
		t.Fatalf("decision = %+v", d)
	}
	if ttl := d.ExpiresAt.Sub(d.CreatedAt); ttl != 24*time.Hour || d.CreatedAt.Before(before) {
		t.Fatalf("ban created %v, lasts %v", d.CreatedAt, ttl)
	}
	env.wantTrapEvent(t, engine.ModeEnforce, "trap:/.git/*")
}

func TestTrapNeverBans(t *testing.T) {
	cfg := trapConfig(func(c *config.TrapsConfig) { c.NeverBan = config.StringList{"192.0.2.0/24", "2001:db8::1"} })
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), cfg)
	for _, ip := range []string{
		"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.5", "100.64.0.1", "169.254.1.1", "0.0.0.0",
		"::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "",
		"192.0.2.200", "::ffff:192.0.2.200", "2001:db8::1", // never_ban
		"198.51.100.7", // trusted proxy
	} {
		if rec := env.get("/.env", ip); rec.Code != http.StatusNotFound {
			t.Errorf("%q = %d, want 404", ip, rec.Code)
		}
	}
	if len(env.store.puts) != 0 {
		t.Fatalf("banned %+v", env.store.puts)
	}
}

func TestTrapDenyOnly(t *testing.T) {
	cfg := trapConfig(func(c *config.TrapsConfig) { c.Action, c.StatusCode = "deny", http.StatusTeapot })
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), cfg)
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusTeapot || len(env.store.puts) != 0 {
		t.Fatalf("deny-only = %d, stored %+v", rec.Code, env.store.puts)
	}
}

func TestTrapWatchOnly(t *testing.T) {
	for name, modes := range map[string][2]engine.Mode{
		"watch-only route":  {engine.ModeEnforce, engine.ModeShadow},
		"watch-only server": {engine.ModeShadow, ""},
	} {
		t.Run(name, func(t *testing.T) {
			env := newTrapEnv(t, modes[0], modes[1], engine.New(nil, nil), trapConfig(nil))
			if rec := env.get("/.env", scannerIP); rec.Code != http.StatusOK || env.hits.Load() != 1 || len(env.store.puts) != 0 {
				t.Fatalf("watch-only = %d, origin hits %d, stored %+v", rec.Code, env.hits.Load(), env.store.puts)
			}
			env.wantTrapEvent(t, engine.ModeShadow, "trap:/.env")
		})
	}
}

func TestTrapSafelistAndPolicyAllow(t *testing.T) {
	safe := engine.New(nil, nil, safelist{ip: netip.MustParseAddr(scannerIP)})
	env := newTrapEnv(t, engine.ModeEnforce, "", safe, trapConfig(nil))
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusOK || len(env.store.puts) != 0 || len(env.denied()) != 0 {
		t.Fatalf("safelisted = %d, stored %+v", rec.Code, env.store.puts)
	}
	// A policy allow rule is not a safelist.
	env = newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, allowAllPolicy{}), trapConfig(nil))
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusNotFound || len(env.store.puts) != 1 {
		t.Fatalf("policy allow = %d, stored %+v", rec.Code, env.store.puts)
	}
}

func TestTrapRefusesEvenWhenBanCannotBeStored(t *testing.T) {
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), trapConfig(nil))
	env.store.err = errors.New("store down")
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404", rec.Code)
	}
}

func TestTrapLiveReload(t *testing.T) {
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), trapConfig(nil))
	env.h.SetTraps(config.Default().Traps, nil)
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusOK {
		t.Fatalf("traps off = %d, want 200", rec.Code)
	}
	env.h.SetTraps(trapConfig(func(c *config.TrapsConfig) { c.Presets, c.Paths = nil, config.StringList{"/new"} }), nil)
	if a, b := env.get("/.env", scannerIP).Code, env.get("/new", scannerIP).Code; a != http.StatusOK || b != http.StatusNotFound {
		t.Fatalf("after swap /.env = %d /new = %d, want 200 and 404", a, b)
	}
}

func TestTrapCrossSiteRefusesWithoutBan(t *testing.T) {
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), trapConfig(nil))
	req := httptest.NewRequest(http.MethodGet, "http://site.example/.env", nil)
	req.Header.Set("X-Test-IP", scannerIP)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec := httptest.NewRecorder()
	env.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("cross-site trap status = %d, want 404", rec.Code)
	}
	if len(env.store.puts) != 0 {
		t.Fatalf("cross-site request must not auto-ban, got puts=%+v", env.store.puts)
	}
	env.wantTrapEvent(t, engine.ModeEnforce, "trap:/.env")
}
