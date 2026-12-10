package proxy_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type v6Extractor struct{}

func (v6Extractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	ip := netip.MustParseAddr(r.Header.Get("X-Test-IP"))
	bits := 64
	if ip.Is4() {
		bits = 32
	}
	p, _ := ip.Prefix(bits)
	return engine.RequestMeta{Host: r.Host, Method: r.Method, Path: r.URL.Path, ClientIP: ip, Prefix: p}, nil
}

// One visitor holds a whole IPv6 /64. Banning single addresses let them fill the ban list and switch
// automatic bans off for everyone else.
func TestTrapBansTheIPv6Prefix(t *testing.T) {
	cfg := trapConfig(func(c *config.TrapsConfig) { c.NeverBan = config.StringList{"2001:db8:2::1"} })
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), cfg)
	h, err := proxy.New(engine.New(nil, nil), v6Extractor{}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "site", Upstream: "http://127.0.0.1:9"}}}); err != nil {
		t.Fatal(err)
	}
	h.SetBanStore(env.store)
	h.SetTraps(cfg, nil)
	env.h = h
	env.get("/.env", "2001:db8:1::5")
	env.get("/.env", "2001:db8:2::5") // shares a /64 with an address never to be banned
	env.get("/.env", "203.0.113.9")
	var got []string
	for _, d := range env.store.puts {
		got = append(got, string(d.Scope)+" "+d.Key)
	}
	want := "prefix 2001:db8:1::/64, ip 2001:db8:2::5, ip 203.0.113.9"
	if strings.Join(got, ", ") != want {
		t.Fatalf("bans = %v, want %s", got, want)
	}
}

// A link in an email, a sibling subdomain or an image tag must not get a real visitor banned.
func TestTrapDoesNotBanWhatAPageMadeTheBrowserFetch(t *testing.T) {
	for _, tc := range []struct {
		site, dest string
		banned     bool
	}{
		{"", "", true},
		{"same-origin", "document", true},
		{"same-origin", "empty", true},
		{"same-origin", "image", false},
		{"same-site", "document", false},
		{"none", "document", false},
		{"cross-site", "image", false},
	} {
		env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, nil), trapConfig(nil))
		req := httptest.NewRequest(http.MethodGet, "http://site.example/.env", nil)
		req.Header.Set("X-Test-IP", scannerIP)
		if tc.site != "" {
			req.Header.Set("Sec-Fetch-Site", tc.site)
			req.Header.Set("Sec-Fetch-Dest", tc.dest)
		}
		rec := httptest.NewRecorder()
		env.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || (len(env.store.puts) == 1) != tc.banned {
			t.Errorf("%q/%q: status %d, bans %d, want banned=%v", tc.site, tc.dest, rec.Code, len(env.store.puts), tc.banned)
		}
	}
}

type trialRule struct{ profile engine.Mode }

func (trialRule) Name() string { return "policy" }
func (p trialRule) Evaluate(context.Context, *engine.EvalSnapshot) (engine.PolicyOutcome, error) {
	return engine.PolicyOutcome{Action: engine.ActionDeny, Mode: engine.ModeShadow, RuleMode: true, ProfileMode: p.profile}, nil
}

// Trying out one rule must not switch the traps off for the requests it matches.
func TestTrialRuleLeavesTrapsOn(t *testing.T) {
	env := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, trialRule{}), trapConfig(nil))
	if rec := env.get("/.env", scannerIP); rec.Code != http.StatusNotFound || len(env.store.puts) != 1 {
		t.Fatalf("status %d, bans %d; a trial rule must not disable traps", rec.Code, len(env.store.puts))
	}
	watched := newTrapEnv(t, engine.ModeEnforce, "", engine.New(nil, trialRule{profile: engine.ModeShadow}), trapConfig(nil))
	if watched.get("/.env", scannerIP); len(watched.store.puts) != 0 {
		t.Fatal("a watch-only profile must still ban nobody")
	}
}
