package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// The check address answers on every host before routing, never reaches the origin, and records the
// route the host would match; routed and unrouted traffic is counted per route and per host.
func TestProxyCheckAddressAndRouteActivity(t *testing.T) {
	originHits := 0
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { originHits++ }))
	defer origin.Close()
	snap := engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "site-a", Hosts: []string{"a.example"}, Upstream: origin.URL}}}
	eng := engine.New(nil, nil)
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	mon := ingress.NewSiteMonitor(nil)
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Challenger: stubChallenger{}, Monitor: mon})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	const nonce = "nonce-0123456789abcdef"
	mon.ExpectCheck(nonce)
	rec := doRequest(h, "a.example", "/check?n="+nonce)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"aegis":true`) {
		t.Fatalf("check answer = %d %q", rec.Code, rec.Body.String())
	}
	if got, ok := mon.TakeCheck(nonce); !ok || got.Route != "site-a" {
		t.Fatalf("check record = %+v, %t; want route site-a", got, ok)
	}
	if rec := doRequest(h, "unrouted.example", "/check"); rec.Code != http.StatusOK {
		t.Fatalf("check on an unrouted host = %d, want 200", rec.Code)
	}
	doRequest(h, "a.example", "/page")
	doRequest(h, "unrouted.example", "/page")
	if originHits != 1 {
		t.Fatalf("origin hits = %d, want 1 (check requests must not reach the origin)", originHits)
	}
	if act := mon.RouteActivity([]string{"site-a"})["site-a"]; act.Requests != 1 || act.LastRequestAt.IsZero() {
		t.Fatalf("site-a activity = %+v, want 1 request", act)
	}
	if total, hosts := mon.UnmatchedHosts(); total != 1 || len(hosts) != 1 || hosts[0].Host != "unrouted.example" {
		t.Fatalf("unmatched = %d %+v", total, hosts)
	}
}

// routeChallenger records the route of the request it challenges.
type routeChallenger struct {
	stubChallenger
	route *string
}

func (c routeChallenger) Challenge(w http.ResponseWriter, r *http.Request, meta engine.RequestMeta, dec engine.Decision) (int, bool) {
	*c.route = meta.Route
	return c.stubChallenger.Challenge(w, r, meta, dec)
}

// The test address carries the host's route, so the challenge page shows that site's display_name.
func TestProxySelfTestCarriesRoute(t *testing.T) {
	snap := engine.RuntimeSnapshot{SelfTest: true, Routes: []engine.Route{{Name: "shop", Hosts: []string{"shop.example"}, Upstream: "http://127.0.0.1:1"}}}
	eng := engine.New(nil, nil)
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	var route string
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Challenger: routeChallenger{route: &route}})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "http://shop.example/test", nil)
	req.Header.Set("Accept", "text/html")
	h.ServeHTTP(httptest.NewRecorder(), req)
	if route != "shop" {
		t.Fatalf("challenged route = %q, want shop", route)
	}
}

// The test address challenges only when challenge.self_test is on; otherwise it is an ordinary path.
func TestProxySelfTestAddress(t *testing.T) {
	originHits := 0
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { originHits++ }))
	defer origin.Close()
	for _, enabled := range []bool{false, true} {
		snap := engine.RuntimeSnapshot{SelfTest: enabled, Routes: []engine.Route{{Name: "site", Hosts: []string{"*"}, Upstream: origin.URL, Enforcement: engine.ModeShadow}}}
		eng := engine.New(nil, nil)
		if err := eng.Reload(snap); err != nil {
			t.Fatalf("eng.Reload: %v", err)
		}
		h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Challenger: stubChallenger{}})
		if err != nil {
			t.Fatalf("proxy.New: %v", err)
		}
		if err := h.Reload(snap); err != nil {
			t.Fatalf("proxy.Reload: %v", err)
		}
		req := httptest.NewRequest(http.MethodGet, "http://a.example/test", nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		want := http.StatusOK
		if enabled {
			want = http.StatusForbidden // challenged even though the route is watch-only
		}
		if rec.Code != want {
			t.Fatalf("self_test=%t: /test status = %d, want %d", enabled, rec.Code, want)
		}
	}
	if originHits != 1 {
		t.Fatalf("origin hits = %d, want 1 (only when self_test is off)", originHits)
	}
}
