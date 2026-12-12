package admin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func siteCheckConfig() config.Config {
	cfg := config.Default()
	cfg.Identity.ClientIPHeaders = config.StringList{"CF-Connecting-IP"}
	cfg.Server.Proxy.Routes = []config.RouteConfig{
		{Name: "site-a", Hosts: config.StringList{"a.example"}, Upstream: "http://127.0.0.1:1"},
		{Name: "site-b", Hosts: config.StringList{"b.example"}, Upstream: "http://127.0.0.1:1", Profile: "watch"},
	}
	cfg.Policies.Profiles = map[string]config.ProfileConfig{"watch": {Enforcement: "shadow"}}
	return cfg
}

// newCheckAdmin serves the public side with public and points the admin site check at it.
func newCheckAdmin(t *testing.T, mon *ingress.SiteMonitor, public http.HandlerFunc) http.Handler {
	t.Helper()
	srv := httptest.NewServer(public)
	t.Cleanup(srv.Close)
	return admin.New(telemetry.NewMetrics(), admin.Options{
		Config: siteCheckConfig(), Monitor: mon,
		CheckClient: srv.Client(),
		CheckURL:    func(_, path string) string { return srv.URL + path },
	})
}

func runSiteCheck(t *testing.T, h http.Handler, host string) (int, admin.SiteCheckResult) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/v1/check", strings.NewReader(`{"host":"`+host+`"}`))
	req.Host = "127.0.0.1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var res admin.SiteCheckResult
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode: %v (%s)", err, rec.Body.String())
		}
	}
	return rec.Code, res
}

func aegisAnswer(mon *ingress.SiteMonitor, route string, trusted bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		meta := engine.RequestMeta{Host: r.Host, ClientIP: netip.MustParseAddr("203.0.113.9")}
		if trusted {
			meta.TrustedProxyChain = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
		}
		ingress.ServeCheck(w, r, meta, route, "", mon, nil)
	}
}

func TestSiteCheckBehindAegis(t *testing.T) {
	mon := ingress.NewSiteMonitor(nil)
	h := newCheckAdmin(t, mon, aegisAnswer(mon, "site-b", true))
	code, res := runSiteCheck(t, h, "B.example.")
	if code != http.StatusOK || !res.BehindAegis || !res.ThisInstance || res.Route != "site-b" || res.Mode != "shadow" || len(res.Problems) != 0 {
		t.Fatalf("check = %d %+v", code, res)
	}
}

func TestSiteCheckProblems(t *testing.T) {
	cases := map[string]struct {
		public  func(*ingress.SiteMonitor) http.HandlerFunc
		behind  bool
		problem string
	}{
		"served elsewhere": {func(*ingress.SiteMonitor) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { http.NotFound(w, nil) }
		}, false, "did not come from Aegis"},
		"redirect": {func(*ingress.SiteMonitor) http.HandlerFunc {
			return func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://elsewhere.example/", http.StatusMovedPermanently)
			}
		}, false, "redirects (HTTP 301"},
		"other instance": {func(*ingress.SiteMonitor) http.HandlerFunc {
			other := ingress.NewSiteMonitor(nil)
			return func(w http.ResponseWriter, r *http.Request) {
				ingress.ServeCheck(w, r, engine.RequestMeta{}, "site-a", "", other, nil)
			}
		}, false, "not this one"},
		"untrusted sender": {func(m *ingress.SiteMonitor) http.HandlerFunc { return aegisAnswer(m, "site-a", false) }, true, "visitor IPs will be wrong"},
		"no route":         {func(m *ingress.SiteMonitor) http.HandlerFunc { return aegisAnswer(m, "", true) }, true, "no route matches"},
		"earlier route":    {func(m *ingress.SiteMonitor) http.HandlerFunc { return aegisAnswer(m, "site-b", true) }, true, `matched route "site-b"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			mon := ingress.NewSiteMonitor(nil)
			h := newCheckAdmin(t, mon, tc.public(mon))
			code, res := runSiteCheck(t, h, "a.example")
			if code != http.StatusOK || res.BehindAegis != tc.behind || len(res.Problems) != 1 || !strings.Contains(res.Problems[0], tc.problem) {
				t.Fatalf("check = %d behind=%t problems=%q, want behind=%t and %q", code, res.BehindAegis, res.Problems, tc.behind, tc.problem)
			}
		})
	}
}

func TestSiteCheckOnlyConfiguredHosts(t *testing.T) {
	mon := ingress.NewSiteMonitor(nil)
	h := newCheckAdmin(t, mon, aegisAnswer(mon, "site-a", true))
	for _, host := range []string{"internal.example", "127.0.0.1", "*"} {
		if code, _ := runSiteCheck(t, h, host); code != http.StatusBadRequest {
			t.Fatalf("check %q = %d, want 400", host, code)
		}
	}
}

func TestStatusListsRouteActivity(t *testing.T) {
	mon := ingress.NewSiteMonitor(nil)
	mon.Route("site-a").Hit(mon.Now())
	mon.Unmatched("stray.example")
	h := admin.New(telemetry.NewMetrics(), admin.Options{Config: siteCheckConfig(), Monitor: mon})
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/v1/status", nil)
	req.Host = "127.0.0.1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var st struct {
		RouteActivity []admin.RouteStatus `json:"route_activity"`
		Unmatched     struct {
			Requests uint64                  `json:"requests"`
			Hosts    []ingress.UnmatchedHost `json:"hosts"`
		} `json:"unmatched"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(st.RouteActivity) != 2 || st.RouteActivity[0].Requests != 1 || st.RouteActivity[1].Mode != "shadow" || st.RouteActivity[0].Mode != "enforce" {
		t.Fatalf("route_activity = %+v", st.RouteActivity)
	}
	if st.Unmatched.Requests != 1 || st.Unmatched.Hosts[0].Host != "stray.example" {
		t.Fatalf("unmatched = %+v", st.Unmatched)
	}
}

// A route for /mcp/* listed before the site's catch-all route is not "an earlier route catching the
// host": the check request goes to the challenge path, which the catch-all route serves.
func TestSiteCheckPathScopedRouteBeforeCatchAll(t *testing.T) {
	cfg := siteCheckConfig()
	cfg.Server.Proxy.Routes = []config.RouteConfig{
		{Name: "agent", Hosts: config.StringList{"c.example"}, Paths: config.StringList{"/mcp", "/mcp/*"}, Upstream: "http://127.0.0.1:1", Protocol: "mcp"},
		{Name: "web", Hosts: config.StringList{"c.example"}, Paths: config.StringList{"/*"}, Upstream: "http://127.0.0.1:1"},
	}
	check := func(answeredBy string) admin.SiteCheckResult {
		mon := ingress.NewSiteMonitor(nil)
		public := httptest.NewServer(aegisAnswer(mon, answeredBy, true))
		t.Cleanup(public.Close)
		h := admin.New(telemetry.NewMetrics(), admin.Options{
			Config: cfg, Monitor: mon, CheckClient: public.Client(),
			CheckURL: func(_, path string) string { return public.URL + path },
		})
		code, res := runSiteCheck(t, h, "c.example")
		if code != http.StatusOK {
			t.Fatalf("check = %d", code)
		}
		return res
	}
	if res := check("web"); res.Route != "web" || len(res.Problems) != 0 || !res.BehindAegis {
		t.Errorf("the catch-all route answered: %+v, want route web and no problems", res)
	}
	if res := check("agent"); len(res.Problems) == 0 {
		t.Errorf("the /mcp route answering the check path must still be reported: %+v", res)
	}
}
