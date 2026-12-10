package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestDomainsEndpoint(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Proxy.Routes = []config.RouteConfig{
		{Name: "shop", Hosts: []string{"a.example", "quiet.example"}, Upstream: "http://127.0.0.1:1"},
		{Name: "site", Hosts: []string{"*"}, Upstream: "http://127.0.0.1:1"},
	}
	ring := admin.NewEventRing(8)
	t.Cleanup(ring.Close)
	seedRing(ring) // a.example: 1 challenge, 1 allowed, 1 denied; B.example: 1 denied
	mon := ingress.NewSiteMonitor(engine.SystemClock{})
	mon.Unmatched("stray.example")
	_ = ring.Handle(context.Background(), engine.Event{Kind: engine.EventRequestAllowed, Timestamp: t0.Add(time.Hour + 10*time.Second), Host: "now.example"})
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{
		Config: cfg, Events: ring, Monitor: mon, Clock: fixedClock{t0.Add(time.Hour + 30*time.Second)},
	}))
	t.Cleanup(srv.Close)

	got, traffic := getDomains(t, srv.URL)
	if code, body := getStatusBody(t, srv.URL+"/api/v1/domains"); code != http.StatusOK || !strings.Contains(body, `"last_seen":"2026-12-09T16:00:30Z"`) {
		t.Errorf("last_seen of a visit this minute should be now (16:00:30), not the minute's end: %s", body)
	}
	if traffic != [3]int64{3, 1, 1} {
		t.Errorf("a.example visits/challenged/blocked = %v, want 3/1/1", traffic)
	}
	want := map[string]string{
		"a.example": "shop/protected", "quiet.example": "shop/no_traffic",
		"b.example": "site/catch_all", "stray.example": "/unmatched",
	}
	for h, w := range want {
		if got[h] != w {
			t.Errorf("%s = %q, want %q (all: %v)", h, got[h], w, got)
		}
	}
	for _, q := range []string{"since=bad", "since=2026-12-09T15:00:00Z&until=2026-12-09T14:00:00Z", "since=2026-10-01T00:00:00Z&until=2026-12-09T00:00:00Z"} {
		if code, _ := getStatusBody(t, srv.URL+"/api/v1/domains?"+q); code != http.StatusBadRequest {
			t.Errorf("GET domains?%s = %d, want 400", q, code)
		}
	}
}

// getDomains returns "site/status" by hostname and a.example's visits, challenges and blocks.
func getDomains(t *testing.T, base string) (map[string]string, [3]int64) {
	t.Helper()
	code, body := getStatusBody(t, base+"/api/v1/domains")
	var resp struct {
		CatchAll string `json:"catch_all"`
		Domains  []struct {
			Hostnames []struct {
				Host, Site, Status            string
				Requests, Challenged, Blocked int64
			}
		}
	}
	if code != http.StatusOK || json.Unmarshal([]byte(body), &resp) != nil || resp.CatchAll != "site" {
		t.Fatalf("GET domains = %d %s", code, body)
	}
	got, traffic := map[string]string{}, [3]int64{}
	for _, d := range resp.Domains {
		for _, h := range d.Hostnames {
			got[h.Host] = h.Site + "/" + h.Status
			if h.Host == "a.example" {
				traffic = [3]int64{h.Requests, h.Challenged, h.Blocked}
			}
		}
	}
	return got, traffic
}
