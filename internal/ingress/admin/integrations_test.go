package admin_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func serveAdmin(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://127.0.0.1"+path, strings.NewReader(body))
	req.Host = "127.0.0.1"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestStatusIncludesIntegrations(t *testing.T) {
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Config: config.Default(), Monitor: ingress.NewSiteMonitor(engine.SystemClock{}),
		Integrations: func() engine.IntegrationsStatus {
			return engine.IntegrationsStatus{Cloudflare: engine.CloudflareStatus{Enabled: true}}
		},
	})
	rec := serveAdmin(h, http.MethodGet, "/api/v1/status", "")
	var got struct {
		Integrations *engine.IntegrationsStatus `json:"integrations"`
	}
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || got.Integrations == nil || !got.Integrations.Cloudflare.Enabled {
		t.Fatalf("status = %d %s", rec.Code, rec.Body.String())
	}

	bare := admin.New(telemetry.NewMetrics(), admin.Options{Config: config.Default(), Monitor: ingress.NewSiteMonitor(engine.SystemClock{})})
	rec = serveAdmin(bare, http.MethodGet, "/api/v1/status", "")
	if !strings.Contains(rec.Body.String(), `"integrations":null`) {
		t.Fatalf("status without integrations = %s", rec.Body.String())
	}
}

func TestIntegrationTestEndpoint(t *testing.T) {
	var asked []string
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Config: config.Default(), Monitor: ingress.NewSiteMonitor(engine.SystemClock{}),
		TestIntegration: func(_ context.Context, name string) engine.IntegrationCheck {
			asked = append(asked, name)
			c := engine.IntegrationCheck{Name: name}
			c.Add("probe", nil, "fine")
			return c
		},
	})
	rec := serveAdmin(h, http.MethodPost, "/api/v1/integrations/test", `{"name":"cloudflare"}`)
	var got engine.IntegrationCheck
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &got) != nil || !got.OK || got.Name != "cloudflare" {
		t.Fatalf("test = %d %s", rec.Code, rec.Body.String())
	}
	if rec := serveAdmin(h, http.MethodPost, "/api/v1/integrations/test", `{"name":"redis"}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown name = %d, want 400", rec.Code)
	}
	if len(asked) != 1 || asked[0] != "cloudflare" {
		t.Fatalf("asked = %v", asked)
	}
	bare := admin.New(telemetry.NewMetrics(), admin.Options{Config: config.Default(), Monitor: ingress.NewSiteMonitor(engine.SystemClock{})})
	if rec := serveAdmin(bare, http.MethodPost, "/api/v1/integrations/test", `{"name":"cloudflare"}`); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("no tester = %d, want 503", rec.Code)
	}
}
