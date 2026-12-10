package acceptance_test

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type fixedClock struct{ now time.Time }

func mustIdentity(t *testing.T, cfg config.IdentityConfig) *identity.Extractor {
	t.Helper()
	ext, err := identity.New(cfg)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	return ext
}

func (c fixedClock) Now() time.Time { return c.now }

type slice1Harness struct {
	proxyURL     string
	adminURL     string
	adminHandler *admin.Handler
}

func newSlice1Harness(t *testing.T) slice1Harness {
	t.Helper()
	defaultOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "default")
		w.Header().Set("X-Origin-Path", r.URL.Path)
		w.Header().Set("X-Origin-Host", r.Host)
		w.Header().Set("X-Origin-XFF", r.Header.Get("X-Forwarded-For"))
		_, _ = io.WriteString(w, "hello from default origin")
	}))
	t.Cleanup(defaultOrigin.Close)

	apiOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Origin", "api")
		_, _ = io.WriteString(w, "hello from api origin")
	}))
	t.Cleanup(apiOrigin.Close)

	metrics := telemetry.NewMetrics()
	logger := telemetry.NewLogger("json", io.Discard)
	eng := engine.New(fixedClock{now: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)}, nil)

	proxyHandler, err := proxy.New(eng, mustIdentity(t, config.Default().Identity), metrics, logger, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New failed: %v", err)
	}
	err = proxyHandler.Reload(engine.RuntimeSnapshot{
		Routes: []engine.Route{
			{Name: "api", Hosts: []string{"*"}, Paths: []string{"/api/*"}, Upstream: apiOrigin.URL},
			{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: defaultOrigin.URL},
		},
	})
	if err != nil {
		t.Fatalf("proxy.Reload failed: %v", err)
	}

	adminHandler := admin.New(metrics)
	proxySrv := httptest.NewServer(proxyHandler)
	t.Cleanup(proxySrv.Close)
	adminSrv := httptest.NewServer(adminHandler)
	t.Cleanup(adminSrv.Close)

	return slice1Harness{proxyURL: proxySrv.URL, adminURL: adminSrv.URL, adminHandler: adminHandler}
}

func TestSlice1WalkingSkeleton(t *testing.T) {
	h := newSlice1Harness(t)

	t.Run("clean GET passes through proxy preserving Host and forwarding the trusted-proxy client", func(t *testing.T) {
		// The default identity trusts loopback, so this loopback client's X-Forwarded-For is the client
		// Aegis scores, and the origin is told the same client.
		verifyProxyPassthrough(t, h.proxyURL, "203.0.113.99")
	})

	t.Run("healthz, readyz, and metrics on admin server", func(t *testing.T) {
		mustGet(t, h.proxyURL+"/metrics-probe", http.StatusOK)
		mustGet(t, h.adminURL+"/healthz", http.StatusOK)
		mustGet(t, h.adminURL+"/readyz", http.StatusOK)
		body, _ := mustGet(t, h.adminURL+"/metrics", http.StatusOK)
		if !strings.Contains(body, `aegis_requests_total{action="allow",route="default",status_class="2xx"}`) {
			t.Fatalf("expected request counter in /metrics:\n%s", body)
		}
		if !strings.Contains(body, "aegis_ready 1") {
			t.Fatalf("expected aegis_ready 1 in /metrics:\n%s", body)
		}
	})

	t.Run("readyz flips to 503 on shutdown while healthz stays 200", func(t *testing.T) {
		h.adminHandler.SetReady(false)
		mustGet(t, h.adminURL+"/readyz", http.StatusServiceUnavailable)
		mustGet(t, h.adminURL+"/healthz", http.StatusOK)
		body, _ := mustGet(t, h.adminURL+"/metrics", http.StatusOK)
		if !strings.Contains(body, "aegis_ready 0") {
			t.Fatalf("expected aegis_ready 0 in /metrics:\n%s", body)
		}
	})
}

func verifyProxyPassthrough(t *testing.T, proxyURL, wantXFF string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, proxyURL+"/hello", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "app.example.test"
	req.Header.Set("X-Forwarded-For", "203.0.113.99")

	body, hdr := mustDo(t, req, http.StatusOK)
	if body != "hello from default origin" || hdr.Get("X-Origin-Path") != "/hello" {
		t.Fatalf("unexpected default response: body=%q path=%q", body, hdr.Get("X-Origin-Path"))
	}
	if got := hdr.Get("X-Origin-Host"); got != "app.example.test" {
		t.Fatalf("origin saw Host %q, want %q", got, "app.example.test")
	}
	if got := hdr.Get("X-Origin-XFF"); got != wantXFF {
		t.Fatalf("origin saw X-Forwarded-For %q, want %q", got, wantXFF)
	}

	apiBody, apiHdr := mustGet(t, proxyURL+"/api/items", http.StatusOK)
	if apiBody != "hello from api origin" || apiHdr.Get("X-Origin") != "api" {
		t.Fatalf("unexpected api response: body=%q origin=%q", apiBody, apiHdr.Get("X-Origin"))
	}
}

func mustGet(t *testing.T, url string, want int) (string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		t.Fatalf("new request %s: %v", url, err)
	}
	return mustDo(t, req, want)
}

func mustDo(t *testing.T, req *http.Request, want int) (string, http.Header) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s failed: %v", req.URL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != want {
		t.Fatalf("GET %s: got status %d, want %d", req.URL, resp.StatusCode, want)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", req.URL, err)
	}
	return string(body), resp.Header
}

// TestSpoofedXFFFromUntrustedPeerIsStripped checks that a peer outside identity.trusted_proxies cannot
// name a client to the origin: the origin sees the connecting address.
func TestSpoofedXFFFromUntrustedPeerIsStripped(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin-XFF", r.Header.Get("X-Forwarded-For"))
		w.Header().Set("X-Origin-Real-IP", r.Header.Get("X-Real-IP"))
	}))
	t.Cleanup(origin.Close)
	idCfg := config.Default().Identity
	idCfg.TrustedProxies = config.StringList{"192.0.2.0/24"}
	px, err := proxy.New(engine.New(nil, nil), mustIdentity(t, idCfg), telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := px.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "default", Paths: []string{"/*"}, Upstream: origin.URL}}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	srv := httptest.NewServer(px)
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.99")
	req.Header.Set("X-Real-IP", "203.0.113.99")
	_, hdr := mustDo(t, req, http.StatusOK)
	if got := hdr.Get("X-Origin-XFF"); got != "127.0.0.1" {
		t.Fatalf("origin saw X-Forwarded-For %q, want %q", got, "127.0.0.1")
	}
	if got := hdr.Get("X-Origin-Real-IP"); got != "127.0.0.1" {
		t.Fatalf("origin saw X-Real-IP %q, want %q", got, "127.0.0.1")
	}
}
