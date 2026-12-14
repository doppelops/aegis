package acceptance_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// pacer stands in for a plugin that runs after an allow and asks clients to come back later: it
// denies by path, with the wait the path names.
type pacer struct{ sawAllowed atomic.Int32 }

func (*pacer) Name() string        { return "pacer" }
func (*pacer) RunAfterAllow() bool { return true }
func (p *pacer) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Allowed {
		p.sawAllowed.Add(1)
	}
	wait, ok := map[string]time.Duration{
		"/slow": 1500 * time.Millisecond, "/forbid": 0, "/long": 3 * time.Hour, "/mcp/slow": 2 * time.Second,
	}[snap.Meta.Path]
	if !ok {
		return engine.SignalResult{}, nil
	}
	return engine.SignalResult{Tags: []string{"pacer:hit"}, ShortCircuit: engine.ActionDeny, RetryAfter: wait, Reason: "pacer"}, nil
}

// lateProvider must never run once a request was allowed: it does not opt in to post-allow runs.
type lateProvider struct{ ranAllowed atomic.Int32 }

func (*lateProvider) Name() string { return "late" }
func (p *lateProvider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Allowed {
		p.ranAllowed.Add(1)
	}
	return engine.SignalResult{}, nil
}

const retryAfterYAML = `
version: 1
server:
  proxy:
    routes:
      - {name: tools, hosts: ["*"], paths: ["/mcp/*"], upstream: %s, protocol: mcp}
      - {name: all, hosts: ["*"], paths: ["/*"], upstream: %s}
  forward_auth:
    auth_path: "/_aegis/auth"
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
feeds:
  - {name: safe, type: inline, kind: safelist, cidrs: ["203.0.113.42/32"]}
  - {name: block, type: inline, kind: blocklist, cidrs: ["198.51.100.0/24"]}
`

func newRetryAfterEngine(t *testing.T, upstream string) (*engine.Engine, config.Config, *pacer, *lateProvider) {
	t.Helper()
	cfg, err := config.Decode(strings.NewReader(strings.ReplaceAll(retryAfterYAML, "%s", upstream)))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pc, late := &pacer{}, &lateProvider{}
	eng := engine.New(nil, nil, feedStore, late, pc)
	if err := eng.Reload(cfg.ToRuntimeSnapshot()); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	return eng, cfg, pc, late
}

func TestSlice4_DenyWithRetryAfterAnswers429AndRunsAfterAllow(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer origin.Close()
	eng, cfg, pc, late := newRetryAfterEngine(t, origin.URL)
	ext := mustIdentity(t, cfg.Identity)
	defer func() { _ = ext.Close() }()
	metrics := telemetry.NewMetrics()
	h, err := proxy.New(eng, ext, metrics, nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(cfg.ToRuntimeSnapshot()); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	const safe, blocked, clean = "203.0.113.42", "198.51.100.9", "198.18.0.1"
	cases := []struct {
		name, ip, path string
		want           int
		retryAfter     string
	}{
		{"safelisted and not paced", safe, "/hello", http.StatusOK, ""},
		{"safelisted but paced after the allow", safe, "/slow", http.StatusTooManyRequests, "2"},
		{"a deny with no wait keeps 403", safe, "/forbid", http.StatusForbidden, ""},
		{"the wait is capped at an hour", safe, "/long", http.StatusTooManyRequests, "3600"},
		{"a blocklist deny wins and is not paced", blocked, "/slow", http.StatusForbidden, ""},
		{"paced in the normal flow too", clean, "/slow", http.StatusTooManyRequests, "2"},
		{"agent route answers 429 with the wait", safe, "/mcp/slow", http.StatusTooManyRequests, "2"},
		{"agent route block keeps 403", blocked, "/mcp/slow", http.StatusForbidden, ""},
	}
	for _, tc := range cases {
		resp := sendProxyPath(t, srv, tc.ip, tc.path)
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want || resp.Header.Get("Retry-After") != tc.retryAfter {
			t.Errorf("%s: status %d Retry-After %q, want %d %q", tc.name, resp.StatusCode, resp.Header.Get("Retry-After"), tc.want, tc.retryAfter)
		}
		if tc.want != http.StatusOK && resp.Header.Get("Cache-Control") != "no-store, private" {
			t.Errorf("%s: Cache-Control = %q", tc.name, resp.Header.Get("Cache-Control"))
		}
	}
	if pc.sawAllowed.Load() != 5 || late.ranAllowed.Load() != 0 {
		t.Errorf("pacer saw %d allowed requests (want 5), late provider ran %d times after an allow (want 0)", pc.sawAllowed.Load(), late.ranAllowed.Load())
	}
	assertMetricsContain(t, metrics, `aegis_requests_total{action="deny",route="all",status_class="4xx"} 5`)

	shadow := cfg.ToRuntimeSnapshot()
	shadow.Enforcement = engine.ModeShadow
	if err := eng.Reload(shadow); err != nil {
		t.Fatalf("eng.Reload shadow: %v", err)
	}
	resp := sendProxyPath(t, srv, safe, "/slow")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Retry-After") != "" {
		t.Errorf("shadow: status %d Retry-After %q, want 200 and none", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}

func TestSlice4_ForwardAuthDenyWithRetryAfterAnswers429(t *testing.T) {
	eng, cfg, _, _ := newRetryAfterEngine(t, "http://127.0.0.1:1")
	ext := mustIdentity(t, cfg.Identity)
	defer func() { _ = ext.Close() }()
	h, err := forwardauth.New(eng, ext, telemetry.NewMetrics(), nil, forwardauth.Options{AuthPath: cfg.Server.ForwardAuth.AuthPath})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()
	for _, tc := range []struct {
		ip, uri    string
		want       int
		retryAfter string
	}{
		{"203.0.113.42", "/slow", http.StatusTooManyRequests, "2"},
		{"203.0.113.42", "/forbid", http.StatusForbidden, ""},
		{"203.0.113.42", "/hello", http.StatusOK, ""},
		{"198.51.100.9", "/slow", http.StatusForbidden, ""},
	} {
		assertForwardAuthProbe(t, srv, tc.uri, tc.ip, tc.uri, "Mozilla/5.0", tc.want, map[bool]string{true: "deny"}[tc.want != http.StatusOK])
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/_aegis/auth", nil)
		req.Header.Set("X-Real-IP", tc.ip)
		req.Header.Set("X-Forwarded-Host", "app.example.com")
		req.Header.Set("X-Forwarded-Uri", tc.uri)
		req.Header.Set("X-Forwarded-Method", http.MethodGet)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Retry-After"); got != tc.retryAfter {
			t.Errorf("%s %s: Retry-After %q, want %q", tc.ip, tc.uri, got, tc.retryAfter)
		}
	}
}

func sendProxyPath(t *testing.T, srv *httptest.Server, ip, path string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", ip, path, err)
	}
	return resp
}
