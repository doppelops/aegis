package acceptance_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/forwardauth"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const slice6bForwardAuthYAML = `version: 1
server:
  mode: forward-auth
  forward_auth:
    auth_path: "/_aegis/auth"
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
feeds:
  - {name: safe, type: inline, kind: safelist, cidrs: ["203.0.113.42/32"]}
  - {name: block, type: inline, kind: blocklist, cidrs: ["198.51.100.0/24"]}
  - {name: dc, type: inline, kind: datacenter, cidrs: ["192.0.2.0/24"]}
policies:
  profiles:
    default:
      rules:
        - id: dc-curl-pow
          tags: ["feed:datacenter"]
          cel: 'req.ua.startsWith("curl/")'
          weight: 30
        - id: deny-admin-slash
          paths: ["/admin/", "/admin/*"]
          action: deny
`

func TestSlice6b_ForwardAuthTrustedAllowChallengeDenyAndBBolt(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader(slice6bForwardAuthYAML))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	st, err := bbolt.Open(filepath.Join(t.TempDir(), "aegis.db"), engine.SystemClock{}, nil)
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
	if err := st.PutDecision(context.Background(), engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "203.0.113.42", Action: engine.ActionDeny, Reason: "manual-ban",
	}); err != nil {
		t.Fatalf("PutDecision: %v", err)
	}

	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	defer func() { _ = ext.Close() }()

	// Production pipeline order: StateStore manual deny ahead of feeds.
	eng := engine.New(engine.SystemClock{}, pol, store.NewDecisionProvider(st), feedStore)
	if err := eng.Reload(cfg.ToRuntimeSnapshot()); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := forwardauth.New(eng, ext, telemetry.NewMetrics(), nil, forwardauth.Options{AuthPath: cfg.Server.ForwardAuth.AuthPath})
	if err != nil {
		t.Fatalf("forwardauth.New: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	cases := []struct {
		name, ip, uri, ua string
		want              int
		action            string
	}{
		{"clean allowed", "198.18.0.1", "/app", "Mozilla/5.0", http.StatusOK, ""},
		{"datacenter curl challenged with 401", "192.0.2.9", "/app", "curl/8.5", http.StatusUnauthorized, "pow"},
		{"blocklist denied with 403", "198.51.100.9", "/app", "Mozilla/5.0", http.StatusForbidden, "deny"},
		{"bbolt manual deny overrides safelist", "203.0.113.42", "/app", "Mozilla/5.0", http.StatusForbidden, "deny"},
		{"trailing slash preserved for policy rule", "198.18.0.1", "/admin/", "Mozilla/5.0", http.StatusForbidden, "deny"},
		{"policy deny on X-Forwarded-Uri", "198.18.0.1", "/admin/keys?foo=1", "Mozilla/5.0", http.StatusForbidden, "deny"},
		{"smuggled X-Forwarded-Uri rejected", "198.18.0.1", "/admin/../ok", "Mozilla/5.0", http.StatusBadRequest, ""},
		{"missing X-Forwarded-Uri fails closed", "198.18.0.1", "", "Mozilla/5.0", http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		assertForwardAuthProbe(t, srv, tc.name, tc.ip, tc.uri, tc.ua, tc.want, tc.action)
	}

	// Untrusted peer (not in trusted_proxies) must be rejected fail-closed with 403.
	untrustedExt := mustIdentity(t, config.IdentityConfig{TrustedProxies: config.StringList{"10.0.0.1/32"}, IPv4PrefixBits: 24, IPv6PrefixBits: 56})
	defer func() { _ = untrustedExt.Close() }()
	uh, err := forwardauth.New(eng, untrustedExt, telemetry.NewMetrics(), nil, forwardauth.Options{AuthPath: "/_aegis/auth"})
	if err != nil {
		t.Fatalf("forwardauth.New untrusted: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/_aegis/auth", nil)
	req.RemoteAddr = "198.51.100.55:44444"
	req.Header.Set("X-Forwarded-Uri", "/app")
	uh.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer forward-auth status = %d, want 403", rec.Code)
	}
}

func assertForwardAuthProbe(t *testing.T, srv *httptest.Server, name, ip, uri, ua string, want int, action string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/_aegis/auth", nil)
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	if uri != "" {
		req.Header.Set("X-Forwarded-Uri", uri)
	}
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("User-Agent", ua)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("%s: Do: %v", name, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Errorf("%s: status = %d, want %d", name, resp.StatusCode, want)
	}
	if cc := resp.Header.Get("Cache-Control"); cc != "no-store, private" {
		t.Errorf("%s: Cache-Control = %q, want no-store, private", name, cc)
	}
	if action != "" && resp.Header.Get("X-Aegis-Action") != action {
		t.Errorf("%s: X-Aegis-Action = %q, want %q", name, resp.Header.Get("X-Aegis-Action"), action)
	}
}
