package acceptance_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type flakySignalProvider struct{ target netip.Addr }

func (flakySignalProvider) Name() string { return "flaky" }
func (p flakySignalProvider) Evaluate(_ context.Context, snap *engine.EvalSnapshot) (engine.SignalResult, error) {
	if snap.Meta.ClientIP == p.target {
		return engine.SignalResult{}, errors.New("upstream signal timeout")
	}
	return engine.SignalResult{}, nil
}

func sendProxyReq(t *testing.T, srv *httptest.Server, ip string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/hello", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do(%s): %v", ip, err)
	}
	return resp
}

const slice4a1YAMLTemplate = `
version: 1
server:
  proxy:
    routes:
      - name: all
        hosts: ["*"]
        paths: ["/*"]
        upstream: %s
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
scoring:
  thresholds:
    metarefresh: 20
    pow: 40
    deny: 150
feeds:
  - name: ops-safe
    type: inline
    kind: safelist
    cidrs: ["203.0.113.42/32"]
  - name: local-block
    type: inline
    kind: blocklist
    cidrs: ["203.0.113.0/24", "2001:db8:bad::/48", "198.51.100.77"]
  - name: cloud-dc
    type: inline
    kind: datacenter
    cidrs: ["192.0.2.0/24"]
`

func TestSlice4a1_InlineFeedsEnforceShadowAndFailOpen(t *testing.T) {
	var originHits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		originHits.Add(1)
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	cfg, err := config.Decode(strings.NewReader(strings.ReplaceAll(slice4a1YAMLTemplate, "%s", origin.URL)))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	defer func() { _ = ext.Close() }()

	flakyIP := netip.MustParseAddr("198.18.0.5")
	eng := engine.New(nil, nil, flakySignalProvider{target: flakyIP}, feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}

	var logBuf bytes.Buffer
	metrics := telemetry.NewMetrics()
	h, err := proxy.New(eng, ext, metrics, telemetry.NewLogger("json", &logBuf), proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	// Blocklist short-circuits to 403 even with deny=150; safelist overrides blocklist; flaky provider fails open.
	assertProxyStatus(t, srv, "203.0.113.99", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "2001:db8:bad::1", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "198.51.100.77", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "203.0.113.42", http.StatusOK, false)
	assertProxyStatus(t, srv, flakyIP.String(), http.StatusOK, false)

	// Shadow mode allows blocklisted IP through while logging shadow decision and recording action="deny".
	snap.Enforcement = engine.ModeShadow
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload shadow: %v", err)
	}
	assertProxyStatus(t, srv, "203.0.113.99", http.StatusOK, false)
	if originHits.Load() != 3 || !strings.Contains(logBuf.String(), "shadow decision") {
		t.Fatalf("originHits=%d shadowLog=%q", originHits.Load(), logBuf.String())
	}

	dcDec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("192.0.2.7")})
	if dcDec.Action != engine.ActionAllow || dcDec.Score != 15 || !slices.Contains(dcDec.Audit[0].Tags, "feed:datacenter") {
		t.Fatalf("datacenter decision = %+v", dcDec)
	}

	assertMetricsContain(t, metrics,
		`aegis_requests_total{action="deny",route="all",status_class="4xx"} 3`,
		`aegis_requests_total{action="deny",route="all",status_class="2xx"} 1`,
		`aegis_provider_errors_total{provider="flaky"} 1`,
	)
}

func assertProxyStatus(t *testing.T, srv *httptest.Server, ip string, want int, wantNoStore bool) {
	t.Helper()
	resp := sendProxyReq(t, srv, ip)
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("IP %s status = %d, want %d", ip, resp.StatusCode, want)
	}
	if wantNoStore && resp.Header.Get("Cache-Control") != "no-store, private" {
		t.Fatalf("IP %s Cache-Control = %q, want no-store, private", ip, resp.Header.Get("Cache-Control"))
	}
}

func assertMetricsContain(t *testing.T, m *telemetry.Metrics, wants ...string) {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := rec.Body.String()
	for _, want := range wants {
		if !strings.Contains(body, want) {
			t.Fatalf("missing metric %q in:\n%s", want, body)
		}
	}
}

func TestSlice4a2_FileFeedsAndAtomicReload(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	dir := t.TempDir()
	blockFile := filepath.Join(dir, "blocklist.txt")
	initial := "\xef\xbb\xbf# Scanner blocklist\n\n203.0.113.0/24 # v4\n2001:db8:bad::/48 ; v6\n198.51.100.77\n"
	if err := os.WriteFile(blockFile, []byte(initial), 0o600); err != nil {
		t.Fatalf("write blocklist: %v", err)
	}

	cfgYAML := "version: 1\nserver:\n  proxy:\n    routes:\n      - name: all\n        hosts: [\"*\"]\n        paths: [\"/*\"]\n        upstream: " + origin.URL + "\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\n  client_ip_headers: [\"X-Real-IP\"]\nfeeds:\n  - name: ops-safe\n    type: inline\n    kind: safelist\n    cidrs: [\"203.0.113.42\"]\n  - name: file-block\n    type: file\n    kind: blocklist\n    path: " + blockFile + "\n"
	cfg, err := config.Decode(strings.NewReader(cfgYAML))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	store, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	defer func() { _ = ext.Close() }()

	eng := engine.New(nil, nil, store)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, ext, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	defer srv.Close()

	assertProxyStatus(t, srv, "203.0.113.99", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "2001:db8:bad::1", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "198.51.100.77", http.StatusForbidden, true)
	assertProxyStatus(t, srv, "203.0.113.42", http.StatusOK, false)

	// Corrupt/broad file reload must fail closed and preserve active blocklist.
	if err := os.WriteFile(blockFile, []byte("0.0.0.0/0\n"), 0o600); err != nil {
		t.Fatalf("write bad blocklist: %v", err)
	}
	if _, err := store.PrepareReload(cfg.Feeds); err == nil {
		t.Fatal("expected broad-prefix file reload to fail")
	}
	assertProxyStatus(t, srv, "203.0.113.99", http.StatusForbidden, true)

	// Valid file reload swaps atomically.
	if err := os.WriteFile(blockFile, []byte("192.0.2.0/24\n"), 0o600); err != nil {
		t.Fatalf("write updated blocklist: %v", err)
	}
	commit, err := store.PrepareReload(cfg.Feeds)
	if err != nil {
		t.Fatalf("PrepareReload updated: %v", err)
	}
	commit()
	assertProxyStatus(t, srv, "203.0.113.99", http.StatusOK, false)
	assertProxyStatus(t, srv, "192.0.2.9", http.StatusForbidden, true)
}
