package acceptance_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestSlice7a_ControlAPIDecisionLifecycleAndIsolation(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	const bearer = "aegis_adm_0123456789abcdef0123456789abcdef"
	t.Setenv("AEGIS_SLICE7_TOKEN", bearer)
	cfgYAML := "version: 1\nserver:\n  admin:\n    writable: true\n    token_env: \"AEGIS_SLICE7_TOKEN\"\n  proxy:\n    routes:\n      - name: default\n        hosts: [\"*\"]\n        paths: [\"/app\"]\n        upstream: \"" + origin.URL + "\"\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
	cfg, err := config.Decode(strings.NewReader(cfgYAML))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	st, err := bbolt.Open(t.TempDir()+"/aegis.db", engine.SystemClock{}, nil)
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	defer func() { _ = st.Close() }()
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

	eng := engine.New(engine.SystemClock{}, pol, store.NewDecisionProvider(st), feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	metrics := telemetry.NewMetrics()
	px, err := proxy.New(eng, ext, metrics, nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := px.Reload(snap); err != nil {
		t.Fatalf("px.Reload: %v", err)
	}
	adm := admin.New(metrics, admin.Options{Store: st, Config: cfg, BearerDigests: digests})

	publicSrv := httptest.NewServer(px)
	defer publicSrv.Close()
	adminSrv := httptest.NewServer(adm)
	defer adminSrv.Close()

	// 1. /api/v1/* returns 404 on public listener; unauth POST fails with 401 on admin listener.
	doHTTP(t, http.MethodGet, publicSrv.URL+"/api/v1/capabilities", "", "", "", http.StatusNotFound)
	doHTTP(t, http.MethodPost, adminSrv.URL+"/api/v1/decisions", "", "", `{"scope":"ip","key":"203.0.113.77","action":"deny"}`, http.StatusUnauthorized)

	// 2. Live ban via POST /api/v1/decisions immediately blocks IP on public proxy, DELETE unblocks.
	doHTTP(t, http.MethodGet, publicSrv.URL+"/app", "", "203.0.113.77", "", http.StatusOK)
	doHTTP(t, http.MethodPost, adminSrv.URL+"/api/v1/decisions", bearer, "", `{"scope":"ip","key":"203.0.113.77","action":"deny","reason":"manual-api"}`, http.StatusCreated)
	doHTTP(t, http.MethodGet, publicSrv.URL+"/app", "", "203.0.113.77", "", http.StatusForbidden)

	cfgBody := doHTTP(t, http.MethodGet, adminSrv.URL+"/api/v1/config", bearer, "", "", http.StatusOK)
	if strings.Contains(cfgBody, bearer) || strings.Contains(cfgBody, "AEGIS_SLICE7_TOKEN") {
		t.Fatalf("GET /api/v1/config leaked secret:\n%s", cfgBody)
	}
	doHTTP(t, http.MethodDelete, adminSrv.URL+"/api/v1/decisions?scope=ip&key=203.0.113.77", bearer, "", "", http.StatusNoContent)
	doHTTP(t, http.MethodGet, publicSrv.URL+"/app", "", "203.0.113.77", "", http.StatusOK)
}

func doHTTP(t *testing.T, method, url, bearer, xff, body string, want int) string {
	t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	if resp.StatusCode != want {
		t.Fatalf("%s %s status = %d (%s), want %d", method, url, resp.StatusCode, buf.String(), want)
	}
	return buf.String()
}
