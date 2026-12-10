package acceptance_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const slice4bYAMLTemplate = `
version: 1
server:
  proxy:
    routes:
      - name: trial
        paths: ["/trial/*"]
        upstream: %s
        profile: trial
      - name: acme
        paths: ["/.well-known/*"]
        upstream: %s
      - name: web
        hosts: ["*"]
        paths: ["/*"]
        upstream: %s
        profile: web
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
challenge:
  token: {signing_keys_file: KEYS}
feeds:
  - {name: ops-safe, type: inline, kind: safelist, cidrs: ["203.0.113.42/32"]}
  - {name: local-block, type: inline, kind: blocklist, cidrs: ["198.51.100.0/24"]}
  - {name: cloud-dc, type: inline, kind: datacenter, cidrs: ["192.0.2.0/24"]}
policies:
  profiles:
    web:
      rules:
        - id: block-admin
          paths: ["/admin/*"]
          action: deny
        - id: flaky-header
          paths: ["/flaky"]
          cel: 'headers["X-Missing"] == "yes"'
          action: deny
        - id: dc-scripted
          tags: ["feed:datacenter", "!feed:blocklist"]
          methods: ["get", "POST"]
          cel: 'regex(req.ua, "^curl/") && in_cidr(req.ip, "192.0.2.0/24")'
          weight: 30
        - id: api-deny-admin
          paths: ["/api/admin/*"]
          action: deny
        - id: api-skip
          paths: ["/api/*"]
          action: skip_challenge
        - id: api-deny-delete
          paths: ["/api/*"]
          methods: ["DELETE"]
          action: deny
        - id: risky-login
          cel: 'score >= 40 && path_match(req.path, "/login/*")'
          action: deny
    trial:
      enforcement: shadow
      rules:
        - id: trial-deny
          paths: ["/trial/*"]
          action: deny
`

type policyStack struct {
	srv     *httptest.Server
	eng     *engine.Engine
	pol     *policy.Evaluator
	metrics *telemetry.Metrics
	logs    *bytes.Buffer
}

func newPolicyStack(t *testing.T, yamlTemplate string) policyStack {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	yml := strings.NewReplacer("%s", origin.URL, "KEYS", strconv.Quote(writeTestKeys(t))).Replace(yamlTemplate)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	t.Cleanup(func() { _ = ext.Close() })
	eng := engine.New(nil, pol, feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	logs := &bytes.Buffer{}
	metrics := telemetry.NewMetrics()
	opts := proxy.Options{Challenger: newTestChallenger(t, cfg, metrics)}
	h, err := proxy.New(eng, ext, metrics, telemetry.NewLogger("json", logs), opts)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return policyStack{srv: srv, eng: eng, pol: pol, metrics: metrics, logs: logs}
}

func (s policyStack) status(t *testing.T, ip, method, path, ua string) int {
	t.Helper()
	req, err := http.NewRequest(method, s.srv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("User-Agent", ua)
	resp, err := s.srv.Client().Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s from %s): %v", method, path, ip, err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestSlice4b_PolicyEngineCELAndDefaultProfile(t *testing.T) {
	s := newPolicyStack(t, slice4bYAMLTemplate)
	const browser, curl = "Mozilla/5.0", "curl/8.5.0"
	const clean, safe, dc, blocked = "198.18.0.10", "203.0.113.42", "192.0.2.7", "198.51.100.9"

	cases := []struct {
		name, ip, method, path, ua string
		want                       int
	}{
		{"clean traffic passes with zero friction", clean, "GET", "/", browser, http.StatusOK},
		{"deny rule blocks clean IP", clean, "GET", "/admin/panel", browser, http.StatusForbidden},
		{"safelisted IP bypasses deny rule", safe, "GET", "/admin/panel", browser, http.StatusOK},
		{"blocklist still denies before policy", blocked, "GET", "/", browser, http.StatusForbidden},
		{"datacenter CEL weight reaches pow tier (non-browser gets 429 JSON)", dc, "GET", "/", curl, http.StatusTooManyRequests},
		{"later CEL rule observes accumulated score", dc, "GET", "/login/form", curl, http.StatusForbidden},
		{"accumulated score below threshold leaves login alone", dc, "GET", "/login/form", browser, http.StatusOK},
		{"skip_challenge bypasses pow tier", dc, "GET", "/api/items", curl, http.StatusOK},
		{"skip_challenge still honors later deny rule", dc, "DELETE", "/api/items", curl, http.StatusForbidden},
		{"deny rule before skip_challenge still denies", clean, "GET", "/api/admin/keys", browser, http.StatusForbidden},
		{"skip_challenge never bypasses blocklist", blocked, "GET", "/api/items", browser, http.StatusForbidden},
		{"shadow profile returns 200 for would-be deny", clean, "GET", "/trial/x", browser, http.StatusOK},
		{"CEL runtime error fails open", clean, "GET", "/flaky", browser, http.StatusOK},
		{"built-in default profile allows ACME from datacenter", dc, "GET", "/.well-known/acme-challenge/tok", curl, http.StatusOK},
	}
	for _, tc := range cases {
		if got := s.status(t, tc.ip, tc.method, tc.path, tc.ua); got != tc.want {
			t.Errorf("%s: %s %s from %s = %d, want %d", tc.name, tc.method, tc.path, tc.ip, got, tc.want)
		}
	}

	// Datacenter (+15) + CEL weight (+30) = 45 maps to PoW; skip_challenge collapses it to allow.
	assertMetricsContain(t, s.metrics,
		`aegis_decisions_total{action="pow",mode="enforce",route="web"} 1`,
		`aegis_decisions_total{action="deny",mode="shadow",route="trial"} 1`,
		`aegis_decisions_total{action="deny",mode="enforce",route="web"} 6`,
		`aegis_requests_total{action="deny",route="trial",status_class="2xx"} 1`,
		`aegis_requests_total{action="pow",route="web",status_class="4xx"} 1`,
		`aegis_policy_errors_total 1`,
	)
	logs := s.logs.String()
	for _, want := range []string{`"msg":"shadow decision"`, `"reason":"policy:trial-deny"`, `"rule":"flaky-header"`, "no such key"} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs missing %q:\n%s", want, logs)
		}
	}

	// Built-in default profile allows ACME via its own rule, independent of score.
	acme := s.eng.Evaluate(context.Background(), engine.RequestMeta{Path: "/.well-known/acme-challenge/tok"})
	if acme.Action != engine.ActionAllow || !strings.HasPrefix(acme.Reason, "policy:") {
		t.Fatalf("built-in ACME decision = %+v, want policy allow", acme)
	}
}

func TestSlice4b_InvalidCELFailsStartupAndRejectsReload(t *testing.T) {
	s := newPolicyStack(t, slice4bYAMLTemplate)
	bad := []string{
		`req.pth == "/"`,            // unknown variable
		`req.path`,                  // non-bool result
		`regex(req.ua, "([a-z")`,    // malformed literal regex
		`in_cidr(req.ip, "nope")`,   // malformed literal CIDR
		`path_match(req.path, "[")`, // malformed literal glob
	}
	for _, expr := range bad {
		cfg := config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{
			"web": {Rules: []config.RuleConfig{{ID: "bad", CEL: expr, Action: "allow"}}},
		}}
		if _, err := policy.New(cfg); err == nil {
			t.Errorf("policy.New(%q) succeeded, want startup failure", expr)
		}
		if _, err := s.pol.PrepareReload(cfg); err == nil {
			t.Errorf("PrepareReload(%q) succeeded, want rejection", expr)
		}
	}
	if got := s.status(t, "198.18.0.10", "GET", "/admin/panel", "Mozilla/5.0"); got != http.StatusForbidden {
		t.Fatalf("rejected reload disturbed active policy: status = %d, want 403", got)
	}
}
