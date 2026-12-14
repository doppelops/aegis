package admin_test

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	testTokA = "aegis_adm_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testTokB = "aegis_adm_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

type fixedClock struct{ now time.Time }

func (c fixedClock) Now() time.Time { return c.now }

type mapStore struct {
	items map[string]engine.StoredDecision
}

func newMapStore() *mapStore { return &mapStore{items: make(map[string]engine.StoredDecision)} }

func (m *mapStore) GetDecision(_ context.Context, s engine.Scope, k string) (engine.StoredDecision, bool, error) {
	d, ok := m.items[string(s)+":"+k]
	return d, ok, nil
}

func (m *mapStore) PutDecision(_ context.Context, d engine.StoredDecision) error {
	m.items[string(d.Scope)+":"+d.Key] = d
	return nil
}

func (m *mapStore) DeleteDecision(_ context.Context, s engine.Scope, k string) error {
	delete(m.items, string(s)+":"+k)
	return nil
}

func (m *mapStore) ListDecisions(_ context.Context) ([]engine.StoredDecision, error) {
	out := make([]engine.StoredDecision, 0, len(m.items))
	for _, d := range m.items {
		out = append(out, d)
	}
	return out, nil
}

func (*mapStore) Close() error { return nil }

func TestLoadBearerTokensAndMinimumStrength(t *testing.T) {
	dir := t.TempDir()
	tokPath := filepath.Join(dir, "tokens.txt")
	if err := os.WriteFile(tokPath, []byte(testTokA+"\n\n"+testTokB+"\n"), 0o600); err != nil {
		t.Fatalf("write tokens: %v", err)
	}
	digests, err := admin.LoadBearerTokens("", tokPath)
	if err != nil || len(digests) != 2 {
		t.Fatalf("LoadBearerTokens = (%d digests, %v), want 2", len(digests), err)
	}
	shortPath := filepath.Join(dir, "short.txt")
	if err := os.WriteFile(shortPath, []byte("changeme-short-secret\n"), 0o600); err != nil {
		t.Fatalf("write short: %v", err)
	}
	if _, err := admin.LoadBearerTokens("", shortPath); err == nil || strings.Contains(err.Error(), "changeme") {
		t.Fatalf("LoadBearerTokens short = %v, want rejection without echoing token", err)
	}
	if _, err := admin.LoadBearerTokens("AEGIS_MISSING_TEST_TOKEN", ""); err == nil {
		t.Fatal("expected error for unset token_env")
	}
}

func TestControlAPIAuthHostCORSAndConfigJSON(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	cfg.Server.Admin.TokenEnv = "AEGIS_ADMIN_TOKEN"
	cfg.Server.Admin.CORSAllowedOrigins = config.StringList{"https://console.example.com"}
	cfg.Identity.TrustedSecretEnv = "ORIGIN_SECRET"
	cfg.Challenge.Token.SigningKeysFile = "/etc/aegis/keys.json"
	cfg.Server.TLS.KeyFile = "/etc/aegis/tls.key"

	t.Setenv("AEGIS_ADMIN_TOKEN", testTokA)
	digests, err := admin.LoadBearerTokens("AEGIS_ADMIN_TOKEN", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Store: newMapStore(), Clock: fixedClock{now: time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)},
		Config: cfg, BearerDigests: digests, Version: "v0.13.0", Commit: "abc1234",
	})

	// DNS rebinding Host rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "http://evil.com/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("DNS rebinding status = %d, want 403", rec.Code)
	}

	// Unauthenticated request rejected with 401 + WWW-Authenticate.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/decisions", strings.NewReader(`{}`)))
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("unauth status=%d hdr=%q, want 401 Bearer", rec.Code, rec.Header().Get("WWW-Authenticate"))
	}

	// Status returns version and commit when configured.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"version":"v0.13.0"`) || !strings.Contains(rec.Body.String(), `"commit":"abc1234"`) {
		t.Fatalf("status version: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// Disallowed CORS origin gets no ACAO header; allowed origin gets ACAO on preflight.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/capabilities", nil)
	req.Header.Set("Authorization", "bearer "+testTokA) // case-insensitive scheme
	req.Header.Set("Origin", "https://evil.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("disallowed CORS: status=%d acao=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"))
	}
	req = httptest.NewRequest(http.MethodOptions, "http://127.0.0.1:9090/api/v1/decisions", nil)
	req.Header.Set("Origin", "https://console.example.com")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" || !strings.Contains(rec.Header().Get("Access-Control-Allow-Methods"), "PUT") {
		t.Fatalf("allowed CORS preflight: status=%d acao=%q acam=%q", rec.Code, rec.Header().Get("Access-Control-Allow-Origin"), rec.Header().Get("Access-Control-Allow-Methods"))
	}
}

func TestControlAPIConfigRedactionJSON(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.TokenEnv = "AEGIS_ADMIN_TOKEN"
	cfg.Identity.TrustedSecretEnv = "ORIGIN_SECRET"
	cfg.Challenge.Token.SigningKeysFile = "/etc/aegis/keys.json"
	cfg.Server.TLS.KeyFile = "/etc/aegis/tls.key"
	cfg.Cloudflare.APITokenEnv = "CLOUDFLARE_API_TOKEN_ENV"
	cfg.Cloudflare.APITokenFile = "/etc/aegis/cloudflare.token"
	cfg.Alerts = config.AlertsConfig{
		Enabled: true,
		Webhooks: []config.WebhookAlertConfig{
			{Name: "slack", URLEnv: "SLACK_WEBHOOK_URL"},
			{Name: "discord", URL: "https://discord.com/api/webhooks/1/topsecret"},
			{Name: "local", URLFile: "/etc/aegis/webhook.url"},
		},
	}
	t.Setenv("AEGIS_ADMIN_TOKEN", testTokA)
	digests, err := admin.LoadBearerTokens("AEGIS_ADMIN_TOKEN", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	h := admin.New(telemetry.NewMetrics(), admin.Options{Store: newMapStore(), Config: cfg, BearerDigests: digests})

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/config", nil)
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	body := rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(body, `"server":`) || !strings.Contains(body, `"drain_delay":"0s"`) || strings.Contains(body, `"Server"`) {
		t.Fatalf("config JSON schema mismatch:\n%s", body)
	}
	for _, secret := range []string{testTokA, "AEGIS_ADMIN_TOKEN", "/etc/aegis/keys.json", "ORIGIN_SECRET", "CLOUDFLARE_API_TOKEN_ENV", "/etc/aegis/cloudflare.token", "SLACK_WEBHOOK_URL", "topsecret", "/etc/aegis/webhook.url"} {
		if strings.Contains(body, secret) {
			t.Fatalf("config endpoint leaked %q:\n%s", secret, body)
		}
	}
}

func TestControlAPIDecisionsAndReadOnlyMode(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = false
	ro := admin.New(telemetry.NewMetrics(), admin.Options{Store: newMapStore(), Config: cfg})
	rec := httptest.NewRecorder()
	ro.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/decisions", strings.NewReader(`{}`)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("read-only POST decision status = %d, want 403", rec.Code)
	}

	cfg.Server.Admin.Writable = true
	t.Setenv("AEGIS_API_TEST_TOK", testTokA)
	digests, err := admin.LoadBearerTokens("AEGIS_API_TEST_TOK", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	h := admin.New(telemetry.NewMetrics(), admin.Options{Store: newMapStore(), Config: cfg, BearerDigests: digests})

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/decisions",
		bytes.NewBufferString(`{"scope":"ip","key":"203.0.113.9","action":"deny","reason":"api-ban","ttl":"1h"}`))
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST decision = %d (%s), want 201", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/decisions", nil)
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "203.0.113.9") {
		t.Fatalf("GET decisions = %d (%s)", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:9090/api/v1/decisions?scope=ip&key=203.0.113.9", nil)
	req.Header.Set("Authorization", "Bearer "+testTokA)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE decision = %d, want 204", rec.Code)
	}
}

func TestControlAPIApplyRestoresRedactedSecrets(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	cfg.Server.Admin.TokenEnv = "AEGIS_REDACT_APPLY_TOK"
	cfg.Server.Admin.MTLSClientCAEnv = "AEGIS_ADMIN_CA_PEM"
	cfg.Server.Admin.TLSCertEnv = "AEGIS_ADMIN_CERT_PEM"
	cfg.Server.Admin.TLSKeyEnv = "AEGIS_ADMIN_KEY_PEM"
	cfg.Challenge.Token.SigningKeysFile = "/etc/aegis/keys.json"
	cfg.Store.Redis.PasswordFile = "/etc/aegis/redis.pass"
	cfg.Store.Redis.TLSEnabled = true
	cfg.Store.Redis.TLSCertFile = "/etc/aegis/redis.crt"
	cfg.Store.Redis.TLSKeyFile = "/etc/aegis/redis.key"
	cfg.Alerts = config.AlertsConfig{
		Enabled:  true,
		Webhooks: []config.WebhookAlertConfig{{Name: "ops", URL: "https://discord.com/api/webhooks/1/topsecret"}},
	}
	cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "app", Upstream: "http://127.0.0.1:3000"}}
	t.Setenv("AEGIS_REDACT_APPLY_TOK", testTokA)
	digests, err := admin.LoadBearerTokens("AEGIS_REDACT_APPLY_TOK", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	var gotCfg config.Config
	var gotRaw string
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Store: newMapStore(), Config: cfg, BearerDigests: digests,
		ValidateConfig: func(config.Config) error { return nil },
		ApplyConfig: func(raw []byte, c config.Config) ([]string, error) {
			gotRaw, gotCfg = string(raw), c
			return nil, nil
		},
	})
	// Fetch redacted JSON config, flip enforcement -> shadow, submit as YAML (JSON is valid YAML 1.2).
	getReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9090/api/v1/config", nil)
	getReq.Header.Set("Authorization", "Bearer "+testTokA)
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	edited := strings.Replace(getRec.Body.String(), `"enforce"`, `"shadow"`, 1)

	// Dry-run POST /api/v1/config/validate accepts [REDACTED] placeholders for live secrets.
	valReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/config/validate", strings.NewReader(edited))
	valReq.Header.Set("Authorization", "Bearer "+testTokA)
	valReq.Header.Set("Content-Type", "application/yaml")
	valRec := httptest.NewRecorder()
	h.ServeHTTP(valRec, valReq)
	if valRec.Code != http.StatusOK {
		t.Fatalf("POST validate redacted config = %d (%s), want 200", valRec.Code, valRec.Body.String())
	}

	putReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9090/api/v1/config", strings.NewReader(edited))
	putReq.Header.Set("Authorization", "Bearer "+testTokA)
	putReq.Header.Set("Content-Type", "application/yaml")
	putRec := httptest.NewRecorder()
	h.ServeHTTP(putRec, putReq)
	if putRec.Code != http.StatusOK {
		t.Fatalf("PUT redacted config = %d (%s), want 200", putRec.Code, putRec.Body.String())
	}
	if gotCfg.Server.Enforcement != "shadow" || gotCfg.Challenge.Token.SigningKeysFile != "/etc/aegis/keys.json" ||
		gotCfg.Server.Admin.TLSKeyEnv != "AEGIS_ADMIN_KEY_PEM" ||
		gotCfg.Store.Redis.PasswordFile != "/etc/aegis/redis.pass" || gotCfg.Store.Redis.TLSKeyFile != "/etc/aegis/redis.key" ||
		len(gotCfg.Alerts.Webhooks) != 1 || gotCfg.Alerts.Webhooks[0].URL != "https://discord.com/api/webhooks/1/topsecret" ||
		!strings.Contains(gotRaw, "/etc/aegis/keys.json") {
		t.Fatalf("restored config mismatch: enforcement=%q keys=%q adminKeyEnv=%q redisPass=%q redisKey=%q",
			gotCfg.Server.Enforcement, gotCfg.Challenge.Token.SigningKeysFile, gotCfg.Server.Admin.TLSKeyEnv, gotCfg.Store.Redis.PasswordFile, gotCfg.Store.Redis.TLSKeyFile)
	}

	// Submitting [REDACTED] for a secret field that is unset in live config must fail closed (400).
	unsetSecret := strings.Replace(edited, `"api_token_env":""`, `"api_token_env":"[REDACTED]"`, 1)
	badReq := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:9090/api/v1/config", strings.NewReader(unsetSecret))
	badReq.Header.Set("Authorization", "Bearer "+testTokA)
	badReq.Header.Set("Content-Type", "application/yaml")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("PUT unset [REDACTED] = %d (%s), want 400", badRec.Code, badRec.Body.String())
	}
}

func TestPutAutomatedDecisionAndNosniff(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	t.Setenv("AEGIS_AUTO_DEC_TOK", testTokA)
	digests, err := admin.LoadBearerTokens("AEGIS_AUTO_DEC_TOK", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	st := newMapStore()
	h := admin.New(telemetry.NewMetrics(), admin.Options{Store: st, Config: cfg, BearerDigests: digests})

	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9090/api/v1/decisions",
		strings.NewReader(`{"scope":"ip","key":"198.51.100.7","action":"deny","reason":"firewall drop","ttl":"1h","automated":true}`))
	req.Header.Set("Authorization", "Bearer "+testTokA)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST automated decision = %d (%s), want 201", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", rec.Header().Get("X-Content-Type-Options"))
	}
	got, ok, err := st.GetDecision(t.Context(), engine.ScopeIP, "198.51.100.7")
	if err != nil || !ok || !got.Automated {
		t.Fatalf("stored decision = (%+v, %v, %v), want Automated=true", got, ok, err)
	}
}
