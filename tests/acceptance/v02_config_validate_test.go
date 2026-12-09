package acceptance_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/telemetry"
)

func postValidateConfig(t *testing.T, url, body, token, contentType string) (int, map[string]any) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url+"/api/v1/config/validate", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if contentType == "" {
		contentType = "application/yaml"
	}
	req.Header.Set("Content-Type", contentType)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/config/validate: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestV02ConfigValidateEndpoint(t *testing.T) {
	t.Setenv("AEGIS_VAL_TOK", slice7bTok)
	baseYAML := `version: 1
server:
  listen: ":8080"
  admin_listen: "127.0.0.1:9090"
  admin:
    writable: false
    token_env: AEGIS_VAL_TOK
  proxy:
    routes:
      - name: web
        hosts: ["*"]
        paths: ["/*"]
        upstream: "http://127.0.0.1:3000"
`
	cfg, err := config.Decode(strings.NewReader(baseYAML))
	if err != nil {
		t.Fatalf("Decode baseYAML: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	h := admin.New(telemetry.NewMetrics(), admin.Options{
		Config:         cfg,
		BearerDigests:  digests,
		ValidateConfig: func(c config.Config) error { _, err := policy.New(c.Policies); return err },
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	assertCapabilitiesContains(t, srv.URL, slice7bTok, "/api/v1/config/validate")

	badCEL := baseYAML + "policies:\n  profiles:\n    default:\n      rules:\n        - id: bad-cel\n          cel: 'req.nonexistent_field == \"x\"'\n          action: deny\n"
	restartYAML := strings.Replace(baseYAML, `listen: ":8080"`, `listen: ":8443"`, 1)
	modeYAML := strings.Replace(baseYAML, `listen: ":8080"`, "listen: \":8080\"\n  mode: \"forward-auth\"", 1)

	for _, tc := range []validateCase{
		{name: "unauthenticated TCP fails closed", body: baseYAML, token: "", wantCode: http.StatusUnauthorized},
		{name: "non-YAML content-type rejected 415", body: baseYAML, token: slice7bTok, contentType: "text/plain", wantCode: http.StatusUnsupportedMediaType, wantOK: false, wantErr: "application/yaml"},
		{name: "valid YAML passes with writable:false", body: baseYAML, token: slice7bTok, wantCode: http.StatusOK, wantOK: true},
		{name: "unknown YAML key rejected", body: baseYAML + "unknown_key: true\n", token: slice7bTok, wantCode: http.StatusBadRequest, wantOK: false, wantErr: "not found"},
		{name: "invalid CEL rejected", body: badCEL, token: slice7bTok, wantCode: http.StatusBadRequest, wantOK: false, wantErr: "bad-cel"},
		{name: "restart-only diff warns", body: restartYAML, token: slice7bTok, wantCode: http.StatusOK, wantOK: true, wantWarn: "server.listen"},
		{name: "reload-incompatible mode rejected", body: modeYAML, token: slice7bTok, wantCode: http.StatusBadRequest, wantOK: false, wantErr: "server.mode change requires restart"},
		{name: "oversized payload rejected 413", body: strings.Repeat("#", 300<<10), token: slice7bTok, wantCode: http.StatusRequestEntityTooLarge, wantOK: false, wantErr: "256 KiB"},
	} {
		t.Run(tc.name, func(t *testing.T) { assertValidateCase(t, srv.URL, tc) })
	}

	// Simulate a SIGHUP that updated liveCfg with a changed listen address: boot baseline must still warn on :8443.
	reloadedCfg, err := config.Decode(strings.NewReader(restartYAML))
	if err != nil {
		t.Fatalf("Decode restartYAML: %v", err)
	}
	h.UpdateState(reloadedCfg, digests)
	assertValidateCase(t, srv.URL, validateCase{
		body: restartYAML, token: slice7bTok, wantCode: http.StatusOK, wantOK: true, wantWarn: "server.listen",
	})
}

func TestV02ConfigValidateFailClosed503(t *testing.T) {
	t.Setenv("AEGIS_VAL_TOK", slice7bTok)
	const baseYAML = "version: 1\nserver:\n  mode: forward-auth\n  admin:\n    token_env: AEGIS_VAL_TOK\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"
	cfg, err := config.Decode(strings.NewReader(baseYAML))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}

	// 1. Unwired ValidateConfig must fail closed with 503 (never return valid:true).
	unwired := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{Config: cfg, BearerDigests: digests}))
	defer unwired.Close()
	assertValidateCase(t, unwired.URL, validateCase{
		body: baseYAML, token: slice7bTok, wantCode: http.StatusServiceUnavailable, wantOK: false, wantErr: "unavailable",
	})

	// 2. Filling all 4 compile slots must reject the 5th concurrent request with 503.
	entered := make(chan struct{}, 4)
	release := make(chan struct{})
	srv := httptest.NewServer(admin.New(telemetry.NewMetrics(), admin.Options{
		Config: cfg, BearerDigests: digests,
		ValidateConfig: func(config.Config) error {
			entered <- struct{}{}
			<-release
			return nil
		},
	}))
	defer srv.Close()

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, out := postValidateConfig(t, srv.URL, baseYAML, slice7bTok, "")
			if code != http.StatusOK || out["valid"] != true {
				t.Errorf("in-slot request = (%d, %v), want 200 valid:true", code, out)
			}
		}()
	}
	for range 4 {
		<-entered
	}
	assertValidateCase(t, srv.URL, validateCase{
		body: baseYAML, token: slice7bTok, wantCode: http.StatusServiceUnavailable, wantOK: false, wantErr: "concurrent",
	})
	close(release)
	wg.Wait()
}

type validateCase struct {
	name, body, token, contentType string
	wantCode                       int
	wantOK                         any
	wantWarn, wantErr              string
}

func assertValidateCase(t *testing.T, url string, tc validateCase) {
	t.Helper()
	code, out := postValidateConfig(t, url, tc.body, tc.token, tc.contentType)
	if code != tc.wantCode {
		t.Fatalf("status = %d (%v), want %d", code, out, tc.wantCode)
	}
	if tc.wantOK != nil && out["valid"] != tc.wantOK {
		t.Fatalf("valid = %v, want %v (body=%v)", out["valid"], tc.wantOK, out)
	}
	if tc.wantWarn != "" && !strings.Contains(toJSON(out["warnings"]), tc.wantWarn) {
		t.Fatalf("warnings = %v, want %q", out["warnings"], tc.wantWarn)
	}
	if tc.wantErr != "" && !strings.Contains(toJSON(out["error"]), tc.wantErr) {
		t.Fatalf("error = %v, want substring %q", out["error"], tc.wantErr)
	}
}

func assertCapabilitiesContains(t *testing.T, url, token, want string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, url+"/api/v1/capabilities", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var caps map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&caps)
	if !strings.Contains(toJSON(caps), want) {
		t.Fatalf("capabilities missing %q: %v", want, caps)
	}
}

func toJSON(v any) string {
	var b bytes.Buffer
	_ = json.NewEncoder(&b).Encode(v)
	return b.String()
}
