package acceptance_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
)

func mustWriteTempFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return p
}

func TestV02ControlAPIV1ConfigValidateAndApply(t *testing.T) {
	const tok = "aegis_adm_0123456789abcdef0123456789abcdef0123456789abcdef"
	t.Setenv("AEGIS_V1_ADMIN_TOK", tok)

	baseYAML := `version: 1
server:
  enforcement: enforce
  admin:
    writable: true
    token_env: AEGIS_V1_ADMIN_TOK
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: "http://127.0.0.1:3000"}
`
	bootCfg, err := config.Decode(strings.NewReader(baseYAML))
	if err != nil {
		t.Fatalf("Decode bootCfg: %v", err)
	}
	digests, _ := admin.LoadBearerTokens("AEGIS_V1_ADMIN_TOK", "")

	var appliedYAML string
	var applyErr error
	var h *admin.Handler
	h = admin.New(telemetry.NewMetrics(), admin.Options{
		Config:         bootCfg,
		BearerDigests:  digests,
		ValidateConfig: func(config.Config) error { return nil },
		ApplyConfig: func(raw []byte, next config.Config) ([]string, error) {
			if applyErr != nil {
				return nil, applyErr
			}
			appliedYAML = string(raw)
			h.UpdateState(next, digests)
			return config.DiffRestartRequired(bootCfg, next), nil
		},
	})
	srv := httptest.NewServer(h)
	defer srv.Close()

	ctlBin := buildTestAegisctl(t)
	tokFile := mustWriteTempFile(t, "tok", tok+"\n")

	// 1. Capabilities reports frozen v1 API + config_writable: true.
	c, err := apiclient.New(apiclient.Config{BaseURL: srv.URL, Token: tok})
	if err != nil {
		t.Fatalf("apiclient.New: %v", err)
	}
	caps, err := c.Capabilities(t.Context())
	if err != nil || caps.APIVersion != "v1" || !caps.Writable || !caps.ConfigWritable {
		t.Fatalf("Capabilities = (%+v, %v), want api_version=v1 writable=true config_writable=true", caps, err)
	}

	// 2. aegisctl config validate & apply roundtrip.
	nextYAML := strings.Replace(baseYAML, "enforcement: enforce", "enforcement: shadow\n  log_format: text", 1)
	nextFile := mustWriteTempFile(t, "next.yaml", nextYAML)
	valOut := runTestAegisctl(t, ctlBin, nil, "--addr", srv.URL, "--token-file", tokFile, "config", "validate", "-f", nextFile)
	if !strings.Contains(valOut, "valid: true") || !strings.Contains(valOut, "server.log_format") {
		t.Fatalf("config validate output = %q", valOut)
	}
	applyOut := runTestAegisctl(t, ctlBin, nil, "--addr", srv.URL, "--token-file", tokFile, "config", "apply", "-f", nextFile)
	if !strings.Contains(applyOut, "applied: true") || !strings.Contains(appliedYAML, "enforcement: shadow") {
		t.Fatalf("config apply output = %q appliedYAML = %q", applyOut, appliedYAML)
	}
	if st, err := c.Status(t.Context()); err != nil || st.Enforcement != "shadow" {
		t.Fatalf("Status after apply = (%+v, %v), want enforcement=shadow", st, err)
	}

	// 3. Wrong Content-Type returns 415; unavailable/read-only config returns 503.
	assertPutConfigErrors(t, srv.URL, tok, c, nextYAML, &applyErr)
}

func assertPutConfigErrors(t *testing.T, baseURL, tok string, c *apiclient.Client, nextYAML string, applyErr *error) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, baseURL+"/api/v1/config", strings.NewReader(nextYAML))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "text/plain")
	resp, _ := http.DefaultClient.Do(req)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnsupportedMediaType {
		t.Fatalf("PUT text/plain status = %d, want 415", resp.StatusCode)
	}
	*applyErr = admin.ErrConfigUnavailable
	if _, err := c.ApplyConfig(t.Context(), []byte(nextYAML)); err == nil || !strings.Contains(err.Error(), "HTTP 503") {
		t.Fatalf("ApplyConfig on unavailable config = %v, want HTTP 503", err)
	}
}
