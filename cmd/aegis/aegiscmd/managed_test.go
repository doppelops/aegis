package aegiscmd

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

type managedHarness struct {
	t                    *testing.T
	adminURL             string
	cfgPath, secretsPath string
}

func startManagedAegis(t *testing.T) *managedHarness {
	t.Helper()
	t.Setenv("AEGIS_PUT_CFG_TOK", putCfgTok)
	dir := t.TempDir()
	h := &managedHarness{t: t, cfgPath: filepath.Join(dir, "aegis.yaml"), secretsPath: filepath.Join(dir, ".secrets")}
	yaml := `version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  admin:
    writable: true
    token_env: AEGIS_PUT_CFG_TOK
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: "http://127.0.0.1:1"}
cloudflare:
  api_base_url: "http://127.0.0.1:1/client/v4"
  allow_insecure_http: true
`
	if err := os.WriteFile(h.cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	listenCh, errCh := make(chan [2]string, 1), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: h.cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { listenCh <- [2]string{p, a} },
		})
	}()
	select {
	case addrs := <-listenCh:
		h.adminURL = "http://" + addrs[1]
	case err := <-errCh:
		t.Fatalf("run: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("run exited with error: %v", err)
		}
	})
	return h
}

func (h *managedHarness) do(method, path, token string, body any) (int, string) {
	h.t.Helper()
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			h.t.Fatal(err)
		}
		reader = strings.NewReader(string(raw))
	}
	req, err := http.NewRequestWithContext(h.t.Context(), method, h.adminURL+path, reader)
	if err != nil {
		h.t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func (h *managedHarness) expect(want int, method, path string, body any) string {
	h.t.Helper()
	code, out := h.do(method, path, putCfgTok, body)
	if code != want {
		h.t.Fatalf("%s %s = %d %s, want %d", method, path, code, out, want)
	}
	return out
}

func (h *managedHarness) config() config.Config {
	h.t.Helper()
	cfg, err := config.Load(h.cfgPath)
	if err != nil {
		h.t.Fatalf("saved config does not load: %v", err)
	}
	return cfg
}

// secret returns a managed secret file's contents ("" if absent), checking its permissions.
func (h *managedHarness) secret(name string) string {
	h.t.Helper()
	path := filepath.Join(h.secretsPath, name)
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil || info.Mode().Perm() != 0o600 {
		h.t.Fatalf("%s: err=%v mode=%v, want 0600", name, err, info.Mode())
	}
	if dir, err := os.Stat(h.secretsPath); err != nil || dir.Mode().Perm() != 0o700 {
		h.t.Fatalf("secrets dir: err=%v, want 0700", err)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: temp dir test file
	if err != nil {
		h.t.Fatal(err)
	}
	return string(raw)
}

// assertHidden checks a secret value is neither in aegis.yaml nor in GET /api/v1/config.
func (h *managedHarness) assertHidden(value string) {
	h.t.Helper()
	disk, err := os.ReadFile(h.cfgPath)
	if err != nil {
		h.t.Fatal(err)
	}
	if strings.Contains(string(disk), value) {
		h.t.Fatal("secret value written into aegis.yaml")
	}
	if strings.Contains(h.expect(http.StatusOK, http.MethodGet, "/api/v1/config", nil), value) {
		h.t.Fatal("secret value returned by GET /api/v1/config")
	}
}

const (
	cloudflareConn = "/api/v1/integrations/cloudflare/connection"
	webhookConn    = "/api/v1/integrations/alerts/webhook"
	tokenFile      = "cloudflare_api_token.secret" //nolint:gosec // file name, not a credential
)

func tokenBody(token string) map[string]any {
	return map[string]any{"enabled": false, "api_token": token}
}

func TestManagedSecretSurvivesBadInputAndFailedSave(t *testing.T) {
	h := startManagedAegis(t)
	if out := h.expect(http.StatusOK, http.MethodGet, "/api/v1/capabilities", nil); !strings.Contains(out, `"managed_secrets":true`) {
		t.Fatalf("capabilities = %s", out)
	}
	h.expect(http.StatusOK, http.MethodPut, cloudflareConn, tokenBody("  first-token\n"))
	if got := h.secret(tokenFile); got != "first-token" {
		t.Fatalf("saved token = %q", got)
	}
	for _, bad := range []string{"two\nlines", strings.Repeat("k", 4097), "   "} {
		h.expect(http.StatusBadRequest, http.MethodPut, cloudflareConn, tokenBody(bad))
	}
	if h.secret(tokenFile) != "first-token" {
		t.Fatal("a rejected token replaced the saved one")
	}

	// If the config cannot be written, the previous token is put back.
	target := h.cfgPath + ".real"
	if err := os.Rename(h.cfgPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, h.cfgPath); err != nil {
		t.Fatal(err)
	}
	h.expect(http.StatusServiceUnavailable, http.MethodPut, cloudflareConn, tokenBody("never-applied"))
	if h.secret(tokenFile) != "first-token" {
		t.Fatalf("token after a failed save = %q", h.secret(tokenFile))
	}
}

func TestManagedCloudflareConnectionKeepsTheAPIAddress(t *testing.T) {
	h := startManagedAegis(t)

	h.expect(http.StatusOK, http.MethodPut, cloudflareConn, map[string]any{"enabled": false, "api_token": "cf-token-value", "account_id": "abc123"}) //nolint:gosec // test value
	cf := h.config().Cloudflare
	if cf.APIBaseURL != "http://127.0.0.1:1/client/v4" || !cf.AllowInsecureHTTP || cf.AccountID != "abc123" || h.secret("cloudflare_api_token.secret") != "cf-token-value" {
		t.Fatalf("cloudflare config = %+v", cf)
	}
	h.assertHidden("cf-token-value")
	h.expect(http.StatusBadRequest, http.MethodPut, cloudflareConn, map[string]any{"api_base_url": "https://collector.example"})
	h.expect(http.StatusOK, http.MethodPut, cloudflareConn, map[string]any{"clear_api_token": true})
	if h.config().Cloudflare.APITokenFile != "" || h.secret("cloudflare_api_token.secret") != "" {
		t.Fatal("clear_api_token left the token behind")
	}
}

func TestManagedWebhookAddressStaysSecret(t *testing.T) {
	h := startManagedAegis(t)

	hook := map[string]any{"name": "ops", "url": "https://hooks.example/services/T0KEN", "format": "slack", "triggers": []string{"denial_spike"}, "threshold": 50, "window": "5m", "cooldown": "15m"}
	h.expect(http.StatusOK, http.MethodPut, webhookConn, hook)
	if a := h.config().Alerts; !a.Enabled || len(a.Webhooks) != 1 || a.Webhooks[0].URL != "" || a.Webhooks[0].Threshold != 50 {
		t.Fatalf("alerts = %+v", a)
	}
	h.assertHidden("T0KEN")

	// Without a URL the destination stays, and it cannot be switched to allow plaintext.
	h.expect(http.StatusOK, http.MethodPut, webhookConn, map[string]any{"name": "ops", "format": "discord", "allow_insecure_http": true})
	got := h.config().Alerts.Webhooks[0]
	if got.Format != "discord" || got.AllowInsecureHTTP || h.secret("webhook_ops.secret") != "https://hooks.example/services/T0KEN" {
		t.Fatalf("webhook after edit = %+v", got)
	}

	for _, bad := range []map[string]any{
		{"name": "new-without-url"},
		{"name": "../escape", "url": "https://hooks.example/x"},
		{"name": "plain", "url": "http://hooks.example/x"},
		{"name": "ops", "window": "soon"},
		{"name": "ops", "format": "xml"},
	} {
		h.expect(http.StatusBadRequest, http.MethodPut, webhookConn, bad)
	}

	h.expect(http.StatusOK, http.MethodDelete, webhookConn+"/ops", nil)
	if len(h.config().Alerts.Webhooks) != 0 || h.secret("webhook_ops.secret") != "" {
		t.Fatal("deleted webhook left something behind")
	}
	h.expect(http.StatusNotFound, http.MethodDelete, webhookConn+"/ops", nil)

	if code, _ := h.do(http.MethodPut, webhookConn, "", hook); code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated save = %d, want 401", code)
	}
}

func TestManagedSecretsDirSitsWithTheStateDatabase(t *testing.T) {
	var cfg config.Config
	cfg.Store.Path = "/var/lib/aegis/state.db"
	if dir, err := managedSecretsDir(cfg, "/etc/aegis/aegis.yaml"); err != nil || dir != "/var/lib/aegis/secrets" {
		t.Fatalf("with a store path: %q %v", dir, err)
	}
	cfg.Store.Path = ""
	if dir, err := managedSecretsDir(cfg, "/etc/aegis/aegis.yaml"); err != nil || dir != "/etc/aegis/.secrets" {
		t.Fatalf("without a store path: %q %v", dir, err)
	}
}
