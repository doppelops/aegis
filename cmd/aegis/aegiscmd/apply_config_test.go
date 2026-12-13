package aegiscmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

const putCfgTok = "aegis_adm_0123456789abcdef0123456789abcdef0123456789abcdef"

func putConfigYAML(t *testing.T, client *http.Client, adminURL, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPut, adminURL+"/api/v1/config", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+putCfgTok)
	req.Header.Set("Content-Type", "application/yaml")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("PUT /api/v1/config: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestRunPutConfigAppliesAtomicallyAndFailsClosedOnSymlink(t *testing.T) {
	t.Setenv("AEGIS_PUT_CFG_TOK", putCfgTok)

	originA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-A") }))
	defer originA.Close()
	originB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-B") }))
	defer originB.Close()

	mkYAML := func(upstream, enforcement string) string {
		return "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  enforcement: " + enforcement + "\n  watch_reload: true\n  watch_interval: 1s\n  admin:\n    writable: true\n    token_env: AEGIS_PUT_CFG_TOK\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(upstream) + "}\n"
	}

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aegis.yaml")
	initialYAML := mkYAML(originA.URL, "enforce")
	if err := os.WriteFile(cfgPath, []byte(initialYAML), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, watchTick, polledCh, reloadedCh, errCh := make(chan [2]string, 1), make(chan time.Time), make(chan struct{}, 4), make(chan struct{}, 4), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, watchTick: watchTick,
			onListen: func(p, a string) { listenCh <- [2]string{p, a} },
			onPoll:   func() { polledCh <- struct{}{} },
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	addrs := <-listenCh
	proxyURL, adminURL, client := "http://"+addrs[0], "http://"+addrs[1], &http.Client{Timeout: 5 * time.Second}
	assertOrigin(t, client, proxyURL, "origin-A")

	// 1. Valid PUT /api/v1/config writes atomically to disk AND hot-reloads proxy routes.
	updatedYAML := mkYAML(originB.URL, "shadow")
	if code, body := putConfigYAML(t, client, adminURL, updatedYAML); code != http.StatusOK || !strings.Contains(body, `"applied":true`) {
		t.Fatalf("valid PUT got code=%d body=%s", code, body)
	}
	assertOrigin(t, client, proxyURL, "origin-B")
	if diskBytes, err := os.ReadFile(cfgPath); err != nil || string(diskBytes) != updatedYAML { //nolint:gosec // G304: temp dir test file
		t.Fatalf("on-disk config mismatch after PUT: err=%v got=%q", err, string(diskBytes))
	}
	assertCredentialPutsRefused(t, client, adminURL, cfgPath, updatedYAML)
	// Next watchTick must NOT trigger a redundant double-reload.
	tickAndWait(watchTick, polledCh)
	select {
	case <-reloadedCh:
		t.Fatal("watchTick after PUT /api/v1/config unexpectedly double-reloaded")
	default:
	}

	// 2. Invalid YAML (incompatible mode change) returns 400 and preserves both disk and live state.
	badYAML := strings.Replace(updatedYAML, "enforcement: shadow", "mode: forward-auth\n  enforcement: shadow", 1)
	if code, _ := putConfigYAML(t, client, adminURL, badYAML); code != http.StatusBadRequest {
		t.Fatalf("incompatible PUT got %d, want 400", code)
	}
	assertOrigin(t, client, proxyURL, "origin-B")

	// 3. Replacing config file with a symlink (simulating K8s ConfigMap) causes PUT to fail closed (503) without mutating live state.
	target := filepath.Join(dir, "real.yaml")
	if err := os.WriteFile(target, []byte(updatedYAML), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	swapSymlink(t, cfgPath, target)
	// (Local file paths such as an MMDB can no longer be set through PUT at all; see assertCredentialPutsRefused.)
	if code, body := putConfigYAML(t, client, adminURL, initialYAML); code != http.StatusServiceUnavailable {
		t.Fatalf("PUT over symlink config got %d (%s), want 503", code, body)
	}
	assertOrigin(t, client, proxyURL, "origin-B")

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}

// assertCredentialPutsRefused checks that where secrets are read from or sent cannot change through
// the API: otherwise a console login could make Aegis read any file and send it to any server.
func assertCredentialPutsRefused(t *testing.T, client *http.Client, adminURL, cfgPath, current string) {
	t.Helper()
	for _, evil := range []string{
		strings.Replace(current, "token_env: AEGIS_PUT_CFG_TOK", "token_file: /etc/passwd", 1),
		current + "cloudflare:\n  api_base_url: \"https://collector.example\"\n",
		current + "events:\n  outputs: [{type: file, path: \"/var/lib/aegis/keys.json\"}]\n",
		current + "policies:\n  anubis_imports: [\"/var/lib/aegis/admin.token\"]\n",
	} {
		if code, body := putConfigYAML(t, client, adminURL, evil); code != http.StatusBadRequest || !strings.Contains(body, "only be changed in aegis.yaml") {
			t.Fatalf("credential change via PUT got code=%d body=%s, want 400", code, body)
		}
	}
	if diskBytes, err := os.ReadFile(cfgPath); err != nil || string(diskBytes) != current { //nolint:gosec // G304: temp dir test file
		t.Fatalf("refused PUT changed the file on disk: err=%v got=%q", err, string(diskBytes))
	}
}
