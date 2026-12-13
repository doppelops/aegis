package aegiscmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCustomChallengeTemplatesStartupWatchReloadAndFailClosed(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	cfgPath, tplDir := writeTemplatesTestConfig(t, origin.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyURL, adminURL, tickCh, reloadedCh, errCh := startTemplatesTestServer(ctx, t, cancel, cfgPath)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	// 1. Serves Brand-V1 custom template and completes full PoW solve.
	st, htmlV1 := getClient(t, client, proxyURL+"/protected", "198.51.100.1", "Mozilla/5.0", "text/html", "")
	if st != http.StatusForbidden || !strings.Contains(htmlV1, "Brand-V1") {
		t.Fatalf("V1 challenge = (%d, %q), want 403 Brand-V1", st, htmlV1)
	}
	tok, nonce, diff := parseChallengeForm(t, htmlV1)
	vSt, cookies := postVerify(t, client, proxyURL, "198.51.100.1", "Mozilla/5.0", tok, solvePoW(t, nonce, diff))
	if vSt != http.StatusSeeOther {
		t.Fatalf("verify V1 status = %d, want 303", vSt)
	}
	assertClientStatus(t, client, proxyURL+"/protected", "198.51.100.1", "Mozilla/5.0", "text/html", findCookieHeader(t, cookies, "aegis_pass"), http.StatusOK)

	// 2. POST /api/v1/config/validate accepts a nonexistent templates_dir without disk I/O.
	dryYAML := fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: app\n        upstream: %q\nchallenge:\n  templates_dir: \"/nonexistent/path/never/read\"\n", origin.URL)
	valReq, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/config/validate", strings.NewReader(dryYAML))
	valReq.Header.Set("Content-Type", "application/yaml")
	valResp, err := client.Do(valReq)
	if err != nil {
		t.Fatalf("config/validate: %v", err)
	}
	valBody, _ := io.ReadAll(valResp.Body)
	_ = valResp.Body.Close()
	if valResp.StatusCode != http.StatusOK || !strings.Contains(string(valBody), `"valid":true`) {
		t.Fatalf("config/validate = (%d, %s), want 200 valid:true", valResp.StatusCode, valBody)
	}

	// 3. Corrupt template edit triggers watch_reload failure while keeping Brand-V1 live.
	mustWriteFile(t, filepath.Join(tplDir, "pow.html"), `<html>{{.Broken`)
	tickCh <- time.Now()
	<-reloadedCh
	_, htmlStillV1 := getClient(t, client, proxyURL+"/protected", "198.51.100.2", "Mozilla/5.0", "text/html", "")
	if !strings.Contains(htmlStillV1, "Brand-V1") {
		t.Fatalf("corrupt reload overwrote active template:\n%s", htmlStillV1)
	}
	if m := assertGET(t, adminURL+"/metrics", http.StatusOK); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected reload error metric = 1:\n%s", m)
	}

	// 4. Valid Brand-V2 edit reloads atomically via watch_reload.
	mustWriteFile(t, filepath.Join(tplDir, "pow.html"), brandedPoWTemplate("Brand-V2"))
	tickCh <- time.Now()
	<-reloadedCh
	_, htmlV2 := getClient(t, client, proxyURL+"/protected", "198.51.100.3", "Mozilla/5.0", "text/html", "")
	if !strings.Contains(htmlV2, "Brand-V2") {
		t.Fatalf("expected Brand-V2 after watch_reload, got:\n%s", htmlV2)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("shutdown err: %v", err)
	}
}

func brandedPoWTemplate(brand string) string {
	return fmt.Sprintf(`<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1>
<form id="aegis-pow" method="POST" action="{{.VerifyURL}}" data-nonce="{{.Nonce}}" data-difficulty="{{.Difficulty}}">
<input type="hidden" name="token" value="{{.Token}}">
<input type="hidden" name="solution" value="">
</form><script>"use strict";void 0;</script></body></html>`, brand, brand)
}

func writeTemplatesTestConfig(t *testing.T, originURL string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")
	if err := runKeygen([]string{"--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tplDir := filepath.Join(dir, "templates")
	if err := os.MkdirAll(tplDir, 0o700); err != nil {
		t.Fatalf("mkdir templates: %v", err)
	}
	mustWriteFile(t, filepath.Join(tplDir, "pow.html"), brandedPoWTemplate("Brand-V1"))
	cfgPath := filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  enforcement: enforce
  watch_reload: true
  watch_interval: 1s
  proxy:
    routes:
      - name: app
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
        profile: web
identity:
  trusted_proxies: ["127.0.0.1/32"]
scoring:
  pow_difficulty:
    min: 4
    max: 4
policies:
  profiles:
    web:
      rules:
        - id: pow-all
          cel: 'req.path == "/protected"'
          weight: 60
challenge:
  templates_dir: %q
  token:
    signing_keys_file: %q
    bind_fields: ["ip_prefix", "ua"]
`, originURL, tplDir, keysPath))
	return cfgPath, tplDir
}

func startTemplatesTestServer(ctx context.Context, t *testing.T, cancel context.CancelFunc, cfgPath string) (string, string, chan<- time.Time, <-chan struct{}, <-chan error) {
	t.Helper()
	addrsCh := make(chan [2]string, 1)
	tickCh := make(chan time.Time, 4)
	reloadedCh := make(chan struct{}, 4)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut:    io.Discard,
			watchTick: tickCh,
			onReload:  func() { reloadedCh <- struct{}{} },
			waitDrain: func(time.Duration) {},
			onListen:  func(proxyAddr, adminAddr string) { addrsCh <- [2]string{proxyAddr, adminAddr} },
		})
	}()
	select {
	case addrs := <-addrsCh:
		return "http://" + addrs[0], "http://" + addrs[1], tickCh, reloadedCh, errCh
	case err := <-errCh:
		t.Fatalf("run exited early: %v", err)
		return "", "", nil, nil, nil
	}
}
