package aegiscmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// startReadOnlyCloudflareAPI serves the two reads Aegis makes and records every request, so a test
// can prove Aegis never sends anything but GET to Cloudflare.
func startReadOnlyCloudflareAPI(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer e2e-cf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/client/v4/user/tokens/verify":
			_, _ = io.WriteString(w, `{"success":true,"result":{"status":"active"}}`)
		case "/client/v4/zones/zone-e2e":
			_, _ = io.WriteString(w, `{"success":true,"result":{"id":"zone-e2e","name":"example.com"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"success":false}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

func TestCloudflareIntegrationIsReadOnlyEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	cfAPI, requests := startReadOnlyCloudflareAPI(t)

	dir := t.TempDir()
	adminTokPath, cfTokPath, cfgPath := filepath.Join(dir, "admin.tok"), filepath.Join(dir, "cf.tok"), filepath.Join(dir, "aegis.yaml")
	adminTok := strings.Repeat("a", 40)
	mustWriteFile(t, adminTokPath, adminTok+"\n")
	mustWriteFile(t, cfTokPath, "e2e-cf-token\n")
	base := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  admin: {writable: true, token_file: %q}
  proxy: {routes: [{name: app, upstream: %q}]}
cloudflare:
  enabled: true
  api_base_url: %q
  allow_insecure_http: true
  api_token_file: %q
  zones: [{name: example.com, zone_id: zone-e2e}]
`, adminTokPath, origin.URL, cfAPI.URL+"/client/v4", cfTokPath)

	// An old write setting is ignored (with a warning), so upgrading never stops the proxy.
	mustWriteFile(t, cfgPath, base+"  list_id: list-e2e\n  dry_run: false\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, errCh := make(chan [2]string, 1), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut:    io.Discard,
			onListen:  func(p, a string) { listenCh <- [2]string{p, a} },
			waitDrain: func(time.Duration) {},
		})
	}()
	var addrs [2]string
	select {
	case addrs = <-listenCh:
	case err := <-errCh:
		t.Fatalf("run exited early: %v", err)
	}
	adminURL := "http://" + addrs[1]
	client := &http.Client{Timeout: 5 * time.Second}

	// A manual ban stays inside Aegis: nothing is sent to Cloudflare.
	adminDo(t, client, http.MethodPost, adminURL+"/api/v1/decisions", adminTok, `{"scope":"ip","key":"203.0.113.88","action":"deny","reason":"manual"}`, http.StatusCreated)
	status := adminDo(t, client, http.MethodGet, adminURL+"/api/v1/status", adminTok, "", http.StatusOK)
	if !strings.Contains(status, `"cloudflare":{"enabled":true,"token_set":true,"zones":[{"name":"example.com","zone_id":"zone-e2e","hosts":["*"]}]}`) {
		t.Fatalf("status cloudflare block missing or changed:\n%s", status)
	}
	// The export prepares that ban for the operator to apply; it still sends nothing to Cloudflare.
	csv := adminDo(t, client, http.MethodGet, adminURL+"/api/v1/export/cloudflare?format=csv", adminTok, "", http.StatusOK)
	if csv != "203.0.113.88,aegis manual: manual\n" {
		t.Fatalf("csv export = %q", csv)
	}
	export := adminDo(t, client, http.MethodGet, adminURL+"/api/v1/export/cloudflare?list_name=honeypot", adminTok, "", http.StatusOK)
	if !strings.Contains(export, `"items":[{"ip":"203.0.113.88","comment":"aegis manual: manual"}]`) || !strings.Contains(export, `"expression":"ip.src in $honeypot"`) {
		t.Fatalf("json export = %s", export)
	}
	adminDo(t, client, http.MethodGet, adminURL+"/api/v1/export/cloudflare?list_name=Bad-Name", adminTok, "", http.StatusBadRequest)
	if got := requests(); len(got) != 0 {
		t.Fatalf("Aegis called Cloudflare without being asked: %v", got)
	}

	// The connection test reads the token and the zone, with GETs only.
	check := adminDo(t, client, http.MethodPost, adminURL+"/api/v1/integrations/test", adminTok, `{"name":"cloudflare"}`, http.StatusOK)
	if !strings.Contains(check, `"ok":true`) {
		t.Fatalf("connection test failed: %s", check)
	}
	for _, r := range requests() {
		if !strings.HasPrefix(r, "GET ") {
			t.Fatalf("Aegis sent %s to Cloudflare; it must only read", r)
		}
	}
	if got := requests(); len(got) != 2 {
		t.Fatalf("requests = %v, want the token verify and the zone read", got)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}

// adminDo sends one admin API request with the bearer token and returns the body.
func adminDo(t *testing.T, client *http.Client, method, url, tok, body string, wantCode int) string {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(context.Background(), method, url, r)
	if err != nil {
		t.Fatalf("NewRequest %s %s: %v", method, url, err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantCode {
		t.Fatalf("%s %s = %d (%s), want %d", method, url, resp.StatusCode, raw, wantCode)
	}
	return string(raw)
}
