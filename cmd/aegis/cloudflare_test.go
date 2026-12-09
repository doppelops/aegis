package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startMockCloudflareAPI(t *testing.T) (*httptest.Server, <-chan []string, <-chan string) {
	t.Helper()
	syncedCh, asnCh := make(chan []string, 8), make(chan string, 4)
	cfAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer e2e-cf-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPut && r.URL.Path == "/client/v4/accounts/acct-e2e/rules/lists/list-e2e/items":
			var items []struct {
				IP string `json:"ip"`
			}
			if err := json.NewDecoder(r.Body).Decode(&items); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			ips := make([]string, len(items))
			for i, it := range items {
				ips[i] = it.IP
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true,"result":{"operation_id":"op-e2e"}}`)
			syncedCh <- ips
		case r.Method == http.MethodPatch && r.URL.Path == "/client/v4/zones/zone-e2e/rulesets/rs-e2e/rules/rule-e2e":
			var body struct {
				Expression string `json:"expression"`
			}
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"success":true}`)
			asnCh <- body.Expression
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(cfAPI.Close)
	return cfAPI, syncedCh, asnCh
}

func TestCloudflareExporterEndToEndManualBanSyncAndDryValidate(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	cfAPI, syncedCh, asnCh := startMockCloudflareAPI(t)

	dir := t.TempDir()
	adminTokPath, cfTokPath, cfgPath := filepath.Join(dir, "admin.tok"), filepath.Join(dir, "cf.tok"), filepath.Join(dir, "aegis.yaml")
	adminTok := strings.Repeat("a", 40)
	mustWriteFile(t, adminTokPath, adminTok+"\n")
	mustWriteFile(t, cfTokPath, "e2e-cf-token\n")
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  admin: {writable: true, token_file: %q}
  proxy: {routes: [{name: app, upstream: %q}]}
cloudflare:
  enabled: true
  dry_run: false
  api_base_url: %q
  allow_insecure_http: true
  api_token_file: %q
  account_id: "acct-e2e"
  list_id: "list-e2e"
  asn_rule: {enabled: true, zone_id: "zone-e2e", ruleset_id: "rs-e2e", rule_id: "rule-e2e"}
`, adminTokPath, origin.URL, cfAPI.URL+"/client/v4", cfTokPath))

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

	// 1. Creating a manual IP ban wakes Cloudflare reconciler immediately and syncs the list.
	doAdminReq(t, client, http.MethodPost, adminURL+"/api/v1/decisions", adminTok, "application/json", `{"scope":"ip","key":"203.0.113.88","action":"deny","reason":"manual"}`, http.StatusCreated)
	if ips := waitSynced(t, syncedCh); len(ips) != 1 || ips[0] != "203.0.113.88" {
		t.Fatalf("synced Cloudflare list = %v, want [203.0.113.88]", ips)
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_cloudflare_actions_total{action="ip_list_sync",mode="live"} 1`)

	// 2. Deleting the manual ban wakes Cloudflare reconciler and clears the list to [].
	doAdminReq(t, client, http.MethodDelete, adminURL+"/api/v1/decisions?scope=ip&key=203.0.113.88", adminTok, "", "", http.StatusNoContent)
	if ips := waitSynced(t, syncedCh); len(ips) != 0 {
		t.Fatalf("synced Cloudflare list after delete = %v, want []", ips)
	}

	// 2b. Creating a manual ASN ban updates the single Aegis-owned Cloudflare ASN WAF rule.
	doAdminReq(t, client, http.MethodPost, adminURL+"/api/v1/decisions", adminTok, "application/json", `{"scope":"asn","key":"64512","action":"deny","reason":"asn-manual"}`, http.StatusCreated)
	select {
	case expr := <-asnCh:
		if expr != "(ip.src.asnum in {64512})" {
			t.Fatalf("ASN rule expression = %q, want (ip.src.asnum in {64512})", expr)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Cloudflare ASN rule sync")
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_cloudflare_actions_total{action="asn_rule_sync",mode="live"} 1`)

	// 3. Dry-run validate accepts nonexistent api_token_file & unreachable API URL without I/O.
	dryYAML := fmt.Sprintf("version: 1\nserver:\n  admin: {writable: true, token_file: %q}\n  proxy: {routes: [{name: app, upstream: %q}]}\ncloudflare:\n  enabled: true\n  dry_run: false\n  api_token_file: \"/nonexistent/cf.tok\"\n  account_id: \"acct1\"\n  list_id: \"list1\"\n", adminTokPath, origin.URL)
	doAdminReq(t, client, http.MethodPost, adminURL+"/api/v1/config/validate", adminTok, "application/yaml", dryYAML, http.StatusOK)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}

func doAdminReq(t *testing.T, client *http.Client, method, url, tok, contentType, body string, wantCode int) {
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
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantCode {
		t.Fatalf("%s %s = %d, want %d", method, url, resp.StatusCode, wantCode)
	}
}

func waitSynced(t *testing.T, ch <-chan []string) []string {
	t.Helper()
	select {
	case ips := <-ch:
		return ips
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for Cloudflare IP list sync")
		return nil
	}
}
