package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func startMockE2ELAPI(t *testing.T) (*httptest.Server, <-chan struct{}, <-chan string) {
	t.Helper()
	fetchedCh, alertCh := make(chan struct{}, 2), make(chan string, 4)
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/decisions/stream":
			if r.Header.Get("X-Api-Key") != "e2e-cs-key" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Query().Get("startup") == "true" {
				_, _ = io.WriteString(w, `{"new":[{"type":"ban","scope":"Ip","value":"203.0.113.77","duration":"10m"},{"type":"captcha","scope":"Ip","value":"198.51.100.88","duration":"10m"}],"deleted":null}`)
			} else {
				_, _ = io.WriteString(w, `{"new":null,"deleted":null}`)
			}
			select {
			case fetchedCh <- struct{}{}:
			default:
			}
		case "/v1/watchers/login":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"e2e-jwt","expire":"2099-01-01T00:00:00Z"}`)
		case "/v1/alerts":
			if r.Header.Get("Authorization") != "Bearer e2e-jwt" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			body, _ := io.ReadAll(r.Body)
			w.WriteHeader(http.StatusCreated)
			alertCh <- string(body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(lapi.Close)
	return lapi, fetchedCh, alertCh
}

func TestCrowdSecLAPIStreamEndToEndBanCaptchaAndDryValidate(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()
	lapi, fetchedCh, alertCh := startMockE2ELAPI(t)

	dir := t.TempDir()
	keyPath, pwPath, signingKeysPath, cfgPath := filepath.Join(dir, "cs.key"), filepath.Join(dir, "cs.pw"), filepath.Join(dir, "keys.json"), filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, keyPath, "e2e-cs-key\n")
	mustWriteFile(t, pwPath, "e2e-cs-pw\n")
	mustWriteFile(t, signingKeysPath, `{"active_kid":"k1","keys":[{"kid":"k1","alg":"HS256","secret":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}]}`)
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy: {routes: [{name: app, upstream: %q}]}
identity: {trusted_proxies: ["127.0.0.1/32"]}
challenge: {token: {signing_keys_file: %q, bind_fields: ["ip_prefix", "ua"]}}
crowdsec: {enabled: true, lapi_url: %q, allow_insecure_http: true, api_key_file: %q, poll_interval: 10s, push_alerts: true, machine_id: "aegis-e2e", password_file: %q, alert_threshold: 2}
`, origin.URL, signingKeysPath, lapi.URL, keyPath, pwPath))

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
	proxyURL, adminURL := "http://"+addrs[0], "http://"+addrs[1]
	client := &http.Client{Timeout: 5 * time.Second}

	select {
	case <-fetchedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial CrowdSec LAPI poll")
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_crowdsec_decisions{action="ban"} 1`)
	waitForMetricsSubstring(t, client, adminURL, `aegis_crowdsec_decisions{action="captcha"} 1`)

	// Banned IP gets 403; captcha IP gets PoW HTML challenge; clean IP gets 200 OK.
	assertClientStatus(t, client, proxyURL+"/", "203.0.113.77", "Mozilla/5.0", "text/html", "", http.StatusForbidden)
	stCap, bodyCap := getClient(t, client, proxyURL+"/", "198.51.100.88", "Mozilla/5.0", "text/html", "")
	if stCap != http.StatusForbidden || !strings.Contains(bodyCap, `name="token"`) {
		t.Fatalf("captcha IP = (%d, len=%d), want 403 PoW challenge page", stCap, len(bodyCap))
	}
	assertClientStatus(t, client, proxyURL+"/", "192.0.2.50", "Mozilla/5.0", "text/html", "", http.StatusOK)

	// Two invalid /verify attempts from 198.51.100.88 push a challenge-failed alert to CrowdSec LAPI.
	_, _ = postVerify(t, client, proxyURL, "198.51.100.88", "Mozilla/5.0", "bad.token", "0")
	_, _ = postVerify(t, client, proxyURL, "198.51.100.88", "Mozilla/5.0", "bad.token", "0")
	select {
	case alertJSON := <-alertCh:
		for _, want := range []string{`"aegis/challenge-failed"`, `"198.51.100.88"`, `"scope":"Ip"`, `"events":[`, `"remediation":true`} {
			if !strings.Contains(alertJSON, want) {
				t.Fatalf("outbound CrowdSec alert missing %s: %s", want, alertJSON)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for outbound CrowdSec challenge-failed alert")
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_crowdsec_alerts_pushed_total{scenario="aegis/challenge-failed"} 1`)

	// POST /api/v1/config/validate accepts nonexistent secret files & unreachable LAPI without I/O.
	dryYAML := fmt.Sprintf("version: 1\nserver:\n  proxy: {routes: [{name: app, upstream: %q}]}\nchallenge:\n  token: {signing_keys_file: \"/nonexistent/keys.json\"}\ncrowdsec:\n  enabled: true\n  lapi_url: \"https://192.0.2.1:8080\"\n  api_key_file: \"/nonexistent/cs.key\"\n  push_alerts: true\n  machine_id: \"m1\"\n  password_file: \"/nonexistent/cs.pw\"\n", origin.URL)
	assertDryValidateValid(t, client, adminURL, dryYAML)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
