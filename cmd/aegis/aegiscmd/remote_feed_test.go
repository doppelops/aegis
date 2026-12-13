package aegiscmd

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func waitForMetricsSubstring(t *testing.T, client *http.Client, adminURL, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		metricsBody := httpGetBody(t, client, adminURL+"/metrics")
		if strings.Contains(metricsBody, want) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("metrics never reported %q:\n%s", want, metricsBody)
		}
		runtime.Gosched()
	}
}

func assertDryValidateValid(t *testing.T, client *http.Client, adminURL, bodyYAML string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/config/validate", strings.NewReader(bodyYAML))
	req.Header.Set("Content-Type", "application/yaml")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("config/validate: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"valid":true`) {
		t.Fatalf("config/validate = (%d, %s), want 200 valid:true", resp.StatusCode, body)
	}
}

func startRemoteFeedE2EServer(t *testing.T) (*httptest.Server, <-chan struct{}) {
	t.Helper()
	fetchedCh := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"e2e-v1"`)
		if strings.HasSuffix(r.URL.Path, ".json") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"prefixes":[{"ipv4Prefix":"66.249.64.0/19"}]}`)
		} else {
			_, _ = io.WriteString(w, "# Spamhaus-style remote feed\n203.0.113.0/24 ; botnet\n66.249.0.0/16 ; blocked unless safelisted\n")
		}
		select {
		case fetchedCh <- struct{}{}:
		default:
		}
	}))
	t.Cleanup(srv.Close)
	return srv, fetchedCh
}

func TestRemoteHTTPFeedEndToEndBlockingMetricsAndDryValidate(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	feedSrv, fetchedCh := startRemoteFeedE2EServer(t)

	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	cfgYAML := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy:
    routes:
      - name: app
        upstream: %q
identity:
  trusted_proxies: ["127.0.0.1/32"]
feeds:
  - name: remote-drop
    type: http
    kind: blocklist
    url: %q
    allow_insecure_http: true
    refresh_interval: 1m
  - name: googlebot-json
    type: http
    format: json
    kind: safelist
    url: %q
    allow_insecure_http: true
    refresh_interval: 1m
`, origin.URL, feedSrv.URL+"/drop.txt", feedSrv.URL+"/googlebot.json")
	mustWriteFile(t, cfgPath, cfgYAML)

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

	addrs := <-listenCh
	proxyURL, adminURL := "http://"+addrs[0], "http://"+addrs[1]
	client := &http.Client{Timeout: 5 * time.Second}

	select {
	case <-fetchedCh:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial remote feed fetch")
	}

	waitForMetricsSubstring(t, client, adminURL, `aegis_feed_entries{feed="remote-drop",kind="blocklist"} 2`)
	waitForMetricsSubstring(t, client, adminURL, `aegis_feed_entries{feed="googlebot-json",kind="safelist"} 1`)
	assertClientStatus(t, client, proxyURL+"/", "203.0.113.42", "Mozilla/5.0", "text/html", "", http.StatusForbidden)
	// 66.249.1.1 hits remote-drop (66.249.0.0/16) -> 403; 66.249.66.1 hits googlebot-json safelist (66.249.64.0/19) -> 200.
	assertClientStatus(t, client, proxyURL+"/", "66.249.1.1", "Mozilla/5.0", "text/html", "", http.StatusForbidden)
	assertClientStatus(t, client, proxyURL+"/", "66.249.66.1", "Googlebot/2.1", "text/html", "", http.StatusOK)
	assertClientStatus(t, client, proxyURL+"/", "198.51.100.42", "Mozilla/5.0", "text/html", "", http.StatusOK)

	// POST /api/v1/config/validate accepts an unreachable HTTPS feed without network I/O.
	dryYAML := fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: app\n        upstream: %q\nfeeds:\n  - name: never-fetched\n    type: http\n    kind: blocklist\n    url: \"https://192.0.2.1/never.txt\"\n", origin.URL)
	assertDryValidateValid(t, client, adminURL, dryYAML)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
