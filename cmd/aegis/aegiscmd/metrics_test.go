package aegiscmd

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRuntimePrometheusInstrumentationEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	cfgPath, origYAML := writeMetricsTestConfig(t, origin.URL)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	proxyURL, adminURL, reloadCh, reloadedCh, errCh := startMetricsTestServer(ctx, t, cancel, cfgPath)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	startTS := assertStartupMetrics(t, adminURL)
	exerciseChallengeAndTokenMetrics(t, client, proxyURL)
	exerciseBehaviorAndDryRunMetrics(t, client, proxyURL, adminURL)

	// Failed reload must not change aegis_config_last_reload_success_timestamp_seconds.
	mustWriteFile(t, cfgPath, "version: 1\nunknown_field: true\n")
	reloadCh <- struct{}{}
	<-reloadedCh
	mFail := assertGET(t, adminURL+"/metrics", http.StatusOK)
	if got := parseMetricFloat(t, mFail, "aegis_config_last_reload_success_timestamp_seconds"); got != startTS {
		t.Fatalf("failed reload changed reload timestamp from %v to %v", startTS, got)
	}

	// Restoring valid config and reloading must advance or keep timestamp >= startTS with reload errors == 1.
	mustWriteFile(t, cfgPath, origYAML)
	reloadCh <- struct{}{}
	<-reloadedCh

	m1 := assertGET(t, adminURL+"/metrics", http.StatusOK)
	if got := parseMetricFloat(t, m1, "aegis_config_last_reload_success_timestamp_seconds"); got < startTS {
		t.Fatalf("successful reload timestamp %v regressed below startup %v", got, startTS)
	}
	for _, want := range []string{
		`aegis_challenges_total{kind="pow",outcome="non_browser"} 1`,
		`aegis_challenges_total{kind="pow",outcome="issued"} 3`,
		`aegis_challenges_total{kind="metarefresh",outcome="non_browser"} 1`,
		`aegis_challenges_total{kind="verify",outcome="failed"} 2`,
		`aegis_challenges_total{kind="verify",outcome="rate_limited"} 1`,
		`aegis_challenges_total{kind="verify",outcome="solved"} 1`,
		`aegis_tokens_total{outcome="valid"} 1`,
		`aegis_tokens_total{outcome="binding_mismatch"} 1`,
		`aegis_tokens_total{outcome="replayed"} 1`,
		`aegis_tokens_total{outcome="malformed"} 1`,
		`aegis_behavior_trips_total{bucket="burst"} 1`,
		`aegis_behavior_trips_total{bucket="chal_fail"} 1`,
		`aegis_behavior_auto_bans_total{bucket="chal_fail"} 1`,
		`aegis_eval_duration_seconds_count 14`,
		`aegis_config_reload_errors_total 1`,
	} {
		if !strings.Contains(m1, want) {
			t.Fatalf("end-to-end /metrics missing %q:\n%s", want, m1)
		}
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run shutdown err: %v", err)
	}
}

func writeMetricsTestConfig(t *testing.T, originURL string) (string, string) {
	t.Helper()
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")
	if err := runKeygen([]string{"--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	cfgPath := filepath.Join(dir, "aegis.yaml")
	cfgYAML := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  enforcement: enforce
  proxy:
    routes:
      - name: default
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
        profile: web
identity:
  trusted_proxies: ["127.0.0.1/32"]
store:
  backend: bbolt
  path: %q
scoring:
  pow_difficulty:
    min: 4
    max: 8
policies:
  profiles:
    web:
      rules:
        - id: pow-gate
          cel: 'req.path == "/challenge-me"'
          weight: 60
behavior:
  enabled: true
  replay_threshold: 3
  buckets:
    - name: burst
      scope: ip
      limit: 5
      window: 5m
      score_delta: 35
    - name: chal_fail
      scope: ip
      event: challenge.failed
      limit: 1
      window: 1m
      score_delta: 80
      ban_ttl: 5m
challenge:
  token:
    signing_keys_file: %q
    bind_fields: ["ip_prefix", "ua"]
`, originURL, filepath.Join(dir, "aegis.db"), keysPath)
	mustWriteFile(t, cfgPath, cfgYAML)
	return cfgPath, cfgYAML
}

func startMetricsTestServer(ctx context.Context, t *testing.T, cancel context.CancelFunc, cfgPath string) (string, string, chan<- struct{}, <-chan struct{}, <-chan error) {
	t.Helper()
	addrsCh := make(chan [2]string, 1)
	reloadCh := make(chan struct{}, 1)
	reloadedCh := make(chan struct{}, 1)
	errCh := make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut:    io.Discard,
			reloadCh:  reloadCh,
			onReload:  func() { reloadedCh <- struct{}{} },
			waitDrain: func(time.Duration) {},
			onListen:  func(proxyAddr, adminAddr string) { addrsCh <- [2]string{proxyAddr, adminAddr} },
		})
	}()
	select {
	case addrs := <-addrsCh:
		return "http://" + addrs[0], "http://" + addrs[1], reloadCh, reloadedCh, errCh
	case err := <-errCh:
		t.Fatalf("run exited before listening: %v", err)
		return "", "", nil, nil, nil
	}
}

func assertStartupMetrics(t *testing.T, adminURL string) float64 {
	t.Helper()
	m0 := assertGET(t, adminURL+"/metrics", http.StatusOK)
	for _, want := range []string{
		fmt.Sprintf(`aegis_build_info{commit=%q,version=%q} 1`, commit, version),
		"aegis_config_last_reload_success_timestamp_seconds ",
		"go_goroutines ",
	} {
		if !strings.Contains(m0, want) {
			t.Fatalf("startup /metrics missing %q:\n%s", want, m0)
		}
	}
	ts := parseMetricFloat(t, m0, "aegis_config_last_reload_success_timestamp_seconds")
	if ts <= 0 {
		t.Fatalf("expected positive startup reload timestamp, got %v", ts)
	}
	return ts
}

func parseMetricFloat(t *testing.T, body, name string) float64 {
	t.Helper()
	prefix := name + " "
	for line := range strings.SplitSeq(body, "\n") {
		if val, ok := strings.CutPrefix(line, prefix); ok {
			f, err := strconv.ParseFloat(strings.TrimSpace(val), 64)
			if err != nil {
				t.Fatalf("parse %s=%q: %v", name, val, err)
			}
			return f
		}
	}
	t.Fatalf("metric %q not found in:\n%s", name, body)
	return 0
}

func exerciseChallengeAndTokenMetrics(t *testing.T, client *http.Client, proxyURL string) {
	t.Helper()
	assertClientStatus(t, client, proxyURL+"/", "198.51.100.1", "Browser/1", "", "", http.StatusOK)
	assertClientStatus(t, client, proxyURL+"/challenge-me", "198.51.100.2", "curl/8", "", "", http.StatusTooManyRequests)

	status, bodyCh := getClient(t, client, proxyURL+"/challenge-me", "198.51.100.3", "Mozilla/5.0", "text/html", "")
	if status != http.StatusForbidden {
		t.Fatalf("browser challenge status = %d, want 403", status)
	}
	for range 2 {
		if st, _ := postVerify(t, client, proxyURL, "198.51.100.50", "BadBot/1", "bad", "0"); st != http.StatusForbidden {
			t.Fatalf("bad /verify status = %d, want 403", st)
		}
	}
	if st, _ := postVerify(t, client, proxyURL, "198.51.100.50", "BadBot/1", "bad", "0"); st != http.StatusTooManyRequests {
		t.Fatalf("rate-limited /verify status = %d, want 429", st)
	}
	assertClientStatus(t, client, proxyURL+"/", "198.51.100.50", "BadBot/1", "", "", http.StatusForbidden)

	tok, nonce, diff := parseChallengeForm(t, bodyCh)
	st, cookies := postVerify(t, client, proxyURL, "198.51.100.3", "Mozilla/5.0", tok, solvePoW(t, nonce, diff))
	if st != http.StatusSeeOther {
		t.Fatalf("valid /verify status = %d, want 303", st)
	}
	passHdr := findCookieHeader(t, cookies, "aegis_pass")

	assertClientStatus(t, client, proxyURL+"/challenge-me", "198.51.100.3", "Mozilla/5.0", "text/html", passHdr, http.StatusOK)
	assertClientStatus(t, client, proxyURL+"/challenge-me", "198.51.100.3", "OtherBrowser/9", "text/html", passHdr, http.StatusForbidden)
	assertClientStatus(t, client, proxyURL+"/challenge-me", "198.51.100.3", "ThirdBrowser/9", "text/html", passHdr, http.StatusForbidden)
	assertClientStatus(t, client, proxyURL+"/", "198.51.100.4", "Browser/1", "", "aegis_pass=not-a-token", http.StatusOK)
}

func exerciseBehaviorAndDryRunMetrics(t *testing.T, client *http.Client, proxyURL, adminURL string) {
	t.Helper()
	for range 6 {
		_, _ = getClient(t, client, proxyURL+"/", "198.51.100.99", "FloodBot/1", "", "")
	}
	req, err := http.NewRequest(http.MethodPost, adminURL+"/api/v1/explain", strings.NewReader(`{"client_ip":"198.51.100.99","method":"GET","path":"/"}`))
	if err != nil {
		t.Fatalf("explain request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("explain: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explain status = %d, want 200", resp.StatusCode)
	}
}

func getClient(t *testing.T, client *http.Client, rawURL, ip, ua, accept, cookieHdr string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", ua)
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if cookieHdr != "" {
		req.Header.Set("Cookie", cookieHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Do(%s): %v", rawURL, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(raw)
}

func assertClientStatus(t *testing.T, client *http.Client, rawURL, ip, ua, accept, cookieHdr string, want int) {
	t.Helper()
	if got, _ := getClient(t, client, rawURL, ip, ua, accept, cookieHdr); got != want {
		t.Fatalf("GET %s (ip=%s ua=%s) status = %d, want %d", rawURL, ip, ua, got, want)
	}
}

func postVerify(t *testing.T, client *http.Client, proxyURL, ip, ua, token, sol string) (int, []*http.Cookie) {
	t.Helper()
	form := strings.NewReader(url.Values{"token": {token}, "solution": {sol}}.Encode())
	req, err := http.NewRequest(http.MethodPost, proxyURL+"/.well-known/aegis/verify", form)
	if err != nil {
		t.Fatalf("NewRequest verify: %v", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", ip)
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST verify: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Cookies()
}

func findCookieHeader(t *testing.T, cookies []*http.Cookie, name string) string {
	t.Helper()
	for _, ck := range cookies {
		if ck.Name == name {
			return ck.Name + "=" + ck.Value
		}
	}
	t.Fatalf("missing %s cookie", name)
	return ""
}

var (
	reNonce = regexp.MustCompile(`data-nonce="([^"]+)"`)
	reDiff  = regexp.MustCompile(`data-difficulty="([0-9]+)"`)
	reToken = regexp.MustCompile(`name="token" value="([^"]+)"`)
)

func parseChallengeForm(t *testing.T, html string) (token, nonce string, diff int) {
	t.Helper()
	mTok, mNonce, mDiff := reToken.FindStringSubmatch(html), reNonce.FindStringSubmatch(html), reDiff.FindStringSubmatch(html)
	if len(mTok) != 2 || len(mNonce) != 2 || len(mDiff) != 2 {
		t.Fatalf("failed to parse PoW form from HTML:\n%s", html)
	}
	d, err := strconv.Atoi(mDiff[1])
	if err != nil {
		t.Fatalf("parse difficulty: %v", err)
	}
	return mTok[1], mNonce[1], d
}

func solvePoW(t *testing.T, nonce string, bits int) string {
	t.Helper()
	for i := range 1 << 20 {
		s := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(nonce + ":" + s))
		if binary.BigEndian.Uint64(sum[:8])>>(64-bits) == 0 {
			return s
		}
	}
	t.Fatalf("could not solve %d-bit PoW", bits)
	return ""
}
