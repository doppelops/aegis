package aegiscmd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeAnubisKeyset(t *testing.T, path string) {
	t.Helper()
	var out, errBuf bytes.Buffer
	if err := runKeygen([]string{"--out", path}, &out, &errBuf); err != nil {
		t.Fatalf("runKeygen: %v (%s)", err, errBuf.String())
	}
}

func solvePoWNonce(nonce string, bits int) string {
	full, rem := bits/8, uint(bits%8)
	mask := byte(0xff << (8 - rem))
	for i := 0; ; i++ {
		sol := strconv.Itoa(i)
		sum := sha256.Sum256([]byte(nonce + ":" + sol))
		ok := true
		for j := range full {
			if sum[j] != 0 {
				ok = false
				break
			}
		}
		if ok && (rem == 0 || sum[full]&mask == 0) {
			return sol
		}
	}
}

func explainReq(t *testing.T, client *http.Client, adminURL, body string) map[string]any {
	t.Helper()
	resp, err := client.Post(adminURL+"/api/v1/explain", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/v1/explain: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explain status=%d body=%s", resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode explain: %v", err)
	}
	return out
}

func anubisDoReq(t *testing.T, client *http.Client, target string, hdrs map[string]string, cookies ...*http.Cookie) (int, string, http.Header) {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
	for k, v := range hdrs {
		req.Header.Set(k, v)
	}
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), resp.Header
}

func assertAnubisPoWSolve(t *testing.T, client *http.Client, proxyURL, adminURL string) {
	t.Helper()
	if code, _, _ := anubisDoReq(t, client, proxyURL+"/app", map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "application/json"}); code != http.StatusTooManyRequests {
		t.Fatalf("non-browser CHALLENGE got %d, want 429", code)
	}
	ex := explainReq(t, client, adminURL, `{"client_ip":"203.0.113.1","method":"GET","path":"/app","user_agent":"Mozilla/5.0"}`)
	if ex["action"] != "pow" || ex["difficulty"] != float64(8) || ex["reason"] != "policy:anubis:browser-pow" {
		t.Fatalf("explain /app = %+v, want pow difficulty=8 reason=policy:anubis:browser-pow", ex)
	}
	code, html, hdr := anubisDoReq(t, client, proxyURL+"/app", map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"})
	if code != http.StatusForbidden || hdr.Get("Cache-Control") != "no-store, private" {
		t.Fatalf("browser PoW challenge got code=%d cc=%q", code, hdr.Get("Cache-Control"))
	}
	tokMatch := regexp.MustCompile(`name="token" value="([^"]+)"`).FindStringSubmatch(html)
	nonceMatch := regexp.MustCompile(`data-nonce="([^"]+)"`).FindStringSubmatch(html)
	if len(tokMatch) != 2 || len(nonceMatch) != 2 {
		t.Fatalf("could not extract token/nonce from PoW HTML: %s", html)
	}
	form := url.Values{"token": {tokMatch[1]}, "solution": {solvePoWNonce(nonceMatch[1], 8)}}
	vReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, proxyURL+"/.well-known/aegis/verify", strings.NewReader(form.Encode()))
	vReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	vReq.Header.Set("User-Agent", "Mozilla/5.0")
	vResp, err := client.Do(vReq)
	if err != nil {
		t.Fatalf("POST /verify: %v", err)
	}
	_ = vResp.Body.Close()
	if vResp.StatusCode != http.StatusSeeOther || len(vResp.Cookies()) == 0 {
		t.Fatalf("/verify got status=%d cookies=%d, want 303 + pass cookie", vResp.StatusCode, len(vResp.Cookies()))
	}
	if code, body, _ := anubisDoReq(t, client, proxyURL+"/app", map[string]string{"User-Agent": "Mozilla/5.0", "Accept": "text/html"}, vResp.Cookies()...); code != http.StatusOK || body != "origin-ok" {
		t.Fatalf("follow-up with pass cookie got code=%d body=%q, want 200", code, body)
	}
}

func assertAnubisMatchers(t *testing.T, client *http.Client, proxyURL, adminURL string) {
	t.Helper()
	if code, body, _ := anubisDoReq(t, client, proxyURL+"/public/info", map[string]string{"User-Agent": "EvilBot/1.0"}); code != http.StatusOK || body != "origin-ok" {
		t.Fatalf("ALLOW /public/info got code=%d body=%q", code, body)
	}
	for _, tc := range []struct {
		name string
		hdrs map[string]string
	}{
		{"user_agent_regex", map[string]string{"User-Agent": "EvilBot/1.0"}},
		{"remote_addresses", map[string]string{"X-Forwarded-For": "198.51.100.42"}},
		{"headers_regex", map[string]string{"X-Bad": "yes"}},
	} {
		if code, _, _ := anubisDoReq(t, client, proxyURL+"/secret", tc.hdrs); code != http.StatusForbidden {
			t.Fatalf("DENY %s got %d, want 403", tc.name, code)
		}
	}
	if code, body, hdr := anubisDoReq(t, client, proxyURL+"/refresh/page", map[string]string{"Accept": "text/html"}); code != http.StatusForbidden || hdr.Get("Cache-Control") != "no-store, private" || !strings.Contains(body, `http-equiv="refresh"`) {
		t.Fatalf("metarefresh got code=%d cc=%q", code, hdr.Get("Cache-Control"))
	}
	exW := explainReq(t, client, adminURL, `{"client_ip":"203.0.113.9","method":"GET","path":"/weigh"}`)
	if exW["action"] != "pow" || exW["score"] != float64(45) {
		t.Fatalf("explain /weigh = %+v, want action=pow score=45", exW)
	}
}

func assertAnubisValidateAndReload(t *testing.T, client *http.Client, proxyURL, adminURL, anubisPath, cfgYAML string, watchTick chan<- time.Time, polledCh, reloadedCh <-chan struct{}) {
	t.Helper()
	valYAML := strings.Replace(cfgYAML, strconv.Quote(anubisPath), `"/nonexistent/never-probed-botPolicies.yaml"`, 1)
	valReq, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, adminURL+"/api/v1/config/validate", strings.NewReader(valYAML))
	valReq.Header.Set("Content-Type", "application/yaml")
	valResp, err := client.Do(valReq)
	if err != nil {
		t.Fatalf("POST /api/v1/config/validate: %v", err)
	}
	valBody, _ := io.ReadAll(valResp.Body)
	_ = valResp.Body.Close()
	if valResp.StatusCode != http.StatusOK || !strings.Contains(string(valBody), `"valid":true`) {
		t.Fatalf("validate with nonexistent anubis_imports got status=%d body=%s", valResp.StatusCode, valBody)
	}
	if err := os.WriteFile(anubisPath, []byte("bots:\n  - name: deny-public\n    path_regex: \"^/public/\"\n    action: DENY\n"), 0o600); err != nil {
		t.Fatalf("update botPolicies.yaml: %v", err)
	}
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	if code, _, _ := anubisDoReq(t, client, proxyURL+"/public/info", nil); code != http.StatusForbidden {
		t.Fatalf("after watch_reload /public/info got %d, want 403", code)
	}
	if err := os.WriteFile(anubisPath, []byte("bots:\n  - name: bad\n    path_regex: \"(\"\n    action: DENY\n"), 0o600); err != nil {
		t.Fatalf("write corrupt botPolicies.yaml: %v", err)
	}
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	if code, _, _ := anubisDoReq(t, client, proxyURL+"/public/info", nil); code != http.StatusForbidden {
		t.Fatalf("after corrupt reload /public/info got %d, want 403 preserved", code)
	}
	if metrics := httpGetBody(t, client, adminURL+"/metrics"); !strings.Contains(metrics, "aegis_config_reload_errors_total 1") {
		t.Fatalf("metrics missing reload error after corrupt botPolicies.yaml:\n%s", metrics)
	}
}

func TestAnubisImportEndToEnd(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	keysPath, anubisPath, cfgPath := filepath.Join(dir, "keys.json"), filepath.Join(dir, "botPolicies.yaml"), filepath.Join(dir, "aegis.yaml")
	writeAnubisKeyset(t, keysPath)
	anubisYAML := `bots:
  - name: allow-public
    path_regex: "^/public/"
    action: ALLOW
  - name: deny-evil-ua
    user_agent_regex: "(?i)evilbot"
    action: DENY
  - name: deny-bad-cidr
    remote_addresses: ["198.51.100.0/24"]
    action: DENY
  - name: deny-bad-header
    headers_regex: {X-Bad: "^yes$"}
    action: DENY
  - name: refresh-route
    expression: 'path.startsWith("/refresh")'
    action: CHALLENGE
    challenge: {algorithm: metarefresh, difficulty: 1}
  - name: browser-pow
    expression:
      all: ['userAgent.contains("Mozilla")', 'path == "/app"']
    action: CHALLENGE
    challenge: {algorithm: fast, difficulty: 2}
  - name: weigh-client
    expression: 'remoteAddress == "203.0.113.9" && path == "/weigh"'
    action: WEIGH
    weight: {adjust: 45}
`
	if err := os.WriteFile(anubisPath, []byte(anubisYAML), 0o600); err != nil {
		t.Fatalf("write botPolicies.yaml: %v", err)
	}
	cfgYAML := "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  watch_reload: true\n  watch_interval: 1s\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(origin.URL) + "}\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\nscoring:\n  pow_difficulty: {min: 4, max: 20}\nchallenge:\n  token:\n    bind_fields: [\"ip_prefix\", \"ua\"]\n    signing_keys_file: " + strconv.Quote(keysPath) + "\nstore:\n  backend: bbolt\n  path: " + strconv.Quote(filepath.Join(dir, "state.db")) + "\npolicies:\n  anubis_imports: [" + strconv.Quote(anubisPath) + "]\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write aegis.yaml: %v", err)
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

	var addrs [2]string
	select {
	case addrs = <-listenCh:
	case err := <-errCh:
		t.Fatalf("run failed before listen: %v", err)
	}
	proxyURL, adminURL := "http://"+addrs[0], "http://"+addrs[1]
	client := &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	assertAnubisMatchers(t, client, proxyURL, adminURL)
	assertAnubisPoWSolve(t, client, proxyURL, adminURL)
	assertAnubisValidateAndReload(t, client, proxyURL, adminURL, anubisPath, cfgYAML, watchTick, polledCh, reloadedCh)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}

func TestAnubisImportChallengeKeysFailClosed(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer origin.Close()

	chalPath := filepath.Join(dir, "chal.yaml")
	if err := os.WriteFile(chalPath, []byte("bots:\n  - name: c\n    path_regex: \"^/\"\n    action: CHALLENGE\n"), 0o600); err != nil {
		t.Fatalf("write chal.yaml: %v", err)
	}
	mkCfg := func(importPath string) string {
		p := filepath.Join(dir, filepath.Base(importPath)+".aegis.yaml")
		yml := "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(origin.URL) + "}\npolicies:\n  anubis_imports: [" + strconv.Quote(importPath) + "]\n"
		if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
			t.Fatalf("write cfg: %v", err)
		}
		return p
	}

	if err := run(context.Background(), nil, cliConfig{configPath: mkCfg(chalPath)}, runHooks{logOut: io.Discard}); err == nil || !strings.Contains(err.Error(), "signing_keys_file") {
		t.Fatalf("run(CHALLENGE without keys) err = %v, want signing_keys_file error", err)
	}

	denyPath := filepath.Join(dir, "deny.yaml")
	if err := os.WriteFile(denyPath, []byte("bots:\n  - name: d\n    path_regex: \"^/bad\"\n    action: DENY\n"), 0o600); err != nil {
		t.Fatalf("write deny.yaml: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	listenCh, errCh := make(chan [2]string, 1), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: mkCfg(denyPath)}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { listenCh <- [2]string{p, a} },
		})
	}()
	select {
	case <-listenCh:
	case err := <-errCh:
		t.Fatalf("run(ALLOW/DENY-only without keys) failed before listen: %v", err)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run(ALLOW/DENY-only without keys) err = %v, want nil", err)
	}
}
