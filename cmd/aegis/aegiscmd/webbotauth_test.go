package aegiscmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/feeds/webbotauth"
)

func signE2ERequest(t *testing.T, priv ed25519.PrivateKey, host, agentURL, keyID string) (sigInput, sig, agent string) {
	t.Helper()
	now := time.Now().Unix()
	params := fmt.Sprintf(`("@authority" "signature-agent");created=%d;expires=%d;keyid=%q;tag="web-bot-auth"`, now-10, now+120, keyID)
	base := fmt.Sprintf("\"@authority\": %s\n\"signature-agent\": %q\n\"@signature-params\": %s", strings.ToLower(host), agentURL, params)
	rawSig := ed25519.Sign(priv, []byte(base))
	return "sig1=" + params, "sig1=:" + base64.StdEncoding.EncodeToString(rawSig) + ":", fmt.Sprintf("%q", agentURL)
}

func doSignedBotReq(t *testing.T, client *http.Client, url, sigIn, sig, agent string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.10")
	req.Header.Set("User-Agent", "GPTBot/1.0")
	req.Header.Set("Signature-Input", sigIn)
	req.Header.Set("Signature", sig)
	req.Header.Set("Signature-Agent", agent)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("signed request: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func postManualBan(t *testing.T, client *http.Client, adminURL, ip string) {
	t.Helper()
	body := fmt.Sprintf(`{"scope":"ip","key":%q,"action":"deny","ttl":"5m","reason":"manual-block"}`, ip)
	req, _ := http.NewRequest(http.MethodPost, adminURL+"/api/v1/decisions", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer super-secret-admin-bearer-token-0123456789")
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/decisions: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("ban status = %d, want 201", resp.StatusCode)
	}
}

func TestWebBotAuthEndToEndVerifyBypassAndManualDenyPrecedence(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	dir := t.TempDir()
	jwksPath, tokenPath, cfgPath := filepath.Join(dir, "crawler-jwks.json"), filepath.Join(dir, "admin.token"), filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, jwksPath, fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"}]}`, base64.RawURLEncoding.EncodeToString(pub)))
	mustWriteFile(t, tokenPath, "super-secret-admin-bearer-token-0123456789")
	agentURL := "https://verified-bot.example.com/.well-known/http-message-signatures-directory"
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  admin: {writable: true, token_file: %q}
  proxy: {routes: [{name: app, upstream: %q}]}
identity: {trusted_proxies: ["127.0.0.1/32"]}
web_bot_auth:
  enabled: true
  hosts: ["127.0.0.1"]
  directories: [{name: verified-bot, agent: %q, path: %q, action: allow}]
policies:
  profiles:
    default:
      rules: [{id: deny-bots, cel: 'req.ua.contains("GPTBot")', action: deny}]
`, tokenPath, origin.URL, agentURL, jwksPath))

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

	// 1. Unsigned GPTBot is denied (403) by policy.
	assertClientStatus(t, client, proxyURL+"/", "198.51.100.10", "GPTBot/1.0", "text/html", "", http.StatusForbidden)

	// 2. Cryptographically signed GPTBot passes Web Bot Auth (200 OK).
	sigIn, sig, agent := signE2ERequest(t, priv, addrs[0], agentURL, webbotauth.Thumbprint(pub))
	if st := doSignedBotReq(t, client, proxyURL+"/", sigIn, sig, agent); st != http.StatusOK {
		t.Fatalf("signed GPTBot status = %d, want 200", st)
	}

	// 3. Tampered signature fails verification -> policy denies (403) and increments invalid counter.
	badSig := "sig1=:" + base64.StdEncoding.EncodeToString(make([]byte, 64)) + ":"
	if st := doSignedBotReq(t, client, proxyURL+"/", sigIn, badSig, agent); st != http.StatusForbidden {
		t.Fatalf("tampered GPTBot status = %d, want 403", st)
	}

	waitForMetricsSubstring(t, client, adminURL, `aegis_web_bot_auth_total{result="verified"} 1`)
	waitForMetricsSubstring(t, client, adminURL, `aegis_web_bot_auth_total{result="invalid"} 1`)

	// 4. Manual operator Deny in StateStore overrides even a cryptographically verified Web Bot Auth signature.
	postManualBan(t, client, adminURL, "198.51.100.10")
	if st := doSignedBotReq(t, client, proxyURL+"/", sigIn, sig, agent); st != http.StatusForbidden {
		t.Fatalf("manually banned signed GPTBot status = %d, want 403", st)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}

func TestWebBotAuthRemoteDirectoryEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	fetchedCh := make(chan struct{}, 2)
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/broken" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q,"use":"sig"}]}`, base64.RawURLEncoding.EncodeToString(pub)))
		select {
		case fetchedCh <- struct{}{}:
		default:
		}
	}))
	defer jwksSrv.Close()

	dirURL := jwksSrv.URL + "/.well-known/http-message-signatures-directory"
	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy: {routes: [{name: app, upstream: %q}]}
identity: {trusted_proxies: ["127.0.0.1/32"]}
web_bot_auth:
  enabled: true
  hosts: ["127.0.0.1"]
  directories:
    - {name: remote-bot, url: %q, allow_insecure_http: true, refresh_interval: 1m}
    - {name: broken-bot, url: %q, allow_insecure_http: true, refresh_interval: 1m}
policies:
  profiles:
    default:
      rules: [{id: deny-bots, cel: 'req.ua.contains("GPTBot")', action: deny}]
`, origin.URL, dirURL, jwksSrv.URL+"/broken"))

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
		t.Fatal("timed out waiting for remote JWKS directory fetch")
	}

	// Poll briefly (via request, no time.Sleep) until synced snapshot commits.
	sigIn, sig, agent := signE2ERequest(t, priv, addrs[0], dirURL, webbotauth.Thumbprint(pub))
	deadline := time.Now().Add(5 * time.Second)
	for doSignedBotReq(t, client, proxyURL+"/", sigIn, sig, agent) != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("signed request against remote JWKS never returned 200")
		}
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_web_bot_auth_total{result="verified"}`)
	waitForMetricsSubstring(t, client, adminURL, `aegis_web_bot_auth_refresh_errors_total{directory="broken-bot"}`)
	dryYAML := fmt.Sprintf("version: 1\nserver:\n  proxy: {routes: [{name: app, upstream: %q}]}\nweb_bot_auth:\n  enabled: true\n  directories: [{name: dry, url: \"https://192.0.2.1/.well-known/http-message-signatures-directory\"}]\n", origin.URL)
	assertDryValidateValid(t, client, adminURL, dryYAML)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
