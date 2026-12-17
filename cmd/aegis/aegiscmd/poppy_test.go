package aegiscmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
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

var b64url = base64.RawURLEncoding

// es256 signs a compact JWS of header and claims with key.
func es256(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	in := b64url.EncodeToString(h) + "." + b64url.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + b64url.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

func jwkOf(pub *ecdsa.PublicKey) map[string]any {
	b, _ := pub.Bytes()
	return map[string]any{"kty": "EC", "crv": "P-256", "x": b64url.EncodeToString(b[1:33]), "y": b64url.EncodeToString(b[33:])}
}

// poppyAgent is a Personal Agent served over TLS: its client metadata and JWKS, and a way to sign
// sessions for a site.
type poppyAgent struct {
	id            string
	signing, dlgd *ecdsa.PrivateKey
	n             int
}

func newPoppyAgent(t *testing.T) (*poppyAgent, *httptest.Server) {
	t.Helper()
	a := &poppyAgent{}
	a.signing, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	a.dlgd, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mux := http.NewServeMux()
	ts := httptest.NewTLSServer(mux)
	t.Cleanup(ts.Close)
	a.id = ts.URL + "/client.json"
	mux.HandleFunc("/client.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"client_id": a.id, "jwks_uri": ts.URL + "/jwks.json"})
	})
	key := jwkOf(&a.signing.PublicKey)
	key["kid"] = "k1"
	mux.HandleFunc("/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{key}})
	})
	return a, ts
}

// session is a fresh Session JWT for GET https://<authority><path>.
func (a *poppyAgent) session(t *testing.T, authority, path string) string {
	t.Helper()
	now := time.Now().Unix()
	cnf := jwkOf(&a.dlgd.PublicKey)
	dlg := es256(t, a.signing, map[string]any{"typ": "poppy-delegation+jwt", "alg": "ES256", "kid": "k1"},
		map[string]any{"iss": a.id, "iat": now - 60, "exp": now + 3600, "jti": "d1", "cnf": map[string]any{"jwk": cnf}})
	thumbIn, _ := json.Marshal(cnf) // encoding/json sorts the keys: crv, kty, x, y (RFC 7638)
	thumb := sha256.Sum256(thumbIn)
	a.n++
	return es256(t, a.dlgd, map[string]any{"typ": "poppy-session+jwt", "alg": "ES256", "kid": b64url.EncodeToString(thumb[:]), "poppy_dlg": dlg},
		map[string]any{"iss": a.id, "aud": "https://" + authority, "sid": "s1", "sub": "u1", "jti": fmt.Sprintf("j%d", a.n),
			"htm": "GET", "htu": "https://" + authority + path, "iat": now})
}

func poppyGet(t *testing.T, client *http.Client, url, session string) int {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.20")
	req.Header.Set("User-Agent", "Muse-PersonalAgent/0.3")
	req.Header.Set("Poppy-Session", session)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// A verified Poppy session lets its agent past a rule that denies the User-Agent (allow_verified),
// Events name it agent:<client_id host>, a forged session is not let through, and a manual ban
// still wins.
func TestPoppyEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-ok") }))
	defer origin.Close()
	agent, agentSrv := newPoppyAgent(t)
	poppyHTTPClient = agentSrv.Client()
	t.Cleanup(func() { poppyHTTPClient = nil })
	dir := t.TempDir()
	tokenPath, cfgPath := filepath.Join(dir, "admin.token"), filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, tokenPath, "super-secret-admin-bearer-token-0123456789")
	mustWriteFile(t, cfgPath, fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  admin: {writable: true, token_file: %q}
  proxy: {routes: [{name: app, upstream: %q}]}
identity: {trusted_proxies: ["127.0.0.1/32"]}
poppy: {enabled: true, allowed_clients: [%q], allow_verified: true}
policies:
  profiles:
    default:
      rules: [{id: deny-agent, cel: 'req.ua.contains("Muse")', action: deny}]
`, tokenPath, origin.URL, agent.id))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, errCh := make(chan [2]string, 1), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { listenCh <- [2]string{p, a} }, waitDrain: func(time.Duration) {},
		})
	}()
	addrs := <-listenCh
	proxyURL, adminURL := "http://"+addrs[0], "http://"+addrs[1]
	client := &http.Client{Timeout: 5 * time.Second}

	// The agent's keys are read in the background: until then its session is unchecked and the rule denies it.
	status := 0
	for deadline := time.Now().Add(5 * time.Second); status != http.StatusOK && time.Now().Before(deadline); {
		status = poppyGet(t, client, proxyURL+"/", agent.session(t, addrs[0], "/"))
	}
	if status != http.StatusOK {
		t.Fatalf("verified session status = %d, want 200", status)
	}
	if st := poppyGet(t, client, proxyURL+"/", "forged.session.jwt"); st != http.StatusForbidden {
		t.Fatalf("forged session status = %d, want 403", st)
	}
	if st := poppyGet(t, client, proxyURL+"/other", agent.session(t, addrs[0], "/")); st != http.StatusForbidden {
		t.Fatalf("session for another address status = %d, want 403", st)
	}
	waitForMetricsSubstring(t, client, adminURL, `aegis_poppy_sessions_total{result="verified"} 1`)
	waitForMetricsSubstring(t, client, adminURL, `aegis_poppy_sessions_total{result="invalid"} 2`)

	req, _ := http.NewRequest(http.MethodGet, adminURL+"/api/v1/events?entity=agent:127.0.0.1", nil)
	req.Header.Set("Authorization", "Bearer super-secret-admin-bearer-token-0123456789")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `"entity_kind":"agent"`) || !strings.Contains(string(body), "poppy:verified") {
		t.Fatalf("events for agent:127.0.0.1: %s", body)
	}

	postManualBan(t, client, adminURL, "198.51.100.20")
	if st := poppyGet(t, client, proxyURL+"/", agent.session(t, addrs[0], "/")); st != http.StatusForbidden {
		t.Fatalf("manually banned verified agent status = %d, want 403", st)
	}
	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run returned error: %v", err)
	}
}
