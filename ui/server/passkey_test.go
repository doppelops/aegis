package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/go-webauthn/webauthn/webauthn"
	"golang.org/x/crypto/bcrypt"
)

const (
	testWebAuthnRPID   = "console.example.test"
	testWebAuthnOrigin = "https://console.example.test"
)

type softPasskey struct {
	key        *ecdsa.PrivateKey
	credID     []byte
	userHandle []byte
	rpID       string
}

func newSoftPasskey(t *testing.T, idSeed byte, userHandle []byte) *softPasskey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	credID := []byte("cred-id-0000000" + string([]byte{'a' + idSeed}))
	return &softPasskey{key: priv, credID: credID, userHandle: userHandle, rpID: testWebAuthnRPID}
}

func (a *softPasskey) b64ID() string {
	return base64.RawURLEncoding.EncodeToString(a.credID)
}

func (a *softPasskey) cosePubKey(t *testing.T) []byte {
	t.Helper()
	pubBytes, err := a.key.PublicKey.Bytes()
	if err != nil || len(pubBytes) != 65 || pubBytes[0] != 0x04 {
		t.Fatalf("encode P-256 public key: %v (len=%d)", err, len(pubBytes))
	}
	coseMap := map[int]any{1: 2, 3: -7, -1: 1, -2: pubBytes[1:33], -3: pubBytes[33:65]}
	raw, err := cbor.Marshal(coseMap)
	if err != nil {
		t.Fatalf("marshal COSE key: %v", err)
	}
	return raw
}

func (a *softPasskey) makeAttestation(t *testing.T, challengeB64, origin string, counter uint32) []byte {
	return a.makeAttestationWithTransports(t, challengeB64, origin, counter, nil)
}

func (a *softPasskey) makeAttestationWithTransports(t *testing.T, challengeB64, origin string, counter uint32, transports []string) []byte {
	return a.makeAttestationWithCOSEKey(t, challengeB64, origin, counter, transports, a.cosePubKey(t))
}

func (a *softPasskey) makeAttestationWithCOSEKey(t *testing.T, challengeB64, origin string, counter uint32, transports []string, coseKey []byte) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(a.rpID))
	authData := make([]byte, 0, 55+len(a.credID)+len(coseKey))
	authData = append(authData, rpHash[:]...)
	authData = append(authData, 0x45) // UP | UV | AT
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], counter)
	authData = append(authData, cnt[:]...)
	authData = append(authData, make([]byte, 16)...) // zero AAGUID
	if len(a.credID) > 0xffff {
		t.Fatalf("credential ID too large: %d", len(a.credID))
	}
	var idLen [2]byte
	binary.BigEndian.PutUint16(idLen[:], uint16(len(a.credID)&0xffff))
	authData = append(authData, idLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, coseKey...)

	attObj, err := cbor.Marshal(struct {
		Format   string         `cbor:"fmt"`
		AuthData []byte         `cbor:"authData"`
		AttStmt  map[string]any `cbor:"attStmt"`
	}{Format: "none", AuthData: authData, AttStmt: map[string]any{}})
	if err != nil {
		t.Fatalf("marshal attestationObject: %v", err)
	}
	clientJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})
	resp := map[string]any{
		"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientJSON),
	}
	if transports != nil {
		resp["transports"] = transports
	}
	body, _ := json.Marshal(map[string]any{
		"id":       a.b64ID(),
		"rawId":    a.b64ID(),
		"type":     "public-key",
		"response": resp,
	})
	return body
}

func (a *softPasskey) makeAssertion(t *testing.T, challengeB64, origin string, counter uint32, withHandle bool) []byte {
	return a.makeAssertionWithFlags(t, challengeB64, origin, counter, 0x05, withHandle)
}

func (a *softPasskey) makeAssertionWithFlags(t *testing.T, challengeB64, origin string, counter uint32, flags byte, withHandle bool) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(a.rpID))
	authData := make([]byte, 0, 37)
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var cnt [4]byte
	binary.BigEndian.PutUint32(cnt[:], counter)
	authData = append(authData, cnt[:]...)

	clientJSON, _ := json.Marshal(map[string]string{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	clientHash := sha256.Sum256(clientJSON)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	sig, err := ecdsa.SignASN1(rand.Reader, a.key, digest[:])
	if err != nil {
		t.Fatalf("sign assertion: %v", err)
	}
	resp := map[string]any{
		"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
		"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientJSON),
		"signature":         base64.RawURLEncoding.EncodeToString(sig),
	}
	if withHandle {
		resp["userHandle"] = base64.RawURLEncoding.EncodeToString(a.userHandle)
	}
	body, _ := json.Marshal(map[string]any{
		"id":       a.b64ID(),
		"rawId":    a.b64ID(),
		"type":     "public-key",
		"response": resp,
	})
	return body
}

const testPasswordBody = `{"password":"test-pass-1"}`

// testPasswordHash stays the same for a whole run, like a hash in a real auth.yaml.
var testPasswordHash = sync.OnceValues(func() ([]byte, error) {
	return bcrypt.GenerateFromPassword([]byte("test-pass-1"), bcrypt.MinCost)
})

func buildPasskeyUsersYAML(t *testing.T, storePath string, users []struct{ name, role string }) string {
	t.Helper()
	h, err := testPasswordHash()
	if err != nil {
		t.Fatalf("bcrypt: %v", err)
	}
	var sb strings.Builder
	sb.WriteString("users:\n")
	for _, u := range users {
		sb.WriteString("  - username: " + u.name + "\n    role: " + u.role + "\n    password_hash: \"" + string(h) + "\"\n")
	}
	sb.WriteString("passkeys:\n  enabled: true\n  rp_id: " + testWebAuthnRPID + "\n  rp_display_name: Aegis Test\n  rp_origins:\n    - " + testWebAuthnOrigin + "\n  store_file: \"" + storePath + "\"\n")
	return sb.String()
}

func setupPasskeyServer(t *testing.T, authYAML string) *server {
	t.Helper()
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	authPath := filepath.Join(t.TempDir(), "auth.yaml")
	if err := os.WriteFile(authPath, []byte(authYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	srv, err := newServer(config{
		listen:       "127.0.0.1:9095",
		aegisAddr:    upstream.URL,
		staticDir:    staticDir,
		authConfig:   authPath,
		allowedHosts: testWebAuthnRPID,
		cookieSecure: "true",
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	return srv
}

func doPasskeyReq(srv *server, method, reqPath string, body []byte, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	return doPasskeyReqFrom(srv, "", method, reqPath, body, cookies...)
}

func doPasskeyReqFrom(srv *server, remoteAddr, method, reqPath string, body []byte, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var rBody io.Reader
	if body != nil {
		rBody = strings.NewReader(string(body))
	}
	req := httptest.NewRequest(method, testWebAuthnOrigin+reqPath, rBody)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	if isMutatingMethod(method) {
		req.Header.Set("Origin", testWebAuthnOrigin)
	}
	for _, c := range cookies {
		if c != nil {
			req.AddCookie(c)
		}
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func loginPasskeyTestUser(t *testing.T, srv *server, user string) *http.Cookie {
	t.Helper()
	rec := doPasskeyReq(srv, http.MethodPost, "/auth/login", []byte(`{"username":"`+user+`","password":"test-pass-1"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("password login(%s) status=%d body=%s", user, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if strings.Contains(c.Name, "session") {
			return c
		}
	}
	t.Fatalf("missing session cookie for %s", user)
	return nil
}

func findCookie(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == name && c.Value != "" {
			return c
		}
	}
	return nil
}

func extractChallenge(t *testing.T, body []byte) string {
	t.Helper()
	var env struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(body, &env); err != nil || env.PublicKey.Challenge == "" {
		t.Fatalf("decode challenge from %q: %v", string(body), err)
	}
	return env.PublicKey.Challenge
}

func beginAndFinishRegister(t *testing.T, srv *server, sess *http.Cookie, a *softPasskey, label string, counter uint32) *httptest.ResponseRecorder {
	t.Helper()
	beginRec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(testPasswordBody), sess)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("register/begin status=%d body=%s", beginRec.Code, beginRec.Body.String())
	}
	ceremony := findCookie(beginRec, webauthnCookieSecure)
	if ceremony == nil {
		t.Fatal("missing ceremony cookie on register/begin")
	}
	att := a.makeAttestation(t, extractChallenge(t, beginRec.Body.Bytes()), testWebAuthnOrigin, counter)
	return doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/finish?label="+label, att, sess, ceremony)
}

func assertPasskeyLogin(t *testing.T, srv *server, a *softPasskey, origin string, counter uint32, flags byte) (*httptest.ResponseRecorder, *http.Cookie) {
	t.Helper()
	beginRec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/login/begin", []byte("{}"))
	if beginRec.Code != http.StatusOK {
		t.Fatalf("login/begin status=%d body=%s", beginRec.Code, beginRec.Body.String())
	}
	ceremony := findCookie(beginRec, webauthnCookieSecure)
	if ceremony == nil {
		t.Fatal("missing ceremony cookie on login/begin")
	}
	assertion := a.makeAssertionWithFlags(t, extractChallenge(t, beginRec.Body.Bytes()), origin, counter, flags, true)
	finishRec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/login/finish", assertion, ceremony)
	return finishRec, ceremony
}

func TestPasskeyConfigValidation(t *testing.T) {
	staticDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600)
	h, _ := bcrypt.GenerateFromPassword([]byte("test-pass-1"), bcrypt.MinCost)
	storePath := filepath.Join(t.TempDir(), "passkeys.json")

	writeAuth := func(yamlBody string) string {
		p := filepath.Join(t.TempDir(), "auth.yaml")
		if err := os.WriteFile(p, []byte(yamlBody), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	userBlock := "users:\n  - username: alice\n    role: admin\n    password_hash: \"" + string(h) + "\"\n"
	badConfigs := []string{
		userBlock + "passkeys:\n  enabled: true\n  rp_origins: [\"https://console.example.test\"]\n  store_file: \"" + storePath + "\"\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: \"console.example.test:443\"\n  rp_origins: [\"https://console.example.test\"]\n  store_file: \"" + storePath + "\"\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: console.example.test\n  store_file: \"" + storePath + "\"\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: console.example.test\n  rp_origins: [\"http://console.example.test\"]\n  store_file: \"" + storePath + "\"\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: console.example.test\n  rp_origins: [\"https://console.example.test/ui\"]\n  store_file: \"" + storePath + "\"\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: console.example.test\n  rp_origins: [\"https://console.example.test\"]\n",
		userBlock + "passkeys:\n  enabled: true\n  rp_id: console.example.test\n  rp_origins: [\"https://console.example.test\"]\n  store_file: \"/nonexistent/aegis-passkeys-dir/keys.json\"\n",
		"oidc:\n  enabled: true\n  issuer_url: https://idp.example.test\n  client_id: c\n  client_secret: s\n  redirect_url: https://console.example.test/auth/oidc/callback\n  default_role: read-only\npasskeys:\n  enabled: true\n  rp_id: console.example.test\n  rp_origins: [\"https://console.example.test\"]\n  store_file: \"" + storePath + "\"\n",
	}
	for i, body := range badConfigs {
		if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, authConfig: writeAuth(body)}, nil); err == nil {
			t.Fatalf("case %d: expected startup failure", i)
		}
	}

	// Disabled passkeys returns 404.
	disabledSrv := setupPasskeyServer(t, userBlock)
	if rec := doPasskeyReq(disabledSrv, http.MethodGet, "/auth/passkeys", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("disabled /auth/passkeys expected 404, got %d", rec.Code)
	}
}

func TestPasskeyRegisterPersistAndLogin(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	cfgYAML := buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleAdmin},
		{"bob", roleReadOnly},
	})
	srv := setupPasskeyServer(t, cfgYAML)

	aliceSess := loginPasskeyTestUser(t, srv, "alice")
	bobSess := loginPasskeyTestUser(t, srv, "bob")

	aliceKey := newSoftPasskey(t, 1, userWebAuthnID("alice"))
	regRec := beginAndFinishRegister(t, srv, aliceSess, aliceKey, "Work+Key", 1)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register/finish status=%d body=%s", regRec.Code, regRec.Body.String())
	}
	info, err := os.Stat(storePath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("store file perms = %v (err=%v), want 0600", info.Mode().Perm(), err)
	}

	// Duplicate credential ID across accounts is rejected with 409.
	if dupRec := beginAndFinishRegister(t, srv, bobSess, aliceKey, "Clone", 1); dupRec.Code != http.StatusConflict {
		t.Fatalf("duplicate credID expected 409, got %d (%s)", dupRec.Code, dupRec.Body.String())
	}

	// Restart server pointing at the same storePath -> persistence works.
	restarted := setupPasskeyServer(t, cfgYAML)

	// Discoverable login (empty username, userHandle included).
	assertDiscoverableAndTargetedLogin(t, restarted, aliceKey)
}

func assertDiscoverableAndTargetedLogin(t *testing.T, restarted *server, aliceKey *softPasskey) {
	t.Helper()
	// Login/begin must always be discoverable (no allowCredentials even if username sent).
	enumRec := doPasskeyReq(restarted, http.MethodPost, "/auth/passkey/login/begin", []byte(`{"username":"alice"}`))
	if enumRec.Code != http.StatusOK || strings.Contains(enumRec.Body.String(), "allowCredentials") {
		t.Fatalf("login/begin leaked allowCredentials or failed: %d %s", enumRec.Code, enumRec.Body.String())
	}

	discRec, usedCeremony := assertPasskeyLogin(t, restarted, aliceKey, testWebAuthnOrigin, 2, 0x05)
	if discRec.Code != http.StatusOK {
		t.Fatalf("discoverable login status=%d body=%s", discRec.Code, discRec.Body.String())
	}
	var me authMeResponse
	_ = json.Unmarshal(discRec.Body.Bytes(), &me)
	if me.User != "alice" || me.Role != roleAdmin || me.Via != "passkey" {
		t.Fatalf("unexpected passkey /auth/login payload = %+v", me)
	}
	sessCookie := findCookie(discRec, cookieSecureName)
	if sessCookie == nil || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected SameSite=Strict session cookie, got %+v", sessCookie)
	}

	// Replaying the ceremony cookie fails immediately (single-use challenge).
	replayAssertion := aliceKey.makeAssertion(t, "ignored", testWebAuthnOrigin, 3, true)
	if replayRec := doPasskeyReq(restarted, http.MethodPost, "/auth/passkey/login/finish", replayAssertion, usedCeremony); replayRec.Code != http.StatusBadRequest {
		t.Fatalf("ceremony replay expected 400, got %d", replayRec.Code)
	}

	// Tap-only assertion (UP=0x01 without UV=0x04) must fail 401.
	if upOnlyRec, _ := assertPasskeyLogin(t, restarted, aliceKey, testWebAuthnOrigin, 3, 0x01); upOnlyRec.Code != http.StatusUnauthorized {
		t.Fatalf("UP-only assertion expected 401, got %d", upOnlyRec.Code)
	}

	// Second valid login updates last_used_at, while wrong origin fails 401.
	secondRec, _ := assertPasskeyLogin(t, restarted, aliceKey, testWebAuthnOrigin, 4, 0x05)
	if secondRec.Code != http.StatusOK {
		t.Fatalf("second passkey login status=%d body=%s", secondRec.Code, secondRec.Body.String())
	}
	listRec := doPasskeyReq(restarted, http.MethodGet, "/auth/passkeys", nil, findCookie(secondRec, cookieSecureName))
	var listed struct {
		Passkeys []passkeySummary `json:"passkeys"`
	}
	_ = json.Unmarshal(listRec.Body.Bytes(), &listed)
	if len(listed.Passkeys) != 1 || listed.Passkeys[0].LastUsedAt == nil {
		t.Fatalf("expected 1 persisted passkey with last_used_at, got %+v", listed.Passkeys)
	}
	if badOriginRec, _ := assertPasskeyLogin(t, restarted, aliceKey, "https://evil.example", 5, 0x05); badOriginRec.Code != http.StatusUnauthorized {
		t.Fatalf("bad origin expected 401, got %d", badOriginRec.Code)
	}
}

func TestPasskeyReadOnlyRoleAndLiveDowngrade(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv1 := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleAdmin},
		{"bob", roleReadOnly},
	}))

	// Read-only user registers and logs in via passkey -> retains read-only role.
	bobSess := loginPasskeyTestUser(t, srv1, "bob")
	bobKey := newSoftPasskey(t, 2, userWebAuthnID("bob"))
	if rec := beginAndFinishRegister(t, srv1, bobSess, bobKey, "BobKey", 1); rec.Code != http.StatusCreated {
		t.Fatalf("bob register failed: %d %s", rec.Code, rec.Body.String())
	}
	bobLoginRec, _ := assertPasskeyLogin(t, srv1, bobKey, testWebAuthnOrigin, 2, 0x05)
	if bobLoginRec.Code != http.StatusOK {
		t.Fatalf("bob login failed: %d %s", bobLoginRec.Code, bobLoginRec.Body.String())
	}
	var bobMe authMeResponse
	_ = json.Unmarshal(bobLoginRec.Body.Bytes(), &bobMe)
	if bobMe.Role != roleReadOnly {
		t.Fatalf("bob passkey role = %q, want read-only", bobMe.Role)
	}
	bobPasskeySess := findCookie(bobLoginRec, cookieSecureName)
	if putRec := doPasskeyReq(srv1, http.MethodPut, "/api/v1/config", []byte("mode: enforce\n"), bobPasskeySess); putRec.Code != http.StatusForbidden {
		t.Fatalf("bob read-only passkey PUT expected 403, got %d", putRec.Code)
	}

	// Admin registers, then auth.yaml is updated downgrading alice -> read-only.
	aliceSess := loginPasskeyTestUser(t, srv1, "alice")
	aliceKey := newSoftPasskey(t, 1, userWebAuthnID("alice"))
	if rec := beginAndFinishRegister(t, srv1, aliceSess, aliceKey, "AliceKey", 1); rec.Code != http.StatusCreated {
		t.Fatalf("alice register failed: %d", rec.Code)
	}

	downgraded := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleReadOnly},
	}))
	downRec, _ := assertPasskeyLogin(t, downgraded, aliceKey, testWebAuthnOrigin, 2, 0x05)
	if downRec.Code != http.StatusOK {
		t.Fatalf("downgraded alice login failed: %d", downRec.Code)
	}
	var downMe authMeResponse
	_ = json.Unmarshal(downRec.Body.Bytes(), &downMe)
	if downMe.Role != roleReadOnly {
		t.Fatalf("downgraded alice role = %q, want read-only", downMe.Role)
	}

	// Deleted user cannot log in even with existing credential in store_file.
	removed := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"bob", roleReadOnly},
	}))
	if rec, _ := assertPasskeyLogin(t, removed, aliceKey, testWebAuthnOrigin, 4, 0x05); rec.Code != http.StatusUnauthorized {
		t.Fatalf("removed user expected 401, got %d", rec.Code)
	}
}

func TestPasskeyCloneDetectionAndSyncedZeroCounter(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleAdmin},
	}))
	aliceSess := loginPasskeyTestUser(t, srv, "alice")

	// Synced passkey (counter 0 -> 0 -> 0) stays valid.
	syncedKey := newSoftPasskey(t, 3, userWebAuthnID("alice"))
	if rec := beginAndFinishRegister(t, srv, aliceSess, syncedKey, "Synced", 0); rec.Code != http.StatusCreated {
		t.Fatalf("register synced failed: %d", rec.Code)
	}
	for i := range 2 {
		if rec, _ := assertPasskeyLogin(t, srv, syncedKey, testWebAuthnOrigin, 0, 0x05); rec.Code != http.StatusOK {
			t.Fatalf("synced zero-counter login %d failed: %d %s", i, rec.Code, rec.Body.String())
		}
	}

	// Hardware counter passkey: 1 -> 2 allowed, 2 -> 2 and 2 -> 1 rejected.
	hwKey := newSoftPasskey(t, 4, userWebAuthnID("alice"))
	if rec := beginAndFinishRegister(t, srv, aliceSess, hwKey, "YubiKey", 1); rec.Code != http.StatusCreated {
		t.Fatalf("register hw failed: %d", rec.Code)
	}
	if rec, _ := assertPasskeyLogin(t, srv, hwKey, testWebAuthnOrigin, 2, 0x05); rec.Code != http.StatusOK {
		t.Fatalf("advancing counter 1->2 failed: %d", rec.Code)
	}
	if rec, _ := assertPasskeyLogin(t, srv, hwKey, testWebAuthnOrigin, 2, 0x05); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stalled counter 2->2 expected 401, got %d", rec.Code)
	}
	if rec, _ := assertPasskeyLogin(t, srv, hwKey, testWebAuthnOrigin, 1, 0x05); rec.Code != http.StatusUnauthorized {
		t.Fatalf("regressed counter 2->1 expected 401, got %d", rec.Code)
	}
}

func TestPasskeyCrossUserOIDCAndFloodIsolation(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleAdmin},
		{"bob", roleReadOnly},
	}))
	aliceSess := loginPasskeyTestUser(t, srv, "alice")
	bobSess := loginPasskeyTestUser(t, srv, "bob")

	aliceKey := newSoftPasskey(t, 5, userWebAuthnID("alice"))
	regRec := beginAndFinishRegister(t, srv, aliceSess, aliceKey, "AliceKey", 0)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d", regRec.Code)
	}
	var created passkeySummary
	_ = json.Unmarshal(regRec.Body.Bytes(), &created)

	// Bob cannot list or delete Alice's passkey.
	bobList := doPasskeyReq(srv, http.MethodGet, "/auth/passkeys", nil, bobSess)
	if !strings.Contains(bobList.Body.String(), `"passkeys":[]`) {
		t.Fatalf("bob expected empty passkeys list, got %s", bobList.Body.String())
	}
	if delRec := doPasskeyReq(srv, http.MethodDelete, "/auth/passkeys?id="+created.ID, nil, bobSess); delRec.Code != http.StatusNotFound {
		t.Fatalf("bob deleting alice key expected 404, got %d", delRec.Code)
	}

	// Forged OIDC session with colliding User="alice" must get 403 on passkey management.
	w := httptest.NewRecorder()
	srv.mintSessionCookie(w, "oidc:stranger", "alice", roleAdmin, "oidc")
	oidcCookie := findCookie(w, cookieSecureName)
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/auth/passkeys"},
		{http.MethodPost, "/auth/passkey/register/begin"},
	} {
		if rec := doPasskeyReq(srv, tc.method, tc.path, []byte("{}"), oidcCookie); rec.Code != http.StatusForbidden {
			t.Fatalf("OIDC user on %s %s expected 403, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Single IP flooding login/begin is throttled at maxPasskeyBeginPerIP without blocking other IPs or registration.
	for i := range maxPasskeyBeginPerIP {
		if rec := doPasskeyReqFrom(srv, "198.51.100.20:1000", http.MethodPost, "/auth/passkey/login/begin", []byte("{}")); rec.Code != http.StatusOK {
			t.Fatalf("login/begin %d expected 200, got %d", i, rec.Code)
		}
	}
	if rec := doPasskeyReqFrom(srv, "198.51.100.20:1001", http.MethodPost, "/auth/passkey/login/begin", []byte("{}")); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("single IP login/begin flood expected 429, got %d", rec.Code)
	}
	if rec := doPasskeyReqFrom(srv, "203.0.113.20:1002", http.MethodPost, "/auth/passkey/login/begin", []byte("{}")); rec.Code != http.StatusOK {
		t.Fatalf("second IP login/begin expected 200, got %d", rec.Code)
	}
	assertDistributedLoginBeginIsolation(t, srv, aliceSess)
}

func assertDistributedLoginBeginIsolation(t *testing.T, srv *server, aliceSess *http.Cookie) {
	t.Helper()
	// Distributed login/begin flood across distinct IPs evicts oldest ceremonies without blocking authenticated registration.
	for i := range 280 {
		ip := fmt.Sprintf("198.51.100.%d:%d", 30+(i/maxPasskeyBeginPerIP), 2000+i)
		if rec := doPasskeyReqFrom(srv, ip, http.MethodPost, "/auth/passkey/login/begin", []byte("{}")); rec.Code != http.StatusOK {
			t.Fatalf("distributed login/begin %d expected 200 (evicting oldest), got %d", i, rec.Code)
		}
	}
	if rec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(testPasswordBody), aliceSess); rec.Code != http.StatusOK {
		t.Fatalf("register/begin after login flood expected 200, got %d", rec.Code)
	}
	if rec := doPasskeyReqFrom(srv, "203.0.113.21:1003", http.MethodPost, "/auth/passkey/login/begin", []byte("{}")); rec.Code != http.StatusOK {
		t.Fatalf("follow-up login/begin after flood expected 200, got %d", rec.Code)
	}
}

func TestPasskeyStoreSanitizationAndSizeLimit(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"bob", roleReadOnly},
	}))
	bobSess := loginPasskeyTestUser(t, srv, "bob")

	beginRec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(testPasswordBody), bobSess)
	if beginRec.Code != http.StatusOK {
		t.Fatalf("register/begin failed: %d", beginRec.Code)
	}
	ceremony := findCookie(beginRec, webauthnCookieSecure)
	bloat := make([]string, 0, 2002)
	bloat = append(bloat, "usb", "bogus-transport", "usb")
	for range 2000 {
		bloat = append(bloat, "")
	}
	bobKey := newSoftPasskey(t, 6, userWebAuthnID("bob"))
	att := bobKey.makeAttestationWithTransports(t, extractChallenge(t, beginRec.Body.Bytes()), testWebAuthnOrigin, 1, bloat)
	finRec := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/finish?label=TrimTest", att, bobSess, ceremony)
	if finRec.Code != http.StatusCreated {
		t.Fatalf("register/finish with bloated transports failed: %d %s", finRec.Code, finRec.Body.String())
	}

	raw, err := os.ReadFile(storePath) //nolint:gosec // G304: reads test temp passkey store
	if err != nil {
		t.Fatalf("read storePath: %v", err)
	}
	if len(raw) > 4096 || strings.Contains(string(raw), "bogus-transport") {
		t.Fatalf("store was not sanitized/bounded (len=%d)", len(raw))
	}
	srv.auth.passkeys.mu.Lock()
	if got := srv.auth.passkeys.keys[0].Credential.Transport; len(got) != 1 || got[0] != "usb" {
		srv.auth.passkeys.mu.Unlock()
		t.Fatalf("transports = %v, want [usb]", got)
	}
	// Oversized store refuses saveLocked rather than bricks next startup.
	srv.auth.passkeys.keys[0].Credential.PublicKey = bytes.Repeat([]byte{'A'}, maxPasskeyStoreBytes)
	err = srv.auth.passkeys.saveLocked()
	srv.auth.passkeys.mu.Unlock()
	if err == nil || !strings.Contains(err.Error(), "size limit") {
		t.Fatalf("oversized saveLocked expected size-limit error, got %v", err)
	}
}

func TestPasskeyPublicKeySizeCap(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"bob", roleReadOnly},
	}))
	bobSess := loginPasskeyTestUser(t, srv, "bob")

	// Oversized COSE public key (> maxPasskeyPubKeyBytes) is rejected during registration and store load.
	beginBig := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(testPasswordBody), bobSess)
	if beginBig.Code != http.StatusOK {
		t.Fatalf("register/begin oversized key failed: %d", beginBig.Code)
	}
	bigCeremony := findCookie(beginBig, webauthnCookieSecure)
	bigKey := newSoftPasskey(t, 7, userWebAuthnID("bob"))
	pubBytes, _ := bigKey.key.PublicKey.Bytes()
	paddedCOSE, err := cbor.Marshal(map[int]any{
		1: 2, 3: -7, -1: 1, -2: pubBytes[1:33], -3: pubBytes[33:65],
		99: bytes.Repeat([]byte{'X'}, maxPasskeyPubKeyBytes+64),
	})
	if err != nil {
		t.Fatalf("marshal padded COSE key: %v", err)
	}
	bigAtt := bigKey.makeAttestationWithCOSEKey(t, extractChallenge(t, beginBig.Body.Bytes()), testWebAuthnOrigin, 1, nil, paddedCOSE)
	bigFin := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/finish?label=BigKey", bigAtt, bobSess, bigCeremony)
	if bigFin.Code != http.StatusBadRequest {
		t.Fatalf("oversized public key register/finish = %d (%s), want 400", bigFin.Code, bigFin.Body.String())
	}

	tamperedPath := filepath.Join(t.TempDir(), "tampered.json")
	tampered, _ := json.Marshal([]storedPasskey{{ID: "big", User: "bob", Credential: webauthn.Credential{ID: []byte("big"), PublicKey: bytes.Repeat([]byte{'A'}, maxPasskeyPubKeyBytes+1)}}})
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPasskeyStore(tamperedPath); err == nil || !strings.Contains(err.Error(), "public key exceeds") {
		t.Fatalf("loadPasskeyStore oversized public key = %v, want size-limit error", err)
	}
}

func TestDeletingPasskeyInvalidatesItsSession(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "passkeys.json")
	srv := setupPasskeyServer(t, buildPasskeyUsersYAML(t, storePath, []struct{ name, role string }{
		{"alice", roleAdmin},
	}))
	pwSess := loginPasskeyTestUser(t, srv, "alice")

	// Register a passkey and sign in with it.
	regBegin := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/begin", []byte(testPasswordBody), pwSess)
	regCer := findCookie(regBegin, webauthnCookieSecure)
	key := newSoftPasskey(t, 8, userWebAuthnID("alice"))
	att := key.makeAttestation(t, extractChallenge(t, regBegin.Body.Bytes()), testWebAuthnOrigin, 1)
	regFin := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/register/finish?label=Laptop", att, pwSess, regCer)
	if regFin.Code != http.StatusCreated {
		t.Fatalf("register/finish = %d (%s)", regFin.Code, regFin.Body.String())
	}
	var created passkeySummary
	_ = json.Unmarshal(regFin.Body.Bytes(), &created)

	loginBegin := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/login/begin", []byte("{}"))
	loginCer := findCookie(loginBegin, webauthnCookieSecure)
	assertion := key.makeAssertion(t, extractChallenge(t, loginBegin.Body.Bytes()), testWebAuthnOrigin, 2, true)
	loginFin := doPasskeyReq(srv, http.MethodPost, "/auth/passkey/login/finish", assertion, loginCer)
	if loginFin.Code != http.StatusOK {
		t.Fatalf("login/finish = %d (%s)", loginFin.Code, loginFin.Body.String())
	}
	pkSess := findCookie(loginFin, cookieSecureName)
	if pkSess == nil {
		t.Fatal("missing passkey session cookie")
	}

	// Passkey session works before deletion.
	if rec := doPasskeyReq(srv, http.MethodGet, "/api/v1/status", nil, pkSess); rec.Code != http.StatusOK {
		t.Fatalf("passkey session before delete = %d, want 200", rec.Code)
	}
	// Delete the passkey via password session.
	if rec := doPasskeyReq(srv, http.MethodDelete, "/auth/passkeys?id="+created.ID, nil, pwSess); rec.Code != http.StatusNoContent {
		t.Fatalf("delete passkey = %d, want 204", rec.Code)
	}
	// Passkey session is immediately rejected while password session stays valid.
	if rec := doPasskeyReq(srv, http.MethodGet, "/api/v1/status", nil, pkSess); rec.Code != http.StatusUnauthorized {
		t.Fatalf("passkey session after delete = %d, want 401", rec.Code)
	}
	if rec := doPasskeyReq(srv, http.MethodGet, "/api/v1/status", nil, pwSess); rec.Code != http.StatusOK {
		t.Fatalf("password session after passkey delete = %d, want 200", rec.Code)
	}
}
