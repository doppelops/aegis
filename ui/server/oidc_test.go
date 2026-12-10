package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type fakeOIDCIdP struct {
	srv      *httptest.Server
	issuer   string
	key      *rsa.PrivateKey
	kid      string
	now      func() time.Time
	mu       map[string]fakeAuthCode
	nextID   fakeIDClaims
	badNonce string
}

type fakeAuthCode struct {
	nonce         string
	codeChallenge string
}

type fakeIDClaims struct {
	sub           string
	email         string
	emailVerified bool
	pref          string
	groups        []string
}

func newFakeOIDCIdP(t *testing.T, prefix ...string) *fakeOIDCIdP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pref := ""
	if len(prefix) > 0 {
		pref = prefix[0]
	}
	idp := &fakeOIDCIdP{
		key: key,
		kid: "k1",
		now: time.Now,
		mu:  make(map[string]fakeAuthCode),
	}
	mux := http.NewServeMux()
	discPath := "/.well-known/openid-configuration"
	if pref != "" {
		discPath = pref + ".well-known/openid-configuration"
	}
	mux.HandleFunc(discPath, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                idp.issuer,
			"authorization_endpoint":                idp.srv.URL + "/authorize",
			"token_endpoint":                        idp.srv.URL + "/token",
			"jwks_uri":                              idp.srv.URL + "/jwks",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", idp.serveJWKS)
	mux.HandleFunc("/token", idp.serveToken)
	idp.srv = httptest.NewServer(mux)
	idp.issuer = idp.srv.URL + pref
	t.Cleanup(idp.srv.Close)
	return idp
}

func (idp *fakeOIDCIdP) serveJWKS(w http.ResponseWriter, _ *http.Request) {
	pub := &idp.key.PublicKey
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"alg": "RS256",
			"use": "sig",
			"kid": idp.kid,
			"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
		}},
	})
}

func (idp *fakeOIDCIdP) serveToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	u, p, ok := r.BasicAuth()
	if !ok {
		u, p = r.Form.Get("client_id"), r.Form.Get("client_secret")
	}
	if u != "aegis-console" || p != "oidc-client-secret" {
		http.Error(w, "invalid client", http.StatusUnauthorized)
		return
	}
	entry, ok := idp.mu[r.Form.Get("code")]
	if !ok {
		http.Error(w, "unknown code", http.StatusBadRequest)
		return
	}
	sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != entry.codeChallenge {
		http.Error(w, "pkce mismatch", http.StatusBadRequest)
		return
	}
	nonce := entry.nonce
	if idp.badNonce != "" {
		nonce = idp.badNonce
	}
	now := idp.now().UTC()
	claims := map[string]any{
		"iss":                idp.issuer,
		"aud":                "aegis-console",
		"sub":                idp.nextID.sub,
		"email":              idp.nextID.email,
		"email_verified":     idp.nextID.emailVerified,
		"preferred_username": idp.nextID.pref,
		"groups":             idp.nextID.groups,
		"nonce":              nonce,
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": "tok-abc",
		"token_type":   "Bearer",
		"id_token":     idp.signJWT(claims),
	})
}

func (idp *fakeOIDCIdP) signJWT(claims map[string]any) string {
	hdrRaw, _ := json.Marshal(map[string]any{"alg": "RS256", "typ": "JWT", "kid": idp.kid})
	clRaw, _ := json.Marshal(claims)
	signing := base64.RawURLEncoding.EncodeToString(hdrRaw) + "." + base64.RawURLEncoding.EncodeToString(clRaw)
	sum := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, idp.key, crypto.SHA256, sum[:])
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func newTestOIDCServer(t *testing.T, idp *fakeOIDCIdP, defaultRole string) (*server, *time.Time) {
	t.Helper()
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	authPath := filepath.Join(t.TempDir(), "auth.yaml")
	yamlBody := "oidc:\n" +
		"  enabled: true\n" +
		"  provider_name: Authentik\n" +
		"  issuer_url: \"" + idp.issuer + "\"\n" +
		"  client_id: aegis-console\n" +
		"  client_secret: oidc-client-secret\n" +
		"  redirect_url: \"http://127.0.0.1:9095/auth/oidc/callback\"\n" +
		"  admin_emails:\n" +
		"    - alice@example.com\n" +
		"  read_only_groups:\n" +
		"    - aegis-viewers\n" +
		"  default_role: \"" + defaultRole + "\"\n"
	if err := os.WriteFile(authPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(config{
		listen:     "127.0.0.1:9095",
		aegisAddr:  upstream.URL,
		staticDir:  staticDir,
		authConfig: authPath,
		oidcHTTP:   idp.srv.Client(),
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	now := time.Now().UTC()
	srv.now = func() time.Time { return now }
	idp.now = srv.now
	return srv, &now
}

func startOIDCFlow(t *testing.T, srv *server, idp *fakeOIDCIdP) (state string, stateCookie *http.Cookie, code string) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/oidc/login", nil))
	if rec.Code != http.StatusFound || len(rec.Result().Cookies()) != 1 {
		t.Fatalf("oidc login = (%d, cookies=%d)", rec.Code, len(rec.Result().Cookies()))
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("nonce") == "" {
		t.Fatalf("missing PKCE/nonce params in auth redirect: %s", loc.RawQuery)
	}
	state = q.Get("state")
	ck := rec.Result().Cookies()[0]
	if ck.SameSite != http.SameSiteLaxMode {
		t.Fatalf("oidc state cookie SameSite = %v, want SameSiteLaxMode", ck.SameSite)
	}
	code = "code-" + state[:6]
	idp.mu[code] = fakeAuthCode{nonce: q.Get("nonce"), codeChallenge: q.Get("code_challenge")}
	return state, ck, code
}

func completeOIDCCallback(srv *server, reqURL string, ck *http.Cookie) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, reqURL, nil)
	if ck != nil {
		req.AddCookie(ck)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	return rec
}

func findSessionCookie(cookies []*http.Cookie) *http.Cookie {
	for _, c := range cookies {
		if c.Name == cookiePlainName && c.MaxAge >= 0 && c.Value != "" {
			return c
		}
	}
	return nil
}

func TestOIDCStartupValidation(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeCfg := func(body string) string {
		p := filepath.Join(t.TempDir(), "auth.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name string
		yaml string
	}{
		{"non-https non-loopback issuer", "oidc:\n  enabled: true\n  issuer_url: http://idp.example.com\n  client_id: id\n  client_secret: sec\n  redirect_url: https://ui.example.com/auth/oidc/callback\n  admin_emails: [a@b.com]\n"},
		{"non-https non-loopback redirect", "oidc:\n  enabled: true\n  issuer_url: https://idp.example.com\n  client_id: id\n  client_secret: sec\n  redirect_url: http://ui.example.com/auth/oidc/callback\n  admin_emails: [a@b.com]\n"},
		{"default_role admin forbidden", "oidc:\n  enabled: true\n  issuer_url: https://idp.example.com\n  client_id: id\n  client_secret: sec\n  redirect_url: https://ui.example.com/auth/oidc/callback\n  default_role: admin\n"},
		{"no role mapping", "oidc:\n  enabled: true\n  issuer_url: https://idp.example.com\n  client_id: id\n  client_secret: sec\n  redirect_url: https://ui.example.com/auth/oidc/callback\n"},
		{"oidc disabled and no users", "oidc:\n  enabled: false\n"},
	}
	for _, tc := range cases {
		if _, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, authConfig: writeCfg(tc.yaml)}, nil); err == nil {
			t.Fatalf("%s: expected startup error", tc.name)
		}
	}
}

func assertOIDCAuthRequiredAndMethods(t *testing.T, srv *server) {
	t.Helper()
	unauthRec := httptest.NewRecorder()
	srv.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/status", nil))
	if !srv.auth.required || unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("oidc-only unauth /api/v1/status = (req=%v, code=%d), want (true, 401)", srv.auth.required, unauthRec.Code)
	}
	meRec := httptest.NewRecorder()
	srv.ServeHTTP(meRec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil))
	var me authMeResponse
	if err := json.Unmarshal(meRec.Body.Bytes(), &me); err != nil || !me.Methods.OIDC || me.Methods.OIDCLabel != "Authentik" {
		t.Fatalf("unexpected /auth/me = %+v (err=%v)", me, err)
	}
}

func TestOIDCEndToEndRoles(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	srv, _ := newTestOIDCServer(t, idp, "")
	assertOIDCAuthRequiredAndMethods(t, srv)
	var me authMeResponse

	// 1. Verified admin email -> admin session minted with SameSiteStrictMode.
	idp.nextID = fakeIDClaims{sub: "u1", email: "Alice@example.com", emailVerified: true, pref: "alice"}
	state, ck, code := startOIDCFlow(t, srv, idp)
	cbRec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if cbRec.Code != http.StatusSeeOther || cbRec.Header().Get("Location") != "/" {
		t.Fatalf("admin oidc callback = (%d, loc=%q)", cbRec.Code, cbRec.Header().Get("Location"))
	}
	sess := findSessionCookie(cbRec.Result().Cookies())
	if sess == nil || sess.SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected OIDC session cookie = %+v, want SameSiteStrictMode", sess)
	}
	checkMe := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil)
	checkMe.AddCookie(sess)
	checkMeRec := httptest.NewRecorder()
	srv.ServeHTTP(checkMeRec, checkMe)
	_ = json.Unmarshal(checkMeRec.Body.Bytes(), &me)
	if !me.Authenticated || me.Role != roleAdmin || me.Via != "oidc" || me.User != "alice" {
		t.Fatalf("unexpected OIDC admin session: %+v", me)
	}

	// 2. Unverified email matching admin_emails MUST be denied.
	idp.nextID = fakeIDClaims{sub: "u2", email: "alice@example.com", emailVerified: false, pref: "spoof"}
	state, ck, code = startOIDCFlow(t, srv, idp)
	unverRec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if unverRec.Header().Get("Location") != "/?auth_error=access_denied" || findSessionCookie(unverRec.Result().Cookies()) != nil {
		t.Fatalf("unverified admin email = (%q, session=%v), want access_denied", unverRec.Header().Get("Location"), findSessionCookie(unverRec.Result().Cookies()))
	}

	// 3. Groups claim -> read-only session enforced against mutating API.
	idp.nextID = fakeIDClaims{sub: "u3", email: "viewer@other.com", emailVerified: true, groups: []string{"aegis-viewers"}}
	state, ck, code = startOIDCFlow(t, srv, idp)
	roRec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	roSess := findSessionCookie(roRec.Result().Cookies())
	if roSess == nil {
		t.Fatal("expected read-only session cookie via groups claim")
	}
	assertRoleStatus(t, srv, "oidc-viewer", roSess, http.MethodGet, "/api/v1/status", http.StatusOK)
	assertRoleStatus(t, srv, "oidc-viewer", roSess, http.MethodPost, "/api/v1/decisions", http.StatusForbidden)
}

func TestOIDCSecurityRejections(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	srv, nowPtr := newTestOIDCServer(t, idp, "")

	_, ck, code := startOIDCFlow(t, srv, idp)
	badState := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state=wrong&code="+code, ck)
	if badState.Header().Get("Location") != "/?auth_error=oidc_state" {
		t.Fatalf("tampered state location = %q", badState.Header().Get("Location"))
	}

	idp.badNonce = "wrong-nonce"
	idp.nextID = fakeIDClaims{sub: "u1", email: "alice@example.com", emailVerified: true}
	state, ck, code := startOIDCFlow(t, srv, idp)
	badNonce := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if badNonce.Header().Get("Location") != "/?auth_error=oidc_failed" {
		t.Fatalf("mismatched nonce location = %q", badNonce.Header().Get("Location"))
	}
	idp.badNonce = ""

	state, ck, code = startOIDCFlow(t, srv, idp)
	*nowPtr = nowPtr.Add(oidcStateTTL + time.Second)
	expired := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if expired.Header().Get("Location") != "/?auth_error=oidc_state" {
		t.Fatalf("expired state location = %q", expired.Header().Get("Location"))
	}

	denied := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?error=access_denied", nil)
	if denied.Header().Get("Location") != "/?auth_error=oidc_denied" {
		t.Fatalf("idp error location = %q", denied.Header().Get("Location"))
	}
}

func TestOIDCDefaultRoleAndDisabledRoutes(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	srv, _ := newTestOIDCServer(t, idp, roleReadOnly)
	idp.nextID = fakeIDClaims{sub: "u4", email: "guest@example.com", emailVerified: true}
	state, ck, code := startOIDCFlow(t, srv, idp)
	rec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if findSessionCookie(rec.Result().Cookies()) == nil {
		t.Fatal("expected read-only default_role session")
	}

	// Unlisted user with empty default_role is denied (access_denied) and state cookie is cleared.
	denySrv, _ := newTestOIDCServer(t, idp, "")
	idp.nextID = fakeIDClaims{sub: "u5", email: "outsider@example.com", emailVerified: true}
	dState, dCk, dCode := startOIDCFlow(t, denySrv, idp)
	denyRec := completeOIDCCallback(denySrv, "http://127.0.0.1:9095/auth/oidc/callback?state="+dState+"&code="+dCode, dCk)
	if denyRec.Header().Get("Location") != "/?auth_error=access_denied" || findSessionCookie(denyRec.Result().Cookies()) != nil {
		t.Fatalf("unlisted empty default_role = (%q, session=%v), want access_denied", denyRec.Header().Get("Location"), findSessionCookie(denyRec.Result().Cookies()))
	}
	cleared := false
	for _, c := range denyRec.Result().Cookies() {
		if c.Name == oidcCookiePlain && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("expected single-use OIDC state cookie to be cleared (MaxAge < 0) on callback")
	}

	// Disabled OIDC routes return 404.
	noOIDC, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: srv.staticRoot.Name()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = noOIDC.Close() }()
	rec404 := httptest.NewRecorder()
	noOIDC.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/oidc/login", nil))
	if rec404.Code != http.StatusNotFound {
		t.Fatalf("disabled oidc route = %d, want 404", rec404.Code)
	}
}

func TestOIDCTrailingSlashIssuer(t *testing.T) {
	idp := newFakeOIDCIdP(t, "/application/o/aegis/")
	srv, _ := newTestOIDCServer(t, idp, "")
	idp.nextID = fakeIDClaims{sub: "u-slash", email: "alice@example.com", emailVerified: true, pref: "alice"}
	state, ck, code := startOIDCFlow(t, srv, idp)
	rec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
	if findSessionCookie(rec.Result().Cookies()) == nil {
		t.Fatalf("trailing-slash issuer failed: loc=%q", rec.Header().Get("Location"))
	}
}

func TestOIDCSubjectIsolationFromLocalAdmin(t *testing.T) {
	idp := newFakeOIDCIdP(t)
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(upstream.Close)

	authPath := filepath.Join(t.TempDir(), "auth.yaml")
	yamlBody := "oidc:\n" +
		"  enabled: true\n" +
		"  issuer_url: \"" + idp.issuer + "\"\n" +
		"  client_id: aegis-console\n" +
		"  client_secret: oidc-client-secret\n" +
		"  redirect_url: \"http://127.0.0.1:9095/auth/oidc/callback\"\n" +
		"  default_role: read-only\n"
	if err := os.WriteFile(authPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := newServer(config{
		listen:     "127.0.0.1:9095",
		aegisAddr:  upstream.URL,
		staticDir:  staticDir,
		password:   "local-admin-123",
		authConfig: authPath,
		oidcHTTP:   idp.srv.Client(),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	localAdminCk := loginTestUser(t, srv, "admin", "local-admin-123")
	idp.nextID = fakeIDClaims{sub: "stranger-99", email: "stranger@example.com", emailVerified: true, pref: "admin"}
	for i := range maxRevokedPerUser + 5 {
		state, ck, code := startOIDCFlow(t, srv, idp)
		cbRec := completeOIDCCallback(srv, "http://127.0.0.1:9095/auth/oidc/callback?state="+state+"&code="+code, ck)
		roCk := findSessionCookie(cbRec.Result().Cookies())
		if roCk == nil {
			t.Fatalf("iter %d missing OIDC session", i)
		}
		outReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/logout", nil)
		outReq.Header.Set("Sec-Fetch-Site", "same-origin")
		outReq.AddCookie(roCk)
		srv.ServeHTTP(httptest.NewRecorder(), outReq)
	}

	assertRoleStatus(t, srv, "local-admin", localAdminCk, http.MethodGet, "/api/v1/status", http.StatusOK)
}
