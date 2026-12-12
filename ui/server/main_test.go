package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBFFSecurityHostRebindingTransportCSRFLogoutAndSSE(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>aegis-ui</html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	// 1. Fail-closed checks: unauth non-loopback listen, cleartext non-loopback AEGIS_ADDR, http+mTLS, socket+mTLS.
	for _, tc := range []struct {
		name string
		cfg  config
	}{
		{"unauth non-loopback listen", config{listen: "0.0.0.0:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir}},
		{"non-loopback cleartext aegis", config{listen: "127.0.0.1:9095", aegisAddr: "http://192.0.2.10:9090", staticDir: staticDir}},
		{"http with mTLS", config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", caCert: "/a", clientCert: "/b", clientKey: "/c", staticDir: staticDir}},
		{"socket with mTLS", config{listen: "127.0.0.1:9095", aegisSocket: "/tmp/a.sock", caCert: "/a", staticDir: staticDir}},
	} {
		if _, err := newServer(tc.cfg, nil); err == nil {
			t.Fatalf("%s: expected error, got nil", tc.name)
		}
	}

	// 2. Multi-line token file reads first active token line cleanly (supports rotation).
	tokFile := filepath.Join(t.TempDir(), "admin.tokens")
	if err := os.WriteFile(tokFile, []byte("\nactive-tok-1\nold-tok-2\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer active-tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Header.Get("Cookie") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.URL.Path == "/api/v1/events" {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = io.WriteString(w, "event: request.allowed\ndata: {\"kind\":\"request.allowed\",\"score\":0}\n\n")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ready":true,"mode":"proxy","enforcement":"enforce","routes":1,"uptime_seconds":5}`)
	}))
	defer upstream.Close()

	srv, err := newServer(config{
		listen:    "127.0.0.1:9095",
		aegisAddr: upstream.URL,
		tokenFile: tokFile,
		staticDir: staticDir,
		password:  "op-pass-123",
	}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	// DNS rebinding Host rejected even before auth.
	rebindReq := httptest.NewRequest(http.MethodGet, "http://rebind.evil:9095/api/v1/status", nil)
	recRebind := httptest.NewRecorder()
	srv.ServeHTTP(recRebind, rebindReq)
	if recRebind.Code != http.StatusForbidden {
		t.Fatalf("DNS rebind Host = %d, want 403", recRebind.Code)
	}

	// Path traversal under /api/v1/ rejected.
	travReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/../../metrics", nil)
	recTrav := httptest.NewRecorder()
	srv.ServeHTTP(recTrav, travReq)
	if recTrav.Code != http.StatusBadRequest {
		t.Fatalf("path traversal = %d, want 400", recTrav.Code)
	}

	// Mutation missing both Origin and Sec-Fetch-Site fails closed (CSRF).
	noOrig := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", bytes.NewBufferString(`{"password":"op-pass-123"}`))
	recNoOrig := httptest.NewRecorder()
	srv.ServeHTTP(recNoOrig, noOrig)
	if recNoOrig.Code != http.StatusForbidden {
		t.Fatalf("missing Origin/Sec-Fetch-Site = %d, want 403", recNoOrig.Code)
	}

	// Valid same-origin login mints session cookie with Cache-Control: no-store.
	loginReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/login", bytes.NewBufferString(`{"password":"op-pass-123"}`))
	loginReq.Header.Set("Origin", "http://127.0.0.1:9095")
	recLogin := httptest.NewRecorder()
	srv.ServeHTTP(recLogin, loginReq)
	if recLogin.Code != http.StatusOK || len(recLogin.Result().Cookies()) != 1 || !strings.Contains(recLogin.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("login = %d cookies=%d cc=%q", recLogin.Code, len(recLogin.Result().Cookies()), recLogin.Header().Get("Cache-Control"))
	}
	cookie := recLogin.Result().Cookies()[0]

	// Authenticated /api/v1/status & named SSE /api/v1/events succeed.
	stReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/status", nil)
	stReq.AddCookie(cookie)
	recSt := httptest.NewRecorder()
	srv.ServeHTTP(recSt, stReq)
	if recSt.Code != http.StatusOK || !strings.Contains(recSt.Body.String(), `"ready":true`) {
		t.Fatalf("authed /api/v1/status = (%d, %q)", recSt.Code, recSt.Body.String())
	}
	sseReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/events?stream=1", nil)
	sseReq.AddCookie(cookie)
	recSSE := httptest.NewRecorder()
	srv.ServeHTTP(recSSE, sseReq)
	if recSSE.Code != http.StatusOK || !strings.Contains(recSSE.Body.String(), "event: request.allowed") {
		t.Fatalf("SSE /api/v1/events = (%d, %q)", recSSE.Code, recSSE.Body.String())
	}

	// Logout bumps session epoch and invalidates previously issued cookie server-side!
	outReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:9095/auth/logout", nil)
	outReq.Header.Set("Sec-Fetch-Site", "same-origin")
	outReq.AddCookie(cookie)
	recOut := httptest.NewRecorder()
	srv.ServeHTTP(recOut, outReq)
	if recOut.Code != http.StatusNoContent {
		t.Fatalf("logout = %d, want 204", recOut.Code)
	}
	reusedReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/status", nil)
	reusedReq.AddCookie(cookie)
	recReused := httptest.NewRecorder()
	srv.ServeHTTP(recReused, reusedReq)
	if recReused.Code != http.StatusUnauthorized {
		t.Fatalf("reused post-logout cookie = %d, want 401", recReused.Code)
	}

	// Anonymous non-loopback console with cookieSecure=true (default behind HTTPS SSO) must still reject http:// Origin.
	ssoSrv, err := newServer(config{
		listen:         "0.0.0.0:9095",
		aegisAddr:      upstream.URL,
		tokenFile:      tokFile,
		staticDir:      staticDir,
		allowAnonymous: true,
		allowedHosts:   "console.example.com",
		cookieSecure:   "true",
	}, nil)
	if err != nil {
		t.Fatalf("newServer (SSO): %v", err)
	}
	defer func() { _ = ssoSrv.Close() }()

	httpOriginReq := httptest.NewRequest(http.MethodPut, "http://console.example.com/api/v1/config", bytes.NewBufferString("version: 1\n"))
	httpOriginReq.Header.Set("Origin", "http://console.example.com")
	recHTTPOrigin := httptest.NewRecorder()
	ssoSrv.ServeHTTP(recHTTPOrigin, httpOriginReq)
	if recHTTPOrigin.Code != http.StatusForbidden {
		t.Fatalf("anonymous cookieSecure=true http Origin = %d, want 403", recHTTPOrigin.Code)
	}

	httpsOriginReq := httptest.NewRequest(http.MethodPut, "http://console.example.com/api/v1/config", bytes.NewBufferString("version: 1\n"))
	httpsOriginReq.Header.Set("Origin", "https://console.example.com")
	recHTTPSOrigin := httptest.NewRecorder()
	ssoSrv.ServeHTTP(recHTTPSOrigin, httpsOriginReq)
	if recHTTPSOrigin.Code == http.StatusForbidden {
		t.Fatalf("anonymous cookieSecure=true https Origin = %d, want non-403", recHTTPSOrigin.Code)
	}
}

func TestBFFMTLSEnvPEMHandshake(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>ok</html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}
	caPEM, srvCert, cliCertPEM, cliKeyPEM := makeTestMTLS(t)

	// Mutual exclusion: setting both file path and PEM env must fail closed.
	if _, err := newServer(config{
		listen: "127.0.0.1:9095", aegisAddr: "https://127.0.0.1:9090", staticDir: staticDir,
		caCert: "/tmp/ca.crt", caCertPEM: string(caPEM), clientCertPEM: string(cliCertPEM), clientKeyPEM: string(cliKeyPEM),
	}, nil); err == nil {
		t.Fatal("expected error when both caCert and caCertPEM are set")
	}

	caPool := x509.NewCertPool()
	caPool.AppendCertsFromPEM(caPEM)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ready":true}`)
	}))
	upstream.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
		Certificates: []tls.Certificate{srvCert},
	}
	upstream.StartTLS()
	defer upstream.Close()

	srv, err := newServer(config{
		listen:        "127.0.0.1:9095",
		aegisAddr:     upstream.URL,
		tokenEnv:      "tok-123",
		caCertPEM:     base64.StdEncoding.EncodeToString(caPEM),
		clientCertPEM: strings.ReplaceAll(string(cliCertPEM), "\n", `\n`),
		clientKeyPEM:  string(cliKeyPEM),
		staticDir:     staticDir,
	}, nil)
	if err != nil {
		t.Fatalf("newServer mTLS env PEM: %v", err)
	}
	defer func() { _ = srv.Close() }()

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/api/v1/status", nil)
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ready":true`) {
		t.Fatalf("mTLS env PEM status = (%d, %q), want 200 ready=true", rec.Code, rec.Body.String())
	}
}

func TestDisallowedHostBrowserHTMLAPIClientsAndLogRateLimit(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(staticDir, "index.html"), []byte("<html>aegis-ui</html>"), 0o600); err != nil {
		t.Fatalf("write index.html: %v", err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))
	srv, err := newServer(config{
		listen:         "0.0.0.0:9095",
		aegisAddr:      "http://127.0.0.1:9090",
		staticDir:      staticDir,
		allowAnonymous: true,
	}, logger)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	srv.now = func() time.Time { return now }

	// 1. Browser request to off-loopback IP returns human-readable HTML with strict CSP and remediation hints.
	browserReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:9095/", nil)
	browserReq.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	recBrowser := httptest.NewRecorder()
	srv.ServeHTTP(recBrowser, browserReq)
	if recBrowser.Code != http.StatusForbidden {
		t.Fatalf("browser disallowed host status = %d, want 403", recBrowser.Code)
	}
	if ct := recBrowser.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("browser Content-Type = %q, want text/html", ct)
	}
	if cc := recBrowser.Header().Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Fatalf("browser Cache-Control = %q, want no-store", cc)
	}
	csp := recBrowser.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "style-src 'sha256-", "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("browser CSP = %q, missing %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe-inline") || strings.Contains(csp, "'self'") {
		t.Fatalf("browser CSP = %q, must not allow unsafe-inline or 'self'", csp)
	}
	body := recBrowser.Body.String()
	for _, want := range []string{"192.168.1.50", "AEGIS_UI_ALLOWED_HOSTS=192.168.1.50", "--allowed-hosts=192.168.1.50"} {
		if !strings.Contains(body, want) {
			t.Fatalf("browser HTML missing %q:\n%s", want, body)
		}
	}
	for _, forbidden := range []string{"http://", "https://", "<script", "<link", "<img"} {
		if strings.Contains(strings.ToLower(body), forbidden) {
			t.Fatalf("browser HTML must not reference external assets or scripts (%q):\n%s", forbidden, body)
		}
	}

	// HEAD request returns 403 HTML headers with empty body.
	headReq := httptest.NewRequest(http.MethodHead, "http://192.168.1.50:9095/", nil)
	headReq.Header.Set("Accept", "text/html")
	recHead := httptest.NewRecorder()
	srv.ServeHTTP(recHead, headReq)
	if recHead.Code != http.StatusForbidden || !strings.HasPrefix(recHead.Header().Get("Content-Type"), "text/html") || recHead.Body.Len() != 0 {
		t.Fatalf("HEAD disallowed host = (%d, ct=%q, bodyLen=%d), want 403 text/html empty body", recHead.Code, recHead.Header().Get("Content-Type"), recHead.Body.Len())
	}

	// 2. Malicious Host header is HTML-escaped and falls back to <host> in command hints.
	xssReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/", nil)
	xssReq.Host = `<script>alert(1)</script>:9095`
	xssReq.Header.Set("Accept", "text/html")
	recXSS := httptest.NewRecorder()
	srv.ServeHTTP(recXSS, xssReq)
	if recXSS.Code != http.StatusForbidden {
		t.Fatalf("XSS host status = %d, want 403", recXSS.Code)
	}
	xssBody := recXSS.Body.String()
	if strings.Contains(xssBody, "<script>") {
		t.Fatalf("XSS host was not HTML-escaped:\n%s", xssBody)
	}
	if !strings.Contains(xssBody, "&lt;script&gt;alert(1)&lt;/script&gt;") || !strings.Contains(xssBody, "AEGIS_UI_ALLOWED_HOSTS=&lt;host&gt;") {
		t.Fatalf("XSS host HTML missing escaped host or <host> fallback:\n%s", xssBody)
	}

	// 3. API clients (no Accept, application/json, */*, text/html;q=0) still get JSON.
	for _, accept := range []string{"", "application/json", "*/*", "text/html;q=0"} {
		apiReq := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:9095/api/v1/status", nil)
		if accept != "" {
			apiReq.Header.Set("Accept", accept)
		}
		recAPI := httptest.NewRecorder()
		srv.ServeHTTP(recAPI, apiReq)
		if recAPI.Code != http.StatusForbidden {
			t.Fatalf("API Accept=%q status = %d, want 403", accept, recAPI.Code)
		}
		if ct := recAPI.Header().Get("Content-Type"); ct != "application/json" {
			t.Fatalf("API Accept=%q Content-Type = %q, want application/json", accept, ct)
		}
		var payload map[string]string
		if err := json.Unmarshal(recAPI.Body.Bytes(), &payload); err != nil || payload["error"] != "disallowed Host header" {
			t.Fatalf("API Accept=%q body = %q, want disallowed Host header JSON", accept, recAPI.Body.String())
		}
	}

	// 4. Server-side warning log is rate-limited within the window and resumes with suppressed count after window expires.
	// We have already sent 1 + 1 + 1 + 4 = 7 disallowed requests in the current window: 5 logged, 2 suppressed.
	for range 18 {
		r := httptest.NewRequest(http.MethodGet, "http://evil-flood.example:9095/", nil)
		srv.ServeHTTP(httptest.NewRecorder(), r)
	}
	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != maxHostWarnsPerWindow {
		t.Fatalf("logged %d warning lines during flood, want cap %d:\n%s", len(lines), maxHostWarnsPerWindow, logBuf.String())
	}
	var firstEntry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &firstEntry); err != nil {
		t.Fatalf("parse first log line: %v", err)
	}
	if firstEntry["level"] != "WARN" || firstEntry["host"] != "192.168.1.50" || firstEntry["allow_env"] != "AEGIS_UI_ALLOWED_HOSTS=192.168.1.50" {
		t.Fatalf("unexpected first warning log entry: %v", firstEntry)
	}

	// Advance fake clock past window: next rejection logs with suppressed count (2 + 18 = 20).
	now = now.Add(hostWarnWindow + time.Second)
	afterReq := httptest.NewRequest(http.MethodGet, "http://10.0.0.5:9095/", nil)
	srv.ServeHTTP(httptest.NewRecorder(), afterReq)
	lines = strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != maxHostWarnsPerWindow+1 {
		t.Fatalf("logged %d lines after window reset, want %d:\n%s", len(lines), maxHostWarnsPerWindow+1, logBuf.String())
	}
	var resetEntry map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &resetEntry); err != nil {
		t.Fatalf("parse reset log line: %v", err)
	}
	if resetEntry["host"] != "10.0.0.5" || resetEntry["suppressed"] != float64(20) {
		t.Fatalf("unexpected post-window warning entry: %v", resetEntry)
	}

	// 5. Configured allowedHosts permits the host while keeping default DNS-rebinding protection for others.
	allowedSrv, err := newServer(config{
		listen:         "0.0.0.0:9095",
		aegisAddr:      "http://127.0.0.1:9090",
		staticDir:      staticDir,
		allowAnonymous: true,
		allowedHosts:   "192.168.1.50, 2001:db8::1",
	}, nil)
	if err != nil {
		t.Fatalf("newServer allowedHosts: %v", err)
	}
	defer func() { _ = allowedSrv.Close() }()

	for _, allowed := range []string{"http://192.168.1.50:9095/", "http://[2001:db8::1]:9095/", "http://[::1]/", "http://127.0.0.1:9095/"} {
		req := httptest.NewRequest(http.MethodGet, allowed, nil)
		req.Header.Set("Accept", "text/html")
		rec := httptest.NewRecorder()
		allowedSrv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("allowed host %s = %d, want 200", allowed, rec.Code)
		}
	}
	unlisted := httptest.NewRequest(http.MethodGet, "http://192.168.1.51:9095/", nil)
	unlisted.Header.Set("Accept", "text/html")
	recUnlisted := httptest.NewRecorder()
	allowedSrv.ServeHTTP(recUnlisted, unlisted)
	if recUnlisted.Code != http.StatusForbidden {
		t.Fatalf("unlisted host = %d, want 403", recUnlisted.Code)
	}
}

func makeTestMTLS(t *testing.T) ([]byte, tls.Certificate, []byte, []byte) {
	t.Helper()
	now := time.Now().UTC()
	caKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-ca"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create ca: %v", err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	issue := func(serial int64, eku x509.ExtKeyUsage, ips []net.IP) ([]byte, []byte) {
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "leaf"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku}, IPAddresses: ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf: %v", err)
		}
		kDER, _ := x509.MarshalPKCS8PrivateKey(k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kDER})
	}
	srvCertPEM, srvKeyPEM := issue(2, x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")})
	srvTLS, err := tls.X509KeyPair(srvCertPEM, srvKeyPEM)
	if err != nil {
		t.Fatalf("server keypair: %v", err)
	}
	cliCertPEM, cliKeyPEM := issue(3, x509.ExtKeyUsageClientAuth, nil)
	return caPEM, srvTLS, cliCertPEM, cliKeyPEM
}

func TestInstanceLabelIsShownBeforeLogin(t *testing.T) {
	newSrv := func(name, env string) (*server, error) {
		return newServer(config{
			listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: t.TempDir(),
			password: "op-pass-123", instanceName: name, instanceEnv: env,
		}, nil)
	}
	srv, err := newSrv("  SparkFlights prod ", "PROD")
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil))
	var me authMeResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &me); err != nil {
		t.Fatal(err)
	}
	if me.Authenticated || me.InstanceName != "SparkFlights prod" || me.InstanceEnv != "prod" {
		t.Fatalf("/auth/me = %+v, want the trimmed name and lower-case env before login", me)
	}

	unset, err := newSrv("", "")
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = unset.Close() }()
	rec = httptest.NewRecorder()
	unset.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095/auth/me", nil))
	if strings.Contains(rec.Body.String(), "instance_") {
		t.Fatalf("unset label leaked into /auth/me: %s", rec.Body.String())
	}

	for _, bad := range [][2]string{{strings.Repeat("a", maxInstanceNameLen+1), ""}, {"bad\x1bname", ""}, {"ok", "production"}} {
		if s, err := newSrv(bad[0], bad[1]); err == nil {
			_ = s.Close()
			t.Errorf("newServer(%q, %q) accepted a bad label", bad[0], bad[1])
		}
	}
}

func TestReadOnlyConsoleCanReadAgentsSummary(t *testing.T) {
	if !roleAllowsAPI(roleReadOnly, http.MethodGet, "/api/v1/agents/summary") {
		t.Fatal("a read-only console session must be able to read /api/v1/agents/summary")
	}
	if roleAllowsAPI(roleReadOnly, http.MethodPost, "/api/v1/agents/summary") {
		t.Fatal("a read-only console session must not write")
	}
}

func TestStaticCacheHeaders(t *testing.T) {
	staticDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(staticDir, "assets"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "<html>aegis-ui</html>", "assets/app-abc123.js": "console.log(1)", "favicon.svg": "<svg/>"} {
		if err := os.WriteFile(filepath.Join(staticDir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := newServer(config{listen: "127.0.0.1:9095", aegisAddr: "http://127.0.0.1:9090", staticDir: staticDir, password: "op-pass-123"}, nil)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	defer func() { _ = srv.Close() }()

	cases := []struct{ name, path, wantCache string }{
		{"root page", "/", "no-cache"},
		{"single-page fallback", "/some/console/route", "no-cache"},
		{"hashed asset", "/assets/app-abc123.js", "public, max-age=31536000, immutable"},
		{"other static file", "/favicon.svg", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1:9095"+tc.path, nil))
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", tc.path, rec.Code)
			}
			if got := rec.Header().Get("Cache-Control"); got != tc.wantCache {
				t.Fatalf("GET %s Cache-Control = %q, want %q", tc.path, got, tc.wantCache)
			}
		})
	}
}
