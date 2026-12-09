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
	"encoding/pem"
	"io"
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
