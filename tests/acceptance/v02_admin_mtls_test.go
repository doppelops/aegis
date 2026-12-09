package acceptance_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
)

type testPKI struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caFile     string
	serverCert string
	serverKey  string
	clientCert string
	clientKey  string
}

func newTestP384PKI(t *testing.T, dir string) testPKI {
	t.Helper()
	now := time.Now().Add(-time.Minute)
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "aegis-test-ca"},
		NotBefore: now, NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign, BasicConstraintsValid: true, IsCA: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile := writePEMFile(t, filepath.Join(dir, "ca.crt"), "CERTIFICATE", caDER, 0o644)

	srvCert, srvKey := signLeafP384(t, dir, "server", caCert, caKey, x509.ExtKeyUsageServerAuth, []net.IP{net.ParseIP("127.0.0.1")}, []string{"localhost"})
	cliCert, cliKey := signLeafP384(t, dir, "client", caCert, caKey, x509.ExtKeyUsageClientAuth, nil, nil)
	return testPKI{caCert: caCert, caKey: caKey, caFile: caFile, serverCert: srvCert, serverKey: srvKey, clientCert: cliCert, clientKey: cliKey}
}

func signLeafP384(t *testing.T, dir, prefix string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, eku x509.ExtKeyUsage, ips []net.IP, dns []string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Add(-time.Minute)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "aegis-" + prefix},
		NotBefore: now, NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{eku},
		IPAddresses: ips, DNSNames: dns,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return writePEMFile(t, filepath.Join(dir, prefix+".crt"), "CERTIFICATE", der, 0o644),
		writePEMFile(t, filepath.Join(dir, prefix+".key"), "EC PRIVATE KEY", keyDER, 0o600)
}

func writePEMFile(t *testing.T, path, blockType string, der []byte, mode os.FileMode) string {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestV02AdminMTLSAndAegisctl(t *testing.T) {
	pki1 := newTestP384PKI(t, t.TempDir())
	rogue := newTestP384PKI(t, t.TempDir())
	pki2 := newTestP384PKI(t, t.TempDir())

	t.Setenv("AEGIS_MTLS_TOK", slice7bTok)
	yamlCfg := "version: 1\nserver:\n  admin_listen: \"0.0.0.0:9090\"\n  admin:\n    writable: true\n    token_env: AEGIS_MTLS_TOK\n    mtls_client_ca_file: " + pki1.caFile + "\n    tls_cert_file: " + pki1.serverCert + "\n    tls_key_file: " + pki1.serverKey + "\n  proxy:\n    routes:\n      - name: web\n        hosts: [\"*\"]\n        paths: [\"/*\"]\n        upstream: \"http://127.0.0.1:3000\"\n"
	cfg, err := config.Decode(strings.NewReader(yamlCfg))
	if err != nil {
		t.Fatalf("config.Decode with non-loopback mTLS failed: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatal(err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mtlsLn, err := admin.NewMTLSListener(rawLn, pki1.serverCert, pki1.serverKey, pki1.caFile)
	if err != nil {
		t.Fatalf("NewMTLSListener: %v", err)
	}
	h := admin.New(telemetry.NewMetrics(), admin.Options{Config: cfg, BearerDigests: digests, MTLS: mtlsLn})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(mtlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	baseURL := "https://" + rawLn.Addr().String()

	// 1-2. Reject missing client cert and rogue CA client cert at TLS 1.3 handshake.
	assertMTLSHandshakeRejections(t, baseURL, pki1, rogue)

	// 3. Real aegisctl binary with valid mTLS certs + token-file succeeds.
	ctlBin := buildTestAegisctl(t)
	tokFile := filepath.Join(t.TempDir(), "admin.tokens")
	if err := os.WriteFile(tokFile, []byte(slice7bTok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := runTestAegisctl(t, ctlBin, nil,
		"--addr", baseURL, "--token-file", tokFile,
		"--ca-cert", pki1.caFile, "--client-cert", pki1.clientCert, "--client-key", pki1.clientKey,
		"--json", "status")
	var st apiclient.Status
	if err := json.Unmarshal([]byte(out), &st); err != nil || !st.Ready {
		t.Fatalf("aegisctl mTLS status = (%s, %v), want ready:true", out, err)
	}

	// 4. GET /api/v1/config over mTLS redacts server.admin.tls_key_file, and CA rotation works atomically.
	assertMTLSConfigRedactionAndRotation(t, baseURL, mtlsLn, pki1, pki2)
}

func assertMTLSHandshakeRejections(t *testing.T, baseURL string, pki1, rogue testPKI) {
	t.Helper()
	pool1 := x509.NewCertPool()
	pool1.AddCert(pki1.caCert)
	noCertClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool1}}}
	if resp, err := noCertClient.Get(baseURL + "/api/v1/status"); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("expected TLS rejection without client cert, got HTTP %d", resp.StatusCode)
	}
	rogueClient, err := apiclient.New(apiclient.Config{
		BaseURL: baseURL, Token: slice7bTok, TLSCACert: pki1.caFile, TLSCert: rogue.clientCert, TLSKey: rogue.clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rogueClient.Status(t.Context()); err == nil {
		t.Fatal("expected rogue CA client cert to be rejected")
	}
}

func assertMTLSConfigRedactionAndRotation(t *testing.T, baseURL string, mtlsLn *admin.MTLSListener, pki1, pki2 testPKI) {
	t.Helper()
	pool1 := x509.NewCertPool()
	pool1.AddCert(pki1.caCert)
	cert1, err := tls.LoadX509KeyPair(pki1.clientCert, pki1.clientKey)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool1, Certificates: []tls.Certificate{cert1}}}}
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/v1/config", nil)
	req.Host = "aegis-admin.internal:9090" // verified TLS 1.3 mTLS allows non-loopback Host (remote Docker/K8s)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/config over mTLS: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		t.Fatalf("GET /api/v1/config with non-loopback Host over mTLS status = %d, want 200", resp.StatusCode)
	}
	var cfgMap map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&cfgMap); err != nil {
		_ = resp.Body.Close()
		t.Fatalf("decode /api/v1/config JSON: %v", err)
	}
	_ = resp.Body.Close()
	rawCfg, _ := json.Marshal(cfgMap)
	if strings.Contains(string(rawCfg), pki1.serverKey) || !strings.Contains(string(rawCfg), "[REDACTED]") {
		t.Fatalf("config over mTLS did not redact server.admin.tls_key_file: %s", rawCfg)
	}

	// Open a persistent keep-alive mTLS connection before ClientCA rotation to prove active-CA re-verification.
	keepAliveHC := newMTLSKeepAliveClient(t, pool1, cert1, baseURL)

	validClient, err := apiclient.New(apiclient.Config{
		BaseURL: baseURL, Token: slice7bTok, TLSCACert: pki1.caFile, TLSCert: pki1.clientCert, TLSKey: pki1.clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Swap ONLY ClientCAs (keep pki1 server cert) so pki1 client still trusts the server and fails strictly on revoked client CA.
	commit, err := mtlsLn.PrepareReload(pki1.serverCert, pki1.serverKey, pki2.caFile)
	if err != nil {
		t.Fatalf("PrepareReload(pki2 CA): %v", err)
	}
	commit()
	assertKeepAliveRevoked(t, keepAliveHC, baseURL)
	if _, err := validClient.Status(t.Context()); err == nil {
		t.Fatal("expected old pki1 client cert to be rejected after ClientCA rotation")
	}
	client2, err := apiclient.New(apiclient.Config{
		BaseURL: baseURL, Token: slice7bTok, TLSCACert: pki1.caFile, TLSCert: pki2.clientCert, TLSKey: pki2.clientKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	if st2, err := client2.Status(t.Context()); err != nil || !st2.Ready {
		t.Fatalf("client2 Status after ClientCA rotation = (%+v, %v), want ready:true", st2, err)
	}
}

func newMTLSKeepAliveClient(t *testing.T, roots *x509.CertPool, clientCert tls.Certificate, baseURL string) *http.Client {
	t.Helper()
	hc := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 1, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots, Certificates: []tls.Certificate{clientCert}}}}
	t.Cleanup(hc.CloseIdleConnections)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, baseURL+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	resp, err := hc.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("keep-alive pre-rotation status = (%v, %v), want 200", resp, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return hc
}

func assertKeepAliveRevoked(t *testing.T, hc *http.Client, baseURL string) {
	t.Helper()
	var reused bool
	ctx := httptrace.WithClientTrace(t.Context(), &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("keep-alive post-rotation request failed unexpectedly: %v", err)
	}
	_ = resp.Body.Close()
	if !reused {
		t.Fatal("expected second keep-alive request to reuse existing mTLS connection")
	}
	if resp.StatusCode != http.StatusUnauthorized || !resp.Close {
		t.Fatalf("keep-alive post-rotation = (status=%d, close=%v), want (401, true)", resp.StatusCode, resp.Close)
	}
}
