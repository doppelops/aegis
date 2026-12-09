package acceptance_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"syscall"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/listener"
	"github.com/doppelops/aegis/pkg/engine"
)

var ja4Pattern = regexp.MustCompile(`^t(13|12)[di]\d{2}\d{2}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

func generateSelfSignedCertFiles(t *testing.T, dir, commonName string, serial int64) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: commonName},
		DNSNames:     []string{"localhost", "app.example.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	certPath = filepath.Join(dir, fmt.Sprintf("cert-%d.pem", serial))
	keyPath = filepath.Join(dir, fmt.Sprintf("key-%d.pem", serial))
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPath, keyPath, pool
}

func TestSlice3aDirectTLSJA4PopulatedOnContext(t *testing.T) {
	certPath, keyPath, pool := generateSelfSignedCertFiles(t, t.TempDir(), "aegis-test", 1)
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn, err := listener.NewTLSListener(rawLn, certPath, keyPath)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("NewTLSListener: %v", err)
	}

	ext := mustIdentity(t, config.Default().Identity)
	seenCh := make(chan engine.RequestMeta, 1)
	srv := &http.Server{
		ConnContext:       tlsLn.ConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta, err := ext.Extract(r)
			if err != nil {
				t.Errorf("Extract: %v", err)
			}
			seenCh <- meta
			_, _ = io.WriteString(w, "tls-ok")
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "app.example.test",
				MinVersion: tls.VersionTLS13,
			},
			ForceAttemptHTTP2: true,
		},
	}
	resp, err := client.Get("https://" + rawLn.Addr().String() + "/probe")
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("status=%d proto=%s, want 200 HTTP/2", resp.StatusCode, resp.Proto)
	}

	meta := <-seenCh
	if !ja4Pattern.MatchString(meta.JA4) {
		t.Fatalf("RequestMeta.JA4 = %q, does not match expected format", meta.JA4)
	}
	if !meta.IsTLS || meta.TLSServerName != "app.example.test" {
		t.Fatalf("RequestMeta TLS fields = (IsTLS:%v SNI:%q), want (true, app.example.test)", meta.IsTLS, meta.TLSServerName)
	}

	// Plaintext request carrying a spoofed X-JA4 header must never populate RequestMeta.JA4.
	spoofReq := httptest.NewRequest(http.MethodGet, "http://app.example.test/probe", nil)
	spoofReq.Header.Set("X-JA4", "t13d1516h2_8daaf6152771_e5627efa2ab1")
	if spoofMeta, _ := ext.Extract(spoofReq); spoofMeta.JA4 != "" || spoofMeta.IsTLS {
		t.Fatalf("plaintext request with spoofed X-JA4 populated TLS fields: %+v", spoofMeta)
	}
}

func TestSlice3aBinaryDirectTLSAndCertReload(t *testing.T) {
	bin := buildAegisBinary(t)
	dir := t.TempDir()
	cert1, key1, pool1 := generateSelfSignedCertFiles(t, dir, "cert-v1", 101)
	cert2, key2, pool2 := generateSelfSignedCertFiles(t, dir, "cert-v2", 102)

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-over-tls")
	}))
	defer origin.Close()

	cfgPath := filepath.Join(dir, "aegis.yaml")
	writeTLSConfig := func(cert, key string) {
		body := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  tls:
    enabled: true
    cert_file: %q
    key_file: %q
  proxy:
    routes:
      - name: default
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
`, cert, key, origin.URL)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write tls config: %v", err)
		}
	}
	writeTLSConfig(cert1, key1)

	cmd := exec.Command(bin, "--config", cfgPath) //nolint:gosec // test-built aegis binary
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start aegis: %v", err)
	}
	logs := streamJSONLogs(stdout)
	t.Cleanup(func() { stopAndWaitProcess(cmd, logs) })

	startEv := waitLogEvent(t, logs, "aegis started")
	proxyAddr := fmt.Sprint(startEv["listen"])

	checkCertCN := func(pool *x509.CertPool, wantCN string) {
		t.Helper()
		c := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   &tls.Config{RootCAs: pool, ServerName: "app.example.test", MinVersion: tls.VersionTLS12},
			},
		}
		resp, err := c.Get("https://" + proxyAddr + "/hello")
		if err != nil {
			t.Fatalf("HTTPS GET (%s) failed: %v", wantCN, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK || string(body) != "origin-over-tls" {
			t.Fatalf("unexpected HTTPS response: %d %q", resp.StatusCode, string(body))
		}
		if gotCN := resp.TLS.PeerCertificates[0].Subject.CommonName; gotCN != wantCN {
			t.Fatalf("TLS peer CN = %q, want %q", gotCN, wantCN)
		}
	}

	checkCertCN(pool1, "cert-v1")

	// Hot-reload certificate via SIGHUP without restarting.
	writeTLSConfig(cert2, key2)
	mustSignal(t, cmd, syscall.SIGHUP)
	waitLogEvent(t, logs, "config reloaded")
	checkCertCN(pool2, "cert-v2")
}

func stopAndWaitProcess(cmd *exec.Cmd, logs <-chan map[string]any) {
	_ = cmd.Process.Signal(syscall.SIGTERM)
	waitDone := make(chan struct{})
	go func() {
		for range logs {
		}
		_ = cmd.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		<-waitDone
	}
}
