package listener_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/listener"
	"github.com/doppelops/aegis/pkg/engine"
)

func writeTestKeyPair(t *testing.T, dir, cn string, serial int64) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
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
	certPath := filepath.Join(dir, cn+".crt")
	keyPath := filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestNewTLSListenerRejectsInvalidInputs(t *testing.T) {
	if _, err := listener.NewTLSListener(nil, "a", "b"); err == nil {
		t.Fatal("expected error for nil base listener")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	if _, err := listener.NewTLSListener(ln, "/nonexistent/c.pem", "/nonexistent/k.pem"); err == nil {
		t.Fatal("expected error for missing TLS cert/key files")
	}
}

func TestTLSListenerReloadPreservesActiveCertOnFailure(t *testing.T) {
	dir := t.TempDir()
	cert1, key1 := writeTestKeyPair(t, dir, "v1", 1)
	cert2, key2 := writeTestKeyPair(t, dir, "v2", 2)

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn, err := listener.NewTLSListener(baseLn, cert1, key1)
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("NewTLSListener: %v", err)
	}
	defer func() { _ = tlsLn.Close() }()

	// ConnContext on non-TLS conn must return ctx unchanged.
	a, b := net.Pipe()
	defer func() { _ = a.Close(); _ = b.Close() }()
	if _, ok := engine.TLSInfoFromContext(tlsLn.ConnContext(context.Background(), a)); ok {
		t.Fatal("expected no TLSInfo on plain net.Conn")
	}

	// Failed reload must keep cert1 active.
	if err := tlsLn.Reload("/nonexistent/cert.pem", "/nonexistent/key.pem"); err == nil {
		t.Fatal("expected error reloading nonexistent cert/key")
	}

	handshakeAndReadCN := func() string {
		t.Helper()
		srvDone := make(chan error, 1)
		go func() {
			c, acceptErr := tlsLn.Accept()
			if acceptErr != nil {
				srvDone <- acceptErr
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			srvDone <- c.(*tls.Conn).Handshake()
		}()
		dialer := &net.Dialer{Timeout: 3 * time.Second}
		conn, dialErr := tls.DialWithDialer(dialer, "tcp", tlsLn.Addr().String(), &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // local test cert
		if dialErr != nil {
			t.Fatalf("tls.Dial: %v", dialErr)
		}
		cn := conn.ConnectionState().PeerCertificates[0].Subject.CommonName
		_ = conn.Close()
		if err := <-srvDone; err != nil {
			t.Fatalf("server handshake: %v", err)
		}
		return cn
	}

	if got := handshakeAndReadCN(); got != "v1" {
		t.Fatalf("CN after failed reload = %q, want v1", got)
	}
	if err := tlsLn.Reload(cert2, key2); err != nil {
		t.Fatalf("Reload cert2: %v", err)
	}
	if got := handshakeAndReadCN(); got != "v2" {
		t.Fatalf("CN after valid reload = %q, want v2", got)
	}
}
