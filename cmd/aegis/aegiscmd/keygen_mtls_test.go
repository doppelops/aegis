package aegiscmd

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/admin"
)

func TestKeygenMTLSBundle(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mtls")
	var stdout, stderr bytes.Buffer
	err := runKeygen([]string{"--mtls", "--out-dir", dir, "--hosts", "aegis.internal,127.0.0.1,::1", "--valid-for", "720h"}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("runKeygen --mtls: %v", err)
	}
	if !strings.Contains(stdout.String(), "Generated P-384 admin mTLS bundle") {
		t.Fatalf("stdout = %q, want summary", stdout.String())
	}
	for _, name := range []string{"ca.crt", "ca.key", "server.crt", "server.key", "client.crt", "client.key"} {
		info, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("stat %s: %v", name, err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s perm = %o, want 0600", name, info.Mode().Perm())
		}
	}
	verifyGeneratedCerts(t, dir)
	if err := runKeygen([]string{"--mtls", "--out-dir", dir}, &stdout, &stderr); err == nil {
		t.Fatal("expected error overwriting existing mTLS bundle without --force")
	}
	if err := runKeygen([]string{"--mtls", "--force", "--out-dir", dir, "--hosts", "127.0.0.1"}, &stdout, &stderr); err != nil {
		t.Fatalf("runKeygen --mtls --force: %v", err)
	}
}

func verifyGeneratedCerts(t *testing.T, dir string) {
	t.Helper()
	caCert := parseSingleCert(t, filepath.Join(dir, "ca.crt"))
	srvCert := parseSingleCert(t, filepath.Join(dir, "server.crt"))
	cliCert := parseSingleCert(t, filepath.Join(dir, "client.crt"))
	if !caCert.IsCA || !caCert.MaxPathLenZero {
		t.Fatalf("CA flags: IsCA=%v MaxPathLenZero=%v, want true/true", caCert.IsCA, caCert.MaxPathLenZero)
	}
	if pub, ok := srvCert.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P384() {
		t.Fatalf("server key curve = %T, want P-384 ECDSA", srvCert.PublicKey)
	}
	if len(srvCert.DNSNames) != 1 || srvCert.DNSNames[0] != "aegis.internal" || len(srvCert.IPAddresses) != 2 {
		t.Fatalf("server SANs = dns:%v ips:%v, want [aegis.internal] + 2 IPs", srvCert.DNSNames, srvCert.IPAddresses)
	}
	if len(cliCert.ExtKeyUsage) != 1 || cliCert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("client EKU = %v, want ClientAuth", cliCert.ExtKeyUsage)
	}
}

func TestAdminMTLSEnvHandshake(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mtls")
	var stdout, stderr bytes.Buffer
	if err := runKeygen([]string{"--mtls", "--out-dir", dir, "--hosts", "127.0.0.1"}, &stdout, &stderr); err != nil {
		t.Fatalf("runKeygen --mtls: %v", err)
	}
	caRaw := mustReadBytes(t, filepath.Join(dir, "ca.crt"))
	srvCertRaw := mustReadBytes(t, filepath.Join(dir, "server.crt"))
	srvKeyRaw := mustReadBytes(t, filepath.Join(dir, "server.key"))
	cliCertRaw := mustReadBytes(t, filepath.Join(dir, "client.crt"))
	cliKeyRaw := mustReadBytes(t, filepath.Join(dir, "client.key"))

	t.Setenv("TEST_AEGIS_CA", base64.StdEncoding.EncodeToString(caRaw))
	t.Setenv("TEST_AEGIS_SRV_CERT", strings.ReplaceAll(string(srvCertRaw), "\n", `\n`))
	t.Setenv("TEST_AEGIS_SRV_KEY", string(srvKeyRaw))

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	mtlsLn, err := admin.NewMTLSListenerFromSources(rawLn, admin.MTLSSources{
		CAEnv: "TEST_AEGIS_CA", CertEnv: "TEST_AEGIS_SRV_CERT", KeyEnv: "TEST_AEGIS_SRV_KEY",
	})
	if err != nil {
		t.Fatalf("NewMTLSListenerFromSources: %v", err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(mtlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caRaw)
	cliCert, err := tls.X509KeyPair(cliCertRaw, cliKeyRaw)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	httpCli := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cliCert},
	}}}
	resp, err := httpCli.Get("https://" + rawLn.Addr().String() + "/healthz")
	if err != nil {
		t.Fatalf("mTLS GET failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("mTLS GET status = %d, want 200", resp.StatusCode)
	}
}

func TestKeygenMTLSFailClosedFlags(t *testing.T) {
	dir := t.TempDir()
	cases := [][]string{
		{"--mtls"},
		{"--mtls", "--out-dir", dir, "--admin-token"},
		{"--mtls", "--out-dir", dir, "--out", filepath.Join(dir, "x")},
		{"--out-dir", dir},
		{"--mtls", "--out-dir", dir, "--hosts", " , "},
		{"--mtls", "--out-dir", dir, "--hosts", "bad host"},
		{"--mtls", "--out-dir", dir, "--hosts", "fe80::1%eth0"},
		{"--mtls", "--out-dir", dir, "--valid-for", "5m"},
	}
	for _, args := range cases {
		var out, errBuf bytes.Buffer
		if err := runKeygen(args, &out, &errBuf); err == nil {
			t.Fatalf("runKeygen(%v) succeeded, want error", args)
		}
	}
}

func parseSingleCert(t *testing.T, path string) *x509.Certificate {
	t.Helper()
	blk, _ := pem.Decode(mustReadBytes(t, path))
	if blk == nil {
		t.Fatalf("no PEM block in %s", path)
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatalf("parse cert %s: %v", path, err)
	}
	return cert
}

func mustReadBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // test temp directory file
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return b
}
