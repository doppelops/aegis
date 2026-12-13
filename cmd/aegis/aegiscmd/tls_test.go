package aegiscmd

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type trackedStubListener struct {
	addr   net.Addr
	closed atomic.Bool
}

func (l *trackedStubListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *trackedStubListener) Close() error              { l.closed.Store(true); return nil }
func (l *trackedStubListener) Addr() net.Addr            { return l.addr }

func writeSelfSignedPair(t *testing.T, dir, cn string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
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
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath = filepath.Join(dir, cn+".crt")
	keyPath = filepath.Join(dir, cn+".key")
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	pool = x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certPath, keyPath, pool
}

func TestRunFailsClosedAndClosesListenersOnBadTLSCert(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "aegis.yaml")
	body := `version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  tls:
    enabled: true
    cert_file: "/nonexistent/cert.pem"
    key_file: "/nonexistent/key.pem"
  proxy:
    routes:
      - name: default
        upstream: "http://127.0.0.1:3000"
`
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	adminStub := &trackedStubListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9090}}
	proxyStub := &trackedStubListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8443}}
	var calls int
	err := run(context.Background(), nil, cliConfig{configPath: cfgPath}, runHooks{
		logOut: io.Discard,
		onListen: func(string, string) {
			t.Error("onListen must not be reached when TLS keypair load fails")
		},
		listen: func(_, _ string) (net.Listener, error) {
			calls++
			if calls == 1 {
				return adminStub, nil
			}
			return proxyStub, nil
		},
	})
	if err == nil || !strings.Contains(err.Error(), "load TLS keypair") || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("got err = %v, want load TLS keypair wrapping os.ErrNotExist", err)
	}
	if !adminStub.closed.Load() || !proxyStub.closed.Load() {
		t.Fatalf("expected both listeners closed on TLS init failure (admin=%v, proxy=%v)", adminStub.closed.Load(), proxyStub.closed.Load())
	}
}

func TestMaybeEnableTLSWiresConnContextForJA4(t *testing.T) {
	certPath, keyPath, pool := writeSelfSignedPair(t, t.TempDir(), "wire-ja4")
	cfg := config.Default()
	cfg.Server.TLS.Enabled = true
	cfg.Server.TLS.CertFile = certPath
	cfg.Server.TLS.KeyFile = keyPath

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	metaCh := make(chan engine.RequestMeta, 1)
	srv := newHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		meta, _ := ext.Extract(r)
		metaCh <- meta
		w.WriteHeader(http.StatusOK)
	}), telemetry.NewLogger("json", io.Discard))

	tlsLn, _, _, err := wrapProxyListener(cfg, baseLn, srv, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard))
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("maybeEnableTLS: %v", err)
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := client.Get("https://" + tlsLn.Addr().String() + "/ja4")
	if err != nil {
		t.Fatalf("HTTPS GET failed: %v", err)
	}
	_ = resp.Body.Close()
	meta := <-metaCh
	if !meta.IsTLS || !strings.HasPrefix(meta.JA4, "t13") || len(meta.JA4) != 36 {
		t.Fatalf("expected production maybeEnableTLS to populate JA4 on RequestMeta, got %+v", meta)
	}
}

func TestRunSIGHUPBadTLSCertPreservesOldCertAndRoutes(t *testing.T) {
	dir := t.TempDir()
	cert1, key1, pool1 := writeSelfSignedPair(t, dir, "tls-initial")
	originA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-A") }))
	defer originA.Close()
	originB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-B") }))
	defer originB.Close()

	cfgPath := filepath.Join(dir, "aegis.yaml")
	writeCfg := func(cert, key, upstream string) {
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
`, cert, key, upstream)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
	}
	writeCfg(cert1, key1, originA.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh := make(chan [2]string, 1)
	reloadCh := make(chan struct{}, 1)
	reloadedCh := make(chan struct{}, 1)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut:   io.Discard,
			onListen: func(p, a string) { addrsCh <- [2]string{p, a} },
			reloadCh: reloadCh,
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()

	var addrs [2]string
	select {
	case addrs = <-addrsCh:
	case err := <-doneCh:
		t.Fatalf("run exited early: %v", err)
	}

	// Reload with unreadable cert AND changed upstream: both old cert and old route must remain active.
	writeCfg("/nonexistent/bad.crt", "/nonexistent/bad.key", originB.URL)
	reloadCh <- struct{}{}
	<-reloadedCh

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			TLSClientConfig:   &tls.Config{RootCAs: pool1, MinVersion: tls.VersionTLS12},
		},
	}
	resp, err := client.Get("https://" + addrs[0] + "/test")
	if err != nil {
		t.Fatalf("HTTPS GET after bad cert reload failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "origin-A" || resp.TLS.PeerCertificates[0].Subject.CommonName != "tls-initial" {
		t.Fatalf("bad cert reload corrupted active state: body=%q cn=%q", string(body), resp.TLS.PeerCertificates[0].Subject.CommonName)
	}
	if metrics := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(metrics, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1:\n%s", metrics)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}

func makeMinimalASNMMDB(asn uint32) []byte {
	tree := []byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}
	sep := make([]byte, 16)
	mMap := func(n byte) []byte { return []byte{(7 << 5) | n} }
	mStr := func(s string) []byte { return append([]byte{(2 << 5) | byte(len(s))}, s...) } //nolint:gosec // short test key
	mU16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
	mU32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }
	data := append(mMap(1), mStr("autonomous_system_number")...)
	data = append(data, mU32(asn)...)
	meta := append([]byte("\xab\xcd\xefMaxMind.com"), mMap(5)...)
	meta = append(meta, mStr("node_count")...)
	meta = append(meta, mU32(1)...)
	meta = append(meta, mStr("record_size")...)
	meta = append(meta, mU16(24)...)
	meta = append(meta, mStr("ip_version")...)
	meta = append(meta, mU16(6)...)
	meta = append(meta, mStr("binary_format_major_version")...)
	meta = append(meta, mU16(2)...)
	meta = append(meta, mStr("binary_format_minor_version")...)
	meta = append(meta, mU16(0)...)
	return append(append(append(tree, sep...), data...), meta...)
}

func makeProxyV2IPv4(srcIP string) []byte {
	hdr := make([]byte, 28)
	copy(hdr[:12], "\r\n\r\n\x00\r\nQUIT\n")
	hdr[12], hdr[13] = 0x21, 0x11
	binary.BigEndian.PutUint16(hdr[14:16], 12)
	copy(hdr[16:20], net.ParseIP(srcIP).To4())
	copy(hdr[20:24], net.ParseIP("127.0.0.1").To4())
	binary.BigEndian.PutUint16(hdr[24:26], 54321)
	binary.BigEndian.PutUint16(hdr[26:28], 8080)
	return hdr
}

func TestRunFailsStartupOnCorruptMMDB(t *testing.T) {
	dir := t.TempDir()
	corrupt := filepath.Join(dir, "bad.mmdb")
	if err := os.WriteFile(corrupt, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "aegis.yaml")
	body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\nidentity:\n  geoip_asn_mmdb: %q\n", corrupt)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), nil, cliConfig{configPath: cfgPath}, runHooks{logOut: io.Discard}); err == nil || !strings.Contains(err.Error(), "geoip_asn_mmdb") {
		t.Fatalf("got err = %v, want geoip_asn_mmdb startup failure", err)
	}
}

func TestRunProxyProtocolAndMMDBReloadWiring(t *testing.T) {
	dir := t.TempDir()
	asnPath := filepath.Join(dir, "asn.mmdb")
	corrupt := filepath.Join(dir, "corrupt.mmdb")
	if err := os.WriteFile(asnPath, makeMinimalASNMMDB(13335), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt, []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "pp-ok") }))
	defer origin.Close()

	cfgPath := filepath.Join(dir, "aegis.yaml")
	writeCfg := func(pp bool, trusted, mmdb string) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: d\n        upstream: %q\nidentity:\n  proxy_protocol: %v\n  trusted_proxies: [%s]\n  geoip_asn_mmdb: %q\n", origin.URL, pp, trusted, mmdb)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg(true, `"127.0.0.1/32"`, asnPath)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh, reloadCh, reloadedCh, doneCh := make(chan [2]string, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { addrsCh <- [2]string{p, a} },
			reloadCh: reloadCh, onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	addrs := <-addrsCh

	if resp := sendProxyV2GET(t, addrs[0]); !strings.Contains(resp, "pp-ok") {
		t.Fatalf("expected pp-ok over PROXY v2, got %q", resp)
	}

	// Corrupt MMDB on reload increments reload error metric and preserves PROXY v2 + active MMDB.
	writeCfg(true, `"127.0.0.1/32"`, corrupt)
	reloadCh <- struct{}{}
	<-reloadedCh
	if m := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected reload error metric 1:\n%s", m)
	}
	if resp := sendProxyV2GET(t, addrs[0]); !strings.Contains(resp, "pp-ok") {
		t.Fatalf("corrupt MMDB reload broke active proxy: %q", resp)
	}

	// Disabling proxy_protocol + emptying trusted_proxies on SIGHUP must be rejected while ppLn is active.
	writeCfg(false, "", asnPath)
	reloadCh <- struct{}{}
	<-reloadedCh
	if m := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(m, "aegis_config_reload_errors_total 2") {
		t.Fatalf("expected reload error metric 2:\n%s", m)
	}
	if resp := sendProxyV2GET(t, addrs[0]); !strings.Contains(resp, "pp-ok") {
		t.Fatalf("rejected empty-trusted_proxies reload broke active PROXY v2 listener: %q", resp)
	}

	// Reload trusted_proxies to exclude 127.0.0.1: connection must close with 0 bytes and increment metric.
	writeCfg(true, `"10.0.0.0/8"`, asnPath)
	reloadCh <- struct{}{}
	<-reloadedCh
	if resp := sendProxyV2GET(t, addrs[0]); resp != "" {
		t.Fatalf("expected closed empty response after untrusting peer, got %q", resp)
	}
	if m := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(m, `aegis_proxy_protocol_rejected_total{reason="untrusted_peer"} 1`) {
		t.Fatalf("expected aegis_proxy_protocol_rejected_total{reason=untrusted_peer} 1:\n%s", m)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}

func TestRunRejectsEnablingProxyProtocolOnReload(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "plain-ok") }))
	defer origin.Close()

	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeCfg := func(pp bool) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: d\n        upstream: %q\nidentity:\n  proxy_protocol: %v\n  trusted_proxies: [\"127.0.0.1/32\"]\n", origin.URL, pp)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg(false)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh, reloadCh, reloadedCh, doneCh := make(chan [2]string, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { addrsCh <- [2]string{p, a} },
			reloadCh: reloadCh, onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	addrs := <-addrsCh

	writeCfg(true)
	reloadCh <- struct{}{}
	<-reloadedCh
	if m := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected reload error metric 1 when toggling proxy_protocol false->true:\n%s", m)
	}
	if body := assertGET(t, "http://"+addrs[0]+"/", http.StatusOK); body != "plain-ok" {
		t.Fatalf("expected plain listener preserved after rejected reload, got %q", body)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}

func sendProxyV2GET(t *testing.T, addr string) string {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = c.Write(append(makeProxyV2IPv4("203.0.113.5"), "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"...))
	out, _ := io.ReadAll(c)
	return string(out)
}

func writeMTLSPKI(t *testing.T, dir, prefix string) (caFile, srvCert, srvKey string, cliCert tls.Certificate, caPool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: prefix + "-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)
	caFile = filepath.Join(dir, prefix+"-ca.pem")
	writePEM := func(path, typ string, der []byte) {
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePEM(caFile, "CERTIFICATE", caDER)
	signLeaf := func(name string, usage x509.ExtKeyUsage) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: prefix + "-" + name},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore:   time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		kDER, _ := x509.MarshalECPrivateKey(k)
		cf, kf := filepath.Join(dir, prefix+"-"+name+".crt"), filepath.Join(dir, prefix+"-"+name+".key")
		writePEM(cf, "CERTIFICATE", der)
		writePEM(kf, "EC PRIVATE KEY", kDER)
		return cf, kf
	}
	srvCert, srvKey = signLeaf("server", x509.ExtKeyUsageServerAuth)
	ccFile, ckFile := signLeaf("client", x509.ExtKeyUsageClientAuth)
	cliCert, err = tls.LoadX509KeyPair(ccFile, ckFile)
	if err != nil {
		t.Fatal(err)
	}
	return caFile, srvCert, srvKey, cliCert, caPool
}

func mtlsGET(adminURL string, pool *x509.CertPool, cert tls.Certificate, path string) (int, string, error) {
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: pool, Certificates: []tls.Certificate{cert}},
	}}
	resp, err := c.Get(adminURL + path)
	if err != nil {
		return 0, "", err
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(b), nil
}

func assertMTLSGET(t *testing.T, adminURL string, pool *x509.CertPool, cert tls.Certificate, path, wantSubstr string) {
	t.Helper()
	code, body, err := mtlsGET(adminURL, pool, cert, path)
	if err != nil || code != http.StatusOK || (wantSubstr != "" && !strings.Contains(body, wantSubstr)) {
		t.Fatalf("GET %s over mTLS = (%d, %v), want 200 containing %q:\n%s", path, code, err, wantSubstr, body)
	}
}

func TestRunAdminMTLSStartupReloadAndToggleReject(t *testing.T) {
	dir := t.TempDir()
	ca1, srvCert1, srvKey1, cliCert1, pool1 := writeMTLSPKI(t, dir, "a")
	ca2, _, _, cliCert2, _ := writeMTLSPKI(t, dir, "b")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	writeCfg := func(adminListen, ca, cert, key string) {
		mtls := ""
		if ca != "" {
			mtls = fmt.Sprintf("  admin:\n    mtls_client_ca_file: %q\n    tls_cert_file: %q\n    tls_key_file: %q\n", ca, cert, key)
		}
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: %q\n%s  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\n", adminListen, mtls)
		if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Non-loopback bind (0.0.0.0:0) is permitted when admin mTLS is configured.
	writeCfg("0.0.0.0:0", ca1, srvCert1, srvKey1)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh, reloadCh, reloadedCh, doneCh := make(chan [2]string, 1), make(chan struct{}, 1), make(chan struct{}, 1), make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(p, a string) { addrsCh <- [2]string{p, a} },
			reloadCh: reloadCh, onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	var adminPort string
	select {
	case addrs := <-addrsCh:
		_, adminPort, _ = net.SplitHostPort(addrs[1])
	case err := <-doneCh:
		t.Fatalf("run exited before listening: %v", err)
	}
	adminURL := "https://127.0.0.1:" + adminPort

	assertMTLSGET(t, adminURL, pool1, cliCert1, "/api/v1/status", "")

	// 1. SIGHUP with broken CA keeps old mTLS active and increments reload error counter.
	writeCfg("0.0.0.0:0", "/nonexistent/ca.pem", srvCert1, srvKey1)
	reloadCh <- struct{}{}
	<-reloadedCh
	assertMTLSGET(t, adminURL, pool1, cliCert1, "/metrics", "aegis_config_reload_errors_total 1")

	// 2. SIGHUP turning mTLS off fails closed (restart-only) and increments reload error counter.
	writeCfg("127.0.0.1:0", "", "", "")
	reloadCh <- struct{}{}
	<-reloadedCh
	assertMTLSGET(t, adminURL, pool1, cliCert1, "/metrics", "aegis_config_reload_errors_total 2")

	// 3. Valid SIGHUP rotating ClientCA revokes cliCert1 and accepts cliCert2.
	writeCfg("0.0.0.0:0", ca2, srvCert1, srvKey1)
	reloadCh <- struct{}{}
	<-reloadedCh
	if _, _, err := mtlsGET(adminURL, pool1, cliCert1, "/api/v1/status"); err == nil {
		t.Fatal("expected old cliCert1 to fail after SIGHUP ClientCA rotation")
	}
	assertMTLSGET(t, adminURL, pool1, cliCert2, "/api/v1/status", "")

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("shutdown error: %v", err)
	}
}
