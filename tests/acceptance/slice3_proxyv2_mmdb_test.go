package acceptance_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/listener"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

func buildProxyV2Header(srcIP, dstIP net.IP, srcPort, dstPort uint16) []byte {
	hdr := make([]byte, 16)
	copy(hdr[:12], "\r\n\r\n\x00\r\nQUIT\n")
	hdr[12] = 0x21 // version 2, command PROXY
	if ip4 := srcIP.To4(); ip4 != nil {
		hdr[13] = 0x11 // AF_INET, STREAM
		binary.BigEndian.PutUint16(hdr[14:16], 12)
		addr := make([]byte, 12)
		copy(addr[0:4], ip4)
		copy(addr[4:8], dstIP.To4())
		binary.BigEndian.PutUint16(addr[8:10], srcPort)
		binary.BigEndian.PutUint16(addr[10:12], dstPort)
		return append(hdr, addr...)
	}
	hdr[13] = 0x21 // AF_INET6, STREAM
	binary.BigEndian.PutUint16(hdr[14:16], 36)
	addr := make([]byte, 36)
	copy(addr[0:16], srcIP.To16())
	copy(addr[16:32], dstIP.To16())
	binary.BigEndian.PutUint16(addr[32:34], srcPort)
	binary.BigEndian.PutUint16(addr[34:36], dstPort)
	return append(hdr, addr...)
}

func waitMeta(t *testing.T, ch <-chan engine.RequestMeta) engine.RequestMeta {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for RequestMeta")
		return engine.RequestMeta{}
	}
}

func startProxyV2Server(t *testing.T, trustedCIDRs []string, originHits *atomic.Int32, rejects *atomic.Int32) (string, <-chan engine.RequestMeta, <-chan http.Header) {
	t.Helper()
	originHdr := make(chan http.Header, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		originHdr <- r.Header.Clone()
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(origin.Close)

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ppLn, err := listener.NewProxyProtoListener(baseLn, trustedCIDRs, func(_ net.Addr, _ error) {
		rejects.Add(1)
	})
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("NewProxyProtoListener: %v", err)
	}

	// Share the exact same trusted_proxies list between PROXY v2 and identity.Extractor (matches production).
	cfg := config.Default()
	cfg.Identity.TrustedProxies = config.StringList(trustedCIDRs)
	cfg.Identity.JA4Header = "X-JA4"
	cfg.Identity.ASNHeader = "X-ASN"
	cfg.Identity.CountryHeader = "CF-IPCountry"
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	t.Cleanup(func() { _ = ext.Close() })

	metaCh := make(chan engine.RequestMeta, 1)
	h, err := proxy.New(engine.New(nil, nil), recordingExtractor{inner: ext, metaCh: metaCh}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "all", Paths: []string{"/*"}, Upstream: origin.URL}}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ppLn) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ppLn.Addr().String(), metaCh, originHdr
}

func sendRawTCP(t *testing.T, addr string, payload []byte) []byte {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write(payload)
	resp, _ := io.ReadAll(conn)
	return resp
}

func TestSlice3cProxyV2TrustedAndFailClosed(t *testing.T) {
	var hits, rejects atomic.Int32
	addr, metaCh, originHdrCh := startProxyV2Server(t, []string{"127.0.0.1/32"}, &hits, &rejects)

	// 1. Trusted PROXY v2 peer carrying untrusted client IP 203.0.113.42:
	//    identity must judge trust on 203.0.113.42 (NOT the LB peer 127.0.0.1), ignore spoofed
	//    XFF/JA4/ASN/Country headers, and strip configured metadata headers before origin.
	ppHdr := buildProxyV2Header(net.ParseIP("203.0.113.42"), net.ParseIP("127.0.0.1"), 54321, 8080)
	reqBytes := "GET /hello HTTP/1.1\r\nHost: app.example.test\r\n" +
		"X-Forwarded-For: 9.9.9.9\r\nX-JA4: " + spoofedJA4 + "\r\nX-ASN: AS64512\r\nCF-IPCountry: US\r\n" +
		"Connection: close\r\n\r\n"
	resp := sendRawTCP(t, addr, append(ppHdr, reqBytes...))
	if len(resp) == 0 || hits.Load() != 1 {
		t.Fatalf("trusted PROXY v2 failed: respLen=%d hits=%d", len(resp), hits.Load())
	}
	meta := waitMeta(t, metaCh)
	if meta.ClientIP != netip.MustParseAddr("203.0.113.42") || meta.Prefix != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("PROXY v2 ClientIP/Prefix = %v/%v, want 203.0.113.42 /24", meta.ClientIP, meta.Prefix)
	}
	if meta.JA4 != "" || meta.ASN != 0 || meta.Country != "" {
		t.Fatalf("spoofed headers trusted through PROXY v2 untrusted client: %+v", meta)
	}
	assertHeadersStripped(t, <-originHdrCh, "X-JA4", "X-ASN", "CF-IPCountry")

	// 2. Malformed / PROXY v1 header from trusted peer closes connection with 0 bytes and 0 origin hits.
	badResp := sendRawTCP(t, addr, []byte("PROXY TCP4 1.2.3.4 5.6.7.8 1234 80\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n"))
	if len(badResp) != 0 || hits.Load() != 1 || rejects.Load() != 1 {
		t.Fatalf("malformed PROXY v2 did not fail closed: resp=%q hits=%d rejects=%d", string(badResp), hits.Load(), rejects.Load())
	}

	// 3. Untrusted peer (outside trusted_proxies) closes connection with 0 bytes and 0 origin hits.
	var untrustedHits, untrustedRejects atomic.Int32
	untrustedAddr, _, _ := startProxyV2Server(t, []string{"10.0.0.0/8"}, &untrustedHits, &untrustedRejects)
	untrustedResp := sendRawTCP(t, untrustedAddr, append(ppHdr, "GET /spoof HTTP/1.1\r\nHost: x\r\n\r\n"...))
	if len(untrustedResp) != 0 || untrustedHits.Load() != 0 || untrustedRejects.Load() != 1 {
		t.Fatalf("untrusted peer did not fail closed: resp=%q hits=%d rejects=%d", string(untrustedResp), untrustedHits.Load(), untrustedRejects.Load())
	}
}

func assertHeadersStripped(t *testing.T, hdr http.Header, names ...string) {
	t.Helper()
	for _, name := range names {
		if got := hdr.Get(name); got != "" {
			t.Fatalf("spoofed header %s leaked to origin through PROXY v2: %q", name, got)
		}
	}
}

func TestSlice3cProxyV2WithDirectTLSAndMMDB(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pool := generateSelfSignedCertFiles(t, dir, "pp-tls", 31)
	asnPath := filepath.Join(dir, "asn.mmdb")
	countryPath := filepath.Join(dir, "country.mmdb")
	if err := os.WriteFile(asnPath, buildMinimalTestMMDB(13335, ""), 0o600); err != nil {
		t.Fatalf("write asn mmdb: %v", err)
	}
	if err := os.WriteFile(countryPath, buildMinimalTestMMDB(0, "DE"), 0o600); err != nil {
		t.Fatalf("write country mmdb: %v", err)
	}

	baseLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ppLn, err := listener.NewProxyProtoListener(baseLn, []string{"127.0.0.1/32"}, nil)
	if err != nil {
		_ = baseLn.Close()
		t.Fatalf("NewProxyProtoListener: %v", err)
	}
	tlsLn, err := listener.NewTLSListener(ppLn, certPath, keyPath)
	if err != nil {
		_ = ppLn.Close()
		t.Fatalf("NewTLSListener: %v", err)
	}

	cfg := config.Default().Identity
	cfg.GeoIPASNMMDB = asnPath
	cfg.GeoIPCountryMMDB = countryPath
	ext, err := identity.New(cfg)
	if err != nil {
		t.Fatalf("identity.New with MMDB: %v", err)
	}
	defer func() { _ = ext.Close() }()

	metaCh := make(chan engine.RequestMeta, 1)
	srv := &http.Server{
		ConnContext:       tlsLn.ConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			meta, extractErr := ext.Extract(r)
			if extractErr != nil {
				http.Error(w, extractErr.Error(), http.StatusBadRequest)
				return
			}
			metaCh <- meta
			w.WriteHeader(http.StatusOK)
		}),
	}
	go func() { _ = srv.Serve(tlsLn) }()
	t.Cleanup(func() { _ = srv.Close() })

	meta := doProxyV2TLSRequest(t, tlsLn.Addr().String(), pool, metaCh)
	if meta.ClientIP != netip.MustParseAddr("198.51.100.77") || !ja4Pattern.MatchString(meta.JA4) || !meta.IsTLS {
		t.Fatalf("TLS+PROXYv2 meta = %+v", meta)
	}
	if meta.ASN != 13335 || meta.Country != "DE" {
		t.Fatalf("MMDB enrichment = (ASN:%d Country:%q), want (13335, DE)", meta.ASN, meta.Country)
	}
}

func doProxyV2TLSRequest(t *testing.T, addr string, pool *x509.CertPool, metaCh <-chan engine.RequestMeta) engine.RequestMeta {
	t.Helper()
	rawConn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = rawConn.Close() }()
	_ = rawConn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := rawConn.Write(buildProxyV2Header(net.ParseIP("198.51.100.77"), net.ParseIP("127.0.0.1"), 44444, 443)); err != nil {
		t.Fatalf("write PROXY v2: %v", err)
	}
	tlsConn := tls.Client(rawConn, &tls.Config{RootCAs: pool, ServerName: "app.example.test", MinVersion: tls.VersionTLS13})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake over PROXY v2: %v", err)
	}
	if _, err := io.WriteString(tlsConn, "GET /tls-pp HTTP/1.1\r\nHost: app.example.test\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("write HTTP: %v", err)
	}
	_, _ = io.ReadAll(tlsConn)
	return waitMeta(t, metaCh)
}

// buildMinimalTestMMDB constructs a valid, self-contained MaxMind DB binary mapping all IPs to a single record.
func buildMinimalTestMMDB(asn uint32, country string) []byte {
	tree := []byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}
	sep := make([]byte, 16)
	var data []byte
	if asn != 0 {
		data = append(data, mmdbMap(1)...)
		data = append(data, mmdbStr("autonomous_system_number")...)
		data = append(data, mmdbUint32(asn)...)
	} else {
		data = append(data, mmdbMap(1)...)
		data = append(data, mmdbStr("country")...)
		data = append(data, mmdbMap(1)...)
		data = append(data, mmdbStr("iso_code")...)
		data = append(data, mmdbStr(country)...)
	}
	meta := append([]byte("\xab\xcd\xefMaxMind.com"), mmdbMap(5)...)
	meta = append(meta, mmdbStr("node_count")...)
	meta = append(meta, mmdbUint32(1)...)
	meta = append(meta, mmdbStr("record_size")...)
	meta = append(meta, mmdbUint16(24)...)
	meta = append(meta, mmdbStr("ip_version")...)
	meta = append(meta, mmdbUint16(6)...)
	meta = append(meta, mmdbStr("binary_format_major_version")...)
	meta = append(meta, mmdbUint16(2)...)
	meta = append(meta, mmdbStr("binary_format_minor_version")...)
	meta = append(meta, mmdbUint16(0)...)
	return append(append(append(tree, sep...), data...), meta...)
}

func mmdbMap(n byte) []byte  { return []byte{(7 << 5) | n} }
func mmdbStr(s string) []byte { return append([]byte{(2 << 5) | byte(len(s))}, s...) } //nolint:gosec // short static keys < 29 bytes
func mmdbUint16(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
func mmdbUint32(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }
