package acceptance_test

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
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

const (
	originTrustHeader = "X-Aegis-Origin-Secret"
	originSecretValue = "s3cr3t-shared-with-cdn"
	spoofedJA4        = "t13d1516h2_8daaf6152771_e5627efa2ab1"
)

type identityHarness struct {
	url        string
	metaCh     chan engine.RequestMeta
	originHdr  chan http.Header
	originHits *atomic.Int32
}

type recordingExtractor struct {
	inner  engine.IdentityExtractor
	metaCh chan engine.RequestMeta
}

func (r recordingExtractor) Extract(req *http.Request) (engine.RequestMeta, error) {
	meta, err := r.inner.Extract(req)
	if err == nil {
		r.metaCh <- meta
	}
	return meta, err
}

// newIdentityHarness wires the real config loader, identity.Extractor, engine, and proxy.Handler.
// A thin recording wrapper captures the exact RequestMeta that proxy.ServeHTTP extracts.
func newIdentityHarness(t *testing.T, trustedProxies string) identityHarness {
	t.Helper()
	hits := &atomic.Int32{}
	originHdr := make(chan http.Header, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		originHdr <- r.Header.Clone()
		_, _ = io.WriteString(w, "origin")
	}))
	t.Cleanup(origin.Close)

	secretPath := filepath.Join(t.TempDir(), "origin-secret")
	if err := os.WriteFile(secretPath, []byte(originSecretValue+"\r\n"), 0o600); err != nil {
		t.Fatalf("write secret: %v", err)
	}
	yaml := fmt.Sprintf(`version: 1
server:
  proxy:
    routes:
      - name: api
        hosts: ["*"]
        paths: ["/api/*"]
        upstream: %q
identity:
  trusted_proxies: [%s]
  trusted_secret_header: %q
  trusted_secret_file: %q
  client_ip_headers: ["CF-Connecting-IP"]
  country_header: "CF-IPCountry"
  asn_header: "X-ASN"
  ja4_header: "X-JA4"
`, origin.URL, trustedProxies, originTrustHeader, secretPath)
	cfg, err := config.Decode(strings.NewReader(yaml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	metaCh := make(chan engine.RequestMeta, 1)
	h, err := proxy.New(engine.New(nil, nil), recordingExtractor{inner: ext, metaCh: metaCh}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(cfg.ToRuntimeSnapshot()); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return identityHarness{url: srv.URL, metaCh: metaCh, originHdr: originHdr, originHits: hits}
}

func (hs identityHarness) do(t *testing.T, path string, hdr map[string]string) (int, engine.RequestMeta, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, hs.url+path, nil)
	if err != nil {
		t.Fatalf("NewRequest(%q): %v", path, err)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("GET %q: %v", path, err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	var meta engine.RequestMeta
	select {
	case meta = <-hs.metaCh:
	default:
	}
	var originHdr http.Header
	select {
	case originHdr = <-hs.originHdr:
	default:
	}
	return resp.StatusCode, meta, originHdr
}

func spoofHeaders(secret string) map[string]string {
	h := map[string]string{
		"X-Forwarded-For":  "198.51.100.66",
		"CF-Connecting-IP": "203.0.113.7",
		"X-JA4":            spoofedJA4,
		"CF-IPCountry":     "us",
		"X-ASN":            "AS13335",
	}
	if secret != "" {
		h[originTrustHeader] = secret
	}
	return h
}

func assertUntrustedMeta(t *testing.T, meta engine.RequestMeta, originHdr http.Header) {
	t.Helper()
	loopback := netip.MustParseAddr("127.0.0.1")
	if meta.ClientIP != loopback || meta.Prefix != netip.MustParsePrefix("127.0.0.0/24") {
		t.Fatalf("ClientIP/Prefix = %v/%v, want peer 127.0.0.1 in 127.0.0.0/24", meta.ClientIP, meta.Prefix)
	}
	if meta.JA4 != "" || meta.ASN != 0 || meta.Country != "" || meta.TrustedProxyChain != nil {
		t.Fatalf("untrusted metadata headers leaked into RequestMeta: %+v", meta)
	}
	if originHdr == nil {
		t.Fatal("expected request to reach origin")
	}
	for _, name := range []string{originTrustHeader, "CF-Connecting-IP", "CF-IPCountry", "X-ASN", "X-JA4"} {
		if got := originHdr.Get(name); got != "" {
			t.Fatalf("header %s from untrusted peer leaked to origin: %q", name, got)
		}
	}
}

func TestSlice3bUntrustedPeerSpoofedHeadersIgnored(t *testing.T) {
	hs := newIdentityHarness(t, `"10.0.0.0/8"`)
	status, meta, originHdr := hs.do(t, "/api/items", spoofHeaders(originSecretValue))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	assertUntrustedMeta(t, meta, originHdr)
}

func TestSlice3bTrustedProxyWithSecretExtractsIdentity(t *testing.T) {
	hs := newIdentityHarness(t, `"127.0.0.1/32"`)

	status, meta, originHdr := hs.do(t, "/api/items", spoofHeaders(originSecretValue))
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if meta.ClientIP != netip.MustParseAddr("203.0.113.7") || meta.Prefix != netip.MustParsePrefix("203.0.113.0/24") {
		t.Fatalf("ClientIP/Prefix = %v/%v, want 203.0.113.7 in /24", meta.ClientIP, meta.Prefix)
	}
	if meta.ASN != 13335 || meta.Country != "US" || meta.JA4 != spoofedJA4 {
		t.Fatalf("trusted metadata = ASN:%d Country:%q JA4:%q", meta.ASN, meta.Country, meta.JA4)
	}
	if originHdr == nil || originHdr.Get(originTrustHeader) != "" {
		t.Fatalf("trusted_secret_header leaked to origin: %v", originHdr)
	}

	v6 := spoofHeaders(originSecretValue)
	v6["CF-Connecting-IP"] = "2001:db8:abcd:12ff::1"
	_, meta, _ = hs.do(t, "/api/v6", v6)
	if meta.Prefix != netip.MustParsePrefix("2001:db8:abcd:1200::/56") {
		t.Fatalf("IPv6 Prefix = %v, want 2001:db8:abcd:1200::/56", meta.Prefix)
	}

	xff := map[string]string{originTrustHeader: originSecretValue, "X-Forwarded-For": "198.51.100.9, 127.0.0.1"}
	_, meta, _ = hs.do(t, "/api/xff", xff)
	wantChain := []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.1")}
	if meta.ClientIP != netip.MustParseAddr("198.51.100.9") || !slices.Equal(meta.TrustedProxyChain, wantChain) {
		t.Fatalf("XFF fallback ClientIP=%v chain=%v, want 198.51.100.9 via %v", meta.ClientIP, meta.TrustedProxyChain, wantChain)
	}
}

func TestSlice3bTrustedProxyWrongOrMissingSecretIgnored(t *testing.T) {
	hs := newIdentityHarness(t, `"127.0.0.1/32"`)
	for name, secret := range map[string]string{"wrong": "not-the-secret", "missing": ""} {
		t.Run(name, func(t *testing.T) {
			status, meta, originHdr := hs.do(t, "/api/items", spoofHeaders(secret))
			if status != http.StatusOK {
				t.Fatalf("status = %d, want 200", status)
			}
			assertUntrustedMeta(t, meta, originHdr)
		})
	}
}

func TestSlice3bPathSmugglingRejected(t *testing.T) {
	hs := newIdentityHarness(t, `"127.0.0.1/32"`)
	for _, p := range []string{"/%2e%2e/admin", "/a/%2e%2e/b", "/api/%2E./x", "/admin;x/users", "/api%3Bjsessionid", "/api/..;/x", "/api/%2e%2e%3b/x", "/a/..;jsessionid=1/b", "/foo%00bar", "/a%5cb", "/api%2fitems", "/api/../admin"} {
		status, _, _ := hs.do(t, p, nil)
		if status != http.StatusBadRequest {
			t.Fatalf("GET %q status = %d, want 400", p, status)
		}
	}
	if n := hs.originHits.Load(); n != 0 {
		t.Fatalf("malformed paths reached origin %d times", n)
	}

	status, meta, _ := hs.do(t, "/./api//items", nil)
	if status != http.StatusOK || meta.Path != "/api/items" {
		t.Fatalf("GET /./api//items = %d path %q, want 200 /api/items", status, meta.Path)
	}
}

func TestSlice3bDirectTLSJA4BeatsTrustedHeader(t *testing.T) {
	certPath, keyPath, pool := generateSelfSignedCertFiles(t, t.TempDir(), "aegis-identity", 7)
	cfg := config.Default()
	cfg.Identity.TrustedProxies = config.StringList{"127.0.0.1/32"}
	cfg.Identity.JA4Header = "X-JA4"
	ext, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn, err := listener.NewTLSListener(rawLn, certPath, keyPath)
	if err != nil {
		_ = rawLn.Close()
		t.Fatalf("NewTLSListener: %v", err)
	}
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

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "app.example.test", MinVersion: tls.VersionTLS13},
	}}
	req, err := http.NewRequest(http.MethodGet, "https://"+rawLn.Addr().String()+"/probe", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-JA4", spoofedJA4)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTPS GET: %v", err)
	}
	_ = resp.Body.Close()
	meta := <-metaCh
	if !ja4Pattern.MatchString(meta.JA4) || meta.JA4 == spoofedJA4 || !meta.IsTLS {
		t.Fatalf("native TLS JA4 must win over trusted ja4_header; got JA4=%q IsTLS=%v", meta.JA4, meta.IsTLS)
	}
}
