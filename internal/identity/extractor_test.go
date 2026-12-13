package identity_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/pkg/engine"
)

func baseCfg() config.IdentityConfig {
	cfg := config.Default().Identity
	cfg.TrustedProxies = config.StringList{"10.0.0.0/8", "2001:db8:ffff::/48"}
	cfg.ClientIPHeaders = config.StringList{"CF-Connecting-IPv6", "CF-Connecting-IP"}
	cfg.CountryHeader, cfg.ASNHeader, cfg.JA4Header = "CF-IPCountry", "X-ASN", "X-JA4"
	return cfg
}

func mustNew(t testing.TB, cfg config.IdentityConfig) *identity.Extractor {
	t.Helper()
	ext, err := identity.New(cfg)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	return ext
}

func newReq(remote string, hdr map[string][]string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "http://app.example.test/api/x", nil)
	r.RemoteAddr = remote
	for k, vs := range hdr {
		for _, v := range vs {
			r.Header.Add(k, v)
		}
	}
	return r
}

func mustExtract(t *testing.T, ext *identity.Extractor, r *http.Request) engine.RequestMeta {
	t.Helper()
	meta, err := ext.Extract(r)
	if err != nil {
		t.Fatalf("Extract: %v", err)
	}
	return meta
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestExtractUsesRawEscapedPath(t *testing.T) {
	ext := mustNew(t, baseCfg())
	for _, target := range []string{"/a%2fb", "/%2e%2e/admin", "/x%5c"} {
		r := httptest.NewRequest(http.MethodGet, "http://h"+target, nil)
		if _, err := ext.Extract(r); !errors.Is(err, engine.ErrInvalidPath) {
			t.Errorf("Extract(%q) err = %v, want ErrInvalidPath", target, err)
		}
	}
}

func TestExtractUntrustedPeerIgnoresHeaders(t *testing.T) {
	ext := mustNew(t, baseCfg())
	r := newReq("192.0.2.10:5555", map[string][]string{
		"X-Forwarded-For": {"198.51.100.1"}, "CF-Connecting-IP": {"198.51.100.2"},
		"CF-IPCountry": {"US"}, "X-ASN": {"13335"}, "X-JA4": {"t13d1516h2_8daaf6152771_e5627efa2ab1"},
	})
	meta := mustExtract(t, ext, r)
	if meta.ClientIP != addr("192.0.2.10") || meta.Prefix != netip.MustParsePrefix("192.0.2.0/24") {
		t.Fatalf("ClientIP/Prefix = %v/%v", meta.ClientIP, meta.Prefix)
	}
	if meta.Country != "" || meta.ASN != 0 || meta.JA4 != "" || meta.TrustedProxyChain != nil {
		t.Fatalf("untrusted headers leaked: %+v", meta)
	}
	for _, name := range []string{"CF-Connecting-IP", "CF-IPCountry", "X-ASN", "X-JA4"} {
		if got := r.Header.Get(name); got != "" {
			t.Fatalf("untrusted spoofed header %s was not stripped: %q", name, got)
		}
	}
	if meta.Path != "/api/x" || meta.Host != "app.example.test" || meta.Method != http.MethodGet || meta.Headers == nil {
		t.Fatalf("basic request fields not populated: %+v", meta)
	}
}

func TestExtractTrustedClientIPHeaders(t *testing.T) {
	ext := mustNew(t, baseCfg())
	tests := []struct {
		name string
		hdr  map[string][]string
		want netip.Addr
	}{
		{"first header wins", map[string][]string{"CF-Connecting-IPv6": {"2001:db8::7"}, "CF-Connecting-IP": {"203.0.113.7"}}, addr("2001:db8::7")},
		{"absent header falls through", map[string][]string{"CF-Connecting-IP": {" 203.0.113.7 "}}, addr("203.0.113.7")},
		{"malformed header does not fall through", map[string][]string{"CF-Connecting-IPv6": {"not-an-ip"}, "CF-Connecting-IP": {"203.0.113.7"}}, addr("10.1.1.1")},
		{"comma list rejected without XFF fallback", map[string][]string{"CF-Connecting-IP": {"203.0.113.7, 203.0.113.8"}, "X-Forwarded-For": {"198.51.100.99"}}, addr("10.1.1.1")},
		{"duplicate values rejected without XFF fallback", map[string][]string{"CF-Connecting-IP": {"203.0.113.7", "203.0.113.8"}, "X-Forwarded-For": {"198.51.100.99"}}, addr("10.1.1.1")},
		{"zoned rejected", map[string][]string{"CF-Connecting-IP": {"fe80::1%eth0"}}, addr("10.1.1.1")},
		{"v4-mapped unmapped", map[string][]string{"CF-Connecting-IP": {"::ffff:203.0.113.9"}}, addr("203.0.113.9")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			meta := mustExtract(t, ext, newReq("10.1.1.1:443", tc.hdr))
			if meta.ClientIP != tc.want {
				t.Fatalf("ClientIP = %v, want %v", meta.ClientIP, tc.want)
			}
			if !slices.Equal(meta.TrustedProxyChain, []netip.Addr{addr("10.1.1.1")}) {
				t.Fatalf("TrustedProxyChain = %v", meta.TrustedProxyChain)
			}
		})
	}
}

func TestExtractForwardedForRightToLeft(t *testing.T) {
	ext := mustNew(t, baseCfg())
	tests := []struct {
		name      string
		xff       []string
		want      netip.Addr
		wantChain []string
	}{
		{"skips trusted hops across values", []string{"1.1.1.1, 198.51.100.4", "10.0.0.2 , 10.0.0.3"}, addr("198.51.100.4"), []string{"10.1.1.1", "10.0.0.3", "10.0.0.2"}},
		{"malformed hop stops at last valid", []string{"198.51.100.4, garbage, 10.0.0.3"}, addr("10.0.0.3"), []string{"10.1.1.1", "10.0.0.3"}},
		{"empty hop stops at peer", []string{"198.51.100.4,"}, addr("10.1.1.1"), []string{"10.1.1.1"}},
		{"all trusted yields leftmost", []string{"10.0.0.9, 10.0.0.8"}, addr("10.0.0.9"), []string{"10.1.1.1", "10.0.0.8", "10.0.0.9"}},
		{"no header uses peer", nil, addr("10.1.1.1"), []string{"10.1.1.1"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			meta := mustExtract(t, ext, newReq("10.1.1.1:443", map[string][]string{"X-Forwarded-For": tc.xff}))
			var chain []string
			for _, a := range meta.TrustedProxyChain {
				chain = append(chain, a.String())
			}
			if meta.ClientIP != tc.want || !slices.Equal(chain, tc.wantChain) {
				t.Fatalf("got %v via %v, want %v via %v", meta.ClientIP, chain, tc.want, tc.wantChain)
			}
		})
	}
}

func TestExtractForwardedForHopLimit(t *testing.T) {
	ext := mustNew(t, baseCfg())
	hops := slices.Repeat([]string{"10.0.0.5"}, 1000)
	meta := mustExtract(t, ext, newReq("10.1.1.1:443", map[string][]string{"X-Forwarded-For": {"198.51.100.4, " + strings.Join(hops, ",")}}))
	if meta.ClientIP != addr("10.0.0.5") || len(meta.TrustedProxyChain) > 17 {
		t.Fatalf("hop limit not enforced: client=%v chain=%d", meta.ClientIP, len(meta.TrustedProxyChain))
	}
}

func TestExtractTrustedMetadataParsing(t *testing.T) {
	ext := mustNew(t, baseCfg())
	tests := []struct {
		country, asn, ja4 string
		wantCountry       string
		wantASN           uint32
		wantJA4           string
	}{
		{" de ", "AS13335", "t13d1516h2_8daaf6152771_e5627efa2ab1", "DE", 13335, "t13d1516h2_8daaf6152771_e5627efa2ab1"},
		{"T1", "as64512", "t13d1516H1_8daaf6152771_e5627efa2ab1", "", 64512, "t13d1516H1_8daaf6152771_e5627efa2ab1"},
		{"USA", "4294967296", "t13d<script>", "", 0, ""},
		{"ß", "-1", strings.Repeat("a", 65), "", 0, ""},
		{"gb", " 15169 ", "", "GB", 15169, ""},
	}
	for _, tc := range tests {
		meta := mustExtract(t, ext, newReq("10.1.1.1:443", map[string][]string{
			"CF-IPCountry": {tc.country}, "X-ASN": {tc.asn}, "X-JA4": {tc.ja4},
		}))
		if meta.Country != tc.wantCountry || meta.ASN != tc.wantASN || meta.JA4 != tc.wantJA4 {
			t.Errorf("(%q,%q,%q) -> (%q,%d,%q), want (%q,%d,%q)", tc.country, tc.asn, tc.ja4,
				meta.Country, meta.ASN, meta.JA4, tc.wantCountry, tc.wantASN, tc.wantJA4)
		}
	}
}

func TestExtractNativeTLSJA4WinsOverHeader(t *testing.T) {
	ext := mustNew(t, baseCfg())
	slot := &atomic.Pointer[engine.TLSInfo]{}
	slot.Store(&engine.TLSInfo{JA4: "t13d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb", ServerName: "sni.example.test"})
	r := newReq("10.1.1.1:443", map[string][]string{"X-JA4": {"t13d1516h2_8daaf6152771_e5627efa2ab1"}})
	r.TLS = &tls.ConnectionState{ServerName: "sni.example.test"}
	r = r.WithContext(engine.WithTLSInfoSlot(context.Background(), slot))
	meta := mustExtract(t, ext, r)
	if meta.JA4 != "t13d0000h2_aaaaaaaaaaaa_bbbbbbbbbbbb" || !meta.IsTLS || meta.TLSServerName != "sni.example.test" {
		t.Fatalf("native TLS info not preferred: %+v", meta)
	}
}

func TestExtractPrefixAggregation(t *testing.T) {
	cfg := baseCfg()
	cfg.IPv4PrefixBits, cfg.IPv6PrefixBits = 16, 128
	ext := mustNew(t, cfg)
	tests := map[string]string{
		"192.0.2.77:1":              "192.0.0.0/16",
		"[2001:db8:1:2:3::9]:1":     "2001:db8:1:2::/64",
		"[::ffff:192.0.2.77]:1":     "192.0.0.0/16",
		"[fe80::1%eth0]:1":          "fe80::/64",
		"not-an-addr":               "invalid Prefix",
		"[2001:db8:ffff::1]:1":      "2001:db8:ffff::/64",
		"[2001:db8:ffff::abcd]:443": "2001:db8:ffff::/64",
	}
	for remote, want := range tests {
		if got := mustExtract(t, ext, newReq(remote, nil)).Prefix.String(); got != want {
			t.Errorf("Prefix(%s) = %s, want %s", remote, got, want)
		}
	}
	// Zero-value IdentityConfig must default safely to /24 and /56 (never /0).
	zeroExt := mustNew(t, config.IdentityConfig{})
	if got := mustExtract(t, zeroExt, newReq("192.0.2.77:1", nil)).Prefix.String(); got != "192.0.2.0/24" {
		t.Fatalf("zero-config IPv4 Prefix = %s, want 192.0.2.0/24", got)
	}
	if got := mustExtract(t, zeroExt, newReq("[2001:db8:1:2::9]:1", nil)).Prefix.String(); got != "2001:db8:1::/56" {
		t.Fatalf("zero-config IPv6 Prefix = %s, want 2001:db8:1::/56", got)
	}
}

func TestExtractTrustedSecretHeader(t *testing.T) {
	cfg := baseCfg()
	cfg.TrustedSecretHeader, cfg.TrustedSecretEnv = "X-Origin-Secret", "AEGIS_IDENTITY_TEST_SECRET"
	t.Setenv("AEGIS_IDENTITY_TEST_SECRET", "correct-horse\n")
	ext := mustNew(t, cfg)
	tests := map[string]struct {
		vals    []string
		trusted bool
	}{
		"match":     {[]string{"correct-horse"}, true},
		"wrong":     {[]string{"correct-horsf"}, false},
		"prefix":    {[]string{"correct"}, false},
		"missing":   {nil, false},
		"duplicate": {[]string{"correct-horse", "correct-horse"}, false},
	}
	for name, tc := range tests {
		r := newReq("10.1.1.1:443", map[string][]string{
			"X-Origin-Secret": tc.vals, "CF-Connecting-IP": {"203.0.113.7"},
		})
		meta := mustExtract(t, ext, r)
		if got := meta.ClientIP == addr("203.0.113.7"); got != tc.trusted {
			t.Errorf("%s: trusted = %v, want %v", name, got, tc.trusted)
		}
		if r.Header.Get("X-Origin-Secret") != "" || meta.Headers.Get("X-Origin-Secret") != "" {
			t.Errorf("%s: trusted_secret_header was not stripped atomically by Extract", name)
		}
	}

	// Renaming trusted_secret_header via PrepareReload+commit atomically switches both verification and stripping.
	renamed := cfg
	renamed.TrustedSecretHeader = "X-New-Origin-Secret"
	commit, abort, err := ext.PrepareReload(renamed)
	if err != nil {
		t.Fatalf("PrepareReload rename: %v", err)
	}
	defer abort()
	commit()
	oldReq := newReq("10.1.1.1:443", map[string][]string{"X-Origin-Secret": {"correct-horse"}, "CF-Connecting-IP": {"203.0.113.7"}})
	if mustExtract(t, ext, oldReq).ClientIP == addr("203.0.113.7") {
		t.Fatal("old secret header must not be trusted after rename")
	}
	newReqObj := newReq("10.1.1.1:443", map[string][]string{"X-New-Origin-Secret": {"correct-horse"}, "CF-Connecting-IP": {"203.0.113.7"}})
	if mustExtract(t, ext, newReqObj).ClientIP != addr("203.0.113.7") || newReqObj.Header.Get("X-New-Origin-Secret") != "" {
		t.Fatal("new secret header must be trusted and atomically stripped after rename")
	}
}

func TestNewAndReloadFailClosedOnSecretErrors(t *testing.T) {
	cfg := baseCfg()
	cfg.TrustedSecretHeader = "X-Origin-Secret"
	cfg.TrustedSecretFile = filepath.Join(t.TempDir(), "missing")
	if _, err := identity.New(cfg); err == nil {
		t.Fatal("New must fail when trusted_secret_file is unreadable")
	}

	good := baseCfg()
	good.TrustedSecretHeader = "X-Origin-Secret"
	good.TrustedSecretFile = filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(good.TrustedSecretFile, []byte("v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ext := mustNew(t, good)
	req := func(secret string) *http.Request {
		return newReq("10.1.1.1:443", map[string][]string{"X-Origin-Secret": {secret}, "CF-Connecting-IP": {"203.0.113.7"}})
	}
	if err := ext.Reload(cfg); err == nil {
		t.Fatal("Reload must fail when trusted_secret_file is unreadable")
	}
	if mustExtract(t, ext, req("v1")).ClientIP != addr("203.0.113.7") {
		t.Fatal("failed reload must keep previous secret active")
	}

	if err := os.WriteFile(good.TrustedSecretFile, []byte("v2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	commit, abort, err := ext.PrepareReload(good)
	if err != nil {
		t.Fatalf("PrepareReload: %v", err)
	}
	defer abort()
	if mustExtract(t, ext, req("v2")).ClientIP == addr("203.0.113.7") {
		t.Fatal("PrepareReload must not change active state before commit")
	}
	commit()
	if mustExtract(t, ext, req("v2")).ClientIP != addr("203.0.113.7") {
		t.Fatal("commit must activate rotated secret")
	}

	bad := baseCfg()
	bad.TrustedProxies = config.StringList{"nope"}
	if _, err := identity.New(bad); err == nil {
		t.Fatal("New must reject invalid trusted_proxies CIDR")
	}
}

func assertCanonical(t *testing.T, raw, got string) {
	t.Helper()
	if !strings.HasPrefix(got, "/") || strings.Contains(got, "//") || strings.ContainsAny(got, "\x00\\;") {
		t.Fatalf("CanonicalizePath(%q) = %q is not canonical", raw, got)
	}
	for seg := range strings.SplitSeq(got[1:], "/") {
		if seg == "." || seg == ".." {
			t.Fatalf("CanonicalizePath(%q) = %q retains dot segment", raw, got)
		}
	}
}

var fuzzTrusted = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("2001:db8:ffff::/48")}

func peerTrusted(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return false
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	peer = peer.WithZone("").Unmap()
	return slices.ContainsFunc(fuzzTrusted, func(p netip.Prefix) bool { return p.Contains(peer) })
}

func assertMetaInvariants(t *testing.T, remote string, meta engine.RequestMeta) {
	t.Helper()
	if meta.ClientIP.IsValid() && !meta.Prefix.Contains(meta.ClientIP) {
		t.Fatalf("Prefix %v does not contain ClientIP %v", meta.Prefix, meta.ClientIP)
	}
	if meta.ClientIP.Is6() && meta.Prefix.Bits() > 64 {
		t.Fatalf("IPv6 prefix %v finer than /64", meta.Prefix)
	}
	if len(meta.TrustedProxyChain) > 17 {
		t.Fatalf("unbounded TrustedProxyChain len %d", len(meta.TrustedProxyChain))
	}
	if meta.Country != "" && (len(meta.Country) != 2 || strings.ToUpper(meta.Country) != meta.Country) {
		t.Fatalf("invalid Country %q", meta.Country)
	}
	if !peerTrusted(remote) && (meta.ASN != 0 || meta.Country != "" || meta.JA4 != "" || meta.TrustedProxyChain != nil) {
		t.Fatalf("untrusted peer %q populated metadata: %+v", remote, meta)
	}
}

func FuzzExtractIdentity(f *testing.F) {
	f.Add("10.1.1.1:443", "198.51.100.4, 10.0.0.3", "203.0.113.7", "us", "AS13335", "t13d_abc", "/api")
	f.Add("192.0.2.1:1", "garbage,,", "::ffff:1.2.3.4", "ß", "as99999999999", "", "/%2e%2e/x")
	f.Add("[2001:db8:ffff::1]:1", "2001:db8::1", "fe80::1%eth0", "GB", "-1", "x", "//a/./b/")
	ext := mustNew(f, baseCfg())
	f.Fuzz(func(t *testing.T, remote, xff, cip, country, asn, ja4, path string) {
		r := &http.Request{Method: http.MethodGet, Host: "h", RemoteAddr: remote, URL: &url.URL{Path: path, RawPath: path}, Header: http.Header{
			"X-Forwarded-For": {xff}, "Cf-Connecting-Ip": {cip}, "Cf-Ipcountry": {country}, "X-Asn": {asn}, "X-Ja4": {ja4},
		}}
		meta, err := ext.Extract(r)
		if err != nil {
			if !errors.Is(err, engine.ErrInvalidPath) {
				t.Fatalf("unexpected Extract error: %v", err)
			}
			return
		}
		assertCanonical(t, path, meta.Path)
		assertMetaInvariants(t, remote, meta)
	})
}

// The protocol version and declared body size reach the event; an unknown size (-1) is 0, not negative.
func TestExtractCarriesProtocolAndRequestSize(t *testing.T) {
	ext := mustNew(t, baseCfg())
	r := httptest.NewRequest(http.MethodPost, "http://h/upload", strings.NewReader("12345678"))
	r.Proto = "HTTP/2.0"
	meta, err := ext.Extract(r)
	if err != nil || meta.HTTPProto != "HTTP/2.0" || meta.RequestBytes != 8 {
		t.Fatalf("meta = %q %d (err %v), want HTTP/2.0 8", meta.HTTPProto, meta.RequestBytes, err)
	}
	r = httptest.NewRequest(http.MethodPost, "http://h/stream", strings.NewReader("x"))
	r.ContentLength = -1 // chunked: unknown
	if meta, err = ext.Extract(r); err != nil || meta.RequestBytes != 0 {
		t.Fatalf("unknown size = %d (err %v), want 0", meta.RequestBytes, err)
	}
}
