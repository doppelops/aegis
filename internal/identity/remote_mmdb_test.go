package identity_test

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

func buildFlatTestMMDB(asnVal any, countryCode string) []byte {
	tree := []byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}
	sep := make([]byte, 16)
	mMap := func(n byte) []byte { return []byte{(7 << 5) | n} }
	mStr := func(s string) []byte { return append([]byte{(2 << 5) | byte(len(s))}, s...) } //nolint:gosec // short static test keys
	mU16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
	mU32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }

	var entries byte
	var fields []byte
	switch v := asnVal.(type) {
	case string:
		entries++
		fields = append(fields, mStr("asn")...)
		fields = append(fields, mStr(v)...)
	case uint32:
		entries++
		fields = append(fields, mStr("asn")...)
		fields = append(fields, mU32(v)...)
	}
	if countryCode != "" {
		entries++
		fields = append(fields, mStr("country_code")...)
		fields = append(fields, mStr(countryCode)...)
	}
	data := append(mMap(entries), fields...)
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

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTestGeoIPServer(t *testing.T, asnMode *atomic.Int32) *httptest.Server {
	t.Helper()
	asnV1 := buildTestMMDB(13335, "")
	asnV2 := gzipBytes(t, buildFlatTestMMDB("AS15169", "US"))
	countryV1 := buildFlatTestMMDB(nil, "DE")
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/asn.mmdb":
			serveTestASN(w, r, asnMode.Load(), asnV1, asnV2)
		case "/country.mmdb":
			w.Header().Set("ETag", `"c1"`)
			_, _ = w.Write(countryV1)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func serveTestASN(w http.ResponseWriter, r *http.Request, mode int32, asnV1, asnV2 []byte) {
	switch mode {
	case 0:
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(asnV1)
	case 1:
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
	case 2:
		w.WriteHeader(http.StatusInternalServerError)
	case 3:
		_, _ = w.Write([]byte("corrupt-not-mmdb"))
	case 4:
		w.Header().Set("ETag", `"v2"`)
		_, _ = w.Write(asnV2)
	}
}

func assertLookup(t *testing.T, ext *identity.Extractor, ip netip.Addr, wantASN uint32, wantCountry, label string) {
	t.Helper()
	if asn, country := ext.LookupIP(ip); asn != wantASN || country != wantCountry {
		t.Fatalf("%s: LookupIP = (%d, %q), want (%d, %q)", label, asn, country, wantASN, wantCountry)
	}
}

func TestRemoteGeoIPFetchGzip304FallbackAndReload(t *testing.T) {
	var asnMode atomic.Int32 // 0=v1, 1=304, 2=500, 3=corrupt, 4=v2 gzip combined
	srv := newTestGeoIPServer(t, &asnMode)
	defer srv.Close()

	var refreshCount, errCount atomic.Int32
	cfg := baseCfg()
	cfg.GeoIP = config.GeoIPConfig{
		ASN:     config.GeoIPSourceConfig{URL: srv.URL + "/asn.mmdb", AllowInsecureHTTP: true, RefreshInterval: config.Duration(time.Hour)},
		Country: config.GeoIPSourceConfig{URL: srv.URL + "/country.mmdb", AllowInsecureHTTP: true, RefreshInterval: config.Duration(time.Hour)},
	}
	ext, err := identity.NewWithOptions(cfg, identity.GeoIPOptions{
		Client:       srv.Client(),
		OnRefresh:    func(string, time.Time, int) { refreshCount.Add(1) },
		OnRefreshErr: func(string, error) { errCount.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	defer func() { _ = ext.Close() }()

	ip := netip.MustParseAddr("198.51.100.7")
	ext.SyncGeoIPOnce(t.Context())
	assertLookup(t, ext, ip, 13335, "DE", "initial fetch")
	if meta := mustExtract(t, ext, newReq("198.51.100.7:1234", nil)); meta.ASN != 13335 || meta.Country != "DE" {
		t.Fatalf("Extract v1 = (%d, %q), want (13335, DE)", meta.ASN, meta.Country)
	}

	beforeRefresh := refreshCount.Load()
	asnMode.Store(1)
	ext.SyncGeoIPOnce(t.Context())
	assertLookup(t, ext, ip, 13335, "DE", "after 304")
	if refreshCount.Load() != beforeRefresh+1 { // country returned 200 again, asn returned 304
		t.Fatalf("refreshCount after 304 = %d, want %d", refreshCount.Load(), beforeRefresh+1)
	}

	asnMode.Store(2)
	ext.SyncGeoIPOnce(t.Context())
	asnMode.Store(3)
	ext.SyncGeoIPOnce(t.Context())
	assertLookup(t, ext, ip, 13335, "DE", "after 500 and corrupt")
	if errCount.Load() != 2 {
		t.Fatalf("errCount = %d, want 2", errCount.Load())
	}

	cfgCombined := cfg
	cfgCombined.GeoIP.Country = config.GeoIPSourceConfig{}
	if err := ext.Reload(cfgCombined); err != nil {
		t.Fatalf("Reload combined: %v", err)
	}
	assertLookup(t, ext, ip, 13335, "", "after disabling country slot")
	asnMode.Store(4)
	ext.SyncGeoIPOnce(t.Context())
	assertLookup(t, ext, ip, 15169, "US", "after gzip combined flat MMDB")

	if err := ext.Reload(baseCfg()); err != nil {
		t.Fatalf("Reload off: %v", err)
	}
	assertLookup(t, ext, ip, 0, "", "after disabling GeoIP")
}

func TestRemoteGeoIPNumericFlatASNAndStartStop(t *testing.T) {
	body := buildFlatTestMMDB(uint32(213412), "FR")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	loaded := make(chan struct{}, 1)
	cfg := baseCfg()
	cfg.GeoIP.ASN = config.GeoIPSourceConfig{URL: srv.URL + "/asn.mmdb", AllowInsecureHTTP: true}
	ext, err := identity.NewWithOptions(cfg, identity.GeoIPOptions{
		Client: srv.Client(),
		OnRefresh: func(string, time.Time, int) {
			select {
			case loaded <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewWithOptions: %v", err)
	}
	stop := ext.Start(t.Context())
	defer stop()
	defer func() { _ = ext.Close() }()

	select {
	case <-loaded:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for background GeoIP load")
	}
	if asn, country := ext.LookupIP(netip.MustParseAddr("91.230.168.151")); asn != 213412 || country != "FR" {
		t.Fatalf("LookupIP numeric flat ASN = (%d, %q), want (213412, FR)", asn, country)
	}
}
