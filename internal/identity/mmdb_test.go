package identity_test

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

func buildTestMMDB(asn uint32, country string) []byte {
	tree := []byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}
	sep := make([]byte, 16)
	mMap := func(n byte) []byte { return []byte{(7 << 5) | n} }
	mStr := func(s string) []byte { return append([]byte{(2 << 5) | byte(len(s))}, s...) } //nolint:gosec // short static test keys
	mU16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
	mU32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }

	var data []byte
	if asn != 0 {
		data = append(data, mMap(1)...)
		data = append(data, mStr("autonomous_system_number")...)
		data = append(data, mU32(asn)...)
	} else {
		data = append(data, mMap(1)...)
		data = append(data, mStr("country")...)
		data = append(data, mMap(1)...)
		data = append(data, mStr("iso_code")...)
		data = append(data, mStr(country)...)
	}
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

func TestMMDBFallbackPrecedenceAndReloadFailClosed(t *testing.T) {
	dir := t.TempDir()
	asn1 := filepath.Join(dir, "asn1.mmdb")
	asn2 := filepath.Join(dir, "asn2.mmdb")
	country1 := filepath.Join(dir, "country1.mmdb")
	corrupt := filepath.Join(dir, "corrupt.mmdb")
	if err := os.WriteFile(asn1, buildTestMMDB(13335, ""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(asn2, buildTestMMDB(15169, ""), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(country1, buildTestMMDB(0, "FR"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(corrupt, []byte("not-an-mmdb"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Missing or corrupt MMDB fails closed at startup.
	badCfg := baseCfg()
	badCfg.GeoIPASNMMDB = corrupt
	if _, err := identity.New(badCfg); err == nil {
		t.Fatal("expected New to fail on corrupt ASN MMDB")
	}
	badCfg.GeoIPASNMMDB, badCfg.GeoIPCountryMMDB = asn1, corrupt
	if _, err := identity.New(badCfg); err == nil {
		t.Fatal("expected New to fail on corrupt Country MMDB")
	}

	cfg := baseCfg()
	cfg.GeoIPASNMMDB, cfg.GeoIPCountryMMDB = asn1, country1
	ext := mustNew(t, cfg)
	defer func() { _ = ext.Close() }()

	assertMMDBPrecedence(t, ext)
	assertMMDBReload(t, ext, cfg, badCfg, asn2)
}

func assertMMDBPrecedence(t *testing.T, ext *identity.Extractor) {
	t.Helper()
	meta := mustExtract(t, ext, newReq("198.51.100.1:1234", nil))
	if meta.ASN != 13335 || meta.Country != "FR" {
		t.Fatalf("MMDB fallback = (ASN:%d Country:%q), want (13335, FR)", meta.ASN, meta.Country)
	}
	metaHdr := mustExtract(t, ext, newReq("10.1.1.1:443", map[string][]string{"X-ASN": {"AS64512"}, "CF-IPCountry": {"JP"}}))
	if metaHdr.ASN != 64512 || metaHdr.Country != "JP" {
		t.Fatalf("trusted header precedence = (ASN:%d Country:%q), want (64512, JP)", metaHdr.ASN, metaHdr.Country)
	}
}

func assertMMDBReload(t *testing.T, ext *identity.Extractor, cfg, badCfg config.IdentityConfig, asn2 string) {
	t.Helper()
	if err := ext.Reload(badCfg); err == nil {
		t.Fatal("expected Reload to fail on corrupt MMDB")
	}
	if got := mustExtract(t, ext, newReq("198.51.100.1:1234", nil)).ASN; got != 13335 {
		t.Fatalf("failed reload lost active ASN MMDB: got %d, want 13335", got)
	}
	nextCfg := cfg
	nextCfg.GeoIPASNMMDB = asn2
	_, abort, err := ext.PrepareReload(nextCfg)
	if err != nil {
		t.Fatalf("PrepareReload (abort): %v", err)
	}
	abort()
	if got := mustExtract(t, ext, newReq("198.51.100.1:1234", nil)).ASN; got != 13335 {
		t.Fatalf("aborted reload mutated ASN to %d", got)
	}
	commit, abort2, err := ext.PrepareReload(nextCfg)
	if err != nil {
		t.Fatalf("PrepareReload (commit): %v", err)
	}
	defer abort2()
	commit()
	if got := mustExtract(t, ext, newReq("198.51.100.1:1234", nil)).ASN; got != 15169 {
		t.Fatalf("committed reload ASN = %d, want 15169", got)
	}
}

func TestMMDBZeroConfigDoesNotFail(t *testing.T) {
	ext := mustNew(t, config.IdentityConfig{})
	if err := ext.Close(); err != nil {
		t.Fatalf("Close without MMDB: %v", err)
	}
}
