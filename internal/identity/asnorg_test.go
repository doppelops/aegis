package identity_test

import (
	"encoding/binary"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

// buildOrgMMDB returns a database that answers every address with ASN 64500 and one name field.
func buildOrgMMDB(nameKey, name string) []byte {
	mStr := func(s string) []byte {
		if len(s) < 29 {
			return append([]byte{(2 << 5) | byte(len(s))}, s...) //nolint:gosec // bounded above
		}
		return append([]byte{(2 << 5) | 29, byte(len(s) - 29)}, s...) //nolint:gosec // test strings are short
	}
	mU16 := func(v uint16) []byte { return binary.BigEndian.AppendUint16([]byte{(5 << 5) | 2}, v) }
	mU32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32([]byte{(6 << 5) | 4}, v) }
	out := append([]byte{0x00, 0x00, 0x11, 0x00, 0x00, 0x11}, make([]byte, 16)...)
	out = append(out, (7<<5)|2)
	out = append(append(out, mStr("autonomous_system_number")...), mU32(64500)...)
	out = append(append(out, mStr(nameKey)...), mStr(name)...)
	out = append(append(out, "\xab\xcd\xefMaxMind.com"...), (7<<5)|5)
	out = append(append(out, mStr("node_count")...), mU32(1)...)
	out = append(append(out, mStr("record_size")...), mU16(24)...)
	out = append(append(out, mStr("ip_version")...), mU16(6)...)
	out = append(append(out, mStr("binary_format_major_version")...), mU16(2)...)
	return append(append(out, mStr("binary_format_minor_version")...), mU16(0)...)
}

func TestASNOrganizationName(t *testing.T) {
	long := strings.Repeat("é", 100) // 200 bytes: cut on a character boundary
	for _, tc := range []struct{ label, key, name, want string }{
		{"geolite", "autonomous_system_organization", "DigitalOcean, LLC", "DigitalOcean, LLC"},
		{"ipinfo", "as_name", "Example Cloud", "Example Cloud"},
		{"iplocate", "org", "Example Org", "Example Org"},
		{"name", "name", "Example Name", "Example Name"},
		{"control characters", "org", " Bad\x1b[31m\nName ", "Bad[31mName"},
		{"too long", "org", long, strings.Repeat("é", 64)},
	} {
		t.Run(tc.label, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "asn.mmdb")
			if err := os.WriteFile(path, buildOrgMMDB(tc.key, tc.name), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg := config.Default().Identity
			cfg.GeoIPASNMMDB = path
			ext, err := identity.New(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = ext.Close() }()
			asn, org, _ := ext.LookupIPInfo(netip.MustParseAddr("203.0.113.7"))
			if asn != 64500 || org != tc.want {
				t.Fatalf("LookupIPInfo = (%d, %q), want (64500, %q)", asn, org, tc.want)
			}
			meta, err := ext.Extract(httptest.NewRequest("GET", "http://example.test/", nil))
			if err != nil || meta.ASNOrg != tc.want {
				t.Fatalf("Extract ASNOrg = %q (%v), want %q", meta.ASNOrg, err, tc.want)
			}
		})
	}
}

// A trusted header's network number wins, and the database's name for another network is not used.
func TestASNOrganizationFollowsTrustedHeader(t *testing.T) {
	path := filepath.Join(t.TempDir(), "asn.mmdb")
	if err := os.WriteFile(path, buildOrgMMDB("org", "Database Org"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default().Identity
	cfg.GeoIPASNMMDB = path
	cfg.TrustedProxies = []string{"192.0.2.1/32"}
	cfg.ASNHeader = "X-Asn"
	ext, err := identity.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ext.Close() }()
	for header, want := range map[string]string{"64500": "Database Org", "13335": ""} {
		req := httptest.NewRequest("GET", "http://example.test/", nil)
		req.RemoteAddr = "192.0.2.1:1234"
		req.Header.Set("X-Asn", header)
		meta, err := ext.Extract(req)
		if err != nil || meta.ASNOrg != want {
			t.Fatalf("header %s: asn=%d org=%q (%v), want org %q", header, meta.ASN, meta.ASNOrg, err, want)
		}
	}
}
