package engine_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestNormalizeHost(t *testing.T) {
	for in, want := range map[string]string{
		"admin.example.com": "admin.example.com", "ADMIN.Example.com": "admin.example.com",
		"admin.example.com:80": "admin.example.com", "admin.example.com.": "admin.example.com",
		"admin.example.com..:443": "admin.example.com", "[2001:DB8::1]:8443": "2001:db8::1",
		"[2001:db8::1]": "2001:db8::1", "2001:db8::1": "2001:db8::1", "example.com:": "example.com", "": "",
		"::1": "::1", "::ffff:192.0.2.1": "::ffff:192.0.2.1",
	} {
		if got, err := engine.NormalizeHost(in); err != nil || got != want {
			t.Errorf("NormalizeHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"example.com:" + strings.Repeat("1", 1<<20), strings.Repeat("a", engine.MaxHostLen+1),
		"example.com:abc", "example.com:70000", "[::1", "[::1]x",
		"admin.example.com:1:1", "admin.example.com:80:", "admin.example.com::", "192.0.2.1:80:80",
	} {
		if _, err := engine.NormalizeHost(in); err == nil {
			t.Errorf("NormalizeHost(%.40q) accepted", in)
		}
	}
}
