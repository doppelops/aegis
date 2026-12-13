//go:build unix

package aegiscmd

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

func TestWatchAndReloadRejectFIFOWithoutBlocking(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "watched.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	if fp := fingerprintFile(fifo); fp.exists || fp.errKind != "non-regular" {
		t.Fatalf("fingerprintFile(fifo) = %+v, want errKind=non-regular", fp)
	}
	if _, err := config.Load(fifo); err == nil {
		t.Fatal("config.Load(fifo) unexpectedly succeeded")
	}
	if _, err := config.ResolveSecret("", fifo); err == nil {
		t.Fatal("config.ResolveSecret(fifo) unexpectedly succeeded")
	}
	if _, err := identity.New(config.IdentityConfig{GeoIPASNMMDB: fifo, IPv4PrefixBits: 24, IPv6PrefixBits: 56}); err == nil {
		t.Fatal("identity.New(asn fifo) unexpectedly succeeded")
	}
	if _, err := identity.New(config.IdentityConfig{GeoIPCountryMMDB: fifo, IPv4PrefixBits: 24, IPv6PrefixBits: 56}); err == nil {
		t.Fatal("identity.New(country fifo) unexpectedly succeeded")
	}
}
