package identity_test

import (
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

func TestUntrustedClientIPHeaderHook(t *testing.T) {
	cfg := config.Default().Identity
	cfg.TrustedProxies = config.StringList{"10.0.0.0/8"}
	cfg.ClientIPHeaders = config.StringList{"CF-Connecting-IP"}
	ext, err := identity.New(cfg)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	type sighting struct {
		peer   string
		header string
	}
	var got []sighting
	ext.SetUntrustedHeaderHook(func(peer netip.Addr, header string) { got = append(got, sighting{peer.String(), header}) })
	send := func(remote string, withHeader bool) {
		r := httptest.NewRequest("GET", "http://a.example/", nil)
		r.RemoteAddr = remote
		if withHeader {
			r.Header.Set("CF-Connecting-IP", "198.51.100.1")
		}
		meta, err := ext.Extract(r)
		if err != nil {
			t.Fatalf("Extract: %v", err)
		}
		if withHeader && remote == "203.0.113.5:1" && meta.ClientIP.String() != "203.0.113.5" {
			t.Fatalf("untrusted header was honoured: client IP %s", meta.ClientIP)
		}
	}
	send("203.0.113.5:1", true)  // untrusted sender with the header: reported
	send("203.0.113.5:1", false) // untrusted sender without it: not reported
	send("10.1.2.3:1", true)     // trusted sender: not reported
	if len(got) != 1 || got[0] != (sighting{"203.0.113.5", "CF-Connecting-IP"}) {
		t.Fatalf("hook calls = %+v, want one for 203.0.113.5", got)
	}
}

func TestUntrustedHeaderWarnerRateLimitsPerNetwork(t *testing.T) {
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	var warned []string
	counted := 0
	w := identity.NewUntrustedHeaderWarner(func() time.Time { return now },
		func(_ netip.Addr, network netip.Prefix, _ string) { warned = append(warned, network.String()) },
		func() { counted++ })
	w.Observe(netip.MustParseAddr("203.0.113.5"), "CF-Connecting-IP")
	w.Observe(netip.MustParseAddr("203.0.113.77"), "CF-Connecting-IP") // same /24
	w.Observe(netip.MustParseAddr("2001:db8:1:2::1"), "CF-Connecting-IP")
	w.Observe(netip.MustParseAddr("2001:db8:1:ffff::1"), "CF-Connecting-IP") // same /48
	now = now.Add(time.Hour)
	w.Observe(netip.MustParseAddr("203.0.113.5"), "CF-Connecting-IP")
	want := []string{"203.0.113.0/24", "2001:db8:1::/48", "203.0.113.0/24"}
	if counted != 5 || len(warned) != len(want) {
		t.Fatalf("counted=%d warned=%v, want 5 and %v", counted, warned, want)
	}
	for i := range want {
		if warned[i] != want[i] {
			t.Fatalf("warned = %v, want %v", warned, want)
		}
	}
}
