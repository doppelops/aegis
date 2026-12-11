package identity_test

import (
	"net/http/httptest"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
)

// A garbled preferred header must not hand the decision to a header the proxy may not overwrite.
func TestBadPreferredClientIPHeaderDoesNotFallThrough(t *testing.T) {
	cfg := config.Default().Identity
	cfg.TrustedProxies = config.StringList{"127.0.0.1/32"}
	cfg.ClientIPHeaders = config.StringList{"CF-Connecting-IP", "X-Real-IP"}
	ex, err := identity.New(cfg)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, values := range map[string][]string{"malformed": {"nonsense"}, "duplicated": {"198.51.100.1", "198.51.100.2"}, "empty": {""}} {
		r := httptest.NewRequest("GET", "http://example.com/", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header["Cf-Connecting-Ip"] = values
		r.Header.Set("X-Real-IP", "203.0.113.7")
		meta, err := ex.Extract(r)
		if err != nil {
			t.Fatalf("%s: Extract: %v", name, err)
		}
		if got := meta.ClientIP.String(); got != "127.0.0.1" {
			t.Errorf("%s preferred header: client IP = %s, want the proxy's address", name, got)
		}
	}
}
