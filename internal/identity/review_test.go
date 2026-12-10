package identity_test

import (
	"bufio"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/pkg/engine"
)

func rawRequest(t *testing.T, target, host string) *http.Request {
	t.Helper()
	r, err := http.ReadRequest(bufio.NewReader(strings.NewReader("GET " + target + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	r.RemoteAddr = "203.0.113.9:1234"
	return r
}

// A request line such as "GET x:http://other/admin" parses with an empty path, so rules judged "/"
// while the origin was sent /admin and a Host of the attacker's choosing.
func TestExtractRefusesOpaqueTargetsAndOversizedHosts(t *testing.T) {
	ext, err := identity.New(config.Default().Identity)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"x:http://internal.local/admin", "x:admin", "mailto:a@b"} {
		if _, err := ext.Extract(rawRequest(t, target, "www.example.com")); !errors.Is(err, engine.ErrInvalidPath) {
			t.Errorf("target %q: err = %v, want ErrInvalidPath", target, err)
		}
	}
	for _, host := range []string{"www.example.com:" + strings.Repeat("1", 4000), strings.Repeat("a", 300), "www.example.com:x"} {
		if _, err := ext.Extract(rawRequest(t, "/", host)); !errors.Is(err, engine.ErrInvalidHost) {
			t.Errorf("host %.30q: err = %v, want ErrInvalidHost", host, err)
		}
	}
	// Rules see one spelling of the name; the request keeps the Host the visitor sent.
	r := rawRequest(t, "/", "ADMIN.Example.com.:80")
	meta, err := ext.Extract(r)
	if err != nil || meta.Host != "admin.example.com" || meta.Authority != "admin.example.com.:80" || r.Host != "ADMIN.Example.com.:80" {
		t.Fatalf("err %v, Host %q, Authority %q, r.Host %q", err, meta.Host, meta.Authority, r.Host)
	}
}
