package netguard

import (
	"net/http"
	"net/netip"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDialControl(t *testing.T) {
	tests := []struct {
		addr         string
		allowPublic  bool
		allowPrivate bool
		allowLocal   bool
	}{
		{"0.0.0.0:80", false, false, false},
		{"[::]:443", false, false, false},
		{"169.254.169.254:80", false, false, false},
		{"[fe80::1]:443", false, false, false},
		{"224.0.0.1:443", false, false, false},
		{"[::ffff:169.254.169.254]:80", false, false, false},
		{"not-an-addr", false, false, false},
		{"127.0.0.1:9090", false, false, true},
		{"[::1]:9090", false, false, true},
		{"[::ffff:127.0.0.1]:9090", false, false, true},
		{"10.0.0.5:443", false, true, true},
		{"192.168.1.50:8080", false, true, true},
		{"172.16.0.1:443", false, true, true},
		{"100.64.0.1:443", false, true, true},
		{"[fd00::1]:443", false, true, true},
		{"1.1.1.1:443", true, true, true},
		{"93.184.216.34:443", true, true, true},
		{"[2606:4700:4700::1111]:443", true, true, true},
	}
	policies := []struct {
		name string
		pol  Policy
		want func(int) bool
	}{
		{"public", PublicOnly, func(i int) bool { return tests[i].allowPublic }},
		{"private", AllowPrivate, func(i int) bool { return tests[i].allowPrivate }},
		{"loopback", AllowLoopback, func(i int) bool { return tests[i].allowLocal }},
	}
	for _, p := range policies {
		fn := DialControl(p.pol)
		for i, tc := range tests {
			err := fn("tcp", tc.addr, nil)
			if got := err == nil; got != p.want(i) {
				t.Errorf("%s(%s): allowed=%v (err=%v), want %v", p.name, tc.addr, got, err, p.want(i))
			}
		}
	}
}

// NewClient returns a redirect as it is, without following it.
func TestNewClientRefusesRedirects(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	resp, err := NewClient(AllowLoopback, 5*time.Second).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || hits != 1 {
		t.Fatalf("status %d after %d requests, want the 302 itself", resp.StatusCode, hits)
	}
	resp, err = NewClient(PublicOnly, 5*time.Second).Get(srv.URL)
	if err == nil {
		_ = resp.Body.Close()
	}
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("public-only client reached loopback: %v", err)
	}
}

// Check refuses IPv4 addresses written in IPv6 form as it refuses the plain ones, whoever calls it.
func TestCheckMappedAddresses(t *testing.T) {
	for _, s := range []string{"::ffff:169.254.169.254", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:0.0.0.0"} {
		if err := Check(netip.MustParseAddr(s), PublicOnly); err == nil {
			t.Errorf("Check(%s, PublicOnly) = nil, want refused", s)
		}
	}
	if err := Check(netip.MustParseAddr("::ffff:169.254.169.254"), AllowLoopback); err == nil {
		t.Error("the metadata address in IPv6 form passed with AllowLoopback")
	}
	if err := Check(netip.MustParseAddr("::ffff:1.1.1.1"), PublicOnly); err != nil {
		t.Errorf("a public address in IPv6 form was refused: %v", err)
	}
}
