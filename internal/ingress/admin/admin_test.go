package admin_test

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
)

func TestAdminEndpoints(t *testing.T) {
	m := telemetry.NewMetrics()
	h := admin.New(m)

	check := func(path string, wantCode int, wantSubstr string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != wantCode {
			t.Fatalf("GET %s status = %d, want %d", path, rec.Code, wantCode)
		}
		if !strings.Contains(rec.Body.String(), wantSubstr) {
			t.Fatalf("GET %s body %q missing %q", path, rec.Body.String(), wantSubstr)
		}
	}

	check("/healthz", http.StatusOK, `"status":"ok"`)
	check("/readyz", http.StatusOK, `"status":"ready"`)
	check("/metrics", http.StatusOK, "aegis_ready 1")

	h.SetReady(false)
	check("/healthz", http.StatusOK, `"status":"ok"`)
	check("/readyz", http.StatusServiceUnavailable, `"status":"draining"`)
	check("/metrics", http.StatusOK, "aegis_ready 0")
}

func TestValidateLoopbackNetAddr(t *testing.T) {
	tests := []struct {
		name    string
		addr    net.Addr
		wantErr bool
	}{
		{name: "ipv4 loopback", addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9090}, wantErr: false},
		{name: "ipv6 loopback", addr: &net.TCPAddr{IP: net.ParseIP("::1"), Port: 9090}, wantErr: false},
		{name: "lan ipv4", addr: &net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 9090}, wantErr: true},
		{name: "unspecified", addr: &net.TCPAddr{IP: net.IPv4zero, Port: 9090}, wantErr: true},
		{name: "nil addr", addr: nil, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := admin.ValidateLoopbackNetAddr(tc.addr)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateLoopbackNetAddr(%v) err = %v, wantErr %v", tc.addr, err, tc.wantErr)
			}
		})
	}
}

func TestMTLSVerifyPeerNilAndEmpty(t *testing.T) {
	var nilLn *admin.MTLSListener
	if !nilLn.VerifyPeer(nil, time.Now()) {
		t.Fatal("nil MTLSListener.VerifyPeer should return true")
	}
	emptyLn := &admin.MTLSListener{}
	if emptyLn.VerifyPeer(nil, time.Now()) {
		t.Fatal("empty MTLSListener.VerifyPeer(nil) should return false")
	}
	if emptyLn.VerifyPeer(&tls.ConnectionState{}, time.Now()) {
		t.Fatal("empty MTLSListener.VerifyPeer(no peer certs) should return false")
	}
}
