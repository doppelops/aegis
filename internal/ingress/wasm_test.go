package ingress_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
)

type stubWasmChallenger struct {
	called bool
}

func (s *stubWasmChallenger) WasmPath() string { return "/.well-known/aegis/pow.deadbeef.wasm" }
func (s *stubWasmChallenger) ServeWasm(w http.ResponseWriter, _ *http.Request) int {
	s.called = true
	w.WriteHeader(http.StatusOK)
	return http.StatusOK
}

func TestServeWasmIfMatch(t *testing.T) {
	if ingress.IsWasmPath("/.well-known/aegis/pow.deadbeef.wasm", nil) {
		t.Fatal("nil challenger must not match wasm path")
	}
	stub := &stubWasmChallenger{}
	if !ingress.IsWasmPath(stub.WasmPath(), stub) || ingress.IsWasmPath("/other", stub) {
		t.Fatal("IsWasmPath mismatch")
	}
	rec := httptest.NewRecorder()
	if ingress.ServeWasmIfMatch(rec, httptest.NewRequest(http.MethodGet, "/other", nil), "/other", stub) || stub.called {
		t.Fatal("unexpected match for non-wasm path")
	}
	if !ingress.ServeWasmIfMatch(rec, httptest.NewRequest(http.MethodGet, stub.WasmPath(), nil), stub.WasmPath(), stub) || !stub.called {
		t.Fatal("expected ServeWasmIfMatch to dispatch matching path")
	}
}
