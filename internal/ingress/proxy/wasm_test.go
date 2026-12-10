package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubWasmChallenger struct {
	stubChallenger
}

func (stubWasmChallenger) WasmPath() string { return "/.well-known/aegis/pow.test.wasm" }
func (stubWasmChallenger) ServeWasm(w http.ResponseWriter, _ *http.Request) int {
	w.Header().Set("Content-Type", "application/wasm")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.WriteHeader(http.StatusOK)
	return http.StatusOK
}

func TestProxyServesWasmBeforeRoutes(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		hits.Add(1)
	}))
	defer origin.Close()

	chal := stubWasmChallenger{}
	eng := engine.New(nil, allowAllPolicy{})
	if err := eng.Reload(engine.RuntimeSnapshot{
		Enforcement: engine.ModeEnforce,
		Routes:      []engine.Route{{Name: "site", Upstream: origin.URL, Enforcement: engine.ModeEnforce}},
	}); err != nil {
		t.Fatalf("engine.Reload: %v", err)
	}
	h, err := proxy.New(eng, testIPExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{Challenger: chal})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "https://example.test"+chal.WasmPath(), nil)
	req.Header.Set("X-Test-IP", scannerIP)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("proxy wasm GET = %d Content-Type=%q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if !strings.Contains(rec.Header().Get("Cache-Control"), "immutable") || hits.Load() != 0 {
		t.Fatalf("cache-control=%q origin hits=%d", rec.Header().Get("Cache-Control"), hits.Load())
	}
}
