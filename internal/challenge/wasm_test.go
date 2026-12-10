package challenge_test

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestWasmAssetMatchesChecksumAndPath(t *testing.T) {
	wasmRaw, err := os.ReadFile("assets/pow-argon2id.wasm")
	if err != nil {
		t.Fatalf("read wasm: %v", err)
	}
	if len(wasmRaw) < 8 || string(wasmRaw[:4]) != "\x00asm" {
		t.Fatalf("invalid WASM header: %x", wasmRaw[:min(8, len(wasmRaw))])
	}
	sum := sha256.Sum256(wasmRaw)
	sumFile, err := os.ReadFile("assets/pow-argon2id.wasm.sha256")
	if err != nil {
		t.Fatalf("read wasm sha256: %v", err)
	}
	if !strings.HasPrefix(strings.TrimSpace(string(sumFile)), hex.EncodeToString(sum[:])) {
		t.Fatalf("sha256 file %q does not match embedded wasm %x", strings.TrimSpace(string(sumFile)), sum)
	}

	h := newHarness(t, 0, nil)
	wantPath := "/.well-known/aegis/pow." + hex.EncodeToString(sum[:8]) + ".wasm"
	if got := h.chal.WasmPath(); got != wantPath {
		t.Fatalf("WasmPath() = %q, want %q", got, wantPath)
	}
}

func TestServeWasmHeadersCachingAndMethods(t *testing.T) {
	h := newHarness(t, 0, nil)
	req := httptest.NewRequest(http.MethodGet, h.chal.WasmPath(), nil)
	rec := httptest.NewRecorder()
	if st := h.chal.ServeWasm(rec, req); st != http.StatusOK {
		t.Fatalf("ServeWasm GET = %d, want 200", st)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/wasm" {
		t.Fatalf("Content-Type = %q, want application/wasm", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); !strings.Contains(cc, "immutable") {
		t.Fatalf("Cache-Control = %q, want immutable", cc)
	}
	if corp := rec.Header().Get("Cross-Origin-Resource-Policy"); corp != "same-origin" {
		t.Fatalf("CORP = %q, want same-origin", corp)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || rec.Body.Len() < 1000 {
		t.Fatalf("unexpected etag=%q body len=%d", etag, rec.Body.Len())
	}

	// Matching If-None-Match returns 304 without body.
	condReq := httptest.NewRequest(http.MethodGet, h.chal.WasmPath(), nil)
	condReq.Header.Set("If-None-Match", etag)
	condRec := httptest.NewRecorder()
	if st := h.chal.ServeWasm(condRec, condReq); st != http.StatusNotModified || condRec.Body.Len() != 0 {
		t.Fatalf("304 check got %d (len=%d)", st, condRec.Body.Len())
	}

	// HEAD returns 200 empty; POST returns 405.
	headRec := httptest.NewRecorder()
	if st := h.chal.ServeWasm(headRec, httptest.NewRequest(http.MethodHead, h.chal.WasmPath(), nil)); st != http.StatusOK || headRec.Body.Len() != 0 {
		t.Fatalf("HEAD check got %d (len=%d)", st, headRec.Body.Len())
	}
	postRec := httptest.NewRecorder()
	if st := h.chal.ServeWasm(postRec, httptest.NewRequest(http.MethodPost, h.chal.WasmPath(), nil)); st != http.StatusMethodNotAllowed {
		t.Fatalf("POST check got %d, want 405", st)
	}
}

func TestWasmCSPScoopedToPoWOnlyAndPageAttrs(t *testing.T) {
	h := newHarness(t, 0, argonConfig)
	powRec, _ := h.issue(t, "/", strongMeta, powDec)
	powCSP := powRec.Header().Get("Content-Security-Policy")
	if !strings.Contains(powCSP, "'wasm-unsafe-eval'") {
		t.Fatalf("pow CSP missing 'wasm-unsafe-eval': %q", powCSP)
	}
	body := powRec.Body.String()
	for _, needle := range []string{
		`data-alg="pow-argon2id"`,
		`data-mem="1024"`,
		`data-wasm-url="` + h.chal.WasmPath() + `"`,
		`data-fallback="reject"`,
	} {
		if !strings.Contains(body, needle) {
			t.Fatalf("pow.html missing %s", needle)
		}
	}

	metaRec, _ := h.issue(t, "/", strongMeta, engine.Decision{Action: engine.ActionMetaRefresh})
	metaCSP := metaRec.Header().Get("Content-Security-Policy")
	if strings.Contains(metaCSP, "wasm-unsafe-eval") {
		t.Fatalf("metarefresh CSP must not contain wasm-unsafe-eval: %q", metaCSP)
	}
}

func TestDefaultFallbackIsReject(t *testing.T) {
	cfg := config.Default().Challenge
	if cfg.PoW.WasmFallback != "reject" {
		t.Fatalf("default WasmFallback = %q, want reject", cfg.PoW.WasmFallback)
	}
}
