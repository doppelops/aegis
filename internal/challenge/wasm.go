package challenge

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"net/http"
	"strings"
)

//go:embed assets/pow-argon2id.wasm
var powArgon2idWASM []byte

var powWasmHash = func() string {
	sum := sha256.Sum256(powArgon2idWASM)
	return hex.EncodeToString(sum[:8])
}()

// WasmPath returns <path_prefix>/pow.<hash>.wasm for content-addressed immutable caching.
func (c *Challenger) WasmPath() string {
	return c.cfg.Load().PathPrefix + "/pow." + powWasmHash + ".wasm"
}

// ServeWasm serves the embedded Argon2id WebAssembly solver with immutable caching headers.
func (c *Challenger) ServeWasm(w http.ResponseWriter, r *http.Request) int {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return http.StatusMethodNotAllowed
	}
	etag := `"` + powWasmHash + `"`
	w.Header().Set("Content-Type", "application/wasm")
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("ETag", etag)
	if inm := strings.TrimSpace(r.Header.Get("If-None-Match")); inm == etag || inm == "W/"+etag {
		w.WriteHeader(http.StatusNotModified)
		return http.StatusNotModified
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(powArgon2idWASM)
	}
	return http.StatusOK
}
