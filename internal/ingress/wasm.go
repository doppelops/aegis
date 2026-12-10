package ingress

import "net/http"

type wasmServer interface {
	WasmPath() string
	ServeWasm(http.ResponseWriter, *http.Request) int
}

// IsWasmPath reports whether path equals the challenger's embedded PoW WASM path.
func IsWasmPath(path string, chal any) bool {
	ws, ok := chal.(wasmServer)
	return ok && path == ws.WasmPath()
}

// ServeWasmIfMatch serves the embedded PoW WASM module when path matches chal.WasmPath().
func ServeWasmIfMatch(w http.ResponseWriter, r *http.Request, path string, chal any) bool {
	ws, ok := chal.(wasmServer)
	if !ok || path != ws.WasmPath() {
		return false
	}
	ws.ServeWasm(w, r)
	return true
}
