package aegiscmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
)

// A trap hit through the real wiring bans the address for the rest of the site, and a reload turns traps off.
func TestTrapsEndToEnd(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\ntraps:\n  enabled: true\n  presets: [dotfiles]\n", origin.URL)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	get := func(path, ip string, want int) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("X-Forwarded-For", ip)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("GET %s from %s = %d, want %d", path, ip, resp.StatusCode, want)
		}
	}
	get("/", "203.0.113.9", http.StatusOK)
	get("/.env", "203.0.113.9", http.StatusNotFound)
	get("/", "203.0.113.9", http.StatusForbidden)
	get("/", "203.0.113.10", http.StatusOK)

	off := cfg
	off.Traps.Enabled = false
	if err := rt.applyReload(off); err != nil {
		t.Fatalf("applyReload: %v", err)
	}
	get("/.env", "203.0.113.10", http.StatusOK)
}
