package proxy_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// Only WebSocket may switch protocols: anything else would open a tunnel Aegis cannot inspect.
func TestOnlyWebSocketUpgradeReachesOrigin(t *testing.T) {
	var got http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = r.Header.Clone() }))
	defer origin.Close()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Upstream: origin.URL}},
	}, telemetry.NewMetrics())

	tests := []struct {
		upgrade []string
		want    string
	}{
		{[]string{"websocket"}, "websocket"},
		{[]string{"WebSocket"}, "WebSocket"},
		{[]string{"h2c"}, ""},
		{[]string{"websocket, h2c"}, ""},
		{[]string{"websocket", "h2c"}, ""},
	}
	for _, tc := range tests {
		got = nil
		req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
		req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
		req.Header.Set("HTTP2-Settings", "AAMAAABkAAQCAAAAAAIAAAAA")
		req.Header["Upgrade"] = tc.upgrade
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || got == nil {
			t.Fatalf("upgrade %q: status %d, reached origin %v", tc.upgrade, rec.Code, got != nil)
		}
		if got.Get("Upgrade") != tc.want || got.Get("HTTP2-Settings") != "" {
			t.Errorf("upgrade %q: origin got Upgrade %q, HTTP2-Settings %q", tc.upgrade, got.Get("Upgrade"), got.Get("HTTP2-Settings"))
		}
	}
}
