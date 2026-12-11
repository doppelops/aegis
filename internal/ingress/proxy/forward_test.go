package proxy_test

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// trustedExtractor resolves the client the way identity does behind a trusted proxy: the peer is the
// proxy, and the client comes from its header.
type trustedExtractor struct{ trusted bool }

func (e trustedExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	m := engine.RequestMeta{Host: r.Host, Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent(), Headers: r.Header, Country: "US"}
	peer := netip.MustParseAddr("::1")
	if e.trusted {
		m.ClientIP, m.TrustedProxyChain, m.IsTLS = netip.MustParseAddr("203.0.113.7"), []netip.Addr{peer}, true
	} else {
		m.ClientIP = peer
	}
	return m, nil
}

func newForwardProxy(t *testing.T, ext engine.IdentityExtractor, logger *slog.Logger, accessLog bool, upstream string) *proxy.Handler {
	t.Helper()
	h, err := proxy.New(engine.New(nil, nil), ext, telemetry.NewMetrics(), logger, proxy.Options{AccessLog: accessLog})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "r", Paths: []string{"/*"}, Upstream: upstream}}}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	return h
}

func TestProxyForwardsResolvedClient(t *testing.T) {
	var got http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	defer origin.Close()

	send := func(h *proxy.Handler) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://edge.example.com/", nil)
		req.RemoteAddr = "[::1]:4000"
		req.Header.Set("X-Forwarded-For", "198.51.100.1")
		req.Header.Set("X-Real-IP", "198.51.100.1")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	send(newForwardProxy(t, trustedExtractor{trusted: true}, nil, false, origin.URL))
	if xff, realIP, proto := got.Get("X-Forwarded-For"), got.Get("X-Real-IP"), got.Get("X-Forwarded-Proto"); xff != "203.0.113.7" || realIP != "203.0.113.7" || proto != "https" {
		t.Fatalf("trusted proxy: X-Forwarded-For=%q X-Real-IP=%q X-Forwarded-Proto=%q, want the resolved client over https", xff, realIP, proto)
	}

	send(newForwardProxy(t, trustedExtractor{trusted: false}, nil, false, origin.URL))
	if xff, realIP := got.Get("X-Forwarded-For"), got.Get("X-Real-IP"); xff != "::1" || realIP != "::1" {
		t.Fatalf("direct peer: X-Forwarded-For=%q X-Real-IP=%q, want the connecting address", xff, realIP)
	}
}

func TestProxyAccessLog(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	defer origin.Close()

	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))
	send := func(h *proxy.Handler) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://edge.example.com/a/b?token=secret", nil)
		req.Header.Set("User-Agent", "probe/1.0")
		h.ServeHTTP(httptest.NewRecorder(), req)
	}

	send(newForwardProxy(t, trustedExtractor{trusted: true}, logger, false, origin.URL))
	if buf.Len() != 0 {
		t.Fatalf("access log off but logged: %s", buf.String())
	}

	send(newForwardProxy(t, trustedExtractor{trusted: true}, logger, true, origin.URL))
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("want one JSON line, got %q: %v", buf.String(), err)
	}
	want := map[string]any{"msg": "request", "method": "GET", "path": "/a/b", "client_ip": "203.0.113.7", "ua": "probe/1.0", "country": "US", "route": "r", "action": "allow", "status": float64(http.StatusTeapot)}
	for k, v := range want {
		if line[k] != v {
			t.Errorf("%s=%v, want %v (line %s)", k, line[k], v, buf.String())
		}
	}
	if bytes.Contains(buf.Bytes(), []byte("secret")) {
		t.Fatalf("access log leaked the query string: %s", buf.String())
	}
}

// Rules judge `//x/admin` as /x/admin, so that is what the site must get: some read the first form
// as the host x and the path /admin.
func TestProxyDropsLeadingEmptySegments(t *testing.T) {
	var got string
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.RequestURI
	}))
	defer origin.Close()
	h := newForwardProxy(t, trustedExtractor{trusted: true}, nil, false, origin.URL)
	for sent, want := range map[string]string{
		"//x/admin":        "/x/admin",
		"///x":             "/x",
		"/.//x/admin":      "/x/admin",
		"/%2E/%2e//x":      "/x",
		"//":               "/",
		"//a%40b?next=//c": "/a%40b?next=//c",
		// Only the start can be mistaken for a host. The rest, such as an address inside a path, is left alone.
		"/fetch/https://example.org/a": "/fetch/https://example.org/a",
		"/a%20b/./c":                   "/a%20b/./c",
	} {
		got = ""
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "http://edge.example.com"+sent, nil))
		if got != want {
			t.Errorf("sent %q, site got %q, want %q", sent, got, want)
		}
	}
}
