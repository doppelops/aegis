package proxy_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// costObserver reads and removes an origin's X-Cost header and trailer, as an accounting plugin would.
type costObserver struct {
	mu       sync.Mutex
	headers  []string // "path status cost"
	trailers []string
	sawHead  chan struct{}
}

func (o *costObserver) ObserveResponse(_ context.Context, meta engine.RequestMeta, dec engine.Decision, status int, h http.Header) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.headers = append(o.headers, meta.Path+" "+http.StatusText(status)+" "+string(dec.Action)+" "+h.Get("X-Cost"))
	h.Del("X-Cost")
	if o.sawHead != nil {
		close(o.sawHead)
		o.sawHead = nil
	}
}

func (o *costObserver) ObserveTrailer(_ context.Context, meta engine.RequestMeta, _ engine.Decision, tr http.Header) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.trailers = append(o.trailers, meta.Path+" "+tr.Get("X-Cost"))
	tr.Del("X-Cost")
}

func (o *costObserver) seen() ([]string, []string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.headers...), append([]string(nil), o.trailers...)
}

func observedProxy(t *testing.T, upstream string, obs ...engine.ResponseObserver) *httptest.Server {
	t.Helper()
	h, err := proxy.New(engine.New(nil, nil), trustedExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{ResponseObservers: obs})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "r", Paths: []string{"/*"}, Upstream: upstream}}}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv
}

// An observer sees the origin's status and headers before the client, and a header it removes
// never reaches the client.
func TestResponseObserverSeesAndStripsHeader(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Cost", "17")
		w.Header().Set("X-Keep", "yes")
		w.WriteHeader(http.StatusCreated)
	}))
	defer origin.Close()
	obs := &costObserver{}
	resp, err := http.Get(observedProxy(t, origin.URL, obs).URL + "/v1/chat")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated || resp.Header.Get("X-Cost") != "" || resp.Header.Get("X-Keep") != "yes" {
		t.Fatalf("client got %d %v", resp.StatusCode, resp.Header)
	}
	if h, tr := obs.seen(); len(h) != 1 || h[0] != "/v1/chat Created allow 17" || len(tr) != 0 {
		t.Fatalf("observer saw %q, trailers %q", h, tr)
	}
}

// A streamed body is not held back: the client reads the first chunk while the origin is still
// writing, and the trailer the origin sends at the end reaches the observer, not the client.
func TestTrailerObserverOnStreamedBody(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "X-Cost, X-Other")
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: last\n\n")
		w.Header().Set("X-Cost", "4242")
		w.Header().Set("X-Other", "kept")
	}))
	defer origin.Close()
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	obs := &costObserver{sawHead: make(chan struct{})}
	resp, err := http.Get(observedProxy(t, origin.URL, obs).URL + "/stream")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "data: first\n" {
		t.Fatalf("first chunk %q, %v: the body was held back", line, err)
	}
	if _, tr := obs.seen(); len(tr) != 0 {
		t.Fatalf("trailer observed before the body ended: %q", tr)
	}
	close(release)
	rest, err := io.ReadAll(br)
	if err != nil || !strings.Contains(string(rest), "data: last") {
		t.Fatalf("rest %q, %v", rest, err)
	}
	if resp.Trailer.Get("X-Cost") != "" || resp.Trailer.Get("X-Other") != "kept" {
		t.Fatalf("client trailers %v", resp.Trailer)
	}
	if h, tr := obs.seen(); len(h) != 1 || len(tr) != 1 || tr[0] != "/stream 4242" {
		t.Fatalf("observer saw headers %q trailers %q", h, tr)
	}
}

// A response Aegis makes itself (the origin is down) is never observed.
func TestResponseObserverSkipsProxyErrors(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	url := dead.URL
	dead.Close()
	obs := &costObserver{}
	resp, err := http.Get(observedProxy(t, url, obs).URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if h, _ := obs.seen(); resp.StatusCode != http.StatusBadGateway || len(h) != 0 {
		t.Fatalf("status %d, observed %q", resp.StatusCode, h)
	}
}

// A WebSocket upgrade still works with an observer: its body is the connection and is never wrapped.
func TestResponseObserverKeepsUpgrades(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nX-Cost: 1\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = rw.WriteString("echo " + line)
		_ = rw.Flush()
	}))
	defer origin.Close()
	obs := &costObserver{}
	srv := observedProxy(t, origin.URL, obs)
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close() // a 101 has no body; the connection carries on
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("X-Cost") != "" {
		t.Fatalf("upgrade %d %v", resp.StatusCode, resp.Header)
	}
	_, _ = io.WriteString(conn, "hello\n")
	if line, err := br.ReadString('\n'); err != nil || line != "echo hello\n" {
		t.Fatalf("tunnel %q %v", line, err)
	}
}
