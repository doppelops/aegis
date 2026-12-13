package proxy_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type collectSink struct {
	mu  sync.Mutex
	got []engine.Event
}

func (*collectSink) Name() string { return "collect" }
func (s *collectSink) Handle(_ context.Context, ev engine.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, ev)
	return nil
}

// canonicalExtractor fills in the request fields the identity extractor does (the real one is covered in
// its own package), so the proxy and event code see a realistic request.
type canonicalExtractor struct{}

func (canonicalExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	ip, _ := netip.ParseAddr("198.51.100.20")
	return engine.RequestMeta{
		Host: r.Host, Method: r.Method, Path: r.URL.Path, UserAgent: r.UserAgent(), ClientIP: ip, Headers: r.Header,
		HTTPProto: r.Proto, RequestBytes: max(r.ContentLength, 0),
	}, nil
}

// canonicalEvent sends one MCP tools/call through the real proxy, identity extractor and event bus and
// returns the event it produced.
func canonicalEvent(t *testing.T, action engine.Action, recordRequests bool) engine.Event {
	t.Helper()
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	t.Cleanup(origin.Close)
	sink := &collectSink{}
	bus := engine.NewEventBus(8, nil, sink).RecordRequests(recordRequests)
	stop := bus.Start(t.Context())
	eng := engine.New(nil, scriptedPolicy{action: action, tags: []string{"feed:datacenter", "crawler_verified:applebot", "feed:datacenter"}})
	snap := engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Routes: []engine.Route{{Name: "agents", Upstream: origin.URL, Profile: "shop", Protocol: "mcp"}}}
	if err := eng.Reload(snap); err != nil {
		t.Fatal(err)
	}
	h, err := proxy.New(eng, canonicalExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{EventBus: bus})
	if err != nil {
		t.Fatal(err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatal(err)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_deals"}}`
	req := httptest.NewRequest(http.MethodPost, "http://agents.example.com/mcp?token=secret", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9,fr;q=0.8")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	req.Header.Set("Sec-Fetch-Mode", "cors")
	req.Header.Set("Cookie", "session=do-not-store")
	req.Header.Set("Authorization", "Bearer do-not-store")
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; Applebot/0.1)")
	h.ServeHTTP(httptest.NewRecorder(), req)
	stop()
	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.got) != 1 {
		t.Fatalf("%d events published, want 1: %+v", len(sink.got), sink.got)
	}
	return sink.got[0]
}

func assertJudgedAndRouted(t *testing.T, ev engine.Event) {
	t.Helper()
	if ev.Profile != "shop" || ev.Protocol != "mcp" || !ev.Verified || ev.VerifiedCaller != "applebot" {
		t.Errorf("route and verification = %q %q %v %q, want shop mcp true applebot", ev.Profile, ev.Protocol, ev.Verified, ev.VerifiedCaller)
	}
	if want := []string{"feed:datacenter", "crawler_verified:applebot"}; !reflect.DeepEqual(ev.Tags, want) {
		t.Errorf("tags = %v, want %v", ev.Tags, want)
	}
}

// With events.record_requests on, the request details are kept, and still never a query string, cookie or credential.
func TestEventKeepsRequestDetailsWhenRecording(t *testing.T) {
	ev := canonicalEvent(t, engine.ActionAllow, true)
	assertJudgedAndRouted(t, ev)
	got := []string{ev.HTTPProto, ev.MCPMethod, ev.MCPTool, ev.AcceptLanguage, ev.SecFetchSite, ev.SecFetchMode, ev.Method, ev.Path}
	if want := []string{"HTTP/1.1", "tools/call", "search_deals", "en-US", "cross-site", "cors", "POST", "/mcp"}; !reflect.DeepEqual(got, want) {
		t.Errorf("request details = %v, want %v", got, want)
	}
	if ev.RequestBytes == 0 {
		t.Error("request_bytes missing")
	}
	if dump := strings.Join([]string{ev.Path, ev.Referer, ev.UserAgent, ev.AcceptLanguage, ev.MCPTool, ev.TLSSNI}, " "); strings.Contains(dump, "secret") || strings.Contains(dump, "do-not-store") {
		t.Errorf("event holds a query string, cookie or credential: %+v", ev)
	}
}

// With it off (a denied request still publishes) the judgement stays and every request detail goes.
func TestEventDropsRequestDetailsWhenNotRecording(t *testing.T) {
	ev := canonicalEvent(t, engine.ActionDeny, false)
	assertJudgedAndRouted(t, ev)
	got := []string{ev.HTTPProto, ev.MCPMethod, ev.MCPTool, ev.AcceptLanguage, ev.SecFetchSite, ev.SecFetchMode, ev.TLSSNI, ev.Method, ev.Path}
	if !reflect.DeepEqual(got, make([]string, len(got))) || ev.RequestBytes != 0 {
		t.Errorf("request details kept while events.record_requests is off: %+v", ev)
	}
}
