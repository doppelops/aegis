package proxy_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

// rawPathExtractor is a minimal engine.IdentityExtractor; identity semantics are covered in internal/identity.
type rawPathExtractor struct{}

func (rawPathExtractor) Extract(r *http.Request) (engine.RequestMeta, error) {
	return engine.RequestMeta{Host: r.Host, Method: r.Method, Path: r.URL.Path, Headers: r.Header}, nil
}

type rejectingExtractor struct{}

func (rejectingExtractor) Extract(*http.Request) (engine.RequestMeta, error) {
	return engine.RequestMeta{}, errors.New("malformed")
}

func TestProxyExtractErrorReturns400(t *testing.T) {
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	snap := engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "all", Paths: []string{"/*"}, Upstream: origin.URL}},
	}

	metrics := telemetry.NewMetrics()
	bad, err := proxy.New(engine.New(nil, nil), rejectingExtractor{}, metrics, nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := bad.Reload(snap); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if rec := doRequest(bad, "h", "/x"); rec.Code != http.StatusBadRequest || hits.Load() != 0 {
		t.Fatalf("extract error: status=%d origin hits=%d, want 400 and 0", rec.Code, hits.Load())
	}
	if body := scrapeMetrics(metrics); !strings.Contains(body, `action="none",route="",status_class="4xx"`) {
		t.Fatalf("expected action=none 4xx metric, got:\n%s", body)
	}
}

func TestProxyRewriteHostOption(t *testing.T) {
	var gotHost, gotXFH string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost, gotXFH = r.Host, r.Header.Get("X-Forwarded-Host")
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()
	wantUpstreamHost := strings.TrimPrefix(origin.URL, "http://")

	h, err := proxy.New(engine.New(nil, nil), rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{
		Routes: []engine.Route{
			{Name: "preserve", Paths: []string{"/preserve"}, Upstream: origin.URL, RewriteHost: false},
			{Name: "rewrite", Paths: []string{"/rewrite"}, Upstream: origin.URL, RewriteHost: true},
		},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	if rec := doRequest(h, "edge.example.com", "/preserve"); rec.Code != http.StatusOK || gotHost != "edge.example.com" {
		t.Fatalf("preserve route: status=%d host=%q, want 200 edge.example.com", rec.Code, gotHost)
	}
	if rec := doRequest(h, "edge.example.com", "/rewrite"); rec.Code != http.StatusOK || gotHost != wantUpstreamHost || gotXFH != "edge.example.com" {
		t.Fatalf("rewrite route: status=%d host=%q xfh=%q, want 200 %q edge.example.com", rec.Code, gotHost, gotXFH, wantUpstreamHost)
	}
}

func TestProxyStripRequestHeaders(t *testing.T) {
	var got http.Header
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	h, err := proxy.New(engine.New(nil, nil), rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{
		Routes: []engine.Route{
			{Name: "plain", Paths: []string{"/plain"}, Upstream: origin.URL},
			{Name: "rewrite", Paths: []string{"/rewrite"}, Upstream: origin.URL, RewriteHost: true},
			{Name: "listed", Paths: []string{"/listed"}, Upstream: origin.URL, StripRequestHeaders: []string{"x-secret", "X-SECRET"}},
		},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	send := func(path string) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "http://edge.example.com"+path, nil)
		for _, k := range []string{"CF-Connecting-IP", "CF-Connecting-IPv6", "True-Client-IP", "X-Secret", "CF-Ray"} {
			req.Header.Set(k, "v")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d, want 200", path, rec.Code)
		}
	}

	send("/plain") // nothing stripped
	requireHeaders(t, "plain", got, []string{"Cf-Connecting-Ip", "True-Client-Ip", "X-Secret"}, nil)
	send("/rewrite") // only the Cloudflare client set
	requireHeaders(t, "rewrite_host", got, []string{"Cf-Ray", "X-Secret"}, []string{"Cf-Connecting-Ip", "Cf-Connecting-Ipv6", "True-Client-Ip"})
	send("/listed") // only the listed header
	requireHeaders(t, "strip_request_headers", got, []string{"Cf-Connecting-Ip"}, []string{"X-Secret"})
}

// requireHeaders fails unless every name in present reached the origin and none in absent did.
func requireHeaders(t *testing.T, route string, got http.Header, present, absent []string) {
	t.Helper()
	for _, k := range present {
		if got.Get(k) == "" {
			t.Fatalf("%s route dropped %s", route, k)
		}
	}
	for _, k := range absent {
		if got.Get(k) != "" {
			t.Fatalf("%s route forwarded %s", route, k)
		}
	}
}

func TestProxyNewRequiresEngineAndExtractor(t *testing.T) {
	if _, err := proxy.New(nil, rawPathExtractor{}, nil, nil, proxy.Options{}); err == nil {
		t.Fatal("expected error when engine is nil")
	}
	if _, err := proxy.New(engine.New(nil, nil), nil, nil, nil, proxy.Options{}); err == nil {
		t.Fatal("expected error when extractor is nil")
	}
}

func TestProxyMultiRouteMatching(t *testing.T) {
	appOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "app")
	}))
	defer appOrigin.Close()

	apiOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Seen-Host", r.Host)
		_, _ = io.WriteString(w, "api")
	}))
	defer apiOrigin.Close()

	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{
			{Name: "api", Hosts: []string{"api.example.com"}, Paths: []string{"/v1/*"}, Upstream: apiOrigin.URL},
			{Name: "app", Hosts: []string{"app.example.com"}, Paths: []string{"/exact"}, Upstream: appOrigin.URL},
		},
	}, nil)

	tests := []struct {
		name     string
		host     string
		path     string
		wantCode int
		wantBody string
		wantHost string
	}{
		{name: "host+prefix match", host: "API.EXAMPLE.COM:8080", path: "/v1/users", wantCode: http.StatusOK, wantBody: "api", wantHost: "API.EXAMPLE.COM:8080"},
		{name: "prefix base match", host: "api.example.com.", path: "/v1", wantCode: http.StatusOK, wantBody: "api", wantHost: "api.example.com."},
		{name: "prefix boundary miss", host: "api.example.com", path: "/v10", wantCode: http.StatusNotFound},
		{name: "exact path match", host: "app.example.com", path: "/exact", wantCode: http.StatusOK, wantBody: "app"},
		{name: "unmatched host", host: "other.example.com", path: "/v1/users", wantCode: http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := doRequest(h, tc.host, tc.path)
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			if tc.wantBody != "" && rec.Body.String() != tc.wantBody {
				t.Fatalf("body = %q, want %q", rec.Body.String(), tc.wantBody)
			}
			if tc.wantHost != "" && rec.Header().Get("X-Seen-Host") != tc.wantHost {
				t.Fatalf("origin saw Host %q, want %q", rec.Header().Get("X-Seen-Host"), tc.wantHost)
			}
		})
	}
}

func TestProxyInvalidReloadPreservesActiveRoutes(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "active")
	}))
	defer origin.Close()

	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "app", Hosts: []string{"app.example.com"}, Paths: []string{"/exact"}, Upstream: origin.URL}},
	}, nil)

	if err := h.Reload(engine.RuntimeSnapshot{}); err == nil {
		t.Fatal("expected error for empty routes")
	}
	badUpstreams := []struct {
		name     string
		upstream string
		secret   string
	}{
		{name: "bad scheme with userinfo", upstream: "ftp://user:s3cr3t@invalid", secret: "s3cr3t"},   //nolint:gosec // synthetic URL verifying credential redaction
		{name: "http with userinfo", upstream: "http://user:s3cr3t@127.0.0.1:3000", secret: "s3cr3t"}, //nolint:gosec // synthetic URL verifying userinfo rejection
		{name: "parse error with password", upstream: "http://user:p%ss@origin:3000", secret: "p%ss"}, //nolint:gosec // synthetic malformed URL verifying no secret echo
		{name: "scheme-less with password", upstream: "user:s3cr3t@origin:3000", secret: "s3cr3t"},
		{name: "opaque http with password", upstream: "http:user:s3cr3t@origin:3000", secret: "s3cr3t"},
	}
	for _, tc := range badUpstreams {
		t.Run(tc.name, func(t *testing.T) {
			err := h.Reload(engine.RuntimeSnapshot{Routes: []engine.Route{{Name: "bad", Upstream: tc.upstream}}})
			if err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
			if strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("reload error leaked upstream secret: %v", err)
			}
		})
	}
	rec := doRequest(h, "app.example.com", "/exact")
	if rec.Code != http.StatusOK || rec.Body.String() != "active" {
		t.Fatalf("previous route broken after failed reload: %d %q", rec.Code, rec.Body.String())
	}
}

func TestProxyUnreachableOriginReturns502AndRecordsMetric(t *testing.T) {
	// Accept and immediately close connections so the upstream deterministically fails with EOF.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "broken", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: "http://" + ln.Addr().String()}},
	}, metrics)

	rec := doRequest(h, "example.com", "/")
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}

	body := scrapeMetrics(metrics)
	if !strings.Contains(body, "aegis_origin_errors_total 1") {
		t.Fatalf("expected aegis_origin_errors_total 1 in:\n%s", body)
	}
	if !strings.Contains(body, `aegis_requests_total{action="allow",route="broken",status_class="5xx"} 1`) {
		t.Fatalf("expected 5xx request count in:\n%s", body)
	}
}

func TestProxyClientErrorsNotCountedAsOriginErrors(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	tests := []struct {
		name     string
		makeReq  func() *http.Request
		wantCode int
	}{
		{
			name: "CONNECT rejected with 405",
			makeReq: func() *http.Request {
				return httptest.NewRequest(http.MethodConnect, "http://example.com:443", nil)
			},
			wantCode: http.StatusMethodNotAllowed,
		},
		{
			name: "non-printable Upgrade header rejected with 400",
			makeReq: func() *http.Request {
				req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "bad\x00proto")
				return req
			},
			wantCode: http.StatusBadRequest,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			metrics := telemetry.NewMetrics()
			h := mustNewProxy(t, engine.RuntimeSnapshot{
				Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
			}, metrics)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.makeReq())
			if rec.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantCode)
			}
			body := scrapeMetrics(metrics)
			if !strings.Contains(body, "aegis_origin_errors_total 0") {
				t.Fatalf("client error must not increment aegis_origin_errors_total:\n%s", body)
			}
		})
	}
}

func TestProxyClientCancelNotCountedAsOriginError(t *testing.T) {
	reached := make(chan struct{})
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(reached)
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(release)
		origin.Close()
	}()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}, metrics)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-reached
		cancel()
	}()
	req := httptest.NewRequest(http.MethodGet, "http://example.com/slow", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 499 {
		t.Fatalf("status = %d, want 499", rec.Code)
	}

	body := scrapeMetrics(metrics)
	if !strings.Contains(body, "aegis_origin_errors_total 0") {
		t.Fatalf("client cancel must not increment aegis_origin_errors_total:\n%s", body)
	}
	if !strings.Contains(body, `aegis_requests_total{action="allow",route="default",status_class="4xx"} 1`) {
		t.Fatalf("expected client cancel recorded as 4xx:\n%s", body)
	}
}

func TestProxy103EarlyHintsRecordsFinalStatus(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Add("Link", "</app.css>; rel=preload; as=style")
		w.WriteHeader(http.StatusEarlyHints)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}, metrics)

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	resp, err := http.Get(proxySrv.URL + "/hints")
	if err != nil {
		t.Fatalf("GET /hints: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}

	body := scrapeMetrics(metrics)
	if !strings.Contains(body, `aegis_requests_total{action="allow",route="default",status_class="2xx"} 1`) {
		t.Fatalf("expected 2xx final status after 103 Early Hints:\n%s", body)
	}
	if strings.Contains(body, `status_class="1xx"`) {
		t.Fatalf("103 Early Hints must not be latched as 1xx:\n%s", body)
	}
}

func TestProxyMalformedChunkedBodyNotCountedAsOriginError(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}, metrics)
	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()

	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	rawReq := "POST /upload HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZ\r\n"
	if _, err := io.WriteString(conn, rawReq); err != nil {
		t.Fatalf("write raw request: %v", err)
	}
	respBytes, _ := io.ReadAll(conn)
	if !strings.Contains(string(respBytes), "400 Bad Request") {
		t.Fatalf("expected 400 Bad Request for malformed chunked body, got:\n%s", string(respBytes))
	}
	if body := scrapeMetrics(metrics); !strings.Contains(body, "aegis_origin_errors_total 0") {
		t.Fatalf("malformed client body must not increment aegis_origin_errors_total:\n%s", body)
	}
}

func TestProxyMismatchedBackendUpgradeReturns502AndRecordsOriginError(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Connection", "Upgrade")
		w.Header().Set("Upgrade", "otherproto")
		w.WriteHeader(http.StatusSwitchingProtocols)
	}))
	defer origin.Close()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}, metrics)

	req := httptest.NewRequest(http.MethodGet, "http://example.com/ws", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", rec.Code)
	}
	if body := scrapeMetrics(metrics); !strings.Contains(body, "aegis_origin_errors_total 1") {
		t.Fatalf("backend protocol mismatch must increment aegis_origin_errors_total:\n%s", body)
	}
}

func TestProxy101UpgradeRecords1xxAndStreams(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\npong")
		_ = rw.Flush()
	}))
	defer origin.Close()

	metrics := telemetry.NewMetrics()
	h := mustNewProxy(t, engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "default", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}, metrics)
	done := make(chan struct{})
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		h.ServeHTTP(w, r)
	}))
	defer proxySrv.Close()

	conn, err := net.Dial("tcp", proxySrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatalf("read upgrade headers: %v", err)
		}
		if line == "\r\n" {
			break
		}
	}
	payload := make([]byte, 4)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read upgraded payload: %v", err)
	}
	_ = conn.Close()
	<-done

	if !strings.Contains(statusLine, "101 Switching Protocols") || string(payload) != "pong" {
		t.Fatalf("unexpected upgrade response: status=%q payload=%q", statusLine, string(payload))
	}
	body := scrapeMetrics(metrics)
	if !strings.Contains(body, `aegis_requests_total{action="allow",route="default",status_class="1xx"} 1`) {
		t.Fatalf("expected 1xx status for 101 upgrade:\n%s", body)
	}
	if !strings.Contains(body, "aegis_origin_errors_total 0") {
		t.Fatalf("successful 101 upgrade must not increment origin errors:\n%s", body)
	}
}

func TestProxyCustomResponseHeaderTimeoutReturns504(t *testing.T) {
	release := make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(release)
		origin.Close()
	}()

	metrics := telemetry.NewMetrics()
	h, err := proxy.New(engine.New(nil, nil), rawPathExtractor{}, metrics, nil, proxy.Options{
		DialTimeout:           time.Second,
		ResponseHeaderTimeout: 25 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "slow", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	proxySrv := httptest.NewServer(h)
	defer proxySrv.Close()

	// Bound client timeout below proxy's 30s default so ignoring Options fails here instead of passing.
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get(proxySrv.URL + "/slow")
	if err != nil {
		t.Fatalf("GET /slow failed (configured 25ms timeout likely ignored): %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504 Gateway Timeout", resp.StatusCode)
	}
	if body := scrapeMetrics(metrics); !strings.Contains(body, "aegis_origin_errors_total 1") {
		t.Fatalf("expected aegis_origin_errors_total 1, got:\n%s", body)
	}
}

type denyStubProvider struct{ deny bool }

func (denyStubProvider) Name() string { return "stub" }
func (p denyStubProvider) Evaluate(context.Context, *engine.EvalSnapshot) (engine.SignalResult, error) {
	if p.deny {
		return engine.SignalResult{ShortCircuit: engine.ActionDeny, ScoreDelta: 90, Reason: "stub:deny"}, nil
	}
	return engine.SignalResult{}, nil
}

type denyMatrixCase struct {
	name           string
	mode           engine.Mode
	deny           bool
	wantStatus     int
	wantOriginHits int32
	wantNoStore    bool
	wantShadowLog  bool
}

func TestProxyEnforceAndShadowDenyMatrix(t *testing.T) {
	cases := []denyMatrixCase{
		{"enforce allow", engine.ModeEnforce, false, http.StatusOK, 1, false, false},
		{"enforce deny", engine.ModeEnforce, true, http.StatusForbidden, 0, true, false},
		{"shadow allow", engine.ModeShadow, false, http.StatusOK, 1, false, false},
		{"shadow deny", engine.ModeShadow, true, http.StatusOK, 1, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { runDenyMatrixCase(t, tc) })
	}
}

func runDenyMatrixCase(t *testing.T, tc denyMatrixCase) {
	t.Helper()
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	var logBuf bytes.Buffer
	eng := engine.New(nil, nil, denyStubProvider{deny: tc.deny})
	snap := engine.RuntimeSnapshot{
		Enforcement: tc.mode,
		Routes:      []engine.Route{{Name: "all", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	h, err := proxy.New(eng, rawPathExtractor{}, telemetry.NewMetrics(), telemetry.NewLogger("json", &logBuf), proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	rec := doRequest(h, "example.com", "/test")
	if rec.Code != tc.wantStatus || hits.Load() != tc.wantOriginHits {
		t.Fatalf("status=%d hits=%d, want %d and %d", rec.Code, hits.Load(), tc.wantStatus, tc.wantOriginHits)
	}
	if tc.wantNoStore && rec.Header().Get("Cache-Control") != "no-store, private" {
		t.Fatalf("403 Cache-Control = %q, want no-store, private", rec.Header().Get("Cache-Control"))
	}
	if tc.wantShadowLog != strings.Contains(logBuf.String(), "shadow decision") {
		t.Fatalf("shadow log mismatch (want=%v): %s", tc.wantShadowLog, logBuf.String())
	}
}

func mustNewProxy(t *testing.T, snap engine.RuntimeSnapshot, metrics *telemetry.Metrics) *proxy.Handler {
	t.Helper()
	h, err := proxy.New(engine.New(nil, nil), rawPathExtractor{}, metrics, nil, proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	return h
}

func doRequest(h http.Handler, host, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func scrapeMetrics(m *telemetry.Metrics) string {
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func TestProxyOnOriginLatencyExcludesClientCancelAnd502(t *testing.T) {
	closedOrigin := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	closedURL := closedOrigin.URL
	closedOrigin.Close()

	blocked := make(chan struct{})
	release := make(chan struct{})
	cancelOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		close(blocked)
		<-release
		w.WriteHeader(http.StatusOK)
	}))
	defer func() { close(release); cancelOrigin.Close() }()

	okOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer okOrigin.Close()

	var recorded []time.Duration
	h, err := proxy.New(engine.New(nil, nil), rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{
		OnOriginLatency: func(_ netip.Prefix, d time.Duration) { recorded = append(recorded, d) },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	snap := engine.RuntimeSnapshot{
		Routes: []engine.Route{
			{Name: "bad", Hosts: []string{"bad.example"}, Paths: []string{"/*"}, Upstream: closedURL},
			{Name: "cancel", Hosts: []string{"cancel.example"}, Paths: []string{"/*"}, Upstream: cancelOrigin.URL},
			{Name: "ok", Hosts: []string{"ok.example"}, Paths: []string{"/*"}, Upstream: okOrigin.URL},
		},
	}
	if err := h.Reload(snap); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	// 502 connection refused must not record latency.
	if rec := doRequest(h, "bad.example", "/"); rec.Code != http.StatusBadGateway {
		t.Fatalf("bad.example status = %d, want 502", rec.Code)
	}
	// 499 client cancel must not record latency.
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://cancel.example/", nil)
	req.Host = "cancel.example"
	done := make(chan int, 1)
	go func() {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		done <- rec.Code
	}()
	<-blocked
	cancel()
	if code := <-done; code != 499 {
		t.Fatalf("cancel.example status = %d, want 499", code)
	}
	if len(recorded) != 0 {
		t.Fatalf("synthetic 502/499 must not record origin latency, got %v", recorded)
	}
	// Normal origin response records exactly 1 TTFB observation.
	if rec := doRequest(h, "ok.example", "/"); rec.Code != http.StatusOK {
		t.Fatalf("ok.example status = %d, want 200", rec.Code)
	}
	if len(recorded) != 1 {
		t.Fatalf("expected 1 recorded origin latency, got %d (%v)", len(recorded), recorded)
	}
}

type stepTestClock struct{ ns atomic.Int64 }

func (c *stepTestClock) Now() time.Time          { return time.Unix(0, c.ns.Load()) }
func (c *stepTestClock) Advance(d time.Duration) { c.ns.Add(int64(d)) }

type slowBodyReader struct {
	clk   *stepTestClock
	delay time.Duration
	data  []byte
	sent  bool
}

func (r *slowBodyReader) Read(p []byte) (int, error) {
	if r.sent {
		return 0, io.EOF
	}
	r.clk.Advance(r.delay)
	r.sent = true
	return copy(p, r.data), io.EOF
}

func (r *slowBodyReader) Close() error { return nil }

func TestProxySlowUploadDoesNotInflateOriginLatency(t *testing.T) {
	clk := &stepTestClock{}
	clk.ns.Store(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC).UnixNano())
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		clk.Advance(5 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	var recorded []time.Duration
	h, err := proxy.New(engine.New(clk, nil), rawPathExtractor{}, telemetry.NewMetrics(), nil, proxy.Options{
		Clock:           clk,
		OnOriginLatency: func(_ netip.Prefix, d time.Duration) { recorded = append(recorded, d) },
	})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := h.Reload(engine.RuntimeSnapshot{
		Routes: []engine.Route{{Name: "ok", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: origin.URL}},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "http://example.com/upload", &slowBodyReader{
		clk: clk, delay: 1500 * time.Millisecond, data: []byte("hi"),
	})
	req.ContentLength = 2
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if len(recorded) != 1 || recorded[0] != 5*time.Millisecond {
		t.Fatalf("recorded TTFB = %v, want [5ms] (client 1.5s upload delay must be subtracted)", recorded)
	}
}
