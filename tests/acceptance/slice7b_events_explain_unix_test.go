package acceptance_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/feeds"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/internal/store"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

const slice7bTok = "aegis_adm_7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b7b"

const slice7bYAML = `version: 1
server:
  admin:
    writable: true
    token_env: AEGIS_SLICE7B_TOKEN
    max_recent_events: 4
  proxy:
    routes:
      - name: web
        hosts: ["*"]
        paths: ["/*"]
        upstream: UPSTREAM
        profile: web
identity:
  trusted_proxies: ["127.0.0.1/32"]
challenge:
  token: {signing_keys_file: KEYS}
feeds:
  - {name: cloud-dc, type: inline, kind: datacenter, cidrs: ["192.0.2.0/24"]}
policies:
  profiles:
    web:
      rules:
        - id: dc-scripted
          tags: ["feed:datacenter"]
          cel: 'regex(req.ua, "^curl/") && headers["X-Probe"] == "yes"'
          weight: 30
`

type slice7bStack struct {
	public, admin *httptest.Server
	handler       *admin.Handler
	ring          *admin.EventRing
	originHits    *atomic.Int32
}

func newSlice7bStack(t *testing.T) slice7bStack {
	t.Helper()
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(origin.Close)
	t.Setenv("AEGIS_SLICE7B_TOKEN", slice7bTok)
	raw := strings.NewReplacer("UPSTREAM", origin.URL, "KEYS", writeTestKeys(t)).Replace(slice7bYAML)
	cfg, err := config.Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	st, err := bbolt.Open(filepath.Join(t.TempDir(), "aegis.db"), engine.SystemClock{}, nil)
	if err != nil {
		t.Fatalf("bbolt.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	feedStore, err := feeds.New(cfg.Feeds)
	if err != nil {
		t.Fatalf("feeds.New: %v", err)
	}
	pol, err := policy.New(cfg.Policies)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })

	ring := admin.NewEventRing(cfg.Server.Admin.MaxRecentEvents)
	bus := engine.NewEventBus(0, nil, ring)
	t.Cleanup(bus.Start(context.Background()))
	eng := engine.New(engine.SystemClock{}, pol, store.NewDecisionProvider(st), feedStore)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	metrics := telemetry.NewMetrics()
	px, err := proxy.New(eng, ext, metrics, nil, proxy.Options{EventBus: bus})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := px.Reload(snap); err != nil {
		t.Fatalf("px.Reload: %v", err)
	}
	h := admin.New(metrics, admin.Options{Store: st, Config: cfg, BearerDigests: digests, Engine: eng, Events: ring})
	s := slice7bStack{public: httptest.NewServer(px), admin: httptest.NewServer(h), handler: h, ring: ring, originHits: &hits}
	t.Cleanup(s.public.Close)
	t.Cleanup(s.admin.Close)
	t.Cleanup(ring.Close) // ends open SSE streams so httptest.Server.Close does not block
	return s
}

func TestSlice7b_ExplainReturnsExactScoreAndAuditWithoutSideEffects(t *testing.T) {
	s := newSlice7bStack(t)
	body := `{"client_ip":"192.0.2.10","method":"GET","path":"/login","user_agent":"curl/8.5","route":"web","headers":{"x-probe":"yes"}}`
	out := doHTTP(t, http.MethodPost, s.admin.URL+"/api/v1/explain", slice7bTok, "", body, http.StatusOK)

	// datacenter feed (+15) + dc-scripted CEL weight (+30) = 45 -> pow at min difficulty.
	assertExplainDecision(t, out, "pow/enforce/45/14/score-pow audit=[feeds:[feed:datacenter]+15 policy/dc-scripted:[]+30]")

	// Header canonicalization matters: without X-Probe the CEL rule does not fire.
	out = doHTTP(t, http.MethodPost, s.admin.URL+"/api/v1/explain", slice7bTok, "", `{"client_ip":"192.0.2.10","path":"/","user_agent":"curl/8.5","route":"web"}`, http.StatusOK)
	if !strings.Contains(out, `"score":15`) || !strings.Contains(out, `"action":"allow"`) {
		t.Fatalf("explain without probe header = %s, want score 15 allow", out)
	}

	// Explain never reaches the origin nor emits lifecycle events.
	if hits := s.originHits.Load(); hits != 0 {
		t.Fatalf("explain reached origin %d times", hits)
	}
	if evs := s.ring.Recent(0); len(evs) != 0 {
		t.Fatalf("explain emitted events: %+v", evs)
	}
	doHTTP(t, http.MethodPost, s.admin.URL+"/api/v1/explain", slice7bTok, "", `{"client_ip":"192.0.2.10","bogus":1}`, http.StatusBadRequest)
	doHTTP(t, http.MethodPost, s.admin.URL+"/api/v1/explain", slice7bTok, "", `{"client_ip":"not-an-ip"}`, http.StatusBadRequest)
	doHTTP(t, http.MethodPost, s.admin.URL+"/api/v1/explain", "", "", `{"client_ip":"192.0.2.10"}`, http.StatusUnauthorized)
}

func assertExplainDecision(t *testing.T, raw, want string) {
	t.Helper()
	var dec struct {
		Action, Mode, Reason string
		Score, Difficulty    int
		Audit                []struct {
			Provider string   `json:"provider"`
			RuleID   string   `json:"rule_id"`
			Tags     []string `json:"tags"`
			Delta    int      `json:"delta"`
		}
	}
	if err := json.Unmarshal([]byte(raw), &dec); err != nil {
		t.Fatalf("decode explain: %v\n%s", err, raw)
	}
	got := fmt.Sprintf("%s/%s/%d/%d/%s audit=[", dec.Action, dec.Mode, dec.Score, dec.Difficulty, dec.Reason)
	for i, a := range dec.Audit {
		if i > 0 {
			got += " "
		}
		if a.RuleID != "" {
			got += a.Provider + "/" + a.RuleID
		} else {
			got += a.Provider
		}
		got += fmt.Sprintf(":%v%+d", a.Tags, a.Delta)
	}
	if got += "]"; got != want {
		t.Fatalf("explain = %s\nwant      %s\nraw: %s", got, want, raw)
	}
}

func TestSlice7b_EventsSnapshotAndSSEStream(t *testing.T) {
	s := newSlice7bStack(t)

	req, _ := http.NewRequest(http.MethodGet, s.admin.URL+"/api/v1/events", nil)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" || resp.Header.Get("Cache-Control") != "no-store, private" || resp.Header.Get("X-Accel-Buffering") != "no" {
		t.Fatalf("SSE headers = %v", resp.Header)
	}

	doHTTP(t, http.MethodGet, s.public.URL+"/hello", "", "198.51.100.9", "", http.StatusOK)

	kind, data := readSSEFrame(bufio.NewScanner(resp.Body))
	if kind != "request.allowed" || !strings.Contains(data, `"client_ip":"198.51.100.9"`) || !strings.Contains(data, `"route":"web"`) {
		t.Fatalf("SSE event = %q %q, want request.allowed for 198.51.100.9", kind, data)
	}

	// The SSE subscriber saw it, so the ring already buffered it (Handle stores before fan-out).
	snap := doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/events?limit=10", slice7bTok, "", "", http.StatusOK)
	var got struct {
		Events []struct {
			Kind     string `json:"kind"`
			ClientIP string `json:"client_ip"`
		} `json:"events"`
	}
	if err := json.Unmarshal([]byte(snap), &got); err != nil || len(got.Events) != 1 || got.Events[0].Kind != "request.allowed" || got.Events[0].ClientIP != "198.51.100.9" {
		t.Fatalf("GET /api/v1/events = %s (err %v), want one request.allowed", snap, err)
	}
	if strings.Contains(snap, "Cookie") || strings.Contains(snap, "/hello") {
		t.Fatalf("event snapshot leaked request details: %s", snap)
	}
	doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/events?limit=abc", slice7bTok, "", "", http.StatusBadRequest)
	doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/events", "", "", "", http.StatusUnauthorized)
}

func TestSlice7b_CapabilitiesAdvertiseEventsAndExplain(t *testing.T) {
	s := newSlice7bStack(t)
	caps := doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/capabilities", slice7bTok, "", "", http.StatusOK)
	if !strings.Contains(caps, "/api/v1/events") || !strings.Contains(caps, "/api/v1/explain") {
		t.Fatalf("capabilities missing events/explain: %s", caps)
	}
}

// readSSEFrame returns the next "event:"/"data:" pair from an SSE stream.
func readSSEFrame(sc *bufio.Scanner) (kind, data string) {
	for data == "" && sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "event: "); ok {
			kind = v
		} else if v, ok := strings.CutPrefix(sc.Text(), "data: "); ok {
			data = v
		}
	}
	return kind, data
}

func TestSlice7b_UnixSocketServesReadWriteAndRefusesRegularFile(t *testing.T) {
	s := newSlice7bStack(t)
	// Keep the path short: sun_path is limited to ~104 bytes on macOS/BSD.
	dir, err := os.MkdirTemp("", "aegis7b")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	regular := filepath.Join(dir, "regular.sock")
	if err := os.WriteFile(regular, []byte("keep-me"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if ln, err := admin.OpenUnixSocket(regular); err == nil {
		_ = ln.Close()
		t.Fatal("OpenUnixSocket replaced a regular file; want fail-closed error")
	}
	if b, _ := os.ReadFile(regular); string(b) != "keep-me" { //nolint:gosec // G304: test-controlled temp path
		t.Fatalf("regular file clobbered: %q", b)
	}

	sock := filepath.Join(dir, "admin.sock")
	ln, err := admin.OpenUnixSocket(sock)
	if err != nil {
		t.Fatalf("OpenUnixSocket: %v", err)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("socket mode = %v (err %v), want 0660 socket", fi.Mode(), err)
	}
	srv := &http.Server{Handler: s.handler, ConnContext: admin.WithUnixConn, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	unixDo := func(method, path, bearer, body string, want int) string {
		t.Helper()
		req, _ := http.NewRequest(method, "http://localhost"+path, strings.NewReader(body))
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("unix %s %s: %v", method, path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		var sb strings.Builder
		_, _ = bufio.NewReader(resp.Body).WriteTo(&sb)
		if resp.StatusCode != want {
			t.Fatalf("unix %s %s = %d (%s), want %d", method, path, resp.StatusCode, sb.String(), want)
		}
		return sb.String()
	}

	// TCP still requires the bearer; the 0660 socket authenticates the peer via OS permissions.
	doHTTP(t, http.MethodGet, s.admin.URL+"/api/v1/status", "", "", "", http.StatusUnauthorized)
	unixDo(http.MethodGet, "/api/v1/status", "", "", http.StatusOK)
	unixDo(http.MethodPost, "/api/v1/decisions", "", `{"scope":"ip","key":"203.0.113.88","action":"deny"}`, http.StatusCreated)
	if list := unixDo(http.MethodGet, "/api/v1/decisions", "", "", http.StatusOK); !strings.Contains(list, "203.0.113.88") {
		t.Fatalf("unix decisions list missing ban: %s", list)
	}
	doHTTP(t, http.MethodGet, s.public.URL+"/x", "", "203.0.113.88", "", http.StatusForbidden)
	// An explicitly presented (wrong) bearer is still verified on the socket.
	unixDo(http.MethodGet, "/api/v1/status", "aegis_adm_wrongwrongwrongwrongwrongwrongwr", "", http.StatusUnauthorized)
	unixDo(http.MethodDelete, "/api/v1/decisions?scope=ip&key=203.0.113.88", slice7bTok, "", http.StatusNoContent)
}
