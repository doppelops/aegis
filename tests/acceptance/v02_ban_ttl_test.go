package acceptance_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/behavior"
	"github.com/doppelops/aegis/internal/challenge"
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

const v02BanTTLYAML = `
version: 1
server:
  admin:
    writable: true
    token_env: AEGIS_BAN_TTL_TOK
  proxy:
    routes:
      - {name: web, hosts: ["*"], paths: ["/*"], upstream: ORIGIN}
identity:
  trusted_proxies: ["127.0.0.1/32"]
  client_ip_headers: ["X-Real-IP"]
  ja4_header: "X-JA4"
  ipv6_prefix_bits: 56
scoring:
  thresholds: {metarefresh: 20, pow: 40, deny: 90}
  pow_difficulty: {min: 4, max: 8}
challenge:
  token:
    signing_keys_file: KEYS
    bind_fields: ["ja4", "ua"]
feeds:
  - {name: safe, type: inline, kind: safelist, cidrs: ["192.0.2.200/32"]}
  - {name: chal, type: inline, kind: challengelist, cidrs: ["203.0.113.0/24", "2001:db8:abcd::/56"]}
store: {backend: bbolt, path: DB}
behavior:
  enabled: true
  max_entries: 1000
  replay_threshold: 3
  replay_window: 5m
  buckets:
    - {name: jti_replay_ban, scope: ip, event: token.replayed, window: 1m, limit: 0, score_delta: 95, ban_ttl: 30m}
    - {name: verify_fail_ban, scope: ip, event: challenge.failed, window: 1m, limit: 1, score_delta: 95, ban_ttl: 30m}
`

type notifyBanStore struct {
	engine.StateStore
	puts chan engine.StoredDecision
}

func (n *notifyBanStore) PutDecision(ctx context.Context, d engine.StoredDecision) error {
	err := n.StateStore.PutDecision(ctx, d)
	if err == nil {
		select {
		case n.puts <- d:
		default:
		}
	}
	return err
}

type banTTLStack struct {
	proxySrv *httptest.Server
	adminSrv *httptest.Server
	client   *http.Client
	clock    *stepClock
	store    *bbolt.Store
	stopBeh  func()
	banPuts  chan engine.StoredDecision
	dbPath   string
	keysPath string
	origin   string
}

func (s banTTLStack) shutdown() {
	s.proxySrv.Close()
	s.adminSrv.Close()
	s.stopBeh()
	_ = s.store.Close()
}

func newBanTTLStack(t *testing.T, originURL, keysPath, dbPath string, clk *stepClock) banTTLStack {
	t.Helper()
	t.Setenv("AEGIS_BAN_TTL_TOK", slice7bTok)
	yml := strings.NewReplacer("ORIGIN", originURL, "KEYS", strconv.Quote(keysPath), "DB", strconv.Quote(dbPath)).Replace(v02BanTTLYAML)
	cfg, err := config.Decode(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("config.Decode: %v", err)
	}
	st, err := bbolt.Open(cfg.Store.Path, clk, nil)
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
	metrics := telemetry.NewMetrics()
	banPuts := make(chan engine.StoredDecision, 32)
	nst := &notifyBanStore{StateStore: st, puts: banPuts}
	beh, err := behavior.New(clk, cfg.Behavior, behavior.Options{OnEvict: metrics.IncBehaviorEviction, Store: nst})
	if err != nil {
		t.Fatalf("behavior.New: %v", err)
	}
	stopBeh := beh.Start(context.Background())
	t.Cleanup(stopBeh)
	ext := mustIdentity(t, cfg.Identity)
	t.Cleanup(func() { _ = ext.Close() })
	eng := engine.New(clk, pol, store.NewDecisionProvider(st), feedStore, store.NewAutomatedDecisionProvider(st), beh)
	snap := cfg.ToRuntimeSnapshot()
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}
	codec := challenge.NewHS256Codec(clk)
	mustLoadCodec(t, codec, cfg.Challenge.Token.SigningKeysFile)
	chal := challenge.NewChallenger(codec, challenge.NewNonceCache(clk, 0, metrics.IncNonceCacheFull), metrics, cfg.Challenge)
	px, err := proxy.New(eng, ext, metrics, nil, proxy.Options{Challenger: chal, Recorder: beh})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := px.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	digests, err := admin.LoadBearerTokens(cfg.Server.Admin.TokenEnv, "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	adm := admin.New(metrics, admin.Options{
		Store: st, Clock: clk, Config: cfg, BearerDigests: digests, OnDecisionDeleted: beh.ClearKey,
	})
	proxySrv, adminSrv := httptest.NewServer(px), httptest.NewServer(adm)
	t.Cleanup(proxySrv.Close)
	t.Cleanup(adminSrv.Close)
	client := proxySrv.Client()
	client.Timeout, client.CheckRedirect = 5*time.Second, func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return banTTLStack{
		proxySrv: proxySrv, adminSrv: adminSrv, client: client, clock: clk,
		store: st, stopBeh: stopBeh, banPuts: banPuts, dbPath: dbPath, keysPath: keysPath, origin: originURL,
	}
}

func (s banTTLStack) doProxy(t *testing.T, method, path, ip string, form url.Values) (int, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, s.proxySrv.URL+path, body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-JA4", browserJA4)
	req.Header.Set("User-Agent", browserUA)
	req.Header.Set("Accept", acceptHTML)
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("Do(%s %s): %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (s banTTLStack) deleteDecision(t *testing.T, scope engine.Scope, key string) {
	t.Helper()
	u := s.adminSrv.URL + "/api/v1/decisions?scope=" + url.QueryEscape(string(scope)) + "&key=" + url.QueryEscape(key)
	req, err := http.NewRequest(http.MethodDelete, u, nil)
	if err != nil {
		t.Fatalf("NewRequest DELETE: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("DELETE decision: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE %s/%s status = %d, want 204", scope, key, resp.StatusCode)
	}
}

func (s banTTLStack) listDecisions(t *testing.T) []engine.StoredDecision {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, s.adminSrv.URL+"/api/v1/decisions", nil)
	req.Header.Set("Authorization", "Bearer "+slice7bTok)
	resp, err := s.client.Do(req)
	if err != nil {
		t.Fatalf("GET decisions: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	var out struct {
		Decisions []engine.StoredDecision `json:"decisions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode decisions: %v", err)
	}
	return out.Decisions
}

func (s banTTLStack) waitBanPut(t *testing.T, scope engine.Scope, key string) {
	t.Helper()
	select {
	case d := <-s.banPuts:
		if d.Scope != scope || d.Key != key || !d.Automated {
			t.Fatalf("persisted ban = %+v, want (%s, %s, automated=true)", d, scope, key)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for persisted ban (%s, %s)", scope, key)
	}
}

func TestV02BanTTLPersistenceIPv6PrefixRestartAndImmediateUnban(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	t.Cleanup(origin.Close)
	keysPath := writeTestKeys(t)
	dbPath := filepath.Join(t.TempDir(), "aegis.db")
	clk := newStepClock(time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC))

	s := newBanTTLStack(t, origin.URL, keysPath, dbPath, clk)
	s.assertIPv4IPv6BanAndImmediateUnban(t)

	// Re-trigger IPv6 prefix ban, advance past 1m bucket window (inside 30m ban_ttl), restart stack against same bbolt DB -> still banned!
	badForm := url.Values{"token": {"bad.tok.sig"}, "solution": {"0"}}
	for range 2 {
		s.doProxy(t, http.MethodPost, verifyPath, "2001:db8:abcd::10", badForm)
	}
	s.doProxy(t, http.MethodGet, "/page", "2001:db8:abcd::11", nil)
	s.waitBanPut(t, engine.ScopePrefix, "2001:db8:abcd::/56")
	s.shutdown()

	clk.Advance(5 * time.Minute)
	s2 := newBanTTLStack(t, origin.URL, keysPath, dbPath, clk)
	if code, body := s2.doProxy(t, http.MethodGet, "/page", "2001:db8:abcd::99", nil); code != http.StatusForbidden || strings.Contains(body, "data-nonce") {
		t.Fatalf("IPv6 prefix ban after restart = (%d, pow=%v), want hard 403 deny", code, strings.Contains(body, "data-nonce"))
	}
	s2.assertSafelistAndManualPrecedence(t, clk)
}

func (s banTTLStack) assertIPv4IPv6BanAndImmediateUnban(t *testing.T) {
	t.Helper()
	badForm := url.Values{"token": {"bad.tok.sig"}, "solution": {"0"}}
	for range 2 {
		s.doProxy(t, http.MethodPost, verifyPath, "198.51.100.88", badForm)
	}
	if code, _ := s.doProxy(t, http.MethodGet, "/page", "198.51.100.88", nil); code != http.StatusForbidden {
		t.Fatalf("IPv4 banned request = %d, want 403", code)
	}
	s.waitBanPut(t, engine.ScopeIP, "198.51.100.88")

	for range 2 {
		s.doProxy(t, http.MethodPost, verifyPath, "2001:db8:abcd::1", badForm)
	}
	if code, _ := s.doProxy(t, http.MethodGet, "/page", "2001:db8:abcd::2", nil); code != http.StatusForbidden {
		t.Fatalf("IPv6 rotated request = %d, want 403", code)
	}
	s.waitBanPut(t, engine.ScopePrefix, "2001:db8:abcd::/56")
	if decs := s.listDecisions(t); len(decs) != 2 {
		t.Fatalf("decisions list = %+v, want 2 (1 ip + 1 prefix)", decs)
	}
	// Operator DELETE immediately lifts BOTH IPv4 and IPv6 bans even while bucket window hasn't elapsed.
	s.deleteDecision(t, engine.ScopeIP, "198.51.100.88")
	if code, _ := s.doProxy(t, http.MethodGet, "/page", "198.51.100.88", nil); code != http.StatusOK {
		t.Fatalf("IPv4 immediately after DELETE = %d, want 200", code)
	}
	s.deleteDecision(t, engine.ScopePrefix, "2001:db8:abcd::/56")
	if code, body := s.doProxy(t, http.MethodGet, "/page", "2001:db8:abcd::3", nil); code != http.StatusForbidden || !strings.Contains(body, "data-nonce") {
		t.Fatalf("IPv6 immediately after DELETE = (%d, pow=%v), want PoW challenge from challengelist", code, strings.Contains(body, "data-nonce"))
	}
}

func (s banTTLStack) assertSafelistAndManualPrecedence(t *testing.T, clk *stepClock) {
	t.Helper()
	if err := s.store.PutDecision(t.Context(), engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "192.0.2.200", Action: engine.ActionDeny, Reason: "behavior:verify_fail_ban",
		Automated: true, CreatedAt: clk.Now(), ExpiresAt: clk.Now().Add(30 * time.Minute),
	}); err != nil {
		t.Fatalf("PutDecision automated: %v", err)
	}
	if code, _ := s.doProxy(t, http.MethodGet, "/page", "192.0.2.200", nil); code != http.StatusOK {
		t.Fatalf("safelisted IP with automated ban = %d, want 200", code)
	}
	if err := s.store.PutDecision(t.Context(), engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "192.0.2.200", Action: engine.ActionDeny, Reason: "operator-perm", CreatedAt: clk.Now(),
	}); err != nil {
		t.Fatalf("PutDecision manual: %v", err)
	}
	// Automated put must never overwrite an existing manual ban.
	if err := s.store.PutDecision(t.Context(), engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "192.0.2.200", Action: engine.ActionDeny, Reason: "behavior:jti_replay_ban",
		Automated: true, CreatedAt: clk.Now(), ExpiresAt: clk.Now().Add(time.Minute),
	}); err != nil {
		t.Fatalf("PutDecision automated over manual: %v", err)
	}
	if d, ok, _ := s.store.GetDecision(t.Context(), engine.ScopeIP, "192.0.2.200"); !ok || d.Automated || !d.ExpiresAt.IsZero() {
		t.Fatalf("manual ban was altered by automated put: %+v", d)
	}
	if code, _ := s.doProxy(t, http.MethodGet, "/page", "192.0.2.200", nil); code != http.StatusForbidden {
		t.Fatalf("safelisted IP with manual ban = %d, want 403", code)
	}
	// POST /api/v1/decisions rejects prefix lengths mismatching identity.ipv4_prefix_bits (24) / ipv6_prefix_bits (56).
	for _, tc := range []struct {
		key      string
		wantCode int
	}{
		{"198.51.100.0/22", http.StatusBadRequest},
		{"2001:db8::/48", http.StatusBadRequest},
		{"2001:db8:9999::/56", http.StatusCreated},
	} {
		req, _ := http.NewRequest(http.MethodPost, s.adminSrv.URL+"/api/v1/decisions", strings.NewReader(`{"scope":"prefix","key":"`+tc.key+`","reason":"test"}`))
		req.Header.Set("Authorization", "Bearer "+slice7bTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := s.client.Do(req)
		if err != nil {
			t.Fatalf("POST prefix %s: %v", tc.key, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.wantCode {
			t.Fatalf("POST prefix %s status = %d, want %d", tc.key, resp.StatusCode, tc.wantCode)
		}
	}
}
