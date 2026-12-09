package acceptance_test

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/identity"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/ingress/proxy"
	"github.com/doppelops/aegis/internal/store"
	redisstore "github.com/doppelops/aegis/internal/store/redis"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type accFakeRedis struct {
	mu     sync.Mutex
	ln     net.Listener
	addr   string
	outage atomic.Bool
	hashes map[string]map[string]string
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

func startAccFakeRedis(t *testing.T) *accFakeRedis {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen fake redis: %v", err)
	}
	f := &accFakeRedis{
		ln:     ln,
		addr:   ln.Addr().String(),
		hashes: make(map[string]map[string]string),
		conns:  make(map[net.Conn]struct{}),
	}
	f.wg.Add(1)
	go f.acceptLoop()
	return f
}

func (f *accFakeRedis) setOutage(down bool) {
	f.outage.Store(down)
	if !down {
		return
	}
	f.mu.Lock()
	for c := range f.conns {
		_ = c.Close()
	}
	f.mu.Unlock()
}

func (f *accFakeRedis) stop() {
	f.mu.Lock()
	ln := f.ln
	f.ln = nil
	for c := range f.conns {
		_ = c.Close()
	}
	f.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	f.wg.Wait()
}

func (f *accFakeRedis) acceptLoop() {
	defer f.wg.Done()
	for {
		f.mu.Lock()
		ln := f.ln
		f.mu.Unlock()
		if ln == nil {
			return
		}
		c, err := ln.Accept()
		if err != nil {
			return
		}
		if f.outage.Load() {
			_ = c.Close()
			continue
		}
		f.mu.Lock()
		if f.ln == nil || f.outage.Load() {
			f.mu.Unlock()
			_ = c.Close()
			continue
		}
		f.conns[c] = struct{}{}
		f.wg.Add(1)
		f.mu.Unlock()
		go f.serve(c)
	}
}

func (f *accFakeRedis) serve(c net.Conn) {
	defer f.wg.Done()
	defer func() {
		f.mu.Lock()
		delete(f.conns, c)
		f.mu.Unlock()
		_ = c.Close()
	}()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	for {
		args, err := readAccRESPCmd(r)
		if err != nil || len(args) == 0 || f.outage.Load() {
			return
		}
		_, _ = w.WriteString(f.exec(args))
		_ = w.Flush()
	}
}

func (f *accFakeRedis) exec(args []string) string {
	switch strings.ToUpper(args[0]) {
	case "PING":
		return "+PONG\r\n"
	case "HSET":
		f.mu.Lock()
		if f.hashes[args[1]] == nil {
			f.hashes[args[1]] = make(map[string]string)
		}
		f.hashes[args[1]][args[2]] = args[3]
		f.mu.Unlock()
		return ":1\r\n"
	case "HDEL":
		f.mu.Lock()
		var n int
		if h := f.hashes[args[1]]; h != nil {
			for _, k := range args[2:] {
				if _, ok := h[k]; ok {
					delete(h, k)
					n++
				}
			}
		}
		f.mu.Unlock()
		return fmt.Sprintf(":%d\r\n", n)
	case "HSCAN":
		return f.execHScan(args[1])
	default:
		return "-ERR unsupported\r\n"
	}
}

func (f *accFakeRedis) execHScan(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	h := f.hashes[key]
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "*2\r\n$1\r\n0\r\n*%d\r\n", len(keys)*2)
	for _, k := range keys {
		v := h[k]
		fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(k), k, len(v), v)
	}
	return b.String()
}

func readAccRESPCmd(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimRight(line, "\r\n"), "*"))
	if err != nil {
		return nil, err
	}
	out := make([]string, n)
	for i := range n {
		hdr, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		sz, err := strconv.Atoi(strings.TrimPrefix(strings.TrimRight(hdr, "\r\n"), "$"))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		out[i] = string(buf[:sz])
	}
	return out, nil
}

type haNode struct {
	pub     *httptest.Server
	admin   *httptest.Server
	metrics *telemetry.Metrics
	st      *redisstore.Store
}

func startHANode(t *testing.T, upstreamURL, redisAddr string) *haNode {
	t.Helper()
	metrics := telemetry.NewMetrics()
	st, err := redisstore.Open(t.Context(), redisstore.Options{
		Addr:              redisAddr,
		SyncInterval:      40 * time.Millisecond,
		ReconnectBase:     25 * time.Millisecond,
		ReconnectMax:      60 * time.Millisecond,
		OnError:           func(error) { metrics.IncStoreError() },
		OnFallbackChanged: metrics.SetStoreFallbackActive,
	})
	if err != nil {
		t.Fatalf("redis.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	cfg := config.Default()
	cfg.Store.Backend = "redis"
	cfg.Store.Redis.Addr = redisAddr
	cfg.Store.Redis.PasswordFile = "/etc/aegis/redis.pass"
	cfg.Store.Redis.TLSKeyFile = "/etc/aegis/redis.key"
	cfg.Server.Admin.Writable = true
	cfg.Server.Admin.TokenEnv = "AEGIS_HA_TEST_ADMIN_TOK"
	cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "app", Hosts: []string{"*"}, Paths: []string{"/*"}, Upstream: upstreamURL}}
	t.Setenv("AEGIS_HA_TEST_ADMIN_TOK", "aegis_adm_test_ha_token_0123456789abcdef")
	digests, err := admin.LoadBearerTokens("AEGIS_HA_TEST_ADMIN_TOK", "")
	if err != nil {
		t.Fatalf("LoadBearerTokens: %v", err)
	}
	idExt, err := identity.New(cfg.Identity)
	if err != nil {
		t.Fatalf("identity.New: %v", err)
	}
	t.Cleanup(func() { _ = idExt.Close() })

	snap := cfg.ToRuntimeSnapshot()
	eng := engine.New(engine.SystemClock{}, nil, store.NewDecisionProvider(st))
	if err := eng.Reload(snap); err != nil {
		t.Fatalf("engine.Reload: %v", err)
	}
	ph, err := proxy.New(eng, idExt, metrics, telemetry.NewLogger("json", io.Discard), proxy.Options{})
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	if err := ph.Reload(snap); err != nil {
		t.Fatalf("proxy.Reload: %v", err)
	}
	ah := admin.New(metrics, admin.Options{Store: st, Config: cfg, BearerDigests: digests, Engine: eng})
	pubSrv := httptest.NewServer(ph)
	admSrv := httptest.NewServer(ah)
	t.Cleanup(pubSrv.Close)
	t.Cleanup(admSrv.Close)
	return &haNode{pub: pubSrv, admin: admSrv, metrics: metrics, st: st}
}

func waitAccCond(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(15 * time.Millisecond)
	defer tick.Stop()
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		<-tick.C
	}
}

func scrapeAccMetrics(t *testing.T, adminURL string) string {
	t.Helper()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, adminURL+"/metrics", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func assertHARedisConfigRedacted(t *testing.T, adminURL, adminTok string) {
	t.Helper()
	cfgReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, adminURL+"/api/v1/config", nil)
	cfgReq.Header.Set("Authorization", "Bearer "+adminTok)
	cfgResp, err := http.DefaultClient.Do(cfgReq)
	if err != nil || cfgResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/config: %v (%v)", cfgResp, err)
	}
	cfgBody, _ := io.ReadAll(cfgResp.Body)
	_ = cfgResp.Body.Close()
	if strings.Contains(string(cfgBody), "/etc/aegis/redis.pass") || strings.Contains(string(cfgBody), "/etc/aegis/redis.key") || !strings.Contains(string(cfgBody), `"[REDACTED]"`) {
		t.Fatalf("GET /api/v1/config redaction mismatch: %s", cfgBody)
	}
}

func TestV04RedisHAMultiReplicaAndFallbackMetric(t *testing.T) {
	// 1. Validate config guardrails: non-loopback or DNS plaintext rejected unless allow_insecure_plaintext is true.
	for _, addr := range []string{"10.0.0.5:6379", "localhost:6379"} {
		badYAML := fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: app\n        upstream: http://127.0.0.1:3000\nstore:\n  backend: redis\n  redis:\n    addr: %s\n", addr)
		if _, err := config.Decode(strings.NewReader(badYAML)); err == nil {
			t.Fatalf("expected plaintext store.redis.addr %q to fail validation", addr)
		}
	}

	// Register broker/origin cleanups before nodes so LIFO teardown closes nodes first.
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	t.Cleanup(origin.Close)
	broker := startAccFakeRedis(t)
	t.Cleanup(broker.stop)

	nodeA := startHANode(t, origin.URL, broker.addr)
	nodeB := startHANode(t, origin.URL, broker.addr)

	const adminTok = "aegis_adm_test_ha_token_0123456789abcdef"
	postBan := func(node *haNode, ip, reason string) {
		body := bytes.NewBufferString(fmt.Sprintf(`{"scope":"ip","key":%q,"action":"deny","ttl":"10m","reason":%q}`, ip, reason))
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, node.admin.URL+"/api/v1/decisions", body)
		req.Header.Set("Authorization", "Bearer "+adminTok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST decision = (%v, %v)", resp, err)
		}
		_ = resp.Body.Close()
	}
	checkIP := func(node *haNode, ip string) int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, node.pub.URL+"/", nil)
		req.Header.Set("X-Forwarded-For", ip)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("GET public: %v", err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}

	// 2. Verify GET /api/v1/config redacts store.redis secret fields with [REDACTED].
	assertHARedisConfigRedacted(t, nodeA.admin.URL, adminTok)

	// 3. Ban IP on Node A -> Node B enforces 403 after sync.
	postBan(nodeA, "198.51.100.77", "ha-ban")
	waitAccCond(t, 2*time.Second, "nodeB blocks 198.51.100.77", func() bool { return checkIP(nodeB, "198.51.100.77") == http.StatusForbidden })

	// 4. Broker outage flips aegis_store_fallback_active=1 on both nodes, increments store_errors,
	//    keeps cached bans enforced, and accepts a new local ban on nodeA for replay on recovery.
	broker.setOutage(true)
	waitAccCond(t, 2*time.Second, "both nodes fallback active", func() bool {
		mA, mB := scrapeAccMetrics(t, nodeA.admin.URL), scrapeAccMetrics(t, nodeB.admin.URL)
		return strings.Contains(mA, "aegis_store_fallback_active 1") &&
			strings.Contains(mB, "aegis_store_fallback_active 1") &&
			!strings.Contains(mA, "aegis_store_errors_total 0\n")
	})
	if code := checkIP(nodeB, "198.51.100.77"); code != http.StatusForbidden {
		t.Fatalf("nodeB during outage = %d, want 403", code)
	}
	postBan(nodeA, "203.0.113.55", "outage-ban")

	// 5. Broker recovery resets fallback=0, replays outage-ban to Node B, and propagates unban.
	broker.setOutage(false)
	waitAccCond(t, 3*time.Second, "both nodes recover fallback=0", func() bool {
		return strings.Contains(scrapeAccMetrics(t, nodeA.admin.URL), "aegis_store_fallback_active 0") &&
			strings.Contains(scrapeAccMetrics(t, nodeB.admin.URL), "aegis_store_fallback_active 0")
	})
	waitAccCond(t, 2*time.Second, "nodeB receives replayed outage-ban", func() bool { return checkIP(nodeB, "203.0.113.55") == http.StatusForbidden })

	delReq, _ := http.NewRequestWithContext(t.Context(), http.MethodDelete, nodeA.admin.URL+"/api/v1/decisions?scope=ip&key=198.51.100.77", nil)
	delReq.Header.Set("Authorization", "Bearer "+adminTok)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil || delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE decision nodeA = (%v, %v)", delResp, err)
	}
	_ = delResp.Body.Close()
	waitAccCond(t, 2*time.Second, "nodeB unbans 198.51.100.77", func() bool { return checkIP(nodeB, "198.51.100.77") == http.StatusOK })
}
