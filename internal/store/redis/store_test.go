package redis_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/store/redis"
	"github.com/doppelops/aegis/pkg/engine"
)

type fakeRedis struct {
	mu           sync.Mutex
	ln           net.Listener
	addr         string
	password     string
	username     string
	hashes       map[string]map[string]string
	conns        map[net.Conn]struct{}
	scanPageSize int
	loopCursor   bool
	wg           sync.WaitGroup
}

func startFakeRedis(t *testing.T, addr, user, pass string, tlsCfg *tls.Config) *fakeRedis {
	t.Helper()
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	var (
		ln  net.Listener
		err error
	)
	if tlsCfg != nil {
		ln, err = tls.Listen("tcp", addr, tlsCfg)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		t.Fatalf("listen fakeRedis %s: %v", addr, err)
	}
	s := &fakeRedis{
		ln: ln, addr: ln.Addr().String(), username: user, password: pass,
		hashes: make(map[string]map[string]string),
		conns:  make(map[net.Conn]struct{}),
	}
	s.wg.Add(1)
	go s.acceptLoop()
	return s
}

func (s *fakeRedis) stop() {
	s.mu.Lock()
	ln := s.ln
	s.ln = nil
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	s.wg.Wait()
}

func (s *fakeRedis) restart(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", s.addr)
	if err != nil {
		t.Fatalf("restart fakeRedis %s: %v", s.addr, err)
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	s.wg.Add(1)
	go s.acceptLoop()
}

func (s *fakeRedis) acceptLoop() {
	defer s.wg.Done()
	for {
		s.mu.Lock()
		ln := s.ln
		s.mu.Unlock()
		if ln == nil {
			return
		}
		c, err := ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go s.serveConn(c)
	}
}

func (s *fakeRedis) serveConn(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		_ = c.Close()
	}()
	r, w := bufio.NewReader(c), bufio.NewWriter(c)
	authed := s.password == ""
	for {
		args, err := readFakeCmd(r)
		if err != nil || len(args) == 0 {
			return
		}
		reply := s.execCmd(args, &authed)
		_, _ = w.WriteString(reply)
		_ = w.Flush()
	}
}

func (s *fakeRedis) execCmd(args []string, authed *bool) string {
	cmd := strings.ToUpper(args[0])
	if cmd == "AUTH" {
		if s.checkAuth(args) {
			*authed = true
			return "+OK\r\n"
		}
		return "-WRONGPASS invalid credentials\r\n"
	}
	if !*authed {
		return "-NOAUTH authentication required\r\n"
	}
	switch cmd {
	case "PING":
		return "+PONG\r\n"
	case "SELECT":
		return "+OK\r\n"
	case "HSET":
		return s.execHSet(args[1], args[2], args[3])
	case "HDEL":
		return s.execHDel(args[1], args[2:])
	case "HSCAN":
		return s.execHScan(args[1], args[2])
	default:
		return "-ERR unknown command\r\n"
	}
}

func (s *fakeRedis) checkAuth(args []string) bool {
	if len(args) == 2 && s.username == "" {
		return args[1] == s.password
	}
	return len(args) == 3 && args[1] == s.username && args[2] == s.password
}

func (s *fakeRedis) execHSet(key, field, val string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.hashes[key] == nil {
		s.hashes[key] = make(map[string]string)
	}
	s.hashes[key][field] = val
	return ":1\r\n"
}

func (s *fakeRedis) execHDel(key string, fields []string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var removed int
	if h := s.hashes[key]; h != nil {
		for _, f := range fields {
			if _, ok := h[f]; ok {
				delete(h, f)
				removed++
			}
		}
	}
	return fmt.Sprintf(":%d\r\n", removed)
}

func (s *fakeRedis) execHScan(key, curStr string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loopCursor {
		return "*2\r\n$1\r\n1\r\n*0\r\n"
	}
	h := s.hashes[key]
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	start, _ := strconv.Atoi(curStr)
	end := len(keys)
	nextCur := "0"
	if s.scanPageSize > 0 && start+s.scanPageSize < len(keys) {
		end = start + s.scanPageSize
		nextCur = strconv.Itoa(end)
	}
	var b strings.Builder
	chunk := keys[min(start, len(keys)):end]
	fmt.Fprintf(&b, "*2\r\n$%d\r\n%s\r\n*%d\r\n", len(nextCur), nextCur, len(chunk)*2)
	for _, k := range chunk {
		v := h[k]
		fmt.Fprintf(&b, "$%d\r\n%s\r\n$%d\r\n%s\r\n", len(k), k, len(v), v)
	}
	return b.String()
}

func readFakeCmd(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return nil, fmt.Errorf("bad prefix %q", line)
	}
	n, err := strconv.Atoi(line[1:])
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

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	for {
		if cond() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", desc)
		}
		<-tick.C
	}
}

func newTestOpts(addr string) redis.Options {
	return redis.Options{
		Addr:          addr,
		DB:            1,
		Username:      "aegis-user",
		Password:      "super-secret-pass",
		KeyPrefix:     "aegis_test",
		DialTimeout:   time.Second,
		IOTimeout:     time.Second,
		SyncInterval:  40 * time.Millisecond,
		ReconnectBase: 25 * time.Millisecond,
		ReconnectMax:  60 * time.Millisecond,
	}
}

func TestRedisHAReplicationAndGracefulFallback(t *testing.T) {
	broker := startFakeRedis(t, "", "aegis-user", "super-secret-pass", nil)
	broker.scanPageSize = 1 // exercise multi-page HSCAN
	defer broker.stop()

	badOpts := newTestOpts(broker.addr)
	badOpts.Password = "wrong-secret-xyz"
	if _, err := redis.Open(context.Background(), badOpts); err == nil || strings.Contains(err.Error(), "wrong-secret-xyz") {
		t.Fatalf("bad auth err = %v, want non-nil redacted error", err)
	}

	nodeA, err := redis.Open(context.Background(), newTestOpts(broker.addr))
	if err != nil {
		t.Fatalf("Open nodeA: %v", err)
	}
	defer func() { _ = nodeA.Close() }()

	nodeB, err := redis.Open(context.Background(), newTestOpts(broker.addr))
	if err != nil {
		t.Fatalf("Open nodeB: %v", err)
	}
	defer func() { _ = nodeB.Close() }()

	verifyReplicaSync(t, nodeA, nodeB)
	verifyOutageFallbackAndRecovery(t, broker, nodeA, nodeB)
}

func verifyReplicaSync(t *testing.T, nodeA, nodeB *redis.Store) {
	t.Helper()
	ban := engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "198.51.100.42", Action: engine.ActionDeny,
		Reason: "manual-ban", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := nodeA.PutDecision(context.Background(), ban); err != nil {
		t.Fatalf("PutDecision nodeA: %v", err)
	}
	waitUntil(t, 2*time.Second, "nodeB syncs put", func() bool {
		d, ok, _ := nodeB.GetDecision(context.Background(), engine.ScopeIP, "198.51.100.42")
		return ok && d.Reason == "manual-ban"
	})
	if err := nodeA.DeleteDecision(context.Background(), engine.ScopeIP, "198.51.100.42"); err != nil {
		t.Fatalf("DeleteDecision nodeA: %v", err)
	}
	waitUntil(t, 2*time.Second, "nodeB syncs delete", func() bool {
		_, ok, _ := nodeB.GetDecision(context.Background(), engine.ScopeIP, "198.51.100.42")
		return !ok
	})
}

func verifyOutageFallbackAndRecovery(t *testing.T, broker *fakeRedis, nodeA, nodeB *redis.Store) {
	t.Helper()
	broker.stop()
	fallbackBan := engine.StoredDecision{
		Scope: engine.ScopeASN, Key: "AS64512", Action: engine.ActionDeny,
		Reason: "during-outage", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := nodeA.PutDecision(context.Background(), fallbackBan); err != nil {
		t.Fatalf("PutDecision during outage must fail-open to local mirror: %v", err)
	}
	if _, ok, _ := nodeA.GetDecision(context.Background(), engine.ScopeASN, "64512"); !ok {
		t.Fatal("nodeA local mirror missing decision written during fallback")
	}
	waitUntil(t, 2*time.Second, "nodeA fallback active", nodeA.FallbackActive)

	broker.restart(t)
	waitUntil(t, 3*time.Second, "nodeA recovers from fallback", func() bool { return !nodeA.FallbackActive() })
	waitUntil(t, 3*time.Second, "nodeB syncs recovered ban", func() bool {
		d, ok, _ := nodeB.GetDecision(context.Background(), engine.ScopeASN, "64512")
		return ok && d.Reason == "during-outage"
	})
}

func TestRedisTruncatedScanDoesNotPruneLocalBans(t *testing.T) {
	broker := startFakeRedis(t, "", "", "", nil)
	defer broker.stop()

	errCh := make(chan error, 8)
	st, err := redis.Open(context.Background(), redis.Options{
		Addr:         broker.addr,
		SyncInterval: 30 * time.Millisecond,
		OnError:      func(e error) { select { case errCh <- e: default: } },
	})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = st.Close() }()

	ban := engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "203.0.113.9", Action: engine.ActionDeny,
		Reason: "keep-me", ExpiresAt: time.Now().Add(time.Hour),
	}
	if err := st.PutDecision(context.Background(), ban); err != nil {
		t.Fatalf("PutDecision: %v", err)
	}

	broker.mu.Lock()
	broker.loopCursor = true
	broker.mu.Unlock()

	select {
	case err := <-errCh:
		if err == nil {
			t.Fatal("expected non-nil truncation error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected truncation error callback")
	}
	if _, ok, _ := st.GetDecision(context.Background(), engine.ScopeIP, "203.0.113.9"); !ok {
		t.Fatal("truncated HSCAN wrongly pruned active local ban")
	}
}

func TestRedisTLSDefaultsAndMinVersionRejection(t *testing.T) {
	srvTLS, cliTLS := selfSignedTLS(t)
	broker := startFakeRedis(t, "", "", "", srvTLS)
	defer broker.stop()

	// Reject TLS < 1.2 explicitly.
	badTLS := cliTLS.Clone()
	badTLS.MinVersion = tls.VersionTLS11
	if _, err := redis.Open(context.Background(), redis.Options{Addr: broker.addr, TLSConfig: badTLS}); err == nil {
		t.Fatal("expected TLS 1.1 rejection")
	}

	// Empty ServerName + MinVersion 0 defaults cleanly to host from Addr and TLS 1.3.
	autoTLS := &tls.Config{RootCAs: cliTLS.RootCAs}
	st, err := redis.Open(context.Background(), redis.Options{
		Addr:        broker.addr,
		TLSConfig:   autoTLS,
		DialTimeout: time.Second,
		IOTimeout:   time.Second,
	})
	if err != nil {
		t.Fatalf("Open over TLS with auto ServerName/TLS1.3: %v", err)
	}
	defer func() { _ = st.Close() }()
}

func selfSignedTLS(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		}, &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
}
