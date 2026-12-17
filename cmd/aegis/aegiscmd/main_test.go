package aegiscmd

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/doppelops/aegis/internal/challenge"
	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/store/bbolt"
	"github.com/doppelops/aegis/internal/telemetry"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubNonLoopbackListener struct {
	closed atomic.Bool
}

func (l *stubNonLoopbackListener) Accept() (net.Conn, error) { return nil, net.ErrClosed }
func (l *stubNonLoopbackListener) Close() error              { l.closed.Store(true); return nil }
func (l *stubNonLoopbackListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP("192.168.1.50"), Port: 9090}
}

func TestRunRejectsNonLoopbackAdminListen(t *testing.T) {
	err := run(context.Background(), nil, cliConfig{
		listen:          "127.0.0.1:0",
		adminListen:     "0.0.0.0:9090",
		upstream:        "http://127.0.0.1:3000",
		shutdownTimeout: time.Second,
		logFormat:       "json",
	}, runHooks{logOut: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("got err = %v, want loopback rejection", err)
	}
}

func TestParseFlags(t *testing.T) {
	noEnv := func(string) string { return "" }
	withEnv := func(k string) string {
		if k == "AEGIS_CONFIG" {
			return "/etc/aegis/aegis.yaml"
		}
		return ""
	}
	tests := []struct {
		name    string
		args    []string
		getenv  func(string) string
		wantErr string
		wantCfg string
	}{
		{name: "empty --config fails", args: []string{"--config="}, getenv: noEnv, wantErr: "--config must not be empty"},
		{name: "empty --config overrides AEGIS_CONFIG and fails", args: []string{"--config="}, getenv: withEnv, wantErr: "--config must not be empty"},
		{name: "positional config path fails", args: []string{"aegis.yaml"}, getenv: noEnv, wantErr: "unexpected positional arguments"},
		{name: "positional subcommand before --config fails", args: []string{"run", "--config", "aegis.yaml"}, getenv: noEnv, wantErr: "unexpected positional arguments"},
		{name: "AEGIS_CONFIG populates configPath", args: nil, getenv: withEnv, wantCfg: "/etc/aegis/aegis.yaml"},
		{name: "--config sets configPath", args: []string{"--config", "/tmp/a.yaml"}, getenv: noEnv, wantCfg: "/tmp/a.yaml"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := parseFlags(tc.args, tc.getenv, io.Discard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("got err = %v, want substring %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || cfg.configPath != tc.wantCfg {
				t.Fatalf("parseFlags = (%q, %v), want (%q, nil)", cfg.configPath, err, tc.wantCfg)
			}
		})
	}
}

func TestParseFlagsEnvCombinedWithExplicitFlag(t *testing.T) {
	withEnv := func(k string) string {
		if k == "AEGIS_CONFIG" {
			return "/etc/aegis/aegis.yaml"
		}
		return ""
	}
	cfg, err := parseFlags([]string{"--listen", "127.0.0.1:8081"}, withEnv, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags: %v", err)
	}
	if _, err := resolveConfig(cfg); err == nil || !strings.Contains(err.Error(), "cannot combine --config/AEGIS_CONFIG") {
		t.Fatalf("resolveConfig err = %v, want conflict error", err)
	}
}

func TestRunRejectsConfigCombinedWithExplicitFlags(t *testing.T) {
	err := run(context.Background(), nil, cliConfig{
		configPath:    filepath.Join(t.TempDir(), "aegis.yaml"),
		explicitFlags: []string{"listen", "upstream"},
	}, runHooks{logOut: io.Discard})
	if err == nil || !strings.Contains(err.Error(), "cannot combine --config/AEGIS_CONFIG") {
		t.Fatalf("got err = %v, want explicit-flag conflict error", err)
	}
}

func TestRunPropagatesProxyTimeoutsFromYAML(t *testing.T) {
	release := make(chan struct{})
	slowOrigin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer func() {
		close(release)
		slowOrigin.Close()
	}()

	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	yamlBody := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy:
    dial_timeout: "1s"
    response_header_timeout: "25ms"
    routes:
      - name: slow
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
`, slowOrigin.URL)
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh := make(chan [2]string, 1)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut:   io.Discard,
			onListen: func(proxyAddr, adminAddr string) { addrsCh <- [2]string{proxyAddr, adminAddr} },
		})
	}()

	var addrs [2]string
	select {
	case addrs = <-addrsCh:
	case err := <-doneCh:
		t.Fatalf("run exited before listening: %v", err)
	}
	// Bound client timeout below proxy's 30s default so ignoring YAML response_header_timeout fails.
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + addrs[0] + "/slow")
	if err != nil {
		t.Fatalf("GET /slow failed (YAML response_header_timeout likely ignored): %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want 504 Gateway Timeout", resp.StatusCode)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown error: %v", err)
	}
}

func TestRunClosesListenerWhenLocalhostResolvesNonLoopback(t *testing.T) {
	ln := &stubNonLoopbackListener{}
	err := run(context.Background(), nil, cliConfig{
		listen:          "127.0.0.1:0",
		adminListen:     "localhost:9090",
		upstream:        "http://127.0.0.1:3000",
		shutdownTimeout: time.Second,
		logFormat:       "json",
	}, runHooks{
		logOut: io.Discard,
		listen: func(_, _ string) (net.Listener, error) { return ln, nil },
	})
	if err == nil {
		t.Fatal("expected error when localhost resolves to non-loopback IP")
	}
	if !ln.closed.Load() {
		t.Fatal("expected non-loopback listener to be closed immediately")
	}
}

func TestRunProxiesTrafficAndFlipsReadyzDuringDrain(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "origin-ok")
	}))
	defer origin.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var stopped atomic.Bool
	addrsCh := make(chan [2]string, 1)
	drainingCh := make(chan time.Duration, 1)
	releaseDrain := make(chan struct{})
	doneCh := make(chan error, 1)

	go func() {
		doneCh <- run(ctx, func() { stopped.Store(true) }, cliConfig{
			listen:          "127.0.0.1:0",
			adminListen:     "127.0.0.1:0",
			upstream:        origin.URL,
			drainDelay:      2 * time.Second,
			shutdownTimeout: 5 * time.Second,
			logFormat:       "json",
		}, runHooks{
			logOut:   io.Discard,
			onListen: func(proxyAddr, adminAddr string) { addrsCh <- [2]string{proxyAddr, adminAddr} },
			waitDrain: func(d time.Duration) {
				drainingCh <- d
				<-releaseDrain
			},
		})
	}()

	var addrs [2]string
	select {
	case addrs = <-addrsCh:
	case err := <-doneCh:
		t.Fatalf("run exited before listening: %v", err)
	}
	proxyAddr, adminAddr := addrs[0], addrs[1]
	if body := assertGET(t, "http://"+proxyAddr+"/test", http.StatusOK); body != "origin-ok" {
		t.Fatalf("proxy body = %q, want %q", body, "origin-ok")
	}
	assertGET(t, "http://"+adminAddr+"/healthz", http.StatusOK)
	assertGET(t, "http://"+adminAddr+"/readyz", http.StatusOK)

	cancel()
	if got := <-drainingCh; got != 2*time.Second {
		t.Fatalf("drain delay = %v, want 2s", got)
	}
	if !stopped.Load() {
		t.Fatal("expected signal stop() to be called immediately on first shutdown signal")
	}
	assertGET(t, "http://"+adminAddr+"/readyz", http.StatusServiceUnavailable)
	assertGET(t, "http://"+adminAddr+"/healthz", http.StatusOK)

	close(releaseDrain)
	if err := <-doneCh; err != nil {
		t.Fatalf("run returned error on graceful shutdown: %v", err)
	}
}

func TestRunLoadsFromYAMLConfigFile(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "yaml-origin-ok")
	}))
	defer origin.Close()

	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	yamlBody := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy:
    routes:
      - name: default
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
`, origin.URL)
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh := make(chan [2]string, 1)
	doneCh := make(chan error, 1)

	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut:   io.Discard,
			onListen: func(proxyAddr, adminAddr string) { addrsCh <- [2]string{proxyAddr, adminAddr} },
		})
	}()

	var addrs [2]string
	select {
	case addrs = <-addrsCh:
	case err := <-doneCh:
		t.Fatalf("run exited before listening: %v", err)
	}
	if body := assertGET(t, "http://"+addrs[0]+"/from-yaml", http.StatusOK); body != "yaml-origin-ok" {
		t.Fatalf("proxy body = %q, want %q", body, "yaml-origin-ok")
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown error: %v", err)
	}
}

func TestRunKeygenEdges(t *testing.T) {
	if err := runKeygen([]string{"--out="}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "--out must not be empty") {
		t.Fatalf("empty --out err = %v, want rejection", err)
	}
	if err := runKeygen([]string{"extra"}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "unexpected positional arguments") {
		t.Fatalf("positional arg err = %v, want rejection", err)
	}
	var out bytes.Buffer
	if err := runKeygen(nil, &out, io.Discard); err != nil {
		t.Fatalf("keygen stdout failed: %v", err)
	}
	if !strings.Contains(out.String(), `"alg": "HS256"`) {
		t.Fatalf("keygen stdout missing HS256: %s", out.String())
	}
	tokPath := filepath.Join(t.TempDir(), "admin.token")
	if err := runKeygen([]string{"--admin-token", "--out", tokPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen --admin-token --out failed: %v", err)
	}
	info, err := os.Stat(tokPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("admin token file stat = (%v, %v), want 0600", info, err)
	}
}

func TestRunKeygenIfMissingRejectsFlagCombinations(t *testing.T) {
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")
	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{"without --out", []string{"--if-missing"}, "--if-missing requires --out"},
		{"with --force", []string{"--if-missing", "--force", "--out", keysPath}, "cannot be combined with --force"},
		{"with --mtls", []string{"--mtls", "--if-missing", "--out-dir", dir}, "cannot be combined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := runKeygen(tc.args, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("runKeygen(%v) = %v, want substring %q", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestRunKeygenIfMissing(t *testing.T) {
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")

	// First run creates 0600 keyset.
	if err := runKeygen([]string{"--if-missing", "--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("first keygen --if-missing: %v", err)
	}
	info, err := os.Stat(keysPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("keysPath stat = (%v, %v), want 0600", info, err)
	}
	firstBytes, err := os.ReadFile(keysPath) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("read first keys: %v", err)
	}

	// Second run skips cleanly and preserves existing keys.
	if err := runKeygen([]string{"--if-missing", "--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("second keygen --if-missing: %v", err)
	}
	secondBytes, err := os.ReadFile(keysPath) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("read second keys: %v", err)
	}
	if !bytes.Equal(firstBytes, secondBytes) {
		t.Fatal("second keygen --if-missing overwrote existing keys")
	}

	// Non-regular existing path (directory or symlink) must still fail closed.
	if err := runKeygen([]string{"--if-missing", "--out", dir}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("keygen --if-missing on dir = %v, want non-regular error", err)
	}
	linkPath := filepath.Join(dir, "keys.link")
	if err := os.Symlink(keysPath, linkPath); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if err := runKeygen([]string{"--if-missing", "--out", linkPath}, io.Discard, io.Discard); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("keygen --if-missing on symlink = %v, want non-regular error", err)
	}
}

func TestRunReloadInCLIModeIsNoop(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer origin.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addrsCh := make(chan [2]string, 1)
	reloadCh := make(chan struct{}, 1)
	reloadedCh := make(chan struct{}, 1)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{
			listen:          "127.0.0.1:0",
			adminListen:     "127.0.0.1:0",
			upstream:        origin.URL,
			shutdownTimeout: time.Second,
			logFormat:       "json",
		}, runHooks{
			logOut:   io.Discard,
			onListen: func(p, a string) { addrsCh <- [2]string{p, a} },
			reloadCh: reloadCh,
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()

	addrs := <-addrsCh
	reloadCh <- struct{}{}
	<-reloadedCh
	if body := assertGET(t, "http://"+addrs[1]+"/metrics", http.StatusOK); !strings.Contains(body, "aegis_config_reload_errors_total 0") {
		t.Fatalf("CLI-mode SIGHUP should not increment reload error metric:\n%s", body)
	} else if !strings.Contains(body, "aegis_events_dropped_total 0") || !strings.Contains(body, "aegis_nonce_cache_full_total 0") {
		t.Fatalf("binary must expose event-bus and nonce-cache saturation metrics:\n%s", body)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown error: %v", err)
	}
}

func TestHandleReloadUpdatesEngineModeAndBaselineDiff(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeYAML := func(listen, enforcement string) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: %q\n  admin_listen: \"127.0.0.1:0\"\n  enforcement: %q\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\n", listen, enforcement)
		mustWriteFile(t, cfgPath, body)
	}
	writeYAML("127.0.0.1:0", "enforce")
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load initial config: %v", err)
	}
	var logBuf bytes.Buffer
	logger := telemetry.NewLogger("json", &logBuf)
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, logger, nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	rt.configPath = cfgPath
	eng := rt.eng

	if got := eng.Evaluate(context.Background(), engine.RequestMeta{}).Mode; got != engine.ModeEnforce {
		t.Fatalf("initial engine mode = %q, want enforce", got)
	}

	writeYAML("127.0.0.1:19999", "shadow")
	rt.handleReload()
	if got := eng.Evaluate(context.Background(), engine.RequestMeta{}).Mode; got != engine.ModeShadow {
		t.Fatalf("reloaded engine mode = %q, want shadow", got)
	}
	if !strings.Contains(logBuf.String(), "config reload ignored restart-only fields") {
		t.Fatalf("first reload missing restart-only warning:\n%s", logBuf.String())
	}

	// Second reload with unchanged restart-only drift must still warn against bootCfg.
	logBuf.Reset()
	rt.handleReload()
	if !strings.Contains(logBuf.String(), "config reload ignored restart-only fields") {
		t.Fatalf("second reload lost restart-only warning against bootCfg:\n%s", logBuf.String())
	}

	// Invalid reload must preserve shadow mode and increment error counter.
	if err := os.WriteFile(cfgPath, []byte("version: 1\nbad_key: true\n"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	rt.handleReload()
	if got := eng.Evaluate(context.Background(), engine.RequestMeta{}).Mode; got != engine.ModeShadow {
		t.Fatalf("failed reload mutated engine mode to %q", got)
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1:\n%s", rec.Body.String())
	}
}

func TestHandleReloadInlineFeedSwapAndFailure(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeCfg := func(cidr string) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nfeeds:\n  - name: local-block\n    type: inline\n    kind: blocklist\n    cidrs: [%q]\n", cidr)
		mustWriteFile(t, cfgPath, body)
	}
	writeCfg("203.0.113.0/24")
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	rt.configPath = cfgPath
	eng := rt.eng

	// Broad prefix reload fails closed and preserves active blocklist.
	writeCfg("0.0.0.0/0")
	rt.handleReload()
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.5")}); dec.Action != engine.ActionDeny {
		t.Fatalf("after failed feed reload, old IP action = %q, want deny", dec.Action)
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1:\n%s", rec.Body.String())
	}

	// Valid inline feed reload swaps atomically.
	writeCfg("198.51.100.0/24")
	rt.handleReload()
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.5")}); dec.Action != engine.ActionAllow {
		t.Fatalf("after valid feed reload, old IP action = %q, want allow", dec.Action)
	}
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5")}); dec.Action != engine.ActionDeny {
		t.Fatalf("after valid feed reload, new IP action = %q, want deny", dec.Action)
	}
}

func TestHandleReloadFileFeedSwapAndFailure(t *testing.T) {
	dir := t.TempDir()
	feedPath := filepath.Join(dir, "block.txt")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	writeFile := func(path, body string) {
		mustWriteFile(t, path, body)
	}
	writeFile(feedPath, "# initial blocklist\n203.0.113.0/24\n")
	writeFile(cfgPath, fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nfeeds:\n  - name: file-block\n    type: file\n    kind: blocklist\n    path: %q\n", feedPath))

	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	rt.configPath = cfgPath
	eng := rt.eng

	// Corrupt file feed reload fails closed, increments reload error metric, and keeps previous snapshot.
	writeFile(feedPath, "0.0.0.0/0\n")
	rt.handleReload()
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.5")}); dec.Action != engine.ActionDeny {
		t.Fatalf("after corrupt file reload, old IP action = %q, want deny", dec.Action)
	}
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1:\n%s", rec.Body.String())
	}

	// Valid updated file feed swaps atomically.
	writeFile(feedPath, "198.51.100.0/24 ; rotated\n")
	rt.handleReload()
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("203.0.113.5")}); dec.Action != engine.ActionAllow {
		t.Fatalf("after valid file reload, old IP action = %q, want allow", dec.Action)
	}
	if dec := eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("198.51.100.5")}); dec.Action != engine.ActionDeny {
		t.Fatalf("after valid file reload, new IP action = %q, want deny", dec.Action)
	}
}

func TestPolicyStartupAndReload(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeCfg := func(cel string) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: web\n        upstream: \"http://127.0.0.1:3000\"\n        profile: web\npolicies:\n  profiles:\n    web:\n      rules:\n        - id: r1\n          cel: %q\n          action: deny\n", cel)
		mustWriteFile(t, cfgPath, body)
	}
	writeCfg(`req.path == `)
	if err := run(context.Background(), nil, cliConfig{configPath: cfgPath}, runHooks{logOut: io.Discard}); err == nil || !strings.Contains(err.Error(), `rule "r1"`) {
		t.Fatalf("run with invalid CEL err = %v, want startup failure naming rule", err)
	}

	writeCfg(`req.path.startsWith("/admin")`)
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close() }()
	rt.configPath = cfgPath
	admin := engine.RequestMeta{Profile: "web", Path: "/admin/x"}
	assertAction := func(meta engine.RequestMeta, want engine.Action) {
		t.Helper()
		if got := rt.eng.Evaluate(context.Background(), meta).Action; got != want {
			t.Fatalf("Evaluate(%s) action = %q, want %q", meta.Path, got, want)
		}
	}
	assertAction(admin, engine.ActionDeny)

	// Non-bool CEL is rejected atomically: previous rules stay active and the error metric increments.
	writeCfg(`req.path`)
	rt.handleReload()
	assertAction(admin, engine.ActionDeny)
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1:\n%s", rec.Body.String())
	}

	writeCfg(`req.path.startsWith("/private")`)
	rt.handleReload()
	assertAction(admin, engine.ActionAllow)
	assertAction(engine.RequestMeta{Profile: "web", Path: "/private"}, engine.ActionDeny)
}

func mustWriteFile(t *testing.T, path, body string) {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatalf("open root %s: %v", path, err)
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile(filepath.Base(path), []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestHandleReloadSigningKeysAndWeakBinding(t *testing.T) {
	dir := t.TempDir()
	keysPath := filepath.Join(dir, "keys.json")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	if err := runKeygen([]string{"--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen: %v", err)
	}
	writeCfg := func(reqStrong bool, bindField string) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nchallenge:\n  token:\n    signing_keys_file: %q\n    require_strong_binding: %t\n    bind_fields: [%q]\n", keysPath, reqStrong, bindField)
		mustWriteFile(t, cfgPath, body)
	}

	writeCfg(true, "ua")
	if err := run(context.Background(), nil, cliConfig{configPath: cfgPath}, runHooks{logOut: io.Discard}); err == nil || !strings.Contains(err.Error(), "require_strong_binding") {
		t.Fatalf("run with weak binding + require_strong_binding = %v, want rejection", err)
	}

	writeCfg(false, "ua")
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	var logBuf bytes.Buffer
	logger := telemetry.NewLogger("json", &logBuf)
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, logger, nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close() }()
	rt.configPath = cfgPath
	if !strings.Contains(logBuf.String(), "pass-token binding is header-only") {
		t.Fatalf("expected weak binding WARN log:\n%s", logBuf.String())
	}
	tok, err := rt.tokenCodec.Issue(engine.TokenClaims{ExpiresAt: time.Now().Add(time.Hour)}, "b")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	// Corrupt keys.json reload keeps previous active keys.
	mustWriteFile(t, keysPath, "{corrupt")
	rt.handleReload()
	assertTokenStatus(t, rt.tokenCodec, tok, "b", engine.TokenValid)

	// Reload turning on restart-only server.tls.enabled MUST NOT bypass require_strong_binding on plaintext boot.
	if err := runKeygen([]string{"--force", "--out", keysPath}, io.Discard, io.Discard); err != nil {
		t.Fatalf("keygen rotate: %v", err)
	}
	mustWriteFile(t, cfgPath, fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  tls:\n    enabled: true\n    cert_file: %q\n    key_file: %q\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nchallenge:\n  token:\n    signing_keys_file: %q\n    require_strong_binding: true\n    bind_fields: [\"ja4\", \"ua\"]\n", keysPath, keysPath, keysPath))
	logBuf.Reset()
	rt.handleReload()
	if !strings.Contains(logBuf.String(), "require_strong_binding") {
		t.Fatalf("expected TLS-flip reload to fail specifically on require_strong_binding:\n%s", logBuf.String())
	}
	assertTokenStatus(t, rt.tokenCodec, tok, "b", engine.TokenValid)

	writeCfg(true, "ip_prefix")
	rt.handleReload()
	assertTokenStatus(t, rt.tokenCodec, tok, "b", engine.TokenInvalidMAC)
	assertAdminMetrics(t, metrics, "aegis_token_binding_weak 0", "aegis_config_reload_errors_total 2")
}

func assertAdminMetrics(t *testing.T, metrics *telemetry.Metrics, wants ...string) {
	t.Helper()
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	for _, want := range wants {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("metrics missing %q:\n%s", want, rec.Body.String())
		}
	}
}

func assertTokenStatus(t *testing.T, codec *challenge.HS256Codec, tok, bind string, want engine.VerifyStatus) {
	t.Helper()
	if _, st, err := codec.Verify(tok, bind); err != nil || st != want {
		t.Fatalf("Verify = (%q, %v), want %q", st, err, want)
	}
}

func TestOpenStateStoreBBoltAndErrorMetric(t *testing.T) {
	metrics := telemetry.NewMetrics()
	st, err := openStateStore(t.Context(), config.StoreConfig{Backend: "bbolt", Path: filepath.Join(t.TempDir(), "aegis.db")}, metrics, telemetry.NewLogger("json", io.Discard))
	if err != nil {
		t.Fatalf("openStateStore bbolt: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = st.PutDecision(context.Background(), engine.StoredDecision{Scope: engine.ScopeIP, Key: "203.0.113.1", Action: engine.ActionDeny})
	rec := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(rec.Body.String(), "aegis_store_errors_total 1") {
		t.Fatalf("expected aegis_store_errors_total 1:\n%s", rec.Body.String())
	}
}

func TestBuildProxyBBoltRestartAndManualDenyOverridesSafelist(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "aegis.db")
	st, err := bbolt.Open(dbPath, engine.SystemClock{}, nil)
	if err != nil {
		t.Fatalf("seed bbolt.Open: %v", err)
	}
	if err := st.PutDecision(context.Background(), engine.StoredDecision{
		Scope: engine.ScopeIP, Key: "203.0.113.55", Action: engine.ActionDeny, Reason: "manual-ban",
	}); err != nil {
		t.Fatalf("seed PutDecision: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("seed Close: %v", err)
	}

	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer origin.Close()

	cfgPath := filepath.Join(dir, "aegis.yaml")
	yamlBody := fmt.Sprintf(`version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  proxy:
    routes:
      - name: default
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
identity:
  trusted_proxies: ["127.0.0.1/32"]
store:
  backend: "bbolt"
  path: %q
feeds:
  - name: safe
    type: inline
    kind: safelist
    cidrs: ["203.0.113.0/24"]
`, origin.URL, dbPath)
	if err := os.WriteFile(cfgPath, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	rt, err := buildProxy(t.Context(), bootCfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()

	srv := httptest.NewServer(rt.proxyHandler)
	defer srv.Close()
	assertXFFStatus(t, srv, "203.0.113.55", http.StatusForbidden)
	assertXFFStatus(t, srv, "203.0.113.56", http.StatusOK)
}

func assertXFFStatus(t *testing.T, srv *httptest.Server, ip string, want int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/ok", nil)
	req.Header.Set("X-Forwarded-For", ip)
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET (%s): %v", ip, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET (%s) status = %d, want %d", ip, resp.StatusCode, want)
	}
}

func TestRunAdminTokenStartupFailAndReloadRotation(t *testing.T) {
	dir := t.TempDir()
	// 1. Unset token_env fails startup closed.
	missingCfg := filepath.Join(dir, "missing.yaml")
	mustWriteFile(t, missingCfg, "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  admin:\n    writable: true\n    token_env: \"AEGIS_UNSET_ADMIN_TOK\"\n  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\n")
	if err := run(context.Background(), nil, cliConfig{configPath: missingCfg}, runHooks{logOut: io.Discard}); err == nil {
		t.Fatal("expected run to fail closed when server.admin.token_env is unset")
	}

	// 2. Live token_file rotation A -> B and fail-closed reload on empty token_file.
	const tokA = "aegis_adm_11111111111111111111111111111111"
	const tokB = "aegis_adm_22222222222222222222222222222222"
	tokPath := filepath.Join(dir, "tokens.txt")
	mustWriteFile(t, tokPath, tokA+"\n")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, cfgPath, fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  admin:\n    writable: true\n    token_file: %q\n  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\n", tokPath))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reloadCh, reloaded := make(chan struct{}, 1), make(chan struct{}, 1)
	readyCh := make(chan string, 1)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, reloadCh: reloadCh,
			onListen: func(_, adminAddr string) { readyCh <- adminAddr },
			onReload: func() { reloaded <- struct{}{} },
		})
	}()
	adminAddr := <-readyCh
	assertAdminBearer(t, adminAddr, tokA, http.StatusOK)

	mustWriteFile(t, tokPath, tokB+"\n")
	reloadCh <- struct{}{}
	<-reloaded
	assertAdminBearer(t, adminAddr, tokA, http.StatusUnauthorized)
	assertAdminBearer(t, adminAddr, tokB, http.StatusOK)

	mustWriteFile(t, tokPath, "")
	reloadCh <- struct{}{}
	<-reloaded
	assertAdminBearer(t, adminAddr, tokB, http.StatusOK)
	if metricsBody := assertGET(t, "http://"+adminAddr+"/metrics", http.StatusOK); !strings.Contains(metricsBody, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected reload error metric = 1:\n%s", metricsBody)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown err: %v", err)
	}
}

func assertAdminBearer(t *testing.T, adminAddr, tok string, want int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+adminAddr+"/api/v1/status", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET /api/v1/status: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("GET /api/v1/status status = %d, want %d", resp.StatusCode, want)
	}
}

func TestBuildProxyForwardAuthAndReload(t *testing.T) {
	// Standalone forward-auth mode requires zero proxy routes.
	faCfg, err := config.Decode(strings.NewReader("version: 1\nserver:\n  mode: forward-auth\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\n"))
	if err != nil {
		t.Fatalf("decode forward-auth: %v", err)
	}
	rtFA, err := buildProxy(t.Context(), faCfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy forward-auth: %v", err)
	}
	defer func() { _ = rtFA.idExt.Close(); _ = rtFA.stateStore.Close() }()
	faSrv := httptest.NewServer(rtFA.publicHandler)
	defer faSrv.Close()
	assertFAStatus(t, faSrv, "/_aegis/auth", "/app", "", http.StatusOK, "")
	assertGET(t, faSrv.URL+"/other", http.StatusNotFound)

	// Reload: server.mode change is rejected fail-closed; auth_path reloads atomically.
	modeChangeCfg := faCfg
	modeChangeCfg.Server.Mode = "proxy"
	if err := rtFA.applyReload(modeChangeCfg); err == nil {
		t.Fatal("expected server.mode change on reload to be rejected")
	}
	pathReloadCfg := faCfg
	pathReloadCfg.Server.ForwardAuth.AuthPath = "/_aegis/v2/auth"
	if err := rtFA.applyReload(pathReloadCfg); err != nil {
		t.Fatalf("applyReload auth_path: %v", err)
	}
	assertFAStatus(t, faSrv, "/_aegis/v2/auth", "/app", "", http.StatusOK, "")
}

func TestBuildProxyBothMode(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("proxied"))
	}))
	defer origin.Close()

	// "both" mode serves forward-auth on auth_path and proxies all other paths.
	bothYAML := fmt.Sprintf("version: 1\nserver:\n  mode: both\n  proxy:\n    routes:\n      - name: default\n        upstream: %q\nidentity:\n  trusted_proxies: [\"127.0.0.1/32\"]\nfeeds:\n  - name: block\n    type: inline\n    kind: blocklist\n    cidrs: [\"198.51.100.0/24\"]\n", origin.URL)
	bothCfg, err := config.Decode(strings.NewReader(bothYAML))
	if err != nil {
		t.Fatalf("decode both: %v", err)
	}
	rtBoth, err := buildProxy(t.Context(), bothCfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy both: %v", err)
	}
	defer func() { _ = rtBoth.idExt.Close(); _ = rtBoth.stateStore.Close() }()
	bothSrv := httptest.NewServer(rtBoth.publicHandler)
	defer bothSrv.Close()
	if got := assertGET(t, bothSrv.URL+"/hello", http.StatusOK); got != "proxied" {
		t.Fatalf("both mode proxy body = %q, want proxied", got)
	}
	assertFAStatus(t, bothSrv, "/_aegis/auth", "/app", "198.51.100.9", http.StatusForbidden, "deny")
}

func assertFAStatus(t *testing.T, srv *httptest.Server, authPath, uri, xff string, want int, wantAction string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, srv.URL+authPath, nil)
	req.Header.Set("X-Forwarded-Host", "app.example.com")
	req.Header.Set("X-Forwarded-Method", http.MethodGet)
	req.Header.Set("X-Forwarded-Uri", uri)
	if xff != "" {
		req.Header.Set("X-Forwarded-For", xff)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", authPath, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want || (wantAction != "" && resp.Header.Get("X-Aegis-Action") != wantAction) {
		t.Fatalf("GET %s = (%d, %q), want (%d, %q)", authPath, resp.StatusCode, resp.Header.Get("X-Aegis-Action"), want, wantAction)
	}
}

func TestWaitDrainWithSynctest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		waitDrain(nil, 3*time.Second)
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("waitDrain elapsed = %v, want 3s", elapsed)
		}
	})
}

func TestRunConfigValidateRejectsPlaintextTLSFlip(t *testing.T) {
	dir := t.TempDir()
	const tok = "aegis_adm_33333333333333333333333333333333"
	tokPath := filepath.Join(dir, "tokens.txt")
	mustWriteFile(t, tokPath, tok+"\n")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, cfgPath, fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  admin:\n    writable: false\n    token_file: %q\n  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\n", tokPath))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh := make(chan string, 1)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut:   io.Discard,
			onListen: func(_, adminAddr string) { readyCh <- adminAddr },
		})
	}()

	var adminAddr string
	select {
	case adminAddr = <-readyCh:
	case err := <-doneCh:
		t.Fatalf("run exited before listening: %v", err)
	}

	// Plaintext boot + candidate enabling restart-only TLS with ja4-only strong binding must fail dry-run validation.
	candidate := `version: 1
server:
  listen: "127.0.0.1:0"
  admin_listen: "127.0.0.1:0"
  tls:
    enabled: true
    cert_file: "/nonexistent/cert.pem"
    key_file: "/nonexistent/key.pem"
  proxy:
    routes:
      - name: d
        upstream: "http://127.0.0.1:3000"
challenge:
  token:
    signing_keys_file: "/nonexistent/keys.json"
    require_strong_binding: true
    bind_fields: ["ja4", "ua"]
`
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+adminAddr+"/api/v1/config/validate", strings.NewReader(candidate))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/yaml")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST /api/v1/config/validate: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(body), "require_strong_binding") {
		t.Fatalf("status=%d body=%s, want 400 containing require_strong_binding", resp.StatusCode, string(body))
	}

	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown err: %v", err)
	}
}

func assertGET(t *testing.T, url string, wantStatus int) string {
	t.Helper()
	resp, err := http.Get(url) //nolint:gosec // test-controlled loopback URL
	if err != nil {
		t.Fatalf("GET %s failed: %v", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != wantStatus {
		t.Fatalf("GET %s status = %d, want %d", url, resp.StatusCode, wantStatus)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body %s: %v", url, err)
	}
	return string(body)
}

func TestHandleReloadBehaviorBuckets(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeCfg := func(enabled bool, limit int) {
		body := fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  proxy:\n    routes:\n      - name: default\n        upstream: \"http://127.0.0.1:3000\"\nbehavior:\n  enabled: %t\n  buckets:\n    - {name: burst, scope: ip, window: 1h, limit: %d, score_delta: 10}\n", enabled, limit)
		mustWriteFile(t, cfgPath, body)
	}
	writeCfg(false, 1)
	bootCfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	metrics := telemetry.NewMetrics()
	rt, err := buildProxy(t.Context(), bootCfg, metrics, telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	rt.configPath = cfgPath
	score := func() int {
		return rt.eng.Evaluate(context.Background(), engine.RequestMeta{ClientIP: netip.MustParseAddr("192.0.2.7")}).Score
	}
	if score(); score() != 0 {
		t.Fatal("disabled behavior scored a burst")
	}
	writeCfg(true, 1)
	rt.handleReload()
	if score(); score() != 10 {
		t.Fatal("enabled behavior bucket did not score after SIGHUP reload")
	}
	writeCfg(true, 0) // invalid: keeps previous buckets and counters
	rt.handleReload()
	if got := score(); got != 10 {
		t.Fatalf("after invalid reload score = %d, want 10", got)
	}
	assertAdminMetrics(t, metrics, "aegis_config_reload_errors_total 1")
}

func TestOpenRedisStoreAndTLSConfigFailClosed(t *testing.T) {
	metrics := telemetry.NewMetrics()
	logger := telemetry.NewLogger("json", io.Discard)

	// Missing password secret fails closed before dialing.
	cfg := config.Default().Store
	cfg.Backend = "redis"
	cfg.Redis.Addr = "127.0.0.1:1"
	cfg.Redis.PasswordEnv = "AEGIS_UNSET_REDIS_PASS_TEST"
	if _, err := openStateStore(t.Context(), cfg, metrics, logger); err == nil {
		t.Fatal("expected unset redis password_env to fail closed")
	}

	// buildRedisTLSConfig rejects invalid CA PEM and unpaired TLSKeyFile.
	dir := t.TempDir()
	badCA := filepath.Join(dir, "bad.pem")
	mustWriteFile(t, badCA, "not-a-pem")
	if _, err := buildRedisTLSConfig(config.RedisStoreConfig{TLSEnabled: true, TLSCAFile: badCA}); err == nil {
		t.Fatal("expected bad CA PEM to fail closed")
	}
	if _, err := buildRedisTLSConfig(config.RedisStoreConfig{TLSEnabled: true, TLSKeyFile: badCA}); err == nil {
		t.Fatal("expected unpaired tls_key_file to fail closed")
	}
	tlsCfg, err := buildRedisTLSConfig(config.RedisStoreConfig{TLSEnabled: true})
	if err != nil || tlsCfg == nil || tlsCfg.MinVersion == 0 {
		t.Fatalf("buildRedisTLSConfig default TLS = (%v, %v)", tlsCfg, err)
	}
}
