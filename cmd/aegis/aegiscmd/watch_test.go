package aegiscmd

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

// swapSymlink atomically replaces link to point at target, matching Kubernetes ConfigMap/Secret ..data flips.
func swapSymlink(t *testing.T, link, target string) {
	t.Helper()
	tmp := link + ".tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		t.Fatalf("symlink %s -> %s: %v", tmp, target, err)
	}
	if err := os.Rename(tmp, link); err != nil {
		t.Fatalf("rename %s -> %s: %v", tmp, link, err)
	}
}

func writeWatchConfig(t *testing.T, dst, upstream string) {
	t.Helper()
	yml := "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  watch_reload: true\n  watch_interval: 1s\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(upstream) + "}\n"
	if err := os.WriteFile(filepath.Join(dst, "aegis.yaml"), []byte(yml), 0o600); err != nil {
		t.Fatalf("write aegis.yaml: %v", err)
	}
}

func makeWatchDirs(t *testing.T, root string, names ...string) []string {
	t.Helper()
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = filepath.Join(root, n)
		if err := os.MkdirAll(out[i], 0o750); err != nil {
			t.Fatalf("mkdir %s: %v", out[i], err)
		}
	}
	return out
}

func httpGetBody(t *testing.T, client *http.Client, target string) string {
	t.Helper()
	resp, err := client.Get(target)
	if err != nil {
		t.Fatalf("GET %s: %v", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func assertOrigin(t *testing.T, client *http.Client, proxyURL, want string) {
	t.Helper()
	if got := httpGetBody(t, client, proxyURL+"/"); got != want {
		t.Fatalf("origin = %q, want %q", got, want)
	}
}

func tickAndWait(watchTick chan<- time.Time, polledCh <-chan struct{}) {
	watchTick <- time.Now()
	<-polledCh
}

func TestWatchReloadK8sSymlinkSwapAndCorruptRecovery(t *testing.T) {
	dir := t.TempDir()
	originA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-A") }))
	defer originA.Close()
	originB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-B") }))
	defer originB.Close()

	dirs := makeWatchDirs(t, dir, "..v1", "..v2", "..vbad", "..v3")
	v1Dir, v2Dir, vBadDir, v3Dir := dirs[0], dirs[1], dirs[2], dirs[3]
	writeWatchConfig(t, v1Dir, originA.URL)
	writeWatchConfig(t, v2Dir, originB.URL)
	if err := os.WriteFile(filepath.Join(vBadDir, "aegis.yaml"), []byte("version: 999\nnot_valid: true\n"), 0o600); err != nil {
		t.Fatalf("write corrupt aegis.yaml: %v", err)
	}
	writeWatchConfig(t, v3Dir, originA.URL)

	dataLink, cfgLink := filepath.Join(dir, "..data"), filepath.Join(dir, "aegis.yaml")
	swapSymlink(t, dataLink, v1Dir)
	if err := os.Symlink(filepath.Join("..data", "aegis.yaml"), cfgLink); err != nil {
		t.Fatalf("symlink aegis.yaml: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, watchTick, polledCh, reloadedCh, errCh := make(chan [2]string, 1), make(chan time.Time), make(chan struct{}, 4), make(chan struct{}, 4), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgLink}, runHooks{
			logOut: io.Discard, watchTick: watchTick,
			onListen: func(p, a string) { listenCh <- [2]string{p, a} },
			onPoll:   func() { polledCh <- struct{}{} },
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()

	addrs := <-listenCh
	proxyURL, adminURL, client := "http://"+addrs[0], "http://"+addrs[1], &http.Client{Timeout: 5 * time.Second}
	assertOrigin(t, client, proxyURL, "origin-A")

	// Unchanged tick completes without triggering a spurious reload.
	tickAndWait(watchTick, polledCh)
	select {
	case <-reloadedCh:
		t.Fatal("unchanged tick unexpectedly triggered reload")
	default:
	}

	// 1. Atomic K8s ..data symlink swap to v2 (origin-B) reloads without SIGHUP.
	swapSymlink(t, dataLink, v2Dir)
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	assertOrigin(t, client, proxyURL, "origin-B")

	// 2. Corrupt swap triggers ONE failed reload (preserving origin-B) and does NOT spam on repeated ticks.
	swapSymlink(t, dataLink, vBadDir)
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	assertOrigin(t, client, proxyURL, "origin-B")
	tickAndWait(watchTick, polledCh)
	tickAndWait(watchTick, polledCh)
	if m := httpGetBody(t, client, adminURL+"/metrics"); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected exactly 1 reload error (no spam on unchanged corrupt file):\n%s", m)
	}

	// 3. Fixing the symlink to v3 (origin-A) triggers clean recovery reload.
	swapSymlink(t, dataLink, v3Dir)
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	assertOrigin(t, client, proxyURL, "origin-A")

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}

func TestWatchReloadKeysSymlinkSwapAndNoDoubleReloadOnSIGHUP(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer origin.Close()

	dirs := makeWatchDirs(t, dir, "..k1", "..k2")
	writeKey := func(dst, kid, sec string) {
		j := `{"active_kid":"` + kid + `","keys":[{"kid":"` + kid + `","alg":"HS256","secret":"` + sec + `"}]}`
		if err := os.WriteFile(filepath.Join(dst, "keys.json"), []byte(j), 0o600); err != nil {
			t.Fatalf("write keys.json: %v", err)
		}
	}
	writeKey(dirs[0], "k1", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	writeKey(dirs[1], "k2", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")

	keyData, keysLink := filepath.Join(dir, "..keydata"), filepath.Join(dir, "keys.json")
	swapSymlink(t, keyData, dirs[0])
	if err := os.Symlink(filepath.Join("..keydata", "keys.json"), keysLink); err != nil {
		t.Fatalf("symlink keys.json: %v", err)
	}

	cfgPath := filepath.Join(dir, "aegis.yaml")
	yml := "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  watch_reload: true\n  watch_interval: 1s\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(origin.URL) + "}\nchallenge:\n  token:\n    signing_keys_file: " + strconv.Quote(keysLink) + "\n"
	if err := os.WriteFile(cfgPath, []byte(yml), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, reloadCh, watchTick, polledCh, reloadedCh, errCh := make(chan [2]string, 1), make(chan struct{}, 1), make(chan time.Time), make(chan struct{}, 4), make(chan struct{}, 4), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, reloadCh: reloadCh, watchTick: watchTick,
			onListen: func(p, a string) { listenCh <- [2]string{p, a} },
			onPoll:   func() { polledCh <- struct{}{} },
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	addrs := <-listenCh
	adminURL, client := "http://"+addrs[1], &http.Client{Timeout: 5 * time.Second}

	// Swapping keys.json symlink triggers clean reload even though aegis.yaml is unchanged.
	swapSymlink(t, keyData, dirs[1])
	tickAndWait(watchTick, polledCh)
	<-reloadedCh

	// Swapping back + explicit SIGHUP syncs watcher so the next watchTick does NOT double-reload.
	swapSymlink(t, keyData, dirs[0])
	reloadCh <- struct{}{}
	<-reloadedCh
	tickAndWait(watchTick, polledCh)
	select {
	case <-reloadedCh:
		t.Fatal("watchTick after SIGHUP unexpectedly double-reloaded")
	default:
	}
	if m := httpGetBody(t, client, adminURL+"/metrics"); !strings.Contains(m, "aegis_config_reload_errors_total 0") {
		t.Fatalf("expected 0 reload errors:\n%s", m)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}

func TestWatchReloadRecoversWhenNewlyReferencedFileAppearsLater(t *testing.T) {
	dir := t.TempDir()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer origin.Close()

	cfgPath := filepath.Join(dir, "aegis.yaml")
	feedPath := filepath.Join(dir, "delayed-blocklist.txt")
	baseYAML := "version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  watch_reload: true\n  watch_interval: 1s\n  proxy:\n    routes:\n      - {name: web, hosts: [\"*\"], paths: [\"/*\"], upstream: " + strconv.Quote(origin.URL) + "}\n"
	if err := os.WriteFile(cfgPath, []byte(baseYAML), 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	listenCh, watchTick, polledCh, reloadedCh, errCh := make(chan [2]string, 1), make(chan time.Time), make(chan struct{}, 4), make(chan struct{}, 4), make(chan error, 1)
	go func() {
		errCh <- run(ctx, cancel, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, watchTick: watchTick,
			onListen: func(p, a string) { listenCh <- [2]string{p, a} },
			onPoll:   func() { polledCh <- struct{}{} },
			onReload: func() { reloadedCh <- struct{}{} },
		})
	}()
	addrs := <-listenCh
	adminURL, client := "http://"+addrs[1], &http.Client{Timeout: 5 * time.Second}

	// ConfigMap lands referencing a feed file that has not propagated yet -> 1 failed reload, path stays watched.
	withFeed := baseYAML + "feeds:\n  - {name: bl, type: file, kind: blocklist, path: " + strconv.Quote(feedPath) + "}\n"
	if err := os.WriteFile(cfgPath, []byte(withFeed), 0o600); err != nil {
		t.Fatalf("write config with missing feed: %v", err)
	}
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	if m := httpGetBody(t, client, adminURL+"/metrics"); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected 1 reload error while feed missing:\n%s", m)
	}

	// Delayed file appears -> watcher automatically detects it and reloads cleanly without editing aegis.yaml again.
	if err := os.WriteFile(feedPath, []byte("203.0.113.0/24\n"), 0o600); err != nil {
		t.Fatalf("write delayed feed: %v", err)
	}
	tickAndWait(watchTick, polledCh)
	<-reloadedCh
	if m := httpGetBody(t, client, adminURL+"/metrics"); !strings.Contains(m, "aegis_config_reload_errors_total 1") {
		t.Fatalf("recovery reload should succeed without incrementing error count:\n%s", m)
	}

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("run exited with error: %v", err)
	}
}

func TestWatchChannelLiveToggleAndReset(t *testing.T) {
	cfg := config.Default()
	w := newFileWatcher("/tmp/aegis.yaml", cfg, nil)
	var ticker *time.Ticker
	ch, reset := watchChannel(nil, w, &ticker)
	if ch != nil || ticker != nil {
		t.Fatalf("disabled watcher should return nil channel and ticker")
	}
	w.enabled, w.interval = true, 2*time.Second
	if ch = reset(); ch == nil || ticker == nil {
		t.Fatal("enabling watcher must start real ticker")
	}
	w.interval = 5 * time.Second
	if ch = reset(); ch == nil || ticker == nil {
		t.Fatal("changing interval must keep ticker active")
	}
	w.enabled = false
	if ch = reset(); ch != nil || ticker != nil {
		t.Fatal("disabling watcher must stop and clear ticker")
	}
}
