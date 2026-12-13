package aegiscmd

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func adminUnixYAML(sock string) string {
	return fmt.Sprintf("version: 1\nserver:\n  listen: \"127.0.0.1:0\"\n  admin_listen: \"127.0.0.1:0\"\n  admin:\n    unix_socket: %q\n  proxy:\n    routes:\n      - name: d\n        upstream: \"http://127.0.0.1:3000\"\n", sock)
}

func TestRunServesAdminUnixSocketAndCleansUpOnShutdown(t *testing.T) {
	dir, err := os.MkdirTemp("", "aegisrun") // short path: sun_path limit on macOS/BSD
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })

	// Fail closed: a regular file at unix_socket is never replaced and startup aborts.
	blocked := filepath.Join(dir, "blocked.sock")
	mustWriteFile(t, blocked, "data")
	blockedCfg := filepath.Join(dir, "blocked.yaml")
	mustWriteFile(t, blockedCfg, adminUnixYAML(blocked))
	if err := run(context.Background(), nil, cliConfig{configPath: blockedCfg}, runHooks{logOut: io.Discard}); err == nil || !strings.Contains(err.Error(), "non-socket") {
		t.Fatalf("run with regular-file unix_socket err = %v, want non-socket refusal", err)
	}

	sock := filepath.Join(dir, "admin.sock")
	cfgPath := filepath.Join(dir, "aegis.yaml")
	mustWriteFile(t, cfgPath, adminUnixYAML(sock))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	readyCh, doneCh := make(chan string, 1), make(chan error, 1)
	go func() {
		doneCh <- run(ctx, nil, cliConfig{configPath: cfgPath}, runHooks{
			logOut: io.Discard, onListen: func(_, adminAddr string) { readyCh <- adminAddr },
		})
	}()
	var adminAddr string
	select {
	case adminAddr = <-readyCh:
	case err := <-doneCh:
		t.Fatalf("run exited early: %v", err)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket stat = %v %v, want 0660", fi, err)
	}
	unixClient := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := unixClient.Get("http://localhost/api/v1/capabilities")
	if err != nil {
		t.Fatalf("GET over unix: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "/api/v1/explain") {
		t.Fatalf("unix capabilities = %d %s", resp.StatusCode, body)
	}

	// An open SSE stream must not hold graceful shutdown open.
	stream, err := http.Get("http://" + adminAddr + "/api/v1/events?stream=1")
	if err != nil {
		t.Fatalf("open SSE: %v", err)
	}
	defer func() { _ = stream.Body.Close() }()
	if stream.StatusCode != http.StatusOK {
		t.Fatalf("SSE status = %d", stream.StatusCode)
	}
	cancel()
	if err := <-doneCh; err != nil {
		t.Fatalf("run shutdown err: %v", err)
	}
	_, _ = bufio.NewReader(stream.Body).WriteTo(io.Discard) // stream ended by ring.Close
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("unix socket not removed on shutdown: %v", err)
	}
}
