package admin_test

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/ingress/admin"
	"github.com/doppelops/aegis/internal/telemetry"
)

// shortTempDir keeps socket paths under the ~104-byte sun_path limit on macOS/BSD.
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "aegisux")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestOpenUnixSocketPermsStaleReplaceAndRefusals(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "a.sock")

	ln, err := admin.OpenUnixSocket(sock)
	if err != nil {
		t.Fatalf("OpenUnixSocket: %v", err)
	}
	fi, err := os.Lstat(sock)
	if err != nil || fi.Mode().Type() != os.ModeSocket || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode = %v (err %v), want 0660 socket", fi.Mode(), err)
	}
	// A second instance must not steal a live socket.
	if ln2, err := admin.OpenUnixSocket(sock); err == nil || !strings.Contains(err.Error(), "in use") {
		if ln2 != nil {
			_ = ln2.Close()
		}
		t.Fatalf("OpenUnixSocket on live socket err = %v, want in-use refusal", err)
	}
	// Simulate a crash leaving a stale socket file behind.
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close()
	ln, err = admin.OpenUnixSocket(sock)
	if err != nil {
		t.Fatalf("OpenUnixSocket over stale socket: %v", err)
	}
	_ = ln.Close()
	if _, err := os.Lstat(sock); !os.IsNotExist(err) {
		t.Fatalf("socket not unlinked on Close: %v", err)
	}
}

func TestOpenUnixSocketRefusesNonSocketFiles(t *testing.T) {
	dir := shortTempDir(t)
	for name, mk := range map[string]func(string) error{
		"regular": func(p string) error { return os.WriteFile(p, []byte("data"), 0o600) },
		"dir":     func(p string) error { return os.Mkdir(p, 0o700) },
		"symlink": func(p string) error { return os.Symlink(filepath.Join(dir, "target"), p) },
	} {
		p := filepath.Join(dir, name)
		if err := mk(p); err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if ln, err := admin.OpenUnixSocket(p); err == nil {
			_ = ln.Close()
			t.Fatalf("OpenUnixSocket replaced %s", name)
		}
		if _, err := os.Lstat(p); err != nil {
			t.Fatalf("%s removed: %v", name, err)
		}
	}
	if _, err := admin.OpenUnixSocket(filepath.Join(dir, "missing", "a.sock")); err == nil {
		t.Fatal("OpenUnixSocket in missing dir succeeded")
	}
}

func TestUnixSocketAuthAndHostRules(t *testing.T) {
	cfg := config.Default()
	cfg.Server.Admin.Writable = true
	h := admin.New(telemetry.NewMetrics(), admin.Options{Config: cfg, Store: newMapStore(), BearerDigests: mustDigests(t, testTokA)})
	sock := filepath.Join(shortTempDir(t), "a.sock")
	ln, err := admin.OpenUnixSocket(sock)
	if err != nil {
		t.Fatalf("OpenUnixSocket: %v", err)
	}
	srv := &http.Server{Handler: h, ConnContext: admin.WithUnixConn, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}

	cases := []struct {
		method, host, bearer, body string
		want                       int
	}{
		{http.MethodGet, "localhost", "", "", http.StatusOK},
		{http.MethodGet, "127.0.0.1:9090", "", "", http.StatusOK},
		{http.MethodGet, "evil.example", "", "", http.StatusForbidden},
		{http.MethodGet, "localhost", testTokB, "", http.StatusUnauthorized},
		{http.MethodGet, "localhost", testTokA, "", http.StatusOK},
		{http.MethodPost, "localhost", "", `{"scope":"ip","key":"192.0.2.1"}`, http.StatusCreated},
	}
	for _, tc := range cases {
		req, _ := http.NewRequest(tc.method, "http://"+tc.host+"/api/v1/decisions", strings.NewReader(tc.body))
		if tc.bearer != "" {
			req.Header.Set("Authorization", "Bearer "+tc.bearer)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s via %s: %v", tc.method, tc.host, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Fatalf("%s host=%s bearer=%t = %d, want %d", tc.method, tc.host, tc.bearer != "", resp.StatusCode, tc.want)
		}
	}

	// writable: false still blocks writes over the socket.
	cfg.Server.Admin.Writable = false
	h.UpdateState(cfg, nil)
	req, _ := http.NewRequest(http.MethodPost, "http://localhost/api/v1/decisions", strings.NewReader(`{"scope":"ip","key":"192.0.2.2"}`))
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("POST read-only: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("socket write with writable=false = %d, want 403", resp.StatusCode)
	}
}

func TestWithUnixConnIgnoresNonUnixConns(t *testing.T) {
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close(); _ = c2.Close() }()
	ctx := context.Background()
	if got := admin.WithUnixConn(ctx, c1); got != ctx {
		t.Fatal("WithUnixConn marked a non-Unix conn")
	}
}
