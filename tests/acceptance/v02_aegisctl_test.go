package acceptance_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/ingress/admin"
)

func buildTestAegisctl(t *testing.T) string {
	t.Helper()
	ctlBin := filepath.Join(t.TempDir(), "aegisctl")
	cmd := exec.CommandContext(t.Context(), "go", "build", "-o", ctlBin, "../../cmd/aegisctl") //nolint:gosec // test builds repo binary into TempDir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cmd/aegisctl: %v\n%s", err, out)
	}
	return ctlBin
}

func cleanAegisEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AEGIS_") {
			env = append(env, kv)
		}
	}
	return env
}

func runTestAegisctl(t *testing.T, ctlBin string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), ctlBin, args...) //nolint:gosec // executes test-built aegisctl binary
	cmd.Env = append(cleanAegisEnv(), extraEnv...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("aegisctl %v failed: %v\nstdout: %s\nstderr: %s", args, err, stdout.String(), stderr.String())
	}
	return stdout.String()
}

func runTestAegisctlFail(t *testing.T, ctlBin string, extraEnv []string, args ...string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), ctlBin, args...) //nolint:gosec // executes test-built aegisctl binary
	cmd.Env = append(cleanAegisEnv(), extraEnv...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err == nil {
		t.Fatalf("expected aegisctl %v to fail, but it succeeded", args)
	}
	return stderr.String()
}

func mountTestAdminUnixSocket(t *testing.T, h http.Handler) string {
	t.Helper()
	sockPath := filepath.Join(t.TempDir(), "aegis.sock")
	unixLn, err := admin.OpenUnixSocket(sockPath)
	if err != nil {
		t.Fatalf("OpenUnixSocket: %v", err)
	}
	unixSrv := &http.Server{
		Handler:           h,
		ConnContext:       admin.WithUnixConn,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() { _ = unixSrv.Serve(unixLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = unixSrv.Shutdown(ctx)
	})
	return sockPath
}

func TestV02AegisctlCoreCLI(t *testing.T) {
	s := newSlice7bStack(t)
	sockPath := mountTestAdminUnixSocket(t, s.handler)
	ctlBin := buildTestAegisctl(t)

	tokFile := filepath.Join(t.TempDir(), "admin.tokens")
	if err := os.WriteFile(tokFile, []byte(slice7bTok+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	// 1. TCP + token-file: status (JSON and human output), plus 401 on wrong token.
	out := runTestAegisctl(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", tokFile, "--json", "status")
	var st apiclient.Status
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("decode status JSON: %v\nraw: %s", err, out)
	}
	if !st.Ready || st.Mode != "proxy" || st.Enforcement != "enforce" {
		t.Fatalf("unexpected status: %+v", st)
	}
	humanStatus := runTestAegisctl(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", tokFile, "status")
	if !strings.Contains(humanStatus, "ready: true") || !strings.Contains(humanStatus, "mode: proxy") {
		t.Fatalf("unexpected human status output:\n%s", humanStatus)
	}

	badTokFile := filepath.Join(t.TempDir(), "bad.tokens")
	if err := os.WriteFile(badTokFile, []byte("aegis_adm_wrong_token_00000000000000000000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errOut := runTestAegisctlFail(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", badTokFile, "status")
	if !strings.Contains(errOut, "401") {
		t.Fatalf("wrong token stderr = %q, want 401", errOut)
	}

	// 2. Unix socket succeeds even with a stale ambient AEGIS_TOKEN and AEGIS_ADDR in env.
	unixOut := runTestAegisctl(t, ctlBin, []string{"AEGIS_TOKEN=stale-bad-token", "AEGIS_ADDR=http://10.0.0.1:9090"},
		"--socket", sockPath, "status")
	if !strings.Contains(unixOut, "ready: true") {
		t.Fatalf("unix socket status = %q, want ready: true", unixOut)
	}
}
