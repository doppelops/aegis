package acceptance_test

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func buildAegisBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "aegis")
	cmd := exec.Command("go", "build", "-o", bin, "../../cmd/aegis") //nolint:gosec // static build of local cmd/aegis binary
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build aegis binary: %v\n%s", err, out)
	}
	return bin
}

func TestSlice2SIGHUPReloadAcceptance(t *testing.T) {
	bin := buildAegisBinary(t)
	originA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "origin-A") }))
	defer originA.Close()

	holdEntered := make(chan struct{}, 1)
	releaseHold := make(chan struct{})
	originB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hold" {
			holdEntered <- struct{}{}
			<-releaseHold
		}
		_, _ = io.WriteString(w, "origin-B")
	}))
	defer func() {
		select {
		case <-releaseHold:
		default:
			close(releaseHold)
		}
		originB.Close()
	}()

	cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
	writeReloadConfig(t, cfgPath, "127.0.0.1:0", originA.URL, "enforce")

	cmd := exec.Command(bin, "--config", cfgPath) //nolint:gosec // test-built aegis binary
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start aegis: %v", err)
	}
	logs := streamJSONLogs(stdout)
	waited := false
	t.Cleanup(func() {
		if !waited {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	startEv := waitLogEvent(t, logs, "aegis started")
	proxyAddr, adminAddr := fmt.Sprint(startEv["listen"]), fmt.Sprint(startEv["admin_listen"])
	if body, _ := mustGet(t, "http://"+proxyAddr+"/check", http.StatusOK); body != "origin-A" {
		t.Fatalf("initial body = %q, want origin-A", body)
	}

	// Valid SIGHUP reload swaps upstream live and warns on restart-only listener drift (on both reloads).
	writeReloadConfig(t, cfgPath, "127.0.0.1:19999", originB.URL, "shadow")
	mustSignal(t, cmd, syscall.SIGHUP)
	waitLogEvent(t, logs, "config reload ignored restart-only fields")
	waitLogEvent(t, logs, "config reloaded")
	mustSignal(t, cmd, syscall.SIGHUP)
	waitLogEvent(t, logs, "config reload ignored restart-only fields")
	waitLogEvent(t, logs, "config reloaded")
	if body, _ := mustGet(t, "http://"+proxyAddr+"/check", http.StatusOK); body != "origin-B" {
		t.Fatalf("reloaded body = %q, want origin-B", body)
	}

	// Invalid SIGHUP reload preserves origin-B without dropping traffic and increments error metric.
	if err := os.WriteFile(cfgPath, []byte("version: 1\nunknown_bad_key: true\n"), 0o600); err != nil {
		t.Fatalf("write invalid config: %v", err)
	}
	mustSignal(t, cmd, syscall.SIGHUP)
	waitLogEvent(t, logs, "config reload failed; keeping previous config")
	if body, _ := mustGet(t, "http://"+proxyAddr+"/check", http.StatusOK); body != "origin-B" {
		t.Fatalf("post-invalid-reload body = %q, want origin-B", body)
	}
	metricsBody, _ := mustGet(t, "http://"+adminAddr+"/metrics", http.StatusOK)
	if !strings.Contains(metricsBody, "aegis_config_reload_errors_total 1") {
		t.Fatalf("expected aegis_config_reload_errors_total 1 in /metrics:\n%s", metricsBody)
	}

	// SIGHUP arriving during graceful shutdown drain must not terminate the process or drop in-flight requests.
	verifyShutdownDrainSurvivesSIGHUP(t, cmd, proxyAddr, holdEntered, releaseHold, logs, &stderr)
	waited = true
}

func verifyShutdownDrainSurvivesSIGHUP(
	t *testing.T, cmd *exec.Cmd, proxyAddr string, holdEntered <-chan struct{}, releaseHold chan struct{},
	logs <-chan map[string]any, stderr *bytes.Buffer,
) {
	t.Helper()
	inFlightDone := make(chan error, 1)
	go func() {
		resp, reqErr := http.Get("http://" + proxyAddr + "/hold")
		if reqErr != nil {
			inFlightDone <- reqErr
			return
		}
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			inFlightDone <- fmt.Errorf("in-flight status = %d, want 200", resp.StatusCode)
			return
		}
		inFlightDone <- nil
	}()
	<-holdEntered
	mustSignal(t, cmd, syscall.SIGTERM)
	waitLogEvent(t, logs, "shutting down")
	mustSignal(t, cmd, syscall.SIGHUP)
	close(releaseHold)
	if err := <-inFlightDone; err != nil {
		t.Fatalf("in-flight request failed during SIGTERM+SIGHUP drain: %v", err)
	}
	for range logs {
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("aegis exited non-zero after SIGTERM+SIGHUP: %v\nstderr: %s", err, stderr.String())
	}
}

func TestSlice2KeygenAcceptance(t *testing.T) {
	bin := buildAegisBinary(t)
	keysPath := filepath.Join(t.TempDir(), "keys.json")

	out, err := exec.Command(bin, "keygen", "--out", keysPath).CombinedOutput() //nolint:gosec // test-built aegis binary
	if err != nil {
		t.Fatalf("aegis keygen failed: %v\n%s", err, out)
	}
	assertFileMode0600(t, keysPath)
	firstRaw, err := os.ReadFile(keysPath) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("read keys.json: %v", err)
	}
	verifyHS256Keyset(t, firstRaw)

	// Re-running without --force must refuse to overwrite existing keys.json.
	if _, err := exec.Command(bin, "keygen", "--out", keysPath).CombinedOutput(); err == nil { //nolint:gosec // test-built aegis binary
		t.Fatal("expected keygen without --force to fail when file exists")
	}
	// Re-running with --force replaces atomically with 0600 permissions and fresh key material.
	if out, err := exec.Command(bin, "keygen", "--out", keysPath, "--force").CombinedOutput(); err != nil { //nolint:gosec // test-built aegis binary
		t.Fatalf("keygen --force failed: %v\n%s", err, out)
	}
	assertFileMode0600(t, keysPath)
	secondRaw, err := os.ReadFile(keysPath) //nolint:gosec // test-controlled temp path
	if err != nil {
		t.Fatalf("read rotated keys.json: %v", err)
	}
	verifyHS256Keyset(t, secondRaw)
	if string(firstRaw) == string(secondRaw) {
		t.Fatal("keygen --force produced identical keys.json")
	}

	// Admin bearer token mode outputs 256-bit aegis_adm_ token.
	tokOut, err := exec.Command(bin, "keygen", "--admin-token").Output() //nolint:gosec // test-built aegis binary
	if err != nil {
		t.Fatalf("keygen --admin-token failed: %v", err)
	}
	rawTok, ok := strings.CutPrefix(strings.TrimSpace(string(tokOut)), "aegis_adm_")
	if !ok {
		t.Fatalf("admin token %q missing aegis_adm_ prefix", string(tokOut))
	}
	if decoded, err := base64.RawURLEncoding.DecodeString(rawTok); err != nil || len(decoded) != 32 {
		t.Fatalf("admin token decoded len = %d, err = %v (want 32 bytes)", len(decoded), err)
	}
}

func assertFileMode0600(t *testing.T, path string) {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("%s permissions = %#o, want 0600", path, perm)
	}
}

func mustSignal(t *testing.T, cmd *exec.Cmd, sig syscall.Signal) {
	t.Helper()
	if err := cmd.Process.Signal(sig); err != nil {
		t.Fatalf("send signal %v: %v", sig, err)
	}
}

func verifyHS256Keyset(t *testing.T, raw []byte) {
	t.Helper()
	var ks struct {
		ActiveKID string `json:"active_kid"`
		Keys      []struct {
			KID    string `json:"kid"`
			Alg    string `json:"alg"`
			Secret string `json:"secret"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(raw, &ks); err != nil {
		t.Fatalf("unmarshal keys.json: %v", err)
	}
	if len(ks.Keys) != 1 || ks.ActiveKID == "" || ks.Keys[0].KID != ks.ActiveKID || ks.Keys[0].Alg != "HS256" {
		t.Fatalf("unexpected keys.json structure: %+v", ks)
	}
	secret, err := base64.RawURLEncoding.DecodeString(ks.Keys[0].Secret)
	if err != nil || len(secret) != 32 {
		t.Fatalf("key secret decoded len = %d, err = %v (want 32 bytes)", len(secret), err)
	}
}

func writeReloadConfig(t *testing.T, path, listen, upstream, enforcement string) {
	t.Helper()
	body := fmt.Sprintf(`version: 1
server:
  listen: %q
  admin_listen: "127.0.0.1:0"
  enforcement: %q
  proxy:
    routes:
      - name: default
        hosts: ["*"]
        paths: ["/*"]
        upstream: %q
`, listen, enforcement, upstream)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
}

func streamJSONLogs(r io.Reader) <-chan map[string]any {
	ch := make(chan map[string]any, 64)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(r)
		for sc.Scan() {
			var ev map[string]any
			if json.Unmarshal(sc.Bytes(), &ev) == nil {
				ch <- ev
			}
		}
	}()
	return ch
}

func waitLogEvent(t *testing.T, ch <-chan map[string]any, wantMsg string) map[string]any {
	t.Helper()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				t.Fatalf("log stream closed before seeing %q", wantMsg)
			}
			if ev["msg"] == wantMsg {
				return ev
			}
		case <-timer.C:
			t.Fatalf("timed out waiting for log event %q", wantMsg)
		}
	}
}
