package acceptance_test

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestV02AegisctlFullCommandsAndSSE(t *testing.T) {
	s := newSlice7bStack(t)
	sockPath := mountTestAdminUnixSocket(t, s.handler)
	ctlBin := buildTestAegisctl(t)

	tokFile := filepath.Join(t.TempDir(), "admin.tokens")
	if err := os.WriteFile(tokFile, []byte(slice7bTok+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	// 1. capabilities, redacted config, and dry-run explain over TCP + token-file.
	capOut := runTestAegisctl(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", tokFile, "capabilities")
	if !strings.Contains(capOut, "api_version: v1\n") || !strings.Contains(capOut, "writable: true") {
		t.Fatalf("capabilities output = %q", capOut)
	}

	cfgOut := runTestAegisctl(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", tokFile, "config")
	if !strings.Contains(cfgOut, "[REDACTED]") || strings.Contains(cfgOut, slice7bTok) {
		t.Fatalf("config output did not redact secrets:\n%s", cfgOut)
	}

	expOut := runTestAegisctl(t, ctlBin, nil, "--addr", s.admin.URL, "--token-file", tokFile, "--json",
		"explain", "--ip", "192.0.2.9", "--route", "web", "--ua", "curl/8.0", "--header", "X-Probe:yes")
	var dec engine.Decision
	if err := json.Unmarshal([]byte(expOut), &dec); err != nil {
		t.Fatalf("decode explain JSON: %v\nraw: %s", err, expOut)
	}
	if dec.Action != engine.ActionPoW || dec.Score != 45 {
		t.Fatalf("explain got action=%q score=%d, want pow/45", dec.Action, dec.Score)
	}

	// 2. decisions add -> public 403 -> list -> delete -> public 200 over Unix socket.
	runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "decisions", "add",
		"--scope", "ip", "--key", "198.51.100.77", "--ttl", "5m", "--reason", "cli-ban")
	listOut := runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "decisions", "list")
	if !strings.Contains(listOut, "198.51.100.77") || !strings.Contains(listOut, "cli-ban") {
		t.Fatalf("decisions list missing added ban:\n%s", listOut)
	}

	// The ban can be exported for the operator to apply to Cloudflare themselves.
	if csv := runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "export", "cloudflare"); !strings.HasPrefix(csv, "198.51.100.77,aegis manual: cli-ban; until ") {
		t.Fatalf("export cloudflare csv = %q", csv)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, s.public.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.77")
	assertPublicStatus(t, req, http.StatusForbidden)

	delOut := runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "--json", "decisions", "delete", "--scope", "ip", "--key", "198.51.100.77")
	if !strings.Contains(delOut, `"deleted": true`) {
		t.Fatalf("decisions delete --json = %q, want deleted:true", delOut)
	}
	assertPublicStatus(t, req, http.StatusOK)

	// 3. Recent events snapshot via CLI and live SSE streaming via apiclient.
	evOut := runTestAegisctl(t, ctlBin, nil, "--socket", sockPath, "events", "--limit", "5")
	if !strings.Contains(evOut, "request.allowed") && !strings.Contains(evOut, "request.denied") {
		t.Fatalf("events snapshot missing expected lifecycle events:\n%s", evOut)
	}

	testAegisctlLiveSSE(t, sockPath, s.public.URL)
}

func assertPublicStatus(t *testing.T, req *http.Request, want int) {
	t.Helper()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("public GET: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("public status = %d, want %d", resp.StatusCode, want)
	}
}

func testAegisctlLiveSSE(t *testing.T, sockPath, publicURL string) {
	t.Helper()
	c, err := apiclient.New(apiclient.Config{Socket: sockPath})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	gotEv := make(chan engine.Event, 1)
	streamErr := make(chan error, 1)
	go func() {
		streamErr <- c.StreamEvents(ctx, func(ev engine.Event) error {
			select {
			case gotEv <- ev:
			default:
			}
			cancel()
			return nil
		})
	}()

	ev := waitForLiveEvent(t, gotEv, publicURL)
	if ev.Kind != engine.EventRequestAllowed {
		t.Fatalf("streamed event kind = %q, want %q", ev.Kind, engine.EventRequestAllowed)
	}
	if err := <-streamErr; err != nil && ctx.Err() == nil {
		t.Fatalf("StreamEvents returned unexpected error: %v", err)
	}
}

func waitForLiveEvent(t *testing.T, gotEv <-chan engine.Event, publicURL string) engine.Event {
	t.Helper()
	deadline := time.After(5 * time.Second)
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case ev := <-gotEv:
			return ev
		case <-ticker.C:
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, publicURL+"/", nil)
			if r, err := http.DefaultClient.Do(req); err == nil {
				_ = r.Body.Close()
			}
		case <-deadline:
			t.Fatal("timed out waiting for live SSE event")
		}
	}
}
