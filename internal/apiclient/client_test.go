package apiclient

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestNewValidationFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{name: "bad scheme", cfg: Config{BaseURL: "ftp://127.0.0.1:9090"}, wantErr: "http:// or https://"},
		{name: "missing host", cfg: Config{BaseURL: "http://"}, wantErr: "with a host"},
		{name: "non-loopback IP rejected before network IO", cfg: Config{BaseURL: "http://10.0.0.5:9090", Token: "tok"}, wantErr: "non-loopback"},
		{name: "non-loopback hostname rejected", cfg: Config{BaseURL: "https://example.com:9090"}, wantErr: "non-loopback"},
		{name: "userinfo rejected without echoing", cfg: Config{BaseURL: "http://user:" + "synthetic-val@127.0.0.1:9090"}, wantErr: "userinfo"},
		{name: "path rejected", cfg: Config{BaseURL: "http://127.0.0.1:9090/extra"}, wantErr: "path"},
		{name: "query rejected", cfg: Config{BaseURL: "http://127.0.0.1:9090?a=1"}, wantErr: "query"},
		{name: "socket and addr mutually exclusive", cfg: Config{Socket: "/tmp/a.sock", BaseURL: "http://127.0.0.1:9090"}, wantErr: "both socket and base URL"},
		{name: "partial mTLS rejected", cfg: Config{BaseURL: "https://10.0.0.5:9090", TLSCACert: "/tmp/ca.crt"}, wantErr: "all three"},
		{name: "socket with mTLS rejected", cfg: Config{Socket: "/tmp/a.sock", TLSCACert: "/tmp/ca.crt"}, wantErr: "cannot combine Unix socket"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := New(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("New(%+v) err = %v, want substring %q", tc.cfg, err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "synthetic-val") {
				t.Fatalf("error echoed URL credentials: %s", err.Error())
			}
		})
	}
}

func TestReadTokenFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "admin.tokens")
	if err := os.WriteFile(path, []byte("\n  aegis_adm_first_token_value_32_bytes_min  \nsecond\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok, err := ReadTokenFile(path)
	if err != nil || tok != "aegis_adm_first_token_value_32_bytes_min" {
		t.Fatalf("ReadTokenFile = (%q, %v)", tok, err)
	}
	emptyPath := filepath.Join(dir, "empty.tokens")
	if err := os.WriteFile(emptyPath, []byte("\n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadTokenFile(emptyPath); err == nil {
		t.Fatal("expected error for empty token file")
	}
}

func TestAPIErrorNeverLeaksBearerTokenAndRefusesRedirects(t *testing.T) {
	const testVal = "aegis_adm_synthetic_test_value_never_leak"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/decisions" {
			http.Redirect(w, r, "http://10.0.0.1/steal", http.StatusFound)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+testVal {
			t.Errorf("Authorization header = %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL, Token: testVal})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Status(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized || apiErr.Message != "unauthorized" {
		t.Fatalf("got err = %v, want 401 unauthorized APIError", err)
	}
	if strings.Contains(err.Error(), testVal) {
		t.Fatalf("error leaked bearer token: %s", err.Error())
	}

	// Verify 302 redirect is NOT followed (returned as non-2xx APIError).
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://10.0.0.1/steal", http.StatusFound)
	}))
	defer redirSrv.Close()
	rc, err := New(Config{BaseURL: redirSrv.URL, Token: testVal})
	if err != nil {
		t.Fatal(err)
	}
	_, err = rc.Status(context.Background())
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusFound {
		t.Fatalf("redirect err = %v, want HTTP 302 APIError (no follow)", err)
	}
}

func TestLoopbackDialControlAndLocalhost(t *testing.T) {
	if err := requireLoopbackDial("tcp4", "10.0.0.5:9090", nil); err == nil {
		t.Fatal("expected requireLoopbackDial to reject 10.0.0.5")
	}
	if err := requireLoopbackDial("tcp4", "127.0.0.1:9090", nil); err != nil {
		t.Fatalf("requireLoopbackDial(127.0.0.1) err = %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ready":true,"mode":"proxy","enforcement":"enforce","routes":1,"uptime_seconds":5}`))
	}))
	defer srv.Close()

	_, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "http://"), ":")
	c, err := New(Config{BaseURL: "http://LOCALHOST:" + port})
	if err != nil {
		t.Fatalf("New(LOCALHOST): %v", err)
	}
	st, err := c.Status(context.Background())
	if err != nil || !st.Ready {
		t.Fatalf("Status via localhost = (%+v, %v), want ready=true", st, err)
	}
}

func TestResponseCapEnforced(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 1<<20)
		for range 33 {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "32 MiB") {
		t.Fatalf("oversized response err = %v, want 32 MiB limit error", err)
	}
}

func TestStreamEventsReturnsErrorOnServerEOF(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("event: request.allowed\ndata: {\"kind\":\"request.allowed\",\"score\":0}\n\n"))
	}))
	defer srv.Close()

	c, err := New(Config{BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	err = c.StreamEvents(context.Background(), func(_ engine.Event) error {
		seen++
		return nil
	})
	if seen != 1 {
		t.Fatalf("seen = %d, want 1", seen)
	}
	if err == nil || !strings.Contains(err.Error(), "closed by server") {
		t.Fatalf("StreamEvents EOF err = %v, want closed by server error", err)
	}
}
