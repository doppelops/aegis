//go:build !aegis_no_waf

package aegiscmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/telemetry"
)

// The firewall through the real wiring: observe forwards, enforce blocks, a route can override, a
// watch-only site is never blocked, a bad rules file refuses the reload, and a reload turns it off.
func TestWAFEndToEnd(t *testing.T) {
	var received string
	origin := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		received = string(b)
	}))
	defer origin.Close()
	cfg, err := config.Decode(strings.NewReader(fmt.Sprintf("version: 1\nserver:\n  proxy:\n    routes:\n      - name: uploads\n        paths: [/uploads/*]\n        upstream: %[1]q\n        waf: \"off\"\n      - name: default\n        upstream: %[1]q\nwaf:\n  enabled: true\n  request_body_limit: 1024\n", origin.URL)))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	rt, err := buildProxy(t.Context(), cfg, telemetry.NewMetrics(), telemetry.NewLogger("json", io.Discard), nil, nil)
	if err != nil {
		t.Fatalf("buildProxy: %v", err)
	}
	defer func() { _ = rt.idExt.Close(); _ = rt.stateStore.Close() }()
	srv := httptest.NewServer(rt.publicHandler)
	defer srv.Close()
	post := func(path, body string, want int) {
		t.Helper()
		received = ""
		postForm(t, srv, path, body, want)
		forwarded := ""
		if want == http.StatusOK {
			forwarded = body
		}
		if received != forwarded {
			t.Fatalf("POST %s: origin got %d bytes, want %d", path, len(received), len(forwarded))
		}
	}
	reload := func(mutate func(*config.Config)) {
		t.Helper()
		next := cfg
		mutate(&next)
		if err := rt.applyReload(next); err != nil {
			t.Fatalf("applyReload: %v", err)
		}
	}
	const attack = "id=1%27%20UNION%20SELECT%20username%2Cpassword%20FROM%20users--%20"
	big := "note=" + strings.Repeat("a", 200_000)

	post("/", attack, http.StatusOK) // observe is the default
	reload(func(c *config.Config) { c.WAF.Mode = "enforce" })
	post("/", attack, http.StatusForbidden)
	post("/", "name=Ada", http.StatusOK)
	post("/", big, http.StatusOK)             // larger than the inspection limit, forwarded whole
	post("/uploads/x", attack, http.StatusOK) // route override: off

	reload(func(c *config.Config) { c.WAF.Mode, c.Server.Enforcement = "enforce", "shadow" })
	post("/", attack, http.StatusOK) // watch-only never blocks

	bad := filepath.Join(t.TempDir(), "bad.conf")
	if err := os.WriteFile(bad, []byte("SecRule not a rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	reload(func(c *config.Config) { c.WAF.Mode = "enforce" })
	broken := cfg
	broken.WAF.RulesFile = bad
	if err := rt.applyReload(broken); err == nil {
		t.Fatal("applyReload accepted a broken rules file")
	}
	post("/", attack, http.StatusForbidden) // the previous rules stay in force

	reload(func(c *config.Config) { c.WAF.Enabled = false })
	post("/", attack, http.StatusOK)
}

func postForm(t *testing.T, srv *httptest.Server, path, body string, want int) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != want {
		t.Fatalf("POST %s = %d, want %d", path, resp.StatusCode, want)
	}
}
