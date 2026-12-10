package challenge_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// A 1x1 PNG.
var tinyPNG = []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc\xf8\x0f\x00\x00\x01\x01\x00\x05\x18\xd8N\x00\x00\x00\x00IEND\xaeB`\x82")

func brandedPage(t *testing.T, h harness, route string) (string, string) {
	t.Helper()
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	r.Header.Set("Accept", "text/html")
	h.chal.Challenge(w, r, engine.RequestMeta{Route: route}, engine.Decision{Action: engine.ActionPoW, Difficulty: 4})
	return w.Body.String(), w.Header().Get("Content-Security-Policy")
}

func TestChallengePageBranding(t *testing.T) {
	h := newHarness(t, 0, nil)
	body, csp := brandedPage(t, h, "shop")
	if !strings.Contains(body, `<p class="site">shop.example</p>`) || !strings.Contains(body, "Protected by Aegis") || strings.Contains(body, `class="logo"`) {
		t.Fatalf("default page should show the host and footer and no logo:\n%s", body)
	}
	if !strings.Contains(csp, "img-src data:") {
		t.Fatalf("CSP %q lacks img-src data:", csp)
	}

	logo := filepath.Join(t.TempDir(), "logo.png")
	if err := os.WriteFile(logo, tinyPNG, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Challenge.Branding = config.BrandingConfig{Name: "Shop & Co", LogoFile: logo, HideFooter: true}
	cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "blog", DisplayName: "The Blog"}}
	commit, err := h.chal.PrepareBranding(cfg)
	if err != nil {
		t.Fatalf("PrepareBranding: %v", err)
	}
	commit()
	body, _ = brandedPage(t, h, "shop")
	if !strings.Contains(body, `<p class="site">Shop &amp; Co</p>`) || !strings.Contains(body, `<img class="logo" src="data:image/png;base64,`) || strings.Contains(body, "Protected by Aegis") {
		t.Fatalf("branded page should show name, logo and no footer:\n%s", body)
	}
	if body, _ = brandedPage(t, h, "blog"); !strings.Contains(body, `<p class="site">The Blog</p>`) {
		t.Fatalf("route display_name should win over branding.name:\n%s", body)
	}
}

func TestPrepareBrandingRejectsBadLogos(t *testing.T) {
	h := newHarness(t, 0, nil)
	dir := t.TempDir()
	files := map[string][]byte{
		"page.html": []byte("<html><script>alert(1)</script></html>"),
		"big.png":   append(append([]byte{}, tinyPNG...), make([]byte, 65<<10)...),
		"fake.svg":  []byte("not an svg"),
	}
	for name, raw := range files {
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"page.html", "big.png", "fake.svg", "missing.png"} {
		cfg := config.Default()
		cfg.Challenge.Branding.LogoFile = filepath.Join(dir, name)
		if _, err := h.chal.PrepareBranding(cfg); err == nil {
			t.Errorf("PrepareBranding(%s) succeeded, want an error", name)
		}
	}
	svg := filepath.Join(dir, "logo.svg")
	if err := os.WriteFile(svg, []byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"/>`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	cfg.Challenge.Branding.LogoFile = svg
	if _, err := h.chal.PrepareBranding(cfg); err != nil {
		t.Fatalf("PrepareBranding(svg): %v", err)
	}
}
