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

type brandingResolverFunc func(route, host string, base engine.PageBranding) engine.PageBranding

func (f brandingResolverFunc) ResolveBranding(route, host string, base engine.PageBranding) engine.PageBranding {
	return f(route, host, base)
}

func TestDefaultBrandingBadgeHeaderAndBlockPage(t *testing.T) {
	h := newHarness(t, 0, nil)
	r := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	r.Header.Set("Accept", "text/html")

	w := httptest.NewRecorder()
	h.chal.Challenge(w, r, engine.RequestMeta{Route: "shop"}, engine.Decision{Action: engine.ActionPoW, Difficulty: 4})
	if got := w.Header().Get("X-Protected-By"); got != "Aegis" {
		t.Fatalf("default PoW X-Protected-By = %q, want Aegis", got)
	}
	if !strings.Contains(w.Body.String(), `class="brand-badge"`) {
		t.Fatalf("default PoW should render prominent brand-badge:\n%s", w.Body.String())
	}

	bw := httptest.NewRecorder()
	if !h.chal.RenderDeny(bw, r, engine.RequestMeta{Route: "shop"}, http.StatusForbidden, 0) {
		t.Fatal("RenderDeny(browser 403) = false, want true")
	}
	if bw.Code != http.StatusForbidden || bw.Header().Get("X-Protected-By") != "Aegis" {
		t.Fatalf("browser 403 status/hdr = %d / %q", bw.Code, bw.Header().Get("X-Protected-By"))
	}
	if !strings.Contains(bw.Body.String(), "Access blocked") || !strings.Contains(bw.Body.String(), `class="brand-badge"`) {
		t.Fatalf("browser 403 body mismatch:\n%s", bw.Body.String())
	}

	rw := httptest.NewRecorder()
	if !h.chal.RenderDeny(rw, r, engine.RequestMeta{Route: "shop"}, http.StatusTooManyRequests, 30) {
		t.Fatal("RenderDeny(browser 429) = false, want true")
	}
	if rw.Code != http.StatusTooManyRequests || !strings.Contains(rw.Body.String(), "Please wait 30 seconds") {
		t.Fatalf("browser 429 mismatch: code=%d body=%s", rw.Code, rw.Body.String())
	}

	nbw := httptest.NewRecorder()
	nbr := httptest.NewRequest(http.MethodGet, "https://shop.example/api", nil)
	nbr.Header.Set("Accept", "*/*")
	if h.chal.RenderDeny(nbw, nbr, engine.RequestMeta{Route: "shop"}, http.StatusForbidden, 0) {
		t.Fatal("RenderDeny(non-browser) = true, want false")
	}
	if got := nbw.Header().Get("X-Protected-By"); got != "Aegis" {
		t.Fatalf("non-browser deny X-Protected-By = %q, want Aegis", got)
	}
}

func TestBrandingFooterAndDisableControls(t *testing.T) {
	h := newHarness(t, 0, nil)
	r := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	r.Header.Set("Accept", "text/html")

	cfg := config.Default()
	cfg.Challenge.Branding = config.BrandingConfig{
		Attribution:    "footer",
		BlockPage:      new(false),
		ResponseHeader: new(false),
	}
	commit, err := h.chal.PrepareBranding(cfg)
	if err != nil {
		t.Fatal(err)
	}
	commit()

	fw := httptest.NewRecorder()
	h.chal.Challenge(fw, r, engine.RequestMeta{Route: "shop"}, engine.Decision{Action: engine.ActionPoW, Difficulty: 4})
	if fw.Header().Get("X-Protected-By") != "" {
		t.Fatalf("response_header=false still emitted X-Protected-By: %q", fw.Header().Get("X-Protected-By"))
	}
	if strings.Contains(fw.Body.String(), `class="brand-badge"`) || !strings.Contains(fw.Body.String(), "Protected by Aegis") {
		t.Fatalf("attribution=footer should render subtle footer without brand-badge:\n%s", fw.Body.String())
	}
	if h.chal.RenderDeny(httptest.NewRecorder(), r, engine.RequestMeta{Route: "shop"}, http.StatusForbidden, 0) {
		t.Fatal("block_page=false should not render HTML deny page")
	}
}

func TestBrandingResolverRebrandWhiteLabelAndSanitization(t *testing.T) {
	h := newHarness(t, 0, nil)
	h.chal.SetBrandingResolvers([]engine.BrandingResolver{
		brandingResolverFunc(func(route, _ string, base engine.PageBranding) engine.PageBranding {
			if route == "whitelabel" {
				base.Attribution = engine.AttributionNone
				base.ResponseHeader = false
				base.AccentColor = "#2563eb"
				base.NoticeText = "Status page"
				base.NoticeURL = "https://status.example.com"
				return base
			}
			base.Product.Name = "StickyThicket"
			base.Product.Tagline = "prickly bot defense"
			base.Product.URL = "javascript:alert(1)" // must be sanitized back to default
			base.AccentColor = "red;position:fixed"  // must be stripped
			base.NoticeText = "Unsafe link"
			base.NoticeURL = "http://insecure.example" // non-https must be stripped
			return base
		}),
	})

	r := httptest.NewRequest(http.MethodGet, "https://shop.example/", nil)
	r.Header.Set("Accept", "text/html")

	w := httptest.NewRecorder()
	h.chal.Challenge(w, r, engine.RequestMeta{Route: "shop"}, engine.Decision{Action: engine.ActionPoW, Difficulty: 4})
	body := w.Body.String()
	if got := w.Header().Get("X-Protected-By"); got != "StickyThicket" {
		t.Fatalf("rebranded X-Protected-By = %q, want StickyThicket", got)
	}
	if !strings.Contains(body, "Protected by StickyThicket") || !strings.Contains(body, "prickly bot defense") {
		t.Fatalf("rebranded page missing product name/tagline:\n%s", body)
	}
	if strings.Contains(body, "javascript:") || strings.Contains(body, "position:fixed") || strings.Contains(body, "http://insecure.example") {
		t.Fatalf("unsafe resolver values leaked into page:\n%s", body)
	}

	wl := httptest.NewRecorder()
	h.chal.Challenge(wl, r, engine.RequestMeta{Route: "whitelabel"}, engine.Decision{Action: engine.ActionPoW, Difficulty: 4})
	wlBody := wl.Body.String()
	if wl.Header().Get("X-Protected-By") != "" || strings.Contains(wlBody, "Protected by") {
		t.Fatalf("whitelabel route should hide header and attribution: hdr=%q", wl.Header().Get("X-Protected-By"))
	}
	if !strings.Contains(wlBody, "--accent:#2563eb") || !strings.Contains(wlBody, "https://status.example.com") {
		t.Fatalf("whitelabel route missing accent/notice:\n%s", wlBody)
	}
}
