package challenge

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

const (
	maxLogoBytes   = 64 << 10
	maxNoticeBytes = 160
)

// branding is what challenge and block pages show besides the challenge or error message itself.
type branding struct {
	name           string
	logo           template.URL // data: URI, or "" for no logo
	attribution    engine.AttributionMode
	blockPage      bool
	responseHeader bool
	routeNames     map[string]string // route name -> display_name
}

func defaultBranding() *branding {
	return &branding{
		attribution:    engine.AttributionBadge,
		blockPage:      true,
		responseHeader: true,
	}
}

// SetBrandingResolvers installs plugin branding hooks applied in order on every rendered page.
func (c *Challenger) SetBrandingResolvers(resolvers []engine.BrandingResolver) {
	cp := slices.Clone(resolvers)
	c.brandResolvers.Store(&cp)
}

// PrepareBranding reads the logo file, branding parameters, and route display names from cfg
// without changing live pages until commit is invoked. A missing, oversized or non-image logo fails the load.
func (c *Challenger) PrepareBranding(cfg config.Config) (func(), error) {
	b := branding{
		name:           cfg.Challenge.Branding.Name,
		attribution:    cfg.Challenge.Branding.EffectiveAttribution(),
		blockPage:      cfg.Challenge.Branding.EffectiveBlockPage(),
		responseHeader: cfg.Challenge.Branding.EffectiveResponseHeader(),
		routeNames:     map[string]string{},
	}
	for _, rt := range cfg.Server.Proxy.Routes {
		if rt.DisplayName != "" {
			b.routeNames[rt.Name] = rt.DisplayName
		}
	}
	if path := cfg.Challenge.Branding.LogoFile; path != "" {
		logo, err := loadLogo(path)
		if err != nil {
			return nil, err
		}
		b.logo = logo
	}
	return func() { c.brand.Store(&b) }, nil
}

func loadLogo(path string) (template.URL, error) {
	raw, err := config.ReadBoundedRegularFile(path, maxLogoBytes)
	if err != nil {
		return "", fmt.Errorf("challenge.branding.logo_file %q: %w", path, err)
	}
	mime := http.DetectContentType(raw)
	switch {
	case strings.EqualFold(filepath.Ext(path), ".svg") && strings.Contains(string(raw), "<svg"):
		mime = "image/svg+xml" // shown through <img>, where SVG scripts never run
	case mime == "image/png" || mime == "image/jpeg" || mime == "image/gif" || mime == "image/webp":
	default:
		return "", fmt.Errorf("challenge.branding.logo_file %q: %s is not a PNG, JPEG, GIF, WebP or SVG image", path, mime)
	}
	// The data URI is built here from a checked image type and base64, so it is safe to mark as a URL.
	return template.URL("data:" + mime + ";base64," + base64.StdEncoding.EncodeToString(raw)), nil //nolint:gosec // see above
}

// resolveBranding builds the effective PageBranding for route and host, applying any registered
// BrandingResolvers and sanitizing every field before template or header emission.
func (c *Challenger) resolveBranding(route, host string) engine.PageBranding {
	b := c.brand.Load()
	if b == nil {
		b = defaultBranding()
	}
	pb := engine.PageBranding{
		Product:        engine.DefaultProductIdentity(),
		SiteName:       cmp.Or(b.routeNames[route], b.name, host),
		SiteLogo:       string(b.logo),
		Attribution:    b.attribution,
		BlockPage:      b.blockPage,
		ResponseHeader: b.responseHeader,
	}
	if resolvers := c.brandResolvers.Load(); resolvers != nil {
		for _, res := range *resolvers {
			if res != nil {
				pb = res.ResolveBranding(route, host, pb)
			}
		}
	}
	return sanitizePageBranding(pb, host)
}

func sanitizePageBranding(pb engine.PageBranding, fallbackHost string) engine.PageBranding {
	pb = pb.WithDefaults()
	pb.SiteName = cmp.Or(pb.SiteName, fallbackHost)
	switch pb.Attribution {
	case engine.AttributionBadge, engine.AttributionFooter, engine.AttributionNone:
	default:
		pb.Attribution = engine.AttributionBadge
	}
	if !safeHTTPSURL(pb.Product.URL) {
		pb.Product.URL = engine.DefaultBrandURL
	}
	if !safeHTTPSURL(pb.NoticeURL) {
		pb.NoticeURL = ""
	}
	if !safeDataImageURI(pb.SiteLogo) {
		pb.SiteLogo = ""
	}
	if !safeHexColor(pb.AccentColor) {
		pb.AccentColor = ""
	}
	if len(pb.NoticeText) > maxNoticeBytes {
		pb.NoticeText = pb.NoticeText[:maxNoticeBytes]
	}
	return pb
}

func safeHTTPSURL(raw string) bool {
	if raw == "" || strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f }) {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.User == nil
}

func safeDataImageURI(raw string) bool {
	return strings.HasPrefix(raw, "data:image/") && strings.Contains(raw, ";base64,") &&
		!strings.ContainsFunc(raw, func(r rune) bool { return r <= ' ' || r >= 0x7f || r == '"' || r == '\'' })
}

func safeHexColor(raw string) bool {
	if len(raw) != 4 && len(raw) != 7 || raw[0] != '#' {
		return false
	}
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func safeHeaderToken(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-'
	})
}

func safeHeaderValue(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r >= 0x7f })
}

// writeBrandHeader writes the version-free protection response header when enabled in pb.
func writeBrandHeader(w http.ResponseWriter, pb engine.PageBranding) {
	if !pb.ResponseHeader || !safeHeaderToken(pb.Product.HeaderName) || !safeHeaderValue(pb.Product.Name) {
		return
	}
	w.Header().Set(pb.Product.HeaderName, pb.Product.Name)
}

func brandingFields(pb engine.PageBranding) map[string]any {
	return map[string]any{
		"Name":           pb.SiteName,
		"Logo":           template.URL(pb.SiteLogo), //nolint:gosec // G203: validated data:image/ URI
		"Footer":         pb.Attribution != engine.AttributionNone,
		"ShowBadge":      pb.Attribution == engine.AttributionBadge,
		"ProductName":    pb.Product.Name,
		"ProductTagline": pb.Product.Tagline,
		"ProductURL":     template.URL(pb.Product.URL), //nolint:gosec // G203: validated https:// URL
		"AccentColor":    template.CSS(pb.AccentColor), //nolint:gosec // G203: validated #RGB/#RRGGBB hex
		"NoticeText":     pb.NoticeText,
		"NoticeURL":      template.URL(pb.NoticeURL), //nolint:gosec // G203: validated https:// URL
	}
}

// pageData is the template data for a challenge page. Host stays for custom templates written before Name.
// The Alg, Argon2* and *Fallback* values mirror the signed claims; they are zero for pow-sha256.
func (c *Challenger) pageData(pb engine.PageBranding, host, verifyURL, tok string, p challengePayload, cs *checkScripts) map[string]any {
	data := brandingFields(pb)
	data["VerifyURL"], data["Token"], data["Nonce"], data["Difficulty"], data["Host"] = verifyURL, tok, p.Nonce, p.Difficulty, host
	data["Alg"], data["Argon2MemKiB"], data["Argon2Time"], data["Argon2Parallelism"] = cmp.Or(p.Alg, algSHA256), p.MemKiB, p.Time, p.Parallelism
	data["WasmFallback"], data["FallbackDifficulty"], data["WasmURL"] = p.Fallback, p.FallbackDiff, c.WasmPath()
	data["CheckData"] = p.CheckData // each VerifyCheck's value for the page, by check name
	data["CheckScripts"] = cs.page(p.CheckData)
	data["HoldMS"] = p.HoldMS // > 0 only on the press-and-hold step of the challenge ladder
	return data
}
