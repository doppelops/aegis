package challenge

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"html/template"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/doppelops/aegis/internal/config"
)

const maxLogoBytes = 64 << 10

// branding is what the challenge page shows besides the challenge itself.
type branding struct {
	name       string
	logo       template.URL // data: URI, or "" for no logo
	hideFooter bool
	routeNames map[string]string // route name -> display_name
}

// PrepareBranding reads the logo file and route display names from cfg without changing live pages until
// commit is invoked. A missing, oversized or non-image logo fails the load.
func (c *Challenger) PrepareBranding(cfg config.Config) (func(), error) {
	b := branding{name: cfg.Challenge.Branding.Name, hideFooter: cfg.Challenge.Branding.HideFooter, routeNames: map[string]string{}}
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

// pageData is the template data for a challenge page. Host stays for custom templates written before Name.
// The Alg, Argon2* and *Fallback* values mirror the signed claims; they are zero for pow-sha256.
func (c *Challenger) pageData(route, host, verifyURL, tok string, p challengePayload) map[string]any {
	b := c.brand.Load()
	name := cmp.Or(b.routeNames[route], b.name, host)
	return map[string]any{
		"VerifyURL": verifyURL, "Token": tok, "Nonce": p.Nonce, "Difficulty": p.Difficulty, "Host": host,
		"Name": name, "Logo": b.logo, "Footer": !b.hideFooter,
		"Alg": cmp.Or(p.Alg, algSHA256), "Argon2MemKiB": p.MemKiB, "Argon2Time": p.Time, "Argon2Parallelism": p.Parallelism,
		"WasmFallback": p.Fallback, "FallbackDifficulty": p.FallbackDiff, "WasmURL": c.WasmPath(),
		"CheckData": p.CheckData, // each VerifyCheck's value for the page, by check name
		"HoldMS":    p.HoldMS,    // > 0 only on the press-and-hold step of the challenge ladder
	}
}
