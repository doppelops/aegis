package engine

import "cmp"

// AttributionMode controls how product attribution appears on challenge and block pages.
type AttributionMode string

const (
	// AttributionBadge displays the prominent product badge and tagline (default).
	AttributionBadge AttributionMode = "badge"
	// AttributionFooter displays only the subtle footer attribution line.
	AttributionFooter AttributionMode = "footer"
	// AttributionNone hides product attribution (white-label).
	AttributionNone AttributionMode = "none"
)

// ProductIdentity describes the product name, tagline, link, and response header shown on
// visitor-facing pages. Defaults can be overridden at build time via -ldflags or at runtime
// through a registered BrandingResolver.
type ProductIdentity struct {
	Name       string // Product name shown on badges, footers, and optional response header.
	Tagline    string // Short descriptor displayed alongside the product name.
	URL        string // Click-through https:// URL for product attribution links.
	HeaderName string // Optional version-free response header name (e.g. "X-Protected-By").
}

// Default product identity values; overridable at build time via -ldflags.
var (
	DefaultBrandName       = "Aegis"
	DefaultBrandTagline    = "open-source bot protection"
	DefaultBrandURL        = "https://github.com/doppelops/aegis"
	DefaultBrandHeaderName = "X-Protected-By"
)

// DefaultProductIdentity returns the build's default ProductIdentity.
func DefaultProductIdentity() ProductIdentity {
	return ProductIdentity{
		Name:       DefaultBrandName,
		Tagline:    DefaultBrandTagline,
		URL:        DefaultBrandURL,
		HeaderName: DefaultBrandHeaderName,
	}
}

// PageBranding holds the resolved branding parameters passed to challenge and block page renderers.
type PageBranding struct {
	Product        ProductIdentity
	SiteName       string          // Visitor-facing site title (route display_name -> branding.name -> host).
	SiteLogo       string          // Validated inline data: image URI, or empty.
	Attribution    AttributionMode // badge, footer, or none.
	BlockPage      bool            // Render styled HTML for browser (Accept: text/html) 403/429 denials.
	ResponseHeader bool            // Emit Product.HeaderName: Product.Name on challenge and block responses.
	AccentColor    string          // Optional safe CSS hex accent color (#rgb or #rrggbb).
	NoticeText     string          // Optional short operator notice displayed on challenge/block pages.
	NoticeURL      string          // Optional https:// URL linked from NoticeText.
}

// WithDefaults fills empty ProductIdentity and Attribution fields with package defaults.
func (b PageBranding) WithDefaults() PageBranding {
	def := DefaultProductIdentity()
	b.Product.Name = cmp.Or(b.Product.Name, def.Name)
	b.Product.Tagline = cmp.Or(b.Product.Tagline, def.Tagline)
	b.Product.URL = cmp.Or(b.Product.URL, def.URL)
	b.Product.HeaderName = cmp.Or(b.Product.HeaderName, def.HeaderName)
	b.Attribution = cmp.Or(b.Attribution, AttributionBadge)
	return b
}

// BrandingResolver lets a plugin adjust or enforce page branding per route and host (for example,
// white-label overrides or per-tenant themes in a hosted deployment).
type BrandingResolver interface {
	ResolveBranding(route, host string, base PageBranding) PageBranding
}
