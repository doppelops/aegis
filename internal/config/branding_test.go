package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestValidateDisplayNames(t *testing.T) {
	for _, tc := range []struct {
		name, brand, display string
		ok                   bool
	}{
		{"empty", "", "", true},
		{"plain", "Shop & Co", "The Blog", true},
		{"64 runes", strings.Repeat("é", 64), "", true},
		{"too long", strings.Repeat("a", 65), "", false},
		{"control char", "a\nb", "", false},
		{"route too long", "", strings.Repeat("a", 65), false},
	} {
		cfg := lintCfg(config.RouteConfig{Name: "web", Upstream: "http://127.0.0.1:8081", DisplayName: tc.display})
		cfg.Challenge.Branding.Name = tc.brand
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v, want ok=%t", tc.name, err, tc.ok)
		}
	}
}

func TestBrandingParametersAndDefaults(t *testing.T) {
	def := config.Default().Challenge.Branding
	if def.EffectiveAttribution() != engine.AttributionBadge || !def.EffectiveBlockPage() || !def.EffectiveResponseHeader() {
		t.Fatalf("unexpected defaults: attr=%q block=%t hdr=%t", def.EffectiveAttribution(), def.EffectiveBlockPage(), def.EffectiveResponseHeader())
	}
	legacy := config.BrandingConfig{HideFooter: true}
	if legacy.EffectiveAttribution() != engine.AttributionNone {
		t.Fatalf("hide_footer=true attribution = %q, want none", legacy.EffectiveAttribution())
	}
	for _, tc := range []struct {
		attr string
		ok   bool
	}{
		{"", true},
		{"badge", true},
		{"footer", true},
		{"none", true},
		{"custom", false},
	} {
		cfg := lintCfg(config.RouteConfig{Name: "web", Upstream: "http://127.0.0.1:8081"})
		cfg.Challenge.Branding.Attribution = tc.attr
		if err := cfg.Validate(); (err == nil) != tc.ok {
			t.Errorf("attribution=%q: Validate() = %v, want ok=%t", tc.attr, err, tc.ok)
		}
	}
	raw := "version: 1\nserver:\n  proxy:\n    routes:\n      - name: web\n        hosts: [example.com]\n        upstream: http://127.0.0.1:8081\nchallenge:\n  branding:\n    attribution: footer\n    block_page: false\n    response_header: false\n"
	cfg, err := config.DecodeRaw(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("DecodeRaw: %v", err)
	}
	if cfg.Challenge.Branding.EffectiveAttribution() != engine.AttributionFooter || cfg.Challenge.Branding.EffectiveBlockPage() || cfg.Challenge.Branding.EffectiveResponseHeader() {
		t.Fatalf("decoded branding = %+v", cfg.Challenge.Branding)
	}
}
