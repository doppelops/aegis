package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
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
