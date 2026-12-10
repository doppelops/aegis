package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestGeoIPPresetsResolveAndValidate(t *testing.T) {
	for _, preset := range config.GeoIPASNPresetNames {
		src := config.GeoIPSourceConfig{Preset: preset}
		u, err := src.ResolvedURL("asn")
		if err != nil || !strings.HasPrefix(u, "https://") {
			t.Fatalf("ASN preset %q ResolvedURL = (%q, %v), want https URL", preset, u, err)
		}
		if src.EffectiveRefreshInterval() != config.DefaultGeoIPRefreshInterval {
			t.Fatalf("ASN preset %q default refresh = %v, want %v", preset, src.EffectiveRefreshInterval(), config.DefaultGeoIPRefreshInterval)
		}
		raw := validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: " + preset + "\n"
		if _, err := config.Decode(strings.NewReader(raw)); err != nil {
			t.Fatalf("Decode ASN preset %q: %v", preset, err)
		}
	}
	for _, preset := range config.GeoIPCountryPresetNames {
		src := config.GeoIPSourceConfig{Preset: preset}
		u, err := src.ResolvedURL("country")
		if err != nil || !strings.HasPrefix(u, "https://") {
			t.Fatalf("Country preset %q ResolvedURL = (%q, %v), want https URL", preset, u, err)
		}
		raw := validMinimalYAML + "identity:\n  geoip:\n    country:\n      preset: " + preset + "\n"
		if _, err := config.Decode(strings.NewReader(raw)); err != nil {
			t.Fatalf("Decode Country preset %q: %v", preset, err)
		}
	}
}

func TestGeoIPCustomURLAndRefresh(t *testing.T) {
	raw := validMinimalYAML + `identity:
  geoip:
    asn:
      url: https://example.com/asn.mmdb.gz
      refresh_interval: 12h
    country:
      url: http://127.0.0.1:8080/country.mmdb
      allow_insecure_http: true
      refresh_interval: 2h
`
	cfg, err := config.Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode valid custom GeoIP URLs: %v", err)
	}
	if got := cfg.Identity.GeoIP.ASN.EffectiveRefreshInterval(); got != 12*time.Hour {
		t.Fatalf("ASN refresh = %v, want 12h", got)
	}
	if got := cfg.Identity.GeoIP.Country.EffectiveRefreshInterval(); got != 2*time.Hour {
		t.Fatalf("Country refresh = %v, want 2h", got)
	}
}

func TestGeoIPRejectsInvalidConfigs(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name:    "unknown asn preset",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: bogus\n",
			wantErr: "unknown identity.geoip.asn.preset",
		},
		{
			name:    "country preset in asn slot",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: iptoasn-country\n",
			wantErr: "unknown identity.geoip.asn.preset",
		},
		{
			name:    "asn preset in country slot",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    country:\n      preset: iptoasn-asn\n",
			wantErr: "unknown identity.geoip.country.preset",
		},
		{
			name:    "both preset and url",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: iptoasn-asn\n      url: https://example.com/a.mmdb\n",
			wantErr: "cannot set both preset and url",
		},
		{
			name:    "both local file and remote preset",
			yaml:    validMinimalYAML + "identity:\n  geoip_asn_mmdb: /tmp/asn.mmdb\n  geoip:\n    asn:\n      preset: iptoasn-asn\n",
			wantErr: "cannot set both identity.geoip_asn_mmdb and identity.geoip.asn",
		},
		{
			name:    "both local country file and remote country",
			yaml:    validMinimalYAML + "identity:\n  geoip_country_mmdb: /tmp/country.mmdb\n  geoip:\n    country:\n      preset: iptoasn-country\n",
			wantErr: "cannot set both identity.geoip_country_mmdb and identity.geoip.country",
		},
		{
			name:    "allow_insecure_http with preset",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: iptoasn-asn\n      allow_insecure_http: true\n",
			wantErr: "allow_insecure_http is not allowed with preset",
		},
		{
			name:    "http url without allow_insecure_http",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      url: http://example.com/a.mmdb\n",
			wantErr: "must use https://",
		},
		{
			name:    "refresh_interval too short",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: iptoasn-asn\n      refresh_interval: 10m\n",
			wantErr: "must be in [1h,168h]",
		},
		{
			name:    "refresh_interval too long",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      preset: iptoasn-asn\n      refresh_interval: 200h\n",
			wantErr: "must be in [1h,168h]",
		},
		{
			name:    "refresh_interval without source",
			yaml:    validMinimalYAML + "identity:\n  geoip:\n    asn:\n      refresh_interval: 12h\n",
			wantErr: "require preset or url",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := config.Decode(strings.NewReader(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Decode err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}
