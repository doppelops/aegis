package config

import (
	"errors"
	"fmt"
	"slices"
	"time"
)

const (
	// DefaultGeoIPRefreshInterval is the default background refresh cadence for auto-fetched MMDBs.
	DefaultGeoIPRefreshInterval = 24 * time.Hour
	minGeoIPRefreshInterval     = time.Hour
	maxGeoIPRefreshInterval     = 7 * 24 * time.Hour
)

const geoIPBaseURL = "https://github.com/sapics/ip-location-db/releases/download/latest/"

// GeoIPASNPresetNames lists built-in keyless ASN MMDB presets in documentation order.
var GeoIPASNPresetNames = []string{"iptoasn-asn", "origin-asn", "dbip-asn"}

// GeoIPCountryPresetNames lists built-in keyless Country MMDB presets in documentation order.
var GeoIPCountryPresetNames = []string{"iptoasn-country", "server-country", "dbip-country"}

func lookupGeoIPPresetURL(kind, preset string) (string, error) {
	var allowed []string
	switch kind {
	case "asn":
		allowed = GeoIPASNPresetNames
	case "country":
		allowed = GeoIPCountryPresetNames
	default:
		return "", fmt.Errorf("config: unknown geoip slot %q", kind)
	}
	if slices.Contains(allowed, preset) {
		return geoIPBaseURL + preset + ".mmdb", nil
	}
	return "", fmt.Errorf("config: unknown identity.geoip.%s.preset %q (allowed: %v)", kind, preset, allowed)
}

// GeoIPConfig configures optional auto-fetched remote MMDB databases held in memory.
type GeoIPConfig struct {
	ASN     GeoIPSourceConfig `yaml:"asn,omitempty" json:"asn,omitzero" doc:"Optional auto-fetched ASN MMDB source (built-in preset or custom HTTPS URL)."`
	Country GeoIPSourceConfig `yaml:"country,omitempty" json:"country,omitzero" doc:"Optional auto-fetched Country MMDB source (built-in preset or custom HTTPS URL)."`
}

// GeoIPSourceConfig describes one remote MMDB source (either a built-in preset or a custom URL).
type GeoIPSourceConfig struct {
	Preset            string   `yaml:"preset,omitempty" json:"preset,omitempty" doc:"Built-in keyless MMDB preset: iptoasn-asn, origin-asn, dbip-asn (for asn) or iptoasn-country, server-country, dbip-country (for country)."`
	URL               string   `yaml:"url,omitempty" json:"url,omitempty" doc:"Custom HTTPS URL to a .mmdb or .mmdb.gz database (server-only)."`
	RefreshInterval   Duration `yaml:"refresh_interval,omitempty" json:"refresh_interval,omitzero" doc:"Background refresh interval in [1h, 168h] (default 24h)."`
	AllowInsecureHTTP bool     `yaml:"allow_insecure_http,omitempty" json:"allow_insecure_http,omitzero" doc:"Allow http:// for custom url (local tests/mirrors only; server-only)."`
}

// Enabled reports whether a preset or custom URL is configured.
func (s GeoIPSourceConfig) Enabled() bool {
	return s.Preset != "" || s.URL != ""
}

// EffectiveRefreshInterval returns the configured refresh interval or DefaultGeoIPRefreshInterval.
func (s GeoIPSourceConfig) EffectiveRefreshInterval() time.Duration {
	if s.RefreshInterval > 0 {
		return s.RefreshInterval.Duration()
	}
	return DefaultGeoIPRefreshInterval
}

// ResolvedURL returns the concrete download URL for an ASN or Country GeoIP source.
// kind must be "asn" or "country".
func (s GeoIPSourceConfig) ResolvedURL(kind string) (string, error) {
	if !s.Enabled() {
		return "", nil
	}
	if s.Preset != "" {
		return lookupGeoIPPresetURL(kind, s.Preset)
	}
	return s.URL, nil
}

func (id IdentityConfig) validateGeoIP() error {
	if err := validateGeoIPSlot("asn", id.GeoIPASNMMDB, id.GeoIP.ASN); err != nil {
		return err
	}
	return validateGeoIPSlot("country", id.GeoIPCountryMMDB, id.GeoIP.Country)
}

func validateGeoIPSlot(kind, localPath string, src GeoIPSourceConfig) error {
	prefix := "identity.geoip." + kind
	if !src.Enabled() {
		if src.RefreshInterval != 0 || src.AllowInsecureHTTP {
			return fmt.Errorf("config: %s.refresh_interval and allow_insecure_http require preset or url", prefix)
		}
		return nil
	}
	if localPath != "" {
		return fmt.Errorf("config: cannot set both identity.geoip_%s_mmdb and %s", kind, prefix)
	}
	if err := validateGeoIPSource(kind, prefix, src); err != nil {
		return err
	}
	return validateGeoIPRefresh(prefix, src.RefreshInterval)
}

func validateGeoIPSource(kind, prefix string, src GeoIPSourceConfig) error {
	if src.Preset != "" && src.URL != "" {
		return fmt.Errorf("config: %s cannot set both preset and url", prefix)
	}
	if src.Preset == "" {
		if err := ValidateFeedURL(src.URL, src.AllowInsecureHTTP); err != nil {
			return fmt.Errorf("config: %s.url: %w", prefix, err)
		}
		return nil
	}
	if src.AllowInsecureHTTP {
		return fmt.Errorf("config: %s.allow_insecure_http is not allowed with preset", prefix)
	}
	_, err := lookupGeoIPPresetURL(kind, src.Preset)
	return err
}

func validateGeoIPRefresh(prefix string, refresh Duration) error {
	if refresh == 0 {
		return nil
	}
	if d := refresh.Duration(); d < minGeoIPRefreshInterval || d > maxGeoIPRefreshInterval {
		return fmt.Errorf("config: %s.refresh_interval must be in [1h,168h]", prefix)
	}
	return nil
}

// ValidateGeoIPURL verifies a remote GeoIP MMDB URL using the same HTTPS and syntax rules as feeds.
func ValidateGeoIPURL(raw string, allowInsecureHTTP bool) error {
	if err := ValidateFeedURL(raw, allowInsecureHTTP); err != nil {
		return errors.New("geoip " + err.Error())
	}
	return nil
}
