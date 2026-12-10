package challenge

import (
	"strconv"
	"strings"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

// BindingKey builds a collision-free length-prefixed binding string over bindFields.
// strong reports whether at least one non-empty network/TLS signal (ja4, asn, or ip_prefix) contributed.
func BindingKey(meta engine.RequestMeta, bindFields []string) (key string, strong bool) {
	var b strings.Builder
	for _, field := range bindFields {
		val, isStrong := extractBindField(meta, field)
		strong = strong || (isStrong && val != "")
		b.WriteString(field)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(val)))
		b.WriteByte(':')
		b.WriteString(val)
		b.WriteByte(';')
	}
	return b.String(), strong
}

func extractBindField(meta engine.RequestMeta, field string) (string, bool) {
	switch field {
	case "ja4":
		return meta.JA4, true
	case "asn":
		if meta.ASN != 0 {
			return strconv.FormatUint(uint64(meta.ASN), 10), true
		}
		return "", true
	case "ip_prefix":
		if meta.Prefix.IsValid() {
			return meta.Prefix.String(), true
		}
		return "", true
	case "ua":
		return meta.UserAgent, false
	default:
		return "", false
	}
}

// ConfigHasStrongBinding reports whether static config can populate at least one network/TLS bind field (ADR-0003).
func ConfigHasStrongBinding(cfg config.Config) bool {
	hasTrusted := len(cfg.Identity.TrustedProxies) > 0
	for _, field := range cfg.Challenge.Token.BindFields {
		if field == "ip_prefix" ||
			(field == "ja4" && (cfg.Server.TLS.Enabled || (cfg.Identity.JA4Header != "" && hasTrusted))) ||
			(field == "asn" && (cfg.Identity.GeoIPASNMMDB != "" || cfg.Identity.GeoIP.ASN.Enabled() || (cfg.Identity.ASNHeader != "" && hasTrusted))) {
			return true
		}
	}
	return false
}
