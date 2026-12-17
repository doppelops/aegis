package reputation

import (
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

// euJurisdiction lists ISO 3166-1 alpha-2 country codes for EU-27, EEA (IS, LI, NO), the UK (GB,
// plus non-standard UK alias), and Switzerland (CH). Non-hosting IPs in these jurisdictions are
// never sent to a hub unless the operator explicitly enables reputation.share_eu_ips.
var euJurisdiction = map[string]struct{}{
	"AT": {}, "BE": {}, "BG": {}, "HR": {}, "CY": {}, "CZ": {}, "DK": {}, "EE": {}, "FI": {},
	"FR": {}, "DE": {}, "GR": {}, "HU": {}, "IE": {}, "IT": {}, "LV": {}, "LT": {}, "LU": {},
	"MT": {}, "NL": {}, "PL": {}, "PT": {}, "RO": {}, "SK": {}, "SI": {}, "ES": {}, "SE": {},
	"IS": {}, "LI": {}, "NO": {}, // EEA (non-EU)
	"GB": {}, "UK": {}, "CH": {}, // UK and Switzerland
}

// isEUCountry reports whether cc is in the EU/EEA/UK/Switzerland set.
func isEUCountry(cc string) bool {
	_, ok := euJurisdiction[strings.ToUpper(strings.TrimSpace(cc))]
	return ok
}

// allowIPForHub reports whether ip may be included in an outbound hub batch. When shareEUIPs is
// false (the default), hosting/datacenter IPs are allowed from anywhere, non-EU IPs with a known
// country are allowed, and non-hosting IPs in EU/EEA/UK/CH or with an unknown country are withheld.
func allowIPForHub(ip engine.ReputationIP, shareEUIPs bool) bool {
	if shareEUIPs || ip.Datacenter {
		return true
	}
	cc := strings.TrimSpace(ip.Country)
	return cc != "" && !isEUCountry(cc)
}
