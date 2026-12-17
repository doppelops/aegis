package config

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ReputationConfig configures what Aegis notes about clients that prove themselves bad here: their
// address (IPv4, or IPv6 /56) and network (ASN), never URLs, headers, user agents or cookies.
type ReputationConfig struct {
	Enabled           bool       `yaml:"enabled" json:"enabled" doc:"Note the addresses and networks (ASNs) that prove themselves bad: trap hits, bots a challenge proved, WAF and fake-crawler blocks, automated bans, router drops (default true). Kept in memory only, bounded."`
	Share             bool       `yaml:"share" json:"share" doc:"Share confirmed bad IP and ASN sightings with the configured central hub (default true; nothing is sent while hub_url is empty). Set false to opt out of all outbound sharing."`
	ShareEUIPs        bool       `yaml:"share_eu_ips,omitempty" json:"share_eu_ips,omitzero" doc:"Include non-hosting (residential/mobile) IPs located in the EU/EEA, UK, or Switzerland, or whose country is unknown (default false). Off by default so only non-EU IPs, worldwide hosting/datacenter IPs, and ASN totals are sent. Enabling confirms you are the Data Controller with a lawful basis and accept compliance responsibility under the hub service terms."`
	HubURL            string     `yaml:"hub_url,omitempty" json:"hub_url,omitempty" doc:"Base URL of the central reputation hub (https:// required unless allow_insecure_http is true; empty disables outbound sends; server-only)."`
	AllowInsecureHTTP bool       `yaml:"allow_insecure_http,omitempty" json:"allow_insecure_http,omitzero" doc:"Allow plaintext http:// and loopback addresses for hub_url (local tests/mirrors only; server-only)."`
	HubInterval       Duration   `yaml:"hub_interval,omitempty" json:"hub_interval,omitempty" doc:"How often to push new sightings to the hub [1m,1h] (default 5m)."`
	InstallIDFile     string     `yaml:"install_id_file,omitempty" json:"install_id_file,omitempty" doc:"Optional 0600 file storing the random anonymous install ID sent with hub batches; empty uses a fresh per-run ID (server-only)."`
	Window            Duration   `yaml:"window" json:"window" doc:"How long a finding is kept after it was last seen [1h,168h] (default 24h)."`
	MaxIPs            int        `yaml:"max_ips" json:"max_ips" doc:"Most addresses kept [100,100000] (default 10000); the one seen longest ago goes first."`
	MaxASNs           int        `yaml:"max_asns" json:"max_asns" doc:"Most networks (ASNs) kept [16,10000] (default 2048)."`
	NeverReport       StringList `yaml:"never_report,omitempty" json:"never_report,omitempty" doc:"Addresses or CIDRs never noted, such as your own offices. Private, special-purpose, trusted proxy and Cloudflare addresses never are."`
}

func defaultReputation() ReputationConfig {
	return ReputationConfig{
		Enabled:     true,
		Share:       true,
		HubInterval: Duration(5 * time.Minute),
		Window:      Duration(24 * time.Hour),
		MaxIPs:      10000,
		MaxASNs:     2048,
	}
}

// Validate checks the limits, hub URL, install ID file, and never_report entries.
func (r ReputationConfig) Validate() error {
	switch {
	case time.Duration(r.Window) < time.Hour || time.Duration(r.Window) > 168*time.Hour:
		return errors.New("config: reputation.window must be in [1h,168h]")
	case r.MaxIPs < 100 || r.MaxIPs > 100000:
		return errors.New("config: reputation.max_ips must be in [100,100000]")
	case r.MaxASNs < 16 || r.MaxASNs > 10000:
		return errors.New("config: reputation.max_asns must be in [16,10000]")
	case time.Duration(r.HubInterval) < time.Minute || time.Duration(r.HubInterval) > time.Hour:
		return errors.New("config: reputation.hub_interval must be in [1m,1h]")
	case r.AllowInsecureHTTP && r.HubURL == "":
		return errors.New("config: reputation.allow_insecure_http requires reputation.hub_url")
	case strings.ContainsRune(r.InstallIDFile, 0):
		return errors.New("config: reputation.install_id_file must not contain NUL")
	}
	if r.HubURL != "" {
		if err := validateHubURL(r.HubURL, r.AllowInsecureHTTP); err != nil {
			return err
		}
	}
	_, err := r.Never()
	return err
}

func validateHubURL(raw string, allowHTTP bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("config: reputation.hub_url must be a valid absolute URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("config: reputation.hub_url must not contain credentials, query parameters, or fragments")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP {
			return errors.New("config: reputation.hub_url requires https:// (set allow_insecure_http: true only for local tests)")
		}
	default:
		return errors.New("config: reputation.hub_url scheme must be https")
	}
	return nil
}

// reputationEqual compares the restart-only reputation fields; share and share_eu_ips apply live.
func reputationEqual(a, b ReputationConfig) bool {
	return a.Enabled == b.Enabled &&
		a.HubURL == b.HubURL &&
		a.AllowInsecureHTTP == b.AllowInsecureHTTP &&
		a.HubInterval == b.HubInterval &&
		a.InstallIDFile == b.InstallIDFile &&
		a.Window == b.Window &&
		a.MaxIPs == b.MaxIPs &&
		a.MaxASNs == b.MaxASNs &&
		slices.Equal(a.NeverReport, b.NeverReport)
}

// Never is never_report parsed.
func (r ReputationConfig) Never() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(r.NeverReport))
	for _, raw := range r.NeverReport {
		p, err := ParseAddrOrPrefix(raw)
		if err != nil {
			return nil, fmt.Errorf("config: reputation.never_report: %w", err)
		}
		out = append(out, p)
	}
	return out, nil
}
