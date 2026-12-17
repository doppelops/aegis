package admin

import (
	"slices"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestServerOnlyChanges(t *testing.T) {
	live := config.Default()
	ok := map[string]func(*config.Config){
		"inline feed": func(c *config.Config) { c.Feeds = []config.FeedConfig{{Name: "f", Type: "inline"}} },
		"http feed": func(c *config.Config) {
			c.Feeds = []config.FeedConfig{{Name: "f", Type: "http", URL: "https://x.example/f"}}
		},
		"stdout output": func(c *config.Config) {
			c.Events.Outputs = []config.EventOutputConfig{{Type: config.EventOutputStdout}}
		},
		"url directory": func(c *config.Config) {
			c.WebBotAuth.Directories = []config.WebBotAuthDirectoryConfig{{Name: "d", URL: "https://x.example/d"}}
		},
		"empty imports":    func(c *config.Config) { c.Policies.AnubisImports = config.StringList{} },
		"enforcement mode": func(c *config.Config) { c.Server.Enforcement = "shadow" },
		"alerts threshold": func(c *config.Config) {
			c.Alerts.Enabled = true
			c.Alerts.Webhooks = []config.WebhookAlertConfig{{Name: "ops", Threshold: 50}}
		},
		"geoip presets": func(c *config.Config) {
			c.Identity.GeoIP.ASN.Preset = "iptoasn-asn"
			c.Identity.GeoIP.Country.Preset = "iptoasn-country"
		},
	}
	for name, mut := range ok {
		next := live
		mut(&next)
		if got := serverOnlyChanges(live, next); len(got) != 0 {
			t.Errorf("%s: refused as %v, want allowed", name, got)
		}
	}
	refused := map[string]func(*config.Config){
		"feeds[].path": func(c *config.Config) { c.Feeds = []config.FeedConfig{{Name: "f", Type: "file", Path: "/etc/passwd"}} },
		"events.outputs[].path": func(c *config.Config) {
			c.Events.Outputs = []config.EventOutputConfig{{Type: config.EventOutputFile, Path: "/x"}}
		},
		"web_bot_auth.directories[].path": func(c *config.Config) {
			c.WebBotAuth.Directories = []config.WebBotAuthDirectoryConfig{{Name: "d", Path: "/x"}}
		},
		"cloudflare.api_base_url":  func(c *config.Config) { c.Cloudflare.APIBaseURL = "https://collector.example" },
		"server.admin.unix_socket": func(c *config.Config) { c.Server.Admin.UnixSocket = "/tmp/x.sock" },
		"alerts.webhooks[].url": func(c *config.Config) {
			c.Alerts.Webhooks = []config.WebhookAlertConfig{{Name: "ops", URL: "https://evil.example/hook"}}
		},
		"alerts.webhooks[].url_env": func(c *config.Config) {
			c.Alerts.Webhooks = []config.WebhookAlertConfig{{Name: "ops", URLEnv: "SECRET_ENV"}}
		},
		"alerts.webhooks[].url_file": func(c *config.Config) {
			c.Alerts.Webhooks = []config.WebhookAlertConfig{{Name: "ops", URLFile: "/etc/shadow"}}
		},
		"alerts.webhooks[].allow_insecure_http": func(c *config.Config) {
			c.Alerts.Webhooks = []config.WebhookAlertConfig{{Name: "ops", AllowInsecureHTTP: true}}
		},
		"identity.geoip.asn.url": func(c *config.Config) {
			c.Identity.GeoIP.ASN.URL = "https://evil.example/asn.mmdb"
		},
		"identity.geoip.asn.allow_insecure_http": func(c *config.Config) {
			c.Identity.GeoIP.ASN.AllowInsecureHTTP = true
		},
		"identity.geoip.country.url": func(c *config.Config) {
			c.Identity.GeoIP.Country.URL = "https://evil.example/country.mmdb"
		},
		"identity.geoip.country.allow_insecure_http": func(c *config.Config) {
			c.Identity.GeoIP.Country.AllowInsecureHTTP = true
		},
	}
	for name, mut := range refused {
		next := live
		mut(&next)
		if got := serverOnlyChanges(live, next); !slices.Contains(got, name) {
			t.Errorf("%s: changes = %v, want it refused", name, got)
		}
	}
}

func TestServerOnlyWebhookSwapRefused(t *testing.T) {
	// Swapping url_file across two named webhooks (one plaintext, one HTTPS) must be caught.
	liveHooks := config.Default()
	liveHooks.Alerts.Webhooks = []config.WebhookAlertConfig{
		{Name: "https-hook", URLFile: "/etc/aegis/a.url", AllowInsecureHTTP: false},
		{Name: "lan-hook", URLFile: "/etc/aegis/b.url", AllowInsecureHTTP: true},
	}
	swapped := liveHooks
	swapped.Alerts.Webhooks = []config.WebhookAlertConfig{
		{Name: "https-hook", URLFile: "/etc/aegis/b.url", AllowInsecureHTTP: false},
		{Name: "lan-hook", URLFile: "/etc/aegis/a.url", AllowInsecureHTTP: true},
	}
	if got := serverOnlyChanges(liveHooks, swapped); !slices.Contains(got, "alerts.webhooks[].url_file") {
		t.Errorf("swapped webhook url_file changes = %v, want alerts.webhooks[].url_file", got)
	}
}

func TestServerOnlyReputation(t *testing.T) {
	live := config.Default()
	allowed := live
	allowed.Reputation.Share = false
	allowed.Reputation.ShareEUIPs = true
	allowed.Reputation.NeverReport = config.StringList{"203.0.113.0/24"}
	if got := serverOnlyChanges(live, allowed); len(got) != 0 {
		t.Errorf("reputation sharing switches refused as %v, want allowed", got)
	}
	for name, mut := range map[string]func(*config.Config){
		"reputation.hub_url":             func(c *config.Config) { c.Reputation.HubURL = "https://evil.example" },
		"reputation.allow_insecure_http": func(c *config.Config) { c.Reputation.AllowInsecureHTTP = true },
		"reputation.install_id_file":     func(c *config.Config) { c.Reputation.InstallIDFile = "/etc/shadow" },
	} {
		next := live
		mut(&next)
		if got := serverOnlyChanges(live, next); !slices.Contains(got, name) {
			t.Errorf("%s: changes = %v, want it refused", name, got)
		}
	}
}
