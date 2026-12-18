package admin

import (
	"fmt"
	"reflect"
	"slices"

	"github.com/doppelops/aegis/internal/config"
)

// serverOnlyField is a setting the Control API (and so the console) may not change.
type serverOnlyField struct {
	name  string
	value any
}

// serverOnlyFields lists the settings that say where a secret is read from or sent, which TLS
// material is trusted, and which local files Aegis reads or writes. If the Control API could change
// them, a console login could make Aegis read any file it can read (keys, tokens) and send it to any
// server, or write to any file it can write. They change only by editing aegis.yaml on the server.
// The one exception is the connection endpoints (connections.go), which save a secret to a fixed
// file of Aegis's own and never send an already saved secret to a new destination.
func serverOnlyFields(c *config.Config) []serverOnlyField {
	return []serverOnlyField{
		// Where secrets are read from.
		{"server.admin.token_env", c.Server.Admin.TokenEnv},
		{"server.admin.token_file", c.Server.Admin.TokenFile},
		{"server.admin.read_tokens_env", c.Server.Admin.ReadTokensEnv},
		{"server.admin.read_tokens_file", c.Server.Admin.ReadTokensFile},
		{"server.admin.tls_key_file", c.Server.Admin.TLSKeyFile},
		{"server.admin.tls_key_env", c.Server.Admin.TLSKeyEnv},
		{"server.tls.key_file", c.Server.TLS.KeyFile},
		{"identity.trusted_secret_env", c.Identity.TrustedSecretEnv},
		{"identity.trusted_secret_file", c.Identity.TrustedSecretFile},
		{"challenge.token.signing_keys_file", c.Challenge.Token.SigningKeysFile},
		{"cloudflare.api_token_env", c.Cloudflare.APITokenEnv},
		{"cloudflare.api_token_file", c.Cloudflare.APITokenFile},
		{"store.redis.password_env", c.Store.Redis.PasswordEnv},
		{"store.redis.password_file", c.Store.Redis.PasswordFile},
		{"store.redis.tls_key_file", c.Store.Redis.TLSKeyFile},
		// Where secrets are sent, and whether that connection may be plaintext.
		{"cloudflare.api_base_url", c.Cloudflare.APIBaseURL},
		{"cloudflare.allow_insecure_http", c.Cloudflare.AllowInsecureHTTP},
		{"store.redis.addr", c.Store.Redis.Addr},
		{"store.redis.allow_insecure_plaintext", c.Store.Redis.AllowInsecurePlaintext},
		{"store.redis.tls_enabled", c.Store.Redis.TLSEnabled},
		// Which TLS certificates and certificate authorities are trusted.
		{"server.admin.mtls_client_ca_file", c.Server.Admin.MTLSClientCAFile},
		{"server.admin.mtls_client_ca_env", c.Server.Admin.MTLSClientCAEnv},
		{"server.admin.tls_cert_file", c.Server.Admin.TLSCertFile},
		{"server.admin.tls_cert_env", c.Server.Admin.TLSCertEnv},
		{"server.tls.cert_file", c.Server.TLS.CertFile},
		{"store.redis.tls_ca_file", c.Store.Redis.TLSCAFile},
		{"store.redis.tls_cert_file", c.Store.Redis.TLSCertFile},
		// Which local files Aegis reads or writes.
		{"store.path", c.Store.Path},
		{"server.admin.unix_socket", c.Server.Admin.UnixSocket},
		{"events.history.path", c.Events.History.Path},
		{"events.history.dsn_env", c.Events.History.DSNEnv},
		{"events.history.dsn_file", c.Events.History.DSNFile},
		{"events.history.table_prefix", c.Events.History.TablePrefix},
		{"events.outputs[].path", sortedSet(outputPaths(c.Events.Outputs))},
		{"policies.anubis_imports", sortedSet(c.Policies.AnubisImports)},
		{"challenge.templates_dir", c.Challenge.TemplatesDir},
		{"waf.rules_file", c.WAF.RulesFile},
		{"challenge.branding.logo_file", c.Challenge.Branding.LogoFile},
		{"identity.geoip_asn_mmdb", c.Identity.GeoIPASNMMDB},
		{"identity.geoip_country_mmdb", c.Identity.GeoIPCountryMMDB},
		{"identity.geoip.asn.url", c.Identity.GeoIP.ASN.URL},
		{"identity.geoip.asn.allow_insecure_http", c.Identity.GeoIP.ASN.AllowInsecureHTTP},
		{"identity.geoip.country.url", c.Identity.GeoIP.Country.URL},
		{"identity.geoip.country.allow_insecure_http", c.Identity.GeoIP.Country.AllowInsecureHTTP},
		{"feeds[].path", sortedSet(feedPaths(c.Feeds))},
		{"web_bot_auth.directories[].path", sortedSet(directoryPaths(c.WebBotAuth.Directories))},
		{"alerts.webhooks[].url", sortedSet(alertTargets(c.Alerts.Webhooks, func(w config.WebhookAlertConfig) string { return w.URL }))},
		{"alerts.webhooks[].url_env", sortedSet(alertTargets(c.Alerts.Webhooks, func(w config.WebhookAlertConfig) string { return w.URLEnv }))},
		{"alerts.webhooks[].url_file", sortedSet(alertTargets(c.Alerts.Webhooks, func(w config.WebhookAlertConfig) string { return w.URLFile }))},
		{"alerts.webhooks[].allow_insecure_http", sortedWebhookAllowHTTP(c.Alerts.Webhooks)},
		{"reputation.hub_url", c.Reputation.HubURL},
		{"reputation.allow_insecure_http", c.Reputation.AllowInsecureHTTP},
		{"reputation.install_id_file", c.Reputation.InstallIDFile},
	}
}

func outputPaths(outputs []config.EventOutputConfig) []string {
	var paths []string
	for _, o := range outputs {
		paths = append(paths, o.Path)
	}
	return paths
}

func feedPaths(feeds []config.FeedConfig) []string {
	var paths []string
	for _, f := range feeds {
		paths = append(paths, f.Path)
	}
	return paths
}

func directoryPaths(dirs []config.WebBotAuthDirectoryConfig) []string {
	var paths []string
	for _, d := range dirs {
		paths = append(paths, d.Path)
	}
	return paths
}

func alertTargets(webhooks []config.WebhookAlertConfig, pick func(config.WebhookAlertConfig) string) []string {
	var out []string
	for _, w := range webhooks {
		if v := pick(w); v != "" {
			out = append(out, w.Name+"\x00"+v)
		}
	}
	return out
}

func sortedWebhookAllowHTTP(webhooks []config.WebhookAlertConfig) []string {
	var out []string
	for _, w := range webhooks {
		if w.AllowInsecureHTTP {
			out = append(out, w.Name)
		}
	}
	return sortedSet(out)
}

// sortedSet returns the non-empty values sorted and deduplicated, so reordering a list is not a change.
func sortedSet(values []string) []string {
	out := slices.DeleteFunc(slices.Clone(values), func(s string) bool { return s == "" })
	if len(out) == 0 {
		return nil // so "no paths" compares equal however the list was written
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// serverOnlyChanges names the server-only settings next changes compared with live.
func serverOnlyChanges(live, next config.Config) []string {
	was, now := serverOnlyFields(&live), serverOnlyFields(&next)
	var changed []string
	for i := range was {
		if !reflect.DeepEqual(was[i].value, now[i].value) {
			changed = append(changed, was[i].name)
		}
	}
	return changed
}

// CheckServerOnlyFields refuses a Control API config that changes a server-only setting.
func CheckServerOnlyFields(live, next config.Config) error {
	if changed := serverOnlyChanges(live, next); len(changed) > 0 {
		return fmt.Errorf("config: %s can only be changed in aegis.yaml on the server, not through the Control API or console", changed[0])
	}
	return nil
}
