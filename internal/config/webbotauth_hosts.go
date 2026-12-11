package config

import (
	"net"
	"strings"
)

// AuthorityHost reduces a Host header or configured hostname to a comparable form: lower case,
// without port, brackets or trailing dot.
func AuthorityHost(authority string) string {
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		host = strings.Trim(authority, "[]")
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// EffectiveWebBotAuth returns the Web Bot Auth settings with Hosts filled in from the proxy routes
// when the operator did not list any.
func (c Config) EffectiveWebBotAuth() WebBotAuthConfig {
	w := c.WebBotAuth
	if len(w.Hosts) > 0 {
		return w
	}
	for _, rt := range c.Server.Proxy.Routes {
		for _, h := range rt.Hosts {
			if h != "*" && h != "" {
				w.Hosts = append(w.Hosts, h)
			}
		}
	}
	return w
}

func (c Config) lintWebBotAuth() []string {
	if !c.WebBotAuth.Enabled || len(c.EffectiveWebBotAuth().Hosts) > 0 {
		return nil
	}
	return []string{"web_bot_auth is enabled, but Aegis does not know your hostnames, so no bot signature is accepted: list them in web_bot_auth.hosts"}
}
