package config

import (
	"slices"
	"strings"
)

// SiteHosts returns the hostnames the operator listed: on proxy routes, in web_bot_auth.hosts and
// as forward-auth redirect targets. Wildcards are left out.
func (c Config) SiteHosts() []string {
	listed := slices.Concat([]string(c.WebBotAuth.Hosts), []string(c.Server.ForwardAuth.AllowedRedirectHosts))
	for _, rt := range c.Server.Proxy.Routes {
		listed = append(listed, rt.Hosts...)
	}
	var hosts []string
	for _, h := range listed {
		if h != "" && !strings.Contains(h, "*") {
			hosts = append(hosts, AuthorityHost(h))
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts)
}
