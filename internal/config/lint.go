package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"
)

// hostRoutedPlatforms are hosting platforms that pick the site by the Host header. A route sending
// them the visitor's Host instead of the platform's own name fails (Cloudflare answers error 1000).
var hostRoutedPlatforms = []string{
	"pages.dev", "workers.dev", "onrender.com", "fly.dev", "run.app",
	"vercel.app", "netlify.app", "herokuapp.com", "azurewebsites.net",
}

// Lint returns warnings about settings that load fine but are probably wrong. Unlike Validate it
// never blocks loading; callers log the warnings and return them from the Control API.
func (c Config) Lint() []string {
	var out []string
	out = append(out, c.lintUpstreams()...)
	out = append(out, c.lintTrustedProxies()...)
	out = append(out, c.lintSharedCloudflare()...)
	out = append(out, c.lintUnreachableRoutes()...)
	out = append(out, c.lintWebBotAuth()...)
	if c.Traps.Enabled && c.Server.Mode == "forward-auth" {
		out = append(out, "traps are enabled but server.mode is forward-auth: trap paths only work in proxy mode")
	}
	if c.WAF.Enabled && c.Server.Mode == "forward-auth" {
		out = append(out, "waf is enabled but server.mode is forward-auth: the web application firewall only works in proxy mode")
	}
	if c.Alerts.Enabled && len(c.Alerts.Webhooks) == 0 {
		out = append(out, "alerts.enabled is true, but alerts.webhooks is empty: add webhook destinations in aegis.yaml on the server")
	}
	for _, k := range c.ignoredKeys {
		why := "Aegis no longer writes to Cloudflare (ADR-0012)"
		if k == removedCrowdSecKey {
			why = "CrowdSec support was removed, so its decisions no longer apply"
		}
		out = append(out, k+" is no longer used and was ignored: "+why+"; delete it from aegis.yaml (saving from the console does this)")
	}
	if c.Server.Enforcement == "shadow" && len(c.Server.Proxy.Routes) > 1 {
		out = append(out, "server.enforcement is shadow, so every route is watch-only; to watch one new site while the others enforce, set enforcement: shadow on that route instead")
	}
	return out
}

func (c Config) lintUpstreams() []string {
	var out []string
	for _, rt := range c.Server.Proxy.Routes {
		if rt.RewriteHost {
			continue
		}
		u, err := url.Parse(rt.Upstream)
		if err != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		for _, p := range hostRoutedPlatforms {
			if host == p || strings.HasSuffix(host, "."+p) {
				out = append(out, fmt.Sprintf("route %q: upstream %s is on %s, which routes by Host header; set rewrite_host: true or the platform will not find the site (Cloudflare error 1000)", rt.Name, host, p))
				break
			}
		}
	}
	return out
}

// lintSharedCloudflare warns that Cloudflare's ranges are shared by every Cloudflare customer.
func (c Config) lintSharedCloudflare() []string {
	if c.Identity.TrustedSecretHeader != "" || !slices.ContainsFunc(c.Identity.TrustedProxies, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), TrustedProxyCloudflare)
	}) {
		return nil
	}
	return []string{"identity.trusted_proxies trusts all of Cloudflare, which other Cloudflare customers can also send from: set identity.trusted_secret_header, or require your zone's client certificate (Authenticated Origin Pulls) in front of Aegis"}
}

func (c Config) lintTrustedProxies() []string {
	id := c.Identity
	if len(id.ClientIPHeaders) == 0 || id.ProxyProtocol {
		return nil
	}
	for _, raw := range id.TrustedProxies {
		p, err := netip.ParsePrefix(strings.TrimSpace(raw))
		if err != nil || !p.Addr().IsLoopback() {
			return nil
		}
	}
	return []string{fmt.Sprintf("identity.client_ip_headers lists %s, but identity.trusted_proxies holds only loopback addresses: the header will be ignored and every visitor will appear as the proxy's address; add the network your proxy or tunnel connects from", strings.Join(id.ClientIPHeaders, ", "))}
}

func (c Config) lintUnreachableRoutes() []string {
	var out []string
	routes := c.Server.Proxy.Routes
	for j := 1; j < len(routes); j++ {
		for i := range j {
			if hostsCover(routes[i].Hosts, routes[j].Hosts) && pathsCover(routes[i].Paths, routes[j].Paths) {
				out = append(out, fmt.Sprintf("route %q is never used: route %q comes first and matches everything it matches; move it below or narrow route %q", routes[j].Name, routes[i].Name, routes[i].Name))
				break
			}
		}
	}
	return out
}

func matchesAll(patterns []string, all ...string) bool {
	return len(patterns) == 0 || slices.ContainsFunc(patterns, func(p string) bool { return slices.Contains(all, p) })
}

// hostsCover reports whether every host b matches is also matched by a.
func hostsCover(a, b []string) bool {
	if matchesAll(a, "*") {
		return true
	}
	if matchesAll(b, "*") {
		return false
	}
	return !slices.ContainsFunc(b, func(h string) bool {
		return !slices.ContainsFunc(a, func(x string) bool { return strings.EqualFold(x, h) })
	})
}

// pathsCover reports whether every path b matches is also matched by a.
func pathsCover(a, b []string) bool {
	if matchesAll(a, "*", "/*") {
		return true
	}
	if matchesAll(b, "*", "/*") {
		return false
	}
	return !slices.ContainsFunc(b, func(q string) bool {
		return !slices.ContainsFunc(a, func(p string) bool { return pathPatternCovers(p, q) })
	})
}

// pathPatternCovers reports whether route path pattern p matches every path pattern q matches.
func pathPatternCovers(p, q string) bool {
	if p == q {
		return true
	}
	prefix, ok := strings.CutSuffix(p, "/*")
	if !ok {
		return false
	}
	qBase, _ := strings.CutSuffix(q, "/*")
	return qBase == prefix || strings.HasPrefix(qBase, prefix+"/")
}
