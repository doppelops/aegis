package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func lintCfg(routes ...config.RouteConfig) config.Config {
	cfg := config.Default()
	cfg.Server.Proxy.Routes = routes
	return cfg
}

func route(name, upstream string, hosts, paths []string) config.RouteConfig {
	return config.RouteConfig{Name: name, Upstream: upstream, Hosts: hosts, Paths: paths}
}

func TestLintCleanConfig(t *testing.T) {
	cfg := lintCfg(
		route("a", "https://a.pages.dev", []string{"a.example"}, nil),
		route("api", "http://api:8080", []string{"b.example"}, []string{"/api/*"}),
		route("b", "http://b:8080", []string{"b.example"}, nil),
		route("rest", "http://origin:80", []string{"*"}, nil),
	)
	cfg.Server.Proxy.Routes[0].RewriteHost = true
	if got := cfg.Lint(); len(got) != 0 {
		t.Fatalf("Lint() = %q, want none", got)
	}
}

func TestLintFindings(t *testing.T) {
	cases := map[string]struct {
		cfg  func() config.Config
		want string
	}{
		"platform upstream without rewrite_host": {func() config.Config {
			return lintCfg(route("site", "https://shop.pages.dev", []string{"shop.example"}, nil))
		}, `route "site": upstream shop.pages.dev is on pages.dev`},
		"workers.dev subdomain": {func() config.Config {
			return lintCfg(route("w", "https://x.me.workers.dev", []string{"w.example"}, nil))
		}, "is on workers.dev"},
		"client ip header with loopback-only trust": {func() config.Config {
			cfg := lintCfg(route("a", "http://a:80", nil, nil))
			cfg.Identity.ClientIPHeaders = config.StringList{"CF-Connecting-IP"}
			return cfg
		}, "holds only loopback"},
		"catch-all before a site": {func() config.Config {
			return lintCfg(route("all", "http://o:80", []string{"*"}, nil), route("site", "http://s:80", []string{"s.example"}, nil))
		}, `route "site" is never used: route "all" comes first`},
		"wider path first": {func() config.Config {
			return lintCfg(route("app", "http://o:80", []string{"a.example"}, []string{"/app/*"}), route("admin", "http://s:80", []string{"a.example"}, []string{"/app/admin/*"}))
		}, `route "admin" is never used`},
		"global shadow with several routes": {func() config.Config {
			cfg := lintCfg(route("a", "http://a:80", []string{"a.example"}, nil), route("b", "http://b:80", []string{"b.example"}, nil))
			cfg.Server.Enforcement = "shadow"
			return cfg
		}, "every route is watch-only"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got := tc.cfg().Lint()
			if len(got) != 1 || !strings.Contains(got[0], tc.want) {
				t.Fatalf("Lint() = %q, want one warning containing %q", got, tc.want)
			}
		})
	}
}

func TestLintTrustedNetworkSilencesWarning(t *testing.T) {
	cfg := lintCfg(route("a", "http://a:80", nil, nil))
	cfg.Identity.ClientIPHeaders = config.StringList{"CF-Connecting-IP"}
	cfg.Identity.TrustedProxies = config.StringList{"127.0.0.1/32", "10.213.77.0/24"}
	if got := cfg.Lint(); len(got) != 0 {
		t.Fatalf("Lint() = %q, want none", got)
	}
}
