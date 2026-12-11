package config_test

import (
	"slices"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestSiteHosts(t *testing.T) {
	var c config.Config
	c.Server.Proxy.Routes = []config.RouteConfig{{Hosts: config.StringList{"shop.example.com", "*"}}}
	c.WebBotAuth.Hosts = []string{"Bots.example.com"}
	c.Server.ForwardAuth.AllowedRedirectHosts = []string{"app.example.com:8443", "bots.example.com", "*.example.com", "*"}
	if got, want := c.SiteHosts(), []string{"app.example.com", "bots.example.com", "shop.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("SiteHosts() = %v, want %v", got, want)
	}
}
