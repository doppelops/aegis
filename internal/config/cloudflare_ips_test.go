package config

import (
	"net/netip"
	"slices"
	"testing"
)

func TestExpandTrustedProxiesCloudflare(t *testing.T) {
	got := ExpandTrustedProxies([]string{"127.0.0.1/32", " Cloudflare "})
	if got[0] != "127.0.0.1/32" || len(got) != 1+len(cloudflareRanges) || !slices.Contains(got, "2606:4700::/32") {
		t.Fatalf("expanded = %v", got)
	}
	for _, raw := range CloudflareRanges() {
		if p, err := netip.ParsePrefix(raw); err != nil || p.Masked() != p {
			t.Fatalf("range %q is not a canonical prefix", raw)
		}
	}
	cfg := Default()
	cfg.Server.Proxy.Routes = []RouteConfig{{Name: "web", Upstream: "http://127.0.0.1:8081"}}
	cfg.Identity.TrustedProxies = StringList{"cloudflare"}
	cfg.Identity.ClientIPHeaders = StringList{"CF-Connecting-IP"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate with cloudflare preset: %v", err)
	}
	cfg.Identity.TrustedProxies = StringList{"cloudflar"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("a misspelled preset must fail validation")
	}
}

func TestValidateCloudflareZones(t *testing.T) {
	ok := Default().Cloudflare
	ok.Enabled = true
	ok.Zones = []CloudflareZoneConfig{{Name: "example.com", ZoneID: "z1", Hosts: StringList{"*.example.com"}}}
	if err := ValidateCloudflare(ok); err != nil {
		t.Fatalf("valid zones: %v", err)
	}
	for name, mutate := range map[string]func(*CloudflareConfig){
		"missing name":   func(c *CloudflareConfig) { c.Zones[0].Name = "" },
		"bad zone id":    func(c *CloudflareConfig) { c.Zones[0].ZoneID = "z/1" },
		"catch-all host": func(c *CloudflareConfig) { c.Zones[0].Hosts = StringList{"*"} },
		"duplicate zone": func(c *CloudflareConfig) { c.Zones = append(c.Zones, c.Zones[0]) },
		"bad account id": func(c *CloudflareConfig) { c.AccountID = "../evil" },
	} {
		cf := ok
		cf.Zones = slices.Clone(ok.Zones)
		mutate(&cf)
		if err := ValidateCloudflare(cf); err == nil {
			t.Errorf("%s: want a validation error", name)
		}
	}
}
