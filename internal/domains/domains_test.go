package domains_test

import (
	"slices"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/domains"
)

var t0 = time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

func TestBuildStatusesAndGrouping(t *testing.T) {
	rep := domains.Build(domains.Input{
		Sites: []domains.Site{
			{Name: "shop", Hosts: []string{"example.co.uk", "www.example.co.uk"}},
			{Name: "beta", Hosts: []string{"beta.example.co.uk"}, WatchOnly: true},
			{Name: "site", Hosts: []string{"*"}},
		},
		Traffic: map[string]domains.Traffic{
			"example.co.uk":         {Requests: 10, Challenged: 3, Blocked: 1, LastSeen: t0},
			"WWW.Example.co.uk:443": {Requests: 2, LastSeen: t0.Add(time.Minute)},
			"beta.example.co.uk":    {Requests: 1},
			"decoy.dev":             {Requests: 5},
			"203.0.113.9":           {Requests: 4},
		},
		Unmatched:       map[string]domains.Traffic{"stray.example.org": {Requests: 1}},
		CloudflareZones: []string{"example.co.uk", "quiet.net"},
		CloudflareHosts: []string{"shop2.example.co.uk", "*.example.co.uk"},
	})
	if rep.CatchAll != "site" || rep.Truncated != 0 {
		t.Fatalf("catch_all=%q truncated=%d", rep.CatchAll, rep.Truncated)
	}
	order, got := flatten(rep)
	want := []string{"example.org=unmatched", "decoy.dev=catch_all", "example.co.uk=not_set_up", "quiet.net=not_set_up", "=catch_all"}
	if !slices.Equal(order, want) {
		t.Fatalf("domains = %v, want %v", order, want)
	}
	assertHostnames(t, got)
	if h := got["example.co.uk"]; h.Requests != 10 || h.Challenged != 3 || h.Blocked != 1 {
		t.Errorf("example.co.uk traffic = %+v", h)
	}
	if h := got["www.example.co.uk"]; h.Requests != 2 || !h.LastSeen.Equal(t0.Add(time.Minute)) {
		t.Errorf("port and case not folded: %+v", h)
	}
	for _, pattern := range []string{"*", "*.example.co.uk"} { // the catch-all and a Cloudflare host pattern
		if _, ok := got[pattern]; ok {
			t.Errorf("pattern %q became a hostname", pattern)
		}
	}
	if i := slices.IndexFunc(rep.Domains, func(d domains.Domain) bool { return d.Domain == "example.co.uk" }); i < 0 || !rep.Domains[i].Cloudflare {
		t.Error("example.co.uk not marked as a Cloudflare zone")
	}
}

// flatten returns "domain=status" in report order and every hostname by name.
func flatten(rep domains.Report) ([]string, map[string]domains.Hostname) {
	order, got := []string{}, map[string]domains.Hostname{}
	for _, d := range rep.Domains {
		order = append(order, d.Domain+"="+string(d.Status))
		for _, h := range d.Hostnames {
			got[h.Host] = h
		}
	}
	return order, got
}

func TestBuildNoTrafficAndLimit(t *testing.T) {
	rep := domains.Build(domains.Input{
		Sites:           []domains.Site{{Name: "a", Hosts: []string{"a.example.com"}}},
		Traffic:         map[string]domains.Traffic{"junk1.test.example": {Requests: 9}, "junk2.test.example": {Requests: 1}},
		Unmatched:       map[string]domains.Traffic{"a.example.com": {Requests: 4}}, // 404s from before the site existed
		CloudflareHosts: []string{"cf.example.com"},
		MaxHostnames:    3,
	})
	if rep.Truncated != 1 || rep.CatchAll != "" {
		t.Fatalf("truncated=%d catch_all=%q, want 1 and none", rep.Truncated, rep.CatchAll)
	}
	_, seen := flatten(rep)
	if seen["a.example.com"].Status != domains.StatusNoTraffic || seen["cf.example.com"].Status != domains.StatusNotSetUp ||
		seen["junk1.test.example"].Status != domains.StatusUnmatched || len(seen) != 3 {
		t.Fatalf("kept %v, want the site's name (no traffic, old 404s ignored), the Cloudflare name, then the busiest stray", seen)
	}
}

func TestRegistered(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.co.uk": "example.co.uk", "example.net": "example.net", "a.b.pages.dev": "b.pages.dev",
		"203.0.113.9": "", "::1": "", "localhost": "",
	} {
		if got := domains.Registered(in); got != want {
			t.Errorf("Registered(%q) = %q, want %q", in, got, want)
		}
	}
}

func assertHostnames(t *testing.T, got map[string]domains.Hostname) {
	t.Helper()
	for host, w := range map[string]struct {
		site   string
		status domains.Status
	}{
		"example.co.uk":       {"shop", domains.StatusProtected},
		"www.example.co.uk":   {"shop", domains.StatusProtected},
		"beta.example.co.uk":  {"beta", domains.StatusWatchOnly},
		"shop2.example.co.uk": {"", domains.StatusNotSetUp},
		"decoy.dev":           {"site", domains.StatusCatchAll},
		"203.0.113.9":         {"site", domains.StatusCatchAll},
		"stray.example.org":   {"", domains.StatusUnmatched},
	} {
		if h := got[host]; h.Site != w.site || h.Status != w.status {
			t.Errorf("%s = site %q status %q, want %q %q", host, h.Site, h.Status, w.site, w.status)
		}
	}
}
