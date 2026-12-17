package ingress_test

import (
	"net/netip"
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

type stubEntityResolver struct{ e engine.Entity }

func (s stubEntityResolver) ResolveEntity(engine.RequestMeta, engine.Decision) (engine.Entity, bool) {
	return s.e, s.e.ID != ""
}

func entityOf(meta engine.RequestMeta, dec engine.Decision) engine.Entity {
	return ingress.NewEvent(engine.EventRequestAllowed, meta, dec, "").Entity()
}

func TestEventsNameTheirEntity(t *testing.T) {
	const chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	const applebot = "Mozilla/5.0 (Macintosh) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15 (Applebot/0.1)"
	v4, v6a, v6b := netip.MustParseAddr("203.0.113.9"), netip.MustParseAddr("2001:db8:1:2::10"), netip.MustParseAddr("2001:db8:1:3::99")
	p6 := netip.MustParsePrefix("2001:db8:1::/56")
	t.Cleanup(func() { ingress.SetEntityResolvers(nil) })
	ingress.SetEntityResolvers([]engine.EntityResolver{nil, stubEntityResolver{}, stubEntityResolver{engine.Entity{ID: "visitor:spoof", Kind: engine.EntityCluster}}})

	cases := []struct {
		name string
		meta engine.RequestMeta
		dec  engine.Decision
		want engine.Entity
	}{
		{"verified crawler", engine.RequestMeta{UserAgent: applebot, ClientIP: v4}, decisionWithTags("feed:safelist", "crawler_verified:applebot"), engine.Entity{ID: "crawler:applebot", Kind: engine.EntityCrawler, Label: "Applebot"}},
		{"claimed crawler", engine.RequestMeta{UserAgent: applebot, ClientIP: v4}, engine.Decision{}, engine.Entity{ID: "crawler:applebot:unverified", Kind: engine.EntityCrawler, Label: "Applebot (not verified)"}},
		{"assistant", engine.RequestMeta{UserAgent: "Claude-User/1.0", ClientIP: v4}, engine.Decision{}, engine.Entity{ID: "agent:claude-user:unverified", Kind: engine.EntityAgent, Label: "Claude-User (not verified)"}},
		{"poppy agent", engine.RequestMeta{UserAgent: "Muse-PersonalAgent/0.3", ClientIP: v4}, engine.Decision{}, engine.Entity{ID: "agent:muse-personalagent:unverified", Kind: engine.EntityAgent, Label: "Muse-PersonalAgent (not verified)"}},
		{"link preview", engine.RequestMeta{UserAgent: "HatchFeed/1.0 (+https://agent.meta.ai; link preview)", ClientIP: v4}, engine.Decision{}, engine.Entity{ID: "crawler:hatchfeed:unverified", Kind: engine.EntityCrawler, Label: "HatchFeed (not verified)"}},
		{"signed bot", engine.RequestMeta{UserAgent: "SomeAgent/1", ClientIP: v4}, decisionWithTags("web_bot_auth:verified", "web_bot_auth:OpenAI"), engine.Entity{ID: "agent:openai", Kind: engine.EntityAgent, Label: "OpenAI"}},
		{"verified personal agent", engine.RequestMeta{UserAgent: "Muse-PersonalAgent/0.3", ClientIP: v4}, poppyDecision("poppy"), engine.Entity{ID: "agent:agent.example", Kind: engine.EntityAgent, Label: "Muse-PersonalAgent"}},
		{"poppy tags from another provider prove nothing", engine.RequestMeta{UserAgent: "Muse-PersonalAgent/0.3", ClientIP: v4}, poppyDecision("some-plugin"), engine.Entity{ID: "agent:muse-personalagent:unverified", Kind: engine.EntityAgent, Label: "Muse-PersonalAgent (not verified)"}},
		{"failed signature is just a visitor", engine.RequestMeta{UserAgent: chrome, ClientIP: v4}, decisionWithTags("web_bot_auth:invalid", "web_bot_auth:OpenAI"), engine.Entity{ID: "visitor:203.0.113.9", Kind: engine.EntityVisitor, Label: "203.0.113.9"}},
		{"ipv4 browser, bad plugin answer ignored", engine.RequestMeta{UserAgent: chrome, ClientIP: v4, HeaderFP: "ge11nn12enus_abc"}, engine.Decision{}, engine.Entity{ID: "visitor:203.0.113.9", Kind: engine.EntityVisitor, Label: "203.0.113.9"}},
		{"ipv6 rotation is one visitor (a)", engine.RequestMeta{UserAgent: chrome, ClientIP: v6a, Prefix: p6}, engine.Decision{}, engine.Entity{ID: "visitor:2001:db8:1::/56", Kind: engine.EntityVisitor, Label: "2001:db8:1::/56"}},
		{"ipv6 rotation is one visitor (b)", engine.RequestMeta{UserAgent: chrome, ClientIP: v6b, Prefix: p6}, engine.Decision{}, engine.Entity{ID: "visitor:2001:db8:1::/56", Kind: engine.EntityVisitor, Label: "2001:db8:1::/56"}},
		{"no address, no entity", engine.RequestMeta{UserAgent: chrome}, engine.Decision{}, engine.Entity{}},
	}
	for _, tc := range cases {
		if got := entityOf(tc.meta, tc.dec); got != tc.want {
			t.Errorf("%s: entity = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}

// poppyDecision is a decision whose audit entry by provider says a Poppy session checked out.
func poppyDecision(provider string) engine.Decision {
	return engine.Decision{Audit: []engine.AuditEntry{{Provider: provider, Tags: []string{"poppy:verified", "poppy:client:agent.example"}}}}
}

func TestPluginEntityResolverNamesClustersButNotNamedBots(t *testing.T) {
	t.Cleanup(func() { ingress.SetEntityResolvers(nil) })
	ingress.SetEntityResolvers([]engine.EntityResolver{stubEntityResolver{engine.Entity{ID: "cluster:ge11nn14zhcn_56092e7aaa7f", Kind: engine.EntityCluster}}})
	ip := netip.MustParseAddr("198.51.100.4")

	got := entityOf(engine.RequestMeta{UserAgent: "Mozilla/5.0 Chrome/150", ClientIP: ip}, engine.Decision{})
	want := engine.Entity{ID: "cluster:ge11nn14zhcn_56092e7aaa7f", Kind: engine.EntityCluster, Label: "ge11nn14zhcn_56092e7aaa7f"}
	if got != want {
		t.Fatalf("plugin cluster = %+v, want %+v", got, want)
	}
	if got := entityOf(engine.RequestMeta{UserAgent: "GPTBot/1.2", ClientIP: ip}, engine.Decision{}); got.ID != "crawler:gptbot:unverified" {
		t.Fatalf("named crawler = %+v, want crawler:gptbot:unverified ahead of the plugin", got)
	}
}
