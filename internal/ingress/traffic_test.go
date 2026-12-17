package ingress_test

import (
	"testing"

	"github.com/doppelops/aegis/internal/ingress"
	"github.com/doppelops/aegis/pkg/engine"
)

func decisionWithTags(tags ...string) engine.Decision {
	return engine.Decision{Audit: []engine.AuditEntry{{Provider: "feeds", Tags: tags}}}
}

func TestClassifyByUserAgent(t *testing.T) {
	const chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"
	tests := []struct {
		ua   string
		want string
	}{
		{chrome, "browser"},
		{"", "unknown"},
		{"something-new/1.0", "unknown"},
		{"Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)", "ai-training"},
		{"ClaudeBot/1.0", "ai-training"},
		{"Mozilla/5.0 AppleWebKit/537.36 (compatible; ChatGPT-User/1.0)", "ai-assistant"},
		{"Claude-User/1.0", "ai-assistant"},
		{"Perplexity-User/1.0", "ai-assistant"},
		{"Muse-PersonalAgent/0.3", "ai-assistant"}, // a Personal Agent Protocol (Poppy) agent, seen live
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "search-crawler"},
		{"Mozilla/5.0 (compatible; OAI-SearchBot/1.0)", "search-crawler"},
		{"PerplexityBot/1.0", "search-crawler"},
		{"Slackbot-LinkExpanding 1.0", "link-preview"},
		{"facebookexternalhit/1.1", "link-preview"},
		{"HatchFeed/1.0 (+https://agent.meta.ai; link preview)", "link-preview"}, // seen live
		// Meta's AI search index crawler wears a Windows Chrome User-Agent; "crawler" in its URL must not win.
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/145.0.0.0 Safari/537.36 (compatible; meta-webindexer/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler))", "search-crawler"},
		{"Mozilla/5.0 (compatible; FacebookBot/1.0; +https://developers.facebook.com/docs/sharing/webmasters/facebookbot/)", "ai-training"},
		{"curl/8.5.0", "script"},
		{"python-requests/2.32.3", "script"},
		{"Go-http-client/2.0", "script"},
		{"Mozilla/5.0 HeadlessChrome/131.0 Safari/537.36", "automation"},
		{"Scrapy/2.11 (+https://scrapy.org)", "automation"},
		{"AcmeSpider/3.1", "bot"},
		{"AcmeBot", "bot"},
		{"Mozilla/5.0 (Linux; Android 10; CUBOT_X30) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36", "browser"},
		{"Mozilla/5.0 (compatible; ExampleBot/1.0)", "bot"},
	}
	for _, tt := range tests {
		got, verified := ingress.Classify(engine.RequestMeta{UserAgent: tt.ua}, engine.Decision{})
		if got.String() != tt.want || verified {
			t.Errorf("Classify(%q) = %s, %v; want %s, false", tt.ua, got, verified, tt.want)
		}
	}
}

func TestClassifyPrefersWhatBacksTheLabel(t *testing.T) {
	got, verified := ingress.Classify(engine.RequestMeta{UserAgent: "curl/8.5"}, decisionWithTags("feed:safelist", "crawler_verified:googlebot"))
	if got.String() != "search-crawler" || !verified {
		t.Errorf("an address on Googlebot's list = %s, %v; want search-crawler, true", got, verified)
	}
	got, verified = ingress.Classify(engine.RequestMeta{UserAgent: "x"}, decisionWithTags("feed:safelist", "crawler_verified:openai-chatgpt-user"))
	if got.String() != "ai-assistant" || !verified {
		t.Errorf("ChatGPT-User's list = %s, %v", got, verified)
	}
	got, verified = ingress.Classify(engine.RequestMeta{UserAgent: "GPTBot"}, decisionWithTags("web_bot_auth:verified", "web_bot_auth:acme"))
	if got.String() != "signed-bot" || !verified {
		t.Errorf("a verified signature = %s, %v; want signed-bot, true", got, verified)
	}
	got, verified = ingress.Classify(engine.RequestMeta{UserAgent: "GPTBot", Protocol: "mcp"}, engine.Decision{})
	if got.String() != "agent" || verified {
		t.Errorf("a client of an mcp site = %s, %v; want agent, false", got, verified)
	}
	if got, verified = ingress.Classify(engine.RequestMeta{UserAgent: "GPTBot"}, decisionWithTags("feed:spamhaus-drop")); got.String() != "ai-training" || verified {
		t.Errorf("a blocklist tag must not label or verify: %s, %v", got, verified)
	}
	// A safelist match alone (an address you listed, or a crawler's address with another User-Agent)
	// says nothing about which crawler it is, so the User-Agent label stays unverified.
	if got, verified = ingress.Classify(engine.RequestMeta{UserAgent: "Mozilla/5.0 (compatible; Applebot/0.1)"}, decisionWithTags("feed:safelist")); got.String() != "search-crawler" || verified {
		t.Errorf("feed:safelist alone = %s, %v; want search-crawler, false", got, verified)
	}
}

// A Poppy session the poppy provider verified is a verified AI assistant named by its agent's host;
// the same tags from any other provider prove nothing.
func TestClassifyPoppy(t *testing.T) {
	if got, verified := ingress.Classify(engine.RequestMeta{UserAgent: "x"}, poppyDecision("poppy")); got.String() != "ai-assistant" || !verified {
		t.Errorf("a verified Poppy session = %s, %v; want ai-assistant, true", got, verified)
	}
	if name, ok := ingress.VerifiedCaller(poppyDecision("poppy")); name != "agent.example" || !ok {
		t.Errorf("Poppy caller = %q, %v", name, ok)
	}
	if got, verified := ingress.Classify(engine.RequestMeta{UserAgent: "x"}, poppyDecision("some-plugin")); verified {
		t.Errorf("Poppy tags from another provider verified: %s", got)
	}
}

func TestClassifyDoesNotAllocate(t *testing.T) {
	meta := engine.RequestMeta{UserAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"}
	dec := decisionWithTags("feed:datacenter")
	if n := testing.AllocsPerRun(100, func() { ingress.Classify(meta, dec) }); n != 0 {
		t.Errorf("Classify allocates %v times per call, want 0", n)
	}
	long := engine.RequestMeta{UserAgent: string(make([]byte, 5000))}
	ingress.Classify(long, dec) // a huge User-Agent is cut, not copied
}

func TestTrafficCountsAndNames(t *testing.T) {
	m := ingress.NewAgentMonitor(nil)
	m.CountTraffic(ingress.ClassSearchCrawl, true)
	m.CountTraffic(ingress.ClassSearchCrawl, false)
	m.CountTraffic(ingress.ClassBrowser, false)
	rows := m.Summary(nil).Traffic
	if len(rows) != len(ingress.TrafficClassNames()) {
		t.Fatalf("rows = %d, want one per class (%d)", len(rows), len(ingress.TrafficClassNames()))
	}
	for _, r := range rows {
		switch r.Class {
		case "search-crawler":
			if r.Requests != 2 || r.Verified != 1 {
				t.Errorf("search-crawler = %+v, want 2 requests, 1 verified", r)
			}
		case "browser":
			if r.Requests != 1 {
				t.Errorf("browser = %+v", r)
			}
		default:
			if r.Requests != 0 {
				t.Errorf("%s = %+v, want 0", r.Class, r)
			}
		}
	}
	var none *ingress.AgentMonitor
	none.CountTraffic(ingress.ClassBot, false) // a nil monitor ignores it
	if got := none.Summary(nil).Traffic; len(got) != len(ingress.TrafficClassNames()) {
		t.Errorf("nil monitor summary has %d rows", len(got))
	}
}

// A signature that failed (invalid, expired, unknown) is a label for rules, never proof: it must not make
// a request a verified signed bot or a named caller, or a spoofer would show up as a trusted agent.
func TestFailedWebBotAuthIsNotAVerifiedCaller(t *testing.T) {
	for _, label := range []string{"invalid", "expired", "unknown"} {
		dec := decisionWithTags("web_bot_auth:" + label)
		got, verified := ingress.Classify(engine.RequestMeta{UserAgent: "Mozilla/5.0 (X11; Linux x86_64)"}, dec)
		if got.String() != "browser" || verified {
			t.Errorf("%s signature classified %s, verified=%v; want browser, false (by User-Agent)", label, got, verified)
		}
		if name, ok := ingress.VerifiedCaller(dec); ok || name != "" {
			t.Errorf("%s signature is a verified caller %q", label, name)
		}
	}
	dec := decisionWithTags("web_bot_auth:verified", "web_bot_auth:acme", "web_bot_auth:skip_datacenter")
	if name, ok := ingress.VerifiedCaller(dec); !ok || name != "web_bot_auth:acme" {
		t.Errorf("verified signature caller = %q, %v; want web_bot_auth:acme", name, ok)
	}
	if name, ok := ingress.VerifiedCaller(decisionWithTags("web_bot_auth:verified")); !ok || name != "web_bot_auth:verified" {
		t.Errorf("verified with no directory tag caller = %q, %v", name, ok)
	}
}
