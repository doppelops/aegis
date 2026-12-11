package policy_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/policy"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestStarterPolicyPresetsEndToEnd(t *testing.T) {
	polCfg := config.PoliciesConfig{
		Profiles: map[string]config.ProfileConfig{
			"web": {
				Presets: config.StringList{"public-discovery", "link-previews", "common-probes", "ai-scrapers"},
				Rules: []config.RuleConfig{
					{ID: "explicit-allow-partner", CEL: `req.ua.contains("PartnerBot")`, Action: "allow"},
				},
			},
		},
	}
	ev, err := policy.New(polCfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	eng := engine.New(nil, ev)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatalf("eng.Reload: %v", err)
	}

	cases := []struct {
		name   string
		method string
		path   string
		ua     string
		want   engine.Action
	}{
		{"clean browser", http.MethodGet, "/deals", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0", engine.ActionAllow},
		{"public-discovery /llms.txt skips challenge for GPTBot", http.MethodGet, "/llms.txt", "GPTBot/1.0", engine.ActionAllow},
		{"public-discovery /sitemap-deals.xml skips challenge", http.MethodGet, "/sitemap-deals.xml", "GPTBot/1.0", engine.ActionAllow},
		{"public-discovery /sub/sitemap.xml does not cross slash", http.MethodGet, "/sub/sitemap.xml", "GPTBot/1.0", engine.ActionPoW},
		{"public-discovery POST /llms.txt is not exempt", http.MethodPost, "/llms.txt", "GPTBot/1.0", engine.ActionPoW},
		{"public-discovery /.well-known/mcp.json skips challenge for python", http.MethodGet, "/.well-known/mcp.json", "python-requests/2.32", engine.ActionAllow},
		{"public-discovery ACME allows any method", http.MethodGet, "/.well-known/acme-challenge/tok123", "Go-http-client/2.0", engine.ActionAllow},
		{"link-previews Discordbot skips challenge on /deals", http.MethodGet, "/deals", "Mozilla/5.0 (compatible; Discordbot/2.0)", engine.ActionAllow},
		{"link-previews POST Discordbot is not exempt from PoW", http.MethodPost, "/deals", "Discordbot/2.0 GPTBot", engine.ActionPoW},
		{"link-previews Slackbot still denied on /.env", http.MethodGet, "/.env", "Slackbot-LinkExpanding 1.0", engine.ActionDeny},
		{"SignalR is not misclassified as link preview", http.MethodGet, "/deals", "SignalR/1.0 GPTBot", engine.ActionPoW},
		{"common-probes denies /.git/config", http.MethodGet, "/.git/config", "Mozilla/5.0 Chrome/131.0", engine.ActionDeny},
		{"common-probes denies /wp-login.php", http.MethodPost, "/wp-login.php", "Mozilla/5.0 Chrome/131.0", engine.ActionDeny},
		{"common-probes denies /phpMyAdmin/index.php", http.MethodGet, "/phpMyAdmin/index.php", "Mozilla/5.0 Chrome/131.0", engine.ActionDeny},
		{"ai-scrapers challenges GPTBot with PoW", http.MethodGet, "/deals", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.2)", engine.ActionPoW},
		{"ai-scrapers challenges ClaudeBot with PoW", http.MethodGet, "/deals", "ClaudeBot/1.0", engine.ActionPoW},
		{"ai-scrapers challenges Bytespider with PoW", http.MethodGet, "/deals", "Mozilla/5.0 (Linux; Android 5.0) Bytespider", engine.ActionPoW},
		{"ai-scrapers challenges Scrapy with PoW not deny", http.MethodGet, "/deals", "Scrapy/2.11.2 (+https://scrapy.org)", engine.ActionPoW},
		{"ai-scrapers challenges HeadlessChrome with PoW", http.MethodGet, "/deals", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/131.0.0.0 Safari/537.36", engine.ActionPoW},
		{"ai-scrapers challenges python-requests with metarefresh", http.MethodGet, "/deals", "python-requests/2.32.3", engine.ActionMetaRefresh},
		{"ai-scrapers challenges curl with metarefresh", http.MethodGet, "/deals", "curl/8.5.0", engine.ActionMetaRefresh},
		{"public-discovery /robots.txt skips challenge for curl", http.MethodGet, "/robots.txt", "curl/8.5.0", engine.ActionAllow},
		{"explicit operator rule runs before presets", http.MethodGet, "/deals", "PartnerBot/1.0 GPTBot", engine.ActionAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := eng.Evaluate(context.Background(), engine.RequestMeta{
				Profile: "web", Method: tc.method, Path: tc.path, UserAgent: tc.ua,
			})
			if dec.Action != tc.want {
				t.Fatalf("Evaluate(%s %s ua=%q) = %q (score=%d reason=%q), want %q", tc.method, tc.path, tc.ua, dec.Action, dec.Score, dec.Reason, tc.want)
			}
		})
	}
}

func TestAgentPresetsAndCELVariables(t *testing.T) {
	polCfg := config.PoliciesConfig{Profiles: map[string]config.ProfileConfig{
		"agents": {Presets: config.StringList{"agent-endpoints", "ai-training", "common-probes"}, Rules: []config.RuleConfig{
			{ID: "slow-search", CEL: `req.protocol == "mcp" && req.mcp_method == "tools/call" && req.mcp_tool == "bulk_export"`, Action: "deny"},
		}},
	}}
	ev, err := policy.New(polCfg)
	if err != nil {
		t.Fatalf("policy.New: %v", err)
	}
	eng := engine.New(nil, ev)
	if err := eng.Reload(engine.RuntimeSnapshot{Enforcement: engine.ModeEnforce, Scoring: engine.DefaultScoringPolicy()}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		meta engine.RequestMeta
		want engine.Action
	}{
		{"a browser on the site", engine.RequestMeta{Path: "/deals", UserAgent: "Mozilla/5.0 Chrome/131.0"}, engine.ActionAllow},
		{"training crawler is challenged", engine.RequestMeta{Path: "/deals", UserAgent: "Mozilla/5.0 (compatible; GPTBot/1.2)"}, engine.ActionPoW},
		{"Meta training crawler is challenged", engine.RequestMeta{Path: "/deals", UserAgent: "meta-externalagent/1.1"}, engine.ActionPoW},
		{"search crawler is left alone", engine.RequestMeta{Path: "/deals", UserAgent: "Mozilla/5.0 (compatible; Googlebot/2.1)"}, engine.ActionAllow},
		{"OpenAI search is left alone", engine.RequestMeta{Path: "/deals", UserAgent: "OAI-SearchBot/1.0"}, engine.ActionAllow},
		{"assistants acting for a person are left alone", engine.RequestMeta{Path: "/deals", UserAgent: "Mozilla/5.0 ChatGPT-User/1.0"}, engine.ActionAllow},
		{"Claude-User is left alone", engine.RequestMeta{Path: "/deals", UserAgent: "Claude-User/1.0"}, engine.ActionAllow},
		{"Perplexity-User is left alone", engine.RequestMeta{Path: "/deals", UserAgent: "Perplexity-User/1.0"}, engine.ActionAllow},
		{"a scripted MCP client skips the challenge on /mcp", engine.RequestMeta{Path: "/mcp", UserAgent: "python-requests/2.32"}, engine.ActionAllow},
		{"and on a path below it", engine.RequestMeta{Path: "/a2a/tasks", UserAgent: "GPTBot/1.0"}, engine.ActionAllow},
		{"agent-endpoints does not hide probes", engine.RequestMeta{Path: "/.env", UserAgent: "x"}, engine.ActionDeny},
		{"a rule can use the protocol, method and tool", engine.RequestMeta{Path: "/mcp", Protocol: "mcp", MCPMethod: "tools/call", MCPTool: "bulk_export"}, engine.ActionDeny},
		{"other tools pass", engine.RequestMeta{Path: "/mcp", Protocol: "mcp", MCPMethod: "tools/call", MCPTool: "search_deals"}, engine.ActionAllow},
		{"a web request reads as protocol web", engine.RequestMeta{Path: "/deals", MCPMethod: "tools/call", MCPTool: "bulk_export"}, engine.ActionAllow},
	}
	for _, tc := range cases {
		tc.meta.Profile = "agents"
		if dec := eng.Evaluate(context.Background(), tc.meta); dec.Action != tc.want {
			t.Errorf("%s: action = %q (score %d), want %q", tc.name, dec.Action, dec.Score, tc.want)
		}
	}
}
