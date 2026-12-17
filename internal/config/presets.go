package config

import (
	"fmt"
	"slices"
)

// PresetNames lists the supported built-in starter policy presets in documentation order.
var PresetNames = []string{"public-discovery", "link-previews", "common-probes", "ai-scrapers", "ai-training", "agent-endpoints", "datacenter-challenge", "datacenter-deny"}

var builtinPresets = map[string][]RuleConfig{
	// Visitors from hosting and cloud networks solve a proof of work: this +25 plus the datacenter
	// feed's +15 reaches the default pow threshold. Needs a feed of kind "datacenter". Verified signed agents
	// are left alone only when web_bot_auth.skip_datacenter_challenge is on (that adds the excluded tag).
	"datacenter-challenge": {
		{
			ID:     "preset:datacenter-challenge:feeds",
			Tags:   StringList{"feed:datacenter", "!feed:safelist", "!web_bot_auth:skip_datacenter"},
			Weight: 25,
		},
	},
	// Visitors from hosting and cloud networks are blocked outright (403). Needs a feed of kind
	// "datacenter". Safelisted networks and (when skip_datacenter_challenge is on) verified signed
	// agents are excluded.
	"datacenter-deny": {
		{
			ID:     "preset:datacenter-deny:feeds",
			Tags:   StringList{"feed:datacenter", "!feed:safelist", "!web_bot_auth:skip_datacenter"},
			Action: "deny",
		},
	},
	"public-discovery": {
		{
			ID:     "preset:public-discovery:acme",
			Paths:  StringList{"/.well-known/acme-challenge/*"},
			Action: "allow",
		},
		{
			ID: "preset:public-discovery:meta",
			Paths: StringList{
				"/robots.txt", "/sitemap*.xml",
				"/llms.txt", "/llms-full.txt",
				"/feed.xml", "/rss.xml", "/atom.xml", "/favicon.ico",
				"/.well-known/security.txt", "/.well-known/mcp.json",
				"/.well-known/api-catalog", "/.well-known/openid-configuration",
				"/.well-known/poppy.json", // Personal Agent Protocol (Poppy) discovery, fetched by agents
			},
			Methods: StringList{"GET", "HEAD"},
			// skip_challenge lets crawlers fetch discovery files unchallenged while still enforcing
			// hard denies, blocklists, and deny-threshold behavioral floods.
			Action: "skip_challenge",
		},
	},
	"link-previews": {
		{
			ID:      "preset:link-previews:unfurlers",
			Methods: StringList{"GET", "HEAD"},
			// Matches on the User-Agent alone, so any client can claim it and skip challenges; no shipped
			// example turns it on. Deny rules, blocklists and bans still apply.
			Action: "skip_challenge",
			CEL:    `regex(req.ua, "(?i)(Slackbot|Discordbot|Twitterbot|LinkedInBot|facebookexternalhit|Facebot|WhatsApp|TelegramBot|Bluesky|Mastodon|Applebot)")`,
		},
	},
	"common-probes": {
		{
			ID: "preset:common-probes:paths",
			Paths: StringList{
				"/.env", "/.env.*", "/.git/*", "/.svn/*", "/.hg/*", "/.DS_Store",
				"/wp-login.php", "/xmlrpc.php",
				"/phpmyadmin/*", "/phpMyAdmin/*", "/pma/*", "/actuator/*", "/cgi-bin/*",
			},
			Action: "deny",
		},
	},
	// Agent and discovery addresses skip the challenge, but hard denies, blocklists and behavior limits still apply
	// (unlike "allow"). Meant for a profile on an MCP, A2A or agent site.
	"agent-endpoints": {
		{
			ID:     "preset:agent-endpoints:paths",
			Paths:  StringList{"/mcp", "/mcp/*", "/a2a", "/a2a/*", "/.well-known/*", "/llms.txt", "/openapi.json", "/agent-skills/*"},
			Action: "skip_challenge",
		},
	},
	// Bulk AI training crawlers solve a proof of work. Search crawlers and assistants that fetch a page for a
	// person (ChatGPT-User, Claude-User, Perplexity-User) are not matched. "ai-scrapers" stays as it was.
	"ai-training": {
		{
			ID:     "preset:ai-training:crawlers",
			Weight: 55,
			CEL:    `regex(req.ua, "(?i)(GPTBot|ClaudeBot|CCBot|Bytespider|Amazonbot|Meta-ExternalAgent)")`,
		},
	},
	"ai-scrapers": {
		{
			ID:     "preset:ai-scrapers:crawlers",
			Weight: 55,
			CEL:    `regex(req.ua, "(?i)(GPTBot|OAI-SearchBot|ChatGPT-User|ClaudeBot|Claude-Web|anthropic-ai|CCBot|Bytespider|Amazonbot|PetalBot|Diffbot|ImagesiftBot|Meta-ExternalAgent|Meta-ExternalFetcher|PerplexityBot|YouBot|Omgilibot|Scrapy|HeadlessChrome/)")`,
		},
		{
			ID:     "preset:ai-scrapers:http-clients",
			Weight: 35,
			CEL:    `regex(req.ua, "(?i)^(curl|python-requests|python-urllib|Go-http-client|libwww-perl|Wget|axios|node-fetch)/")`,
		},
	},
}

// ExpandProfileRules validates prof.Presets and returns prof.Rules followed by expanded preset rules.
func ExpandProfileRules(prof ProfileConfig) ([]RuleConfig, error) {
	if len(prof.Presets) == 0 {
		return prof.Rules, nil
	}
	seen := make([]string, 0, len(prof.Presets))
	out := make([]RuleConfig, 0, len(prof.Rules)+len(prof.Presets)*2)
	out = append(out, prof.Rules...)
	for _, name := range prof.Presets {
		if slices.Contains(seen, name) {
			return nil, fmt.Errorf("duplicate policy preset %q", name)
		}
		presetRules, ok := builtinPresets[name]
		if !ok {
			return nil, fmt.Errorf("unknown policy preset %q (allowed: %v)", name, PresetNames)
		}
		seen = append(seen, name)
		out = append(out, presetRules...)
	}
	return out, nil
}
