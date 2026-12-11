package config

import (
	"fmt"
	"time"
)

// FeedPresetNames lists built-in IP range feed presets in documentation order.
// CDN proxy pools (such as Cloudflare edge IPs) are intentionally excluded: proxy trust belongs
// solely in static identity.trusted_proxies + trusted_secret_header (docs/THREAT_MODEL.md).
var FeedPresetNames = []string{
	"googlebot",
	"bingbot",
	"applebot",
	"openai-searchbot",
	"openai-chatgpt-user",
	"openai-gptbot",
	"perplexitybot",
	"perplexity-user",
	"spamhaus-drop",
	"spamhaus-dropv6",
	"emergingthreats-compromised",
	"cins-army",
	"datacenters-ipv4",
	"server-ips",
}

// DefaultCrawlerImpersonationScore is the default risk score added when a request claims a configured
// verified-crawler preset's User-Agent from an IP outside that crawler's loaded feed (reaches PoW >= 40).
const (
	DefaultCrawlerImpersonationScore = 50
	maxCrawlerImpersonationScore     = 100
)

type feedPresetSpec struct {
	url             string
	format          string
	defaultKind     string // empty means operator must specify kind explicitly
	uaMatch         string // lowercase ASCII User-Agent substring claimed by this crawler
	refreshInterval Duration
}

var builtinFeedPresets = map[string]feedPresetSpec{
	"googlebot": {
		url:             "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
		format:          "json",
		defaultKind:     "safelist",
		uaMatch:         "googlebot",
		refreshInterval: Duration(12 * time.Hour),
	},
	"bingbot": {
		url:             "https://www.bing.com/toolbox/bingbot.json",
		format:          "json",
		defaultKind:     "safelist",
		uaMatch:         "bingbot",
		refreshInterval: Duration(12 * time.Hour),
	},
	"applebot": {
		url:             "https://search.developer.apple.com/applebot.json",
		format:          "json",
		defaultKind:     "safelist",
		uaMatch:         "applebot",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-searchbot": {
		url:             "https://openai.com/searchbot.json",
		format:          "json",
		defaultKind:     "safelist",
		uaMatch:         "oai-searchbot",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-chatgpt-user": {
		url:             "https://openai.com/chatgpt-user.json",
		format:          "json",
		uaMatch:         "chatgpt-user",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-gptbot": {
		url:             "https://openai.com/gptbot.json",
		format:          "json",
		uaMatch:         "gptbot",
		refreshInterval: Duration(12 * time.Hour),
	},
	"perplexitybot": {
		url:             "https://www.perplexity.ai/perplexitybot.json",
		format:          "json",
		defaultKind:     "safelist",
		uaMatch:         "perplexitybot",
		refreshInterval: Duration(12 * time.Hour),
	},
	// Fetches a page because a person asked an assistant to, so the operator picks the kind, as with ChatGPT-User.
	"perplexity-user": {
		url:             "https://www.perplexity.ai/perplexity-user.json",
		format:          "json",
		uaMatch:         "perplexity-user",
		refreshInterval: Duration(12 * time.Hour),
	},
	"spamhaus-drop": {
		url:             "https://www.spamhaus.org/drop/drop.txt",
		format:          "cidr",
		defaultKind:     "blocklist",
		refreshInterval: Duration(6 * time.Hour),
	},
	"spamhaus-dropv6": {
		url:             "https://www.spamhaus.org/drop/dropv6.txt",
		format:          "cidr",
		defaultKind:     "blocklist",
		refreshInterval: Duration(6 * time.Hour),
	},
	"emergingthreats-compromised": {
		url:             "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
		format:          "cidr",
		defaultKind:     "blocklist",
		refreshInterval: Duration(6 * time.Hour),
	},
	"cins-army": {
		url:             "https://cinsscore.com/list/ci-badguys.txt",
		format:          "cidr",
		defaultKind:     "blocklist",
		refreshInterval: Duration(6 * time.Hour),
	},
	"datacenters-ipv4": {
		url:             "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt",
		format:          "cidr",
		defaultKind:     "datacenter",
		refreshInterval: Duration(12 * time.Hour),
	},
	"server-ips": {
		url:             "https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt",
		format:          "cidr",
		defaultKind:     "datacenter",
		refreshInterval: Duration(12 * time.Hour),
	},
}

// FeedPresetUAMatch returns the lowercase ASCII User-Agent substring for a built-in crawler feed preset.
func FeedPresetUAMatch(preset string) (string, bool) {
	spec, ok := builtinFeedPresets[preset]
	return spec.uaMatch, ok && spec.uaMatch != ""
}

func hasDisallowedPresetOverrides(f FeedConfig) bool {
	return f.Type != "" || f.URL != "" || f.Format != "" || f.Path != "" || len(f.CIDRs) > 0 || f.AllowInsecureHTTP
}

// ExpandFeed resolves a built-in feed preset into a concrete http FeedConfig without mutating the caller's struct.
func ExpandFeed(f FeedConfig) (FeedConfig, error) {
	if f.Preset == "" {
		if f.ImpersonationCheck != "" || f.ImpersonationScore != 0 {
			return FeedConfig{}, fmt.Errorf("config: feed %q: impersonation_check and impersonation_score are only supported on built-in feed presets", f.Name)
		}
		return f, nil
	}
	spec, ok := builtinFeedPresets[f.Preset]
	if !ok {
		return FeedConfig{}, fmt.Errorf("config: unknown feed preset %q (allowed: %v)", f.Preset, FeedPresetNames)
	}
	if hasDisallowedPresetOverrides(f) {
		return FeedConfig{}, fmt.Errorf("config: feed preset %q must not set type, url, format, path, cidrs, or allow_insecure_http", f.Preset)
	}
	out := FeedConfig{
		Name:            f.Name,
		Type:            "http",
		Kind:            f.Kind,
		URL:             spec.url,
		Format:          spec.format,
		RefreshInterval: f.RefreshInterval,
	}
	if out.Name == "" {
		out.Name = f.Preset
	}
	if out.Kind == "" {
		if spec.defaultKind == "" {
			return FeedConfig{}, fmt.Errorf("config: feed preset %q requires an explicit kind (e.g. blocklist, challengelist, or safelist)", f.Preset)
		}
		out.Kind = spec.defaultKind
	}
	if out.RefreshInterval == 0 {
		out.RefreshInterval = spec.refreshInterval
	}
	check, score, err := resolvePresetImpersonation(f.Preset, out.Kind, spec.uaMatch != "", f.ImpersonationCheck, f.ImpersonationScore)
	if err != nil {
		return FeedConfig{}, err
	}
	out.ImpersonationCheck, out.ImpersonationScore = check, score
	return out, nil
}

func resolvePresetImpersonation(preset, kind string, hasUAMatch bool, check string, score int) (string, int, error) {
	if err := oneOfOptional("feeds.impersonation_check", check, "score", "off"); err != nil {
		return "", 0, err
	}
	if score < 0 || score > maxCrawlerImpersonationScore {
		return "", 0, fmt.Errorf("config: feed preset %q impersonation_score must be in [1,%d] (got %d)", preset, maxCrawlerImpersonationScore, score)
	}
	if !hasUAMatch {
		if check == "score" || score != 0 {
			return "", 0, fmt.Errorf("config: feed preset %q does not support crawler impersonation checks", preset)
		}
		return "off", 0, nil
	}
	if check == "off" {
		if score != 0 {
			return "", 0, fmt.Errorf("config: feed preset %q must not set impersonation_score when impersonation_check is \"off\"", preset)
		}
		return "off", 0, nil
	}
	if check == "" {
		if score == 0 && kind != "safelist" {
			return "off", 0, nil
		}
		check = "score"
	}
	if score == 0 {
		score = DefaultCrawlerImpersonationScore
	}
	return check, score, nil
}
