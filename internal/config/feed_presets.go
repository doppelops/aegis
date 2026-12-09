package config

import (
	"fmt"
	"time"
)

// FeedPresetNames lists built-in verified-crawler IP range feed presets in documentation order.
// CDN proxy pools (such as Cloudflare edge IPs) are intentionally excluded: proxy trust belongs
// solely in static identity.trusted_proxies + trusted_secret_header (docs/THREAT_MODEL.md).
var FeedPresetNames = []string{
	"googlebot",
	"bingbot",
	"applebot",
	"openai-searchbot",
	"openai-chatgpt-user",
	"openai-gptbot",
}

type feedPresetSpec struct {
	url             string
	format          string
	defaultKind     string // empty means operator must specify kind explicitly
	refreshInterval Duration
}

var builtinFeedPresets = map[string]feedPresetSpec{
	"googlebot": {
		url:             "https://developers.google.com/static/search/apis/ipranges/googlebot.json",
		format:          "json",
		defaultKind:     "safelist",
		refreshInterval: Duration(12 * time.Hour),
	},
	"bingbot": {
		url:             "https://www.bing.com/toolbox/bingbot.json",
		format:          "json",
		defaultKind:     "safelist",
		refreshInterval: Duration(12 * time.Hour),
	},
	"applebot": {
		url:             "https://search.developer.apple.com/applebot.json",
		format:          "json",
		defaultKind:     "safelist",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-searchbot": {
		url:             "https://openai.com/searchbot.json",
		format:          "json",
		defaultKind:     "safelist",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-chatgpt-user": {
		url:             "https://openai.com/chatgpt-user.json",
		format:          "json",
		refreshInterval: Duration(12 * time.Hour),
	},
	"openai-gptbot": {
		url:             "https://openai.com/gptbot.json",
		format:          "json",
		refreshInterval: Duration(12 * time.Hour),
	},
}

// ExpandFeed resolves a built-in feed preset into a concrete http FeedConfig without mutating the caller's struct.
func ExpandFeed(f FeedConfig) (FeedConfig, error) {
	if f.Preset == "" {
		return f, nil
	}
	spec, ok := builtinFeedPresets[f.Preset]
	if !ok {
		return FeedConfig{}, fmt.Errorf("config: unknown feed preset %q (allowed: %v)", f.Preset, FeedPresetNames)
	}
	if f.Type != "" || f.URL != "" || f.Format != "" || f.Path != "" || len(f.CIDRs) > 0 || f.AllowInsecureHTTP {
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
	return out, nil
}
