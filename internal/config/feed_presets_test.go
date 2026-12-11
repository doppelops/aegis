package config_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"gopkg.in/yaml.v3"
)

type presetExpect struct {
	kind, format, impCheck string
	impScore               int
	refresh                time.Duration
	wantUA, explicitKind   bool
}

var threatBlocklistPresets = map[string]bool{
	"spamhaus-drop":               true,
	"spamhaus-dropv6":             true,
	"emergingthreats-compromised": true,
	"cins-army":                   true,
}

func presetSpec(name string, explicitKind bool) presetExpect {
	if name == "datacenters-ipv4" || name == "server-ips" {
		return presetExpect{kind: "datacenter", format: "cidr", impCheck: "off", refresh: 12 * time.Hour}
	}
	if threatBlocklistPresets[name] {
		return presetExpect{kind: "blocklist", format: "cidr", impCheck: "off", refresh: 6 * time.Hour}
	}
	if explicitKind {
		return presetExpect{kind: "blocklist", format: "json", impCheck: "off", refresh: 12 * time.Hour, wantUA: true, explicitKind: true}
	}
	return presetExpect{kind: "safelist", format: "json", impCheck: "score", impScore: config.DefaultCrawlerImpersonationScore, refresh: 12 * time.Hour, wantUA: true}
}

func assertPresetUAMatch(t *testing.T, name string, wantUA bool) {
	t.Helper()
	tok, ok := config.FeedPresetUAMatch(name)
	if wantUA && (!ok || tok == "") {
		t.Fatalf("FeedPresetUAMatch(%q) = (%q, %v), want non-empty match", name, tok, ok)
	}
	if !wantUA && (ok || tok != "") {
		t.Fatalf("FeedPresetUAMatch(%q) = (%q, %v), want empty match", name, tok, ok)
	}
}

func assertPresetExpansion(t *testing.T, name string, want presetExpect) {
	t.Helper()
	cfg := config.FeedConfig{Preset: name}
	if want.explicitKind {
		if _, err := config.ExpandFeed(cfg); err == nil {
			t.Fatalf("ExpandFeed(%q) without explicit kind should fail closed", name)
		}
		cfg.Kind = want.kind
	}
	got, err := config.ExpandFeed(cfg)
	if err != nil {
		t.Fatalf("ExpandFeed(%q): %v", name, err)
	}
	sameBasics := got.Name == name && got.Type == "http" && got.Format == want.format && got.Kind == want.kind
	sameImp := got.RefreshInterval.Duration() == want.refresh &&
		got.ImpersonationCheck == want.impCheck && got.ImpersonationScore == want.impScore
	if !sameBasics || !sameImp {
		t.Fatalf("ExpandFeed(%q) = %+v, want %+v", name, got, want)
	}
	if err := config.ValidateFeedURL(got.URL, false); err != nil {
		t.Fatalf("preset %q URL invalid: %v", name, err)
	}
	assertPresetUAMatch(t, name, want.wantUA)
}

func TestFeedPresetsExpansion(t *testing.T) {
	explicitKindPresets := map[string]bool{"openai-gptbot": true, "openai-chatgpt-user": true, "perplexity-user": true}
	for _, name := range config.FeedPresetNames {
		assertPresetExpansion(t, name, presetSpec(name, explicitKindPresets[name]))
	}
	overrides := []struct {
		cfg      config.FeedConfig
		wantKind string
		wantChk  string
		wantScr  int
	}{
		{config.FeedConfig{Preset: "spamhaus-drop", Kind: "challengelist"}, "challengelist", "off", 0},
		{config.FeedConfig{Preset: "googlebot", ImpersonationCheck: "off"}, "safelist", "off", 0},
		{config.FeedConfig{Preset: "googlebot", ImpersonationScore: 65}, "safelist", "score", 65},
		{config.FeedConfig{Preset: "openai-gptbot", Kind: "blocklist", ImpersonationCheck: "score"}, "blocklist", "score", config.DefaultCrawlerImpersonationScore},
		{config.FeedConfig{Preset: "openai-gptbot", Kind: "safelist"}, "safelist", "score", config.DefaultCrawlerImpersonationScore},
	}
	for _, tc := range overrides {
		got, err := config.ExpandFeed(tc.cfg)
		if err != nil || got.Kind != tc.wantKind || got.ImpersonationCheck != tc.wantChk || got.ImpersonationScore != tc.wantScr {
			t.Fatalf("ExpandFeed(%+v) = (%+v, %v), want kind=%q check=%q score=%d",
				tc.cfg, got, err, tc.wantKind, tc.wantChk, tc.wantScr)
		}
	}
}

func TestFeedPresetsRoundTripAndExample(t *testing.T) {
	raw := validMinimalYAML + `feeds:
  - preset: googlebot
  - name: block-gptbot
    preset: openai-gptbot
    kind: blocklist
    refresh_interval: 6h
  - preset: openai-chatgpt-user
    kind: safelist
    impersonation_score: 60
  - preset: bingbot
    impersonation_check: off
challenge:
  token:
    signing_keys_file: /etc/aegis/keys.json
`
	cfg, err := config.Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode valid feed presets: %v", err)
	}
	if len(cfg.Feeds) != 4 || cfg.Feeds[0].Preset != "googlebot" || cfg.Feeds[0].URL != "" {
		t.Fatalf("Decode must preserve preset without mutating URL: %+v", cfg.Feeds)
	}
	var buf bytes.Buffer
	if err := yaml.NewEncoder(&buf).Encode(cfg); err != nil {
		t.Fatalf("yaml.Encode: %v", err)
	}
	if _, err := config.Decode(&buf); err != nil {
		t.Fatalf("round-trip Decode failed: %v", err)
	}
	// Safelist preset with impersonation_check: off needs no signing_keys_file.
	noChallenge := validMinimalYAML + `feeds:
  - preset: googlebot
    impersonation_check: off
`
	if _, err := config.Decode(strings.NewReader(noChallenge)); err != nil {
		t.Fatalf("preset with impersonation_check: off should decode without signing_keys_file: %v", err)
	}
	if _, err := config.Load("../../examples/verified-crawlers.yaml"); err != nil {
		t.Fatalf("examples/verified-crawlers.yaml failed config.Load: %v", err)
	}
	if _, err := config.Load("../../examples/production.yaml"); err != nil {
		t.Fatalf("examples/production.yaml failed config.Load: %v", err)
	}
}

func TestFeedPresetsRejectInvalidConfigs(t *testing.T) {
	rejects := []decodeRejectCase{
		{name: "unknown preset rejected", yaml: validMinimalYAML + "feeds:\n  - preset: nonexistent-bot\n", wantErr: "unknown feed preset"},
		{name: "cloudflare-ips not a safelist preset", yaml: validMinimalYAML + "feeds:\n  - preset: cloudflare-ips\n", wantErr: "unknown feed preset"},
		{name: "openai-gptbot without explicit kind rejected", yaml: validMinimalYAML + "feeds:\n  - preset: openai-gptbot\n", wantErr: "requires an explicit kind"},
		{name: "openai-chatgpt-user without explicit kind rejected", yaml: validMinimalYAML + "feeds:\n  - preset: openai-chatgpt-user\n", wantErr: "requires an explicit kind"},
		{name: "duplicate implicit preset name rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n  - preset: googlebot\n", wantErr: "duplicate feed name"},
		{name: "explicit name collides with implicit preset name", yaml: validMinimalYAML + "feeds:\n  - name: googlebot\n    type: inline\n    kind: blocklist\n    cidrs: [\"203.0.113.0/24\"]\n  - preset: googlebot\n", wantErr: "duplicate feed name"},
		{name: "preset with invalid kind rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    kind: bogus\n", wantErr: "feeds.kind"},
		{name: "preset with explicit url rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    url: https://example.com/a.json\n", wantErr: "must not set type, url, format, path, cidrs, or allow_insecure_http"},
		{name: "preset with explicit format rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    format: json\n", wantErr: "must not set type"},
		{name: "preset with explicit path rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    path: /tmp/a.json\n", wantErr: "must not set type"},
		{name: "preset with allow_insecure_http rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    allow_insecure_http: true\n", wantErr: "must not set type"},
		{name: "preset with refresh_interval below 1m rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    refresh_interval: 30s\n", wantErr: "refresh_interval"},
		{name: "preset with negative refresh_interval rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    refresh_interval: -5m\n", wantErr: "refresh_interval"},
		{name: "preset with refresh_interval above 24h rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    refresh_interval: 48h\n", wantErr: "refresh_interval"},
		{name: "preset overridden to challengelist without signing keys fails closed", yaml: validMinimalYAML + "feeds:\n  - preset: openai-gptbot\n    kind: challengelist\n", wantErr: "signing_keys_file is required"},
		{name: "safelist preset with default impersonation without signing keys fails closed", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n", wantErr: "signing_keys_file is required"},
		{name: "invalid impersonation_check value rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    impersonation_check: bogus\n", wantErr: "feeds.impersonation_check"},
		{name: "impersonation_score with impersonation_check off rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    impersonation_check: off\n    impersonation_score: 50\n", wantErr: "must not set impersonation_score"},
		{name: "negative impersonation_score rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    impersonation_score: -5\n", wantErr: "impersonation_score must be in [1,100]"},
		{name: "impersonation_score above 100 rejected", yaml: validMinimalYAML + "feeds:\n  - preset: googlebot\n    impersonation_score: 101\n", wantErr: "impersonation_score must be in [1,100]"},
		{name: "impersonation_check on non-preset feed rejected", yaml: validMinimalYAML + "feeds:\n  - name: custom\n    type: inline\n    kind: safelist\n    cidrs: [\"203.0.113.0/24\"]\n    impersonation_check: score\n", wantErr: "only supported on built-in feed presets"},
		{name: "impersonation_score on non-preset feed rejected", yaml: validMinimalYAML + "feeds:\n  - name: custom\n    type: inline\n    kind: safelist\n    cidrs: [\"203.0.113.0/24\"]\n    impersonation_score: 50\n", wantErr: "only supported on built-in feed presets"},
		{name: "impersonation_check score on threat blocklist rejected", yaml: validMinimalYAML + "feeds:\n  - preset: spamhaus-drop\n    impersonation_check: score\n", wantErr: "does not support crawler impersonation checks"},
		{name: "impersonation_score on threat blocklist rejected", yaml: validMinimalYAML + "feeds:\n  - preset: cins-army\n    impersonation_score: 50\n", wantErr: "does not support crawler impersonation checks"},
		{name: "threat blocklist overridden to challengelist without signing keys fails closed", yaml: validMinimalYAML + "feeds:\n  - preset: spamhaus-drop\n    kind: challengelist\n", wantErr: "signing_keys_file is required"},
	}
	assertDecodeRejects(t, rejects)
}
