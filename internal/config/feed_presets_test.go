package config_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
	"gopkg.in/yaml.v3"
)

func assertPresetExpansion(t *testing.T, name string, explicitKind bool) {
	t.Helper()
	wantKind := "safelist"
	cfg := config.FeedConfig{Preset: name}
	if explicitKind {
		if _, err := config.ExpandFeed(cfg); err == nil {
			t.Fatalf("ExpandFeed(%q) without explicit kind should fail closed", name)
		}
		cfg.Kind, wantKind = "blocklist", "blocklist"
	}
	got, err := config.ExpandFeed(cfg)
	if err != nil {
		t.Fatalf("ExpandFeed(%q): %v", name, err)
	}
	if got.Name != name || got.Type != "http" || got.Format != "json" || got.Kind != wantKind || got.RefreshInterval.Duration() != 12*time.Hour {
		t.Fatalf("ExpandFeed(%q) = %+v, want kind=%q", name, got, wantKind)
	}
	if err := config.ValidateFeedURL(got.URL, false); err != nil {
		t.Fatalf("preset %q URL invalid: %v", name, err)
	}
}

func TestFeedPresetsExpansion(t *testing.T) {
	explicitKindPresets := map[string]bool{"openai-gptbot": true, "openai-chatgpt-user": true}
	for _, name := range config.FeedPresetNames {
		assertPresetExpansion(t, name, explicitKindPresets[name])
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
`
	cfg, err := config.Decode(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("Decode valid feed presets: %v", err)
	}
	if len(cfg.Feeds) != 3 || cfg.Feeds[0].Preset != "googlebot" || cfg.Feeds[0].URL != "" {
		t.Fatalf("Decode must preserve preset without mutating URL: %+v", cfg.Feeds)
	}
	var buf bytes.Buffer
	if err := yaml.NewEncoder(&buf).Encode(cfg); err != nil {
		t.Fatalf("yaml.Encode: %v", err)
	}
	if _, err := config.Decode(&buf); err != nil {
		t.Fatalf("round-trip Decode failed: %v", err)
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
	}
	assertDecodeRejects(t, rejects)
}
