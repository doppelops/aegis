package config_test

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestPolicyPresetsValidationAndSigningKeyGate(t *testing.T) {
	base := `version: 1
server:
  proxy:
    routes:
      - name: app
        upstream: "http://127.0.0.1:3000"
        profile: web
`
	// Unknown preset fails closed.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [nope]\n")); err == nil || !strings.Contains(err.Error(), "unknown policy preset") {
		t.Fatalf("unknown preset err = %v, want unknown policy preset", err)
	}
	// Duplicate preset fails closed.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [link-previews, link-previews]\n")); err == nil || !strings.Contains(err.Error(), "duplicate policy preset") {
		t.Fatalf("duplicate preset err = %v, want duplicate policy preset", err)
	}
	// Non-challenging presets load without signing_keys_file.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [public-discovery, link-previews, common-probes, datacenter-deny]\n")); err != nil {
		t.Fatalf("non-challenging presets failed validation: %v", err)
	}
	// ai-scrapers can trigger challenges so missing signing_keys_file fails closed.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [ai-scrapers]\n")); err == nil || !strings.Contains(err.Error(), "signing_keys_file") {
		t.Fatalf("ai-scrapers without signing_keys_file err = %v, want signing_keys_file error", err)
	}
	// ai-scrapers with signing_keys_file succeeds.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [public-discovery, link-previews, common-probes, ai-scrapers]\nchallenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n")); err != nil {
		t.Fatalf("all presets with signing_keys_file failed: %v", err)
	}
	// agent-endpoints only skips challenges; ai-training can issue them, so it needs the keys too.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [agent-endpoints]\n")); err != nil {
		t.Fatalf("agent-endpoints failed validation: %v", err)
	}
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [ai-training]\n")); err == nil || !strings.Contains(err.Error(), "signing_keys_file") {
		t.Fatalf("ai-training without signing_keys_file err = %v, want signing_keys_file error", err)
	}
	// Rule ID colliding with an expanded preset rule ID fails closed.
	if _, err := config.Decode(strings.NewReader(base + "policies:\n  profiles:\n    web:\n      presets: [common-probes]\n      rules:\n        - id: \"preset:common-probes:paths\"\n          paths: [\"/x\"]\n          action: deny\n")); err == nil || !strings.Contains(err.Error(), "duplicate rule id") {
		t.Fatalf("duplicate preset rule id err = %v, want duplicate rule id", err)
	}
	// Example config using presets must pass strict config.Load.
	if _, err := config.Load(filepath.Join("..", "..", "examples", "presets.yaml")); err != nil {
		t.Fatalf("examples/presets.yaml failed config.Load: %v", err)
	}
}

func TestDatacenterDenyPreset(t *testing.T) {
	rules, err := config.ExpandProfileRules(config.ProfileConfig{Presets: config.StringList{"datacenter-deny"}})
	if err != nil || len(rules) != 1 {
		t.Fatalf("ExpandProfileRules(datacenter-deny) = %+v, err=%v", rules, err)
	}
	r := rules[0]
	if r.ID != "preset:datacenter-deny:feeds" || r.Action != "deny" || r.Weight != 0 {
		t.Fatalf("rule = %+v, want deny rule with weight 0", r)
	}
	for _, tag := range []string{"feed:datacenter", "!feed:safelist", "!web_bot_auth:skip_datacenter"} {
		if !slices.Contains(r.Tags, tag) {
			t.Fatalf("tags = %v, missing %q", r.Tags, tag)
		}
	}
}
