package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestValidateCloudflareConfig(t *testing.T) {
	const base = "version: 1\nserver:\n  proxy: {routes: [{name: app, upstream: \"http://127.0.0.1:8080\"}]}\n"
	decoded, err := config.Decode(strings.NewReader(base + "cloudflare:\n  enabled: true\n  api_token_env: CF_TOKEN\n  zones: [{name: example.com, zone_id: z1}]\n"))
	if err != nil {
		t.Fatalf("Decode read-only config: %v", err)
	}
	if !decoded.Cloudflare.Enabled || len(decoded.Cloudflare.Zones) != 1 {
		t.Fatalf("decoded = %+v", decoded.Cloudflare)
	}

	assertRemovedKeysIgnored(t, base)

	cases := []struct {
		name string
		cfg  config.CloudflareConfig
		want string
	}{
		{"both token sources", config.CloudflareConfig{APITokenEnv: "A", APITokenFile: "/b"}, "only one of api_token_env"},
		{"path traversal account_id", config.CloudflareConfig{Enabled: true, AccountID: "../evil"}, "account_id"},
		{"query in api_base_url", config.CloudflareConfig{Enabled: true, APIBaseURL: "https://api.cloudflare.com/client/v4?x=1"}, "query string"},
		{"insecure http blocked", config.CloudflareConfig{Enabled: true, APIBaseURL: "http://127.0.0.1:8080"}, "https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := config.ValidateCloudflare(tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ValidateCloudflare = %v, want substring %q", err, tc.want)
			}
		})
	}
}

// assertRemovedKeysIgnored checks that settings of the removed write integration (for example in a
// config the console saved whole) are dropped with a warning, never a failed start: a proxy that
// will not start takes sites down.
func assertRemovedKeysIgnored(t *testing.T, base string) {
	t.Helper()
	for old, want := range map[string]string{
		"cloudflare:\n  dry_run: false\n  enabled: true\n":                                                  "cloudflare.dry_run",
		"cloudflare:\n  list_id: l1\n":                                                                      "cloudflare.list_id",
		"cloudflare:\n  under_attack: {enabled: true}\n":                                                    "cloudflare.under_attack",
		"cloudflare:\n  zones: [{name: example.com, zone_id: z1, asn_rule: {ruleset_id: r, rule_id: r}}]\n": "cloudflare.zones[].asn_rule",
	} {
		cfg, err := config.Decode(strings.NewReader(base + old))
		if err != nil {
			t.Errorf("%q: %v, want it accepted", old, err)
			continue
		}
		if lint := strings.Join(cfg.Lint(), "\n"); !strings.Contains(lint, want+" is no longer used and was ignored") {
			t.Errorf("%q: lint = %q, want a warning naming %s", old, lint, want)
		}
	}
	kept, err := config.Decode(strings.NewReader(base + "cloudflare:\n  enabled: true\n  dry_run: true\n  zones: [{name: example.com, zone_id: z1, under_attack: true}]\n"))
	if err != nil || !kept.Cloudflare.Enabled || len(kept.Cloudflare.Zones) != 1 || kept.Cloudflare.Zones[0].ZoneID != "z1" {
		t.Fatalf("settings next to removed ones were lost: %+v, %v", kept.Cloudflare, err)
	}
	// Other unknown keys still fail, and a second document is still refused.
	for _, bad := range []string{"cloudflare:\n  dry_run: true\n  typo_key: 1\n", "cloudflare:\n  dry_run: true\n---\nversion: 1\n"} {
		if _, err := config.Decode(strings.NewReader(base + bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// A config that still has the removed CrowdSec block loads, keeps everything else, and says so.
func TestRemovedCrowdSecBlockIsIgnored(t *testing.T) {
	cfg, err := config.Decode(strings.NewReader("version: 1\nserver:\n  proxy: {routes: [{name: app, upstream: \"http://127.0.0.1:8080\"}]}\ncrowdsec:\n  enabled: true\n  lapi_url: \"https://lapi.example\"\n  api_key_file: /etc/aegis/crowdsec.key\n  ban_action: challenge\ncloudflare:\n  account_id: abc123\n"))
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if cfg.Cloudflare.AccountID != "abc123" || len(cfg.Server.Proxy.Routes) != 1 {
		t.Fatalf("settings next to the removed block were lost: %+v", cfg)
	}
	if lint := strings.Join(cfg.Lint(), "\n"); !strings.Contains(lint, "crowdsec is no longer used and was ignored: CrowdSec support was removed") {
		t.Fatalf("lint = %q", lint)
	}
}
