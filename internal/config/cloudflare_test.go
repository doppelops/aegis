package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestValidateCloudflareConfig(t *testing.T) {
	// YAML decoding defaults dry_run=true and writer_enabled=true when omitted.
	decoded, err := config.Decode(strings.NewReader("version: 1\nserver:\n  proxy: {routes: [{name: app, upstream: \"http://127.0.0.1:8080\"}]}\ncloudflare:\n  enabled: true\n  account_id: acct_01\n  list_id: list-01\n"))
	if err != nil {
		t.Fatalf("Decode dry-run default config failed: %v", err)
	}
	if !decoded.Cloudflare.DryRun || !decoded.Cloudflare.WriterEnabled {
		t.Fatalf("YAML defaults: dry_run=%v writer=%v, want (true, true)", decoded.Cloudflare.DryRun, decoded.Cloudflare.WriterEnabled)
	}

	// Standby replica (writer_enabled=false) with dry_run=false requires no API token.
	standby := config.CloudflareConfig{Enabled: true, DryRun: false, WriterEnabled: false, AccountID: "acct_01", ListID: "list-01"}
	if err := config.ValidateCloudflare(standby); err != nil {
		t.Fatalf("standby config rejected: %v", err)
	}

	// Live writer with valid token env and custom HTTPS base URL passes.
	live := config.CloudflareConfig{
		Enabled: true, DryRun: false, WriterEnabled: true, AccountID: "acct_01", ListID: "list-01",
		APITokenEnv: "CF_TOKEN", APIBaseURL: "https://api.cloudflare.com/client/v4",
	}
	if err := config.ValidateCloudflare(live); err != nil {
		t.Fatalf("live config rejected: %v", err)
	}

	cases := []struct {
		name string
		cfg  config.CloudflareConfig
		want string
	}{
		{"both token sources", config.CloudflareConfig{APITokenEnv: "A", APITokenFile: "/b"}, "only one of api_token_env"},
		{"max_items too high", config.CloudflareConfig{MaxItems: 10001}, "max_items"},
		{"item_ttl too short", config.CloudflareConfig{ItemTTL: config.Duration(10 * time.Second)}, "item_ttl"},
		{"reconcile_interval too short", config.CloudflareConfig{ReconcileInterval: config.Duration(time.Second)}, "reconcile_interval"},
		{"missing ids", config.CloudflareConfig{Enabled: true, DryRun: true, WriterEnabled: true}, "account_id and list_id"},
		{"path traversal account_id", config.CloudflareConfig{Enabled: true, DryRun: true, WriterEnabled: true, AccountID: "../evil", ListID: "l1"}, "account_id and list_id"},
		{"query in api_base_url", config.CloudflareConfig{Enabled: true, DryRun: true, WriterEnabled: true, AccountID: "a1", ListID: "l1", APIBaseURL: "https://api.cloudflare.com/client/v4?x=1"}, "query string"},
		{"insecure http blocked", config.CloudflareConfig{Enabled: true, DryRun: true, WriterEnabled: true, AccountID: "a1", ListID: "l1", APIBaseURL: "http://127.0.0.1:8080"}, "https"},
		{"live writer missing token", config.CloudflareConfig{Enabled: true, DryRun: false, WriterEnabled: true, AccountID: "a1", ListID: "l1"}, "api_token_env or api_token_file"},
		{"asn_rule bad action", config.CloudflareConfig{ASNRule: config.CloudflareASNRuleConfig{Action: "allow"}}, "asn_rule.action"},
		{"asn_rule missing ids", config.CloudflareConfig{ASNRule: config.CloudflareASNRuleConfig{Enabled: true, ZoneID: "z1"}}, "zone_id, ruleset_id, and rule_id"},
		{"asn_rule max_asns too high", config.CloudflareConfig{ASNRule: config.CloudflareASNRuleConfig{MaxASNs: 201}}, "max_asns"},
		{"under_attack disable >= enable", config.CloudflareConfig{UnderAttack: config.CloudflareUnderAttackConfig{EnableThreshold: 50, DisableThreshold: 50}}, "disable_threshold"},
		{"under_attack disable >= default enable", config.CloudflareConfig{UnderAttack: config.CloudflareUnderAttackConfig{DisableThreshold: 500}}, "disable_threshold"},
		{"under_attack invalid baseline", config.CloudflareConfig{UnderAttack: config.CloudflareUnderAttackConfig{BaselineSecurityLevel: "under_attack"}}, "baseline_security_level"},
		{"under_attack missing zone_id", config.CloudflareConfig{UnderAttack: config.CloudflareUnderAttackConfig{Enabled: true}}, "under_attack.enabled requires valid zone_id"},
		{"under_attack short min_hold", config.CloudflareConfig{UnderAttack: config.CloudflareUnderAttackConfig{MinHold: config.Duration(10 * time.Second)}}, "min_hold"},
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
