package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestAgentBucketValidation(t *testing.T) {
	bucket := func(extra string) string {
		return validMinimalYAML + "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n" + "behavior:\n  enabled: true\n  buckets:\n    - {name: b, scope: mcp_session, window: 1m, limit: 5, score_delta: 30" + extra + "}\n"
	}
	for _, ok := range []string{"", ", match_mcp_methods: [tools/call]", ", match_mcp_methods: [tools/call], match_mcp_tools: [search_deals]"} {
		if _, err := config.Decode(strings.NewReader(bucket(ok))); err != nil {
			t.Errorf("bucket%s rejected: %v", ok, err)
		}
	}
	rejects := []struct{ extra, want string }{
		{", ban_ttl: 5m", "ban_ttl is allowed only"},
		{", event: challenge.failed", "only work on buckets that count requests"},
		{", match_status: [404]", "only work on buckets that count requests"},
		{`, match_mcp_tools: [""]`, "1 to 64 characters"},
		{", match_mcp_methods: [" + strings.Repeat("a", 65) + "]", "1 to 64 characters"},
	}
	for _, r := range rejects {
		if _, err := config.Decode(strings.NewReader(bucket(r.extra))); err == nil || !strings.Contains(err.Error(), r.want) {
			t.Errorf("bucket%s: err = %v, want it to contain %q", r.extra, err, r.want)
		}
	}
	web := strings.Replace(bucket(""), "scope: mcp_session", "scope: ip", 1) // the matchers also need a request-counting bucket on any scope
	if _, err := config.Decode(strings.NewReader(strings.Replace(web, "score_delta: 30", "score_delta: 30, event: verify.probe, match_mcp_tools: [x]", 1))); err == nil {
		t.Error("an event bucket with match_mcp_tools must be rejected")
	}
}
