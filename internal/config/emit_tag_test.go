package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/pkg/engine"
)

func TestValidateRuleEmitTag(t *testing.T) {
	valid := []string{
		"custom:webmcp",
		"app.v1:checkout-bot",
		"team_1:sub:tag_2",
		strings.Repeat("a", 10) + ":" + strings.Repeat("b", engine.MaxEventTagLen-11),
	}
	base := func(tag string) config.Config {
		cfg := config.Default()
		cfg.Server.Proxy.Routes = []config.RouteConfig{{Name: "app", Hosts: config.StringList{"example.com"}, Upstream: "http://127.0.0.1:8081"}}
		cfg.Policies.Profiles = map[string]config.ProfileConfig{
			"default": {Rules: []config.RuleConfig{{ID: "tag-rule", Paths: config.StringList{"/mcp/*"}, EmitTag: tag}}},
		}
		return cfg
	}
	for _, tag := range valid {
		if err := base(tag).Validate(); err != nil {
			t.Errorf("emit_tag %q should be valid, got %v", tag, err)
		}
	}

	invalid := []string{
		"nocolon",
		":missing-ns",
		"missing-val:",
		"Custom:Upper",
		"custom:has space",
		"!custom:negated",
		"custom:bad*",
		strings.Repeat("a", 10) + ":" + strings.Repeat("b", engine.MaxEventTagLen-10),
	}
	for _, tag := range invalid {
		if err := base(tag).Validate(); err == nil {
			t.Errorf("emit_tag %q should be rejected", tag)
		}
	}
}
