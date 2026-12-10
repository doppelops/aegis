package config_test

import (
	"slices"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestValidateAlerts(t *testing.T) {
	valid := config.AlertsConfig{
		Enabled: true,
		Webhooks: []config.WebhookAlertConfig{
			{Name: "ops-slack", URLEnv: "AEGIS_SLACK_URL", Format: "slack"},
			{Name: "discord", URL: "https://discord.com/api/webhooks/1/secret", Format: "discord", Triggers: config.StringList{"firewall_spike"}, Threshold: 50, Window: config.Duration(time.Minute), Cooldown: config.Duration(5 * time.Minute)},
			{Name: "local", URLFile: "/run/secrets/webhook", AllowInsecureHTTP: true},
		},
	}
	if err := config.ValidateAlerts(valid); err != nil {
		t.Fatalf("ValidateAlerts(valid): %v", err)
	}
	def := valid.Webhooks[0]
	if def.EffectiveFormat() != "json" && def.Format == "" {
		t.Fatalf("unexpected effective format")
	}
	if w := (config.WebhookAlertConfig{Name: "x", URLEnv: "U"}); w.EffectiveFormat() != "json" || w.EffectiveThreshold() != 20 ||
		w.EffectiveWindow() != 5*time.Minute || w.EffectiveCooldown() != 15*time.Minute ||
		!slices.Equal(w.EffectiveTriggers(), []string{"denial_spike", "replay_spike"}) {
		t.Fatalf("unexpected defaults: format=%q thr=%d win=%s cool=%s trig=%v",
			w.EffectiveFormat(), w.EffectiveThreshold(), w.EffectiveWindow(), w.EffectiveCooldown(), w.EffectiveTriggers())
	}

	invalid := []struct {
		name string
		cfg  config.AlertsConfig
	}{
		{"bad name", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "ops slack", URLEnv: "A"}}}},
		{"duplicate name", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A"}, {Name: "a", URLEnv: "B"}}}},
		{"no target", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a"}}}},
		{"two targets", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URL: "https://example.com/w", URLEnv: "A"}}}},
		{"http without allow", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URL: "http://127.0.0.1:9000/w"}}}},
		{"bad url_env", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "123BAD="}}}},
		{"bad url_file", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLFile: "/tmp/a\x00b"}}}},
		{"bad format", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Format: "teams"}}}},
		{"bad trigger", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Triggers: config.StringList{"login"}}}}},
		{"dup trigger", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Triggers: config.StringList{"denial_spike", "denial_spike"}}}}},
		{"negative threshold", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Threshold: -1}}}},
		{"huge threshold", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Threshold: 100001}}}},
		{"short window", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Window: config.Duration(time.Second)}}}},
		{"long cooldown", config.AlertsConfig{Webhooks: []config.WebhookAlertConfig{{Name: "a", URLEnv: "A", Cooldown: config.Duration(48 * time.Hour)}}}},
	}
	for _, tc := range invalid {
		if err := config.ValidateAlerts(tc.cfg); err == nil {
			t.Errorf("%s: expected error", tc.name)
		}
	}
}
