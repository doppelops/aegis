package config

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Webhook payload formats and alert triggers.
const (
	AlertFormatJSON    = "json"
	AlertFormatSlack   = "slack"
	AlertFormatDiscord = "discord"

	AlertTriggerDenialSpike   = "denial_spike"
	AlertTriggerReplaySpike   = "replay_spike"
	AlertTriggerFirewallSpike = "firewall_spike"

	defaultAlertThreshold = 20
	maxAlertThreshold     = 100_000
	minAlertWindow        = 10 * time.Second
	maxAlertWindow        = 24 * time.Hour
	defaultAlertWindow    = 5 * time.Minute
	defaultAlertCooldown  = 15 * time.Minute
)

// AlertsConfig configures optional outbound webhook alerts when security events spike.
type AlertsConfig struct {
	Enabled  bool                 `yaml:"enabled" json:"enabled" doc:"Enable outbound webhook alerts (default false)."`
	Webhooks []WebhookAlertConfig `yaml:"webhooks,omitempty" json:"webhooks,omitempty" doc:"Configured webhook destinations and rate-spike thresholds."`
}

// WebhookAlertConfig configures one outbound alert webhook.
type WebhookAlertConfig struct {
	Name              string     `yaml:"name" json:"name" doc:"Unique webhook identifier [a-zA-Z0-9_-]{1,64}."`
	URL               string     `yaml:"url,omitempty" json:"url,omitempty" doc:"Webhook URL (https:// required unless allow_insecure_http is true; server-only and redacted in /api/v1/config)."`
	URLEnv            string     `yaml:"url_env,omitempty" json:"url_env,omitempty" doc:"Environment variable holding the webhook URL (mutually exclusive with url and url_file; server-only)."`
	URLFile           string     `yaml:"url_file,omitempty" json:"url_file,omitempty" doc:"Path to file holding the webhook URL (mutually exclusive with url and url_env; server-only)."`
	Format            string     `yaml:"format,omitempty" json:"format,omitempty" doc:"Payload format: json (default), slack, or discord."`
	Triggers          StringList `yaml:"triggers,omitempty" json:"triggers,omitempty" doc:"Event triggers: denial_spike, replay_spike, and/or firewall_spike (default [denial_spike, replay_spike])."`
	Threshold         int        `yaml:"threshold,omitempty" json:"threshold,omitempty" doc:"Matching events within window before alerting [1,100000] (default 20)."`
	Window            Duration   `yaml:"window,omitempty" json:"window,omitempty" doc:"Sliding window for counting matching events [10s,24h] (default 5m)."`
	Cooldown          Duration   `yaml:"cooldown,omitempty" json:"cooldown,omitempty" doc:"Minimum interval between repeated alerts per trigger [10s,24h] (default 15m)."`
	AllowInsecureHTTP bool       `yaml:"allow_insecure_http,omitempty" json:"allow_insecure_http,omitempty" doc:"Allow plaintext http:// webhook URLs for LAN/test receivers (server-only)."`
}

// EffectiveFormat returns w.Format or the default JSON format.
func (w WebhookAlertConfig) EffectiveFormat() string {
	if w.Format != "" {
		return w.Format
	}
	return AlertFormatJSON
}

// EffectiveTriggers returns configured triggers or the default denial/replay spikes.
func (w WebhookAlertConfig) EffectiveTriggers() []string {
	if len(w.Triggers) > 0 {
		return slices.Clone(w.Triggers)
	}
	return []string{AlertTriggerDenialSpike, AlertTriggerReplaySpike}
}

// EffectiveThreshold returns w.Threshold or the default (20).
func (w WebhookAlertConfig) EffectiveThreshold() int {
	if w.Threshold > 0 {
		return w.Threshold
	}
	return defaultAlertThreshold
}

// EffectiveWindow returns w.Window or the default (5m).
func (w WebhookAlertConfig) EffectiveWindow() time.Duration {
	if w.Window > 0 {
		return w.Window.Duration()
	}
	return defaultAlertWindow
}

// EffectiveCooldown returns w.Cooldown or the default (15m).
func (w WebhookAlertConfig) EffectiveCooldown() time.Duration {
	if w.Cooldown > 0 {
		return w.Cooldown.Duration()
	}
	return defaultAlertCooldown
}

// ValidateAlerts validates outbound webhook alert configuration.
func ValidateAlerts(a AlertsConfig) error {
	seen := make(map[string]bool, len(a.Webhooks))
	for i, w := range a.Webhooks {
		field := fmt.Sprintf("alerts.webhooks[%d]", i)
		if !isSafeCloudflareID(w.Name) {
			return fmt.Errorf("config: %s.name %q must be 1..64 ASCII letters, digits, '-' or '_'", field, w.Name)
		}
		if seen[w.Name] {
			return fmt.Errorf("config: %s.name %q is listed twice", field, w.Name)
		}
		seen[w.Name] = true
		if err := validateWebhookTarget(field, w); err != nil {
			return err
		}
		if err := validateWebhookParams(field, w); err != nil {
			return err
		}
	}
	return nil
}

func validateWebhookTarget(field string, w WebhookAlertConfig) error {
	sources := 0
	if w.URL != "" {
		sources++
	}
	if w.URLEnv != "" {
		sources++
	}
	if w.URLFile != "" {
		sources++
	}
	if sources != 1 {
		return fmt.Errorf("config: %s requires exactly one of url, url_env, or url_file", field)
	}
	if w.URL != "" {
		return ValidateFeedURL(w.URL, w.AllowInsecureHTTP)
	}
	if w.URLFile != "" {
		if strings.TrimSpace(w.URLFile) == "" || strings.ContainsRune(w.URLFile, 0) {
			return fmt.Errorf("config: %s.url_file must be a valid non-empty path", field)
		}
		return nil
	}
	if !isSafeEnvName(w.URLEnv) {
		return fmt.Errorf("config: %s.url_env %q must be a valid environment variable name", field, w.URLEnv)
	}
	return nil
}

func validateWebhookParams(field string, w WebhookAlertConfig) error {
	if err := oneOfOptional(field+".format", w.Format, AlertFormatJSON, AlertFormatSlack, AlertFormatDiscord); err != nil {
		return err
	}
	seenTrig := make(map[string]bool, len(w.Triggers))
	for _, tr := range w.Triggers {
		if err := oneOf(field+".triggers", tr, AlertTriggerDenialSpike, AlertTriggerReplaySpike, AlertTriggerFirewallSpike); err != nil {
			return err
		}
		if seenTrig[tr] {
			return fmt.Errorf("config: %s.triggers lists %q twice", field, tr)
		}
		seenTrig[tr] = true
	}
	if w.Threshold < 0 || w.Threshold > maxAlertThreshold {
		return fmt.Errorf("config: %s.threshold must be in [1,%d] (got %d)", field, maxAlertThreshold, w.Threshold)
	}
	if w.Window != 0 && (w.Window.Duration() < minAlertWindow || w.Window.Duration() > maxAlertWindow) {
		return fmt.Errorf("config: %s.window must be in [10s,24h] (got %s)", field, w.Window.Duration())
	}
	if w.Cooldown != 0 && (w.Cooldown.Duration() < minAlertWindow || w.Cooldown.Duration() > maxAlertWindow) {
		return fmt.Errorf("config: %s.cooldown must be in [10s,24h] (got %s)", field, w.Cooldown.Duration())
	}
	return nil
}

func isSafeEnvName(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}
