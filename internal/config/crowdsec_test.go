package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestCrowdSecValidation(t *testing.T) {
	keys := "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n"
	rejects := []decodeRejectCase{
		{
			name:    "enabled without lapi_url rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  enabled: true\n  api_key_env: CS_KEY\n",
			wantErr: "lapi_url",
		},
		{
			name:    "enabled plaintext http rejected by default",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  enabled: true\n  lapi_url: http://127.0.0.1:8080\n  api_key_env: CS_KEY\n",
			wantErr: "https://",
		},
		{
			name:    "enabled without api_key_env or api_key_file rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  enabled: true\n  lapi_url: https://lapi.internal:8080\n",
			wantErr: "api_key_env or api_key_file",
		},
		{
			name:    "both api_key_env and api_key_file rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  enabled: true\n  lapi_url: https://lapi.internal:8080\n  api_key_env: A\n  api_key_file: /tmp/a\n",
			wantErr: "only one of api_key_env or api_key_file",
		},
		{
			name:    "poll_interval below 5s rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  poll_interval: 1s\n",
			wantErr: "poll_interval",
		},
		{
			name:    "poll_interval above 5m rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  poll_interval: 10m\n",
			wantErr: "poll_interval",
		},
		{
			name:    "enabled crowdsec lapi_url with query string rejected",
			yaml:    validMinimalYAML + keys + "crowdsec:\n  enabled: true\n  lapi_url: \"https://lapi.internal:8080?foo=bar\"\n  api_key_env: CS_KEY\n",
			wantErr: "must not contain a query string",
		},
		{
			name:    "push_alerts without machine_id rejected",
			yaml:    validMinimalYAML + "crowdsec:\n  push_alerts: true\n  lapi_url: https://lapi.internal:8080\n  password_env: CS_PW\n",
			wantErr: "machine_id",
		},
		{
			name:    "push_alerts with both password_env and password_file rejected",
			yaml:    validMinimalYAML + "crowdsec:\n  push_alerts: true\n  lapi_url: https://lapi.internal:8080\n  machine_id: m1\n  password_env: A\n  password_file: /tmp/b\n",
			wantErr: "only one of password_env or password_file",
		},
		{
			name:    "alert_threshold out of bounds rejected",
			yaml:    validMinimalYAML + "crowdsec:\n  alert_threshold: 5000\n",
			wantErr: "alert_threshold",
		},
		{
			name:    "alert_decision_ttl below 1m rejected",
			yaml:    validMinimalYAML + "crowdsec:\n  alert_decision_ttl: 10s\n",
			wantErr: "alert_decision_ttl",
		},
		{
			name:    "enabled crowdsec without signing_keys_file fails closed for captcha tier",
			yaml:    validMinimalYAML + "crowdsec:\n  enabled: true\n  lapi_url: https://lapi.internal:8080\n  api_key_env: CS_KEY\n",
			wantErr: "signing_keys_file is required",
		},
	}
	assertDecodeRejects(t, rejects)
}

func TestCrowdSecValidConfig(t *testing.T) {
	keys := "challenge:\n  token:\n    signing_keys_file: /etc/aegis/keys.json\n"
	valid := validMinimalYAML + keys + `crowdsec:
  enabled: true
  lapi_url: "http://127.0.0.1:8080"
  allow_insecure_http: true
  api_key_file: "/etc/aegis/crowdsec.key"
  poll_interval: 15s
  push_alerts: true
  machine_id: "aegis-edge-1"
  password_file: "/etc/aegis/crowdsec.pw"
  alert_threshold: 5
  alert_window: 5m
  alert_decision_ttl: 2h
`
	cfg, err := config.Decode(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("valid crowdsec config rejected: %v", err)
	}
	if !cfg.CrowdSec.Enabled || !cfg.CrowdSec.PushAlerts || cfg.CrowdSec.MachineID != "aegis-edge-1" {
		t.Fatalf("unexpected crowdsec config: %+v", cfg.CrowdSec)
	}
}
