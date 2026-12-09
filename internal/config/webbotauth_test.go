package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestWebBotAuthValidation(t *testing.T) {
	rejects := []decodeRejectCase{
		{
			name:    "negative max_clock_skew rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  max_clock_skew: -1s\n",
			wantErr: "max_clock_skew",
		},
		{
			name:    "max_clock_skew above 5m rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  max_clock_skew: 6m\n",
			wantErr: "max_clock_skew",
		},
		{
			name:    "max_signature_age below 10s rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  max_signature_age: 5s\n",
			wantErr: "max_signature_age",
		},
		{
			name:    "max_signature_age above 1h rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  max_signature_age: 2h\n",
			wantErr: "max_signature_age",
		},
		{
			name:    "directory missing name rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - path: /etc/aegis/bot.json\n",
			wantErr: "missing or duplicate web_bot_auth directory name",
		},
		{
			name:    "duplicate directory name rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, path: /etc/aegis/a.json}\n    - {name: bot, path: /etc/aegis/b.json}\n",
			wantErr: "missing or duplicate web_bot_auth directory name",
		},
		{
			name:    "directory missing both path and url rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - name: bot\n",
			wantErr: "must set exactly one of path or url",
		},
		{
			name:    "directory setting both path and url rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, path: /etc/aegis/a.json, url: https://bot.example.com/.well-known/http-message-signatures-directory}\n",
			wantErr: "must set exactly one of path or url",
		},
		{
			name:    "directory plaintext http url rejected by default",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, url: http://bot.example.com/.well-known/http-message-signatures-directory}\n",
			wantErr: "https://",
		},
		{
			name:    "directory refresh_interval below 1m rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, url: https://bot.example.com/.well-known/http-message-signatures-directory, refresh_interval: 30s}\n",
			wantErr: "refresh_interval",
		},
		{
			name:    "directory path with refresh_interval rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, path: /etc/aegis/a.json, refresh_interval: 5m}\n",
			wantErr: "must not contain NUL or set refresh_interval",
		},
		{
			name:    "directory invalid action rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, path: /etc/aegis/a.json, action: deny}\n",
			wantErr: "web_bot_auth.directories.action",
		},
		{
			name:    "directory non-https agent rejected",
			yaml:    validMinimalYAML + "web_bot_auth:\n  enabled: true\n  directories:\n    - {name: bot, path: /etc/aegis/a.json, agent: http://bot.example.com}\n",
			wantErr: "https://",
		},
	}
	assertDecodeRejects(t, rejects)
}

func TestWebBotAuthValidConfig(t *testing.T) {
	valid := validMinimalYAML + `web_bot_auth:
  enabled: true
  max_clock_skew: 30s
  max_signature_age: 5m
  directories:
    - name: trusted-crawler
      agent: "https://bot.example.com/.well-known/http-message-signatures-directory"
      path: /etc/aegis/bot-jwks.json
      action: allow
    - name: tagged-agent
      path: /etc/aegis/agent-jwks.json
      action: tag
    - name: remote-crawler
      url: "https://crawler.example.com/.well-known/http-message-signatures-directory"
      refresh_interval: 6h
      action: allow
`
	cfg, err := config.Decode(strings.NewReader(valid))
	if err != nil {
		t.Fatalf("valid web_bot_auth config rejected: %v", err)
	}
	if !cfg.WebBotAuth.Enabled || len(cfg.WebBotAuth.Directories) != 3 {
		t.Fatalf("unexpected web_bot_auth config: %+v", cfg.WebBotAuth)
	}
}
