package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestPoppyValidation(t *testing.T) {
	d := config.Default().Poppy
	if d.Enabled || d.MaxAge.Duration() != time.Minute || d.InvalidScore != 45 || d.AllowVerified || len(d.AllowedClients) != 0 {
		t.Fatalf("defaults: %+v", d)
	}
	if err := config.ValidatePoppy(config.PoppyConfig{Enabled: true, AllowedClients: config.StringList{"https://agent.example/client.json"},
		Audience: "https://shop.example", MaxAge: config.Duration(time.Minute)}); err != nil {
		t.Fatalf("valid: %v", err)
	}
	assertDecodeRejects(t, []decodeRejectCase{
		{name: "max_age too short", yaml: validMinimalYAML + "poppy:\n  max_age: 1s\n", wantErr: "poppy.max_age"},
		{name: "invalid_score too high", yaml: validMinimalYAML + "poppy:\n  invalid_score: 101\n", wantErr: "poppy.invalid_score"},
		{name: "http client_id", yaml: validMinimalYAML + "poppy:\n  allowed_clients: [\"http://agent.example/c.json\"]\n", wantErr: "allowed_clients[0]"},
		{name: "bare domain", yaml: validMinimalYAML + "poppy:\n  allowed_clients: [agent.example]\n", wantErr: "allowed_clients[0]"},
		{name: "user name", yaml: validMinimalYAML + "poppy:\n  allowed_clients: [\"https://u:p@agent.example/c.json\"]\n", wantErr: "allowed_clients[0]"},
		{name: "audience slash", yaml: validMinimalYAML + "poppy:\n  audience: \"https://shop.example/\"\n", wantErr: "poppy.audience"},
		{name: "audience http", yaml: validMinimalYAML + "poppy:\n  audience: \"http://shop.example\"\n", wantErr: "poppy.audience"},
		{name: "too many", yaml: validMinimalYAML + "poppy:\n  allowed_clients: [" + strings.Repeat("\"https://a.example\",", 65) + "]\n", wantErr: "at most 64"},
	})
}
