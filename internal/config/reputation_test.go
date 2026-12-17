package config

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestReputationConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		mut     func(*ReputationConfig)
		wantErr string
	}{
		{"defaults valid", func(*ReputationConfig) {}, ""},
		{"https hub url valid", func(r *ReputationConfig) { r.HubURL = "https://hub.aegis.example" }, ""},
		{"http hub url rejected without flag", func(r *ReputationConfig) { r.HubURL = "http://127.0.0.1:8080" }, "requires https://"},
		{"http hub url allowed with flag", func(r *ReputationConfig) { r.HubURL = "http://127.0.0.1:8080"; r.AllowInsecureHTTP = true }, ""},
		{"allow_insecure_http without hub_url", func(r *ReputationConfig) { r.AllowInsecureHTTP = true }, "requires reputation.hub_url"},
		{"hub_url with query rejected", func(r *ReputationConfig) { r.HubURL = "https://hub.example?k=1" }, "query"},
		{"hub_url with credentials rejected", func(r *ReputationConfig) { r.HubURL = "https://u:p@hub.example" }, "credentials"},
		{"hub_interval too short", func(r *ReputationConfig) { r.HubInterval = Duration(30 * time.Second) }, "hub_interval"},
		{"hub_interval too long", func(r *ReputationConfig) { r.HubInterval = Duration(2 * time.Hour) }, "hub_interval"},
		{"install_id_file with NUL rejected", func(r *ReputationConfig) { r.InstallIDFile = "/tmp/a\x00b" }, "NUL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := defaultReputation()
			tc.mut(&r)
			err := r.Validate()
			switch {
			case tc.wantErr == "" && err != nil:
				t.Fatalf("unexpected err: %v", err)
			case tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)):
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestReputationDiffRestartRequired(t *testing.T) {
	base := Default()
	live := base
	live.Reputation.Share = false
	live.Reputation.ShareEUIPs = true
	if diff := DiffRestartRequired(base, live); slices.Contains(diff, "reputation") {
		t.Fatalf("share/share_eu_ips should reload live without restart, got %v", diff)
	}
	restart := base
	restart.Reputation.HubURL = "https://hub.example"
	if diff := DiffRestartRequired(base, restart); !slices.Contains(diff, "reputation") {
		t.Fatalf("hub_url change must require restart, got %v", diff)
	}
}
