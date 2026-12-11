package config_test

import (
	"strings"
	"testing"
	"time"

	"github.com/doppelops/aegis/internal/config"
)

func TestIngestedHistorySettings(t *testing.T) {
	day := config.Duration(24 * time.Hour)
	base := func(backend string, in config.EventIngestedConfig) config.EventsConfig {
		h := config.EventHistoryConfig{Backend: backend, Path: "/tmp/h.db", Keep: day, MaxEvents: 100000, Ingested: in}
		if backend == config.EventHistoryPostgres || backend == config.EventHistoryClickHouse {
			h.DSNEnv = "X"
		}
		if backend == config.EventHistoryClickHouse {
			for _, k := range []string{"request.denied", "challenge.issued", "challenge.solved", "challenge.failed", "token.binding_mismatch", "token.replayed", "verify.probe", "firewall.drop"} {
				h.Record.Kinds = append(h.Record.Kinds, k)
			}
		}
		return config.EventsConfig{History: h}
	}
	off := false
	for _, tc := range []struct {
		name, backend, want string
		in                  config.EventIngestedConfig
	}{
		{name: "unset", backend: "file"},
		{name: "own limits", backend: "file", in: config.EventIngestedConfig{Keep: day, MaxEvents: 50000}},
		{name: "keep too short", backend: "file", in: config.EventIngestedConfig{Keep: config.Duration(time.Minute)}, want: "ingested.keep"},
		{name: "cap too small", backend: "sqlite", in: config.EventIngestedConfig{MaxEvents: 5}, want: "ingested.max_events"},
		{name: "cap on a server database", backend: "postgres", in: config.EventIngestedConfig{MaxEvents: 500}, want: "only for backend file or sqlite"},
		{name: "keep on a server database", backend: "postgres", in: config.EventIngestedConfig{Keep: day}},
		{name: "keep on clickhouse", backend: "clickhouse", in: config.EventIngestedConfig{Keep: day}, want: "not supported by backend clickhouse"},
		{name: "off on clickhouse", backend: "clickhouse", in: config.EventIngestedConfig{Enabled: &off}},
	} {
		err := config.ValidateEvents(base(tc.backend, tc.in))
		if (tc.want == "") != (err == nil) || (err != nil && !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%s: error %v, want %q", tc.name, err, tc.want)
		}
	}
}

func TestIngestedSettingsApplyWithoutRestart(t *testing.T) {
	a := config.Config{}
	b := config.Config{}
	off := false
	b.Events.History.Ingested = config.EventIngestedConfig{Enabled: &off, MaxEvents: 500}
	if got := config.DiffRestartRequired(a, b); len(got) != 0 {
		t.Fatalf("restart required for %v, want none", got)
	}
}

func TestEventOutputScope(t *testing.T) {
	for scope, ok := range map[string]bool{"": true, "all": true, "web": true, "ingested": true, "router": false} {
		err := config.ValidateEvents(config.EventsConfig{
			History: config.EventHistoryConfig{Backend: "memory"},
			Outputs: []config.EventOutputConfig{{Type: "stdout", Scope: scope}},
		})
		if (err == nil) != ok {
			t.Errorf("scope %q: %v", scope, err)
		}
	}
}

func TestRecordRequestsAppliesWithoutRestart(t *testing.T) {
	a := config.Config{}
	b := config.Config{}
	b.Events.RecordRequests = true
	if got := config.DiffRestartRequired(a, b); len(got) != 0 {
		t.Fatalf("restart required for %v, want none", got)
	}
}
