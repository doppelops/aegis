package config_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestEffectiveWebBotAuthHosts(t *testing.T) {
	cfg := lintCfg(config.RouteConfig{Name: "a", Hosts: []string{"a.example.com", "*"}}, config.RouteConfig{Name: "b", Hosts: []string{"b.example.com"}})
	cfg.WebBotAuth.Enabled = true
	if got := cfg.EffectiveWebBotAuth().Hosts; !slices.Equal(got, config.StringList{"a.example.com", "b.example.com"}) {
		t.Fatalf("hosts from routes = %v", got)
	}
	cfg.WebBotAuth.Hosts = config.StringList{"only.example.com"}
	if got := cfg.EffectiveWebBotAuth().Hosts; !slices.Equal(got, config.StringList{"only.example.com"}) {
		t.Fatalf("explicit hosts = %v", got)
	}

	for _, bad := range []string{"*", "*.example.com", ""} {
		w := config.Default().WebBotAuth
		w.Hosts = config.StringList{bad}
		if err := config.ValidateWebBotAuth(w); err == nil {
			t.Errorf("hosts %q accepted, want an error", bad)
		}
	}

	catchAll := lintCfg(config.RouteConfig{Name: "all", Hosts: []string{"*"}})
	catchAll.WebBotAuth.Enabled = true
	if !slices.ContainsFunc(catchAll.Lint(), func(w string) bool { return strings.Contains(w, "web_bot_auth.hosts") }) {
		t.Fatalf("lint = %v, want a web_bot_auth.hosts warning", catchAll.Lint())
	}
}
