package config_test

import (
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestRouteProtocolValues(t *testing.T) {
	withProtocol := func(p string) string {
		return strings.Replace(validMinimalYAML, `upstream: "http://127.0.0.1:3000"`, `upstream: "http://127.0.0.1:3000"`+"\n        protocol: "+p, 1)
	}
	for _, p := range []string{"web", "mcp", "a2a", "agent"} {
		cfg, err := config.Decode(strings.NewReader(withProtocol(p)))
		if err != nil {
			t.Fatalf("protocol %q rejected: %v", p, err)
		}
		if got := cfg.ToRuntimeSnapshot().Routes[0].Protocol; got != p {
			t.Errorf("protocol %q reached the runtime snapshot as %q", p, got)
		}
	}
	if _, err := config.Decode(strings.NewReader(validMinimalYAML)); err != nil {
		t.Fatalf("a route without a protocol must stay valid: %v", err)
	}
	for _, p := range []string{"grpc", "MCP", "mcp "} {
		if _, err := config.Decode(strings.NewReader(withProtocol(`"` + p + `"`))); err == nil || !strings.Contains(err.Error(), "protocol") {
			t.Errorf("protocol %q: err = %v, want it rejected by name", p, err)
		}
	}
}
