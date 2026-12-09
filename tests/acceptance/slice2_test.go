package acceptance_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
	"github.com/doppelops/aegis/internal/policy"
)

const validSlice2YAML = `version: 1
server:
  proxy:
    routes:
      - name: "api"
        hosts: ["api.example.test"]
        paths: ["/api/*"]
        upstream: "http://127.0.0.1:3001"
        profile: "default"
policies:
  profiles:
    default:
      enforcement: "shadow"
identity:
  trusted_proxies: ["127.0.0.1/32", "::1/128"]
  ipv4_prefix_bits: 24
  ipv6_prefix_bits: 56
scoring:
  thresholds:
    metarefresh: 20
    pow: 40
    deny: 90
challenge:
  delivery: "inline"
store:
  backend: "memory"
`

func TestSlice2ConfigLoadAndStrictValidation(t *testing.T) {
	t.Run("valid YAML config loads with defaults and maps to RuntimeSnapshot", func(t *testing.T) {
		cfgPath := filepath.Join(t.TempDir(), "aegis.yaml")
		if err := os.WriteFile(cfgPath, []byte(validSlice2YAML), 0o600); err != nil {
			t.Fatalf("write config: %v", err)
		}
		cfg, err := config.Load(cfgPath)
		if err != nil {
			t.Fatalf("config.Load failed: %v", err)
		}
		if cfg.Server.AdminListen != "127.0.0.1:9090" {
			t.Fatalf("default admin_listen = %q, want 127.0.0.1:9090", cfg.Server.AdminListen)
		}
		snap := cfg.ToRuntimeSnapshot()
		if len(snap.Routes) != 1 || snap.Routes[0].Name != "api" || snap.Routes[0].Upstream != "http://127.0.0.1:3001" {
			t.Fatalf("unexpected RuntimeSnapshot: %+v", snap)
		}
	})

	rejectCases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{name: "unknown top-level key", yaml: validSlice2YAML + "\nunknown_top_level_key: true\n", wantErr: "field unknown_top_level_key not found"},
		{name: "unknown nested key", yaml: strings.Replace(validSlice2YAML, "server:\n", "server:\n  unknown_nested: 1\n", 1), wantErr: "field unknown_nested not found"},
		{name: "future v0.2 section", yaml: validSlice2YAML + "\nwaf:\n  coraza:\n    enabled: true\n", wantErr: "field waf not found"},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name+" fails fast via KnownFields", func(t *testing.T) {
			_, err := config.Decode(strings.NewReader(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestExampleConfigsValid(t *testing.T) {
	matches, err := filepath.Glob(filepath.Join("..", "..", "examples", "*.yaml"))
	if err != nil {
		t.Fatalf("glob examples: %v", err)
	}
	if len(matches) == 0 {
		t.Fatal("expected at least one example YAML config in examples/")
	}
	for _, path := range matches {
		t.Run(filepath.Base(path), func(t *testing.T) {
			cfg, err := config.Load(path)
			if err != nil {
				t.Fatalf("example config %s failed validation: %v", path, err)
			}
			if _, err := policy.New(cfg.Policies); err != nil {
				t.Fatalf("example config %s failed policy compilation: %v", path, err)
			}
		})
	}
}

func TestGeneratedConfigReferenceMatchesSchema(t *testing.T) {
	mdBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "reference", "config.md"))
	if err != nil {
		t.Fatalf("read generated docs/reference/config.md: %v", err)
	}
	md := string(mdBytes)
	for _, key := range []string{"version", "server.proxy.routes", "identity.trusted_proxies", "scoring.thresholds.pow", "challenge.token.bind_fields", "store.backend", "feeds", "policies.profiles"} {
		if !strings.Contains(md, "`"+key+"`") {
			t.Fatalf("generated config.md missing key %q", key)
		}
	}

	schemaBytes, err := os.ReadFile(filepath.Join("..", "..", "docs", "reference", "config.schema.json"))
	if err != nil {
		t.Fatalf("read generated docs/reference/config.schema.json: %v", err)
	}
	var schema map[string]any
	if err := json.Unmarshal(schemaBytes, &schema); err != nil {
		t.Fatalf("generated config.schema.json invalid JSON: %v", err)
	}
	if schema["additionalProperties"] != false {
		t.Fatalf("root schema additionalProperties = %v, want false", schema["additionalProperties"])
	}
	props, ok := schema["properties"].(map[string]any)
	if !ok {
		t.Fatalf("schema properties missing or wrong type")
	}
	for _, section := range []string{"version", "server", "identity", "scoring", "challenge", "store", "feeds", "policies"} {
		if _, exists := props[section]; !exists {
			t.Fatalf("schema missing top-level property %q", section)
		}
	}
}
