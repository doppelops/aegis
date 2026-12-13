package aegiscmd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeValidateConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "aegis.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil { //nolint:gosec // G703: p is inside the test temp dir
		t.Fatal(err)
	}
	return p
}

func noEnv(string) string { return "" }

func TestValidateAcceptsExampleConfig(t *testing.T) {
	var out bytes.Buffer
	err := runCLI([]string{"validate", "--config", filepath.Join("..", "..", "..", "examples", "basic.yaml")}, noEnv, &out, &bytes.Buffer{})
	if err != nil {
		t.Fatalf("validate example: %v", err)
	}
	if !strings.Contains(out.String(), "OK (") {
		t.Fatalf("output = %q, want an OK line", out.String())
	}
}

func TestValidateUsesAegisConfigEnv(t *testing.T) {
	path := filepath.Join("..", "..", "..", "examples", "basic.yaml")
	getenv := func(k string) string {
		if k == "AEGIS_CONFIG" {
			return path
		}
		return ""
	}
	if err := runValidate(nil, getenv, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("validate via AEGIS_CONFIG: %v", err)
	}
}

func TestValidateRejectsBadInput(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "basic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		cfg  string
		want string
	}{
		{"no config given", nil, "", "no config file"},
		{"missing file", []string{"--config", "/nonexistent/aegis.yaml"}, "", "read config"},
		{"unknown key", nil, "version: 1\nbogus_key: true\n", "bogus_key"},
		{"bad CEL", nil, strings.Replace(string(good), `rules:`, "rules:\n        - id: bad\n          cel: 'req.ua.nope('\n          action: deny", 1), ""},
		{"extra argument", []string{"x"}, "", "unexpected arguments"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if tt.cfg != "" {
				args = append([]string{"--config", writeValidateConfig(t, tt.cfg)}, args...)
			}
			err := runValidate(args, noEnv, &bytes.Buffer{}, &bytes.Buffer{})
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestValidateJSONAndWarnings(t *testing.T) {
	cfg := filepath.Join("..", "..", "..", "examples", "production.yaml")
	var out bytes.Buffer
	if err := runValidate([]string{"--config", cfg, "--json"}, noEnv, &out, &bytes.Buffer{}); err != nil {
		t.Fatalf("validate --json: %v", err)
	}
	var got validateResult
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("output %q is not JSON: %v", out.String(), err)
	}
	if !got.Valid || len(got.Warnings) == 0 {
		t.Fatalf("result = %+v, want valid with a warning", got)
	}
	var text bytes.Buffer
	if err := runValidate([]string{"--config", cfg}, noEnv, &text, &bytes.Buffer{}); err != nil || !strings.Contains(text.String(), "warning: ") {
		t.Fatalf("text output = %q, err = %v; want a warning line and success", text.String(), err)
	}
	if err := runValidate([]string{"--config", cfg, "--strict"}, noEnv, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
		t.Fatal("--strict with warnings: expected an error")
	}
}

func TestValidateJSONReportsError(t *testing.T) {
	var out bytes.Buffer
	err := runValidate([]string{"--json", "--config", writeValidateConfig(t, "version: 1\nbogus_key: true\n")}, noEnv, &out, &bytes.Buffer{})
	if err == nil {
		t.Fatal("expected a non-zero exit (error)")
	}
	var got validateResult
	if jerr := json.Unmarshal(out.Bytes(), &got); jerr != nil || got.Valid || !strings.Contains(got.Error, "bogus_key") {
		t.Fatalf("output %q (%v), want valid=false and an error naming bogus_key", out.String(), jerr)
	}
}

func TestValidateDoesNotNeedRuntimeSecretFiles(t *testing.T) {
	good, err := os.ReadFile(filepath.Join("..", "..", "..", "examples", "basic.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := strings.Replace(string(good), "\npolicies:", "\nchallenge:\n  token:\n    signing_keys_file: /nonexistent/keys.json\n\npolicies:", 1)
	if err := runValidate([]string{"--config", writeValidateConfig(t, cfg)}, noEnv, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("a missing keys file must not fail offline validation: %v", err)
	}
}
