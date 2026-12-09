package config_test

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/doppelops/aegis/internal/config"
)

func TestResolvePEMAndAdminMTLSEnvValidation(t *testing.T) {
	sample := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	f := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(f, []byte(sample), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	gotFile, err := config.ResolvePEM("", f, 1<<20)
	if err != nil || string(gotFile) != sample {
		t.Fatalf("ResolvePEM file = (%q, %v)", gotFile, err)
	}

	t.Setenv("AEGIS_TEST_PEM_RAW", sample)
	t.Setenv("AEGIS_TEST_PEM_ESC", strings.ReplaceAll(sample, "\n", `\n`))
	t.Setenv("AEGIS_TEST_PEM_B64", base64.StdEncoding.EncodeToString([]byte(sample)))
	t.Setenv("AEGIS_TEST_PEM_BAD", "not-pem-or-b64!!!")
	t.Setenv("AEGIS_TEST_PEM_NONPEM_B64", base64.StdEncoding.EncodeToString([]byte("hello world")))

	for _, env := range []string{"AEGIS_TEST_PEM_RAW", "AEGIS_TEST_PEM_ESC", "AEGIS_TEST_PEM_B64"} {
		got, err := config.ResolvePEM(env, "", 1<<20)
		if err != nil || !strings.Contains(string(got), "-----BEGIN CERTIFICATE-----") {
			t.Fatalf("ResolvePEM(%s) = (%q, %v)", env, got, err)
		}
	}

	for _, tc := range []struct {
		name, env, file string
		limit           int64
	}{
		{"both env and file", "AEGIS_TEST_PEM_RAW", f, 1 << 20},
		{"neither set", "", "", 1 << 20},
		{"unset env", "AEGIS_TEST_PEM_UNSET", "", 1 << 20},
		{"invalid b64", "AEGIS_TEST_PEM_BAD", "", 1 << 20},
		{"b64 non-pem", "AEGIS_TEST_PEM_NONPEM_B64", "", 1 << 20},
		{"oversized", "AEGIS_TEST_PEM_RAW", "", 16},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.ResolvePEM(tc.env, tc.file, tc.limit); err == nil {
				t.Fatalf("ResolvePEM(%s) succeeded, want error", tc.name)
			}
		})
	}

	// Config validation: env-only mTLS allows non-loopback admin_listen; file+env overlap fails closed.
	validEnvYAML := "version: 1\nserver:\n  admin_listen: \"0.0.0.0:9090\"\n  admin:\n    mtls_client_ca_env: CA_PEM\n    tls_cert_env: CERT_PEM\n    tls_key_env: KEY_PEM\n  proxy:\n    routes:\n      - name: app\n        upstream: \"http://127.0.0.1:3000\"\n"
	cfg, err := config.Decode(strings.NewReader(validEnvYAML))
	if err != nil || !cfg.Server.AdminMTLSEnabled() {
		t.Fatalf("Decode env mTLS = (%v, %v), want enabled", cfg.Server.AdminMTLSEnabled(), err)
	}

	overlapYAML := validEnvYAML + ""
	overlapYAML = strings.Replace(overlapYAML, "tls_key_env: KEY_PEM", "tls_key_env: KEY_PEM\n    tls_key_file: /etc/aegis/k.pem", 1)
	if _, err := config.Decode(strings.NewReader(overlapYAML)); err == nil || !strings.Contains(err.Error(), "tls_key_file") {
		t.Fatalf("expected mutual exclusion error for tls_key_file+env, got %v", err)
	}
}
