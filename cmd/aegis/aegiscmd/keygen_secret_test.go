package aegiscmd

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestKeygenSecret(t *testing.T) {
	out := filepath.Join(t.TempDir(), "service.key")
	var stdout, stderr bytes.Buffer
	if err := runKeygen([]string{"--secret", "--if-missing", "--out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("keygen --secret: %v", err)
	}
	first, err := os.ReadFile(out) //nolint:gosec // G304: path under t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}\n$`).Match(first) {
		t.Fatalf("secret = %q, want 64 hex characters", first)
	}
	if info, _ := os.Stat(out); info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v, want 0600", info.Mode().Perm())
	}
	if err := runKeygen([]string{"--secret", "--if-missing", "--out", out}, &stdout, &stderr); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if again, _ := os.ReadFile(out); !bytes.Equal(again, first) { //nolint:gosec // G304: path under t.TempDir()
		t.Fatal("--if-missing must keep the existing secret")
	}
	if err := runKeygen([]string{"--secret", "--admin-token"}, &stdout, &stderr); err == nil {
		t.Fatal("--secret with --admin-token must fail")
	}
}
