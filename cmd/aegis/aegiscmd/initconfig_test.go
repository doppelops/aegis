package aegiscmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: path inside the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func seedArgs(from, out string, extra ...string) []string {
	return append([]string{"init-config", "--from", from, "--out", out}, extra...)
}

func TestInitConfigCopiesThenIfMissingKeepsEdits(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "starter.yaml")
	dst := filepath.Join(dir, "aegis.yaml")
	if err := os.WriteFile(src, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := runCLI(seedArgs(src, dst, "--if-missing"), noEnv, &out, &bytes.Buffer{}); err != nil || !strings.Contains(out.String(), "wrote") {
		t.Fatalf("first copy: out=%q err=%v", out.String(), err)
	}
	if info, err := os.Stat(dst); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("seeded file: info=%v err=%v, want mode 0600", info, err)
	}
	if err := os.WriteFile(dst, []byte("edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runCLI(seedArgs(src, dst, "--if-missing"), noEnv, &out, &bytes.Buffer{}); err != nil || !strings.Contains(out.String(), "already exists") {
		t.Fatalf("second run: out=%q err=%v", out.String(), err)
	}
	if got := readTestFile(t, dst); got != "edited\n" {
		t.Fatalf("--if-missing changed an existing file: %q", got)
	}
	if err := runCLI(seedArgs(src, dst), noEnv, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("overwrite without --if-missing: %v", err)
	}
	if got := readTestFile(t, dst); got != "version: 1\n" {
		t.Fatalf("overwrite left %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".aegis-init-*")); len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestInitConfigRefusesBadInput(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "starter.yaml")
	if err := os.WriteFile(src, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, bytes.Repeat([]byte("#"), maxSeedConfigBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.yaml")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing source", seedArgs(filepath.Join(dir, "nope.yaml"), filepath.Join(dir, "o1.yaml")), "read --from"},
		{"oversized source", seedArgs(big, filepath.Join(dir, "o2.yaml")), "exceeds"},
		{"source is a directory", seedArgs(dir, filepath.Join(dir, "o3.yaml")), "read --from"},
		{"symlink destination", seedArgs(src, link), "symlinks are refused"},
		{"symlink destination with --if-missing", seedArgs(src, link, "--if-missing"), "symlinks are refused"},
		{"flags missing", []string{"init-config", "--from", src}, "both --from and --out"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runCLI(tt.args, noEnv, &bytes.Buffer{}, &bytes.Buffer{})
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
	if got := readTestFile(t, victim); got != "keep" {
		t.Fatalf("symlink target was modified: %q", got)
	}
}
