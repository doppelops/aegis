package aegiscmd

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"
)

func TestRunVersion(t *testing.T) {
	origVer, origCommit, origDate := version, commit, date
	t.Cleanup(func() {
		version, commit, date = origVer, origCommit, origDate
	})
	version, commit, date = "v0.1.0", "abc1234", "2026-12-07T00:00:00Z"

	var out bytes.Buffer
	if err := runVersion(nil, &out, io.Discard); err != nil {
		t.Fatalf("runVersion returned error: %v", err)
	}
	want := "aegis v0.1.0 (commit abc1234, built 2026-12-07T00:00:00Z)\n"
	if out.String() != want {
		t.Fatalf("runVersion output = %q, want %q", out.String(), want)
	}
}

func TestRunVersionRejectsExtraArgs(t *testing.T) {
	if err := runVersion([]string{"unexpected"}, io.Discard, io.Discard); err == nil {
		t.Fatal("expected error for unexpected arguments")
	}
}

func TestRunCLIVersion(t *testing.T) {
	origVer, origCommit, origDate := version, commit, date
	t.Cleanup(func() {
		version, commit, date = origVer, origCommit, origDate
	})
	version, commit, date = "v0.1.0", "abc1234", "2026-12-07T00:00:00Z"
	want := "aegis v0.1.0 (commit abc1234, built 2026-12-07T00:00:00Z)\n"

	getenv := func(k string) string {
		if k == "AEGIS_CONFIG" {
			return "/nonexistent/aegis.yaml"
		}
		return ""
	}
	for _, args := range [][]string{{"version"}, {"--version"}} {
		var out bytes.Buffer
		if err := runCLI(args, getenv, &out, io.Discard); err != nil {
			t.Fatalf("runCLI(%v) returned error: %v", args, err)
		}
		if out.String() != want {
			t.Fatalf("runCLI(%v) output = %q, want %q", args, out.String(), want)
		}
	}
}

func TestParseFlagsVersionFlag(t *testing.T) {
	cfg, err := parseFlags([]string{"--version"}, func(string) string { return "" }, io.Discard)
	if err != nil {
		t.Fatalf("parseFlags(--version) returned error: %v", err)
	}
	if !cfg.showVersion {
		t.Fatal("expected showVersion=true")
	}
}

func TestRunLogsVersionOnStart(t *testing.T) {
	origVer := version
	t.Cleanup(func() { version = origVer })
	version = "v0.1.0-test"

	var logBuf bytes.Buffer
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	err := run(ctx, cancel, cliConfig{
		listen:          "127.0.0.1:0",
		adminListen:     "127.0.0.1:0",
		upstream:        "http://127.0.0.1:3000",
		shutdownTimeout: time.Second,
		logFormat:       "json",
	}, runHooks{
		logOut:   &logBuf,
		onListen: func(_, _ string) { cancel() },
	})
	if err != nil {
		t.Fatalf("run returned error: %v", err)
	}
	if !strings.Contains(logBuf.String(), `"version":"v0.1.0-test"`) {
		t.Fatalf("startup log missing version field: %s", logBuf.String())
	}
}
