package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestRunCLIVersionAndErrors(t *testing.T) {
	origVer, origCommit, origDate := version, commit, date
	t.Cleanup(func() { version, commit, date = origVer, origCommit, origDate })
	version, commit, date = "v0.2.0", "abc1234", "2026-12-07T00:00:00Z"

	noEnv := func(string) string { return "" }
	var out bytes.Buffer
	if err := runCLI(context.Background(), []string{"version"}, noEnv, &out, io.Discard); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	want := "aegisctl v0.2.0 (commit abc1234, built 2026-12-07T00:00:00Z)\n"
	if out.String() != want {
		t.Fatalf("version output = %q, want %q", out.String(), want)
	}
	out.Reset()
	if err := runCLI(context.Background(), []string{"--version"}, noEnv, &out, io.Discard); err != nil {
		t.Fatalf("--version failed: %v", err)
	}
	if out.String() != want {
		t.Fatalf("--version output = %q, want %q", out.String(), want)
	}
	var helpBuf bytes.Buffer
	if err := runCLI(context.Background(), []string{"--help"}, noEnv, io.Discard, &helpBuf); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("--help err = %v, want flag.ErrHelp", err)
	}
	for _, cmd := range []string{"status", "capabilities", "decisions", "explain", "events", "config", "top", "version"} {
		if !strings.Contains(helpBuf.String(), cmd) {
			t.Fatalf("--help missing subcommand %q:\n%s", cmd, helpBuf.String())
		}
	}

	for _, tc := range []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "no subcommand", args: nil, wantErr: "subcommand required"},
		{name: "version flag with trailing args", args: []string{"--version", "extra"}, wantErr: "unexpected arguments"},
		{name: "unknown subcommand", args: []string{"bogus"}, wantErr: "unknown subcommand"},
		{name: "bad addr", args: []string{"--addr", "ftp://bad", "status"}, wantErr: "http:// or https://"},
		{name: "non-loopback addr", args: []string{"--addr", "http://10.0.0.5:9090", "status"}, wantErr: "non-loopback"},
		{name: "socket and addr conflict", args: []string{"--socket", "/tmp/a.sock", "--addr", "http://127.0.0.1:9090", "status"}, wantErr: "both socket and base URL"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := runCLI(context.Background(), tc.args, noEnv, io.Discard, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got err = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
	if got := sanitizeTerm("ok\x1b[31mred\n"); got != "ok[31mred" {
		t.Fatalf("sanitizeTerm = %q, want %q", got, "ok[31mred")
	}
}

func TestRunCLIEnvOverridePrecedence(t *testing.T) {
	noEnv := func(string) string { return "" }
	// Explicit --addr must win over ambient AEGIS_SOCKET without conflict.
	withSockEnv := func(k string) string {
		if k == "AEGIS_SOCKET" {
			return "/tmp/ambient.sock"
		}
		return ""
	}
	err := runCLI(context.Background(), []string{"--addr", "http://10.0.0.5:9090", "status"}, withSockEnv, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("explicit --addr with ambient AEGIS_SOCKET err = %v, want non-loopback (not conflict)", err)
	}

	// Explicit --addr http://... must ignore ambient mTLS env vars, while explicit --ca-cert still fails closed.
	withMTLSEnv := func(k string) string {
		switch k {
		case "AEGIS_CA_CERT":
			return "/tmp/ca.pem"
		case "AEGIS_CLIENT_CERT":
			return "/tmp/client.crt"
		case "AEGIS_CLIENT_KEY":
			return "/tmp/client.key"
		}
		return ""
	}
	err = runCLI(context.Background(), []string{"--addr", "http://10.0.0.5:9090", "status"}, withMTLSEnv, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "non-loopback") {
		t.Fatalf("explicit --addr http:// with ambient mTLS env err = %v, want non-loopback (not mTLS https error)", err)
	}
	err = runCLI(context.Background(), []string{"--addr", "http://127.0.0.1:9090", "--ca-cert", "/tmp/ca.pem", "status"}, noEnv, io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("explicit --addr http:// with explicit --ca-cert err = %v, want mTLS error", err)
	}
}

func TestPrintExplainAudit(t *testing.T) {
	var buf bytes.Buffer
	a := &app{stdout: &buf}
	if err := a.printExplainAudit(nil); err != nil || buf.Len() != 0 {
		t.Fatalf("empty audit = (%q, %v), want empty", buf.String(), err)
	}
	entries := []engine.AuditEntry{
		{Provider: "feeds", Tags: []string{"feed:datacenter"}, Delta: 15, Reason: "feed:datacenter"},
		{Provider: "policy", RuleID: "anubis:browser\x1b[31m", Delta: 25, Action: engine.ActionPoW, Reason: "policy:anubis:browser", Err: "warn\nline"},
	}
	if err := a.printExplainAudit(entries); err != nil {
		t.Fatalf("printExplainAudit: %v", err)
	}
	got := buf.String()
	for _, want := range []string{
		"audit:\n",
		"  - feeds delta=+15 tags=feed:datacenter reason=feed:datacenter\n",
		"  - policy rule=anubis:browser[31m delta=+25 action=pow reason=policy:anubis:browser error=warnline\n",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("printExplainAudit output missing %q:\n%s", want, got)
		}
	}
}
