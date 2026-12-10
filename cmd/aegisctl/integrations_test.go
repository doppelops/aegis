package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/doppelops/aegis/pkg/engine"
)

func TestPrintIntegrations(t *testing.T) {
	st := &engine.IntegrationsStatus{
		Cloudflare: engine.CloudflareStatus{
			Enabled: true, TokenSet: true,
			Zones: []engine.CloudflareZoneStatus{{Name: "example.com\x1b[31m", ZoneID: "z1", Hosts: []string{"example.com", "*.example.com"}}},
		},
	}
	var buf bytes.Buffer
	if err := printIntegrations(&buf, st); err != nil {
		t.Fatal(err)
	}
	got := buf.String()
	for _, want := range []string{
		"cloudflare (read-only, token set):",
		"zone example.com[31m (z1), hosts example.com,*.example.com",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") {
		t.Fatal("terminal escape not sanitized")
	}

	buf.Reset()
	_ = printIntegrations(&buf, &engine.IntegrationsStatus{})
	if strings.TrimSpace(buf.String()) != "integrations: cloudflare off" {
		t.Fatalf("all off = %q", buf.String())
	}
}

func TestPrintIntegrationCheck(t *testing.T) {
	var c engine.IntegrationCheck
	c.Name = "cloudflare"
	c.Add("token", nil, "accepted")
	c.Add("zone", errors.New("HTTP 401"), "")
	var buf bytes.Buffer
	printIntegrationCheck(&buf, c)
	want := "cloudflare: FAIL\n  + token: accepted\n  x zone: HTTP 401\n"
	if buf.String() != want {
		t.Fatalf("got %q, want %q", buf.String(), want)
	}
}
