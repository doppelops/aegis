package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/doppelops/aegis/pkg/engine"
)

// errIntegrationFailed makes aegisctl exit non-zero when a connection test step fails.
var errIntegrationFailed = errors.New("integrations: a connection test failed")

func (a *app) cmdIntegrations(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "test" {
		return errors.New("integrations: usage: integrations test [cloudflare]")
	}
	names := args[1:]
	if len(names) == 0 {
		names = []string{"cloudflare"}
	}
	results, allOK, err := a.runIntegrationTests(ctx, names)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		if err := writeJSON(a.stdout, results); err != nil {
			return err
		}
	} else {
		for _, res := range results {
			printIntegrationCheck(a.stdout, res)
		}
	}
	if !allOK {
		return errIntegrationFailed
	}
	return nil
}

func (a *app) runIntegrationTests(ctx context.Context, names []string) ([]engine.IntegrationCheck, bool, error) {
	results := make([]engine.IntegrationCheck, 0, len(names))
	allOK := true
	for _, name := range names {
		if name != "cloudflare" {
			return nil, false, fmt.Errorf("integrations test: unknown integration %q (only cloudflare)", name)
		}
		res, err := a.client.TestIntegration(ctx, name)
		if err != nil {
			return nil, false, fmt.Errorf("integrations test %s: %w", name, err)
		}
		results = append(results, res)
		allOK = allOK && res.OK
	}
	return results, allOK, nil
}

func printIntegrationCheck(w io.Writer, res engine.IntegrationCheck) {
	verdict := "FAIL"
	if res.OK {
		verdict = "ok"
	}
	_, _ = fmt.Fprintf(w, "%s: %s\n", sanitizeTerm(res.Name), verdict)
	for _, st := range res.Steps {
		mark := "x"
		if st.OK {
			mark = "+"
		}
		line := "  " + mark + " " + sanitizeTerm(st.Name)
		if st.Detail != "" {
			line += ": " + sanitizeTerm(st.Detail)
		}
		_, _ = fmt.Fprintln(w, line)
	}
}

// printIntegrations prints a short Cloudflare block for aegisctl status.
func printIntegrations(w io.Writer, st *engine.IntegrationsStatus) error {
	if st == nil {
		return nil
	}
	cf := st.Cloudflare
	if !cf.Enabled {
		_, err := fmt.Fprintln(w, "\nintegrations: cloudflare off")
		return err
	}
	_, _ = fmt.Fprintln(w, "\nINTEGRATIONS")
	token := "token set"
	if !cf.TokenSet {
		token = "NO TOKEN"
	}
	_, _ = fmt.Fprintf(w, "  cloudflare (read-only, %s):\n", token)
	for _, z := range cf.Zones {
		printZone(w, z)
	}
	return nil
}

func printZone(w io.Writer, z engine.CloudflareZoneStatus) {
	name := z.ZoneID
	if z.Name != "" {
		name = z.Name + " (" + z.ZoneID + ")"
	}
	_, _ = fmt.Fprintf(w, "    zone %s, hosts %s\n", sanitizeTerm(name), sanitizeTerm(strings.Join(z.Hosts, ",")))
}
