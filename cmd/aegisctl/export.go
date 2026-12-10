package main

import (
	"context"
	"errors"
	"flag"
)

// cmdExport prints Aegis bans prepared for Cloudflare. Aegis never applies them: the operator
// uploads the CSV in the dashboard or sends the JSON items with their own token.
func (a *app) cmdExport(ctx context.Context, args []string) error {
	if len(args) == 0 || args[0] != "cloudflare" {
		return errors.New("export: usage: export cloudflare [--format csv|json] [--manual-only] [--list-name name]")
	}
	fs := flag.NewFlagSet("export cloudflare", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	format := fs.String("format", "csv", "csv (dashboard Upload CSV) or json (items, rules and skipped bans)")
	manualOnly := fs.Bool("manual-only", false, "only bans an operator added")
	listName := fs.String("list-name", "", "Cloudflare list name used in the suggested rule (default aegis_blocklist)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if a.jsonOutput {
		*format = "json"
	}
	if *format != "csv" && *format != "json" {
		return errors.New("export: --format must be csv or json")
	}
	raw, err := a.client.CloudflareExport(ctx, *format, *manualOnly, *listName)
	if err != nil {
		return err
	}
	_, err = a.stdout.Write(raw)
	return err
}
