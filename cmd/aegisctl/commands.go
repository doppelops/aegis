package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"net/http"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/doppelops/aegis/internal/apiclient"
	"github.com/doppelops/aegis/internal/tui"
	"github.com/doppelops/aegis/pkg/engine"
)

func (a *app) cmdCapabilities(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("capabilities: unexpected arguments: %v", args)
	}
	caps, err := a.client.Capabilities(ctx)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, caps)
	}
	scopes := make([]string, len(caps.Scopes))
	for i, s := range caps.Scopes {
		scopes[i] = sanitizeTerm(string(s))
	}
	_, err = fmt.Fprintf(a.stdout, "api_version: %s\nwritable: %t\nconfig_writable: %t\nscopes: %s\nendpoints: %s\n",
		sanitizeTerm(caps.APIVersion), caps.Writable, caps.ConfigWritable, strings.Join(scopes, ","), sanitizeTerm(strings.Join(caps.Endpoints, ",")))
	return err
}

func (a *app) cmdDecisions(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("decisions: subcommand required: list, add, delete")
	}
	switch args[0] {
	case "list":
		return a.cmdDecisionsList(ctx, args[1:])
	case "add":
		return a.cmdDecisionsAdd(ctx, args[1:])
	case "delete":
		return a.cmdDecisionsDelete(ctx, args[1:])
	default:
		return fmt.Errorf("decisions: unknown subcommand %q", args[0])
	}
}

func (a *app) cmdDecisionsList(ctx context.Context, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("decisions list: unexpected arguments: %v", args)
	}
	list, err := a.client.ListDecisions(ctx)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, list)
	}
	tw := tabwriter.NewWriter(a.stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "SCOPE\tKEY\tACTION\tEXPIRES\tREASON")
	for _, d := range list {
		exp := "never"
		if !d.ExpiresAt.IsZero() {
			exp = d.ExpiresAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n",
			sanitizeTerm(string(d.Scope)), sanitizeTerm(d.Key), sanitizeTerm(string(d.Action)), exp, sanitizeTerm(d.Reason))
	}
	return tw.Flush()
}

func (a *app) cmdDecisionsAdd(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aegisctl decisions add", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	scope, key := fs.String("scope", "ip", "scope: ip, prefix, asn, ja4, header_fp, ua, country"), fs.String("key", "", "target key (ua: text the User-Agent contains)")
	action := fs.String("action", "deny", "deny, pow (require a proof of work) or allow (ip, prefix, asn and header_fp only)")
	ttl, reason := fs.String("ttl", "", "TTL duration (e.g. 15m, 1h)"), fs.String("reason", "", "audit reason")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *key == "" {
		return errors.New("decisions add: --key is required with no positional arguments")
	}
	d, err := a.client.PutDecision(ctx, apiclient.PutDecisionRequest{
		Scope: engine.Scope(*scope), Key: *key, Action: engine.Action(*action), Reason: *reason, TTL: *ttl,
	})
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, d)
	}
	_, err = fmt.Fprintf(a.stdout, "stored %s %s (%s)\n", sanitizeTerm(string(d.Scope)), sanitizeTerm(d.Key), sanitizeTerm(string(d.Action)))
	return err
}

func (a *app) cmdDecisionsDelete(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aegisctl decisions delete", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	scope, key := fs.String("scope", "ip", "scope: ip, prefix, asn, ja4, header_fp, ua, country"), fs.String("key", "", "target key (ua: text the User-Agent contains)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *key == "" {
		return errors.New("decisions delete: --key is required with no positional arguments")
	}
	if err := a.client.DeleteDecision(ctx, engine.Scope(*scope), *key); err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, map[string]any{"deleted": true, "scope": *scope, "key": *key})
	}
	_, err := fmt.Fprintf(a.stdout, "removed %s %s\n", sanitizeTerm(*scope), sanitizeTerm(*key))
	return err
}

type headerMap map[string]string

func (h headerMap) String() string { return "" }
func (h headerMap) Set(v string) error {
	k, val, ok := strings.Cut(v, ":")
	if !ok || strings.TrimSpace(k) == "" {
		return fmt.Errorf("invalid header %q (expected Name:Value)", v)
	}
	h[http.CanonicalHeaderKey(strings.TrimSpace(k))] = strings.TrimSpace(val)
	return nil
}

func (a *app) cmdExplain(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aegisctl explain", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	var req apiclient.ExplainRequest
	hdrs := headerMap{}
	var asn uint64
	fs.StringVar(&req.ClientIP, "ip", "", "client IP address (required)")
	fs.StringVar(&req.Host, "host", "", "request Host header")
	fs.StringVar(&req.Method, "method", "GET", "HTTP method")
	fs.StringVar(&req.Path, "path", "/", "request path")
	fs.StringVar(&req.UserAgent, "ua", "", "User-Agent header")
	fs.StringVar(&req.JA4, "ja4", "", "TLS JA4 fingerprint")
	fs.Uint64Var(&asn, "asn", 0, "client ASN")
	fs.StringVar(&req.Country, "country", "", "2-letter ISO country code")
	fs.StringVar(&req.Route, "route", "", "route name")
	fs.StringVar(&req.Profile, "profile", "", "policy profile override")
	fs.Var(hdrs, "header", "request header as Name:Value (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || req.ClientIP == "" {
		return errors.New("explain: --ip is required with no positional arguments")
	}
	if asn > math.MaxUint32 {
		return errors.New("explain: --asn exceeds uint32 maximum")
	}
	req.ASN = uint32(asn)
	if len(hdrs) > 0 {
		req.Headers = hdrs
	}
	dec, err := a.client.Explain(ctx, req)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, dec)
	}
	if _, err = fmt.Fprintf(a.stdout, "action: %s\nmode: %s\nscore: %d\nreason: %s\ndifficulty: %d\n",
		sanitizeTerm(string(dec.Action)), sanitizeTerm(string(dec.Mode)), dec.Score, sanitizeTerm(dec.Reason), dec.Difficulty); err != nil {
		return err
	}
	return a.printExplainAudit(dec.Audit)
}

func (a *app) printExplainAudit(entries []engine.AuditEntry) error {
	if len(entries) == 0 {
		return nil
	}
	if _, err := fmt.Fprintln(a.stdout, "audit:"); err != nil {
		return err
	}
	for _, e := range entries {
		if _, err := fmt.Fprintf(a.stdout, "  - %s\n", formatAuditEntry(e)); err != nil {
			return err
		}
	}
	return nil
}

func formatAuditEntry(e engine.AuditEntry) string {
	var parts []string
	if p := sanitizeTerm(e.Provider); p != "" {
		parts = append(parts, p)
	}
	if v := sanitizeTerm(e.RuleID); v != "" {
		parts = append(parts, "rule="+v)
	}
	if e.Delta != 0 {
		parts = append(parts, fmt.Sprintf("delta=%+d", e.Delta))
	}
	if v := sanitizeTerm(string(e.Action)); v != "" {
		parts = append(parts, "action="+v)
	}
	if len(e.Tags) > 0 {
		tags := make([]string, 0, len(e.Tags))
		for _, t := range e.Tags {
			if st := sanitizeTerm(t); st != "" {
				tags = append(tags, st)
			}
		}
		if len(tags) > 0 {
			parts = append(parts, "tags="+strings.Join(tags, ","))
		}
	}
	if v := sanitizeTerm(e.Reason); v != "" {
		parts = append(parts, "reason="+v)
	}
	if v := sanitizeTerm(e.Err); v != "" {
		parts = append(parts, "error="+v)
	}
	return strings.Join(parts, " ")
}

func (a *app) cmdEvents(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aegisctl events", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	limit := fs.Int("limit", 20, "number of buffered events to fetch")
	follow := fs.Bool("follow", false, "stream live events over SSE")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *limit < 0 {
		return errors.New("events: --limit must be >= 0 with no positional arguments")
	}
	if *follow {
		if err := a.client.StreamEvents(ctx, func(ev engine.Event) error { return a.printEvent(ev, true) }); err != nil && !errors.Is(err, context.Canceled) {
			return err
		}
		return nil
	}
	evs, err := a.client.RecentEvents(ctx, *limit)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, evs)
	}
	for _, ev := range evs {
		if err := a.printEvent(ev, false); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) printEvent(ev engine.Event, compactJSON bool) error {
	if a.jsonOutput {
		if compactJSON {
			return json.NewEncoder(a.stdout).Encode(ev)
		}
		return writeJSON(a.stdout, ev)
	}
	ip := "-"
	if ev.ClientIP.IsValid() {
		ip = ev.ClientIP.String()
	}
	_, err := fmt.Fprintf(a.stdout, "%s  %-22s  %-11s  score=%-3d  ip=%s  ja4=%s  reason=%s\n",
		ev.Timestamp.UTC().Format(time.RFC3339), sanitizeTerm(string(ev.Kind)), sanitizeTerm(string(ev.Action)),
		ev.Score, sanitizeTerm(ip), sanitizeTerm(ev.JA4), sanitizeTerm(ev.Reason))
	return err
}

func (a *app) cmdConfig(ctx context.Context, args []string) error {
	if len(args) > 0 {
		switch args[0] {
		case "validate":
			return a.cmdConfigSubmit(ctx, "validate", args[1:])
		case "apply":
			return a.cmdConfigSubmit(ctx, "apply", args[1:])
		default:
			return fmt.Errorf("config: unknown subcommand %q (expected validate, apply, or no args)", args[0])
		}
	}
	raw, err := a.client.Config(ctx)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err = a.stdout.Write(buf.Bytes())
	return err
}

func (a *app) cmdConfigSubmit(ctx context.Context, verb string, args []string) error {
	fs := flag.NewFlagSet("aegisctl config "+verb, flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	filePath := fs.String("f", "", "path to aegis.yaml (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 || *filePath == "" {
		return fmt.Errorf("config %s: -f <file> is required with no positional arguments", verb)
	}
	raw, err := apiclient.ReadConfigFile(*filePath)
	if err != nil {
		return fmt.Errorf("config %s: %w", verb, err)
	}
	if verb == "validate" {
		res, err := a.client.ValidateConfig(ctx, raw)
		if err != nil {
			return err
		}
		if a.jsonOutput {
			return writeJSON(a.stdout, res)
		}
		return a.printConfigOutcome("valid", res.Valid, res.Warnings)
	}
	res, err := a.client.ApplyConfig(ctx, raw)
	if err != nil {
		return err
	}
	if a.jsonOutput {
		return writeJSON(a.stdout, res)
	}
	return a.printConfigOutcome("applied", res.Applied, res.Warnings)
}

func (a *app) printConfigOutcome(label string, ok bool, warnings []string) error {
	if _, err := fmt.Fprintf(a.stdout, "%s: %t\n", label, ok); err != nil {
		return err
	}
	for _, w := range warnings {
		if _, err := fmt.Fprintf(a.stdout, "warning (restart required): %s\n", sanitizeTerm(w)); err != nil {
			return err
		}
	}
	return nil
}

func (a *app) cmdTop(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("aegisctl top", flag.ContinueOnError)
	fs.SetOutput(a.stderr)
	interval := fs.Duration("interval", 2*time.Second, "poll refresh interval (min 250ms)")
	once := fs.Bool("once", false, "render a single snapshot and exit")
	noANSI := fs.Bool("no-ansi", false, "disable ANSI screen clear and colors")
	maxEvents := fs.Int("max-events", 12, "maximum recent events displayed (1..50)")
	maxDecisions := fs.Int("max-decisions", 8, "maximum active decisions displayed (1..50)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if a.jsonOutput {
		return errors.New("top: --json is not supported by the live dashboard (use status, decisions list, or events --json)")
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("top: unexpected arguments: %v", fs.Args())
	}
	ansi := !*noANSI && (a.getenv == nil || (a.getenv("NO_COLOR") == "" && a.getenv("TERM") != "dumb"))
	return tui.RunTop(ctx, a.client, a.stdout, tui.TopOptions{
		Interval:     *interval,
		MaxEvents:    *maxEvents,
		MaxDecisions: *maxDecisions,
		ANSI:         ansi,
		Once:         *once,
	})
}
